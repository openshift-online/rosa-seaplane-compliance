"""Reconcile current baseline-file changes with the repository's merge gate."""

import base64
import json
import sys
from pathlib import Path
from urllib.parse import quote, urlencode

import yaml

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from collectors.github.commits import Containment, Gh, GhError, SHA_RE, branch_sha
from collectors.github.registers import REGISTERS
from collectors.runtime import CollectionError
from lib.day_window import parse_time
from tool import environment

TIDE = "openshift-merge-bot[bot]"
PROW = "openshift-ci[bot]"
LABELS = {"approved", "lgtm"}
READ_ERRORS = (GhError, CollectionError, OSError, AttributeError, KeyError, TypeError, ValueError, yaml.YAMLError)


def pages(gh, endpoint):
    rows = gh.api(endpoint + "?per_page=100", "--paginate", "--slurp")
    if not isinstance(rows, list) or any(not isinstance(page, list) for page in rows):
        raise ValueError("invalid paginated register change history")
    return [row for page in rows for row in page]


def owner_approval(gh, api, pr, files, owners_path, change_author):
    head = pr["head"]["sha"]
    parents = [row["sha"] for row in gh.api(f"{api}/commits/{pr['merge_commit_sha']}")["parents"]]
    if not parents or not (parents[1:] == [head] or parents == [pr["base"]["sha"]]):
        raise ValueError("could not identify OWNERS revision before the merge")
    try:
        owner_file = gh.api(f"{api}/contents/{quote(owners_path)}?ref={parents[0]}")
    except GhError as error:
        if "HTTP 404" not in str(error) or not any(
                row["filename"] == owners_path and row["status"] == "added" for row in files):
            raise
        owner_file = gh.api(f"{api}/contents/OWNERS?ref={parents[0]}")
    approvers = yaml.safe_load(base64.b64decode(owner_file["content"]))["approvers"]
    if not isinstance(approvers, list) or not approvers or not all(isinstance(a, str) and a for a in approvers):
        raise ValueError("invalid OWNERS approvers")
    excluded = {pr["user"]["login"].lower(), change_author.lower()}
    eligible = {a.lower() for a in approvers} - excluded
    active = set()
    merged_at = parse_time(pr["merged_at"])
    comments = pages(gh, f"{api}/issues/{pr['number']}/comments")
    for comment in sorted(comments, key=lambda row: row["created_at"]):
        actor = comment.get("user") or {}
        login = (actor.get("login") or "").lower()
        if login not in eligible or actor.get("type") != "User" or parse_time(comment["created_at"]) > merged_at:
            continue
        if comment["updated_at"] != comment["created_at"]:
            active.discard(login)
            continue
        for line in (comment.get("body") or "").splitlines():
            command = line.rstrip()
            if command == "/approve":
                active.add(login)
            elif command == "/approve cancel":
                active.discard(login)
    return min(active, default=None)


def latest_change(gh, repo, revision, path, branch, contains, owners_path):
    api = f"repos/{repo}"
    query = urlencode({"sha": revision, "path": path, "per_page": 1})
    history = gh.api(f"{api}/commits?{query}")
    if history == []:
        return None
    sha = history[0]["sha"]
    if not SHA_RE.fullmatch(sha):
        raise ValueError("invalid register change commit")
    result = {"path": path, "commit": sha, "pull_request": None, "tide_merged": False,
              "prow_labels": [], "owner_approver": None}
    associated = pages(gh, f"{api}/commits/{sha}/pulls")
    matching_prs = [
        item for item in associated if item.get("merged_at")
        and (item.get("base") or {}).get("ref") == branch
        and ((item["base"].get("repo") or {}).get("full_name") or "").lower() == repo.lower()
    ]
    if not matching_prs:
        return result
    if len(matching_prs) != 1:
        raise ValueError("ambiguous register change PR")
    number = matching_prs[0]["number"]
    pr = gh.api(f"{api}/pulls/{number}")
    if not pr["merged"] or not SHA_RE.fullmatch(pr["merge_commit_sha"]):
        raise ValueError("invalid merged register PR")
    if not contains(pr["merge_commit_sha"], revision):
        return result
    files = pages(gh, f"{api}/pulls/{number}/files")
    if len(files) != pr["changed_files"]:
        raise ValueError("register pull request files were truncated")
    if not any(path in (item.get("filename"), item.get("previous_filename")) for item in files):
        return result

    result["pull_request"] = number
    result["tide_merged"] = (pr.get("merged_by") or {}).get("login") == TIDE
    merged_at = parse_time(pr["merged_at"])
    labels = {}
    events = pages(gh, f"{api}/issues/{number}/timeline")
    for event in sorted(events, key=lambda row: row.get("created_at") or ""):
        label = (event.get("label") or {}).get("name")
        if (label in LABELS and event["event"] in {"labeled", "unlabeled"}
                and parse_time(event["created_at"]) <= merged_at):
            labels[label] = event["event"] == "labeled" and (event.get("actor") or {}).get("login") == PROW
    result["prow_labels"] = sorted(label for label, active in labels.items() if active)
    if result["tide_merged"] and set(result["prow_labels"]) == LABELS:
        author = (history[0].get("author") or {}).get("login") or ""
        result["owner_approver"] = owner_approval(gh, api, pr, files, owners_path, author)
    return result


def audit(gh, repo, branch, directory):
    evidence = {"revision": None, "changes": [], "problems": []}
    try:
        revision = branch_sha(gh, repo, branch)
    except READ_ERRORS:
        evidence["problems"].append("could not pin the branch for register change history")
        return evidence
    evidence["revision"] = revision
    contains = Containment(gh, repo)
    for name in (*REGISTERS, "OWNERS"):
        filename = f"{name}.yaml" if name in REGISTERS else name
        path = f"{directory}/{filename}"
        try:
            change = latest_change(gh, repo, revision, path, branch, contains, f"{directory}/OWNERS")
        except READ_ERRORS:
            evidence["problems"].append(f"could not verify change history for {path}")
            continue
        if change:
            evidence["changes"].append(change)
    return evidence


if __name__ == "__main__":
    output = Path(sys.argv[1])
    record = json.loads(output.read_text())
    source = environment.load()["records"]
    if source and source["repository"] == record["repository"]:
        record["register_history"] = audit(Gh(), record["repository"], record["branch"], source["registers"])
        output.write_text(json.dumps(record) + "\n")
