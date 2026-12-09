"""Verify required policy contexts and their results before infrastructure merges."""
from urllib.parse import quote, urlencode

from collectors.github.commits import GhError, SHA_RE
from lib.day_window import parse_time

PAGE_SIZE = 100
MAX_PAGES = 20
POLICY_CONTEXT = "ci/prow/iac-policy-evaluation"
PLATFORM_CONTEXTS = ("ci/prow/check-rendered-files", "ci/prow/helm-lint", "ci/prow/terraform-validate")


def required_contexts(gh, repository, branch):
    base = f"repos/{repository}"
    ref = quote(branch, safe="")
    legacy = {}
    try:
        legacy = gh.api(f"{base}/branches/{ref}/protection/required_status_checks")
    except GhError as error:
        if "HTTP 404" not in str(error):
            raise
        branch_metadata = gh.api(f"{base}/branches/{ref}", "--jq", "{protected, protection}")
        if type(branch_metadata.get("protected")) is not bool:
            raise ValueError("could not establish branch protection coverage")
        legacy = (branch_metadata.get("protection") or {}).get("required_status_checks") or {}
    rules = gh.api(f"{base}/rules/branches/{ref}")
    contexts = set(legacy.get("contexts", []))
    for rule in rules:
        if rule.get("type") == "required_status_checks":
            contexts.update(row["context"] for row in rule["parameters"]["required_status_checks"])
    return contexts


def pages(gh, endpoint, query, *, stop=None, rows_key=None, projection=None):
    for page in range(1, MAX_PAGES + 1):
        parameters = urlencode({**query, "per_page": PAGE_SIZE, "page": page})
        args = ("--jq", projection) if projection else ()
        data = gh.api(f"{endpoint}?{parameters}", *args)
        rows = data[rows_key] if rows_key else data
        if not isinstance(rows, list) or len(rows) > PAGE_SIZE:
            raise ValueError("invalid review or status page")
        for row in rows:
            yield row
        if len(rows) < PAGE_SIZE or stop and stop(rows[-1]):
            return
    raise ValueError("review or status pagination limit reached")


def merge_evidence(gh, repository, branch, names, window, infrastructure_path):
    base = f"repos/{repository}"
    start, end = window["start"], window["end"]
    query = {"state": "closed", "base": branch, "sort": "updated", "direction": "desc"}
    fields = "[.[] | {number, updated_at, merged_at, head: {sha: .head.sha}}]"
    results, problems = [], []
    try:
        prs = pages(gh, f"{base}/pulls", query, projection=fields,
                    stop=lambda row: parse_time(row["updated_at"]) < start)
        for pr in prs:
            if not pr["merged_at"] or not start <= parse_time(pr["merged_at"]) < end:
                continue
            number, sha = pr["number"], pr["head"]["sha"]
            if type(number) is not int or number <= 0 or not SHA_RE.fullmatch(sha):
                raise ValueError("merge has no valid identifier or head revision")
            try:
                files = list(pages(gh, f"{base}/pulls/{number}/files", {},
                                   projection="[.[] | {filename, previous_filename}]"))
                if not files:
                    raise ValueError("merged PR did not return a file inventory")
                if not any(infrastructure_path(f[key]) for f in files
                           for key in ("filename", "previous_filename") if f.get(key)):
                    continue
                states = statuses(gh, base, sha, names, parse_time(pr["merged_at"]))
                results.append({"change": number, "revision": sha, "merged_at": pr["merged_at"],
                                "contexts": states})
            except (GhError, ValueError, TypeError, KeyError) as error:
                problems.append(f"could not establish required validation for merged change {number}")
    except (GhError, ValueError, TypeError, KeyError):
        problems.append("could not read all merged changes in the validation window")
    return results, problems


def statuses(gh, base, sha, names, merged):
    observations = {name: [] for name in names}
    for row in pages(gh, f"{base}/commits/{sha}/statuses", {},
                     projection="[.[] | {context, state, created_at}]"):
        name = row["context"]
        if name in observations and parse_time(row["created_at"]) <= merged:
            observations[name].append((parse_time(row["created_at"]), row["state"] == "success"))
    for row in pages(gh, f"{base}/commits/{sha}/check-runs", {"filter": "all"}, rows_key="check_runs"):
        name = row["name"]
        if name in observations and row.get("completed_at") and parse_time(row["completed_at"]) <= merged:
            observations[name].append((parse_time(row["completed_at"]), row["conclusion"] == "success"))
    results = []
    for name in names:
        matching = observations[name]
        latest = max((timestamp for timestamp, _ in matching), default=None)
        successful = latest is not None and all(success for timestamp, success in matching if timestamp == latest)
        results.append({"name": name, "successful": successful})
    return results


def collect_gate(gh, repository, branch, window, infrastructure_path, *, platform=False):
    try:
        required = required_contexts(gh, repository, branch)
    except (GhError, ValueError, TypeError, KeyError):
        return {"configuration_read": False, "required": [], "expected": [], "changes": []}, [
            "could not read required validation contexts on the assessed branch"
        ]
    expected = [POLICY_CONTEXT, *PLATFORM_CONTEXTS] if platform else [POLICY_CONTEXT]
    applicable = [name for name in expected if name in required]
    changes, problems = merge_evidence(gh, repository, branch, applicable, window, infrastructure_path)
    return {"configuration_read": True, "required": sorted(required), "expected": expected,
            "changes": changes}, problems
