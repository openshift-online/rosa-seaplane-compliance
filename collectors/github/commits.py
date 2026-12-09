"""Read branch heads, merged commits and commit ancestry from GitHub."""
import json
import os
import re
import subprocess
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime
from urllib.parse import quote

from collectors.runtime import CollectionError, mask_account_ids
from lib.day_window import parse_time, utc_iso

MAX_PR_PAGES = 20
THROTTLE_PAUSE = 2.0
SHA_RE = re.compile(r"^[0-9a-f]{40}$")


class GhError(RuntimeError):
    pass


class Gh:
    """Thin wrapper over `gh api`: JSON in, JSON out, a few retries on 5xx."""

    def __init__(self, run=subprocess.run, sleep=time.sleep, retries=3):
        self._run, self._sleep, self.retries = run, sleep, retries

    def api(self, *args: str):
        cmd = ["gh", "api", *args]
        for attempt in range(self.retries + 1):
            res = self._run(cmd, capture_output=True, text=True)
            if res.returncode == 0:
                return json.loads(res.stdout) if res.stdout.strip() else {}
            err = (res.stderr or res.stdout or "").strip()
            if re.search(r"HTTP 5[0-9][0-9]", err) and attempt < self.retries:
                self._sleep(THROTTLE_PAUSE * (attempt + 1))
                continue
            raise GhError(mask_account_ids(err.splitlines()[-1] if err else "gh api failed")[:200])
        raise GhError("gh api failed")  # pragma: no cover

    def graphql(self, query: str, **fields):
        args = ["graphql", "-f", f"query={query}"]
        for k, v in fields.items():
            if v is not None:
                args += ["-f", f"{k}={v}"]
        out = self.api(*args)
        if out.get("errors") or (out.get("data") or {}).get("repository") is None:
            raise GhError("GraphQL returned errors or no repository data")
        return out


def read_merged_changes(gh: Gh, repo: str, branch: str, window_start: datetime, window_end: datetime) -> tuple:
    """Read merges in [start, end), paging by update time until the window is covered."""
    owner, name = repo.split("/")
    query = """query($owner: String!, $name: String!, $base: String!, $after: String) {
      repository(owner: $owner, name: $name) {
        pullRequests(states: MERGED, baseRefName: $base, first: 50, after: $after,
                     orderBy: {field: UPDATED_AT, direction: DESC}) {
          pageInfo { hasNextPage endCursor }
          nodes { mergedAt updatedAt mergeCommit { oid } }
        }
      }
    }"""
    changes, problems, after = [], [], None
    for page_no in range(1, MAX_PR_PAGES + 1):
        data = gh.graphql(query, owner=owner, name=name, base=branch, after=after)
        prs = data["data"]["repository"]["pullRequests"]
        nodes = prs["nodes"]
        for n in nodes:
            merged = n.get("mergedAt")
            sha = ((n.get("mergeCommit") or {}).get("oid") or "").lower()
            if merged and window_start <= parse_time(merged) < window_end and SHA_RE.match(sha):
                changes.append({"sha": sha, "merged_at": utc_iso(merged)})
        updated = [parse_time(n["updatedAt"]) for n in nodes if n.get("updatedAt")]
        if not prs["pageInfo"]["hasNextPage"] or (updated and min(updated) < window_start):
            break
        if page_no == MAX_PR_PAGES:
            problems.append(f"more than {MAX_PR_PAGES} pages of merged pull requests, so the day was not fully read")
            break
        after = prs["pageInfo"]["endCursor"]
    changes.sort(key=lambda c: c["merged_at"])
    seen, unique = set(), []
    for c in changes:
        if c["sha"] not in seen:
            seen.add(c["sha"])
            unique.append(c)
    return unique, problems


def read_head(gh: Gh, repo: str, branch: str) -> dict:
    data = gh.api(f"repos/{repo}/commits/{branch}")
    sha = (data.get("sha") or "").lower()
    when = ((data.get("commit") or {}).get("committer") or {}).get("date")
    if not SHA_RE.match(sha) or not when:
        raise CollectionError(f"cannot read the head of {branch}")
    return {"sha": sha, "committed_at": utc_iso(when)}


def branch_sha(gh: Gh, repo: str, branch: str) -> str:
    data = gh.api(f"repos/{repo}/git/ref/heads/{quote(branch, safe='')}")
    commit = data.get("object") or {}
    sha = commit.get("sha", "")
    if data.get("ref") != f"refs/heads/{branch}" or commit.get("type") != "commit" or not SHA_RE.fullmatch(sha):
        raise CollectionError(f"cannot pin GitHub branch {branch}")
    return sha


class Containment:
    """Does commit `later` contain commit `earlier`? Asked of GitHub's compare API, cached."""

    def __init__(self, gh: Gh, repo: str, workers: int = None):
        self.gh, self.repo, self.cache, self.calls = gh, repo, {}, 0
        self.workers = int(os.environ.get("RSC_COMPARE_WORKERS", "8")) if workers is None else workers

    def prefetch(self, pairs) -> None:
        """Cache independent commit comparisons concurrently. Failed reads can be retried on demand."""
        todo = sorted(p for p in set(pairs) if p[0] != p[1] and p not in self.cache)

        def one(pair):
            try:
                return pair, self.ask(*pair)
            except GhError:
                return pair, None

        with ThreadPoolExecutor(max_workers=max(1, self.workers)) as pool:
            for pair, verdict in pool.map(one, todo):
                if verdict is not None:
                    self.cache[pair] = verdict
                    self.calls += 1

    def ask(self, earlier: str, later: str) -> bool:
        status = self.gh.api(f"repos/{self.repo}/compare/{earlier}...{later}", "--jq", "{status: .status}").get("status")
        return status in ("ahead", "identical")

    def __call__(self, earlier: str, later: str) -> bool:
        if earlier == later:
            return True
        key = (earlier, later)
        if key not in self.cache:
            self.cache[key] = self.ask(earlier, later)
            self.calls += 1
        return self.cache[key]


def default_branch(gh: Gh, repo: str) -> str:
    return gh.api(f"repos/{repo}", "--jq", "{b: .default_branch}")["b"]
