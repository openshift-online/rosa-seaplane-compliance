"""Read dependency inventory and approved updater activity from a pinned repository."""
import hashlib
import math
import re
from datetime import timedelta
from pathlib import PurePosixPath
from urllib.parse import urlencode

import yaml

from collectors.github.commits import GhError
from lib.day_window import parse_time, utc_iso

UPDATERS = {
    "dependabot": "dependabot",
    "renovate": "renovate",
    "red-hat-konflux-kflux-prd-rh02": "renovate",
}
BOT_CONFIGS = {
    "dependabot": (".github/dependabot.yml", ".github/dependabot.yaml"),
    "renovate": ("renovate.json", "renovate.json5", ".renovaterc", ".renovaterc.json",
                 ".renovaterc.json5", ".github/renovate.json", ".gitlab/renovate.json"),
}
MANIFESTS = {
    "go.mod": "go", "go.sum": "go", "go.work": "go",
    "pyproject.toml": "python", "uv.lock": "python", "Pipfile": "python", "poetry.lock": "python",
    "package.json": "javascript", "package-lock.json": "javascript", "pnpm-lock.yaml": "javascript",
    "yarn.lock": "javascript", "Cargo.toml": "rust", "Cargo.lock": "rust",
    "Gemfile": "ruby", "Gemfile.lock": "ruby", "pom.xml": "java",
    "Chart.yaml": "chart", "Chart.lock": "chart", ".terraform.lock.hcl": "terraform",
    "Terragrunt.hcl": "terraform", "terragrunt.hcl": "terraform",
}
VENDORED = {"vendor", "node_modules", ".terraform"}
PAGE_SIZE = 100
MAX_PAGES = 20
PAGE_FIELDS = "[.[] | {number, created_at, updated_at, merged_at, state, author: {login: .user.login, type: .user.type}}]"


def ecosystem(path):
    if VENDORED.intersection(path.parts[:-1]):
        return None
    name = path.name
    if name in MANIFESTS:
        return MANIFESTS[name]
    if re.fullmatch(r"requirements(?:[-_.].*)?\.txt", name):
        return "python"
    if name.startswith(("Dockerfile", "Containerfile")):
        return "container"
    if name.endswith((".tf", ".tf.json")):
        return "terraform"
    if (path.parts[:2] == (".github", "workflows") or path.parts[:1] == (".tekton",)) and path.suffix in {".yml", ".yaml"}:
        return "automation"
    return None


def inventory(directory):
    manifests = []
    for file in sorted(directory.rglob("*")):
        if not file.is_file():
            continue
        if any(parent.name == "charts" and (parent.parent / "Chart.yaml").is_file()
               for parent in file.parents if parent.is_relative_to(directory)):
            continue
        path = PurePosixPath(file.relative_to(directory))
        family = ecosystem(path)
        if family:
            manifests.append({"path": path.as_posix(), "ecosystem": family,
                              "digest": hashlib.sha256(file.read_bytes()).hexdigest()})
    return manifests


def declared_updaters(directory):
    configured, problems = [], []
    for updater, names in BOT_CONFIGS.items():
        present = [name for name in names if (directory / name).is_file()]
        if not present:
            continue
        try:
            value = yaml.safe_load((directory / present[0]).read_text())
            if not isinstance(value, dict):
                raise ValueError("configuration must be a mapping")
        except (ValueError, UnicodeError, yaml.YAMLError):
            problems.append(f"could not interpret the dependency updater configuration at {present[0]}")
            continue
        if updater == "dependabot" and not value.get("updates"):
            continue
        if updater == "renovate" and value.get("enabled") is False:
            continue
        configured.append({"updater": updater, "path": present[0]})
    return configured, problems


def open_weekdays(created, now):
    """Whole elapsed weekdays measured in UTC, excluding Saturdays and Sundays."""
    days = max(0, math.floor((now - created) / timedelta(days=1)))
    weeks, remaining = divmod(days, 7)
    return weeks * 5 + sum((created.weekday() + offset) % 7 < 5
                           for offset in range(1, remaining + 1))


def read_updates(gh, repository, branch, *, open_only=False, start=None):
    """Read the entire open queue or every PR updated since the activity window began."""
    updates, problems, seen = [], [], set()
    scope = "open queue" if open_only else "activity window"
    query = {"base": branch, "state": "open" if open_only else "all",
             "sort": "created" if open_only else "updated",
             "direction": "asc" if open_only else "desc", "per_page": PAGE_SIZE}
    for page in range(1, MAX_PAGES + 1):
        query["page"] = page
        try:
            rows = gh.api(f"repos/{repository}/pulls?{urlencode(query)}", "--jq", PAGE_FIELDS)
            if not isinstance(rows, list) or len(rows) > PAGE_SIZE:
                raise ValueError("expected a pull request page")
            for row in rows:
                number = row["number"]
                if type(number) is not int or number <= 0 or number in seen:
                    raise ValueError("unexpected pull request number")
                seen.add(number)
                author = row["author"]
                if not isinstance(author, dict) or not author.get("login"):
                    problems.append(f"pull request {number} has no readable author identity")
                    continue
                actor = author["login"].removesuffix("[bot]")
                if author["type"] == "Bot" and actor in UPDATERS:
                    created = parse_time(row["created_at"])
                    merged = parse_time(row["merged_at"]) if row.get("merged_at") else None
                    updates.append({"number": number, "updater": UPDATERS[actor], "created_at": utc_iso(created),
                                    "merged_at": utc_iso(merged) if merged else None})
            if len(rows) < PAGE_SIZE or start and parse_time(rows[-1]["updated_at"]) < start:
                return updates, problems
        except (GhError, ValueError, TypeError, KeyError, AttributeError):
            problems.append(f"could not read a complete dependency-update {scope} at page {page}")
            return updates, problems
    problems.append(f"dependency-update {scope} exceeded {MAX_PAGES} pages")
    return updates, problems
