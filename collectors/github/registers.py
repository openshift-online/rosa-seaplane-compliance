"""Read baseline files at a pinned private branch revision."""

import base64
import json
import os
from datetime import date, datetime, timezone
from pathlib import Path
from urllib.parse import quote

import yaml

from collectors.github.commits import GhError, SHA_RE, branch_sha
from collectors.runtime import CollectionError
from lib.day_window import parse_time

SCHEMA_DIR = Path(__file__).resolve().parents[2] / "registers/schema"
SCOPED_REGISTERS = ("entry-points", "privileged-access", "cluster-automation", "exceptions",
                    "identity-providers", "secret-rotation", "cloud-automation", "recovery-objectives",
                    "network-zones")


class RegisterError(CollectionError):
    """The collector cannot establish usable baseline evidence."""


class _UniqueKeys(yaml.SafeLoader):
    def construct_mapping(self, node, deep=False):
        result = super().construct_mapping(node, deep=deep)
        if len(result) != len(node.value):
            raise RegisterError("register YAML has duplicate keys")
        return result


# Keep YAML dates as strings so the JSON Schema validates the original value.
_UniqueKeys.add_constructor("tag:yaml.org,2002:timestamp", _UniqueKeys.construct_scalar)


def _yaml(text):
    try:
        return yaml.load(text, Loader=_UniqueKeys)
    except yaml.YAMLError:
        raise RegisterError("register YAML could not be parsed") from None


def _validated_yaml(name, text, schema):
    from jsonschema import Draft202012Validator

    record = _yaml(text)
    error = next(Draft202012Validator(schema, format_checker=Draft202012Validator.FORMAT_CHECKER)
                 .iter_errors(record), None)
    if error is not None:
        raise RegisterError(f"{name} schema violation at {error.json_path} ({error.validator})")
    return record


def _sha(value):
    return isinstance(value, str) and SHA_RE.fullmatch(value) is not None


class _PinnedSource:
    """Read private register files at one pinned branch revision."""

    def __init__(self, gh, records):
        if records is None:
            raise RegisterError("this environment has no baseline register source")
        self.gh = gh
        self.repository = records["repository"]
        self.directory = records["registers"]
        self.repo = f"repos/{self.repository}"
        self.branch = records.get("branch") or "main"
        try:
            meta = gh.api(self.repo)
            if meta.get("visibility") not in {"internal", "private"}:
                raise RegisterError("the register repository must be non-public")
            self.revision = branch_sha(gh, self.repository, self.branch)
        except RegisterError:
            raise
        except (GhError, OSError, CollectionError, ValueError, AttributeError, TypeError):
            raise RegisterError(f"could not pin register branch {self.branch}") from None

    def read_yaml(self, name, *, optional=False, revision=None):
        revision = revision or self.revision
        path = f"{self.directory}/{name}.yaml"
        try:
            try:
                response = self.gh.api(f"{self.repo}/contents/{quote(path)}?ref={revision}",
                                       "-H", "Accept: application/vnd.github.object+json")
            except GhError as error:
                if optional and "HTTP 404" in str(error):
                    contents = self.gh.api(f"{self.repo}/contents/{quote(self.directory)}?ref={revision}")
                    if (isinstance(contents, list) and len(contents) < 1000
                            and all(isinstance(item.get("path"), str) and item["path"] != path for item in contents)):
                        return None
                raise
            blob = response.get("sha")
            if response.get("type") != "file" or response.get("path") != path or not _sha(blob):
                raise RegisterError(f"invalid GitHub file response for {name}.yaml")
            # Contents omits inline data above 1 MB. Read the blob identified by the pinned file.
            if response.get("encoding") == "none":
                response = self.gh.api(f"{self.repo}/git/blobs/{blob}")
            if response.get("sha") != blob or response.get("encoding") != "base64":
                raise RegisterError(f"invalid GitHub file content for {name}.yaml")
            text = base64.b64decode(response["content"].replace("\n", ""), validate=True).decode("utf-8")
        except (GhError, OSError, ValueError, KeyError, TypeError, AttributeError):
            raise RegisterError(f"could not read {name}.yaml at the pinned revision") from None
        return text, {"repository": self.repository, "path": path, "branch": self.branch,
                      "revision": revision, "blob": blob}

    def first_seen(self, name, current):
        """Find each entry's introduction in up to 100 file revisions, newest first."""
        path = quote(f"{self.directory}/{name}.yaml", safe="")
        try:
            history = self.gh.api(f"{self.repo}/commits?sha={self.revision}&path={path}&per_page=100")
            dates = {}
            for commit in history[:100]:
                revision = commit["sha"]
                if not _sha(revision):
                    raise RegisterError(f"invalid commit in {name}.yaml history")
                updated = parse_time(commit["commit"]["committer"]["date"]).astimezone(timezone.utc).date()
                if revision == self.revision:
                    record = current
                else:
                    response = self.read_yaml(name, optional=True, revision=revision)
                    if response is None:
                        continue
                    record = _yaml(response[0])
                for scope in record["scopes"]:
                    for entry in scope["entries"]:
                        dates[entry["id"]] = updated
            return dates
        except (GhError, OSError, ValueError, KeyError, TypeError, AttributeError, RegisterError):
            raise RegisterError(f"could not read the pinned history of {name}.yaml") from None


class _LocalSource:
    """Use local development drafts without publishing the directory path."""

    first_seen = None

    def __init__(self, directory):
        if not directory:
            raise RegisterError("RSC_RECORDS_LOCAL must name a directory")
        self.directory = Path(directory)

    def read_yaml(self, name):
        filename = f"{name}.yaml"
        try:
            text = (self.directory / filename).read_text(encoding="utf-8")
        except (OSError, UnicodeError):
            raise RegisterError(f"could not read local {filename}") from None
        return text, {"local": True, "file": filename}


def _scoped_schema(name):
    if name not in SCOPED_REGISTERS:
        raise RegisterError("unknown scoped register")
    return json.loads((SCHEMA_DIR / f"{name}.json").read_text())


def _region(value):
    return None if value == "global" else value


def region_matches(scope_region, region):
    """Whether a register scope covers the observed region of its account."""
    return _region(scope_region) in (None, _region(region))


def _entry_dates(entry, max_days, committed_on):
    start = date.fromisoformat(entry["starts"]) if "starts" in entry else None
    end = date.fromisoformat(entry["expires"]) if "expires" in entry else None
    if start is not None and end is not None and end <= start:
        raise RegisterError("register entry has a reversed or empty approval window")
    start = max((value for value in (start, committed_on) if value is not None), default=None)
    if max_days is not None and start is None:
        raise RegisterError("a local exception needs an explicit starts date")
    if max_days is not None and end is not None and (end - start).days > max_days:
        raise RegisterError(f"exception approval window exceeds {max_days} days")
    return start, end


def _register_data(name, text, file_history=None):
    schema = _scoped_schema(name)
    record = _validated_yaml(name, text, schema)
    max_days = schema.get("x-expiration-limit-days")
    entries, seen_scopes, seen_ids = [], set(), set()
    for row in record["scopes"]:
        scope = {"environment": row["environment"], "account": row.get("account"), "region": _region(row.get("region"))}
        key = tuple(scope.values())
        if key in seen_scopes:
            raise RegisterError(f"{name} has a duplicate environment, account and region scope")
        seen_scopes.add(key)
        for entry in row["entries"]:
            if entry["id"] in seen_ids:
                raise RegisterError(f"{name} entries have a duplicate ID")
            seen_ids.add(entry["id"])
            entries.append({**entry, **scope})
    commit_dates = file_history(name, record) if file_history and entries else {}
    if file_history and seen_ids.difference(commit_dates):
        raise RegisterError(f"could not establish when every {name} entry first appeared")
    dated_entries = []
    for entry in entries:
        committed_on = commit_dates.get(entry["id"])
        bounds = _entry_dates(entry, max_days, committed_on)
        if committed_on is not None:
            entry["starts"] = bounds[0].isoformat()
        dated_entries.append((entry, bounds))
    return record, dated_entries


def validate_register(name, text):
    """Validate a scoped proposal. Exceptions need starts when no commit exists."""
    record, _ = _register_data(name, text)
    return record


def read_registers(gh, records, names, *, environment, account=None, region=None, today=None):
    """Read all named scoped registers at one revision and return active entries in scope.

    Omitted selectors read all entries in the selected environment. The region selector
    'global' reads region-independent entries only. These entries have region=None, whether
    their record omitted the region or specified 'global'.
    """
    names = tuple(names)
    if any(name not in SCOPED_REGISTERS for name in names):
        raise RegisterError("unknown scoped register")
    if not names:
        return {}
    local = os.environ.get("RSC_RECORDS_LOCAL")
    source = _PinnedSource(gh, records) if local is None else _LocalSource(local)
    if today is None:
        day = os.environ.get("RSC_DATE")
        today = date.fromisoformat(day) if day else datetime.now(timezone.utc).date()
    results = {}
    for name in names:
        text, provenance = source.read_yaml(name)
        record, entries = _register_data(name, text, source.first_seen)
        if not any(row["environment"] == environment for row in record["scopes"]):
            raise RegisterError(f"{name} does not declare scope for the selected environment")
        active = [entry for entry, (start, end) in entries
                  if entry["environment"] == environment
                  and (account is None or entry["account"] in (None, account))
                  and (region is None or region_matches(entry["region"], region))
                  and (start is None or start <= today) and (end is None or today < end)]
        results[name] = {"entries": active, "provenance": provenance}
    return results


def read_register(gh, records, name, *, environment, account=None, region=None, today=None):
    """Read one scoped register and return its entries and provenance."""
    return read_registers(gh, records, (name,), environment=environment, account=account, region=region, today=today)[name]
