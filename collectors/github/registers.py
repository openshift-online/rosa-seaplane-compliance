"""Read baseline files at a pinned private branch revision."""

import base64
import ipaddress
import json
from datetime import date, datetime, timezone
from pathlib import Path
from urllib.parse import quote

import yaml

from collectors.github.commits import GhError, SHA_RE, branch_sha
from collectors.runtime import CollectionError

SCHEMA_DIR = Path(__file__).resolve().parents[2] / "registers/schema"
REGISTERS = ("entry-points", "network-paths", "cluster-activity", "secret-rotation", "iam-activity",
             "identity-providers", "iac-exceptions")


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


def _endpoint(endpoint, account):
    if "cidr" in endpoint:
        try:
            return {"cidr": str(ipaddress.ip_network(endpoint["cidr"], strict=True))}
        except ValueError:
            raise RegisterError("network path has an invalid network CIDR") from None
    return {"account": account, **endpoint}


def validate(name, text):
    """Validate the schema and cross-field constraints without exposing entry values."""
    from jsonschema import Draft202012Validator

    if name not in REGISTERS:
        raise RegisterError("unknown baseline register")
    record = _yaml(text)
    schema = json.loads((SCHEMA_DIR / f"{name}.json").read_text())
    error = next(Draft202012Validator(schema, format_checker=Draft202012Validator.FORMAT_CHECKER)
                 .iter_errors(record), None)
    if error is not None:
        raise RegisterError(f"{name} schema violation at {error.json_path} ({error.validator})")
    ids = set()
    scopes = set()
    for row in record["scopes"]:
        scope_key = (row["environment"], row["account"], row["region"], row.get("cluster"))
        if scope_key in scopes:
            fields = "environment, account, region and cluster" if name == "cluster-activity" else "environment, account and region"
            raise RegisterError(f"{name} has a duplicate {fields} scope")
        scopes.add(scope_key)
        if name == "secret-rotation":
            scheduled = {entry["id"] for entry in row["entries"] if entry["method"] == "aws-schedule"}
            if any(entry["source-id"] not in scheduled for entry in row["entries"] if entry["method"] == "derived"):
                raise RegisterError("a derived secret must reference an AWS rotation schedule in the same scope")
            for entry in row["entries"]:
                rotation = entry.get("rotation-record")
                if rotation and rotation["next-rotation"] <= rotation["rotated-at"]:
                    raise RegisterError("an external rotation deadline must follow the issuer's rotation time")
        selectors = set()
        for entry in row["entries"]:
            if entry["id"] in ids:
                raise RegisterError(f"{name} entries have a duplicate ID")
            ids.add(entry["id"])
            if name == "cluster-activity":
                if entry["expires"] <= entry["starts"]:
                    raise RegisterError("cluster activity has a reversed or empty approval window")
                if entry["kind"] == "zoa-binding":
                    version = entry["zoa-action"]["revision"]
                    if f"/blob/{version}/" not in entry["source-reference"]:
                        raise RegisterError("the ZOA binding source must reference the reviewed action revision")
                continue
            if name == "iam-activity":
                if entry["expires"] <= entry["starts"]:
                    raise RegisterError("IAM activity has a reversed or empty approval window")
                continue
            if name == "entry-points":
                resource = entry["resource"]
                if resource["type"] not in row["resource-types"]:
                    raise RegisterError(f"{name} entry has a resource type outside the declared scope")
                writers = entry.get("telemetry-writers", [])
                if len({(writer["route"], writer["role"]) for writer in writers}) != len(writers):
                    raise RegisterError("a telemetry route has duplicate writer assignments")
                selector = (resource["type"], resource["name"])
            elif name == "identity-providers":
                selector = (entry["kind"], entry.get("protocol"), entry.get("name"),
                            entry.get("application"), entry.get("issuer"), entry.get("client-id"))
            elif name == "iac-exceptions":
                selector = (entry["repository"], entry["rule"], entry["name"])
            elif name == "network-paths":
                source = _endpoint(entry["source"], row["account"])
                destination = _endpoint(entry["destination"], row["account"])
                ports = entry.get("ports")
                if ports and ports["from"] > ports["to"]:
                    raise RegisterError(f"{name} entry has a reversed port range")
                selector = (tuple(sorted(source.items())), tuple(sorted(destination.items())),
                            entry["protocol"], tuple(sorted((ports or {}).items())))
            else:
                selector = entry["name"]
            if selector in selectors:
                raise RegisterError(f"{name} has duplicate resource or path selectors" if name != "secret-rotation"
                                    else f"{name} has duplicate secret names within a scope")
            selectors.add(selector)
    return record


def _sha(value):
    return isinstance(value, str) and SHA_RE.fullmatch(value) is not None


class RegisterReader:
    """Pin one branch SHA for every register read by this consumer."""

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

    def read(self, name, *, environment, today=None, optional=False):
        """Return entries and provenance, or None for a verified absent optional file."""
        if name not in REGISTERS:
            raise RegisterError("unknown baseline register")
        path = f"{self.directory}/{name}.yaml"
        try:
            try:
                response = self.gh.api(f"{self.repo}/contents/{quote(path)}?ref={self.revision}",
                                       "-H", "Accept: application/vnd.github.object+json")
            except GhError as error:
                if optional and "HTTP 404" in str(error):
                    contents = self.gh.api(f"{self.repo}/contents/{quote(self.directory)}?ref={self.revision}")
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
            record = validate(name, text)
            rows = [item for item in record["scopes"] if item["environment"] == environment]
            if not rows:
                raise RegisterError(f"{name} does not declare scope for the selected environment")
        except (GhError, OSError, ValueError, KeyError, TypeError, AttributeError):
            raise RegisterError(f"could not read {name}.yaml at the pinned revision") from None
        today = today or datetime.now(timezone.utc).date()
        active, expired, scope = [], [], []
        for row in rows:
            scope.append({key: value for key, value in row.items() if key != "entries"})
            account, region = row["account"], row["region"]
            for entry in row["entries"]:
                if name == "cluster-activity":
                    # These approvals are matched against the audit event time, including on backfills.
                    active.append({**entry, "environment": environment, "account": account, "region": region,
                                   "cluster": row["cluster"]})
                    continue
                if name == "iam-activity":
                    # Consumers compare the approval window with their evidence timestamp.
                    active.append({**entry, "environment": environment, "account": account, "region": region})
                    continue
                cutoff = entry.get("expires")
                if cutoff and today >= date.fromisoformat(cutoff):
                    expired.append(entry["id"])
                    continue
                scoped = {**entry, "environment": environment}
                if name == "entry-points":
                    scoped["resource"] = {**entry["resource"], "account": account, "region": region}
                elif name == "network-paths":
                    scoped.update(account=account, region=region, source=_endpoint(entry["source"], account),
                                  destination=_endpoint(entry["destination"], account))
                else:
                    scoped.update(account=account, region=region)
                active.append(scoped)
        return {"entries": active, "expired_ids": expired, "scope": scope,
                "provenance": {"repository": self.repository, "path": path, "branch": self.branch,
                               "revision": self.revision, "blob": blob}}
