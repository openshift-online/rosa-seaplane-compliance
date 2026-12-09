import base64
import sys
import unittest
from datetime import date
from pathlib import Path

import yaml

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from collectors.github.commits import GhError
from collectors.github.registers import RegisterError, RegisterReader, validate
from tool import environment


REPO = "sample/baselines"
RECORDS = {"repository": REPO, "registers": "compliance/registers"}
PATH = "compliance/registers/entry-points.yaml"
HEAD, BLOB = [letter * 40 for letter in "ab"]
REFERENCE = f"https://github.com/sample/design/blob/{HEAD}/network.md"
SCOPE = {"environment": "integration", "account": "regional", "region": "us-east-1"}


def entry_points(**fields):
    entry = {"id": "platform-api", "resource": {"type": "apigateway-rest", "name": "fixture-api"},
             "protections": {"transport": "tls", "authentication": "aws-iam", "required-controls": []},
             "dns": {"custom-hostnames": ["api.example.com"], "allow-default-endpoint": True},
             "source-reference": REFERENCE}
    entry.update(fields)
    return {"version": 1, "scopes": [{**SCOPE, "resource-types": ["apigateway-rest"], "entries": [entry]}]}


def network_paths(**fields):
    entry = {"id": "https-ingress", "source": {"cidr": "192.0.2.0/24"},
             "destination": {"type": "apigateway-rest", "name": "fixture-api"},
             "protocol": "tcp", "ports": {"from": 443, "to": 443}, "action": "allow",
             "protection": {"transport": "tls", "authentication": "aws-iam"}, "source-reference": REFERENCE}
    entry.update(fields)
    return {"version": 1, "scopes": [{**SCOPE, "entries": [entry]}]}


def cluster_activity(**fields):
    entry = {
        "id": "test-controller", "kind": "controller-write",
        "actor": "kubernetes:system:serviceaccount:example:controller",
        "target": {"api-group": "", "resource": "configmaps", "namespace": "example", "subresource": ""},
        "verbs": ["update"], "starts": "2026-04-01T00:00:00Z", "expires": "2026-04-03T00:00:00Z",
        "source-reference": REFERENCE,
    }
    entry.update(fields)
    return {"version": 1, "scopes": [{**SCOPE, "cluster": "fixture-cluster", "entries": [entry]}]}


def contents(path, text, sha=BLOB):
    return {"type": "file", "path": path, "encoding": "base64", "sha": sha,
            "content": base64.b64encode(text.encode()).decode()}


class GitHub:
    def __init__(self, path=PATH, data=None):
        self.repo = f"repos/{REPO}"
        file_body = yaml.safe_dump(entry_points(expires=date(2026, 4, 1)) if data is None else data)
        self.responses = {
            "": {"default_branch": "other", "visibility": "internal"},
            "git/ref/heads/main": {"ref": "refs/heads/main", "object": {"sha": HEAD, "type": "commit"}},
            f"contents/{path}?ref={HEAD}": contents(path, file_body),
        }
        self.calls = []

    def api(self, endpoint, *args):
        key = endpoint.removeprefix(self.repo).lstrip("/")
        self.calls.append(key)
        if key not in self.responses:
            raise GhError("gh: Not Found (HTTP 404)")
        return self.responses[key]


class RegisterValidation(unittest.TestCase):
    def test_schemas_accept_valid_private_proposals(self):
        self.assertEqual(validate("entry-points", yaml.safe_dump(entry_points())), entry_points())
        self.assertEqual(validate("network-paths", yaml.safe_dump(network_paths())), network_paths())

    def test_duplicate_keys_and_ids_are_incomplete(self):
        with self.assertRaisesRegex(RegisterError, "duplicate keys"):
            validate("entry-points", "version: 1\nversion: 1\n")
        record = entry_points()
        record["scopes"][0]["entries"] *= 2
        with self.assertRaisesRegex(RegisterError, "duplicate ID"):
            validate("entry-points", yaml.safe_dump(record))

    def test_scope_and_path_fields(self):
        for data, reason in [(network_paths(source={"cidr": "192.0.2.1/24"}), "invalid network CIDR"),
                             (network_paths(ports={"from": 443, "to": 80}), "reversed port range"),
                             (network_paths(environment="stage"), "schema violation"),
                             (network_paths(protocol="all"), "schema violation")]:
            with self.subTest(reason=reason), self.assertRaisesRegex(RegisterError, reason):
                validate("network-paths", yaml.safe_dump(data))
        with self.assertRaisesRegex(RegisterError, "violates|violation at"):
            validate("entry-points", yaml.safe_dump(entry_points(expires="2026-02-31")))
        record = entry_points()
        record["scopes"][0]["resource-types"] = ["load-balancer"]
        with self.assertRaisesRegex(RegisterError, "outside the declared scope"):
            validate("entry-points", yaml.safe_dump(record))

    def test_gateway_dns_uses_hostnames_and_an_explicit_default_endpoint_choice(self):
        for dns in ({"custom-hostnames": ["https://api.example.com/v1"], "allow-default-endpoint": True},
                    {"custom-hostnames": ["*"], "allow-default-endpoint": True},
                    {"custom-hostnames": [], "allow-default-endpoint": False},
                    {"custom-hostnames": ["api.example.com"]}):
            with self.subTest(dns=dns), self.assertRaisesRegex(RegisterError, "schema violation"):
                validate("entry-points", yaml.safe_dump(entry_points(dns=dns)))
        for dns in ({"custom-hostnames": [], "allow-default-endpoint": True},
                    {"custom-hostnames": ["api.example.com"], "allow-default-endpoint": False}):
            record = entry_points(dns=dns)
            self.assertEqual(validate("entry-points", yaml.safe_dump(record)), record)

    def test_entry_points_accept_explicit_expiring_protection_exceptions_and_writer_assignments(self):
        role = f"arn:aws:iam::{'1' * 12}:role/example-writer"
        writer = {"route": "metrics", "role": role, "tenant": "example-tenant"}
        exception = {"reason": "Temporary integration test endpoint", "expires": "2026-04-04"}
        record = entry_points(**{"dos-exception": exception, "telemetry-writers": [writer]})
        self.assertEqual(validate("entry-points", yaml.safe_dump(record)), record)
        record["scopes"][0]["entries"][0]["telemetry-writers"].append({**writer, "tenant": "other-tenant"})
        with self.assertRaisesRegex(RegisterError, "duplicate writer assignments"):
            validate("entry-points", yaml.safe_dump(record))

    def test_duplicate_scopes_and_equivalent_named_path_selectors_are_rejected(self):
        record = network_paths()
        scope, = record["scopes"]
        record["scopes"].append({**scope, "entries": []})
        with self.assertRaisesRegex(RegisterError, "duplicate environment, account and region scope"):
            validate("network-paths", yaml.safe_dump(record))
        record["scopes"].pop()
        entry, = scope["entries"]
        scope["entries"].append({**entry, "id": "another-path", "destination": {"account": "regional", **entry["destination"]}})
        with self.assertRaisesRegex(RegisterError, "duplicate resource or path selectors"):
            validate("network-paths", yaml.safe_dump(record))

    def test_shipped_environments_set_the_register_directory(self):
        for name in ("integration", "stage"):
            self.assertEqual(environment.load(name)["records"]["registers"], "compliance/registers")

    def test_cluster_activity_requires_exact_selectors_and_a_nonempty_interval(self):
        record = cluster_activity()
        self.assertEqual(validate("cluster-activity", yaml.safe_dump(record)), record)
        for fields in ({"actor": "kubernetes:system:serviceaccount:*"},
                       {"kind": "operator-write"}, {"expires": "2026-04-01T00:00:00Z"}):
            with self.subTest(fields=fields), self.assertRaises(RegisterError):
                validate("cluster-activity", yaml.safe_dump(cluster_activity(**fields)))

    def test_cluster_activity_keeps_approval_windows_for_backfills(self):
        data = cluster_activity()
        gh = GitHub(path="compliance/registers/cluster-activity.yaml", data=data)
        result = RegisterReader(gh, RECORDS).read("cluster-activity", environment="integration", today=date(2026, 5, 1))
        entry, = result["entries"]
        self.assertEqual(entry["cluster"], "fixture-cluster")
        self.assertEqual(entry["expires"], "2026-04-03T00:00:00Z")

    def test_rotation_record_binds_an_external_credential_to_its_version_and_deadline(self):
        receipt = {"version-id": "a" * 36, "rotated-at": "2026-02-01T00:00:00Z",
                   "next-rotation": "2027-02-01T00:00:00Z", "issuer-reference": "https://issuer.example.com/records/123"}
        entry = {"id": "external-secret", "name": "external-secret", "method": "external",
                 "source-reference": REFERENCE, "rotation-record": receipt}
        record = {"version": 1, "scopes": [{**SCOPE, "entries": [entry]}]}
        self.assertEqual(validate("secret-rotation", yaml.safe_dump(record)), record)
        entry["method"] = "configuration"
        with self.assertRaisesRegex(RegisterError, "schema violation"):
            validate("secret-rotation", yaml.safe_dump(record))
        entry["method"] = "external"
        receipt["next-rotation"] = receipt["rotated-at"]
        with self.assertRaisesRegex(RegisterError, "deadline must follow"):
            validate("secret-rotation", yaml.safe_dump(record))


class BaselineProvenance(unittest.TestCase):
    def setUp(self):
        self.gh = GitHub()

    def read(self, today=date(2026, 3, 10)):
        return RegisterReader(self.gh, RECORDS).read("entry-points", environment="integration", today=today)

    def test_environment_scope_must_be_declared(self):
        with self.assertRaisesRegex(RegisterError, "does not declare scope"):
            RegisterReader(self.gh, RECORDS).read("entry-points", environment="stage")

    def test_scoped_network_paths_inherit_the_scope_and_keep_explicit_cross_account_selectors(self):
        record = network_paths(source={"type": "vpc", "name": "fixture-vpc", "account": "management-mc01"})
        record["scopes"].append({**SCOPE, "environment": "stage", "entries": []})
        gh = GitHub("compliance/registers/network-paths.yaml", record)
        reader = RegisterReader(gh, RECORDS)
        result = reader.read("network-paths", environment="integration")
        entry, = result["entries"]
        self.assertEqual({key: entry[key] for key in SCOPE}, SCOPE)
        self.assertEqual(entry["source"]["account"], "management-mc01")
        self.assertEqual(entry["destination"]["account"], "regional")
        self.assertEqual(result["scope"], [SCOPE])
        self.assertEqual(reader.read("network-paths", environment="stage")["entries"], [])

    def test_pins_the_file_and_expires_entries_at_utc_boundary(self):
        result = self.read()
        self.assertEqual(result["entries"][0]["id"], "platform-api")
        self.assertEqual(result["entries"][0]["environment"], "integration")
        self.assertEqual(result["entries"][0]["resource"], {"type": "apigateway-rest", "name": "fixture-api",
                                                          "account": "regional", "region": "us-east-1"})
        self.assertEqual(result["entries"][0]["dns"]["custom-hostnames"], ["api.example.com"])
        self.assertEqual(result["provenance"], {"repository": REPO, "branch": "main", "path": PATH,
                                               "revision": HEAD, "blob": BLOB})
        self.assertEqual(self.gh.calls, ["", "git/ref/heads/main", f"contents/{PATH}?ref={HEAD}"])
        expired = self.read(date(2026, 4, 1))
        self.assertEqual(expired["entries"], [])
        self.assertEqual(expired["expired_ids"], ["platform-api"])
    def test_missing_pinned_file_is_incomplete(self):
        del self.gh.responses[f"contents/{PATH}?ref={HEAD}"]
        with self.assertRaisesRegex(RegisterError, "could not read entry-points.yaml at the pinned revision"):
            self.read()

    def test_reads_large_register_from_the_pinned_files_blob(self):
        path = f"contents/{PATH}?ref={HEAD}"
        old = self.gh.responses[path]
        self.gh.responses[path] = {**old, "encoding": "none", "content": ""}
        self.gh.responses[f"git/blobs/{BLOB}"] = {"sha": BLOB, "encoding": "base64", "content": old["content"]}

        result = self.read()

        self.assertEqual(result["entries"][0]["id"], "platform-api")
        self.assertEqual(result["provenance"]["blob"], BLOB)
        self.assertEqual(self.gh.calls[-2:], [path, f"git/blobs/{BLOB}"])

    def test_public_repository_is_incomplete(self):
        self.gh.responses[""]["visibility"] = "public"
        with self.assertRaisesRegex(RegisterError, "must be non-public"):
            self.read()

    def test_pins_a_configured_branch_with_slashes(self):
        self.gh.responses["git/ref/heads/review%2Fregisters"] = {
            "ref": "refs/heads/review/registers", "object": {"sha": HEAD, "type": "commit"},
        }
        source = {**RECORDS, "branch": "review/registers"}
        baseline = RegisterReader(self.gh, source).read("entry-points", environment="integration")
        self.assertEqual(baseline["provenance"]["branch"], "review/registers")
        self.assertEqual(baseline["provenance"]["revision"], HEAD)


if __name__ == "__main__":
    unittest.main()
