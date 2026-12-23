import base64
import io
import json
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from datetime import date
from pathlib import Path
from unittest.mock import patch
from urllib.parse import quote

import yaml
from jsonschema import Draft202012Validator

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from collectors.github.registers import (
    SCHEMA_DIR, SCOPED_REGISTERS, RegisterError, read_register, read_registers, validate_register,
)
from collectors.github.commits import GhError
from tests.fakes import FakeGh, set_env
from tool import registers


RECORDS = {"repository": "sample/baselines", "registers": "compliance/registers"}
REPO = f"repos/{RECORDS['repository']}"
HEAD, BLOB = [letter * 40 for letter in "ab"]


def scoped(*entries, **scope):
    return {"version": 1, "scopes": [{"environment": "integration", "entries": list(entries), **scope}]}


def exception(**fields):
    return {"id": "example", "kind": "egress", "subject": "sg-example", "reason": "Sample exception",
            "ticket": "example-ticket", "expires": "2026-07-14", **fields}


def history_key(path):
    return f"{REPO}/commits?sha={HEAD}&path={quote(path, safe='')}&per_page=100"


def contents(path, record, sha=BLOB):
    return {"type": "file", "path": path, "encoding": "base64", "sha": sha,
            "content": base64.b64encode(yaml.safe_dump(record).encode()).decode()}


def register_github(path, record):
    return FakeGh({
        REPO: {"default_branch": "other", "visibility": "internal"},
        f"{REPO}/git/ref/heads/main": {"ref": "refs/heads/main", "object": {"sha": HEAD, "type": "commit"}},
        f"{REPO}/contents/{path}?ref={HEAD}": contents(path, record),
    })


def with_history(path, *snapshots):
    gh = register_github(path, snapshots[0][2])
    history = [{"sha": sha, "commit": {"committer": {"date": f"{day}T00:00:00Z"}}}
               for sha, day, _ in snapshots]
    gh.responses[history_key(path)] = history
    for sha, _, snapshot in snapshots[1:]:
        gh.responses[f"{REPO}/contents/{path}?ref={sha}"] = contents(path, snapshot, sha=sha)
    return gh


class ScopedValidation(unittest.TestCase):
    def test_cli_validates_the_scoped_register_by_default(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "entry-points.yaml"
            path.write_text(yaml.safe_dump(scoped()))
            for options in ([], ["--scoped"]):
                with self.subTest(options=options), patch.object(sys, "argv", ["registers", "validate", *options, str(path)]), \
                        redirect_stdout(io.StringIO()) as output:
                    self.assertEqual(registers.main(), 0)
                    self.assertEqual(json.loads(output.getvalue())["status"], "valid")

    def test_every_register_accepts_an_empty_environment_scope(self):
        for name in SCOPED_REGISTERS:
            with self.subTest(name=name):
                Draft202012Validator.check_schema(json.loads((SCHEMA_DIR / f"{name}.json").read_text()))
                self.assertEqual(validate_register(name, yaml.safe_dump(scoped())), scoped())

    def test_cloud_automation_selects_an_exact_normalized_actor_and_event(self):
        entry = {"id": "automation", "actor": "iam:role/example-deployer", "class": "deployment", "status": "proposed",
                 "source-reference": "https://example.test/workflow",
                 "allowed-sensitive-events": ["ec2.amazonaws.com:DeleteFlowLogs"]}
        document = scoped(entry, account="example")
        self.assertEqual(validate_register("cloud-automation", yaml.safe_dump(document)), document)
        for field, value in (("actor", "iam:role/*"), ("source-reference", "unknown"), ("status", "unreviewed"),
                             ("allowed-sensitive-events", ["ec2.amazonaws.com:*"])):
            with self.subTest(field=field), self.assertRaisesRegex(RegisterError, "schema violation"):
                validate_register("cloud-automation", yaml.safe_dump(scoped({**entry, field: value})))

    def test_log_reader_requires_an_exact_principal_and_log_group(self):
        entry = {"id": "collector", "kind": "log-reader", "principal": "iam:role/example-reader",
                 "log-groups": ["/example/audit"]}
        document = scoped(entry, account="example", region="us-west-2")
        self.assertEqual(validate_register("privileged-access", yaml.safe_dump(document)), document)
        for field, value in (("principal", "iam:role/*"), ("log-groups", ["/example/*"])):
            with self.subTest(field=field), self.assertRaisesRegex(RegisterError, "schema violation"):
                validate_register("privileged-access", yaml.safe_dump(scoped({**entry, field: value})))

    def test_recovery_objective_requires_an_explicit_review_status(self):
        entry = {"id": "store", "kind": "dynamodb", "store": "example-table", "rpo-minutes": 5,
                 "min-retention-days": 35, "source-reference": "https://example.test/recovery", "status": "proposed"}
        document = scoped(entry, account="example")
        self.assertEqual(validate_register("recovery-objectives", yaml.safe_dump(document)), document)
        for field, value in (("status", "pending"), ("min-retention-days", 0), ("store", "example*")):
            with self.subTest(field=field), self.assertRaisesRegex(RegisterError, "schema violation"):
                validate_register("recovery-objectives", yaml.safe_dump(scoped({**entry, field: value})))

    def test_network_zone_and_flow_entries_keep_their_fields_apart(self):
        zone = {"id": "zone-slot", "kind": "zone", "zone": "slot", "select": "subnet-tag",
                "tag": "example.test/slot", "instanced": "tag-value", "expect-instances": 60,
                "expect-members": 3, "source-reference": "https://example.test/slots.tf"}
        flow = {"id": "flow-slot", "kind": "flow", "from": "slot", "to": "slot",
                "instances": "different", "expect": "deny", "enforced-by": "network-acl"}
        document = scoped(zone, flow, account="example")
        self.assertEqual(validate_register("network-zones", yaml.safe_dump(document)), document)
        for entry, field, value in [(zone, "select", "cidr-list"), (zone, "expect-members", 0),
                                    (zone, "expect", "deny"), (zone, "source-reference", "slots.tf"),
                                    (flow, "enforced-by", "wishful-thinking"), (flow, "instances", "many"),
                                    (flow, "tag", "example.test/slot")]:
            with self.subTest(field=field), self.assertRaisesRegex(RegisterError, "schema violation"):
                validate_register("network-zones", yaml.safe_dump(scoped({**entry, field: value})))
        for missing in ("zone", "tag", "expect-instances"):
            with self.subTest(missing=missing), self.assertRaisesRegex(RegisterError, "schema violation"):
                validate_register("network-zones", yaml.safe_dump(scoped({k: v for k, v in zone.items()
                                                                          if k != missing})))

    def test_a_range_zone_declares_cidrs_instead_of_a_tag_selector(self):
        ranges = {"id": "zone-regional", "kind": "zone", "zone": "regional", "select": "cidr",
                  "cidrs": ["10.9.0.0/16"]}
        document = scoped(ranges, account="example")
        self.assertEqual(validate_register("network-zones", yaml.safe_dump(document)), document)
        # A range zone is not reconciled, so the discovery fields must not appear on it.
        for field, value in (("tag", "example.test/slot"), ("instanced", "tag-value"),
                             ("expect-instances", 60), ("expect-members", 3),
                             ("cidrs", ["10.9.0.0"]), ("cidrs", [])):
            with self.subTest(field=field), self.assertRaisesRegex(RegisterError, "schema violation"):
                validate_register("network-zones", yaml.safe_dump(scoped({**ranges, field: value})))
        with self.assertRaisesRegex(RegisterError, "schema violation"):
            validate_register("network-zones", yaml.safe_dump(scoped({k: v for k, v in ranges.items()
                                                                      if k != "cidrs"})))

    def test_each_flow_names_a_control_that_a_check_owns(self):
        flow = {"id": "flow-rc", "kind": "flow", "from": "slot", "to": "regional",
                "instances": "any", "expect": "deny", "enforced-by": "no-route"}
        for control in ("network-acl", "security-group", "no-route", "workload-policy"):
            document = scoped({**flow, "enforced-by": control}, account="example")
            with self.subTest(control=control):
                self.assertEqual(validate_register("network-zones", yaml.safe_dump(document)), document)
        with self.assertRaisesRegex(RegisterError, "schema violation"):
            validate_register("network-zones", yaml.safe_dump(scoped({**flow, "enforced-by": "hope"})))

    def test_wave_one_exception_kinds_retain_expiration_validation(self):
        for kind in ("workload-redundancy", "leftover", "running-image", "node-image"):
            record = scoped({**exception(starts="2026-01-15"), "kind": kind})
            with self.subTest(kind=kind):
                self.assertEqual(validate_register("exceptions", yaml.safe_dump(record)), record)
                del record["scopes"][0]["entries"][0]["expires"]
                with self.assertRaisesRegex(RegisterError, "schema violation"):
                    validate_register("exceptions", yaml.safe_dump(record))

    def test_local_exception_dates_are_bounded_and_expires_is_required(self):
        start = "2026-01-15"
        limit = scoped(exception(starts=start))
        self.assertEqual(validate_register("exceptions", yaml.safe_dump(limit)), limit)
        for entry, message in [(exception(), "explicit starts"),
                               (exception(starts=start, expires="2026-07-15"), "exceeds 180 days"),
                               (exception(starts=start, expires=start), "empty approval window"),
                               (exception(starts=start, expires="2026-02-31"), "schema violation")]:
            with self.subTest(message=message), self.assertRaisesRegex(RegisterError, message):
                validate_register("exceptions", yaml.safe_dump(scoped(entry)))

    def test_duplicate_scopes_and_ids_are_rejected(self):
        with self.assertRaisesRegex(RegisterError, "duplicate keys"):
            validate_register("exceptions", "version: 1\nversion: 1\nscopes: []\n")
        doc = scoped(exception(starts="2026-01-15"))
        doc["scopes"] += [doc["scopes"][0].copy()]
        with self.assertRaisesRegex(RegisterError, "duplicate environment"):
            validate_register("exceptions", yaml.safe_dump(doc))
        doc["scopes"][1]["account"] = "central"
        with self.assertRaisesRegex(RegisterError, "duplicate ID"):
            validate_register("exceptions", yaml.safe_dump(doc))

    def test_entry_points_require_exactly_one_match_selector_and_writer_role_arns(self):
        entry = {"id": "fixture", "match": {"type": "apigateway-rest", "name": "fixture-*"},
                 "authentication": "aws-iam", "rate-limit": "required", "waf": "required",
                 "tls-policy": "TLS_1_2", "default-endpoint": "forbidden"}
        role = f"arn:aws:iam::{'7' * 12}:role/writer"
        entry["telemetry-writers"] = {"/api/receive": [role]}
        self.assertEqual(validate_register("entry-points", yaml.safe_dump(scoped(entry))), scoped(entry))
        entry["match"]["tags"] = {"example": "label"}
        with self.assertRaisesRegex(RegisterError, "schema violation"):
            validate_register("entry-points", yaml.safe_dump(scoped(entry)))
        del entry["match"]["name"]
        entry["telemetry-writers"]["/api/receive"] = [role + "*"]
        with self.assertRaisesRegex(RegisterError, "schema violation"):
            validate_register("entry-points", yaml.safe_dump(scoped(entry)))


    def test_external_rotation_records_must_cite_their_evidence(self):
        entry = {"id": "external-example", "method": "external", "name": "example",
                 "rotated-at": "2026-01-01T00:00:00Z", "next-due": "2027-01-01T00:00:00Z",
                 "version-id": "a" * 36, "reference": "example-ticket"}
        self.assertEqual(validate_register("secret-rotation", yaml.safe_dump(scoped(entry))), scoped(entry))
        for reference in (None, " "):
            invalid = {key: value for key, value in entry.items() if key != "reference"}
            if reference is not None:
                invalid["reference"] = reference
            with self.subTest(reference=reference), self.assertRaisesRegex(RegisterError, "schema violation"):
                validate_register("secret-rotation", yaml.safe_dump(scoped(invalid)))


class ScopedRead(unittest.TestCase):
    def setUp(self):
        self.enterContext(set_env(RSC_RECORDS_LOCAL=None, RSC_DATE=None))

    def test_scope_and_expiry_filtering(self):
        path = "compliance/registers/exceptions.yaml"
        data = scoped(exception(starts="2026-01-15"), account="regional", region="us-east-1")
        data["scopes"] += [{"environment": "integration", "entries": [exception(id="shared", starts="2026-02-02")]}]
        gh = with_history(path, (HEAD, "2026-01-15", data))

        def read(account, region, today):
            return read_register(gh, RECORDS, "exceptions", environment="integration", account=account,
                                 region=region, today=date.fromisoformat(today))["entries"]

        exact, shared = read("regional", "us-east-1", "2026-03-01")
        self.assertEqual((exact["id"], exact["account"], exact["region"]), ("example", "regional", "us-east-1"))
        self.assertEqual((shared["id"], shared["account"], shared["region"]), ("shared", None, None))
        self.assertEqual(read("central", "us-east-1", "2026-03-01"), [shared])
        self.assertEqual(read("regional", "us-west-2", "2026-03-01"), [shared])
        self.assertEqual(read("regional", "us-east-1", "2026-02-01"), [exact])
        self.assertEqual(read("regional", "us-east-1", "2026-07-14"), [])

    def test_uses_the_files_commit_date_and_pins_multiple_registers_once(self):
        path = "compliance/registers/exceptions.yaml"
        key = history_key(path)
        gh = with_history(path, (HEAD, "2026-01-15", scoped(exception())))
        other = "compliance/registers/privileged-access.yaml"
        gh.responses[f"{REPO}/contents/{other}?ref={HEAD}"] = contents(other, scoped())
        registers = read_registers(gh, RECORDS, ("exceptions", "privileged-access"), environment="integration",
                                   today=date(2026, 1, 15))
        self.assertEqual([entry["id"] for entry in registers["exceptions"]["entries"]], ["example"])
        self.assertEqual(registers["privileged-access"]["entries"], [])
        self.assertEqual(registers["privileged-access"]["provenance"]["revision"], HEAD)
        self.assertEqual([row[0] for row in gh.calls], [REPO, f"{REPO}/git/ref/heads/main",
                         f"{REPO}/contents/{path}?ref={HEAD}", key, f"{REPO}/contents/{other}?ref={HEAD}"])
        earlier = read_register(gh, RECORDS, "exceptions", environment="integration", today=date(2026, 1, 14))
        self.assertEqual(earlier["entries"], [])
        gh.responses[key][0]["commit"]["committer"]["date"] = "2026-01-14T00:00:00Z"
        with self.assertRaisesRegex(RegisterError, "exceeds 180 days"):
            read_register(gh, RECORDS, "exceptions", environment="integration", today=date(2026, 1, 15))

    def test_backdated_start_is_clamped_to_the_first_commit_containing_the_id(self):
        path = "compliance/registers/exceptions.yaml"
        gh = with_history(path, (HEAD, "2026-06-02", scoped(exception(starts="2026-06-01"))))
        earlier = read_register(gh, RECORDS, "exceptions", environment="integration", today=date(2026, 6, 1))
        current = read_register(gh, RECORDS, "exceptions", environment="integration", today=date(2026, 6, 2))
        self.assertEqual(earlier["entries"], [])
        self.assertEqual([entry["starts"] for entry in current["entries"]], ["2026-06-02"])

    def test_editing_a_different_entry_does_not_move_the_first_entrys_start(self):
        path = "compliance/registers/exceptions.yaml"
        first, second = exception(), exception(id="other")
        gh = with_history(path, (HEAD, "2026-06-05", scoped(first, {**second, "reason": "Edited"})),
                          ("c" * 40, "2026-06-03", scoped(first, second)),
                          ("d" * 40, "2026-06-01", scoped(first)))
        earlier = read_register(gh, RECORDS, "exceptions", environment="integration", today=date(2026, 6, 2))
        later = read_register(gh, RECORDS, "exceptions", environment="integration", today=date(2026, 6, 4))
        self.assertEqual([(entry["id"], entry["starts"]) for entry in earlier["entries"]],
                         [("example", "2026-06-01")])
        self.assertEqual([(entry["id"], entry["starts"]) for entry in later["entries"]],
                         [("example", "2026-06-01"), ("other", "2026-06-03")])

    def test_undated_non_exception_approval_is_also_bounded_by_its_first_commit(self):
        path = "compliance/registers/privileged-access.yaml"
        entry = {"id": "admin", "kind": "cluster-admin", "cluster": "test-eks", "principal": "test-role"}
        gh = with_history(path, (HEAD, "2026-06-02", scoped(entry)))
        before = read_register(gh, RECORDS, "privileged-access", environment="integration", today=date(2026, 6, 1))
        self.assertEqual(before["entries"], [])

    def test_unreadable_or_undeclared_environment_fails_collection(self):
        name = "privileged-access"
        gh = register_github(f"compliance/registers/{name}.yaml", scoped())
        with self.assertRaisesRegex(RegisterError, "does not declare scope"):
            read_register(gh, RECORDS, name, environment="stage")
        gh.responses[f"{REPO}/contents/compliance/registers/exceptions.yaml?ref={HEAD}"] = GhError("HTTP 404")
        with self.assertRaisesRegex(RegisterError, "could not read exceptions"):
            read_register(gh, RECORDS, "exceptions", environment="integration")

    def test_reads_large_register_from_the_pinned_files_blob(self):
        path = "compliance/registers/privileged-access.yaml"
        gh = register_github(path, scoped())
        key = f"{REPO}/contents/{path}?ref={HEAD}"
        file = gh.responses[key]
        gh.responses[f"{REPO}/git/blobs/{BLOB}"] = {key: file[key] for key in ("content", "encoding", "sha")}
        gh.responses[key] = {**file, "content": "", "encoding": "none"}
        result = read_register(gh, RECORDS, "privileged-access", environment="integration")
        self.assertEqual(result["provenance"]["blob"], BLOB)
        self.assertEqual(gh.calls[-1][0], f"{REPO}/git/blobs/{BLOB}")

    def test_requires_a_private_register_repository(self):
        gh = FakeGh({REPO: {"visibility": "public"}})
        with self.assertRaisesRegex(RegisterError, "must be non-public"):
            read_register(gh, RECORDS, "privileged-access", environment="integration")

    def test_pins_a_configured_branch_with_slashes(self):
        gh = register_github("compliance/registers/privileged-access.yaml", scoped())
        branch = "review/registers"
        gh.responses[f"{REPO}/git/ref/heads/review%2Fregisters"] = {
            "ref": f"refs/heads/{branch}", "object": {"sha": HEAD, "type": "commit"},
        }
        result = read_register(gh, {**RECORDS, "branch": branch}, "privileged-access", environment="integration")
        self.assertEqual(result["provenance"]["branch"], branch)
        self.assertEqual(result["provenance"]["revision"], HEAD)


class LocalRead(unittest.TestCase):
    def test_explicit_global_scope_is_normalized_and_matches_each_region_of_only_its_account(self):
        gh = FakeGh({})
        record = scoped(exception(starts="2026-01-15"), account="sample", region="global")
        record["scopes"].append({"environment": "integration", "account": "sample", "region": "us-west-2",
                                 "entries": [exception(id="west", starts="2026-01-15")]})
        with tempfile.TemporaryDirectory() as directory, set_env(RSC_RECORDS_LOCAL=directory):
            (Path(directory) / "exceptions.yaml").write_text(yaml.safe_dump(record))

            def read(account, region):
                result = read_register(gh, None, "exceptions", environment="integration", account=account,
                                       region=region, today=date(2026, 3, 1))
                return [(entry["id"], entry["region"]) for entry in result["entries"]]

            self.assertEqual(read("sample", "us-east-1"), [("example", None)])
            self.assertEqual(read("sample", "us-west-2"), [("example", None), ("west", "us-west-2")])
            self.assertEqual(read("sample", "global"), [("example", None)])
            self.assertEqual(read("sample", None), [("example", None), ("west", "us-west-2")])
            self.assertEqual(read("other", "us-west-2"), [])
        self.assertEqual(gh.calls, [])

    def test_local_register_expands_scope_at_the_event_day_and_omits_absolute_paths(self):
        gh = FakeGh({})
        with tempfile.TemporaryDirectory() as directory, set_env(RSC_RECORDS_LOCAL=directory, RSC_DATE="2026-02-01"):
            file = Path(directory) / "exceptions.yaml"
            file.write_text(yaml.safe_dump(scoped(exception(starts="2026-02-01"))))
            result = read_register(gh, None, "exceptions", environment="integration")
            self.assertEqual([entry["id"] for entry in result["entries"]], ["example"])
            self.assertEqual(result["provenance"], {"local": True, "file": "exceptions.yaml"})
            with set_env(RSC_DATE="2026-07-14"):
                self.assertEqual(read_register(gh, None, "exceptions", environment="integration")["entries"], [])
        self.assertEqual(gh.calls, [])

    def test_missing_local_file_raises_with_no_path_or_remote_fallback(self):
        gh = FakeGh({})
        with tempfile.TemporaryDirectory() as directory, set_env(RSC_RECORDS_LOCAL=directory):
            with self.assertRaisesRegex(RegisterError, "could not read local exceptions.yaml") as error:
                read_register(gh, RECORDS, "exceptions", environment="integration")
            self.assertNotIn(directory, str(error.exception))
        self.assertEqual(gh.calls, [])
