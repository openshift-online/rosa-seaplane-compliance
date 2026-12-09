import base64
import json
import unittest
from importlib.machinery import SourceFileLoader
from importlib.util import module_from_spec, spec_from_loader
from pathlib import Path

COLLECT = Path(__file__).with_name("collect")
spec = spec_from_loader("resilience_collect", SourceFileLoader("resilience_collect", str(COLLECT)))
collector = module_from_spec(spec)
spec.loader.exec_module(collector)

from collectors.aws.client import AwsError  # noqa: E402

REGION = "us-east-1"
PATH = f"deploy/integration/{REGION}/pipeline-regional-cluster-inputs/terraform.json"
SOURCE = {"repository": "example/platform", "revision": "a" * 40, "branch": "main"}
ZOA_TABLES = [f"example-zoa-{suffix}" for suffix in collector.ZOA_SUFFIXES]
AUTHZ_TABLES = {category: f"example-{category}" for category in ("customers", "policies", "enrollments")}


class FakeGh:
    def __init__(self):
        self.input = {"environment": "integration", "regional_id": "example", "zoa_dynamodb_deletion_protection": True,
                      "authz_tables": AUTHZ_TABLES, "authz_dynamodb_deletion_protection": False}

    def api(self, endpoint):
        assert endpoint == f"repos/example/platform/contents/{PATH}?ref={SOURCE['revision']}", endpoint
        return {"type": "file", "path": PATH, "encoding": "base64",
                "content": base64.b64encode(json.dumps(self.input).encode()).decode()}


class FakeAws:
    def __init__(self):
        self.tables = [*ZOA_TABLES, *AUTHZ_TABLES.values()]
        self.unreadable = None
        self.calls = []

    def call(self, service, op, region_flag, region_name, *args, region):
        assert service == "dynamodb" and region_flag == "--region" and region_name == region == REGION
        if op == "list-tables":
            return {"TableNames": self.tables}
        table_flag, name = args
        assert table_flag == "--table-name"
        self.calls.append((op, name))
        if op == "describe-table":
            return {"Table": {"TableName": name, "DeletionProtectionEnabled": name in ZOA_TABLES}}
        assert op == "describe-continuous-backups"
        if name == self.unreadable:
            raise AwsError("denied")
        return {"ContinuousBackupsDescription": {"PointInTimeRecoveryDescription": {
            "PointInTimeRecoveryStatus": "ENABLED" if name in ZOA_TABLES else "DISABLED",
        }}}


class DynamoResilience(unittest.TestCase):
    def setUp(self):
        self.aws = FakeAws()
        self.gh = FakeGh()

    def observe(self):
        return collector.observe_region(self.aws, self.gh, SOURCE, "integration", REGION)

    def test_requirements_come_from_pinned_inputs(self):
        result = self.observe()
        self.assertEqual(result["source"], {**SOURCE, "path": PATH})
        self.assertEqual(result["problems"], [])
        self.assertEqual(result["tables_listed"], 7)
        tables = {table["name"]: table for table in result["tables"]}
        for name in ZOA_TABLES:
            self.assertTrue(tables[name]["require_pitr"])
            self.assertTrue(tables[name]["require_deletion_protection"])
        for name in AUTHZ_TABLES.values():
            self.assertFalse(tables[name]["require_pitr"])
            self.assertFalse(tables[name]["require_deletion_protection"])

    def test_missing_table_and_unreadable_backup_are_distinct(self):
        self.aws.tables.remove(ZOA_TABLES[0])
        self.aws.unreadable = ZOA_TABLES[1]
        tables = {table["name"]: table for table in self.observe()["tables"]}
        self.assertFalse(tables[ZOA_TABLES[0]]["exists"])
        self.assertTrue(tables[ZOA_TABLES[1]]["exists"])
        self.assertIsNone(tables[ZOA_TABLES[1]]["pitr"])
        self.assertTrue(tables[ZOA_TABLES[1]]["deletion_protection"])

    def test_invalid_source_does_not_invent_protection_requirements(self):
        self.gh.input["environment"] = "stage"
        result = self.observe()
        self.assertEqual(result["tables_listed"], 7)
        self.assertEqual(result["tables"], [])
        self.assertIsNone(result["source"])
        self.assertEqual(len(result["problems"]), 1)
