import os
import runpy
import unittest
from pathlib import Path
from unittest.mock import patch

CHECK = Path(__file__).resolve().parent
ACCOUNT_ID = "1" * 12
HOME = "us-east-1"
OUTSIDE = "us-west-2"
DISABLED = "ap-south-2"
CONFIG = {
    "regions": [HOME],
    "accounts": [{"name": "example", "log_query_groups": {HOME: ["/aws/eks/example-cluster/cluster"]}}],
    "deployment": {"pipelines": [{"account": "example", "name": "example-pipeline"}]},
}


class FakeAws:
    def __init__(self):
        self.calls = []
        self.responses = {
            ("sts", "get-caller-identity", HOME): {"Account": ACCOUNT_ID},
            ("ec2", "describe-regions", HOME): {
                "Regions": [
                    {"RegionName": HOME, "OptInStatus": "opt-in-not-required"},
                    {"RegionName": DISABLED, "OptInStatus": "not-opted-in"},
                    {"RegionName": OUTSIDE, "OptInStatus": "opt-in-not-required"},
                ],
            },
            ("eks", "list-clusters", HOME): {"clusters": ["example-cluster"]},
            ("eks", "list-clusters", OUTSIDE): {"clusters": []},
            ("codepipeline", "list-pipelines", HOME): {"pipelines": [{"name": "example-pipeline"}]},
            ("codepipeline", "list-pipelines", OUTSIDE): {"pipelines": []},
        }

    def call(self, service, op, *args, region):
        assert args[-2:] == ("--region", region)
        self.calls.append((service, op, region))
        result = self.responses[(service, op, region)]
        if isinstance(result, Exception):
            raise result
        return result


class BoundaryCollector(unittest.TestCase):
    def collect(self, aws):
        collector = runpy.run_path(str(CHECK / "collect"))["collect"]
        support = collector.__globals__
        with (
            patch.dict(os.environ, {"AWS_PROFILE": "rsc-example-ro", "RSC_CHECK": "boundary-scope-complete"}),
            patch.dict(support, {"Aws": lambda _: aws}),
            patch.object(support["environment"], "load", return_value=CONFIG),
            patch.object(support["aws_access"], "resolve_accounts", return_value={"example": ACCOUNT_ID}),
            patch.object(support["aws_access"], "snapshot_file", return_value=Path("unused.json")),
        ):
            return collector("example")

    def test_scans_all_enabled_regions_without_treating_default_availability_as_a_deployment(self):
        aws = FakeAws()
        result = self.collect(aws)
        self.assertIs(result["account_matches_snapshot"], True)
        self.assertEqual(result["declared_pipelines"], ["example-pipeline"])
        self.assertEqual(len(result["region_status"]), 3)
        self.assertEqual([row["name"] for row in result["regions"]], [HOME, OUTSIDE])
        self.assertTrue(all(region != DISABLED for _, _, region in aws.calls))
        self.assertEqual(result["regions"][0]["declared_clusters"], ["example-cluster"])
        self.assertEqual(result["regions"][1]["declared_clusters"], [])

    def test_account_mismatch_skips_inventory_reads(self):
        aws = FakeAws()
        aws.responses[("sts", "get-caller-identity", HOME)] = {"Account": "2" * 12}
        result = self.collect(aws)
        self.assertIs(result["account_matches_snapshot"], False)
        self.assertEqual(result["regions"], [])
        self.assertEqual(aws.calls, [("sts", "get-caller-identity", HOME)])
        self.assertNotIn(ACCOUNT_ID, str(result))

    def test_region_failure_preserves_declared_region_inventories(self):
        aws = FakeAws()
        aws.responses[("ec2", "describe-regions", HOME)] = OSError("unavailable")
        result = self.collect(aws)
        self.assertIsNone(result["region_status"])
        self.assertEqual(result["regions"][0]["clusters"], ["example-cluster"])
        self.assertEqual(len(result["regions"]), 1)
        self.assertEqual(result["problems"], ["AWS region availability could not be read completely"])

    def test_partial_cluster_inventory_preserves_pipeline_inventory(self):
        aws = FakeAws()
        aws.responses[("eks", "list-clusters", HOME)] = {"clusters": ["example-cluster"], "nextToken": "partial"}
        result = self.collect(aws)
        home = result["regions"][0]
        self.assertIsNone(home["clusters"])
        self.assertEqual(home["pipelines"], ["example-pipeline"])
        self.assertEqual(home["problems"], ["EKS cluster inventory could not be read completely"])
