import os
import runpy
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

CHECK = Path(__file__).resolve().parent
sys.path.insert(0, str(CHECK.parents[1]))

from collectors.aws.client import AwsError

HOME = "us-east-1"
WEST = "us-west-2"


class FakeAws:
    def __init__(self, rows, policies, locations=None):
        self.rows = rows
        self.policies = policies
        self.locations = locations or {}
        self.calls = []

    def call(self, service, op, *args, region):
        assert service == "s3api"
        assert args[-2:] == ("--region", region)
        self.calls.append((op, region))
        if op == "list-buckets":
            assert args[:2] == ("--page-size", "1000")
            result = self.rows
        elif op == "get-bucket-location":
            assert args[0] == "--bucket"
            result = {"LocationConstraint": self.locations[args[1]]}
        else:
            assert op == "get-bucket-policy-status" and args[0] == "--bucket"
            result = self.policies[args[1]]
        if isinstance(result, Exception):
            raise result
        return result


class ExposureCollector(unittest.TestCase):
    def collect(self, aws):
        collector = runpy.run_path(str(CHECK / "collect"))["collect"]
        support = collector.__globals__
        with (
            patch.dict(os.environ, {"AWS_PROFILE": "rsc-example-ro", "RSC_CHECK": "resource-policy-exposure"}),
            patch.dict(support, {"Aws": lambda _: aws}),
            patch.object(support["environment"], "load", return_value={"regions": [HOME]}),
        ):
            return collector("example")

    def test_uses_bucket_region_and_recognizes_known_absence(self):
        aws = FakeAws({"Buckets": [{"Name": "example-public", "BucketRegion": WEST}, {"Name": "example-closed"}]}, {
            "example-public": {"PolicyStatus": {"IsPublic": True}},
            "example-closed": AwsError("An error occurred (NoSuchBucketPolicy)"),
        }, {"example-closed": None})
        result = self.collect(aws)
        self.assertEqual(result["problems"], [])
        self.assertEqual(result["buckets"], [
            {"name": "example-closed", "region": HOME, "policy_status": "no-policy"},
            {"name": "example-public", "region": WEST, "policy_status": "public"},
        ])
        self.assertIn(("get-bucket-policy-status", WEST), aws.calls)

    def test_unavailable_policy_preserves_confirmed_public_status(self):
        aws = FakeAws({"Buckets": [
            {"Name": "example-public", "BucketRegion": HOME},
            {"Name": "example-unknown", "BucketRegion": WEST},
        ]}, {"example-public": {"PolicyStatus": {"IsPublic": True}}, "example-unknown": OSError()})
        result = self.collect(aws)
        self.assertEqual(result["buckets"][0]["policy_status"], "public")
        self.assertIsNone(result["buckets"][1]["policy_status"])
        self.assertEqual(result["problems"], ["could not verify the policy status for S3 bucket example-unknown"])

    def test_partial_inventory_is_incomplete_and_an_empty_inventory_can_pass(self):
        partial = self.collect(FakeAws({"Buckets": [], "ContinuationToken": "partial"}, {}))
        self.assertEqual(partial["problems"], ["S3 bucket inventory could not be read completely"])
        self.assertIsNone(partial["listed"])
        empty = self.collect(FakeAws({"Buckets": []}, {}))
        self.assertEqual(empty["problems"], [])
        self.assertEqual(empty["listed"], 0)
