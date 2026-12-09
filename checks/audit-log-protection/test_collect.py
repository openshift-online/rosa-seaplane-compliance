import os
import runpy
import sys
import unittest
from pathlib import Path
from unittest import mock

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parents[1]))
collector = runpy.run_path(str(HERE / "collect"))
observe = collector["observe_region"]
collect = collector["collect"]

from collectors.aws.client import AwsError

ACCOUNT = "1" * 12
GROUP_ARN = f"arn:aws:logs:us-east-1:{ACCOUNT}:log-group:example"
TRAIL = {"TrailARN": f"arn:aws:cloudtrail:us-east-1:{ACCOUNT}:trail/example",
         "HomeRegion": "us-east-1", "Name": "example", "IsMultiRegionTrail": True,
         "S3BucketName": "example-audit-bucket", "LogFileValidationEnabled": True,
         "CloudWatchLogsLogGroupArn": GROUP_ARN + ":*"}


class FakeAws:
    def __init__(self, responses):
        self.responses = responses
        self.calls = []
        self.options = {}

    def call(self, service, action, *options, region):
        self.calls.append((service, action))
        self.options[(service, action)] = options
        assert region == "us-east-1" and "--region" in options
        result = self.responses[(service, action)]
        if isinstance(result, Exception):
            raise result
        return result


class AuditLogEvidence(unittest.TestCase):
    def setUp(self):
        self.sources = {
            ("cloudtrail", "describe-trails"): {"trailList": [dict(TRAIL)]},
            ("cloudtrail", "get-trail-status"): {"IsLogging": True},
            ("logs", "describe-log-groups"): {"logGroups": [
                {"logGroupName": "example", "arn": GROUP_ARN + ":*", "kmsKeyId": "example-key", "retentionInDays": 365},
            ]},
            ("s3api", "get-public-access-block"): {"PublicAccessBlockConfiguration": {
                key: True for key in collector["BLOCK_SETTINGS"]}},
            ("s3api", "get-bucket-policy-status"): {"PolicyStatus": {"IsPublic": False}},
        }

    def test_exact_log_group_and_bucket_protections_are_observed(self):
        aws = FakeAws(self.sources)
        region = observe(aws, "us-east-1")
        trail, = region["trails"]
        self.assertTrue(trail["cloudwatch"]["customer_key"])
        self.assertEqual(trail["cloudwatch"]["retention_days"], 365)
        self.assertTrue(trail["bucket"]["blocks_public"])
        self.assertNotIn(("s3api", "get-bucket-acl"), aws.calls)
        self.assertEqual(region["problems"], [])

    def test_denied_bucket_reads_make_the_evidence_incomplete(self):
        denied = AwsError("AccessDenied")
        for action in ("get-public-access-block", "get-bucket-policy-status", "get-bucket-acl"):
            self.sources[("s3api", action)] = denied
        region = observe(FakeAws(self.sources), "us-east-1")
        trail, = region["trails"]
        self.assertIsNone(trail["bucket"]["policy_public"])
        self.assertEqual(len(region["problems"]), 3)

    def test_shared_org_bucket_is_collected_only_under_central(self):
        org_trail = {**TRAIL, "IsOrganizationTrail": True, "Name": "org-trail",
                     "TrailARN": f"arn:aws:cloudtrail:us-east-1:{ACCOUNT}:trail/org-trail",
                     "S3BucketName": "example-org-archive"}
        self.sources[("cloudtrail", "describe-trails")]["trailList"].append(org_trail)
        account = FakeAws(self.sources)
        owner = "2" * 12
        archive = FakeAws({
            ("s3api", "get-public-access-block"): {"PublicAccessBlockConfiguration": {
                key: False for key in collector["BLOCK_SETTINGS"]}},
            ("s3api", "get-bucket-policy-status"): {"PolicyStatus": {"IsPublic": False}},
            ("s3api", "get-bucket-acl"): {"Grants": []},
        })
        clients = {"regional-profile": account, "central-profile": account, "rsc-audit-archive": archive}
        config = {"bucket": org_trail["S3BucketName"], "owner": owner}
        with mock.patch.dict(collect.__globals__, {"Aws": mock.Mock(side_effect=clients.__getitem__)}), \
                mock.patch.object(collector["environment"], "load", return_value={"regions": ["us-east-1"]}), \
                mock.patch.object(collector["aws_access"], "audit_archive", return_value=config), \
                mock.patch.dict(os.environ, {"AWS_PROFILE": "regional-profile", "RSC_CHECK": "audit-log-protection"}):
            regional = collect("regional")
            self.assertEqual(archive.calls, [])
            with mock.patch.dict(os.environ, {"AWS_PROFILE": "central-profile"}):
                central = collect("central")
        for result in (regional, central):
            region, = result["regions"]
            _, organization = region["trails"]
            self.assertEqual(organization["bucket_evidence_target"], "central")
            self.assertIsNone(organization["bucket"])
            self.assertEqual(region["problems"], [])
        self.assertNotIn("shared_archive", regional)
        self.assertEqual(central["shared_archive"]["name"], org_trail["S3BucketName"])
        self.assertEqual(central["shared_archive"]["problems"], [])
        self.assertEqual(len(archive.calls), 3)
        for options in archive.options.values():
            self.assertEqual(options, ("--region", "us-east-1", "--bucket", org_trail["S3BucketName"],
                                       "--expected-bucket-owner", owner))
        self.assertEqual(account.options[("s3api", "get-public-access-block")],
                         ("--region", "us-east-1", "--bucket", TRAIL["S3BucketName"]))

    def test_prefix_match_alone_does_not_establish_log_group_encryption(self):
        self.sources[("logs", "describe-log-groups")]["logGroups"][0]["arn"] = GROUP_ARN + "-other:*"
        region = observe(FakeAws(self.sources), "us-east-1")
        trail, = region["trails"]
        self.assertIsNone(trail["cloudwatch"])
        self.assertTrue(region["problems"])
