import runpy
import sys
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parents[1]))
collector = runpy.run_path(str(HERE / "collect"))
observe = collector["observe_region"]

from collectors.aws.client import AwsError


class FakeAws:
    def __init__(self, responses):
        self.responses = responses
        self.calls = []

    def call(self, service, action, *options, region):
        self.calls.append((service, action))
        assert region == "us-east-1" and "--region" in options
        result = self.responses[(service, action)]
        if isinstance(result, Exception):
            raise result
        return result


class SecurityServicesEvidence(unittest.TestCase):
    def setUp(self):
        self.sources = {
            ("eks", "list-clusters"): {"clusters": ["example"]},
            ("configservice", "describe-configuration-recorders"): {"ConfigurationRecorders": [
                {"name": "example", "recordingGroup": {
                    "recordingStrategy": {"useOnly": "EXCLUSION_BY_RESOURCE_TYPES"},
                    "exclusionByResourceTypes": {"resourceTypes": ["AWS::EC2::Instance"]},
                }},
            ]},
            ("configservice", "describe-configuration-recorder-status"): {"ConfigurationRecordersStatus": [
                {"name": "example", "recording": True, "lastStatus": "SUCCESS", "lastStatusChangeTime": 1772409600},
            ]},
            ("guardduty", "list-detectors"): {"DetectorIds": ["example-detector"]},
            ("guardduty", "get-detector"): {"Status": "ENABLED", "Features": [{"Name": "EKS_AUDIT_LOGS", "Status": "ENABLED"}]},
        }

    def test_reads_recent_status_and_selected_resource_type(self):
        region = observe(FakeAws(self.sources), "us-east-1")
        self.assertTrue(region["config"]["records_eks"])
        self.assertEqual(region["config"]["last_status_at"], "2026-03-02T00:00:00Z")
        self.assertTrue(region["guardduty"]["eks_audit_enabled"])
        self.assertEqual(region["problems"], [])

    def test_empty_inventories_are_distinct_from_denied_access(self):
        self.sources[("configservice", "describe-configuration-recorders")] = {"ConfigurationRecorders": []}
        self.sources[("guardduty", "list-detectors")] = AwsError("AccessDenied")
        region = observe(FakeAws(self.sources), "us-east-1")
        self.assertFalse(region["config"]["present"])
        self.assertIsNone(region["guardduty"]["enabled"])
        self.assertTrue(region["problems"])

    def test_conflicting_current_and_legacy_features_remain_unknown(self):
        detector = self.sources[("guardduty", "get-detector")]
        detector["DataSources"] = {"Kubernetes": {"AuditLogs": {"Status": "DISABLED"}}}
        region = observe(FakeAws(self.sources), "us-east-1")
        self.assertTrue(region["guardduty"]["enabled"])
        self.assertIsNone(region["guardduty"]["eks_audit_enabled"])
        self.assertTrue(region["problems"])
