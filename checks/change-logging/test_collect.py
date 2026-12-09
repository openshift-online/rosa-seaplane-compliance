import os
import runpy
import unittest
from pathlib import Path
from unittest.mock import patch

MODULE = runpy.run_path(str(Path(__file__).with_name("collect")))

from collectors.aws.client import AwsError
from collectors.runtime import CollectionError

ACCOUNT = "1" * 12
OTHER = "2" * 12
REGION = "us-east-1"
GROUP = "/aws/cloudtrail/example"
TRAIL_ARN = f"arn:aws:cloudtrail:{REGION}:{ACCOUNT}:trail/example"
CHANGES = ' || '.join(f'($.eventName = "{event}")' for event in sorted(MODULE["TRAIL_CHANGES"]))
PATTERN = "{ ($.eventSource = cloudtrail.amazonaws.com) && (" + CHANGES + ") }"


class FakeAws:
    def __init__(self):
        self.trail = {"Name": "example-trail", "TrailARN": TRAIL_ARN, "HomeRegion": REGION,
                      "IsMultiRegionTrail": True, "IsOrganizationTrail": True,
                      "CloudWatchLogsLogGroupArn": f"arn:aws:logs:{REGION}:{ACCOUNT}:log-group:{GROUP}:*"}
        self.calls = []
        self.results = {
            "get-caller-identity": {"Account": ACCOUNT},
            "describe-trails": {"trailList": [self.trail]},
            "get-trail-status": {"IsLogging": True},
            "get-event-selectors": {"TrailARN": TRAIL_ARN, "EventSelectors": [
                {"IncludeManagementEvents": True, "ReadWriteType": "WriteOnly"},
            ]},
            "describe-metric-filters": {"metricFilters": [{
                "filterName": "trail-change", "filterPattern": PATTERN,
                "metricTransformations": [{"metricNamespace": "Example/CloudTrail", "metricName": "TrailChanges"}],
            }]},
            "describe-alarms-for-metric": {"MetricAlarms": [{
                "AlarmName": "example-alarm", "Namespace": "Example/CloudTrail", "MetricName": "TrailChanges",
                "Dimensions": [], "ActionsEnabled": True,
            }]},
        }

    def call(self, service, operation, *args, region):
        self.calls.append((service, operation, region, args))
        value = self.results[operation]
        if isinstance(value, Exception):
            raise value
        return value


class ChangeLoggingCollector(unittest.TestCase):
    def setUp(self):
        self.aws = FakeAws()

    def collect(self, regions=(REGION,)):
        function = MODULE["collect"]
        with patch.dict(function.__globals__, {"Aws": lambda _: self.aws}), \
                patch.object(MODULE["environment"], "load", return_value={"regions": regions}), \
                patch.dict(os.environ, {"AWS_PROFILE": "rsc-example-ro", "RSC_CHECK": "change-logging"}):
            return function("example")

    def trail(self):
        return self.collect()["regions"][0]["trails"][0]

    def test_reads_shadow_trails_and_follows_the_exact_metric_once(self):
        result = self.collect((REGION, "us-west-2"))
        east, west = result["regions"]
        self.assertEqual(east["trails"], west["trails"])
        trail, = east["trails"]
        self.assertTrue(trail["organization"])
        self.assertTrue(trail["logging"])
        self.assertTrue(trail["management_writes"])
        self.assertEqual(trail["monitoring"], {
            "configured": True, "detail": "found a trail-change filter and enabled metric alarm",
            "log_group": GROUP, "filter": "trail-change", "namespace": "Example/CloudTrail",
            "metric": "TrailChanges", "alarm": "example-alarm",
        })
        self.assertEqual(self.aws.calls, [
            ("sts", "get-caller-identity", REGION, ("--region", REGION)),
            ("cloudtrail", "describe-trails", REGION, ("--region", REGION, "--include-shadow-trails")),
            ("logs", "describe-metric-filters", REGION, ("--region", REGION, "--log-group-name", GROUP)),
            ("cloudwatch", "describe-alarms-for-metric", REGION,
             ("--region", REGION, "--namespace", "Example/CloudTrail", "--metric-name", "TrailChanges")),
            ("cloudtrail", "get-trail-status", REGION, ("--region", REGION, "--name", TRAIL_ARN)),
            ("cloudtrail", "get-event-selectors", REGION, ("--region", REGION, "--trail-name", TRAIL_ARN)),
            ("cloudtrail", "describe-trails", "us-west-2", ("--region", "us-west-2", "--include-shadow-trails")),
        ])
        self.assertNotIn(ACCOUNT, str(result))

    def test_absent_destination_and_empty_filter_inventory_are_confirmed_gaps(self):
        self.aws.results["describe-metric-filters"] = {"metricFilters": []}
        self.assertIs(self.trail()["monitoring"]["configured"], False)
        del self.aws.trail["CloudWatchLogsLogGroupArn"]
        self.assertIs(self.trail()["monitoring"]["configured"], False)

    def test_remote_destination_is_unverified_and_does_not_query_local_logs(self):
        self.aws.trail["CloudWatchLogsLogGroupArn"] = f"arn:aws:logs:{REGION}:{OTHER}:log-group:{GROUP}"
        monitor = self.trail()["monitoring"]
        self.assertIsNone(monitor["configured"])
        self.assertIn("another account", monitor["detail"])
        self.assertNotIn("logs", {call[0] for call in self.aws.calls})

    def test_unreadable_or_disabled_alarm_does_not_pass(self):
        self.aws.results["describe-alarms-for-metric"]["MetricAlarms"][0]["ActionsEnabled"] = False
        self.assertIs(self.trail()["monitoring"]["configured"], False)
        self.aws.results["describe-alarms-for-metric"] = AwsError("AccessDenied")
        self.assertIsNone(self.trail()["monitoring"]["configured"])

    def test_complex_filter_does_not_pass_by_merely_naming_the_events(self):
        field = self.aws.results["describe-metric-filters"]["metricFilters"][0]
        field["filterPattern"] = "{ (($.errorCode = \"Test\")) && (" + CHANGES + ") }"
        self.assertIsNone(self.trail()["monitoring"]["configured"])
        self.assertNotIn("describe-alarms-for-metric", {call[1] for call in self.aws.calls})

    def test_unreadable_trail_inventory_is_distinct_from_an_empty_inventory(self):
        self.aws.results["describe-trails"] = {"trailList": []}
        self.assertEqual(self.collect()["regions"][0]["trails"], [])
        self.aws.results["describe-trails"] = AwsError("AccessDenied")
        self.assertIsNone(self.collect()["regions"][0]["trails"])

    def test_basic_selectors_combine_exclusions_only_on_management_writes(self):
        selectors = [
            {"ReadWriteType": "All", "IncludeManagementEvents": True, "ExcludeManagementEventSources": ["kms.amazonaws.com"]},
            {"ReadWriteType": "ReadOnly", "IncludeManagementEvents": True},
        ]
        writes = MODULE["management_writes"]
        self.assertFalse(writes({"EventSelectors": selectors}))
        selectors.append({"ReadWriteType": "WriteOnly", "ExcludeManagementEventSources": ["rdsdata.amazonaws.com"]})
        self.assertTrue(writes({"EventSelectors": selectors}))

    def test_advanced_selectors_require_unrestricted_management_writes(self):
        fields = [{"Field": "eventCategory", "Equals": ["Management"]},
                  {"Field": "readOnly", "Equals": ["false"]}]
        selectors = {"AdvancedEventSelectors": [{"FieldSelectors": fields}]}
        writes = MODULE["management_writes"]
        self.assertTrue(writes(selectors))
        fields.append({"Field": "eventSource", "NotEquals": ["kms.amazonaws.com"]})
        with self.assertRaises(CollectionError):
            writes(selectors)
