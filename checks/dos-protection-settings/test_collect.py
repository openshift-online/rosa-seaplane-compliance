import sys
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from collectors.aws import dos
from collectors.aws.client import AwsError


THROTTLE = {"throttlingRateLimit": 100, "throttlingBurstLimit": 200}


def rate_rule(action, **scope):
    return {"Priority": 1, "Action": {action: {}},
            "Statement": {"RateBasedStatement": {"Limit": 100, "AggregateKeyType": "IP", **scope}}}


class Protections(unittest.TestCase):
    def test_inherited_request_throttle_and_method_overrides(self):
        limited = {"methodSettings": {"*/*": THROTTLE, "/sample/POST": {"throttlingRateLimit": 50}}}
        self.assertTrue(dos.rest_throttle(None, "test-region", "api", limited))
        limited["methodSettings"]["/sample/POST"]["throttlingRateLimit"] = 0
        with patch.object(dos.network, "stage_export", return_value={"paths": {"/sample": {"post": {}}}}):
            self.assertFalse(dos.rest_throttle(None, "test-region", "api", limited))

    def test_checks_every_deployed_method_for_route_only_throttling(self):
        settings = {"methodSettings": {"~1sample/POST": THROTTLE}}
        with patch.object(dos.network, "stage_export", return_value={"paths": {"/sample": {"post": {}}}}):
            self.assertTrue(dos.rest_throttle(None, "test-region", "api", settings))
        with patch.object(dos.network, "stage_export", return_value={"paths": {"/sample": {"post": {}, "get": {}}}}):
            self.assertFalse(dos.rest_throttle(None, "test-region", "api", settings))

    def test_waf_requires_enforcement_and_endpoint_wide_scope(self):
        self.assertFalse(dos.enforcing_rate_rule({"Rules": [rate_rule("Count")]}))
        self.assertTrue(dos.enforcing_rate_rule({"Rules": [rate_rule("Block")]}))
        self.assertIsNone(dos.enforcing_rate_rule({"Rules": [rate_rule("Block", ScopeDownStatement={})]}))
        for aggregation in ("CUSTOM_KEYS", "FORWARDED_IP"):
            self.assertIsNone(dos.enforcing_rate_rule({"Rules": [rate_rule("Block", AggregateKeyType=aggregation)]}))
        allowed = {"Priority": 0, "Action": {"Allow": {}}, "Statement": {"IPSetReferenceStatement": {}}}
        self.assertIsNone(dos.enforcing_rate_rule({"Rules": [allowed, rate_rule("Block")]}))

    def test_cloudfront_reads_every_page_and_verified_empty_inventories(self):
        active = {"Enabled": True, "Id": "active", "ARN": "active-arn", "WebACLId": ""}
        disabled = {**active, "Enabled": False, "Id": "disabled"}
        pages = [
            {"DistributionList": {"Items": [disabled], "IsTruncated": True, "NextMarker": "second"}},
            {"DistributionList": {"Items": [active], "IsTruncated": False}},
        ]
        with patch.object(dos.network, "read", side_effect=pages) as read:
            results = list(dos.distributions(None, {"active-arn"}))
        self.assertEqual(read.call_args.args[-2:], ("--marker", "second"))
        self.assertEqual([item["name"] for item in results], ["active"])
        self.assertTrue(results[0]["managed_protection"])
        with patch.object(dos.network, "read", return_value={"DistributionList": {
                "Quantity": 0, "IsTruncated": False}}):
            self.assertEqual(list(dos.distributions(None, set())), [])

    def test_partial_inventory_keeps_the_public_endpoints_already_read(self):
        healthy = {"LoadBalancerArn": "example-arn", "LoadBalancerName": "public-load-balancer",
                   "Scheme": "internet-facing", "Type": "network"}
        private = {**healthy, "Scheme": "internal"}

        def fake_read(aws, region, service, operation, *args):
            if service == "apigateway":
                raise AwsError("inventory unavailable")
            return {"apigatewayv2": {"Items": []},
                    "elbv2": {"LoadBalancers": [private, healthy]},
                    "elb": {"LoadBalancerDescriptions": []}}[service]

        problems = []
        with patch.object(dos.network, "read", side_effect=fake_read):
            endpoints = dos.regional_endpoints(None, "test-region", "aws", "1" * 12, set(), problems)
        self.assertEqual(len(problems), 1)
        self.assertEqual([row["name"] for row in endpoints], ["public-load-balancer"])
        self.assertFalse(endpoints[0]["managed_protection"])
