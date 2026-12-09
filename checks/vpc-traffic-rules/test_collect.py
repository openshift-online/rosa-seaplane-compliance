import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tests"))

from network_fakes import (BROAD, DENY_PLAINTEXT, ENDPOINT_PATH, PUBLIC_PATH, AwsError,
                           NetworkEvidenceCase, endpoint_policy)


class TrafficTests(NetworkEvidenceCase):
    def test_endpoint_and_default_group_are_observed_independently(self):
        self.aws.responses["describe-security-groups"]["SecurityGroups"].append({
            "GroupName": "default", "GroupId": "sg-test", "IpPermissions": [],
            "IpPermissionsEgress": [{"IpProtocol": "-1", "Ipv6Ranges": [{"CidrIpv6": "::/0"}]}],
        })
        result = self.collect("vpc-traffic-rules", [PUBLIC_PATH, ENDPOINT_PATH])
        region = result["regions"][0]
        self.assertEqual(region["problems"], [])
        self.assertEqual(region["groups"], [{"id": "sg-test", "open_default": True, "public_egress": True}])
        self.assertEqual(region["paths"], [{"id": "database", "action": "allow", "routed": True, "full_access": False}])
        self.assertFalse(any(service == "apigateway" for service, _ in self.aws.calls))

    def test_security_group_read_failure_keeps_endpoint_evidence(self):
        self.aws.responses["describe-security-groups"] = AwsError("denied")
        result = self.collect("vpc-traffic-rules", [ENDPOINT_PATH])
        region = result["regions"][0]
        self.assertIsNone(region["groups"])
        self.assertTrue(region["paths"][0]["routed"])
        self.assertIn("security-group", region["problems"][0])

    def test_tls_requirement_does_not_limit_service_permissions(self):
        endpoint = self.aws.responses["describe-vpc-endpoints"]["VpcEndpoints"][0]
        endpoint["PolicyDocument"] = endpoint_policy(BROAD, DENY_PLAINTEXT)
        result = self.collect("vpc-traffic-rules", [ENDPOINT_PATH])
        self.assertTrue(result["regions"][0]["paths"][0]["full_access"])

    def test_missing_route_table_is_unknown(self):
        self.aws.responses["describe-route-tables"]["RouteTables"] = []
        result = self.collect("vpc-traffic-rules", [ENDPOINT_PATH])
        self.assertIsNone(result["regions"][0]["paths"][0]["routed"])

    def test_cidr_destination_is_outside_path_reader_scope(self):
        item = {**ENDPOINT_PATH, "destination": {"cidr": "0.0.0.0/0"}}
        result = self.collect("vpc-traffic-rules", [item])
        self.assertIn("outside", result["regions"][0]["problems"][0])
