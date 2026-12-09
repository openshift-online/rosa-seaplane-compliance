import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tests"))

from network_fakes import AUTH, BROAD, ENDPOINT_PATH, PUBLIC_PATH, NetworkEvidenceCase, endpoint_policy


class ProtectionTests(NetworkEvidenceCase):
    def test_endpoint_requires_tls_evidence_in_addition_to_a_route(self):
        result = self.collect("service-link-protection", [ENDPOINT_PATH, PUBLIC_PATH])
        region = result["regions"][0]
        self.assertEqual(region["problems"], [])
        self.assertEqual([(p["id"], p["transport"], p["authentication"]) for p in region["paths"]],
                         [("database", "tls", AUTH), ("gateway", "tls", AUTH)])
        endpoint = self.aws.responses["describe-vpc-endpoints"]["VpcEndpoints"][0]
        endpoint["PolicyDocument"] = endpoint_policy(BROAD)
        result = self.collect("service-link-protection", [ENDPOINT_PATH])
        path = result["regions"][0]["paths"][0]
        self.assertTrue(path["routed"])
        self.assertEqual(path["transport"], "tls-not-required")
