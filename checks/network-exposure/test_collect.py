import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tests"))

from network_fakes import DNS_ENTRY, IAM_REQUIREMENT, SPEC, AwsError, NetworkEvidenceCase
from collectors.aws import network


class ExposureTests(NetworkEvidenceCase):
    def test_exposure_uses_deployed_routes_and_regional_mappings(self):
        result = self.collect("network-exposure", [DNS_ENTRY])
        region = result["regions"][0]
        self.assertEqual(result["register"]["revision"], "pinned")
        self.assertEqual(result["expired_ids"], ["retired"])
        self.assertEqual(region["problems"], [])
        self.assertIn(("apigatewayv2", "get-api-mappings"), self.aws.calls)
        api = region["apis"][0]
        self.assertFalse(api["default_endpoint"])
        self.assertTrue(api["aliases_complete"])
        self.assertEqual(api["stages"], [{
            "name": "prod", "hostnames": ["api.example.com"], "transport": "tls",
            "routes": {"iam": 1, "other": 0}, "controls": {"stage-throttling": True},
        }])

    def test_failed_mapping_read_cannot_hide_default_endpoint_or_route_evidence(self):
        self.aws.responses["get-api-mappings"] = AwsError("denied")
        self.aws.responses["get-rest-apis"]["items"][0]["disableExecuteApiEndpoint"] = False
        result = self.collect("network-exposure", [DNS_ENTRY])
        region = result["regions"][0]
        self.assertIn("mappings", region["problems"][0])
        api = region["apis"][0]
        self.assertTrue(api["default_endpoint"])
        self.assertFalse(api["aliases_complete"])
        self.assertEqual(api["stages"][0]["routes"], {"iam": 1, "other": 0})

    def test_optional_iam_is_not_mandatory_authentication(self):
        spec = {**SPEC, "paths": {"/example": {"get": {"security": IAM_REQUIREMENT + [{}]},
                                              "post": {}, "delete": {"security": []}}}}
        self.assertEqual(network.iam_routes(spec), {"iam": 1, "other": 2})
