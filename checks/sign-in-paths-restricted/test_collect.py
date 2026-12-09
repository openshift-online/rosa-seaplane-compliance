import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from collectors.aws.client import AwsError
from collectors.aws.sign_in_paths import account_federation, forwarding_routes, region_state
from collectors.runtime import CollectionError
from collectors.ui_authentication import oidc_endpoints


ISSUER = "https://identity.example.invalid/realm"
REGION = "us-east-1"
LB = "example-balancer"
LISTENER = "example-listener"
TARGET = "arn:aws:elasticloadbalancing:example:targetgroup/example-sre-grafana/target"
OIDC = "arn:aws:iam::example:oidc-provider/identity.example.invalid/realm"
EXPECTED = {"enabled": True, "issuer": ISSUER, "clients": {"grafana": "dashboard-client"}}


def actions(mode="authenticate"):
    auth, token, info = oidc_endpoints(ISSUER)
    return [{"Type": "forward", "Order": 2, "TargetGroupArn": TARGET},
            {"Type": "authenticate-oidc", "Order": 1, "AuthenticateOidcConfig": {
                "Issuer": ISSUER, "AuthorizationEndpoint": auth, "TokenEndpoint": token, "UserInfoEndpoint": info,
                "ClientId": "dashboard-client", "OnUnauthenticatedRequest": mode}}]


class Aws:
    def __init__(self, responses):
        self.responses = responses

    def call(self, service, operation, *args, **kwargs):
        response = self.responses[service, operation]
        if isinstance(response, Exception):
            raise response
        return response


class SignInPaths(unittest.TestCase):
    def test_groups_require_matching_issuer_and_client_record(self):
        key = (REGION, ISSUER, "dashboard-client")
        records = {key: {"groups": ["sre"], "observed-allowed-groups": ["sre"]}}
        row, = forwarding_routes(actions(), {}, "HTTPS", EXPECTED, records, REGION, "route")
        self.assertTrue(row["auth_before_forward"])
        self.assertTrue(row["provider_approved"])
        self.assertTrue(row["log_access_restricted"])
        row, = forwarding_routes(actions(), {}, "HTTPS", EXPECTED, {}, REGION, "route")
        self.assertIsNone(row["log_access_restricted"])

    def test_authentication_must_precede_forwarding_and_refuse_anonymous(self):
        result = actions()
        result[1]["Order"] = 3
        for chain, protocol in ((actions("allow"), "HTTPS"), (result, "HTTPS"), (actions(), "HTTP")):
            row, = forwarding_routes(chain, {}, protocol, EXPECTED, {}, REGION, "route")
            self.assertFalse(row["auth_before_forward"])
        with self.assertRaises(CollectionError):
            forwarding_routes(actions() + [{"Type": "redirect"}], {}, "HTTPS", EXPECTED, {}, REGION, "route")

    def test_wrong_issuer_endpoint_does_not_match_the_approved_client(self):
        chain = actions()
        chain[1]["AuthenticateOidcConfig"]["TokenEndpoint"] = "https://example.invalid/other-realm"
        row, = forwarding_routes(chain, {}, "HTTPS", EXPECTED, {}, REGION, "route")
        self.assertFalse(row["provider_approved"])

    def test_default_forwarding_is_checked_even_when_rules_are_unreadable(self):
        aws = Aws({
            ("elbv2", "describe-load-balancers"): {"LoadBalancers": [
                {"Type": "application", "LoadBalancerName": "test-sre", "LoadBalancerArn": LB}]},
            ("elbv2", "describe-target-groups"): {"TargetGroups": []},
            ("elbv2", "describe-tags"): {"TagDescriptions": [{"ResourceArn": LB, "Tags": []}]},
            ("elbv2", "describe-listeners"): {"Listeners": [
                {"Port": 443, "Protocol": "HTTPS", "ListenerArn": LISTENER, "DefaultActions": [actions()[0]]}]},
            ("elbv2", "describe-rules"): AwsError("missing permissions"),
        })
        observed = region_state(aws, REGION, EXPECTED, True, {})
        self.assertFalse(observed["routes"][0]["auth_before_forward"])
        self.assertTrue(observed["problems"])
        self.assertEqual(observed["missing_services"], [])

    def test_federation_approval_covers_issuer_and_audience(self):
        aws = Aws({("iam", "list-saml-providers"): {"SAMLProviderList": []},
                   ("iam", "list-open-id-connect-providers"): {"OpenIDConnectProviderList": [{"Arn": OIDC}]},
                   ("iam", "get-open-id-connect-provider"): {"Url": ISSUER, "ClientIDList": ["unexpected"]}})
        baseline = {"scope": [{"region": "global"}], "entries": [{"kind": "federation-provider", "protocol": "oidc",
                    "name": "identity.example.invalid/realm", "issuer": ISSUER, "audiences": ["approved"]}]}
        observed, = account_federation(aws, baseline, [])
        self.assertFalse(observed["approved"])
        observed, = account_federation(aws, None, [])
        self.assertIsNone(observed["approved"])
