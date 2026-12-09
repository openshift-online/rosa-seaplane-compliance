import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from collectors.aws import telemetry


ACCOUNT = "1" * 12
API = f"arn:aws:execute-api:example-region:{ACCOUNT}:example"
ROLE = f"arn:aws:iam::{ACCOUNT}:role/example-writer"
PATH = "/api/v1/receive"
GRANT = {"Effect": "Allow", "Principal": "*", "Action": "execute-api:Invoke",
         "Resource": f"{API}/*/POST{PATH}",
         "Condition": {"StringEquals": {"aws:PrincipalOrgID": "example-org"}}}
BOUND = {**GRANT, "Effect": "Deny", "Condition": {"ArnNotEquals": {"aws:PrincipalArn": [ROLE]}}}


class TelemetryRoutes(unittest.TestCase):
    def scope(self, *statements, path=PATH):
        return telemetry.writer_scope({"Statement": list(statements)}, API, "default", path)

    def test_org_grant_and_route_specific_guard(self):
        self.assertEqual(self.scope(GRANT)["mode"], "broad")
        self.assertEqual(self.scope(GRANT, path="/loki/api/v1/push")["mode"], "unverified")
        self.assertEqual(self.scope(GRANT, BOUND), {"mode": "bounded", "roles": [telemetry.identifier(ROLE)]})

    def test_role_allow_is_not_a_same_account_boundary(self):
        only_role = {**GRANT, "Principal": {"AWS": ROLE}, "Condition": {}}
        self.assertEqual(self.scope(only_role)["mode"], "unverified")

    def test_ambiguous_deny_does_not_make_an_org_grant_a_violation(self):
        conditional = {**BOUND, "Condition": {"ArnNotEquals": {"aws:PrincipalArn": [ROLE]},
                                             "StringEquals": {"aws:SourceVpc": "example-vpc"}}}
        self.assertEqual(self.scope(GRANT, conditional)["mode"], "unverified")

    def test_tenant_mapping_distinguishes_proxy_and_fixed_routing(self):
        self.assertEqual(telemetry.tenant_mapping({"type": "http_proxy"})["mode"], "unbound")
        header = "integration.request.header.X-Scope-OrgID"
        supplied = {"type": "http", "requestParameters": {header: "method.request.header.X-Scope-OrgID"}}
        self.assertEqual(telemetry.tenant_mapping(supplied)["mode"], "unbound")
        fixed = {"type": "http", "requestParameters": {header: "'example-tenant'"}}
        self.assertEqual(telemetry.tenant_mapping(fixed),
                         {"mode": "fixed", "tenant": telemetry.identifier("example-tenant")})
        self.assertEqual(telemetry.tenant_mapping({**fixed, "type": "http_proxy"})["mode"], "unverified")

    def test_deployed_writes_use_stage_definition_and_keep_missing_routes_visible(self):
        spec = {"paths": {PATH: {"post": {"security": [{"sig": []}],
                "x-amazon-apigateway-integration": {"type": "http_proxy"}}}},
                "components": {"securitySchemes": {"sig": {"x-amazon-apigateway-authtype": "awsSigv4"}}},
                "x-amazon-apigateway-policy": {"Statement": [GRANT, BOUND]}}
        rows = telemetry.deployed_writes(spec, API, "default", [{"route": "metrics", "role": ROLE,
                                                               "tenant": "example-tenant"}])
        self.assertTrue(rows[0]["authenticated"])
        self.assertEqual(rows[0]["writer_scope"]["mode"], "bounded")
        self.assertEqual(rows[0]["tenant_mapping"]["mode"], "unbound")
        self.assertFalse(rows[1]["observed"])

    def test_external_authorizer_is_unverified_and_anonymous_alternative_fails(self):
        spec = {"components": {"securitySchemes": {"external": {"type": "http", "scheme": "bearer"}}}}
        self.assertIsNone(telemetry.route_authentication(spec, {"security": [{"external": []}]}))
        self.assertFalse(telemetry.route_authentication(spec, {"security": [{"external": []}, {}]}))
