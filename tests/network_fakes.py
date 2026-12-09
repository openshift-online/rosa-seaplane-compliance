"""Fake sources for the network evidence tests."""

import json
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from collectors.aws.client import AwsError
from collectors.network_baseline import collect_for

REGION = "us-east-1"
TARGET = "regional"
CONFIG = {"name": "integration", "records": {}, "regions": [REGION]}
API_TYPE = {"endpointConfiguration": {"types": ["REGIONAL"]}}
AUTH = "aws-iam"
PORTS = {"from": 443, "to": 443}
IAM_SCHEME = {"x-amazon-apigateway-authtype": "awsSigv4"}
IAM_REQUIREMENT = [{"sigv4": []}]
SPEC = {
    "components": {"securitySchemes": {"sigv4": IAM_SCHEME}},
    "security": IAM_REQUIREMENT,
    "paths": {"/example": {"get": {}}},
}
BROAD = {"Effect": "Allow", "Principal": "*", "Resource": "*", "Action": "dynamodb:*"}
DENY_PLAINTEXT = {**BROAD, "Effect": "Deny", "Condition": {"Bool": {"aws:SecureTransport": "false"}}}
RESTRICTED = {**BROAD, "Principal": {"AWS": "arn:aws:iam::example:role/example-workload"},
              "Action": "dynamodb:GetItem"}
DNS_ENTRY = {
    "id": "public-gateway",
    "resource": {"type": "apigateway-rest", "name": "example-gateway", "account": TARGET, "region": REGION},
    "dns": {"custom-hostnames": ["api.example.com"], "allow-default-endpoint": False},
    "protections": {"transport": "tls", "authentication": AUTH, "required-controls": ["stage-throttling"]},
}
PUBLIC_PATH = {
    "id": "gateway", "account": TARGET, "region": REGION,
    "source": {"cidr": "0.0.0.0/0"}, "destination": DNS_ENTRY["resource"],
    "protocol": "tcp", "ports": PORTS, "action": "allow",
    "protection": {"transport": "tls", "authentication": AUTH},
}
ENDPOINT_PATH = {
    **PUBLIC_PATH, "id": "database",
    "source": {"type": "vpc", "name": "example-vpc", "account": TARGET},
    "destination": {"type": "vpc-endpoint", "name": "example-endpoint", "account": TARGET},
}


def tag_name(name):
    return [{"Key": "Name", "Value": name}]


def endpoint_policy(*statements):
    return json.dumps({"Statement": list(statements)})


class FakeAws:
    def __init__(self):
        self.spec = SPEC
        self.responses = {
            "get-rest-apis": {"items": [{"id": "gateway", "name": "example-gateway",
                                         "disableExecuteApiEndpoint": True, **API_TYPE}]},
            "get-domain-names": {"items": [{"domainName": "api.example.com", **API_TYPE}]},
            "get-api-mappings": {"Items": [{"ApiId": "gateway", "Stage": "prod", "ApiMappingKey": "api/v1"}]},
            "get-stages": {"item": [{"stageName": "prod", "deploymentId": "deployed",
                                     "methodSettings": {"*/*": {"throttlingRateLimit": 10,
                                                                "throttlingBurstLimit": 5}}}]},
            "describe-vpcs": {"Vpcs": [{"VpcId": "vpc-test", "Tags": tag_name("example-vpc")}]},
            "describe-vpc-endpoints": {"VpcEndpoints": [{
                "VpcId": "vpc-test", "VpcEndpointId": "vpce-test", "VpcEndpointType": "Gateway",
                "RouteTableIds": ["rtb-test"], "State": "available", "Tags": tag_name("example-endpoint"),
                "ServiceName": f"com.amazonaws.{REGION}.dynamodb",
                "PolicyDocument": endpoint_policy(RESTRICTED, DENY_PLAINTEXT),
            }]},
            "describe-route-tables": {"RouteTables": [{
                "VpcId": "vpc-test", "RouteTableId": "rtb-test",
                "Routes": [{"GatewayId": "vpce-test", "State": "active"}],
            }]},
            "describe-security-groups": {"SecurityGroups": []},
        }
        self.calls = []

    def call(self, service, operation, *args, region):
        self.calls.append((service, operation))
        if region != REGION or args[:2] != ("--region", REGION):
            raise AssertionError(f"unexpected region {region!r}")
        if operation == "get-export":
            Path(args[-1]).write_text(json.dumps(self.spec))
            return {}
        response = self.responses[operation]
        if isinstance(response, Exception):
            raise response
        return response


class NetworkEvidenceCase(unittest.TestCase):
    def setUp(self):
        self.aws = FakeAws()

    def collect(self, check, entries, *, scopes=None):
        scope = {"environment": CONFIG["name"], "account": TARGET, "region": REGION,
                 "resource-types": ["apigateway-rest"]}
        register = {"provenance": {"revision": "pinned"}, "expired_ids": ["retired"],
                    "entries": entries, "scope": [scope] if scopes is None else scopes}
        with patch("collectors.network_baseline.RegisterReader") as reader:
            reader.return_value.read.return_value = register
            evidence = collect_for(check, TARGET, CONFIG, None, self.aws)
        return evidence
