import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path


FOLDER = Path(__file__).resolve().parent
ROOT = FOLDER.parents[1]
AWS = '''
import json
import os
import sys

args = sys.argv[1:]
assert args[:4] == ["--profile", "test-reader", "--output", "json"]
assert args[args.index("--region") + 1] == "us-east-1"
mode = os.environ["FIXTURE_MODE"]
operation = tuple(args[4:6])
if operation == ("eks", "list-clusters"):
    result = {"clusters": ["regional"]}
elif operation == ("eks", "describe-cluster"):
    result = {"cluster": {"name": "regional", "logging": {"clusterLogging": [
        {"types": ["api", "audit", "authenticator"], "enabled": True},
        {"types": ["controllerManager", "scheduler"], "enabled": False}]}}}
elif operation == ("logs", "describe-log-groups"):
    group = args[args.index("--log-group-name-prefix") + 1]
    result = {"logGroups": [{"logGroupName": group + "-near-match", "arn": "not-the-destination"}]}
    if mode != "missing-destination":
        result["logGroups"].append({"logGroupName": group, "arn": "test-destination:" + group + ":*"})
elif operation == ("apigateway", "get-rest-apis"):
    result = {"items": [{"name": "regional-api", "id": "regional"}, {"name": "regional-rhobs", "id": "regional-rhobs"}]}
elif operation == ("apigateway", "get-stages"):
    if mode == "stage-unreadable":
        sys.exit("AccessDenied")
    scope = args[args.index("--rest-api-id") + 1]
    group = "/aws/api-gateway/" + scope + "/prod/access"
    fields = {"requestId": "$context.requestId", "requestTime": "$context.requestTime", "resourcePath": "$context.resourcePath",
              "httpMethod": "$context.httpMethod", "userArn": "$context.identity.userArn", "status": "$context.status",
              "integrationLatency": "$context.integration.latency", "errorType": "$context.error.responseType"}
    if mode == "static-field":
        fields["userArn"] = "static-value"
    arn = "another-destination:" + group if mode == "wrong-destination" else "test-destination:" + group
    stage = {"stageName": "prod", "accessLogSettings": {"destinationArn": arn, "format": json.dumps(fields)}}
    result = {"item": [] if mode == "stage-missing" else [stage]}
else:
    raise SystemExit(f"unexpected operation: {operation}")
print(json.dumps(result))
'''


class ResourceLoggingCollector(unittest.TestCase):
    def collect(self, mode):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory)
            aws = path / "aws"
            aws.write_text(f"#!{sys.executable}\n" + AWS)
            aws.chmod(0o700)
            output = path / "evidence.json"
            env = dict(os.environ, PATH=f"{path}:{os.environ['PATH']}", FIXTURE_MODE=mode, RSC_CHECK=FOLDER.name,
                       RSC_OUT=str(output), RSC_ENV="integration", AWS_PROFILE="test-reader", RSC_LOOKUP_INTERVAL="0")
            result = subprocess.run([sys.executable, FOLDER / "collect", "regional"], cwd=ROOT, env=env,
                                    capture_output=True, text=True, timeout=15)
            self.assertEqual(result.returncode, 0, result.stderr)
            evidence = json.loads(output.read_text())
            self.assertEqual((evidence["check"], evidence["target"]), (FOLDER.name, "regional"))
            self.assertNotIn("test-destination:", output.read_text())
            region, = evidence["regions"]
            return region

    def test_reads_declared_eks_and_both_gateway_configurations(self):
        region = self.collect("complete")
        cluster, = region["clusters"]
        self.assertEqual(cluster["log_types"], ["api", "audit", "authenticator"])
        self.assertTrue(cluster["destination_exists"])
        self.assertEqual([gateway["name"] for gateway in region["gateways"]], ["regional-api", "regional-rhobs"])
        self.assertTrue(all(gateway["destination_matches"] for gateway in region["gateways"]))
        self.assertEqual(len(region["gateways"][0]["log_fields"]), 8)

    def test_only_exact_groups_and_mapped_fields_are_credited(self):
        region = self.collect("missing-destination")
        self.assertFalse(region["clusters"][0]["destination_exists"])
        self.assertFalse(region["gateways"][0]["destination_exists"])
        region = self.collect("static-field")
        self.assertNotIn("userArn", region["gateways"][0]["log_fields"])
        region = self.collect("wrong-destination")
        self.assertFalse(region["gateways"][0]["destination_matches"])

    def test_stage_absence_and_failed_reads_are_distinguished(self):
        region = self.collect("stage-missing")
        self.assertFalse(region["gateways"][0]["present"])
        self.assertEqual(region["problems"], [])
        region = self.collect("stage-unreadable")
        self.assertIsNone(region["gateways"][0]["present"])
        self.assertTrue(region["problems"])
