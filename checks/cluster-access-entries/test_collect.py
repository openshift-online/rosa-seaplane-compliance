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
assert args[:5] == ["--profile", "test-reader", "--output", "json", "eks"]
assert args[args.index("--region") + 1] == "us-east-1"
assert "--no-paginate" not in args and "--max-items" not in args
mode = os.environ["FIXTURE_MODE"]
operation = args[5]
if operation == "list-clusters":
    if mode == "unknown-inventory":
        sys.exit("AccessDenied")
    result = {"clusters": [] if mode == "missing-cluster" else ["regional"]}
elif operation == "describe-cluster":
    result = {"cluster": {"name": "regional", "accessConfig": {"authenticationMode": "API_AND_CONFIG_MAP"}}}
elif operation == "list-access-entries":
    result = {"accessEntries": ["test-principal"]}
elif operation == "describe-access-entry":
    result = {"accessEntry": {"clusterName": "regional", "principalArn": "test-principal", "type": "STANDARD",
                              "username": "test-session", "kubernetesGroups": ["test-group"]}}
elif operation == "list-associated-access-policies":
    if mode == "unknown-policies":
        sys.exit("AccessDenied")
    result = {"clusterName": "regional", "principalArn": "test-principal", "associatedAccessPolicies": [
        {"policyArn": "test-policy", "accessScope": {"type": "cluster", "namespaces": []}}]}
elif operation == "list-pod-identity-associations":
    result = {"associations": [{"associationId": "test-association"}]}
elif operation == "describe-pod-identity-association":
    result = {"association": {"associationId": "test-association", "clusterName": "regional", "namespace": "test-ns",
                              "serviceAccount": "test-sa", "roleArn": "test-role", "targetRoleArn": "test-target-role"}}
else:
    raise SystemExit(f"unexpected operation: {operation}")
print(json.dumps(result))
'''


class ClusterAccessCollector(unittest.TestCase):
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
            region, = evidence["regions"]
            return region

    def test_records_authentication_mode_and_identity_bindings(self):
        region = self.collect("complete")
        self.assertEqual(region["declared_clusters"], ["regional"])
        cluster, = region["clusters"]
        self.assertEqual(cluster["authentication_mode"], "api-and-config-map")
        entry, = cluster["entries"]
        self.assertEqual(entry["username"], "test-session")
        self.assertEqual(entry["policies"][0]["scope"], "cluster")
        self.assertEqual(cluster["pod_identities"][0]["target_role"], "test-target-role")

    def test_distinguishes_confirmed_absence_from_unreadable_inventory(self):
        region = self.collect("missing-cluster")
        self.assertEqual(region["missing_clusters"], ["regional"])
        region = self.collect("unknown-inventory")
        self.assertEqual(region["missing_clusters"], [])
        self.assertTrue(region["problems"])

    def test_unreadable_policy_preserves_other_identity_evidence(self):
        cluster, = self.collect("unknown-policies")["clusters"]
        self.assertTrue(cluster["problems"])
        self.assertIsNone(cluster["entries"][0]["policies"])
        self.assertEqual(cluster["authentication_mode"], "api-and-config-map")
        self.assertEqual(cluster["pod_identities"][0]["role"], "test-role")
