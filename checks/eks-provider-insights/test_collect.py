import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path


FOLDER = Path(__file__).resolve().parent
ROOT = FOLDER.parents[1]
AWS_BODY = '''
import json
import os
import sys

args = sys.argv[1:]
assert args[:5] == ["--profile", "test-reader", "--output", "json", "eks"], args
assert args[args.index("--region") + 1] == "us-east-1", args
assert "--no-paginate" not in args and "--max-items" not in args, args
mode = os.environ["FAKE_MODE"]
operation = args[5]
if operation == "list-clusters":
    result = {"clusters": [] if mode == "empty" else ["workload"]}
    if mode == "partial-inventory":
        result["nextToken"] = "more-clusters"
    if mode == "inventory-denied":
        sys.exit("AccessDenied")
elif operation == "describe-cluster-versions":
    assert "--include-all" in args
    result = {"clusterVersions": [{"clusterVersion": "1.33", "versionStatus": "EXTENDED_SUPPORT"}]}
    if mode == "catalogue-empty":
        result["clusterVersions"] = []
elif operation == "describe-cluster":
    assert args[args.index("--name") + 1] == "workload"
    result = {"cluster": {"name": "workload", "version": "1.33", "platformVersion": "eks.5"}}
elif operation == "list-insights":
    assert "--filter" not in args
    result = {"insights": [{"id": "simple", "name": "Readiness"}, {"id": "config", "name": "Configuration"}]}
elif operation == "describe-insight":
    insight_id = args[args.index("--id") + 1]
    if mode == "detail-denied" and insight_id == "simple":
        sys.exit("AccessDenied")
    result = {"insight": {"id": insight_id, "insightStatus": {"status": "ERROR" if insight_id == "config" else "PASSING"},
                          "lastRefreshTime": "2026-03-01T22:30:08+00:00",
                          "lastTransitionTime": "2026-02-01T04:31:03+00:00",
                          "resources": [{"arn": "irrelevant-provider-resource"}]}}
elif operation == "list-addons":
    result = {"addons": ["provider-addon"]}
elif operation == "describe-addon":
    result = {"addon": {"addonName": "provider-addon", "addonVersion": "v1.2.3-eksbuild.1"}}
elif operation == "describe-addon-versions":
    assert args[args.index("--kubernetes-version") + 1] == "1.33"
    assert args[args.index("--addon-name") + 1] == "provider-addon"
    compatible = {"clusterVersion": "1.33", "platformVersions": ["eks.6" if mode == "platform-mismatch" else "*"]}
    if mode == "unknown-platform":
        del compatible["platformVersions"]
    result = {"addons": [{"addonName": "provider-addon", "addonVersions": [{
        "addonVersion": "v1.2.3-eksbuild.1", "compatibilities": [compatible]}]}]}
else:
    raise ValueError(f"Unexpected AWS operation: {operation}")
print(json.dumps(result))
'''


class EksProviderInsightsCollector(unittest.TestCase):
    def collect(self, mode):
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary)
            aws = path / "aws"
            aws.write_text(f"#!{sys.executable}\n" + AWS_BODY)
            aws.chmod(0o700)
            output = path / "evidence.json"
            env = dict(os.environ, PATH=f"{temporary}:{os.environ['PATH']}", FAKE_MODE=mode,
                       RSC_OUT=str(output), RSC_CHECK=FOLDER.name, RSC_ENV="integration",
                       AWS_PROFILE="test-reader", RSC_LOOKUP_INTERVAL="0")
            result = subprocess.run([sys.executable, FOLDER / "collect", "regional"], cwd=ROOT, env=env,
                                    capture_output=True, text=True, timeout=15)
            self.assertEqual(result.returncode, 0, result.stderr)
            evidence = json.loads(output.read_text())
            self.assertEqual((evidence["check"], evidence["target"]), (FOLDER.name, "regional"))
            self.assertNotIn("irrelevant-provider-resource", output.read_text())
            region, = evidence["regions"]
            return region

    def test_reads_insight_details_and_installed_versions(self):
        region = self.collect("complete")
        self.assertEqual(region["problems"], [])
        cluster, = region["clusters"]
        self.assertEqual(cluster["support"], "extended")
        self.assertEqual(cluster["addons"][0]["support"], "supported")
        self.assertEqual([insight["status"] for insight in cluster["insights"]], ["error", "passing"])
        self.assertEqual(cluster["insights"][0]["refreshed_at"], "2026-03-01T22:30:08Z")

    def test_empty_inventory_can_be_distinguished_from_failed_or_partial_reads(self):
        empty = self.collect("empty")
        self.assertEqual((empty["clusters"], empty["problems"]), ([], []))
        for mode in ("partial-inventory", "inventory-denied"):
            missing = self.collect(mode)
            self.assertEqual(missing["clusters"], [])
            self.assertEqual(missing["problems"], ["could not read cluster inventory"])

    def test_failed_insight_read_does_not_discard_other_findings(self):
        cluster, = self.collect("detail-denied")["clusters"]
        self.assertEqual(cluster["problems"], ["could not read details for insight Readiness (simple)"])
        self.assertEqual([insight["status"] for insight in cluster["insights"]], ["error"])
        self.assertEqual(cluster["addons"][0]["support"], "supported")

    def test_distinguishes_unsupported_addons_from_missing_provider_information(self):
        cluster, = self.collect("platform-mismatch")["clusters"]
        self.assertEqual(cluster["addons"][0]["support"], "unsupported")
        cluster, = self.collect("unknown-platform")["clusters"]
        self.assertEqual(cluster["addons"][0]["support"], "unknown")
        cluster, = self.collect("catalogue-empty")["clusters"]
        self.assertEqual(cluster["support"], "unknown")
