import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path


FOLDER = Path(__file__).resolve().parent
ROOT = FOLDER.parents[1]

FAKE_AWS = '''
import json
import os
import sys
from pathlib import Path

args = sys.argv[1:]
mode = os.environ["FAKE_MODE"]
assert args[:4] == ["--profile", "test-reader", "--output", "json"], args
assert args[-2:] == ["--region", "us-east-1"], args
family, operation = args[4:6]
with Path(os.environ["FAKE_CALLS"]).open("a") as trace:
    trace.write(json.dumps(args[4:]) + "\\n")
if operation == "describe-instances":
    assert "Name=instance-state-name,Values=running" in args
    tags = [{"Key": "aws:ec2launchtemplate:id", "Value": "lt-sample"},
            {"Key": "aws:ec2launchtemplate:version", "Value": "7"},
            {"Key": "karpenter.sh/nodepool", "Value": "worker"}]
    result = {"Reservations": [{"Instances": [
        {"InstanceId": "i-first", "MetadataOptions": {"HttpTokens": "optional", "State": "applied"}, "Tags": tags},
        {"InstanceId": "i-second", "MetadataOptions": {"HttpTokens": "required", "State": "applied"},
         "Tags": tags if mode != "partial" else tags[-1:]},
        {"InstanceId": "i-bare", "MetadataOptions": {"HttpTokens": "required", "State": "applied"}},
    ]}]}
elif operation == "describe-launch-template-versions":
    assert args[args.index("--versions") + 1] == "7", args
    if mode == "partial":
        print("An error occurred (UnauthorizedOperation)", file=sys.stderr)
        sys.exit(1)
    if mode == "retired":
        print("An error occurred (InvalidLaunchTemplateId.NotFound)", file=sys.stderr)
        sys.exit(1)
    result = {"LaunchTemplateVersions": [{"LaunchTemplateId": "lt-sample", "VersionNumber": 7,
                                         "LaunchTemplateData": {"MetadataOptions": {"HttpTokens": "required"}}}]}
elif operation == "list-clusters":
    result = {"clusterArns": [] if mode == "empty" else ["cluster/sample"]}
elif operation == "list-services":
    result = {"serviceArns": ["service/sample/active", "service/sample/idle"]}
elif operation == "describe-services":
    result = {"services": [
        {"serviceArn": "service/sample/active", "taskDefinition": "task-definition/app:9", "runningCount": 3,
         "deployments": [{"taskDefinition": "task-definition/app:8", "runningCount": 2},
                         {"taskDefinition": "task-definition/app:9", "runningCount": 1},
                         {"taskDefinition": "task-definition/app:7", "runningCount": 0}]},
        {"serviceArn": "service/sample/idle", "taskDefinition": "task-definition/idle:1", "runningCount": 0},
    ]}
elif operation == "describe-task-definition":
    revision = args[args.index("--task-definition") + 1]
    old = revision.endswith(":8")
    container = {"name": "worker", "privileged": True} if old else {"name": "worker", "readonlyRootFilesystem": True}
    result = {"taskDefinition": {"taskDefinitionArn": revision, "networkMode": "host" if old else "awsvpc",
                                 "pidMode": "task", "containerDefinitions": [container]}}
else:
    raise ValueError(f"unexpected operation: {family} {operation}")
print(json.dumps(result))
'''


class ComputeCollector(unittest.TestCase):
    def collect(self, mode):
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary)
            aws = path / "aws"
            aws.write_text(f"#!{sys.executable}\n" + FAKE_AWS)
            aws.chmod(0o700)
            out, trace = path / "evidence.json", path / "calls.jsonl"
            env = dict(os.environ, PATH=f"{temporary}:{os.environ['PATH']}", FAKE_MODE=mode, FAKE_CALLS=str(trace),
                       RSC_OUT=str(out), RSC_CHECK=FOLDER.name, RSC_ENV="integration", AWS_PROFILE="test-reader",
                       RSC_LOOKUP_INTERVAL="0")
            result = subprocess.run([sys.executable, FOLDER / "collect", "regional"], cwd=ROOT, env=env,
                                    capture_output=True, text=True, timeout=15)
            self.assertEqual(result.returncode, 0, result.stderr)
            evidence = json.loads(out.read_text())
            self.assertEqual((evidence["check"], evidence["target"]), (FOLDER.name, "regional"))
            region, = evidence["regions"]
            return region, [json.loads(line) for line in trace.read_text().splitlines()]

    def test_exact_template_and_running_service_revisions(self):
        region, calls = self.collect("complete")
        self.assertEqual(region["problems"], [])
        self.assertFalse(region["instances"][0]["metadata_tokens_required"])
        self.assertTrue(region["instances"][0]["karpenter"])
        self.assertIsNone(region["instances"][2]["launch_template"])
        self.assertEqual(region["launch_templates"], [{"id": "lt-sample", "version": 7, "metadata_tokens_required": True}])
        self.assertEqual(sum(call[1] == "describe-launch-template-versions" for call in calls), 1)
        self.assertEqual(region["services"][0]["revisions"], ["app:8", "app:9"])
        self.assertEqual([task["revision"] for task in region["task_definitions"]], ["app:8", "app:9"])
        old, primary = region["task_definitions"]
        self.assertEqual(old["host_namespaces"], ["network"])
        self.assertEqual(old["containers"], [{"name": "worker", "privileged": True, "read_only_root": False}])
        self.assertEqual(primary["containers"], [{"name": "worker", "privileged": False, "read_only_root": True}])

    def test_missing_launch_sources_preserve_observed_settings(self):
        region, _ = self.collect("partial")
        self.assertIn("i-second: launch-template lineage is incomplete", region["problems"])
        self.assertIn("lt-sample version 7: describe-launch-template-versions failed", region["problems"])
        self.assertFalse(region["instances"][0]["metadata_tokens_required"])
        self.assertEqual(region["launch_templates"], [])
        self.assertEqual(len(region["task_definitions"]), 2)

    def test_retired_karpenter_template_uses_observed_instance_settings(self):
        region, _ = self.collect("retired")
        self.assertEqual(region["problems"], [])
        self.assertFalse(region["instances"][0]["metadata_tokens_required"])
        self.assertEqual(region["launch_templates"], [
            {"id": "lt-sample", "version": 7, "retired": True, "metadata_tokens_required": None},
        ])

    def test_verified_empty_service_inventory_is_complete(self):
        region, _ = self.collect("empty")
        self.assertEqual(region["problems"], [])
        self.assertEqual(region["services"], [])
        self.assertEqual(region["task_definitions"], [])
