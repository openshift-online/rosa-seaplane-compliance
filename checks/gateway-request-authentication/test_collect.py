import json
import os
import subprocess
import sys
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

FOLDER = Path(__file__).resolve().parent
ROOT = FOLDER.parents[1]
CHECK = FOLDER.name

AWS_BODY = '''
import json
import os
import sys

args = sys.argv[1:]
mode = os.environ["FAKE_MODE"]
assert args[:4] == ["--profile", "test-reader", "--output", "json"], args
if args[4:6] == ["logs", "start-query"]:
    assert args[args.index("--log-group-name") + 1] == "/aws/api-gateway/regional/prod/access"
    assert "stats count(*) as requests" in args[args.index("--query-string") + 1]
    print(json.dumps({"queryId": "fixture-query"}))
elif args[4:6] == ["logs", "get-query-results"]:
    counts = dict(requests="3", integrated_requests="2", missing_caller="1",
                  unclassified_requests="0", forbidden="2", throttled="0", server_errors="0")
    if mode == "logs-failed":
        print(json.dumps({"status": "Failed"}))
    else:
        print(json.dumps({"status": "Complete", "statistics": {"recordsMatched": 3},
                          "results": [[{"field": k, "value": v} for k, v in counts.items()]]}))
elif args[4:6] == ["cloudwatch", "get-metric-statistics"]:
    assert "Name=ApiName,Value=regional-api" in args and "Name=Stage,Value=prod" in args
    assert args[args.index("--statistics") + 1] == "SampleCount"
    start = args[args.index("--start-time") + 1].replace("Z", "+00:00")
    points = [] if mode == "metric-missing" else [{"Timestamp": start, "SampleCount": 3.0}]
    print(json.dumps({"Datapoints": points}))
else:
    raise ValueError(f"Unexpected AWS operation: {args[4:6]}")
'''


class GatewayCollector(unittest.TestCase):
    def collect(self, mode):
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary)
            aws = path / "aws"
            aws.write_text(f"#!{sys.executable}\n" + AWS_BODY)
            aws.chmod(0o700)
            out = path / "evidence.json"
            day = (datetime.now(timezone.utc).date() - timedelta(days=2)).isoformat()
            env = dict(os.environ, PATH=f"{temporary}:{os.environ['PATH']}", FAKE_MODE=mode,
                       RSC_OUT=str(out), RSC_CHECK=CHECK, RSC_ENV="integration", RSC_DATE=day,
                       AWS_PROFILE="test-reader", RSC_LOOKUP_INTERVAL="0")
            result = subprocess.run([sys.executable, FOLDER / "collect", "regional"], cwd=ROOT, env=env,
                                    capture_output=True, text=True, timeout=15)
            self.assertEqual(result.returncode, 0, result.stderr)
            evidence = json.loads(out.read_text())
            self.assertEqual((evidence["check"], evidence["target"], evidence["covers_date"]),
                             (CHECK, "regional", day))
            region, = evidence["regions"]
            return region

    def test_reads_counts_from_both_sources(self):
        region = self.collect("complete")
        self.assertEqual(region["metric_count"], 3)
        self.assertEqual(region["access_logs"]["requests"], 3)
        self.assertEqual(region["access_logs"]["missing_caller"], 1)
        self.assertEqual(region["problems"], [])

    def test_log_query_failure_has_no_access_log_counts(self):
        region = self.collect("logs-failed")
        self.assertIsNone(region["access_logs"])
        self.assertEqual(region["metric_count"], 3)
        self.assertTrue(region["problems"])

    def test_missing_metric_preserves_the_log_observation(self):
        region = self.collect("metric-missing")
        self.assertIsNone(region["metric_count"])
        self.assertEqual(region["access_logs"]["missing_caller"], 1)
        self.assertTrue(region["problems"])
