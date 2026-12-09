import json
import os
import subprocess
import sys
import tempfile
import unittest
from collections import defaultdict
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import patch


FOLDER = Path(__file__).resolve().parent
ROOT = FOLDER.parents[1]
sys.path.insert(0, str(ROOT / "tests"))
from cluster_activity_fakes import install_register

sys.path.insert(0, str(ROOT))
from collectors.aws import cluster_activity, namespace_cleanup, zoa
from lib.day_window import parse_time

TOTALS = {"kubernetes_writes": 0, "zoa_identity_writes": 0, "namespace_cleanup_writes": 0,
          **json.loads((FOLDER / "fixtures" / "pass.json").read_text())["regions"][0]["clusters"][0]["audit"]["totals"]}
ACTIVITY = {"writes": 2, "iam_writes": 1, "unattributed_writes": 1, "sensitive_writes": 1}
SENTINEL = "synthetic-unexpected-record-body"
AWS = r'''
import json
import os
import sys
from datetime import datetime, timedelta, timezone

args = sys.argv[1:]
assert args[:4] == ["--profile", "test-reader", "--output", "json"]
operation = tuple(args[4:6])
if operation[0] != "sts":
    assert args[args.index("--region") + 1] == "us-east-1"
mode = os.environ["FIXTURE_MODE"]
account = "1" * 12
execution = "9fb2bc32-bced-4cbd-97d1-1b4c767bc399"
day = os.environ["RSC_DATE"]
if operation == ("eks", "list-clusters"):
    result = {"clusters": ["regional"]}
elif operation == ("eks", "describe-cluster"):
    result = {"cluster": {"name": "regional", "logging": {"clusterLogging": [{"types": ["audit"], "enabled": True}]}}}
elif operation == ("logs", "start-query"):
    assert args[args.index("--log-group-name") + 1] == "/aws/eks/regional/cluster"
    ql = args[args.index("--query-string") + 1]
    assert "kube-apiserver-audit-" in ql
    assert "display @message" not in ql and "requestObject" not in ql
    if mode == "access-denied":
        sys.exit("AccessDeniedException")
    if "display audit_id" in ql:
        assert mode == "zoa-link" and "filter write = 1" in ql
        result = {"queryId": "zoa-query"}
    elif "stats count(*) as count by actor_id" in ql:
        assert "object_name" in ql
        result = {"queryId": "groups-query"}
    else:
        assert "stats " in ql and "bin(1h)" in ql
        result = {"queryId": "test-query"}
elif operation == ("logs", "get-query-results") and "zoa-query" in args:
    event = {"actor_id": f"iam:arn:aws:iam::{account}:role/regional-zoa-lambda",
             "impersonated_user": f"system:serviceaccount:zoa-jobs:zoa-exec-{execution}",
             "verb": "patch", "api_group": "apps", "resource": "deployments", "object_namespace": "example"}
    events = [dict(event, audit_id="matching-audit-id", received_at=f"{day}T01:10:01Z"),
              dict(event, audit_id="late-audit-id", received_at=f"{day}T01:10:15Z")]
    result = {"status": "Complete", "statistics": {"recordsMatched": 2},
              "results": [[{"field": key, "value": value} for key, value in item.items()] for item in events]}
elif operation == ("logs", "get-query-results") and "groups-query" in args:
    target = {"api_group": "apps", "resource": "deployments", "object_namespace": "example",
              "object_name": "example-server", "subresource": "", "verb": "patch",
              "interactive": "0", "node_authenticated": "0", "impersonated_user": "", "count": "1"}
    groups = [dict(target, actor_id="kubernetes:example"), dict(target, actor_id="")]
    result = {"status": "Complete", "statistics": {"recordsMatched": 2},
              "results": [[{"field": key, "value": value} for key, value in item.items()] for item in groups]}
elif operation == ("logs", "get-query-results"):
    assert args[args.index("--query-id") + 1] == "test-query"
    counters = json.loads(os.environ["FIXTURE_TOTALS"])
    day = datetime.fromisoformat(day).replace(tzinfo=timezone.utc)
    hours = range(1, 24) if mode == "missing-hour" else range(24)
    rows = []
    for hour in hours:
        start = (day + timedelta(hours=hour)).strftime("%Y-%m-%d %H:%M:%S.000")
        row = dict(counters, hour=start, records=2, audit_events=2)
        if hour == 1:
            row.update(json.loads(os.environ["FIXTURE_ACTIVITY"]))
        if mode == "raw-field":
            row["@message"] = os.environ["FIXTURE_SENTINEL"]
        rows.append([{"field": key, "value": str(value)} for key, value in row.items()])
    result = {"status": "Complete", "statistics": {"recordsMatched": len(rows) * 2}, "results": rows}
elif operation == ("sts", "get-caller-identity"):
    result = {"Account": account}
elif operation == ("dynamodb", "get-item"):
    assert args[args.index("--table-name") + 1] == "regional-zoa-executions"
    assert json.loads(args[args.index("--key") + 1]) == {"executionId": {"S": execution}}
    aliases = json.loads(args[args.index("--expression-attribute-names") + 1])
    assert {"approvedBy", "revision"} <= set(aliases.values()) and "params" not in aliases.values()
    item = {"executionId": execution, "targetCluster": "regional", "executionMode": "sync",
            "scope": "kube", "action": "example-action", "operator": os.environ["FIXTURE_SENTINEL"],
            "status": "succeeded", "dispatchedAt": f"{day}T01:10:00Z", "completedAt": f"{day}T01:10:10Z",
            "revision": "a" * 40}
    result = {"Item": {field: {"S": value} for field, value in item.items()}}
else:
    raise SystemExit(f"unexpected operation: {operation}")
print(json.dumps(result))
'''


class AuditCollector(unittest.TestCase):
    def collect(self, mode):
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            install_register(directory)
            aws = directory / "aws"
            aws.write_text(f"#!{sys.executable}\n" + AWS)
            aws.chmod(0o700)
            output = directory / "evidence.json"
            day = (datetime.now(timezone.utc).date() - timedelta(days=2)).isoformat()
            activity = {**ACTIVITY, "zoa_identity_writes": 2} if mode == "zoa-link" else ACTIVITY
            env = dict(os.environ, PATH=f"{directory}:{os.environ['PATH']}", FIXTURE_MODE=mode, RSC_CHECK=FOLDER.name,
                       FIXTURE_TOTALS=json.dumps(TOTALS), FIXTURE_ACTIVITY=json.dumps(activity), FIXTURE_SENTINEL=SENTINEL,
                       RSC_OUT=str(output), RSC_ENV="integration", RSC_DATE=day, AWS_PROFILE="test-reader",
                       RSC_LOOKUP_INTERVAL="0")
            result = subprocess.run([sys.executable, FOLDER / "collect", "regional"], cwd=ROOT, env=env,
                                    capture_output=True, text=True, timeout=15)
            self.assertEqual(result.returncode, 0, result.stderr)
            evidence = output.read_text()
            self.assertNotIn(SENTINEL, evidence)
            doc = json.loads(evidence)
            self.assertEqual((doc["check"], doc["target"], doc["covers_date"]), (FOLDER.name, "regional", day))
            return doc["regions"][0]["clusters"][0]

    def test_reads_all_positive_hours_and_interpretable_counters(self):
        cluster = self.collect("complete")
        self.assertEqual(cluster["problems"], [])
        audit = cluster["audit"]
        self.assertEqual(len(audit["positive_hours"]), 24)
        self.assertEqual(audit["missing_hours"], [])
        self.assertEqual(audit["totals"], {**TOTALS, **ACTIVITY})
        groups = audit["write_review"]["groups"]
        self.assertEqual(sum(group["count"] for group in groups), 2)
        self.assertEqual(groups[0]["target"]["name"], "example-server")
        self.assertEqual(groups[1]["actor"], "")

    def test_missing_hour_is_recorded_separately_from_observed_activity(self):
        audit = self.collect("missing-hour")["audit"]
        self.assertEqual(len(audit["positive_hours"]), 23)
        self.assertEqual(len(audit["missing_hours"]), 1)
        self.assertTrue(audit["missing_hours"][0].endswith("T00:00:00Z"))
        self.assertEqual(audit["totals"], {**TOTALS, **ACTIVITY})

    def test_links_zoa_write_in_execution_window_without_counting_it_as_approved(self):
        cluster = self.collect("zoa-link")
        self.assertEqual(cluster["problems"], [])
        audit = cluster["audit"]
        first, late = audit["zoa"]["writes"]
        self.assertEqual(first["execution"]["action"], "example-action")
        self.assertEqual(first["execution"]["revision"], "a" * 40)
        self.assertFalse(first["execution"]["approver_recorded"])
        self.assertIsNone(late["execution"])
        self.assertIn("time", late["problem"])
        self.assertTrue(all("lifecycle" not in group for group in audit["write_review"]["groups"]))

    def test_denied_query_keeps_coverage_unknown(self):
        cluster = self.collect("access-denied")
        self.assertIsNone(cluster["audit"])
        self.assertEqual(cluster["problems"], ["audit log query access denied"])

    def test_unexpected_columns_are_discarded(self):
        cluster = self.collect("raw-field")
        self.assertIsNone(cluster["audit"])
        self.assertEqual(cluster["problems"], ["unexpected audit summary fields"])


class ReviewedWrites(unittest.TestCase):
    def test_separates_individual_events_from_their_group_without_double_counting(self):
        start, cutoff, end = ("2026-12-07T00:00:00Z", "2026-12-07T12:00:00Z", "2026-12-08T00:00:00Z")
        window = {"start": start, "end": end}
        actor = "kubernetes:system:serviceaccount:test:example"
        scope = {"id": "controller", "kind": "controller-write", "actor": actor, "starts": start, "expires": cutoff,
                 "verbs": ["update"], "target": {"api-group": "coordination.k8s.io", "resource": "leases",
                                                "subresource": "", "namespace": "test", "name": "leader"}}
        base = {"actor_id": actor, "impersonated_user": "", "verb": "update", "interactive": "0",
                "node_authenticated": "0", "api_group": "coordination.k8s.io", "resource": "leases",
                "subresource": "", "object_namespace": "test"}

        def result(*rows):
            return {"rows": [dict(row) for row in rows],
                    "statistics": {"recordsMatched": sum(int(row.get("count", 1)) for row in rows)}}

        present = dict(base, object_name="leader", count="3")
        different_target = dict(present, object_name="unreviewed", count="1")
        outside_window = dict(present, count="2")
        early = datetime.fromisoformat(start).timestamp() * 1000
        late = datetime.fromisoformat(cutoff).timestamp() * 1000
        duplicates_controller = dict(base, object_name="leader", audit_id="10", timestamp_ms=str(int(early)))
        reviewed_operator = dict(base, object_name="leader", audit_id="20", timestamp_ms=str(int(late)))
        independently_verified = dict(base, object_name="unreviewed", audit_id="30", timestamp_ms=str(int(early)),
                                      lifecycle={"kind": "temporary-access", "audit_id": "grant"})
        overlapping_lifecycle = dict(independently_verified, lifecycle={"kind": "namespace-teardown", "audit_id": "delete"})
        entries = [scope, dict(scope, id="first", kind="operator-write", expires=end, **{"audit-id": "10"}),
                   dict(scope, id="second", kind="operator-write", expires=end, **{"audit-id": "20"})]

        with patch.object(cluster_activity.logs_insights, "query") as query:
            query.side_effect = [result(present, different_target), result(outside_window),
                                 result(duplicates_controller, reviewed_operator)]
            evidence = cluster_activity.collect_writes(
                object(), "us-east-1", "group", window, "fields @timestamp", 6, entries,
                verified=[duplicates_controller, independently_verified, overlapping_lifecycle])

        groups = evidence["groups"]
        self.assertEqual(sum(group["count"] for group in groups), 6)
        individual = {group["audit_id"]: group for group in groups if "audit_id" in group}
        self.assertEqual(set(individual), {"10", "20", "30"})
        self.assertTrue(all(group["count"] == 1 for group in individual.values()))
        self.assertEqual(individual["30"]["lifecycle"], independently_verified["lifecycle"])
        self.assertEqual(individual["20"]["start"], cutoff)
        self.assertEqual([(group["start"], group["count"]) for group in groups if "audit_id" not in group],
                         [(start, 2), (cutoff, 1)])
        self.assertEqual(evidence["controller_scopes"][actor]["leases"][0]["id"], "controller")
        first, second, exact = [call.kwargs for call in query.call_args_list]
        self.assertEqual((first["start"], first["end"], second["start"], second["end"]), (start, cutoff, cutoff, end))
        self.assertIn("object_name", first["expression"])
        self.assertNotIn(actor, first["expression"])
        self.assertIn('filter e.auditID in ["10", "20"]', exact["expression"])

    def test_namespace_cleanup_requires_the_same_uid_to_be_finalized(self):
        def event(audit_id, second, **fields):
            at = f"2026-12-07T01:10:{second:02d}Z"
            return dict(audit_id=audit_id, received_at=at, completed_at=at,
                        actor_id=namespace_cleanup.NAMESPACE_CONTROLLER, impersonated_user="", **fields)

        phase = {"uid": "original-uid", "deletion_at": "2026-12-07T01:10:01Z", "phase": "Terminating"}
        delete = event("delete", 1, resource="namespaces", object_name="example", verb="delete", **phase)
        cleanup = event("prune", 2, resource="secrets", object_namespace="example", verb="deletecollection")
        status = event("status", 3, resource="namespaces", object_name="example", verb="update", subresource="status", **phase)
        garbage = dict(event("gc", 3, resource="pods", object_namespace="example", verb="delete", subresource=""),
                       actor_id=namespace_cleanup.GARBAGE_COLLECTOR)
        finalize = event("finalize", 4, resource="namespaces", object_name="example", verb="update",
                         subresource="finalize", has_finalizers="0", **phase)
        outside = event("later", 5, resource="secrets", object_namespace="example", verb="deletecollection")
        later_garbage = dict(garbage, audit_id="later-gc", received_at=outside["received_at"], completed_at=outside["completed_at"])
        matches = namespace_cleanup.matched_deletions(
            [outside, later_garbage, finalize, cleanup, status, garbage, delete], include_lifecycle=True)
        self.assertEqual([match["audit_id"] for match in matches], ["prune", "status", "gc", "finalize"])
        self.assertEqual(namespace_cleanup.matched_deletions(
            [delete, cleanup, dict(finalize, uid="different")], include_lifecycle=True), [])

    def test_temporary_grant_pair_must_match_actor_uid_and_execution_interval(self):
        granted = parse_time("2026-12-07T01:10:02Z")
        revoked = parse_time("2026-12-07T01:10:05Z")
        actor = "iam:test-role"
        create = dict(verb="create", actor_id=actor, impersonated_user="", uid="created-uid",
                      completed_at="2026-12-07T01:10:01Z")
        delete = dict(verb="delete", actor_id=actor, impersonated_user="", uid="created-uid",
                      received_at="2026-12-07T01:10:04Z")
        self.assertEqual(zoa._temporary_pair([create, delete], actor, granted, revoked), [create, delete])
        self.assertEqual(zoa._temporary_pair([create, dict(delete, uid="recreated-uid")], actor, granted, revoked), [])
        self.assertEqual(zoa._temporary_pair(
            [create, dict(delete, received_at="2026-12-07T01:10:06Z")], actor, granted, revoked), [])
        self.assertEqual(zoa._temporary_pair([create, delete], actor, granted, revoked, after_grant=True), [])
        job = dict(create, completed_at="2026-12-07T01:10:03Z")
        self.assertEqual(zoa._temporary_pair([job, delete], actor, granted, revoked, after_grant=True), [job, delete])

    def test_async_cleanup_requires_the_jobs_secret_reference_and_owner_uid(self):
        granted = parse_time("2026-12-07T01:10:01Z")
        revoked = parse_time("2026-12-07T01:10:10Z")
        actor = "iam:example-executor"
        by_target = defaultdict(list)

        def write(audit_id, verb, uid, second, **fields):
            at = f"2026-12-07T01:10:{second:02d}Z"
            return dict(audit_id=audit_id, verb=verb, uid=uid, actor_id=actor, impersonated_user="",
                        received_at=at, completed_at=at, **fields)

        job = write("job-create", "create", "job-uid", 3, service_account="zoa-exec-example",
                    credential_secret="zoa-creds-example")
        job_delete = write("job-delete", "delete", "job-uid", 5)
        secret = write("secret-create", "create", "", 2)
        secret_delete = write("secret-delete", "delete", "", 4)
        by_target["jobs", "zoa-jobs", "zoa-example"] = [job, job_delete]
        by_target["secrets", "zoa-jobs", "zoa-creds-example"] = [secret, secret_delete]
        early = write("early-pod", "delete", "early-uid", 4, owner_name="zoa-example")
        pod = write("pod", "delete", "pod-uid", 6, owner_name="zoa-example")
        pods = defaultdict(list, {"job-uid": [early, pod], "other-uid": [pod]})

        def verified():
            return zoa._async_job_resources(by_target, pods, actor, "example", "zoa-exec-example",
                                            granted, revoked, revoked)

        self.assertEqual(verified(), [job, job_delete, pod, secret, secret_delete])
        by_target["jobs", "zoa-jobs", "zoa-example"] = [dict(job, credential_secret="other"), job_delete]
        self.assertEqual([row["audit_id"] for row in verified()], ["job-create", "job-delete", "pod"])
