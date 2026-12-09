import json
import os
import subprocess
import sys
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import patch


FOLDER = Path(__file__).resolve().parent
ROOT = FOLDER.parents[1]
sys.path.insert(0, str(ROOT / "tests"))
from cluster_activity_fakes import install_register

sys.path.insert(0, str(ROOT))
from collectors.aws import service_audit, zoa
from collectors.aws.cluster_activity import binding_matches

TOTALS = json.loads((FOLDER / "fixtures" / "pass.json").read_text())["regions"][0]["clusters"][0]["audit"]["totals"]
ACTIVITY = {"legacy_tokens_used": 1, "network_policy_deletions": 1}
SENTINEL = "synthetic-unexpected-record-body"
AWS = r'''
import json
import os
import sys
from datetime import datetime, timedelta, timezone

args = sys.argv[1:]
assert args[:4] == ["--profile", "test-reader", "--output", "json"]
assert args[args.index("--region") + 1] == "us-east-1"
operation = tuple(args[4:6])
mode = os.environ["FIXTURE_MODE"]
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
    if "as has_finalizers" in ql:
        result = {"queryId": "cleanup-query"}
    elif "display audit_id" in ql:
        assert mode == "binding-detail" and "e.responseObject.roleRef" in ql
        result = {"queryId": "binding-query"}
    else:
        assert "stats " in ql and "bin(1h)" in ql
        result = {"queryId": "test-query"}
elif operation == ("logs", "get-query-results") and "cleanup-query" in args:
    day = os.environ["RSC_DATE"]
    controller = "kubernetes:system:serviceaccount:kube-system:namespace-controller"
    namespace = {"resource": "namespaces", "object_name": "example", "uid": "namespace-uid",
                 "phase": "Terminating", "deletion_at": f"{day}T01:00:00Z"}
    rows = [
        dict(namespace, audit_id="delete-namespace", verb="delete", received_at=f"{day}T01:00:00Z",
             completed_at=f"{day}T01:00:01Z"),
        dict(audit_id="delete-policies", resource="networkpolicies", object_namespace="example",
             verb="deletecollection", actor_id=controller, received_at=f"{day}T01:00:02Z",
             completed_at=f"{day}T01:00:03Z"),
        dict(namespace, audit_id="finalize-namespace", verb="update", subresource="finalize",
             actor_id=controller, has_finalizers="1" if mode == "still-terminating" else "0",
             received_at=f"{day}T01:00:04Z", completed_at=f"{day}T01:00:05Z"),
    ]
    result = {"status": "Complete", "statistics": {"recordsMatched": len(rows)},
              "results": [[{"field": key, "value": value} for key, value in row.items()] for row in rows]}
elif operation == ("logs", "get-query-results") and "binding-query" in args:
    timestamp = datetime.fromisoformat(os.environ["RSC_DATE"]).replace(tzinfo=timezone.utc)
    row = {"audit_id": "sample-audit-id", "timestamp_ms": str(int(timestamp.timestamp()) * 1000),
           "actor_id": "kubernetes:system:serviceaccount:example:controller", "verb": "patch",
           "resource": "rolebindings", "object_namespace": "example", "object_name": "example-binding",
           "role_name": "example-role", "role_kind": "Role", "role_group": "rbac.authorization.k8s.io",
           "subjects": '[{"kind":"ServiceAccount","name":"example","namespace":"example"}]'}
    result = {"status": "Complete", "statistics": {"recordsMatched": 1},
              "results": [[{"field": key, "value": value} for key, value in row.items()]]}
elif operation == ("logs", "get-query-results"):
    assert args[args.index("--query-id") + 1] == "test-query"
    counters = json.loads(os.environ["FIXTURE_TOTALS"])
    day = datetime.fromisoformat(os.environ["RSC_DATE"]).replace(tzinfo=timezone.utc)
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
            env = dict(os.environ, PATH=f"{directory}:{os.environ['PATH']}", FIXTURE_MODE=mode, RSC_CHECK=FOLDER.name,
                       FIXTURE_TOTALS=json.dumps(TOTALS), FIXTURE_ACTIVITY=json.dumps(
                           {**ACTIVITY, "rbac_binding_changes": 1} if mode == "binding-detail" else ACTIVITY),
                       FIXTURE_SENTINEL=SENTINEL,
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
        self.assertEqual(audit["namespace_cleanup"], [{"namespace": "example", "audit_id": "delete-policies",
                                                       "namespace_delete_id": "delete-namespace",
                                                       "namespace_finalize_id": "finalize-namespace"}])

    def test_namespace_with_remaining_finalizers_does_not_close_review(self):
        audit = self.collect("still-terminating")["audit"]
        self.assertEqual(audit["namespace_cleanup"], [])

    def test_missing_hour_is_recorded_separately_from_observed_activity(self):
        audit = self.collect("missing-hour")["audit"]
        self.assertEqual(len(audit["positive_hours"]), 23)
        self.assertEqual(len(audit["missing_hours"]), 1)
        self.assertTrue(audit["missing_hours"][0].endswith("T00:00:00Z"))
        self.assertEqual(audit["totals"], {**TOTALS, **ACTIVITY})

    def test_retains_binding_result_for_review(self):
        cluster = self.collect("binding-detail")
        self.assertEqual(cluster["problems"], [])
        change, = cluster["audit"]["binding_changes"]
        self.assertEqual(change["audit_id"], "sample-audit-id")
        self.assertEqual(change["role_ref"]["name"], "example-role")
        self.assertEqual(change["subjects"][0]["name"], "example")
        self.assertIsNone(change["approved_by"])
        approval = {
            "actor": change["actor"], "starts": change["time"], "expires": "9999-12-31T23:59:59Z",
            "verbs": ["patch"], "target": {key: change[key] for key in ("resource", "namespace", "name")},
            "role-ref": change["role_ref"], "subjects": list(reversed(change["subjects"])),
        }
        self.assertTrue(binding_matches(approval, change))
        self.assertFalse(binding_matches({**approval, "expires": change["time"]}, change))
        self.assertFalse(binding_matches({**approval, "subjects": []}, change))
        self.assertFalse(binding_matches(approval, {**change, "impersonated_user": "example-operator"}))

    def test_denied_query_keeps_coverage_unknown(self):
        cluster = self.collect("access-denied")
        self.assertIsNone(cluster["audit"])
        self.assertEqual(cluster["problems"], ["audit log query access denied"])

    def test_unexpected_columns_are_discarded(self):
        cluster = self.collect("raw-field")
        self.assertIsNone(cluster["audit"])
        self.assertEqual(cluster["problems"], ["unexpected audit summary fields"])


class ReviewedControllerChanges(unittest.TestCase):
    def test_temporary_binding_requires_the_released_role_rules_and_cleanup(self):
        execution_id = "7f6a90a4-07c7-41e2-a8a0-7ee6d5176196"
        name = f"zoa-exec-{execution_id}"
        account = "1" * 12
        actor = f"iam:arn:aws:iam::{account}:role/example-zoa-lambda"
        role = {"apiGroup": "rbac.authorization.k8s.io", "kind": "Role", "name": name}
        rules = [{"apiGroups": [""], "resources": ["pods"], "verbs": ["get"]}]
        window = {"start": "2026-12-07T00:00:00Z", "end": "2026-12-08T00:00:00Z"}
        change = {"audit_id": "binding", "time": window["start"], "received_at": "2026-12-07T00:00:00.600Z",
                  "actor": actor, "impersonated_user": "", "verb": "create", "role_ref": role, "name": name,
                  "resource": "rolebindings", "namespace": "example", "approved_by": None,
                  "subjects": [{"kind": "ServiceAccount", "name": name, "apiGroup": "", "namespace": "zoa-jobs"}]}
        scope = {"id": "test-zoa-binding", "actor": actor, "starts": window["start"], "expires": window["end"],
                 "target": {"resource": "rolebindings", "namespace": "example"},
                 "zoa-action": {"name": "example_action", "revision": "a" * 40, "approval": "none", "role-rules": rules}}
        execution = {"revision": "a" * 7, "targetCluster": "example", "executionMode": "sync", "scope": "kube",
                     "operator": "example", "action": "example_action", "status": "succeeded",
                     "dispatchedAt": window["start"], "completedAt": "2026-12-07T00:00:03Z"}
        role_event = {"resource": "roles", "object_namespace": "example", "object_name": name, "actor_id": actor}
        created = dict(role_event, audit_id="role-create", uid="role-uid", verb="create",
                       received_at="2026-12-07T00:00:00.300Z", completed_at="2026-12-07T00:00:00.400Z",
                       rules=json.dumps(rules))
        deleted = dict(role_event, audit_id="role-delete", verb="delete", received_at="2026-12-07T00:00:02Z")
        for rows, expected in (([created, deleted], scope["id"]), ([created], None),
                               ([dict(created, rules=json.dumps([dict(rules[0], verbs=["get", "delete"])])), deleted], None)):
            with self.subTest(expected=expected), patch.object(zoa, "read_execution", return_value=execution), \
                    patch.object(zoa.logs_insights, "query", return_value={"rows": rows}):
                event = dict(change)
                zoa.classify_bindings(object(), object(), "us-east-1", "example", "table", window, "", [event], [scope])
                self.assertEqual(event["approved_by"], expected)

    def test_router_exposure_requires_the_exact_owner_and_scheme(self):
        owner_uid = "e75b762c-d4ba-4961-a681-19aabd20679c"
        start, end = "2026-12-07T00:00:00Z", "2026-12-08T00:00:00Z"
        actor = "kubernetes:system:serviceaccount:example:control-plane-operator"
        scope = {"id": "private-router", "actor": actor, "verbs": ["create"], "starts": start, "expires": end,
                 "kind": "router-service", "target": {"namespace": "example", "name": "private-router"},
                 "router-service": {"scheme": "internal", "owner-name": "hcp", "owner-uid": owner_uid}}
        owner = {"apiVersion": "hypershift.openshift.io/v1beta1", "kind": "HostedControlPlane", "controller": True,
                 "name": "hcp", "uid": owner_uid}
        response = {"audit_id": "123", "timestamp_ms": str(int(datetime.fromisoformat(start).timestamp() * 1000)),
                    "actor_id": actor, "verb": "create", "object_name": "private-router", "object_namespace": "example",
                    "service_type": "LoadBalancer", "internal": "true", "scheme": "", "external_ips": "0",
                    "ports": json.dumps([{"name": "https", "port": 443, "protocol": "TCP", "targetPort": "https"}]),
                    "owners": json.dumps([owner])}
        conditions = [({}, scope["id"]), ({"scheme": "internet-facing"}, None),
                      ({"owners": json.dumps([dict(owner, uid="different")])}, None), ({"external_ips": "1"}, None)]
        for changes, expected in conditions:
            with self.subTest(changes=changes), patch.object(service_audit.logs_insights, "query",
                                                             return_value={"rows": [dict(response, **changes)]}):
                row, = service_audit.collect(object(), "us-east-1", "group", {"start": start, "end": end}, "", 1, [scope])
                self.assertEqual(row["approved_by"], expected)
