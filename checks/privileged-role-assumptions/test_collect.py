import base64
import importlib.machinery
import importlib.util
import json
import sys
import unittest
from datetime import datetime, timezone
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parents[1]))

from collectors.aws import sts_activity
from collectors.aws.client import AwsError
from lib.day_window import day_for, parse_time


loader = importlib.machinery.SourceFileLoader("privileged_collect", str(HERE / "collect"))
collector = importlib.util.module_from_spec(importlib.util.spec_from_loader(loader.name, loader))
loader.exec_module(collector)

WINDOW = day_for("2026-03-01")
NOW = datetime(2026, 3, 2, 4, tzinfo=timezone.utc)
ACCOUNT, CALLER_ACCOUNT = "1" * 12, "2" * 12
ROLE = "example-role"
ARN = f"arn:aws:iam::{ACCOUNT}:role/{ROLE}"
ROLE_ID, CALLER_ID = "AROAEXAMPTARGET", "AROAEXAMPLEACTOR"
REGION = "us-east-1"
AT = "2026-03-01T12:00:00Z"


def assume(*, at=AT, id="example-event", identity=None, expiration="Mar 1, 2026, 1:00:00 PM",
           name="AssumeRole", duration=None, arn=ARN, error=None):
    if identity is None:
        identity = {"type": "AssumedRole", "principalId": f"{CALLER_ID}:untrusted-session-name",
                    "sessionContext": {"sessionIssuer": {"principalId": CALLER_ID}}}
    event = {"eventName": name, "eventSource": "sts.amazonaws.com", "eventID": id, "eventTime": at,
             "sharedEventID": "example-shared", "userIdentity": identity,
             "requestParameters": {"roleArn": arn, **({"durationSeconds": duration} if duration else {})},
             "responseElements": {
                 "assumedRoleUser": {"assumedRoleId": f"{ROLE_ID}:another-untrusted-session-name"},
                 "credentials": {"sessionToken": "example-token",
                                 **({"expiration": expiration} if expiration else {})},
             }}
    if error:
        event["errorCode"] = error
    return {"EventTime": at, "EventName": name, "EventSource": "sts.amazonaws.com", "EventId": id,
            "CloudTrailEvent": json.dumps(event)}


class Client:
    def __init__(self, first, second=(), denied=None):
        self.first, self.second, self.denied = list(first), list(second), denied
        self.calls = []

    def call(self, service, operation, *args, region=None):
        self.calls.append((service, operation, args, region))
        if (service, operation) == ("sts", "get-caller-identity"):
            return {"Account": ACCOUNT, "Arn": f"arn:aws:sts::{ACCOUNT}:assumed-role/example-reader/read"}
        if operation == "get-account-authorization-details":
            policy = {"PolicyName": "example", "PolicyDocument": {
                "Statement": {"Effect": "Allow", "Action": "*", "Resource": "*"}}}
            return {"RoleDetailList": [{"RoleId": ROLE_ID, "RoleName": ROLE, "RolePolicyList": [policy],
                                        "AttachedManagedPolicies": []}], "Policies": []}
        if operation == "get-role":
            return {"Role": {"RoleId": ROLE_ID, "RoleName": ROLE, "Arn": ARN, "RoleLastUsed": {
                "LastUsedDate": "2026-03-01T12:20:00Z", "Region": REGION}}}
        if operation == "describe-regions":
            return {"Regions": [{"RegionName": region, "OptInStatus": "opt-in-not-required"}
                                for region in ("eu-west-1", REGION)]}
        if operation == "lookup-events":
            if region == self.denied:
                raise AwsError("AccessDenied")
            if "AttributeKey=EventName,AttributeValue=AssumeRole" not in args or region != REGION:
                return {"Events": []}
            if "--next-token" in args:
                return {"Events": self.second}
            return {"Events": self.first, **({"NextToken": "next-page"} if self.second else {})}
        raise AssertionError((service, operation))


class RoleSessionEvents(unittest.TestCase):
    def test_read_until_last_page_across_regions_and_keep_half_open_day(self):
        client = Client([assume(), assume(id="denied", error="AccessDenied")], [
            assume(at=WINDOW["end"], id="outside-day"),
            assume(id="other-role", arn=f"arn:aws:iam::{ACCOUNT}:role/unscoped"),
            assume(id="recent"),
        ])
        start, end = map(parse_time, (WINDOW["start"], WINDOW["end"]))
        scans, sessions = sts_activity.collect(client, [REGION, "eu-west-1"], {ARN: ROLE_ID}, start, end, {})
        self.assertEqual([row["id"] for row in sessions], ["example-event", "recent"])
        self.assertEqual([row["actor_id"] for row in sessions], [f"role:{CALLER_ID}"] * 2)
        self.assertEqual([row["duration_seconds"] for row in sessions], [3600, 3600])
        self.assertTrue(all(not row["problems"] for row in scans))
        self.assertEqual(len([row for row in client.calls if row[1] == "lookup-events"]), 7)
        self.assertNotIn("example-token", json.dumps(sessions))
        self.assertNotIn("untrusted-session-name", json.dumps(sessions))

    def test_cross_account_attribution_uses_shared_event(self):
        receiver = Client([assume(identity={"type": "AWSAccount", "accountId": CALLER_ACCOUNT})])
        caller = Client([assume(id="caller-event")])
        start, end = map(parse_time, (WINDOW["start"], WINDOW["end"]))
        _, [session] = sts_activity.collect(receiver, [REGION], {ARN: ROLE_ID}, start, end, {CALLER_ACCOUNT: caller})
        self.assertEqual(session["actor_id"], f"role:{CALLER_ID}")
        self.assertEqual(session["problems"], [])

    def test_federated_requested_length_only_bounds_actual_duration(self):
        row = assume(name="AssumeRoleWithSAML", duration=7200, expiration=None)
        event = json.loads(row["CloudTrailEvent"])
        length, _, source = sts_activity.session_timing(event, event["responseElements"], parse_time(AT))
        self.assertEqual((length, source), (7200, "upper-bound"))

    def test_verified_scope_and_partial_region_read_survive_into_evidence(self):
        revision, blob = "a" * 40, "b" * 40
        path = "compliance/registers/iam-activity.yaml"
        records = {"repository": "example/private", "registers": "compliance/registers"}
        approvals = {"version": 1, "scopes": [{
            "environment": "integration", "account": "example", "region": "global", "audit-log-roles": [ROLE_ID],
            "entries": [{"id": "example-path", "kind": "approved-session-path", "role-id": ROLE_ID,
                         "actor-id": f"role:{CALLER_ID}", "path": "pipeline", "starts": WINDOW["start"],
                         "expires": WINDOW["end"], "source-reference": "https://github.com/example/private/pull/42"}],
        }]}

        class GitHub:
            def api(self, endpoint, *args):
                return {
                    "repos/example/private": {"visibility": "private"},
                    "repos/example/private/git/ref/heads/main": {
                        "ref": "refs/heads/main", "object": {"sha": revision, "type": "commit"}},
                    f"repos/example/private/contents/{path}?ref={revision}": {
                        "type": "file", "path": path, "sha": blob, "encoding": "base64",
                        "content": base64.b64encode(json.dumps(approvals).encode()).decode()},
                }[endpoint]

        client = Client([assume()], denied="eu-west-1")
        env = {"name": "integration", "regions": ["eu-west-1"], "records": records}
        result = collector.build(client, "example", env, WINDOW, NOW, GitHub(), readers={})
        self.assertTrue(result["scope_verified"])
        self.assertEqual(result["baseline"]["revision"], revision)
        self.assertEqual(result["paths"][0]["role_id"], ROLE_ID)
        self.assertEqual(result["roles"][0]["last_used_at"], "2026-03-01T12:20:00Z")
        self.assertEqual(result["assumptions"][0]["id"], "example-event")
        self.assertEqual(len(result["scans"][0]["problems"]), 3)
        self.assertEqual(result["scans"][1]["problems"], [])
        self.assertIn("2026-02-28T12:00:00Z", [item for _, op, args, _ in client.calls
                                                     if op == "lookup-events" for item in args])
