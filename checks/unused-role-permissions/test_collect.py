import importlib.machinery
import importlib.util
import json
import sys
import unittest
from datetime import datetime, timezone
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parents[1]))

from collectors.aws import iam_access
from collectors.aws.client import AwsError
from collectors.github.commits import GhError
from collectors.github.registers import RegisterReader
from collectors.runtime import CollectionError


loader = importlib.machinery.SourceFileLoader("unused_collect", str(HERE / "collect"))
collector = importlib.util.module_from_spec(importlib.util.spec_from_loader(loader.name, loader))
loader.exec_module(collector)

NOW = datetime(2026, 3, 1, 4, tzinfo=timezone.utc)
STAMP = "2026-03-01T04:00:00Z"
ACCOUNT = "1" * 12
ARN = f"arn:aws:iam::{ACCOUNT}:role/example-role"


def report_page(services=(), marker=None):
    return {"JobType": "SERVICE_LEVEL", "JobStatus": "COMPLETED", "JobCreationDate": STAMP,
            "JobCompletionDate": STAMP, "ServicesLastAccessed": list(services),
            "IsTruncated": marker is not None, **({"Marker": marker} if marker else {})}


class ReportClient:
    def __init__(self, pages):
        self.pages = iter(pages)
        self.calls = []

    def call(self, service, operation, *args):
        self.calls.append((operation, *args))
        if operation == "generate-service-last-accessed-details":
            return {"JobId": "example-job"}
        if operation == "get-service-last-accessed-details":
            return next(self.pages)
        raise AssertionError((service, operation))


class ServiceReports(unittest.TestCase):
    def test_polls_reads_both_pages_and_normalizes_unused_services(self):
        client = ReportClient([
            {"JobStatus": "IN_PROGRESS"},
            report_page([{"ServiceNamespace": "one"}], marker="page-2"),
            report_page([{"ServiceNamespace": "two", "LastAuthenticated": "2026-02-28T15:00:00+00:00"}]),
        ])
        result = iam_access.report(client, ARN, sleep=lambda _: None)
        self.assertEqual(result["services"], [{"name": "one", "last_access": None},
                                              {"name": "two", "last_access": "2026-02-28T15:00:00Z"}])
        self.assertEqual(client.calls[-1][-2:], ("--marker", "page-2"))

    def test_timeout_failed_job_and_repeated_marker_are_unusable(self):
        clock = iter((0, 0, 61))
        with self.assertRaisesRegex(CollectionError, "deadline"):
            iam_access.report(ReportClient([{"JobStatus": "IN_PROGRESS"}]), ARN, clock=lambda: next(clock),
                              sleep=lambda _: None)
        with self.assertRaisesRegex(CollectionError, "unsuccessful"):
            iam_access.report(ReportClient([{"JobStatus": "FAILED"}]), ARN)
        with self.assertRaisesRegex(CollectionError, "pagination"):
            iam_access.report(ReportClient([report_page(marker="repeat"), report_page(marker="repeat")]), ARN)

    def test_used_service_missing_its_timestamp_is_incomplete(self):
        used = {"ServiceNamespace": "one", "TotalAuthenticatedEntities": 1}
        with self.assertRaisesRegex(CollectionError, "last-access timestamp"):
            iam_access.report(ReportClient([report_page([used])]), ARN)

    def test_partial_inventory_and_young_user_do_not_erase_role_report(self):
        class Client(ReportClient):
            def call(self, service, operation, *args):
                if operation == "list-roles":
                    return {"Roles": [{"Arn": ARN, "RoleId": "AROAEXAMPLE", "RoleName": "example-role",
                                       "CreateDate": "2025-01-01T00:00:00Z"},
                                      {"Path": "/aws-service-role/example/"}]}
                if operation == "list-users":
                    return {"Users": [{"Arn": f"arn:aws:iam::{ACCOUNT}:user/example-user",
                                       "UserId": "AIDAEXAMPLE", "UserName": "example-user", "CreateDate": STAMP},
                                      {"UserName": "not-valid"}]}
                return super().call(service, operation, *args)
        client = Client([report_page([{"ServiceNamespace": "one"}])])
        result = collector.build(client, "example", {"name": "integration", "records": None}, NOW, None)
        self.assertEqual([row["status"] for row in result["principals"]], ["reported", "too-new"])
        self.assertEqual(len(client.calls), 2)
        self.assertNotIn(ARN, json.dumps(result))
        self.assertEqual(result["observed_until"], "2026-03-01T00:00:00Z")
        self.assertEqual(result["review_start"], "2025-12-01T00:00:00Z")
        self.assertEqual(len(result["problems"]), 1)

    def test_failed_inventory_is_a_collection_gap(self):
        class Client(ReportClient):
            def call(self, service, operation, *args):
                if operation == "list-users":
                    raise AwsError("AccessDenied")
                return {"Roles": [], "NextToken": "truncated"}
        rows, problems = iam_access.principals(Client([]))
        self.assertEqual(rows, [])
        self.assertEqual(len(problems), 2)


class ActivityRegister(unittest.TestCase):
    def test_optional_absence_requires_a_readable_pinned_directory(self):
        directory = "compliance/registers"
        branch = "main"
        revision = "a" * 40
        path = f"{directory}/iam-activity.yaml"
        repo = "example/private"

        class GitHub:
            def __init__(self, contents):
                self.contents = contents

            def api(self, endpoint, *args):
                if endpoint.endswith(f"contents/{path}?ref={revision}"):
                    raise GhError("HTTP 404")
                return {
                    f"repos/{repo}": {"visibility": "private"},
                    f"repos/{repo}/git/ref/heads/{branch}": {
                        "ref": f"refs/heads/{branch}", "object": {"sha": revision, "type": "commit"}},
                    f"repos/{repo}/contents/{directory}?ref={revision}": self.contents,
                }[endpoint]

        config = {"repository": repo, "registers": directory}
        reader = RegisterReader(GitHub([{"path": f"{directory}/OWNERS"}]), config)
        self.assertIsNone(reader.read("iam-activity", environment="integration", optional=True))
        inconsistent = RegisterReader(GitHub([{"path": path}]), config)
        with self.assertRaisesRegex(CollectionError, "could not read iam-activity"):
            inconsistent.read("iam-activity", environment="integration", optional=True)
