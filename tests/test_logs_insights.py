import json
import subprocess
import sys
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from collectors.aws import logs_insights
from collectors.aws.client import Aws, AwsError

WINDOW = {"start": "2026-12-05T00:00:00Z", "end": "2026-12-06T00:00:00Z"}
REGION = "us-east-1"
GROUP = "/example/audit"
STARTED = {"queryId": "example-query"}


def page(values, *, matched=None, token=None):
    response = {
        "status": "Complete",
        "results": [[{"field": "status", "value": value}, {"field": "@ptr", "value": "opaque"}] for value in values],
        "statistics": {"recordsMatched": len(values) if matched is None else matched},
    }
    if token is not None:
        response["nextToken"] = token
    return response


class Query(unittest.TestCase):
    def run_query(self, aws, **kwargs):
        args = {"region": REGION, "log_group": GROUP, "expression": "fields status", **WINDOW, **kwargs}
        return logs_insights.query(aws, **args)

    def test_exact_window_polls_and_follows_completed_pages(self):
        first = page(["200"], matched=2, token="next-page")
        first["statistics"]["resultCount"] = 2
        output = [STARTED, {"status": "Scheduled"}, {**page(["discard-me"]), "status": "Running"},
                  first, page(["403"], matched=2)]
        run = mock.Mock(side_effect=[subprocess.CompletedProcess([], 0, stdout=json.dumps(value)) for value in output])
        with mock.patch.object(logs_insights.time, "sleep"):
            evidence = self.run_query(Aws("example-ro", interval=0, run=run))

        self.assertEqual(evidence, {**WINDOW, "log_group": GROUP, "rows": [{"status": "200"}, {"status": "403"}],
                                    "statistics": {"recordsMatched": 2, "resultCount": 2}})
        commands = [call.args[0] for call in run.call_args_list]
        self.assertEqual(commands[0][:7], ["aws", "--profile", "example-ro", "--output", "json", "logs", "start-query"])
        self.assertEqual(commands[0][7:9], ["--log-group-name", GROUP])
        start = int(commands[0][commands[0].index("--start-time") + 1])
        end = int(commands[0][commands[0].index("--end-time") + 1])
        self.assertEqual(end - start, 24 * 60 * 60)
        self.assertIn(f"filter toMillis(@timestamp) < {end * 1000}\n| fields status", commands[0])
        self.assertEqual(commands[1], commands[2])
        self.assertEqual(commands[2], commands[3])
        self.assertIn("--no-paginate", commands[-1])
        self.assertEqual(commands[-1][commands[-1].index("--next-token") + 1], "next-page")

    def test_empty_completed_query_returns_zero_rows_and_statistics(self):
        aws = mock.Mock(call=mock.Mock(side_effect=[STARTED, page([])]))
        evidence = self.run_query(aws)
        self.assertEqual(evidence["rows"], [])
        self.assertEqual(evidence["statistics"]["recordsMatched"], 0)

    def test_aggregate_can_return_fewer_rows_than_matched_events(self):
        result = page(["12"], matched=12)
        result["statistics"]["resultCount"] = 1
        aws = mock.Mock(call=mock.Mock(side_effect=[STARTED, result]))
        evidence = self.run_query(aws, expression="stats count(*) as status", aggregate=True)
        self.assertEqual(evidence["rows"], [{"status": "12"}])

    def test_terminal_failures_discard_partial_rows(self):
        for status in ("Failed", "Cancelled", "Timeout", "Unknown"):
            aws = mock.Mock(call=mock.Mock(side_effect=[STARTED, {**page(["200"]), "status": status}]))
            with self.subTest(status=status), self.assertRaisesRegex(logs_insights.LogsInsightsError, status):
                self.run_query(aws)

    def test_polling_timeout_is_incomplete(self):
        aws = mock.Mock(call=mock.Mock(side_effect=[STARTED, {"status": "Running"}]))
        with mock.patch.object(logs_insights.time, "monotonic", side_effect=[100, 100, 101, 101]), \
                mock.patch.object(logs_insights.time, "sleep"):
            with self.assertRaisesRegex(logs_insights.LogsInsightsError, "collection timeout"):
                self.run_query(aws, timeout_seconds=1)

    def test_unavailable_group_propagates_as_collection_error(self):
        aws = mock.Mock(call=mock.Mock(side_effect=AwsError("ResourceNotFoundException")))
        with self.assertRaisesRegex(logs_insights.LogsInsightsError, "start-query: ResourceNotFoundException"):
            self.run_query(aws)

    def test_incomplete_event_rows_or_aggregate_pages_are_rejected(self):
        for aggregate in (False, True):
            result = page(["200"], matched=3)
            if aggregate:
                result["statistics"]["resultCount"] = 2
            aws = mock.Mock(call=mock.Mock(side_effect=[STARTED, result]))
            with self.subTest(aggregate=aggregate), self.assertRaisesRegex(logs_insights.LogsInsightsError, "query statistics"):
                self.run_query(aws, aggregate=aggregate)

    def test_result_cap_is_reported_even_if_aws_returns_no_next_token(self):
        aws = mock.Mock(call=mock.Mock(side_effect=[STARTED, page(["200", "403"])]))
        with mock.patch.object(logs_insights, "MAX_RESULTS", 2):
            with self.assertRaisesRegex(logs_insights.LogsInsightsError, "result cap"):
                self.run_query(aws)

    def test_repeated_pagination_token_is_rejected(self):
        repeated = page(["200"], token="next-page")
        aws = mock.Mock(call=mock.Mock(side_effect=[STARTED, repeated, repeated]))
        with self.assertRaisesRegex(logs_insights.LogsInsightsError, "pagination token"):
            self.run_query(aws)


if __name__ == "__main__":
    unittest.main()
