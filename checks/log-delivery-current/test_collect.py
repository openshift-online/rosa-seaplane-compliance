import sys
import unittest
from importlib.machinery import SourceFileLoader
from pathlib import Path
from unittest.mock import patch

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parents[1]))
collector = SourceFileLoader("log_delivery_collect", str(HERE / "collect")).load_module()
from collectors.aws import logs_insights
from collectors.runtime import CollectionError
from lib.day_window import parse_time

WINDOW = {"start": "2026-03-01T00:00:00Z", "end": "2026-03-02T00:00:00Z"}
GROUP = collector.SOURCES["regional-api"]


class Aws:
    def call(self, service, operation, *args, region):
        assert (service, operation) == ("cloudwatch", "get-metric-statistics")
        if "IncomingLogEvents" in args:
            assert f"Name=LogGroupName,Value={GROUP}" in args
            return {"Datapoints": [{"Timestamp": WINDOW["start"], "Sum": 10}]}
        assert "Name=ApiName,Value=regional-api" in args
        assert args[args.index("--period") + 1] == "300"
        return {"Datapoints": [{"Timestamp": WINDOW["start"], "SampleCount": 11}]}


class DeliveryEvidence(unittest.TestCase):
    def test_verified_counts_from_both_services_are_retained(self):
        answer = {"statistics": {"recordsMatched": 12}, "rows": [{"interval": WINDOW["start"], "events": "12"}]}
        with patch.object(logs_insights, "query", return_value=answer) as query:
            result = collector.inspect_source(Aws(), "us-east-1", WINDOW, "regional-api", GROUP, [GROUP])
        self.assertEqual((result["requests"], result["events"], result["ingested"]), (11, 12, 10))
        self.assertEqual((result["traffic_intervals"], result["traffic_intervals_without_logs"]), (1, 0))
        self.assertEqual(query.call_args.kwargs["start"], WINDOW["start"])
        self.assertEqual(query.call_args.kwargs["end"], WINDOW["end"])
        self.assertEqual(result["problems"], [])

    def test_preserves_metric_counts_when_query_scope_is_missing(self):
        with patch.object(logs_insights, "query") as query:
            result = collector.inspect_source(Aws(), "us-east-1", WINDOW, "regional-api", GROUP, [])
        query.assert_not_called()
        self.assertEqual((result["requests"], result["events"]), (11, None))
        self.assertTrue(result["problems"])

    def test_inconsistent_log_query_is_incomplete(self):
        answer = {"statistics": {"recordsMatched": 10}, "rows": [{"interval": WINDOW["start"], "events": "11"}]}
        with patch.object(logs_insights, "query", return_value=answer):
            with self.assertRaises(CollectionError):
                collector.count_log_intervals(Aws(), "us-east-1", WINDOW, GROUP)

    def test_exact_daily_totals_do_not_hide_a_silent_traffic_interval(self):
        first, second = map(parse_time, (WINDOW["start"], "2026-03-01T00:05:00Z"))
        with patch.object(collector, "read_gateway_counts", return_value={first: 7, second: 4}), \
                patch.object(collector, "count_log_intervals", return_value={first: 11}):
            result = collector.inspect_source(Aws(), "us-east-1", WINDOW, "regional-api", GROUP, [GROUP])
        self.assertEqual(result["traffic_intervals_without_logs"], 1)
