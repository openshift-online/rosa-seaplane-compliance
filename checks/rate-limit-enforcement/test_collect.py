import sys
import unittest
from importlib.machinery import SourceFileLoader
from pathlib import Path
from unittest.mock import Mock

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parents[1]))
collector = SourceFileLoader("rate_limit_collect", str(HERE / "collect")).load_module()
from collectors.runtime import CollectionError

START, END = 600, 1200


def samples(pairs):
    return [{"values": [[stamp, str(value)] for stamp, value in pairs]}]


class RateLimitEvidence(unittest.TestCase):
    def test_sustained_signal_carries_state_from_previous_day(self):
        points = [(stamp, 1) for stamp in range(START - 300, START + 1, 60)]
        count, duration = collector.threshold_history(samples(points), START, END)
        self.assertEqual((count, duration), (1, 300))

    def test_missing_minute_breaks_a_streak(self):
        points = [(stamp, 1) for stamp in range(START, END, 60) if stamp != START + 240]
        self.assertEqual(collector.threshold_history(samples(points), START, END), (9, 240))

    def test_exclusive_window_rejects_an_end_sample(self):
        with self.assertRaises(CollectionError):
            collector.threshold_history(samples([(END, 1)]), START, END)

    def test_rules_include_healthy_and_missing_alerts(self):
        result = collector.rule_states({"groups": [
            {"name": "ratelimit", "rules": [{"name": collector.RULES[0], "health": "ok", "state": "inactive"}]},
        ]})
        self.assertEqual([rule["health"] for rule in result], ["ok", "missing", "missing"])

    def test_idle_middleware_retains_zero_for_each_reported_bypass(self):
        metrics = Mock()
        bypasses = [{"metric": {"outcome": outcome}, "value": [END, "0"]}
                    for outcome in ("disabled", "missing_identity", "exempt")]
        metrics.instant.side_effect = [[{"value": [END, "2"]}], bypasses, [{"value": [END, "0"]}]]
        evidence = collector.observe_middleware(metrics, END)
        self.assertEqual(evidence, {"disabled_pods": 0, "bypasses": {"disabled": 0, "missing_identity": 0, "exempt": 0}})

    def test_missing_bypass_series_leaves_a_gap(self):
        metrics = Mock()
        metrics.instant.side_effect = [[{"value": [END, "2"]}], []]
        with self.assertRaisesRegex(CollectionError, "bypass outcomes are incomplete"):
            collector.observe_middleware(metrics, END)
