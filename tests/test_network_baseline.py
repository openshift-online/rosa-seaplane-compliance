import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from unittest.mock import patch

from network_fakes import CONFIG, DNS_ENTRY, TARGET, NetworkEvidenceCase
from collectors.github.registers import RegisterError
from collectors.network_baseline import collect_for


class RegisterTests(NetworkEvidenceCase):
    def test_unreadable_baseline_stops_aws_comparison(self):
        with patch("collectors.network_baseline.RegisterReader", side_effect=RegisterError("register unavailable")):
            result = collect_for("network-exposure", TARGET, CONFIG, None, self.aws)
        self.assertEqual(self.aws.calls, [])
        self.assertEqual(result["regions"], [])
        self.assertIsNone(result["register"])
        self.assertEqual(result["problems"], ["register unavailable"])

    def test_missing_region_scope_cannot_credit_coverage(self):
        result = self.collect("network-exposure", [DNS_ENTRY], scopes=[])
        self.assertEqual(self.aws.calls, [])
        self.assertIn("has no scope", result["problems"][0])
