import base64
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from collectors.aws.iam import ReportError, credential_report_principals

HEADER = "user,arn,password_enabled,access_key_1_active,access_key_2_active,access_key_1_last_used_date"


def report(*rows, header=HEADER):
    csv_text = "\n".join([header, *rows]) + "\n"
    return {"Content": base64.b64encode(csv_text.encode()).decode(), "GeneratedTime": "2026-11-24T10:00:00+00:00"}


class Normalize(unittest.TestCase):
    def test_root_and_users_become_principals_with_two_key_slots_each(self):
        principals = credential_report_principals(report("<root_account>,arn:x,not_supported,false,false,N/A", "svc,arn:y,false,true,false,2026-11-24"))
        self.assertEqual([(p["principal_type"], p["name"]) for p in principals], [("root", "root"), ("iam-user", "svc")])
        svc = principals[1]["credentials"]
        self.assertEqual([c["active"] for c in svc], [True, False])
        self.assertTrue(all(c["credential_type"] == "access-key" and c["long_term"] is True for c in svc))

    def test_zero_users_besides_root_is_a_valid_complete_inventory(self):
        principals = credential_report_principals(report("<root_account>,arn:x,not_supported,false,false,N/A"))
        self.assertEqual(len(principals), 1)

    def test_records_only_the_iam_user_password_status(self):
        root, user = credential_report_principals(report(
            "<root_account>,arn:x,not_supported,false,false,N/A", "u,arn:y,true,false,false,N/A"))
        self.assertNotIn("arn:", json.dumps([root, user]))
        self.assertNotIn("console_password_enabled", root)
        self.assertIs(user["console_password_enabled"], True)

    def test_unavailable_password_status_is_not_reported_as_disabled(self):
        _, user = credential_report_principals(report(
            "<root_account>,arn:x,not_supported,false,false,N/A", "u,arn:y,N/A,false,false,N/A"))
        self.assertNotIn("console_password_enabled", user)

    def test_report_without_a_root_row_is_not_a_complete_inventory(self):
        with self.assertRaises(ReportError):
            credential_report_principals(report("svc,arn:y,false,false,false,N/A"))

    def test_missing_columns_fail_rather_than_guess(self):
        with self.assertRaises(ReportError):
            credential_report_principals(report("<root_account>,arn:x", header="user,arn"))

    def test_unreadable_content_fails(self):
        for bad in ({}, {"Content": "!!not base64!!"}, {"Content": base64.b64encode(b"\xff\xfe\x00").decode()}):
            with self.assertRaises(ReportError):
                credential_report_principals(bad)

    def test_unexpected_boolean_fails(self):
        with self.assertRaises(ReportError):
            credential_report_principals(report("<root_account>,arn:x,not_supported,maybe,false,N/A"))

    def test_truncated_user_row_cannot_turn_a_missing_key_status_into_inactive(self):
        with self.assertRaises(ReportError):
            credential_report_principals(report("<root_account>,arn:x,not_supported,false,false,N/A",
                                                "svc,arn:y,false,false"))

    def test_not_applicable_values_mean_not_active(self):
        principals = credential_report_principals(report("<root_account>,arn:x,not_supported,N/A,not_supported,N/A"))
        self.assertEqual([c["active"] for c in principals[0]["credentials"]], [False, False])


if __name__ == "__main__":
    unittest.main()
