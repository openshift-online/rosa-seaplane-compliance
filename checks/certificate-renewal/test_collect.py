import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from collectors.aws import acm
from collectors.aws.client import AwsError

REGION = "us-east-1"
ACCOUNT = "1" * 12


def arn(identifier):
    return f"arn:aws:acm:{REGION}:{ACCOUNT}:certificate/{identifier}"


class FakeAcm:
    def __init__(self, summaries, details):
        self.summaries = summaries
        self.details = details
        self.calls = []

    def call(self, service, operation, region_option, region_value, *args, region):
        self.calls.append((operation, args))
        assert service == "acm" and region_option == "--region" and region_value == region
        if operation == "list-certificates":
            if isinstance(self.summaries, AwsError):
                raise self.summaries
            return {"CertificateSummaryList": self.summaries}
        details = self.details[args[-1]]
        if isinstance(details, AwsError):
            raise details
        return {"Certificate": {"CertificateArn": args[-1], **details}}


class CertificateEvidence(unittest.TestCase):
    def test_inventory_includes_all_key_algorithms_and_checks_attached_certificates(self):
        aws = FakeAcm(
            [{"CertificateArn": arn("first"), "InUse": True}, {"CertificateArn": arn("unused"), "InUse": False}],
            {arn("first"): {"Status": "ISSUED", "NotAfter": "2026-05-01T02:00:00+02:00"}},
        )
        result = acm.in_use_certificates(aws, REGION)
        self.assertEqual(result["listed"], 2)
        self.assertEqual(result["problems"], [])
        self.assertEqual(result["certificates"], [{"id": "first", "status": "ISSUED",
                                                   "expires_at": "2026-05-01T00:00:00Z", "renewal_status": None}])
        self.assertIn(f"keyTypes={acm.KEY_TYPES}", aws.calls[0][1])
        self.assertIn("ACME", aws.calls[0][1])
        self.assertEqual(aws.calls[1:], [("describe-certificate", ("--certificate-arn", arn("first")))])

    def test_one_unreadable_certificate_preserves_others_and_known_renewal_failure(self):
        aws = FakeAcm(
            [{"CertificateArn": arn(name), "InUse": True} for name in ("error", "second")],
            {arn("error"): AwsError("denied"),
             arn("second"): {"Status": "ISSUED", "RenewalSummary": {"RenewalStatus": "FAILED"}}},
        )
        result = acm.in_use_certificates(aws, REGION)
        [certificate] = result["certificates"]
        self.assertEqual(certificate["renewal_status"], "FAILED")
        self.assertIsNone(certificate["expires_at"])
        self.assertEqual(len(result["problems"]), 2)

    def test_uses_attachment_details_when_inventory_omits_in_use(self):
        aws = FakeAcm(
            [{"CertificateArn": arn("first")}],
            {arn("first"): {"Status": "ISSUED", "InUseBy": ["arn:example"], "NotAfter": 1777593600}},
        )
        result = acm.in_use_certificates(aws, REGION)
        [certificate] = result["certificates"]
        self.assertEqual(certificate["expires_at"], "2026-05-01T00:00:00Z")
        self.assertEqual(result["problems"], [])

    def test_inventory_unavailable_is_distinct_from_empty_inventory(self):
        denied = acm.in_use_certificates(FakeAcm(AwsError("denied"), {}), REGION)
        empty = acm.in_use_certificates(FakeAcm([], {}), REGION)
        self.assertIsNone(denied["listed"])
        self.assertEqual(denied["problems"], ["ACM certificate inventory could not be read"])
        self.assertEqual(empty["listed"], 0)
        self.assertEqual(empty["problems"], [])
