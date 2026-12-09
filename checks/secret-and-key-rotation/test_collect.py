import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from collectors.aws.client import AwsError
from collectors.aws.credential_rotation import current_secret_version, rotation_settings
from collectors.runtime import CollectionError

REGION = "us-east-1"

KEY_METADATA = {"KeySpec": "SYMMETRIC_DEFAULT", "Origin": "AWS_KMS", "KeyState": "Enabled"}


class FakeAws:
    def __init__(self):
        self.ids = ["eligible", "aws-managed", "replica", "external"]
        self.secrets = [{"Name": "example-on", "RotationEnabled": True, "NextRotationDate": "2026-04-01T00:00:00Z"},
                        {"Name": "example-off"}, {"Name": "example-copy", "PrimaryRegion": "us-west-2"}]
        self.metadata = {
            "eligible": {"KeyManager": "CUSTOMER"},
            "aws-managed": {"KeyManager": "AWS"},
            "replica": {"KeyManager": "CUSTOMER", "MultiRegion": True,
                        "MultiRegionConfiguration": {"MultiRegionKeyType": "REPLICA"}},
            "external": {"KeyManager": "CUSTOMER", "Origin": "EXTERNAL"},
        }
        self.details = {"KeyId": "eligible", "KeyRotationEnabled": True, "NextRotationDate": "2026-04-04T00:00:00Z"}
        self.versions = {"a" * 36: ["AWSPREVIOUS"], "b" * 36: ["AWSCURRENT"]}
        self.secret_error = False
        self.calls = []

    def call(self, service, op, region_flag, region_value, *args, region):
        assert region_flag == "--region" and region_value == region == REGION
        self.calls.append((service, op, args))
        if op == "list-keys":
            return {"Keys": [{"KeyId": identifier} for identifier in self.ids]}
        if op == "list-secrets":
            if self.secret_error:
                raise AwsError("denied")
            return {"SecretList": self.secrets}
        if op == "describe-secret":
            assert args[:2] == ("--secret-id", "example-off") and args[2] == "--query"
            return {"Name": "example-off", "VersionIdsToStages": self.versions}
        identifier = args[-1]
        if op == "describe-key":
            return {"KeyMetadata": {**KEY_METADATA, "KeyId": identifier, "Arn": f"arn:example:{identifier}",
                                    **self.metadata[identifier]}}
        assert op == "get-key-rotation-status"
        assert identifier == "eligible"
        return self.details


class RotationMetadata(unittest.TestCase):
    def setUp(self):
        self.aws = FakeAws()

    def test_eligible_keys_and_primary_secrets_only(self):
        result = rotation_settings(self.aws, REGION)
        self.assertEqual(result["problems"], [])
        self.assertEqual(result["keys_listed"], 4)
        self.assertEqual(result["secrets_listed"], 3)
        self.assertEqual(result["keys"], [{"id": "eligible", "enabled": True, "next_rotation": "2026-04-04T00:00:00Z"}])
        self.assertEqual([secret["name"] for secret in result["secrets"]], ["example-on", "example-off"])
        self.assertEqual({op for _, op, _ in self.aws.calls},
                         {"list-keys", "describe-key", "get-key-rotation-status", "list-secrets"})

    def test_missing_schedule_and_missing_inventory_are_incomplete(self):
        self.aws.details.pop("NextRotationDate")
        self.aws.secret_error = True
        result = rotation_settings(self.aws, REGION)
        self.assertIsNone(result["secrets_listed"])
        self.assertIsNone(result["keys"][0]["next_rotation"])
        self.assertEqual(len(result["problems"]), 2)

    def test_failed_inventory_read_keeps_confirmed_kms_setting(self):
        self.aws.secret_error = True
        self.aws.details["KeyRotationEnabled"] = False
        result = rotation_settings(self.aws, REGION)
        self.assertIsNone(result["secrets_listed"])
        self.assertFalse(result["keys"][0]["enabled"])
        self.assertEqual(result["problems"], ["Secrets Manager metadata inventory could not be read"])

    def test_external_evidence_reads_only_the_unique_current_version_metadata(self):
        self.assertEqual(current_secret_version(self.aws, REGION, "example-off"), "b" * 36)
        self.assertEqual([operation for _, operation, _ in self.aws.calls], ["describe-secret"])
        self.aws.versions["a" * 36] = ["AWSCURRENT"]
        with self.assertRaisesRegex(CollectionError, "unique current secret version"):
            current_secret_version(self.aws, REGION, "example-off")
