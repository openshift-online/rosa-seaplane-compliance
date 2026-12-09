import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from collectors.aws.client import AwsError
from collectors.aws.storage_encryption import encryption_settings

REGION = "us-east-1"
CUSTOMER_KEY = "arn:example:kms:customer-key"
SERVICE_KEY = "arn:example:kms:aws-key"


def table(name, key=None, sse_status="ENABLED"):
    result = {"TableName": name, "TableStatus": "ACTIVE"}
    if key:
        result["SSEDescription"] = {"Status": sse_status, "SSEType": "KMS", "KMSMasterKeyArn": key}
    return {"Table": result}


class FakeAws:
    def __init__(self):
        self.responses = {
            ("ec2", "get-ebs-encryption-by-default"): {"EbsEncryptionByDefault": True},
            ("ec2", "describe-volumes"): {"Volumes": [{"VolumeId": "vol-example", "Encrypted": False}]},
            ("dynamodb", "list-tables"): {"TableNames": ["first", "second", "third", "fourth"]},
            ("dynamodb", "describe-table", "--table-name", "first"): table("first"),
            ("dynamodb", "describe-table", "--table-name", "second"): table("second", SERVICE_KEY),
            ("dynamodb", "describe-table", "--table-name", "third"): table("third", CUSTOMER_KEY),
            ("dynamodb", "describe-table", "--table-name", "fourth"): table("fourth", CUSTOMER_KEY),
            ("kms", "describe-key", "--key-id", SERVICE_KEY): {"KeyMetadata": {"Arn": SERVICE_KEY, "KeyManager": "AWS"}},
            ("kms", "describe-key", "--key-id", CUSTOMER_KEY): {"KeyMetadata": {"Arn": CUSTOMER_KEY, "KeyManager": "CUSTOMER"}},
        }
        self.calls = []

    def call(self, service, operation, region_option, region_value, *args, region):
        assert region_option == "--region" and region_value == region
        key = (service, operation, *args)
        self.calls.append(key)
        response = self.responses[key]
        if isinstance(response, AwsError):
            raise response
        return response


class StorageEncryption(unittest.TestCase):
    def setUp(self):
        self.aws = FakeAws()

    def test_inventory_and_kms_key_classification(self):
        result = encryption_settings(self.aws, REGION)
        self.assertEqual(result["volumes"], [{"id": "vol-example", "encrypted": False}])
        self.assertTrue(result["ebs_default"])
        self.assertEqual(result["tables_listed"], 4)
        self.assertEqual([t["key_class"] for t in result["tables"]],
                         ["aws-owned", "aws-managed", "customer-managed", "customer-managed"])
        self.assertEqual(self.aws.calls.count(("kms", "describe-key", "--key-id", CUSTOMER_KEY)), 1)
        self.assertEqual(result["problems"], [])

    def test_unavailable_default_and_kms_keep_independent_observations(self):
        self.aws.responses[("ec2", "get-ebs-encryption-by-default")] = AwsError("denied")
        self.aws.responses[("kms", "describe-key", "--key-id", CUSTOMER_KEY)] = AwsError("denied")
        result = encryption_settings(self.aws, REGION)
        self.assertIsNone(result["ebs_default"])
        self.assertEqual(len(result["volumes"]), 1)
        self.assertEqual([t["key_class"] for t in result["tables"]], ["aws-owned", "aws-managed"])
        self.assertEqual(result["tables_listed"], 4)
        self.assertEqual(len(result["problems"]), 3)

    def test_key_transition_remains_incomplete(self):
        self.aws.responses[("dynamodb", "describe-table", "--table-name", "second")] = table(
            "second", SERVICE_KEY, sse_status="UPDATING")
        result = encryption_settings(self.aws, REGION)
        self.assertNotIn("second", {t["name"] for t in result["tables"]})
        self.assertEqual(result["problems"], ["encryption key class could not be verified for table second"])
