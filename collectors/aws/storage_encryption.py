"""Read EBS encryption and the key class used by DynamoDB tables."""

from collectors.aws.client import AwsError
from collectors.aws.dynamodb import describe_table, list_tables
from collectors.runtime import CollectionError

READ_ERRORS = (AwsError, CollectionError, OSError, ValueError, KeyError, TypeError, AttributeError)


def ebs_encryption(aws, region, evidence):
    try:
        response = aws.call("ec2", "get-ebs-encryption-by-default", "--region", region, region=region)
        default = response["EbsEncryptionByDefault"]
        if type(default) is not bool:
            raise CollectionError("unknown EBS default")
        evidence["ebs_default"] = default
    except READ_ERRORS:
        evidence["problems"].append("EBS encryption by default could not be read")

    try:
        response = aws.call("ec2", "describe-volumes", "--region", region, region=region)
        volumes = response["Volumes"]
        if not isinstance(volumes, list):
            raise CollectionError("invalid EBS inventory")
        evidence["volumes_listed"] = len(volumes)
    except READ_ERRORS:
        evidence["problems"].append("EBS volume inventory could not be read")
        return

    for volume in volumes:
        if (not isinstance(volume, dict) or not isinstance(volume.get("VolumeId"), str)
                or type(volume.get("Encrypted")) is not bool):
            evidence["problems"].append("an EBS volume has unknown encryption state or identity")
            continue
        evidence["volumes"].append({"id": volume["VolumeId"], "encrypted": volume["Encrypted"]})


def dynamodb_key(aws, region, name, key_cache):
    table = describe_table(aws, region, name)
    if table.get("TableStatus") not in {"ACTIVE", "UPDATING"}:
        raise CollectionError("table state is unverified")
    # DynamoDB encrypts every table. The default service-owned key has no KMS key ARN.
    if "SSEDescription" not in table:
        if table["TableStatus"] == "UPDATING":
            raise CollectionError("table encryption is not in a stable state")
        return "aws-owned"
    sse = table["SSEDescription"]
    if sse["Status"] != "ENABLED":
        raise CollectionError("table encryption is not in a stable state")
    key = sse["KMSMasterKeyArn"]
    if sse["SSEType"] != "KMS" or not isinstance(key, str) or not key:
        raise CollectionError("table KMS key is missing or unrecognized")
    if key not in key_cache:
        response = aws.call("kms", "describe-key", "--region", region, "--key-id", key, region=region)
        metadata = response["KeyMetadata"]
        manager = metadata["KeyManager"]
        if metadata["Arn"] != key or manager not in {"AWS", "CUSTOMER"}:
            raise CollectionError("KMS key identity or manager is unverified")
        key_cache[key] = "customer-managed" if manager == "CUSTOMER" else "aws-managed"
    return key_cache[key]


def dynamodb_encryption(aws, region, evidence):
    try:
        names = list_tables(aws, region)
        evidence["tables_listed"] = len(names)
    except READ_ERRORS:
        evidence["problems"].append("DynamoDB table inventory could not be read")
        return

    key_cache = {}
    for name in names:
        try:
            manager = dynamodb_key(aws, region, name, key_cache)
        except READ_ERRORS:
            evidence["problems"].append(f"encryption key class could not be verified for table {name}")
            continue
        evidence["tables"].append({"name": name, "key_class": manager})


def encryption_settings(aws, region):
    evidence = {"region": region, "ebs_default": None, "volumes_listed": None, "volumes": [],
                "tables_listed": None, "tables": [], "problems": []}
    ebs_encryption(aws, region, evidence)
    dynamodb_encryption(aws, region, evidence)
    return evidence
