"""Read the native public-policy classification for owned general purpose S3 buckets."""

from collectors.aws.client import AwsError
from collectors.runtime import CollectionError

READ_ERRORS = (AwsError, CollectionError, OSError, TypeError, ValueError)


def region_for(aws, home_region, bucket, listed_region):
    if isinstance(listed_region, str) and listed_region:
        return listed_region
    response = aws.call("s3api", "get-bucket-location", "--bucket", bucket,
                        "--region", home_region, region=home_region)
    if not isinstance(response, dict) or "LocationConstraint" not in response:
        raise CollectionError("bucket region is unavailable")
    region = response["LocationConstraint"]
    # S3 returns legacy location values for these two regions.
    if region is None:
        return "us-east-1"
    if region == "EU":
        return "eu-west-1"
    if not isinstance(region, str) or not region:
        raise CollectionError("invalid bucket region")
    return region


def public_policy_status(aws, region, bucket):
    try:
        response = aws.call("s3api", "get-bucket-policy-status", "--bucket", bucket,
                            "--region", region, region=region)
    except AwsError as error:
        if "(NoSuchBucketPolicy)" in str(error):
            return "no-policy"
        raise
    policy = response.get("PolicyStatus") if isinstance(response, dict) else None
    status = policy.get("IsPublic") if isinstance(policy, dict) else None
    if type(status) is not bool:
        raise CollectionError("unknown bucket policy status")
    return "public" if status else "not-public"


def bucket_policies(aws, home_region):
    evidence = {"listed": None, "buckets": [], "problems": []}
    try:
        response = aws.call("s3api", "list-buckets", "--page-size", "1000",
                            "--region", home_region, region=home_region)
        if not isinstance(response, dict):
            raise CollectionError("invalid S3 bucket inventory")
        rows = response.get("Buckets")
        if not isinstance(rows, list) or response.get("ContinuationToken") or response.get("NextToken"):
            raise CollectionError("missing or partial S3 bucket inventory")
    except READ_ERRORS:
        evidence["problems"].append("S3 bucket inventory could not be read completely")
        return evidence

    evidence["listed"] = len(rows)
    seen = set()
    for row in rows:
        name = row.get("Name") if isinstance(row, dict) else None
        if not isinstance(name, str) or not name or name in seen:
            evidence["problems"].append("S3 bucket inventory contains an invalid or duplicate bucket name")
            continue
        seen.add(name)
        item = {"name": name, "region": None, "policy_status": None}
        evidence["buckets"].append(item)
        try:
            item["region"] = region_for(aws, home_region, name, row.get("BucketRegion"))
        except READ_ERRORS:
            evidence["problems"].append(f"could not verify the region for S3 bucket {name}")
            continue
        try:
            item["policy_status"] = public_policy_status(aws, item["region"], name)
        except READ_ERRORS:
            evidence["problems"].append(f"could not verify the policy status for S3 bucket {name}")
    evidence["buckets"].sort(key=lambda row: row["name"])
    return evidence
