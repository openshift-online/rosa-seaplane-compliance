"""Read AWS account identity, region availability and deployed inventories."""

import re
from concurrent.futures import ThreadPoolExecutor

from collectors.aws import eks
from collectors.aws.client import AwsError
from collectors.runtime import CollectionError

READ_ERRORS = (AwsError, CollectionError, OSError, TypeError, ValueError)
REGION_STATUS = {"opt-in-not-required", "opted-in", "not-opted-in"}


def account_match(aws, region, expected):
    response = aws.call("sts", "get-caller-identity", "--region", region, region=region)
    account_id = response.get("Account") if isinstance(response, dict) else None
    if not isinstance(account_id, str) or not re.fullmatch(r"[0-9]{12}", account_id):
        raise CollectionError("AWS account identity is unavailable")
    return account_id == expected


def region_status(aws, home_region):
    response = aws.call("ec2", "describe-regions", "--all-regions", "--region", home_region, region=home_region)
    if not isinstance(response, dict):
        raise CollectionError("invalid AWS region inventory")
    rows = eks.items(response, "Regions", dict)
    statuses = {}
    for item in rows:
        name, status = item.get("RegionName"), item.get("OptInStatus")
        if not isinstance(name, str) or not name or not isinstance(status, str) or status not in REGION_STATUS:
            raise CollectionError("invalid AWS region availability")
        if name in statuses:
            raise CollectionError("duplicate AWS region availability")
        statuses[name] = status
    return [{"name": region, "opt_in": statuses[region]} for region in sorted(statuses)]


def pipelines(aws, region):
    response = aws.call("codepipeline", "list-pipelines", "--region", region, region=region)
    if not isinstance(response, dict):
        raise CollectionError("invalid CodePipeline inventory")
    names = [row.get("name") for row in eks.items(response, "pipelines", dict)]
    if not all(isinstance(name, str) for name in names):
        raise CollectionError("invalid CodePipeline name")
    return eks.unique_strings(names)


def regional_inventory(aws, account, region, is_declared):
    evidence = {"name": region, "problems": [], "clusters": None, "pipelines": None,
                "declared_clusters": eks.declared_clusters(account, region) if is_declared else []}
    try:
        evidence["clusters"] = eks.list_clusters(aws, region)
    except READ_ERRORS:
        evidence["problems"].append("EKS cluster inventory could not be read completely")
    try:
        evidence["pipelines"] = pipelines(aws, region)
    except READ_ERRORS:
        evidence["problems"].append("CodePipeline inventory could not be read completely")
    return evidence


def inventory(aws, account, expected_id, declared_regions, declared_pipelines):
    evidence = {"account_matches_snapshot": None, "declared_regions": sorted(declared_regions),
                "declared_pipelines": sorted(declared_pipelines), "region_status": None,
                "regions": [], "problems": []}
    if not declared_regions:
        evidence["problems"].append("no AWS region is configured for boundary discovery")
        return evidence
    home_region = declared_regions[0]
    if expected_id is None:
        evidence["problems"].append("the configured account could not be resolved from the account snapshot")
    else:
        try:
            evidence["account_matches_snapshot"] = account_match(aws, home_region, expected_id)
        except READ_ERRORS:
            evidence["problems"].append("the active AWS account identity could not be verified")
        if evidence["account_matches_snapshot"] is False:
            return evidence

    try:
        statuses = region_status(aws, home_region)
    except READ_ERRORS:
        evidence["problems"].append("AWS region availability could not be read completely")
        regions = sorted(declared_regions)
    else:
        evidence["region_status"] = statuses
        regions = [item["name"] for item in statuses if item["opt_in"] != "not-opted-in"]

    def read_inventory(region):
        return regional_inventory(aws, account, region, region in declared_regions)

    with ThreadPoolExecutor(max_workers=4) as pool:
        evidence["regions"] = list(pool.map(read_inventory, regions))
    return evidence
