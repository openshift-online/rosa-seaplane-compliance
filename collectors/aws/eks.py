"""Read EKS cluster state and resolve clusters explicitly declared for log queries."""

import re

from collectors.aws.client import AwsError
from collectors.runtime import CollectionError

READ_ERRORS = (AwsError, CollectionError, ValueError)
EKS_LOG_GROUP = re.compile(r"/aws/eks/([A-Za-z0-9][A-Za-z0-9_-]*)/cluster\Z")


def read(aws, region, operation, *args):
    doc = aws.call("eks", operation, *args, "--region", region, region=region)
    if not isinstance(doc, dict):
        raise CollectionError(f"invalid response for {operation}")
    return doc


def items(response, field, item_type):
    """Reject malformed results and residual tokens after CLI pagination."""
    found = response.get(field)
    if (not isinstance(found, list) or any(type(item) is not item_type for item in found)
            or any(response.get(key) for key in ("NextToken", "nextToken", "position"))):
        raise CollectionError(f"missing or partial inventory for {field}")
    return found


def unique_strings(found):
    if any(not value for value in found) or len(set(found)) != len(found):
        raise CollectionError("invalid or duplicate inventory item")
    return sorted(found)


def list_clusters(aws, region):
    return unique_strings(items(read(aws, region, "list-clusters"), "clusters", str))


def describe_cluster(aws, region, name):
    doc = read(aws, region, "describe-cluster", "--name", name).get("cluster")
    if not isinstance(doc, dict) or doc.get("name") != name:
        raise CollectionError("cluster response does not match the requested name")
    return doc


def declared_clusters(account, region):
    groups = account["log_query_groups"].get(region, [])
    return sorted({matched[1] for group in groups if (matched := EKS_LOG_GROUP.fullmatch(group))})


def observe(problems, label, load, default):
    try:
        return load()
    except READ_ERRORS:
        problems.append(f"could not read {label}")
        return default
