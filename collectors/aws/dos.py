"""Discover public endpoints and read request-rate and managed protections."""

import json
import math
from pathlib import Path
from tempfile import TemporaryDirectory

from collectors.aws import network
from collectors.aws.client import AwsError
from collectors.runtime import CollectionError, mask_account_ids

READ_ERRORS = (AwsError, CollectionError, KeyError, OSError, TypeError, ValueError)
GLOBAL_REGION = "us-east-1"


def _positive(value):
    return type(value) in (int, float) and math.isfinite(value) and value > 0


def _limit(settings, rate, burst):
    return _positive(settings.get(rate)) and _positive(settings.get(burst))


def rest_throttle(aws, region, api, stage):
    rate, burst = "throttlingRateLimit", "throttlingBurstLimit"
    settings = stage.get("methodSettings") or {}
    default = settings.get("*/*", {})
    overrides = {key: value for key, value in settings.items() if key != "*/*"}
    if _limit(default, rate, burst) and all(_limit(default | row, rate, burst) for row in overrides.values()):
        return True
    if not overrides:
        return False
    spec = network.stage_export(aws, region, api, stage)
    if not isinstance(spec.get("paths"), dict):
        raise CollectionError("deployed stage paths are unavailable")
    methods = []
    for path, operations in spec["paths"].items():
        for verb in network.METHODS & operations.keys():
            method = "*" if verb == "x-amazon-apigateway-any-method" else verb.upper()
            keys = (f"{path}/{method}", f"{path.lstrip('/')}/{method}",
                    f"{path.replace('~', '~0').replace('/', '~1')}/{method}")
            matches = [overrides[key] for key in set(keys) if key in overrides]
            if len(matches) > 1:
                raise CollectionError("ambiguous request throttle settings")
            methods.append(_limit(default | (matches[0] if matches else {}), rate, burst))
    if not methods:
        raise CollectionError("no methods in the deployed stage export")
    return all(methods)


def v2_throttle(aws, region, api, stage):
    rate, burst = "ThrottlingRateLimit", "ThrottlingBurstLimit"
    default = stage.get("DefaultRouteSettings") or {}
    overrides = stage.get("RouteSettings") or {}
    if _limit(default, rate, burst) and all(_limit(default | row, rate, burst) for row in overrides.values()):
        return True
    if not overrides:
        return False
    if api["ProtocolType"] != "HTTP":
        return None  # The HTTP export API does not cover WebSocket deployments.
    with TemporaryDirectory() as directory:
        path = Path(directory) / "stage.json"
        network.read(aws, region, "apigatewayv2", "export-api", "--api-id", api["ApiId"],
                     "--stage-name", stage["StageName"], "--specification", "OAS30", "--output-type", "JSON",
                     str(path))
        spec = json.loads(path.read_text())
    routes = []
    for route, operations in spec["paths"].items():
        for verb in network.METHODS & operations.keys():
            key = f"{verb.upper()} {route}"
            if verb == "x-amazon-apigateway-any-method":
                key = "$default" if operations[verb].get("isDefaultRoute") else f"ANY {route}"
            routes.append(_limit(default | overrides.get(key, {}), rate, burst))
    if not routes:
        raise CollectionError("no routes in the deployed stage export")
    return all(routes)


def shield_protections(aws):
    status = network.read(aws, GLOBAL_REGION, "shield", "get-subscription-state").get("SubscriptionState")
    if status == "INACTIVE":
        return set()
    if status != "ACTIVE":
        raise CollectionError("managed protection subscription state is unknown")
    response = network.read(aws, GLOBAL_REGION, "shield", "list-protections")
    return {row["ResourceArn"] for row in network.rows(response, "Protections")}


def enforcing_rate_rule(acl):
    """Credit a blocking, endpoint-wide rate rule reachable before any allow."""
    earlier_allow = False
    uncertain = False
    for rule in sorted(network.rows(acl, "Rules"), key=lambda row: row["Priority"]):
        statement, action = rule["Statement"], rule.get("Action", {})
        rate = statement.get("RateBasedStatement")
        if rate and "Block" in action and _positive(rate.get("Limit")):
            if not earlier_allow and rate.get("AggregateKeyType") == "IP" and "ScopeDownStatement" not in rate:
                return True
            uncertain = True
        if {"ManagedRuleGroupStatement", "RuleGroupReferenceStatement"} & statement.keys():
            if "Count" not in rule.get("OverrideAction", {}):
                uncertain = earlier_allow = True
        if "Allow" in action:
            earlier_allow = True
    return None if uncertain else False


def regional_rate_rule(aws, region, arn):
    response = network.read(aws, region, "wafv2", "get-web-acl-for-resource", "--resource-arn", arn)
    acl = response.get("WebACL")
    return False if acl is None else enforcing_rate_rule(acl)


def distribution_rate_rule(aws, arn):
    if not arn:
        return False
    parts = arn.split("/")
    if len(parts) != 4 or not parts[0].endswith(":global") or parts[1] != "webacl":
        return None
    response = network.read(aws, GLOBAL_REGION, "wafv2", "get-web-acl", "--scope", "CLOUDFRONT",
                            "--name", parts[2], "--id", parts[3])
    return enforcing_rate_rule(response["WebACL"])


def _read_control(collect):
    try:
        return collect()
    except READ_ERRORS:
        return None


def _endpoint(kind, resource, name=None, *, throttle=False, rate=False, managed=False):
    return {
        "kind": kind, "resource": resource, "name": mask_account_ids(name or resource),
        "request_throttle": throttle, "web_rate_limit": rate, "managed_protection": managed,
    }


def _rest_endpoints(aws, region, partition, problems):
    apis = network.rows(network.read(aws, region, "apigateway", "get-rest-apis"), "items")
    if any(network.public_endpoint(api) and api.get("disableExecuteApiEndpoint") for api in apis):
        mappings, _ = network.domain_mappings(aws, region, problems)
    else:
        mappings = []
    for api in apis:
        if not network.public_endpoint(api):
            continue
        api_id = api["id"]
        response = network.read(aws, region, "apigateway", "get-stages", "--rest-api-id", api_id)
        stages = network.rows(response, "item")
        mapped = {stage for ident, stage, _, _ in mappings if ident == api_id}
        if mapped - {stage["stageName"] for stage in stages} - {"(none)"}:
            problems.append(f"{region}: a public mapping points to a missing REST stage")
        for stage in stages:
            name = stage["stageName"]
            if api.get("disableExecuteApiEndpoint") and not ({name, "(none)"} & mapped):
                continue
            arn = f"arn:{partition}:apigateway:{region}::/restapis/{api_id}/stages/{name}"
            throttle = _read_control(lambda: rest_throttle(aws, region, api_id, stage))
            rate = _read_control(lambda: regional_rate_rule(aws, region, arn)) if stage.get("webAclArn") else False
            yield _endpoint("apigateway-rest", api["name"], f"{api['name']}/{name}",
                            throttle=throttle, rate=rate)


def _v2_mappings(aws, region, problems):
    domains = network.read(aws, region, "apigatewayv2", "get-domain-names")
    for domain in network.rows(domains, "Items"):
        if domain.get("RoutingMode", "API_MAPPING_ONLY") not in {"API_MAPPING_ONLY", "BASE_PATH_MAPPING_ONLY"}:
            problems.append(f"{region}: custom domain routing rules need additional endpoint evidence")
        response = network.read(aws, region, "apigatewayv2", "get-api-mappings",
                                "--domain-name", domain["DomainName"])
        yield from ((row["ApiId"], row["Stage"]) for row in network.rows(response, "Items"))


def _v2_endpoints(aws, region, problems):
    apis = network.rows(network.read(aws, region, "apigatewayv2", "get-apis"), "Items")
    mappings = set(_v2_mappings(aws, region, problems)) if any(api.get("DisableExecuteApiEndpoint") for api in apis) else set()
    for api in apis:
        if api["ProtocolType"] not in {"HTTP", "WEBSOCKET"}:
            raise CollectionError("unknown gateway protocol")
        response = network.read(aws, region, "apigatewayv2", "get-stages", "--api-id", api["ApiId"])
        for stage in network.rows(response, "Items"):
            name = stage["StageName"]
            if api.get("DisableExecuteApiEndpoint") and (api["ApiId"], name) not in mappings:
                continue
            throttle = _read_control(lambda: v2_throttle(aws, region, api, stage))
            yield _endpoint("apigateway-v2", api["Name"], f"{api['Name']}/{name}", throttle=throttle)


def _managed(arn, protected):
    return arn in protected if protected is not None else None


def _load_balancers(aws, region, protected):
    rows = network.rows(network.read(aws, region, "elbv2", "describe-load-balancers"), "LoadBalancers")
    for lb in rows:
        if lb["Scheme"] != "internet-facing":
            continue
        arn, name = lb["LoadBalancerArn"], lb["LoadBalancerName"]
        rate = _read_control(lambda: regional_rate_rule(aws, region, arn)) if lb["Type"] == "application" else False
        yield _endpoint("elbv2", name, rate=rate, managed=_managed(arn, protected))


def _classic_balancers(aws, region, protected, partition, account):
    response = network.read(aws, region, "elb", "describe-load-balancers")
    for lb in network.rows(response, "LoadBalancerDescriptions"):
        if lb["Scheme"] == "internet-facing":
            name = lb["LoadBalancerName"]
            arn = f"arn:{partition}:elasticloadbalancing:{region}:{account}:loadbalancer/{name}"
            yield _endpoint("elb", name, managed=_managed(arn, protected))


def distributions(aws, protected):
    markers = set()
    args = ()
    while True:
        page = network.read(aws, GLOBAL_REGION, "cloudfront", "list-distributions",
                            "--no-paginate", *args)["DistributionList"]
        items = [] if page.get("Quantity") == 0 else network.rows(page, "Items")
        for distribution in items:
            if distribution["Enabled"]:
                rate = _read_control(lambda: distribution_rate_rule(aws, distribution["WebACLId"]))
                yield _endpoint("cloudfront", distribution["Id"], rate=rate,
                                managed=_managed(distribution["ARN"], protected))
        if page["IsTruncated"] is False:
            return
        marker = page.get("NextMarker")
        if not isinstance(marker, str) or not marker or marker in markers:
            raise CollectionError("invalid distribution continuation marker")
        markers.add(marker)
        args = ("--marker", marker)


def regional_endpoints(aws, region, partition, account, protected, problems):
    sources = (
        ("REST gateway", _rest_endpoints(aws, region, partition, problems)),
        ("HTTP and WebSocket gateway", _v2_endpoints(aws, region, problems)),
        ("load balancer", _load_balancers(aws, region, protected)),
        ("classic load balancer", _classic_balancers(aws, region, protected, partition, account)),
    )
    endpoints = []
    for label, rows in sources:
        try:
            endpoints.extend(rows)
        except READ_ERRORS:
            problems.append(f"{region}: could not finish reading the {label} inventory")
    return endpoints
