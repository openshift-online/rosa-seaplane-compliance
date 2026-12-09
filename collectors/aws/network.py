"""Read regional REST API and VPC configuration without publishing raw AWS responses."""

import json
from pathlib import Path
from tempfile import TemporaryDirectory

from collectors.aws.client import AwsError
from collectors.runtime import CollectionError

PUBLIC = {"REGIONAL", "EDGE"}
METHODS = {"get", "put", "post", "delete", "options", "head", "patch", "trace",
           "x-amazon-apigateway-any-method"}


def read(aws, region, service, operation, *args):
    return aws.call(service, operation, "--region", region, *args, region=region)


def rows(response, key):
    values = response.get(key)
    if not isinstance(values, list) or any(not isinstance(item, dict) for item in values):
        raise CollectionError(f"invalid AWS inventory field {key}")
    return values


def public_endpoint(item):
    types = set(item["endpointConfiguration"]["types"])
    if types and types <= PUBLIC:
        return True
    if types == {"PRIVATE"}:
        return False
    raise CollectionError("unknown REST API endpoint type")


def iam_routes(spec):
    """Count deployed operations that do and do not require SigV4."""
    schemes = spec.get("components", {}).get("securitySchemes", {})
    iam = {name for name, scheme in schemes.items()
           if scheme.get("x-amazon-apigateway-authtype") == "awsSigv4"}
    default = spec.get("security", [])
    authenticated, other = 0, 0
    for path in spec["paths"].values():
        for method in METHODS & path.keys():
            security = path[method].get("security", default)
            if not isinstance(security, list) or any(
                    not isinstance(option, dict) or option.keys() - schemes.keys() for option in security):
                raise CollectionError("unrecognized deployed route security scheme")
            if security and all(iam & option.keys() for option in security):
                authenticated += 1
            else:
                other += 1
    if authenticated + other == 0:
        raise CollectionError("deployed API export contains no operations")
    return {"iam": authenticated, "other": other}


def stage_export(aws, region, api, stage):
    """Read the OpenAPI definition for the deployment serving a REST stage."""
    canary = stage.get("canarySettings") or {}
    if canary.get("percentTraffic", 0) > 0 and canary.get("deploymentId") != stage["deploymentId"]:
        raise CollectionError("the stage also serves a different canary deployment")
    with TemporaryDirectory() as directory:
        path = Path(directory) / "stage.json"
        read(aws, region, "apigateway", "get-export", "--rest-api-id", api,
             "--stage-name", stage["stageName"], "--export-type", "oas30",
             "--parameters", "extensions=apigateway", str(path))
        return json.loads(path.read_text())


def deployed_routes(aws, region, api, stage):
    return iam_routes(stage_export(aws, region, api, stage))


def domain_mappings(aws, region, problems):
    """Return all readable public mappings and whether the alias inventory is complete."""
    mappings, complete = [], True
    try:
        domains = rows(read(aws, region, "apigateway", "get-domain-names"), "items")
    except (AwsError, CollectionError, ValueError):
        problems.append("public custom-domain inventory could not be read")
        return mappings, False
    for domain in domains:
        try:
            if not public_endpoint(domain):
                continue
            hostname = domain["domainName"].lower().rstrip(".")
            mode = domain.get("routingMode", "BASE_PATH_MAPPING_ONLY")
            if mode != "BASE_PATH_MAPPING_ONLY":
                problems.append("a public custom domain uses routing rules outside this check's scope")
                complete = False
                if mode != "ROUTING_RULE_THEN_BASE_PATH_MAPPING":
                    continue
            mtls = bool((domain.get("mutualTlsAuthentication") or {}).get("truststoreUri"))
            if "REGIONAL" in domain["endpointConfiguration"]["types"]:
                response = read(aws, region, "apigatewayv2", "get-api-mappings", "--domain-name", hostname)
                targets = [(item["ApiId"], item["Stage"]) for item in rows(response, "Items")]
            else:
                response = read(aws, region, "apigateway", "get-base-path-mappings", "--domain-name", hostname)
                targets = [(item["restApiId"], item["stage"]) for item in rows(response, "items")]
            mappings.extend((api_id, stage, hostname, mtls) for api_id, stage in targets)
        except (AwsError, CollectionError, KeyError, TypeError, ValueError):
            problems.append("mappings for a public custom domain could not be verified")
            complete = False
    return mappings, complete


def rest_apis(aws, region, problems, *, names=None):
    """Observe public REST APIs at deployed stages, including default and custom access."""
    apis = rows(read(aws, region, "apigateway", "get-rest-apis"), "items")
    mappings, complete = domain_mappings(aws, region, problems)
    results = []
    for api in apis:
        if names is not None and api["name"] not in names:
            continue
        if not public_endpoint(api):
            continue
        name, api_id = api["name"], api["id"]
        enabled = not api.get("disableExecuteApiEndpoint", False)
        result = {"name": name, "default_endpoint": enabled, "aliases_complete": complete,
                  "stages_complete": False, "stages": []}
        results.append(result)
        try:
            stages = rows(read(aws, region, "apigateway", "get-stages", "--rest-api-id", api_id), "item")
        except (AwsError, CollectionError, ValueError):
            problems.append(f"deployed stages could not be read for {name}")
            continue
        result["stages_complete"] = True
        stage_names = {stage["stageName"] for stage in stages}
        api_mappings = [(stage, hostname, mtls) for ident, stage, hostname, mtls in mappings if ident == api_id]
        if any(stage != "(none)" and stage not in stage_names for stage, _, _ in api_mappings):
            problems.append(f"a custom domain maps to an unreadable stage of {name}")
            result["aliases_complete"] = False
        for stage in stages:
            stage_name = stage["stageName"]
            aliases = [(hostname, mtls) for mapped, hostname, mtls in api_mappings
                       if mapped in (stage_name, "(none)")]
            if not enabled and not aliases:
                continue
            default = (stage.get("methodSettings") or {}).get("*/*", {})
            controls = {"stage-throttling": all(type(default.get(key)) in (int, float) and default[key] > 0
                                                for key in ("throttlingRateLimit", "throttlingBurstLimit"))}
            if stage.get("webAclArn"):
                controls["waf"] = True
            if enabled or any(not mtls for _, mtls in aliases):
                transport = "tls"
            else:
                transport = "mtls" if result["aliases_complete"] else None
            try:
                routes = deployed_routes(aws, region, api_id, stage)
            except (AwsError, CollectionError, OSError, KeyError, TypeError, ValueError):
                routes = None
                problems.append(f"deployed route authentication could not be read for {name}/{stage_name}")
            result["stages"].append({"name": stage_name, "hostnames": sorted({host for host, _ in aliases}),
                                     "transport": transport, "routes": routes, "controls": controls})
    return results


def name_tag(resource):
    return next((tag["Value"] for tag in resource.get("Tags", []) if tag["Key"] == "Name"), None)


def statement_list(document):
    try:
        policy = json.loads(document)
        statements = policy["Statement"]
        if isinstance(statements, dict):
            statements = [statements]
        if isinstance(statements, list) and statements and all(
                isinstance(s, dict) and s.get("Effect") in {"Allow", "Deny"} for s in statements):
            return statements
    except (KeyError, TypeError, ValueError):
        pass
    return None


def wildcard(value):
    return value == "*" or isinstance(value, list) and "*" in value


def covers_service(statement, service):
    actions = statement.get("Action")
    if isinstance(actions, str):
        actions = [actions]
    principal = statement.get("Principal")
    if isinstance(principal, dict):
        principal = principal.get("AWS")
    return (wildcard(principal) and wildcard(statement.get("Resource"))
            and isinstance(actions, list) and any(action.lower() in ("*", f"{service}:*") for action in actions)
            and not {"NotAction", "NotPrincipal", "NotResource"} & statement.keys())


def denies_plaintext(statement, service):
    return covers_service(statement, service) and statement.get("Condition") in (
        {"Bool": {"aws:SecureTransport": "false"}}, {"Bool": {"aws:SecureTransport": ["false"]}},
    )


def endpoint_access(document, service):
    """Distinguish a proven TLS deny, an unrestricted policy, and an ambiguous policy."""
    statements = statement_list(document)
    if statements is None:
        return None, None
    denies = [s for s in statements if s["Effect"] == "Deny"]
    broad_allow = any(s["Effect"] == "Allow" and not s.get("Condition") and covers_service(s, service)
                      for s in statements)
    tls_deny = any(denies_plaintext(s, service) for s in denies)
    # A TLS requirement leaves the service permissions of HTTPS requests unchanged.
    full_access = broad_allow
    if broad_allow and any(not denies_plaintext(s, service) for s in denies):
        full_access = None  # Other denies require a policy-aware assessment.
    if tls_deny:
        return full_access, "tls"
    if full_access is True:
        return full_access, "tls-not-required"
    return full_access, None


def vpc_inventory(aws, region):
    vpcs = rows(read(aws, region, "ec2", "describe-vpcs"), "Vpcs")
    endpoints = rows(read(aws, region, "ec2", "describe-vpc-endpoints"), "VpcEndpoints")
    tables = rows(read(aws, region, "ec2", "describe-route-tables"), "RouteTables")
    return vpcs, endpoints, tables


def gateway_path(inventory, path, region):
    """Resolve a declared VPC-to-gateway-endpoint route using AWS IDs after name matching."""
    vpcs, endpoints, tables = inventory
    name = path["source"]["name"]
    dest = path["destination"]["name"]
    result = {"id": path["id"], "routed": None, "full_access": None,
              "transport": None, "authentication": None}
    matching = [vpc["VpcId"] for vpc in vpcs if name_tag(vpc) == name]
    if len(matching) != 1:
        return result
    vpc_id = matching[0]
    matches = [ep for ep in endpoints if ep["VpcId"] == vpc_id and name_tag(ep) == dest]
    if not matches:
        return {**result, "routed": False}
    if len(matches) != 1 or matches[0]["VpcEndpointType"] != "Gateway":
        return result
    endpoint = matches[0]
    attached = set(endpoint["RouteTableIds"])
    ep_id = endpoint["VpcEndpointId"]
    vpc_tables = {t["RouteTableId"]: t for t in tables if t["VpcId"] == vpc_id}
    if not attached <= vpc_tables.keys():
        return result
    active = {table_id for table_id, table in vpc_tables.items()
              if any(route.get("GatewayId") == ep_id and route["State"] == "active"
                     for route in table["Routes"])}
    if not active <= attached:
        return result
    if endpoint["State"] != "available" or active != attached:
        return result
    service = next((name for name in ("dynamodb", "s3")
                    if endpoint["ServiceName"] == f"com.amazonaws.{region}.{name}"), None)
    if service is None:
        return result
    full_access, transport = endpoint_access(endpoint.get("PolicyDocument"), service)
    return {**result, "routed": bool(active), "full_access": full_access,
            "transport": transport, "authentication": "aws-iam" if service == "dynamodb" else None}


def security_groups(aws, region):
    groups = rows(read(aws, region, "ec2", "describe-security-groups"), "SecurityGroups")
    findings = []
    for group in groups:
        ingress, egress = rows(group, "IpPermissions"), rows(group, "IpPermissionsEgress")
        public_egress = any(permission["IpProtocol"] == "-1" and (
            any(row.get("CidrIp") == "0.0.0.0/0" for row in permission.get("IpRanges", []))
            or any(row.get("CidrIpv6") == "::/0" for row in permission.get("Ipv6Ranges", []))
        ) for permission in egress)
        if public_egress or group["GroupName"] == "default" and (ingress or egress):
            findings.append({"id": group["GroupId"], "open_default": group["GroupName"] == "default",
                             "public_egress": public_egress})
    return findings
