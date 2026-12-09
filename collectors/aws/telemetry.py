"""Read write-route identity boundaries from a deployed REST API."""

import json
import re
from hashlib import sha256

from collectors.aws import network
from collectors.runtime import CollectionError

WRITE_ROUTES = {"metrics": "/api/v1/receive", "logs": "/loki/api/v1/push"}
ROLE_ARN = re.compile(r"arn:[a-z0-9-]+:iam::[0-9]{12}:role/[A-Za-z0-9/_+=,.@-]+")
ACCOUNT_PRINCIPAL = re.compile(r"(?:arn:[a-z0-9-]+:iam::)?[0-9]{12}(?::root)?")
TENANT_HEADER = "integration.request.header.x-scope-orgid"


def identifier(value):
    return sha256(value.encode()).hexdigest()


def _strings(value):
    items = [value] if isinstance(value, str) else value
    if not isinstance(items, list) or not items or not all(isinstance(item, str) and item for item in items):
        raise CollectionError("unrecognized resource policy selector")
    return items


def _matches(pattern, text):
    return re.fullmatch(re.escape(pattern).replace(r"\*", ".*").replace(r"\?", "."), text) is not None


def _applies(statement, api_arn, route):
    if "Action" in statement:
        action_matches = any(_matches(value.lower(), "execute-api:invoke")
                             for value in _strings(statement["Action"]))
    else:
        action_matches = not any(_matches(value.lower(), "execute-api:invoke")
                                 for value in _strings(statement["NotAction"]))
    if not action_matches:
        return False
    excludes = "NotResource" in statement
    resources = _strings(statement["NotResource" if excludes else "Resource"])
    patterns = [api_arn + value.removeprefix("execute-api:") if value.startswith("execute-api:") else value
                for value in resources]
    return any(_matches(pattern, route) for pattern in patterns) != excludes


def _principals(statement):
    principal = statement.get("Principal")
    if isinstance(principal, dict):
        if set(principal) != {"AWS"}:
            return None
        principal = principal["AWS"]
    return _strings(principal) if principal is not None else None


def _deny_bound(statement):
    """A universal deny outside an exact role list limits even same-account callers."""
    if _principals(statement) != ["*"] or "NotPrincipal" in statement:
        return None
    conditions = statement.get("Condition", {})
    if len(conditions) != 1:
        return None
    operator, keys = next(iter(conditions.items()))
    if operator not in {"ArnNotEquals", "StringNotEquals"} or len(keys) != 1:
        return None
    key, value = next(iter(keys.items()))
    roles = set(_strings(value))
    return roles if key.lower() == "aws:principalarn" and all(ROLE_ARN.fullmatch(role) for role in roles) else None


def _broad_grant(statement):
    principals = _principals(statement)
    if not principals or not any(p == "*" or ACCOUNT_PRINCIPAL.fullmatch(p) for p in principals):
        return False
    condition = statement.get("Condition", {})
    return all(operator in {"StringEquals", "StringLike"} and isinstance(values, dict)
               and all(key.lower() in {"aws:principalorgid", "aws:principalaccount"} for key in values)
               for operator, values in condition.items())


def writer_scope(document, api_arn, stage_name, path):
    """Recognize enforceable role bounds and broad organizational grants."""
    if isinstance(document, dict):
        document = json.dumps(document)
    statements = network.statement_list(document)
    if statements is None:
        return {"mode": "unverified", "roles": []}
    route = f"{api_arn}/{stage_name}/POST{path}"
    relevant = [row for row in statements if _applies(row, api_arn, route)]
    denies = [row for row in relevant if row["Effect"] == "Deny"]
    bounds = [roles for row in denies if (roles := _deny_bound(row)) is not None]
    if bounds:
        return {"mode": "bounded", "roles": sorted(identifier(role) for role in set.intersection(*bounds))}
    if not denies and any(_broad_grant(row) for row in relevant if row["Effect"] == "Allow"):
        return {"mode": "broad", "roles": []}
    return {"mode": "unverified", "roles": []}


def tenant_mapping(integration):
    """Distinguish a client-supplied tenant, a trusted constant, and unknown mappings."""
    if not isinstance(integration, dict):
        return {"mode": "unverified", "tenant": None}
    params = integration.get("requestParameters") or {}
    headers = [value for key, value in params.items() if key.lower() == TENANT_HEADER]
    kind = integration.get("type", "").lower()
    if len(headers) == 1 and isinstance(headers[0], str):
        value = headers[0]
        if value.lower().startswith("method.request.header."):
            return {"mode": "unbound", "tenant": None}
        if kind == "http" and not integration.get("requestTemplates") and re.fullmatch(r"'[A-Za-z0-9._-]+'", value):
            return {"mode": "fixed", "tenant": identifier(value[1:-1])}
    if kind == "http_proxy" and not headers and not params and not integration.get("requestTemplates"):
        return {"mode": "unbound", "tenant": None}
    return {"mode": "unverified", "tenant": None}


def route_authentication(spec, operation):
    security = operation.get("security", spec.get("security", []))
    if not isinstance(security, list) or not all(isinstance(item, dict) for item in security):
        return None
    if not security or any(not item for item in security):
        return False
    counts = network.iam_routes({
        "paths": {"/": {"post": operation}},
        "components": spec.get("components", {}), "security": security,
    })
    return True if counts["iam"] == 1 else None


def deployed_writes(spec, api_arn, stage_name, approved):
    paths = spec["paths"]
    observations = []
    for kind, path in WRITE_ROUTES.items():
        methods = paths.get(path, {})
        operation = methods.get("post", methods.get("x-amazon-apigateway-any-method"))
        row = {"kind": kind, "observed": operation is not None, "authenticated": None,
               "writer_scope": {"mode": "unverified", "roles": []},
               "tenant_mapping": {"mode": "unverified", "tenant": None},
               "approved": None if approved is None else [
                   {"role": identifier(writer["role"]), "tenant": identifier(writer["tenant"])}
                   for writer in approved if writer["route"] == kind]}
        if operation is not None:
            try:
                row["authenticated"] = route_authentication(spec, operation)
            except (CollectionError, AttributeError, KeyError, TypeError, ValueError):
                pass
            try:
                row["writer_scope"] = writer_scope(spec.get("x-amazon-apigateway-policy"), api_arn, stage_name, path)
            except (CollectionError, AttributeError, KeyError, TypeError, ValueError):
                pass
            try:
                row["tenant_mapping"] = tenant_mapping(operation.get("x-amazon-apigateway-integration"))
            except (AttributeError, TypeError, ValueError):
                pass
        observations.append(row)
    return observations


def read_stages(aws, region, account, partition, entries, problems):
    # The existing metrics reader discovers the platform ingress by its RHOBS name.
    apis = network.rows(network.read(aws, region, "apigateway", "get-rest-apis"), "items")
    apis = [api for api in apis if "rhobs" in api["name"].lower()]
    if not apis:
        problems.append(f"{region}: no deployed telemetry gateway was discovered")
    for api in apis:
        api_id, name = api["id"], api["name"]
        response = network.read(aws, region, "apigateway", "get-stages", "--rest-api-id", api_id)
        stages = network.rows(response, "item")
        if not stages:
            problems.append(f"{region}: the telemetry gateway has no deployed stages")
        api_arn = f"arn:{partition}:execute-api:{region}:{account}:{api_id}"
        approved = entries.get(name)
        for stage in stages:
            try:
                spec = network.stage_export(aws, region, api_id, stage)
                routes = deployed_writes(spec, api_arn, stage["stageName"], approved)
            except (RuntimeError, AttributeError, KeyError, OSError, TypeError, ValueError):
                problems.append(f"{region}: a telemetry stage could not be verified")
                continue
            yield {"name": f"{region}/{name}/{stage['stageName']}", "routes": routes}
