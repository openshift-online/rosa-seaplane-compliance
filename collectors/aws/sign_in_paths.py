"""Read federation providers and every forwarding rule on platform UI load balancers."""

import re
from urllib.parse import unquote
from xml.etree import ElementTree

from collectors.aws import eks
from collectors.aws.client import AwsError
from collectors.github.ui_baseline import select
from collectors.runtime import CollectionError, mask_account_ids
from collectors.ui_authentication import UI_CLIENTS, issuer_url, oidc_endpoints

READ_ERRORS = (AwsError, CollectionError, ValueError, TypeError, KeyError, AttributeError, OSError)
SAML_METADATA = "{urn:oasis:names:tc:SAML:2.0:metadata}"
TARGET_NAME = re.compile(r"-sre-(argocd|grafana|prometheus|thanos)$")


def read(aws, service, operation, region, *arguments):
    if region:
        arguments = (*arguments, "--region", region)
    document = aws.call(service, operation, *arguments, region=region)
    if not isinstance(document, dict):
        raise CollectionError(f"invalid response for {operation}")
    return document


def provider_info(aws, provider, arn):
    if provider == "saml":
        response = read(aws, "iam", "get-saml-provider", None, "--saml-provider-arn", arn)
        try:
            metadata = response["SAMLMetadataDocument"]
            root = ElementTree.fromstring(unquote(metadata) if metadata.startswith("%") else metadata)
        except ElementTree.ParseError:
            raise CollectionError("invalid federation metadata") from None
        if root.tag != f"{SAML_METADATA}EntityDescriptor" or not root.attrib.get("entityID"):
            raise CollectionError("federation metadata has no single issuer")
        return root.attrib["entityID"], []
    response = read(aws, "iam", "get-open-id-connect-provider", None, "--open-id-connect-provider-arn", arn)
    observed = response["Url"]
    issuer = issuer_url(observed if observed.startswith("https://") else f"https://{observed}")
    if not issuer:
        raise CollectionError("federation metadata has no issuer")
    return issuer, eks.unique_strings(eks.items(response, "ClientIDList", str))


def account_federation(aws, baseline, problems):
    rules = select(baseline, ("protocol", "name"), "federation-provider")
    scoped = any(row["region"] == "global" for row in (baseline or {}).get("scope", []))
    providers = []
    for kind, operation, field, prefix in (
            ("saml", "list-saml-providers", "SAMLProviderList", "saml-provider/"),
            ("oidc", "list-open-id-connect-providers", "OpenIDConnectProviderList", "oidc-provider/")):
        try:
            rows = eks.items(read(aws, "iam", operation, None), field, dict)
            arns = eks.unique_strings([row["Arn"] for row in rows])
            if any(not isinstance(arn, str) or not arn.split(":", 5)[-1].startswith(prefix) for arn in arns):
                raise CollectionError("invalid identity-provider reference")
        except READ_ERRORS:
            problems.append(f"could not inventory account {kind.upper()} federation providers")
            continue
        for arn in arns:
            name = arn.split(":", 5)[-1].removeprefix(prefix)
            try:
                issuer, audiences = provider_info(aws, kind, arn)
            except READ_ERRORS:
                problems.append(f"could not read metadata for {kind.upper()} provider {mask_account_ids(name)}")
                continue
            key = (kind, name)
            rule = rules.get(key)
            approved = None
            if rule:
                expected_issuer = issuer_url(rule["issuer"]) if kind == "oidc" else rule["issuer"]
                approved = issuer == expected_issuer and set(audiences) == set(rule.get("audiences", []))
            elif scoped and key not in rules:
                approved = False
            providers.append({"name": mask_account_ids(name), "protocol": kind, "issuer": mask_account_ids(issuer),
                              "audiences": [mask_account_ids(item) for item in audiences], "approved": approved})
    return providers


def elb_rows(aws, region, operation, field, *arguments):
    return eks.items(read(aws, "elbv2", operation, region, *arguments), field, dict)


def named_resources(rows, arn_key, name_key):
    resources = {}
    for row in rows:
        arn, name = row[arn_key], row[name_key]
        if not isinstance(arn, str) or not arn or not isinstance(name, str) or not name or arn in resources:
            raise CollectionError("invalid or duplicate load-balancer inventory")
        resources[arn] = row
    return resources


def ui_load_balancers(aws, region, problems):
    all_balancers = elb_rows(aws, region, "describe-load-balancers", "LoadBalancers")
    applications = named_resources([row for row in all_balancers if row["Type"] == "application"],
                                   "LoadBalancerArn", "LoadBalancerName")
    targets = {}
    scope = {arn for arn, row in applications.items() if row["LoadBalancerName"].endswith("-sre")}
    try:
        targets = named_resources(elb_rows(aws, region, "describe-target-groups", "TargetGroups"),
                                  "TargetGroupArn", "TargetGroupName")
        for row in targets.values():
            if TARGET_NAME.search(row["TargetGroupName"]):
                scope.update(set(eks.items(row, "LoadBalancerArns", str)) & applications.keys())
    except READ_ERRORS:
        problems.append(f"could not reconcile the UI target group inventory in {region}")
    # Also find a UI load balancer whose name has changed.
    names = list(applications)
    for start in range(0, len(names), 20):
        batch = set(names[start:start + 20])
        try:
            rows = elb_rows(aws, region, "describe-tags", "TagDescriptions", "--resource-arns", *sorted(batch))
            if len(rows) != len(batch) or {row["ResourceArn"] for row in rows} != batch:
                raise CollectionError("partial load-balancer tag inventory")
            for row in rows:
                if any(tag.get("Key") == "module" and tag.get("Value") == "sre-ui-alb"
                       for tag in eks.items(row, "Tags", dict)):
                    scope.add(row["ResourceArn"])
        except READ_ERRORS:
            problems.append(f"could not verify UI load-balancer ownership tags in {region}")
    return [applications[arn] for arn in sorted(scope)], targets


def forward_services(action, targets):
    arns = set()
    if action.get("TargetGroupArn"):
        arns.add(action["TargetGroupArn"])
    if action.get("ForwardConfig"):
        arns |= {item["TargetGroupArn"] for item in eks.items(action["ForwardConfig"], "TargetGroups", dict)}
    if not arns:
        raise CollectionError("forwarding route has no readable destination")
    services = set()
    for arn in arns:
        row = targets.get(arn)
        parts = arn.split("/")
        if not row and len(parts) != 3:
            raise CollectionError("invalid forwarding destination")
        name = row["TargetGroupName"] if row else parts[1]
        match = TARGET_NAME.search(name)
        services.add(match[1] if match else "unknown")
    return sorted(services)


def ordered_actions(actions):
    if len(actions) == 1:
        return actions
    order = [action.get("Order") for action in actions]
    if any(type(value) is not int or value < 1 for value in order) or len(order) != len(set(order)):
        raise CollectionError("missing or inconsistent action order")
    return sorted(actions, key=lambda action: action["Order"])


def oidc_matches(config, expected, service):
    if not expected or not expected["issuer"]:
        return None
    endpoints = tuple(config.get(key) for key in ("AuthorizationEndpoint", "TokenEndpoint", "UserInfoEndpoint"))
    if issuer_url(config.get("Issuer")) != expected["issuer"] or endpoints != oidc_endpoints(expected["issuer"]):
        return False
    client = expected["clients"].get(service)
    if not client:
        return None
    return config.get("ClientId") == client


def group_protection(client_records, region, issuer, client):
    record = client_records.get((region, issuer, client))
    if not record:
        return None
    return set(record["groups"]) == set(record["observed-allowed-groups"])


def forwarding_routes(actions, targets, scheme, expected, records, region, label):
    actions = ordered_actions(actions)
    routes = []
    for index, action in enumerate(actions):
        if action["Type"] != "forward":
            continue
        preceding = [step for step in actions[:index] if step["Type"] in {"authenticate-oidc", "authenticate-cognito"}]
        oidc = preceding[0].get("AuthenticateOidcConfig") if len(preceding) == 1 else None
        cognito = preceding[0].get("AuthenticateCognitoConfig") if len(preceding) == 1 else None
        auth = oidc if oidc else cognito
        if len(preceding) == 1 and not isinstance(auth, dict):
            raise CollectionError("preceding authentication action has no configuration")
        mode = auth.get("OnUnauthenticatedRequest", "authenticate") if isinstance(auth, dict) else None
        if mode not in {None, "authenticate", "deny", "allow"}:
            raise CollectionError("unrecognized forwarding authentication behavior")
        protected = scheme == "HTTPS" and len(preceding) == 1 and mode in {"authenticate", "deny"}
        for service in forward_services(action, targets):
            provider = oidc_matches(oidc, expected, service) if isinstance(oidc, dict) else (
                False if preceding and expected and expected["issuer"] else None)
            groups = None
            if service == "grafana" and protected and provider is True:
                issuer = issuer_url(oidc.get("Issuer"))
                groups = group_protection(records, region, issuer, oidc.get("ClientId"))
            routes.append({"name": label, "service": service, "auth_before_forward": protected,
                           "provider_approved": provider, "log_ui": service == "grafana",
                           "log_access_restricted": groups})
    return routes


def listeners(aws, region, balancer, targets, expected, records, problems):
    name = mask_account_ids(balancer["LoadBalancerName"])
    rows = elb_rows(aws, region, "describe-listeners", "Listeners", "--load-balancer-arn", balancer["LoadBalancerArn"])
    routes = []
    for listener in rows:
        label = f"{name} port {listener['Port']}"
        scheme = listener["Protocol"]
        try:
            rules = elb_rows(aws, region, "describe-rules", "Rules", "--listener-arn", listener["ListenerArn"])
            if sum(rule.get("IsDefault") is True for rule in rules) != 1:
                raise CollectionError("listener rule inventory has no single default")
        except READ_ERRORS:
            problems.append(f"could not read every listener rule on {label}")
            rules = []
        try:
            routes.extend(forwarding_routes(eks.items(listener, "DefaultActions", dict), targets, scheme,
                                            expected, records, region, f"{label} default route"))
        except READ_ERRORS:
            problems.append(f"could not evaluate the default route on {label}")
        for rule in rules:
            if rule["IsDefault"]:
                continue
            try:
                routes.extend(forwarding_routes(eks.items(rule, "Actions", dict), targets, scheme,
                                                expected, records, region, f"{label} rule {rule['Priority']}"))
            except READ_ERRORS:
                problems.append(f"could not evaluate a forwarding rule on {label}")
    return routes


def region_state(aws, region, expected, require_gateway, records):
    result = {"name": region, "routes": [], "missing_services": [], "problems": []}
    problems = result["problems"]
    try:
        balancers, targets = ui_load_balancers(aws, region, problems)
    except READ_ERRORS:
        problems.append(f"could not inventory application load balancers in {region}")
        return result
    for balancer in balancers:
        try:
            result["routes"].extend(listeners(aws, region, balancer, targets, expected, records, problems))
        except READ_ERRORS:
            problems.append(f"could not inventory UI listeners in {region}")
    if require_gateway and expected is None:
        problems.append(f"could not verify the intended UI gateway configuration in {region}")
    if require_gateway and expected and expected["enabled"] and not problems:
        result["missing_services"] = sorted(set(UI_CLIENTS) - {route["service"] for route in result["routes"]})
    return result
