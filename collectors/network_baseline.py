"""Join approved network selectors to configuration in the account being evaluated."""

import os
from datetime import datetime, timezone

from collectors.aws import network
from collectors.aws.client import Aws, AwsError
from collectors.github.commits import Gh
from collectors.github.registers import RegisterError, RegisterReader
from collectors.runtime import CollectionError
from lib.day_window import fmt
from tool import environment

REGISTERS = {
    "network-exposure": "entry-points",
    "vpc-traffic-rules": "network-paths",
    "service-link-protection": "network-paths",
}
READ_ERRORS = (AwsError, CollectionError, KeyError, TypeError, ValueError)


def collect(target):
    check = os.environ["RSC_CHECK"]
    config = environment.load()
    return collect_for(check, target, config, Gh(), Aws(os.environ["AWS_PROFILE"]))


def collect_for(check, target, config, gh, aws):
    name = REGISTERS[check]
    evidence = {"check": check, "target": target, "collected_at": fmt(datetime.now(timezone.utc)),
                "register": None, "expired_ids": [], "regions": [], "problems": []}
    try:
        register = RegisterReader(gh, config["records"]).read(name, environment=config["name"])
    except RegisterError as error:
        evidence["problems"].append(str(error))
        return evidence
    evidence["register"] = register["provenance"]
    evidence["expired_ids"] = register["expired_ids"]
    scopes = {row["region"]: row for row in register["scope"] if row["account"] == target}
    for region in scopes.keys() - set(config["regions"]):
        evidence["problems"].append(f"{name} declares an unconfigured region {region} for {target}")
    for region in config["regions"]:
        scope = scopes.get(region)
        if scope is None:
            evidence["problems"].append(f"{name} has no scope for {target}/{region}")
            continue
        if check == "network-exposure":
            entries = [e for e in register["entries"] if e["resource"]["account"] == target
                       and e["resource"]["region"] == region]
            observation = exposure(aws, region, scope, entries)
        else:
            entries = [e for e in register["entries"] if e["account"] == target and e["region"] == region]
            observation = paths(aws, region, target, entries, check)
        evidence["regions"].append(observation)
    return evidence


def exposure(aws, region, scope, entries):
    types = set(scope["resource-types"])
    result = {"region": region, "problems": [], "expected": [], "apis": None}
    problems = result["problems"]
    for resource_type in sorted(types - {"apigateway-rest"}):
        problems.append(f"public exposure for {resource_type} is outside this collector's scope")
    if "apigateway-rest" in types:
        result["expected"] = [{
            "id": item["id"], "name": item["resource"]["name"],
            "hostnames": item["dns"]["custom-hostnames"],
            "allow_default": item["dns"]["allow-default-endpoint"],
            "transport": item["protections"]["transport"],
            "authentication": item["protections"]["authentication"],
            "required_controls": item["protections"]["required-controls"],
        } for item in entries if item["resource"]["type"] == "apigateway-rest"]
        try:
            result["apis"] = network.rest_apis(aws, region, problems)
        except READ_ERRORS:
            problems.append("public REST API inventory could not be read")
    return result


def path_type(entry, target):
    source, dest = entry["source"], entry["destination"]
    if entry["protocol"] != "tcp" or entry.get("ports") != {"from": 443, "to": 443}:
        return None
    if dest.get("account") != target:
        return None
    if "cidr" in source and dest["type"] == "apigateway-rest":
        return "public-api"
    if source.get("account") == target and source.get("type") == "vpc" and dest["type"] == "vpc-endpoint":
        return "gateway-endpoint"
    return None


def paths(aws, region, target, entries, check):
    result = {"region": region, "problems": [], "paths": []}
    problems = result["problems"]
    vpc_check = check == "vpc-traffic-rules"
    endpoint_paths, api_paths = [], []
    for entry in entries:
        if not vpc_check and entry["action"] != "allow":
            continue
        path = path_type(entry, target)
        if path == "gateway-endpoint":
            endpoint_paths.append(entry)
        elif path == "public-api":
            if not vpc_check:
                api_paths.append(entry)
        else:
            problems.append(f"network path {entry['id']} is outside this collector's scope")
    if vpc_check:
        result["groups"] = None
        try:
            result["groups"] = network.security_groups(aws, region)
        except READ_ERRORS:
            problems.append("security-group inventory could not be read")
    if endpoint_paths:
        try:
            inventory = network.vpc_inventory(aws, region)
        except READ_ERRORS:
            problems.append("VPC, gateway endpoint or route-table inventory could not be read")
        else:
            for entry in endpoint_paths:
                try:
                    observed = network.gateway_path(inventory, entry, region)
                except READ_ERRORS:
                    problems.append(f"gateway endpoint configuration could not be read for {entry['id']}")
                    continue
                if vpc_check:
                    result["paths"].append({"id": entry["id"], "action": entry["action"],
                                            "routed": observed["routed"], "full_access": observed["full_access"]})
                else:
                    result["paths"].append(protection(entry, observed))
    if api_paths:
        try:
            apis = network.rest_apis(aws, region, problems, names={e["destination"]["name"] for e in api_paths})
        except READ_ERRORS:
            problems.append("public REST API inventory could not be read")
        else:
            for entry in api_paths:
                result["paths"].append(protection(entry, api_protection(apis, entry["destination"]["name"])))
    if not vpc_check and not endpoint_paths and not api_paths:
        problems.append("no approved allowed service paths in this scope can be evaluated")
    return result


def protection(entry, observed):
    return {"id": entry["id"], "expected": entry["protection"], "routed": observed["routed"],
            "transport": observed["transport"], "authentication": observed["authentication"]}


def api_protection(apis, name):
    observations = {"routed": None, "transport": None, "authentication": None}
    matches = [api for api in apis if api["name"] == name]
    if not matches:
        return {**observations, "routed": False}
    if len(matches) != 1:
        return observations
    api = matches[0]
    stages = api["stages"]
    complete = api["aliases_complete"] and api["stages_complete"]
    observations["routed"] = True if stages else (False if complete else None)
    transports = {stage["transport"] for stage in stages}
    if "tls" in transports:
        observations["transport"] = "tls"
    elif complete and transports == {"mtls"}:
        observations["transport"] = "mtls"
    routes = [stage["routes"] for stage in stages]
    if any(route and route["other"] for route in routes):
        observations["authentication"] = "other"
    elif complete and routes and all(route and route["iam"] for route in routes):
        observations["authentication"] = "aws-iam"
    return observations
