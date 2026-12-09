"""Normalize directly assigned IAM policies and configured role trust."""

import json
import re
from dataclasses import dataclass
from fnmatch import fnmatchcase
from urllib.parse import unquote

from collectors.aws.client import AwsError
from collectors.runtime import CollectionError

ENTITIES = (
    ("User", "UserDetailList"),
    ("Group", "GroupDetailList"),
    ("Role", "RoleDetailList"),
)
READ_ERRORS = (AwsError, CollectionError, OSError, TypeError, ValueError)
ADMIN_ACTIONS = ("iam:CreateUser", "iam:CreateRole", "iam:AttachRolePolicy",
                 "iam:PutRolePolicy", "organizations:CreateAccount")
ASSUME_ACTIONS = ("sts:assumerole", "sts:assumerolewithsaml", "sts:assumerolewithwebidentity")
ZOA_ELEVATED_SUFFIX = "-zoa-bg-aws-elevated"


def records(obj, key):
    value = obj.get(key)
    if not isinstance(value, list) or not all(isinstance(item, dict) for item in value):
        raise CollectionError(f"invalid or missing IAM {key}")
    return value


def statements(value):
    """AWS may return a JSON document or its URL-encoded string representation."""
    if isinstance(value, str):
        value = json.loads(unquote(value))
    if not isinstance(value, dict):
        raise CollectionError("invalid IAM policy document")
    entries = value.get("Statement")
    if isinstance(entries, dict):
        entries = [entries]
    if not isinstance(entries, list) or not entries or not all(
        isinstance(row, dict) and row.get("Effect") in ("Allow", "Deny") for row in entries
    ):
        raise CollectionError("invalid IAM policy statements")
    return entries


def strings(value):
    if isinstance(value, str) and value:
        return [value]
    if isinstance(value, list) and value and all(isinstance(item, str) and item for item in value):
        return value
    raise CollectionError("invalid IAM policy field")


def managed_documents(policies):
    documents = {}
    for policy in policies:
        arn = policy.get("Arn")
        if not isinstance(arn, str):
            continue
        try:
            defaults = [version for version in records(policy, "PolicyVersionList")
                        if version.get("IsDefaultVersion") is True]
            if len(defaults) == 1 and arn not in documents:
                documents[arn] = defaults[0].get("Document")
            else:
                documents[arn] = None
        except CollectionError:
            documents[arn] = None
    return documents


def user_inline_policies(aws, name, problems):
    listed = aws.call("iam", "list-user-policies", "--user-name", name)
    names = listed.get("PolicyNames") if isinstance(listed, dict) else None
    if (not isinstance(names, list) or not all(isinstance(item, str) and item for item in names)
            or len(set(names)) != len(names)
            or any(listed.get(key) for key in ("IsTruncated", "Marker", "NextToken"))):
        raise CollectionError("invalid or partial IAM inline user policy listing")
    policies = []
    for policy in names:
        try:
            detail = aws.call("iam", "get-user-policy", "--user-name", name, "--policy-name", policy)
            if (not isinstance(detail, dict) or detail.get("UserName") != name
                    or detail.get("PolicyName") != policy):
                raise CollectionError("IAM inline policy response does not match the request")
        except READ_ERRORS:
            problems.append(f"inline policy {policy} could not be read")
            continue
        policies.append(detail)
    return policies


@dataclass(frozen=True)
class Permission:
    name: str
    kind: str
    effect: str
    actions: tuple[str, ...]
    resources: tuple[str, ...]
    not_action: bool
    not_resource: bool
    conditional: bool

    @classmethod
    def read(cls, name, kind, entry):
        if ("Action" in entry) == ("NotAction" in entry) or ("Resource" in entry) == ("NotResource" in entry):
            raise CollectionError("IAM policy must specify one action and one resource selector")
        condition = entry.get("Condition", {})
        if not isinstance(condition, dict):
            raise CollectionError("invalid IAM policy condition")
        return cls(name, kind, entry["Effect"],
                   tuple(a.lower() for a in strings(entry.get("Action", entry.get("NotAction")))),
                   tuple(strings(entry.get("Resource", entry.get("NotResource")))),
                   "NotAction" in entry, "NotResource" in entry, bool(condition))

    @property
    def all_resources(self):
        return not self.not_resource and "*" in self.resources

    def matches_action(self, action):
        return any(fnmatchcase(action.lower(), pattern) for pattern in self.actions) != self.not_action

    def grant(self):
        return {"name": self.name, "type": self.kind, "conditional": self.conditional}


def covers_pattern(pattern, allows):
    if "*" in allows or pattern in allows or pattern.partition(":")[0] + ":*" in allows:
        return True
    return "*" not in pattern and "?" not in pattern and any(fnmatchcase(pattern, allow) for allow in allows)


def summarize_permissions(item, permissions):
    allows = [p for p in permissions if p.effect == "Allow"
              and not (p.not_resource and "*" in p.resources) and not (p.not_action and "*" in p.actions)]
    denies = [p for p in permissions if p.effect == "Deny"]
    item["explicit_deny"] = bool(denies)
    item["denied_admin_action"] = next((
        action for action in ADMIN_ACTIONS
        if any(p.all_resources and not p.conditional and p.matches_action(action) for p in denies)
    ), None)
    restored = {action for p in allows if p.all_resources and not p.not_action and not p.conditional
                for action in p.actions}
    # One real action outside every direct allow rules out all-action access. Resource
    # restrictions and conditions on those allows can only narrow the possible grants.
    omitted = next((action for action in ADMIN_ACTIONS if not any(p.matches_action(action) for p in allows)), None)
    inventory_complete = not item["problems"]
    for permission in allows:
        if permission.all_resources and not permission.not_action and "*" in permission.actions:
            grant = permission.grant()
            if grant not in item["grants"]:
                item["grants"].append(grant)
        elif permission.all_resources and permission.not_action:
            if all(covers_pattern(exclusion, restored) for exclusion in permission.actions):
                grant = permission.grant()
                if grant not in item["grants"]:
                    item["grants"].append(grant)
            elif omitted and inventory_complete:
                grant = {**permission.grant(), "excluded_action": omitted}
                if grant not in item["restricted_grants"]:
                    item["restricted_grants"].append(grant)
            else:
                item["problems"].append(
                    f"{permission.kind} policy {permission.name} has action exclusions requiring review")
        elif permission.not_resource and (permission.not_action or "*" in permission.actions):
            item["problems"].append(
                f"{permission.kind} policy {permission.name} has resource exclusions requiring review")
    for key in ("grants", "restricted_grants"):
        item[key].sort(key=lambda grant: (grant["type"], grant["name"], grant["conditional"]))


def summarize_principal(aws, kind, principal, managed):
    name = principal.get(kind + "Name")
    if not isinstance(name, str) or not name:
        raise CollectionError("IAM principal has no name")
    item = {"type": kind.lower(), "name": name, "grants": [], "restricted_grants": [], "problems": [],
            "permissions_boundary": bool(principal.get("PermissionsBoundary")), "explicit_deny": False}
    permissions = []
    for key in (kind + "PolicyList", "AttachedManagedPolicies"):
        try:
            if kind == "User" and key == "UserPolicyList" and key not in principal:
                policies = user_inline_policies(aws, name, item["problems"])
            else:
                policies = records(principal, key)
        except READ_ERRORS:
            item["problems"].append(f"{key} was unavailable")
            continue
        for policy in policies:
            source = policy.get("PolicyName")
            if not isinstance(source, str) or not source:
                item["problems"].append("an associated policy name was unavailable")
                continue
            if key == "AttachedManagedPolicies":
                arn = policy.get("PolicyArn")
                document = managed.get(arn) if isinstance(arn, str) else None
                source_kind = "managed"
            else:
                document = policy.get("PolicyDocument")
                source_kind = "inline"
            try:
                permissions.extend([Permission.read(source, source_kind, entry) for entry in statements(document)])
            except READ_ERRORS:
                item["problems"].append(f"{source_kind} policy {source} could not be assessed")
    summarize_permissions(item, permissions)
    return item


def inventory(aws, *, roles_only=False):
    """Collect examined principals and inventory gaps without retaining raw policies."""
    evidence = {"principals": [], "problems": []}
    entities = ENTITIES[-1:] if roles_only else ENTITIES
    filters = [kind for kind, _ in entities] + ["LocalManagedPolicy", "AWSManagedPolicy"]
    try:
        data = aws.call("iam", "get-account-authorization-details", "--filter", *filters)
        if not isinstance(data, dict) or data.get("IsTruncated") or data.get("Marker") or data.get("NextToken"):
            raise CollectionError("invalid or truncated IAM inventory")
    except READ_ERRORS:
        evidence["problems"].append("IAM authorization inventory could not be read completely")
        return evidence, {}
    try:
        managed = managed_documents(records(data, "Policies"))
    except CollectionError:
        managed = {}
        evidence["problems"].append("IAM managed policies could not be inventoried")
    role_ids = {}
    for kind, key in entities:
        try:
            principals = records(data, key)
        except CollectionError:
            evidence["problems"].append(f"IAM {kind.lower()} inventory could not be read")
            continue
        for principal in principals:
            if kind == "Role" and str(principal.get("Path", "")).startswith("/aws-service-role/"):
                continue
            try:
                item = summarize_principal(aws, kind, principal, managed)
            except READ_ERRORS:
                evidence["problems"].append(f"an IAM {kind.lower()} could not be assessed")
                continue
            evidence["principals"].append(item)
            if kind == "Role":
                role_ids[item["name"]] = principal.get("RoleId")
    return evidence, role_ids


def role_settings(aws, name, role_id):
    response = aws.call("iam", "get-role", "--role-name", name)
    role = response.get("Role") if isinstance(response, dict) else None
    if (not isinstance(role, dict) or role.get("RoleName") != name
            or not isinstance(role_id, str) or role.get("RoleId") != role_id):
        raise CollectionError("IAM role details do not match the inventory")
    return role


def wildcard_trust(value):
    """Classify plain wildcard AWS principals while leaving conditioned grants unresolved."""
    entries = statements(value)
    wildcard = False
    conditioned = False
    for entry in entries:
        if entry["Effect"] != "Allow":
            continue
        principal = entry.get("Principal")
        aws_principal = principal.get("AWS") if isinstance(principal, dict) else principal
        if aws_principal is None or "*" not in strings(aws_principal):
            continue
        actions = strings(entry.get("Action", entry.get("NotAction")))
        if "NotAction" not in entry and not any(fnmatchcase("sts:assumerole", action.lower()) for action in actions):
            continue
        condition = entry.get("Condition", {})
        if not isinstance(condition, dict):
            raise CollectionError("invalid IAM trust policy condition")
        if condition or "NotAction" in entry:
            conditioned = True
        else:
            wildcard = True
    if wildcard and not any(entry["Effect"] == "Deny" for entry in entries):
        return "unconditional"
    if wildcard or conditioned:
        return "unresolved"
    return "absent"


def zoa_lambda_trust(value, role_arn, name):
    """Compare the elevated role's configured trust with its same-account Lambda role."""
    if not isinstance(role_arn, str):
        raise CollectionError("ZOA role ARN was unavailable")
    prefix, _, path = role_arn.partition(":role/")
    if (path.rsplit("/", 1)[-1] != name
            or not re.fullmatch(r"arn:aws(?:-[a-z0-9-]+)?:iam::[0-9]{12}", prefix)):
        raise CollectionError("ZOA role ARN could not be verified")
    expected = f"{prefix}:role/{name.removesuffix(ZOA_ELEVATED_SUFFIX)}-zoa-lambda"
    found = False
    unexpected = False
    conditioned_unexpected = False
    assume_deny = False
    for entry in statements(value):
        if ("Action" in entry) == ("NotAction" in entry):
            raise CollectionError("invalid IAM trust action selector")
        patterns = [action.lower() for action in strings(entry.get("Action", entry.get("NotAction")))]
        actions = {action for action in ASSUME_ACTIONS
                   if any(fnmatchcase(action, pattern) for pattern in patterns) != ("NotAction" in entry)}
        if not actions:
            continue
        if entry["Effect"] == "Deny":
            assume_deny = True
            continue
        condition = entry.get("Condition", {})
        if not isinstance(condition, dict):
            raise CollectionError("invalid IAM trust policy condition")
        principal = entry.get("Principal")
        if not isinstance(principal, (dict, str)) or not principal:
            raise CollectionError("invalid IAM trust principal")
        aws = strings(principal["AWS"]) if isinstance(principal, dict) and "AWS" in principal else []
        if "sts:assumerole" in actions and expected in aws:
            found = True
        if not isinstance(principal, dict) or set(principal) != {"AWS"} or set(aws) != {expected}:
            if condition:
                conditioned_unexpected = True
            else:
                unexpected = True
    if not found or (unexpected and not assume_deny):
        return "mismatch"
    if unexpected or conditioned_unexpected or assume_deny:
        return "unresolved"
    return "match"
