"""Read tag-selected network zones and the ordered ACL rules that enforce them.

A zone is a named group of subnets discovered by tag; each distinct tag value is one
instance. The reader normalizes instances, their members and the ordered rules of every
associated ACL, leaving the reachability decision to the policy.
"""

from collectors.runtime import CollectionError

# AWS returns a non-configurable final deny on every ACL. It is not evidence of a control,
# so it is excluded and the check requires an explicit deny instead.
IMPLICIT_RULE = 32767
CLUSTER_TAG = "kubernetes.io/cluster/"


def _tags(item):
    tags = item.get("Tags", [])
    if not isinstance(tags, list):
        raise CollectionError("invalid AWS resource tag list")
    return {tag["Key"]: tag["Value"] for tag in tags}


def _direction(entries, egress):
    rules = [{"number": entry["RuleNumber"], "action": entry["RuleAction"],
              "protocol": str(entry["Protocol"]), "cidr": entry["CidrBlock"]}
             for entry in entries if bool(entry["Egress"]) == egress and "CidrBlock" in entry]
    if len({rule["number"] for rule in rules}) != len(rules):
        raise CollectionError("network ACL reports duplicate rule numbers in one direction")
    return sorted(rules, key=lambda rule: rule["number"])


def _acl(acl):
    """Normalize one ACL, counting the IPv4 rules that cannot be evaluated."""
    configured = [entry for entry in acl["Entries"] if entry["RuleNumber"] != IMPLICIT_RULE]
    return {"id": acl["NetworkAclId"], "default": bool(acl["IsDefault"]),
            "associated": sorted({row["SubnetId"] for row in acl["Associations"]}),
            "ingress": _direction(configured, False), "egress": _direction(configured, True),
            "excluded_rules": sum(1 for entry in configured if "CidrBlock" not in entry)}


def _acl_by_subnet(acls):
    owners = {}
    for acl in acls:
        for row in acl["Associations"]:
            if owners.setdefault(row["SubnetId"], acl["NetworkAclId"]) != acl["NetworkAclId"]:
                raise CollectionError("a subnet reports more than one network ACL association")
    return owners


def _instances(subnets, declaration):
    """Group subnets into zone instances by the declared tag's value."""
    if declaration["select"] != "subnet-tag" or declaration["instanced"] != "tag-value":
        raise CollectionError(f"unsupported zone selector for {declaration['zone']}")
    found = {}
    for subnet in subnets:
        tags = _tags(subnet)
        value = tags.get(declaration["tag"])
        if value is None:
            continue
        found.setdefault(value, []).append({
            "subnet": subnet["SubnetId"], "cidr": subnet["CidrBlock"],
            "cluster_tagged": any(key.startswith(CLUSTER_TAG) for key in tags),
        })
    return found


def read_region(aws, region, declarations):
    """Return the discovered instances of every declared zone in one region."""
    subnets = aws.list("ec2", "describe-subnets", "Subnets", region=region)
    acls = aws.list("ec2", "describe-network-acls", "NetworkAcls", region=region)
    owners = _acl_by_subnet(acls)
    details = {acl["NetworkAclId"]: _acl(acl) for acl in acls}
    zones = []
    for declaration in declarations:
        for value, members in sorted(_instances(subnets, declaration).items()):
            members.sort(key=lambda member: member["subnet"])
            missing = [member["subnet"] for member in members if member["subnet"] not in owners]
            if missing:
                raise CollectionError("a zone member subnet has no network ACL association")
            zones.append({"zone": declaration["zone"], "instance": value, "members": members,
                          "acls": [details[acl] for acl in sorted({owners[m["subnet"]] for m in members})]})
    return {"region": region, "zones": zones}
