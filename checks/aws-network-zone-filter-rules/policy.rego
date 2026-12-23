package checks.aws_network_zone_filter_rules

import rego.v1

applies if input.check == "aws-network-zone-filter-rules"

with_rule(id, text) := sprintf("%s [rule: %s]", [text, id])

directions := {"ingress", "egress"}

label(region, instance) := sprintf("%s %s %s", [region.region, instance.zone, instance.instance])

in_region(entry, region) if entry.region in {null, region.region}

found(region, name) := [instance | some instance in region.zones; instance.zone == name]

declared(region, name) if {
	some entry in input.expected.zones
	in_region(entry, region)
	entry.zone == name
}

# Only tag-selected zones are discovered, so only they can be reconciled or walked.
discovered_zone(region, name) if {
	some entry in input.expected.zones
	in_region(entry, region)
	entry.zone == name
	entry.select == "subnet-tag"
}

# The one flow shape this check implements: distinct instances of one discovered zone.
implemented(region, entry) if {
	entry.enforced_by == "network-acl"
	entry.expect == "deny"
	entry.instances == "different"
	entry["from"] == entry["to"]
	discovered_zone(region, entry["from"])
}

# Peer ranges this instance must not reach: the members of every other instance of its zone.
peers(region, zone, instance) := {member.cidr |
	some other in region.zones
	other.zone == zone
	other.instance != instance
	some member in other.members
}

denied_between_instances(region, zone) if {
	some entry in input.expected.flows
	in_region(entry, region)
	implemented(region, entry)
	entry["from"] == zone
}

# Rule numbers whose all-protocol deny covers the whole peer range.
covering(acl, direction, cidr) := {rule.number |
	some rule in acl[direction]
	rule.action == "deny"
	rule.protocol == "-1"
	net.cidr_contains(rule.cidr, cidr)
}

deny contains msg if {
	applies
	some region in input.regions
	some entry in input.expected.zones
	in_region(entry, region)
	entry.select == "subnet-tag"
	observed := count(found(region, entry.zone))
	observed != entry.instances
	msg := with_rule("zones.instance-count", sprintf("%s: zone %s has %d instances, %d declared", [
		region.region, entry.zone, observed, entry.instances,
	]))
}

deny contains msg if {
	applies
	some region in input.regions
	some entry in input.expected.zones
	in_region(entry, region)
	entry.select == "subnet-tag"
	some instance in found(region, entry.zone)
	count(instance.members) != entry.members
	msg := with_rule("zones.member-count", sprintf("%s has %d members, %d declared", [
		label(region, instance), count(instance.members), entry.members,
	]))
}

deny contains msg if {
	applies
	some region in input.regions
	some instance in region.zones
	count(instance.acls) != 1
	msg := with_rule("zones.acl-not-dedicated", sprintf("%s spans %d network ACLs", [
		label(region, instance), count(instance.acls),
	]))
}

deny contains msg if {
	applies
	some region in input.regions
	some instance in region.zones
	some acl in instance.acls
	members := {member.subnet | some member in instance.members}
	shared := {subnet | some subnet in acl.associated; not subnet in members}
	count(shared) > 0
	msg := with_rule("zones.acl-not-dedicated", sprintf("%s shares ACL %s with %d subnet(s) outside the instance", [
		label(region, instance), acl.id, count(shared),
	]))
}

deny contains msg if {
	applies
	some region in input.regions
	some instance in region.zones
	some acl in instance.acls
	acl.default
	msg := with_rule("zones.acl-default", sprintf("%s uses the default ACL %s", [label(region, instance), acl.id]))
}

deny contains msg if {
	applies
	some region in input.regions
	some instance in region.zones
	denied_between_instances(region, instance.zone)
	some acl in instance.acls
	some direction in directions
	some cidr in peers(region, instance.zone, instance.instance)
	count(covering(acl, direction, cidr)) == 0
	msg := with_rule("zones.deny-rule-missing", sprintf("%s ACL %s has no %s deny covering peer range %s", [
		label(region, instance), acl.id, direction, cidr,
	]))
}

deny contains msg if {
	applies
	some region in input.regions
	some instance in region.zones
	denied_between_instances(region, instance.zone)
	some acl in instance.acls
	some direction in directions
	some cidr in peers(region, instance.zone, instance.instance)
	blocked := covering(acl, direction, cidr)
	count(blocked) > 0
	some rule in acl[direction]
	rule.action == "allow"
	rule.number < min(blocked)
	net.cidr_intersects(rule.cidr, cidr)
	msg := with_rule("zones.flow-not-denied", sprintf("%s ACL %s %s rule %d allows %s, intersecting peer range %s before the deny at %d", [
		label(region, instance), acl.id, direction, rule.number, rule.cidr, cidr, min(blocked),
	]))
}

deny contains msg if {
	applies
	some region in input.regions
	some instance in region.zones
	some member in instance.members
	member.cluster_tagged
	msg := with_rule("zones.member-cluster-tagged", sprintf("%s member %s carries a cluster membership tag", [
		label(region, instance), member.subnet,
	]))
}

deny contains msg if {
	applies
	some region in input.regions
	some instance in region.zones
	some acl in instance.acls
	acl.excluded_rules > 0
	msg := with_rule("zones.rules-not-evaluated", sprintf("%s ACL %s has %d rule(s) this check does not evaluate", [
		label(region, instance), acl.id, acl.excluded_rules,
	]))
}

deny contains msg if {
	applies
	some region in input.regions
	some entry in input.expected.flows
	in_region(entry, region)
	some name in {entry["from"], entry["to"]}
	not declared(region, name)
	msg := with_rule("zones.declaration-invalid", sprintf("%s: flow %s names undeclared zone %s", [
		region.region, entry.id, name,
	]))
}

deny contains msg if {
	applies
	some region in input.regions
	some entry in input.expected.flows
	in_region(entry, region)
	entry.enforced_by == "network-acl"
	not implemented(region, entry)
	msg := with_rule("zones.flow-not-evaluated", sprintf("%s: flow %s (%s to %s, %s instances, expect %s) is not a shape this check evaluates", [
		region.region, entry.id, entry["from"], entry["to"], entry.instances, entry.expect,
	]))
}
