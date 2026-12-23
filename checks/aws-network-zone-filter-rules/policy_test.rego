package checks.aws_network_zone_filter_rules

import rego.v1

rule(number, action, cidr) := {"number": number, "action": action, "protocol": "-1", "cidr": cidr}

rules(own) := [
	rule(100, "allow", own),
	rule(110, "allow", "10.0.0.0/18"),
	rule(200, "deny", "10.0.0.0/16"),
	rule(210, "deny", "10.1.0.0/16"),
	rule(300, "allow", "0.0.0.0/0"),
]

acl(id, subnets, own) := {
	"id": id, "default": false, "associated": subnets, "excluded_rules": 0,
	"ingress": rules(own), "egress": rules(own),
}

slot(name, subnets, cidrs, own) := {
	"zone": "hcp-slot", "instance": name,
	"members": [{"subnet": s, "cidr": c, "cluster_tagged": false} | some i, s in subnets; c := cidrs[i]],
	"acls": [acl(sprintf("acl-%s", [name]), subnets, own)],
}

one := slot("01", ["subnet-a", "subnet-b"], ["10.1.0.0/24", "10.1.1.0/24"], "10.1.0.0/22")

two := slot("02", ["subnet-c", "subnet-d"], ["10.1.4.0/24", "10.1.5.0/24"], "10.1.4.0/22")

zone_entry := {"id": "zone-hcp-slot", "zone": "hcp-slot", "select": "subnet-tag",
	"tag": "seaplane.io/hcp-slot", "instances": 2, "members": 2, "region": null}

# A zone that cannot be discovered in this account, carried for another control.
cidr_zone := {"id": "zone-regional", "zone": "regional", "select": "cidr",
	"cidrs": ["10.9.0.0/16"], "region": null}

flow_entry := {"id": "flow-slot-to-other-slot", "from": "hcp-slot", "to": "hcp-slot",
	"instances": "different", "expect": "deny", "enforced_by": "network-acl", "region": null}

region := {"region": "us-east-1", "zones": [one, two]}

base := {"check": "aws-network-zone-filter-rules", "regions": [region],
	"expected": {"zones": [zone_entry], "flows": [flow_entry], "provenance": {"local": true, "file": "f.yaml"}}}

# Replace instance 02's rule list in both directions.
retuned(replacement) := [region_with | region_with := object.union(region, {"zones": [
	one,
	object.union(two, {"acls": [object.union(two.acls[0], {"ingress": replacement, "egress": replacement})]}),
]})]

test_declared_isolation_holds if count(deny) == 0 with input as base

test_a_policy_for_another_check_stays_quiet if {
	count(deny) == 0 with input as object.union(base, {"check": "aws-network-baseline"})
}

test_instance_count_reconciles_declared_against_discovered if {
	deny == {"us-east-1: zone hcp-slot has 1 instances, 2 declared [rule: zones.instance-count]"} with input as base
		with input.regions as [object.union(region, {"zones": [one]})]
	count(deny) == 0 with input as base with input.expected.zones as [object.union(zone_entry, {"instances": 2})]
}

test_member_count_catches_a_lost_or_stray_subnet if {
	# Trim the association too, so only the member count differs from the base.
	short := object.union(two, {"members": [two.members[0]],
		"acls": [object.union(two.acls[0], {"associated": ["subnet-c"]})]})
	deny == {"us-east-1 hcp-slot 02 has 1 members, 2 declared [rule: zones.member-count]"} with input as base
		with input.regions as [object.union(region, {"zones": [one, short]})]
	count(deny) == 0 with input as base
}

test_each_instance_needs_its_own_access_control_list if {
	shared := object.union(two, {"acls": [acl("acl-01", ["subnet-a", "subnet-b", "subnet-c", "subnet-d"], "10.1.4.0/22")]})
	results := deny with input as base with input.regions as [object.union(region, {"zones": [one, shared]})]
	results == {"us-east-1 hcp-slot 02 shares ACL acl-01 with 2 subnet(s) outside the instance [rule: zones.acl-not-dedicated]"}
	split := object.union(two, {"acls": [two.acls[0], acl("acl-03", ["subnet-c", "subnet-d"], "10.1.4.0/22")]})
	spanning := deny with input as base with input.regions as [object.union(region, {"zones": [one, split]})]
	spanning == {"us-east-1 hcp-slot 02 spans 2 network ACLs [rule: zones.acl-not-dedicated]"}
	count(deny) == 0 with input as base
}

test_a_member_that_fell_back_to_the_default_list_is_detected if {
	fallen := object.union(two, {"acls": [object.union(two.acls[0], {"default": true})]})
	results := deny with input as base with input.regions as [object.union(region, {"zones": [one, fallen]})]
	"us-east-1 hcp-slot 02 uses the default ACL acl-02 [rule: zones.acl-default]" in results
	count(deny) == 0 with input as base
}

test_a_peer_range_needs_an_explicit_all_protocol_deny if {
	without := array.concat(array.slice(rules("10.1.4.0/22"), 0, 3), [rule(300, "allow", "0.0.0.0/0")])
	results := deny with input as base with input.regions as retuned(without)
	count([msg | some msg in results; contains(msg, "zones.deny-rule-missing")]) == 4
	"us-east-1 hcp-slot 02 ACL acl-02 has no ingress deny covering peer range 10.1.0.0/24 [rule: zones.deny-rule-missing]" in results
	# A deny that only covers one protocol does not establish the control.
	narrowed := [r | some r in rules("10.1.4.0/22"); r.number != 210]
	tcp_only := array.concat(narrowed, [{"number": 210, "action": "deny", "protocol": "6", "cidr": "10.1.0.0/16"}])
	partial := deny with input as base with input.regions as retuned(tcp_only)
	count([msg | some msg in partial; contains(msg, "zones.deny-rule-missing")]) == 4
	count(deny) == 0 with input as base
}

test_an_allow_below_the_deny_opens_part_of_a_peer_range if {
	nested := array.concat([rule(50, "allow", "10.1.0.0/24")], rules("10.1.4.0/22"))
	results := deny with input as base with input.regions as retuned(nested)
	expected := "us-east-1 hcp-slot 02 ACL acl-02 ingress rule 50 allows 10.1.0.0/24, intersecting peer range 10.1.0.0/24 before the deny at 210 [rule: zones.flow-not-denied]"
	expected in results
	# Intersects, not contains: a /25 inside the peer range still opens a half of it.
	sliver := array.concat([rule(50, "allow", "10.1.0.128/25")], rules("10.1.4.0/22"))
	count([msg | some msg in deny with input as base with input.regions as retuned(sliver); contains(msg, "zones.flow-not-denied")]) == 2
	# The blanket allow sits above the deny, so it does not open the peer range.
	count(deny) == 0 with input as base
}

test_the_same_allow_above_the_deny_is_quiet if {
	reordered := array.concat(rules("10.1.4.0/22"), [rule(250, "allow", "10.1.0.0/24")])
	count(deny) == 0 with input as base with input.regions as retuned(reordered)
}

test_egress_is_judged_independently_of_ingress if {
	open := object.union(two.acls[0], {"egress": array.concat([rule(50, "allow", "10.1.0.0/24")], rules("10.1.4.0/22"))})
	asymmetric := [object.union(region, {"zones": [one, object.union(two, {"acls": [open]})]})]
	results := deny with input as base with input.regions as asymmetric
	count([msg | some msg in results; contains(msg, "egress")]) == 1
	count([msg | some msg in results; contains(msg, "ingress")]) == 0
}

test_a_flow_carried_by_another_control_is_left_alone if {
	nested := retuned(array.concat([rule(50, "allow", "10.1.0.0/24")], rules("10.1.4.0/22")))
	routed := object.union(flow_entry, {"enforced_by": "no-route"})
	count(deny) == 0 with input as base with input.regions as nested with input.expected.flows as [routed]
	# The same breach is reported when this check owns the flow.
	count([msg | some msg in deny with input as base with input.regions as nested; contains(msg, "zones.flow-not-denied")]) == 2
}

test_a_flow_this_check_owns_but_cannot_evaluate_is_reported if {
	for_each := [
		["same instances", object.union(flow_entry, {"instances": "same"})],
		["an allow expectation", object.union(flow_entry, {"expect": "allow"})],
		["a cross-zone pair", object.union(flow_entry, {"to": "regional"})],
		["an undiscoverable zone", {"id": "flow-rc", "from": "regional", "to": "regional",
			"instances": "different", "expect": "deny", "enforced_by": "network-acl", "region": null}],
	]
	every row in for_each {
		results := deny with input as base with input.expected.zones as [zone_entry, cidr_zone]
			with input.expected.flows as [row[1]]
		count([msg | some msg in results; contains(msg, "zones.flow-not-evaluated")]) == 1
	}
	# The shape this check does implement stays quiet.
	count(deny) == 0 with input as base with input.expected.zones as [zone_entry, cidr_zone]
}

test_a_declared_range_zone_is_carried_but_not_reconciled if {
	# No instances are discovered for it, and that is not a finding.
	count(deny) == 0 with input as base with input.expected.zones as [zone_entry, cidr_zone]
	# A flow naming it is still recognised as declared, so declaration-invalid stays quiet.
	results := deny with input as base with input.expected.zones as [zone_entry, cidr_zone]
		with input.expected.flows as [object.union(flow_entry, {"to": "regional"})]
	count([msg | some msg in results; contains(msg, "zones.declaration-invalid")]) == 0
}

test_a_zone_member_must_not_carry_a_cluster_tag if {
	tagged := object.union(one, {"members": [object.union(one.members[0], {"cluster_tagged": true}), one.members[1]]})
	results := deny with input as base with input.regions as [object.union(region, {"zones": [tagged, two]})]
	results == {"us-east-1 hcp-slot 01 member subnet-a carries a cluster membership tag [rule: zones.member-cluster-tagged]"}
	count(deny) == 0 with input as base
}

test_rules_outside_the_evaluated_family_are_reported if {
	skipped := object.union(two, {"acls": [object.union(two.acls[0], {"excluded_rules": 2})]})
	results := deny with input as base with input.regions as [object.union(region, {"zones": [one, skipped]})]
	results == {"us-east-1 hcp-slot 02 ACL acl-02 has 2 rule(s) this check does not evaluate [rule: zones.rules-not-evaluated]"}
	count(deny) == 0 with input as base
}

test_a_flow_naming_an_undeclared_zone_is_incomplete if {
	stray := object.union(flow_entry, {"to": "tenant"})
	results := deny with input as base with input.expected.flows as [stray]
	"us-east-1: flow flow-slot-to-other-slot names undeclared zone tenant [rule: zones.declaration-invalid]" in results
	count(deny) == 0 with input as base
}

test_an_account_with_no_declared_zones_passes_on_an_empty_inventory if {
	empty := {"region": "us-east-1", "zones": []}
	count(deny) == 0 with input as base with input.regions as [empty]
		with input.expected as {"zones": [], "flows": [], "provenance": {"local": true, "file": "f.yaml"}}
}

test_a_declaration_scoped_to_another_region_is_not_applied if {
	elsewhere := object.union(zone_entry, {"region": "us-west-2", "instances": 99})
	count(deny) == 0 with input as base with input.regions as [{"region": "us-east-1", "zones": []}]
		with input.expected.zones as [elsewhere]
		with input.expected.flows as []
}
