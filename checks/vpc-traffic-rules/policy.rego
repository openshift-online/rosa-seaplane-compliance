package checks.vpc_traffic_rules

import rego.v1

applies if input.check == "vpc-traffic-rules"

with_rule(id, text) := sprintf("%s [rule: %s]", [text, id])

deny contains msg if {
	applies
	some problem in input.problems
	msg := with_rule("vpc.evidence-unverified", problem)
}

deny contains msg if {
	applies
	some region in input.regions
	some problem in region.problems
	msg := with_rule("vpc.evidence-unverified", sprintf("%s: %s", [region.region, problem]))
}

deny contains msg if {
	applies
	some region in input.regions
	some group in region.groups
	group.open_default
	msg := with_rule("vpc.open-default-group", sprintf("%s: default group %s contains rules", [region.region, group.id]))
}

deny contains msg if {
	applies
	some region in input.regions
	some group in region.groups
	group.public_egress
	msg := with_rule("vpc.unrestricted-egress", sprintf("%s: %s allows unrestricted internet egress", [region.region, group.id]))
}

deny contains msg if {
	applies
	some region in input.regions
	some path in region.paths
	is_boolean(path.routed)
	expected := {"allow": true, "deny": false}[path.action]
	path.routed != expected
	msg := with_rule("vpc.route-drift", sprintf("%s: gateway endpoint route %s differs from the approved %s action", [region.region, path.id, path.action]))
}

deny contains msg if {
	applies
	some region in input.regions
	some path in region.paths
	path.routed == true
	path.full_access == true
	msg := with_rule("vpc.full-endpoint-access", sprintf("%s: %s uses an endpoint policy that grants full service access", [region.region, path.id]))
}

deny contains msg if {
	applies
	some region in input.regions
	some path in region.paths
	path.routed == null
	msg := with_rule("vpc.evidence-unverified", sprintf("%s: endpoint route %s could not be verified", [region.region, path.id]))
}

deny contains msg if {
	applies
	some region in input.regions
	some path in region.paths
	path.routed == true
	path.full_access == null
	msg := with_rule("vpc.evidence-unverified", sprintf("%s: endpoint policy for %s could not be evaluated", [region.region, path.id]))
}
