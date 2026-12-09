package checks.vpc_traffic_rules

import rego.v1

traffic_sample := {
	"check": "vpc-traffic-rules",
	"problems": [],
	"regions": [{"region": "us-east-1", "problems": [], "groups": [], "paths": [
		{"id": "endpoint", "action": "allow", "routed": true, "full_access": false},
	]}],
}

test_approved_endpoint_with_restricted_policy_passes if {
	result := deny with input as traffic_sample
	count(result) == 0
}

test_denied_route_association_fails if {
	path := {"id": "endpoint", "action": "deny", "routed": true, "full_access": false}
	row := object.union(traffic_sample.regions[0], {"paths": [path]})
	result := deny with input as object.union(traffic_sample, {"regions": [row]})
	some msg in result
	endswith(msg, "[rule: vpc.route-drift]")
}

test_unknown_route_is_incomplete if {
	path := {"id": "endpoint", "action": "allow", "routed": null, "full_access": null}
	row := object.union(traffic_sample.regions[0], {"paths": [path]})
	result := deny with input as object.union(traffic_sample, {"regions": [row]})
	count(result) == 1
	some msg in result
	endswith(msg, "[rule: vpc.evidence-unverified]")
}
