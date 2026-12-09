package checks.service_link_protection

import rego.v1

protection_sample := {
	"check": "service-link-protection",
	"problems": [],
	"regions": [{"region": "us-east-1", "problems": [], "paths": [
		{
			"id": "endpoint", "expected": {"transport": "tls", "authentication": "aws-iam"},
			"routed": true, "transport": "tls", "authentication": "aws-iam",
		},
	]}],
}

test_observed_tls_and_iam_pass if {
	result := deny with input as protection_sample
	count(result) == 0
}

test_dynamodb_route_alone_does_not_prove_tls if {
	row := protection_sample.regions[0]
	path := object.union(row.paths[0], {"transport": null})
	result := deny with input as object.union(protection_sample, {"regions": [object.union(row, {"paths": [path]})]})
	count(result) == 1
	some msg in result
	endswith(msg, "[rule: service-link.evidence-unverified]")
}

test_unrestricted_endpoint_policy_is_a_protection_violation if {
	row := protection_sample.regions[0]
	path := object.union(row.paths[0], {"transport": "tls-not-required"})
	result := deny with input as object.union(protection_sample, {"regions": [object.union(row, {"paths": [path]})]})
	count(result) == 1
	some msg in result
	endswith(msg, "[rule: service-link.protection-drift]")
}

test_missing_configured_route_fails if {
	row := protection_sample.regions[0]
	path := object.union(row.paths[0], {"routed": false, "transport": null, "authentication": null})
	result := deny with input as object.union(protection_sample, {"regions": [object.union(row, {"paths": [path]})]})
	count(result) == 1
	some msg in result
	endswith(msg, "[rule: service-link.protection-drift]")
}
