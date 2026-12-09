package checks.resource_policy_exposure

import rego.v1

sample(buckets, problems) := {"check": "resource-policy-exposure", "buckets": buckets, "problems": problems}

test_public_policy_fails_alongside_an_unreadable_policy if {
	buckets := [
		{"region": "us-east-1", "name": "example-public", "policy_status": "public"},
		{"region": "us-west-2", "name": "example-unknown", "policy_status": null},
	]
	result := deny with input as sample(buckets, ["policy unavailable"])
	count(result) == 2
	some msg in result
	endswith(msg, "[rule: resource-policy.public-bucket]")
}

test_known_absent_policy_is_not_incomplete if {
	result := deny with input as sample([{"region": "us-east-1", "name": "example-closed", "policy_status": "no-policy"}], [])
	count(result) == 0
}

test_unknown_inventory_is_incomplete if {
	result := deny with input as sample([], ["inventory unavailable"])
	count(result) == 1
	some msg in result
	endswith(msg, "[rule: resource-policy.evidence-unverified]")
}
