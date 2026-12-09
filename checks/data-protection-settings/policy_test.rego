package checks.data_protection_settings

import rego.v1

region := {
	"region": "us-east-1",
	"ebs_default": true,
	"volumes": [{"id": "vol-example", "encrypted": true}],
	"tables": [{"name": "example-table", "key_class": "customer-managed"}],
	"problems": [],
}

sample(value) := {"check": "data-protection-settings", "regions": [value]}

test_expected_encryption_passes if {
	result := deny with input as sample(region)
	count(result) == 0
}

test_disabled_default_is_detected_in_empty_region if {
	value := object.union(region, {"ebs_default": false, "volumes": [], "tables": []})
	result := deny with input as sample(value)
	count(result) == 1
	some msg in result
	endswith(msg, "[rule: data-protection.ebs-default-disabled]")
}

test_unencrypted_volume_fails_even_when_default_is_enabled if {
	value := object.union(region, {"volumes": [{"id": "vol-example", "encrypted": false}]})
	result := deny with input as sample(value)
	count(result) == 1
	some msg in result
	endswith(msg, "[rule: data-protection.ebs-unencrypted]")
}

test_unreadable_default_is_incomplete if {
	value := object.union(region, {"ebs_default": null, "problems": ["read denied"]})
	result := deny with input as sample(value)
	count(result) == 1
	some msg in result
	endswith(msg, "[rule: data-protection.evidence-unverified]")
}

test_known_key_mismatch_survives_partial_evidence if {
	value := object.union(region, {
		"tables": [{"name": "example-table", "key_class": "aws-owned"}],
		"problems": ["another table was unreadable"],
	})
	result := deny with input as sample(value)
	count(result) == 2
	some msg in result
	endswith(msg, "[rule: data-protection.dynamodb-key-not-customer-managed]")
}
