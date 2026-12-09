package checks.audit_log_protection

import rego.v1

trail := {
	"name": "example",
	"logging": true,
	"file_validation": true,
	"cloudwatch": {"customer_key": true},
	"bucket": {"blocks_public": true, "policy_public": false, "public_acl": null},
}

doc(trails, complete, problems) := {
	"check": "audit-log-protection",
	"regions": [{"region": "us-east-1", "trails": trails, "inventory_complete": complete, "problems": problems}],
}

test_protected_active_trail_without_a_trail_key_passes if {
	result := deny with input as doc([trail], true, [])
	count(result) == 0
}

test_confirmed_empty_inventory_fails if {
	result := deny with input as doc([], true, [])
	count(result) == 1
	some finding in result
	endswith(finding, "[rule: audit-protection.trail-missing]")
}

test_unreadable_inventory_is_incomplete if {
	result := deny with input as doc([], false, ["trail inventory was denied"])
	count(result) == 1
	some finding in result
	endswith(finding, "[rule: audit-protection.evidence-unverified]")
}

test_unreadable_bucket_is_incomplete if {
	part := object.union(trail, {"bucket": null})
	result := deny with input as doc([part], true, ["bucket lookup denied"])
	count(result) == 1
	some finding in result
	endswith(finding, "[rule: audit-protection.evidence-unverified]")
}

test_cloudwatch_key_is_still_required if {
	part := object.union(trail, {"cloudwatch": {"customer_key": false}})
	result := deny with input as doc([part], true, [])
	count(result) == 1
	some finding in result
	endswith(finding, "[rule: audit-protection.log-group-key-missing]")
}

test_public_shared_archive_fails if {
	archive := {"name": "example-archive", "settings": {"policy_public": true}, "problems": []}
	result := deny with input as object.union(doc([trail], true, []), {"shared_archive": archive})
	count(result) == 1
	some finding in result
	endswith(finding, "[rule: audit-protection.public-bucket-setting]")
}

test_unreadable_shared_archive_is_incomplete if {
	archive := {"name": "example-archive", "settings": {"policy_public": null}, "problems": ["archive lookup denied"]}
	result := deny with input as object.union(doc([trail], true, []), {"shared_archive": archive})
	count(result) == 1
	some finding in result
	endswith(finding, "[rule: audit-protection.evidence-unverified]")
}
