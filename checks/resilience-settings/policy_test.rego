package checks.resilience_settings

import rego.v1

table := {
	"name": "example-zoa",
	"exists": true,
	"require_pitr": true,
	"require_deletion_protection": false,
	"pitr": true,
	"deletion_protection": false,
}

sample(item, problems) := {
	"check": "resilience-settings",
	"regions": [{"region": "us-east-1", "tables": [item], "problems": problems}],
}

test_configured_disabled_deletion_protection_is_accepted if {
	result := deny with input as sample(table, [])
	count(result) == 0
}

test_both_missing_protections_are_reported_when_required if {
	item := object.union(table, {"require_deletion_protection": true, "pitr": false})
	result := deny with input as sample(item, [])
	count(result) == 2
	some findings in result
	endswith(findings, "[rule: resilience.deletion-protection-disabled]")
}

test_missing_table_fails if {
	item := object.union(table, {"exists": false, "pitr": null, "deletion_protection": null})
	result := deny with input as sample(item, [])
	count(result) == 1
	some finding in result
	endswith(finding, "[rule: resilience.missing-table]")
}

test_unreadable_backup_state_is_incomplete if {
	item := object.union(table, {"pitr": null})
	result := deny with input as sample(item, ["backup access was denied"])
	count(result) == 1
	some finding in result
	endswith(finding, "[rule: resilience.evidence-unverified]")
}
