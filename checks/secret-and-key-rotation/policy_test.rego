package checks.secret_and_key_rotation

import rego.v1

key := {"id": "example-key", "enabled": true, "next_rotation": "2026-04-01T00:00:00Z"}
secret := {"name": "example-secret", "enabled": true, "next_rotation": "2026-03-20T00:00:00Z"}

sample(keys, secrets, problems) := {
	"check": "secret-and-key-rotation",
	"collected_at": "2026-03-01T00:00:00Z",
	"regions": [{"region": "us-east-1", "keys": keys, "secrets": secrets, "problems": problems}],
}

test_future_schedules_pass if {
	result := deny with input as sample([key], [secret], [])
	count(result) == 0
}

test_disabled_eligible_kms_key_fails if {
	item := object.union(key, {"enabled": false, "next_rotation": null})
	result := deny with input as sample([item], [secret], [])
	count(result) == 1
	some msg in result
	endswith(msg, "[rule: rotation.kms-disabled]")
}

test_overdue_secret_schedule_fails if {
	item := object.union(secret, {"next_rotation": "2026-02-28T00:00:00Z"})
	result := deny with input as sample([key], [item], [])
	count(result) == 1
	some msg in result
	endswith(msg, "[rule: rotation.overdue]")
}

test_unset_secret_schedule_requires_approved_expectation if {
	item := object.union(secret, {"enabled": null, "next_rotation": null})
	result := deny with input as sample([key], [item], [])
	count(result) == 1
	some msg in result
	endswith(msg, "[rule: rotation.evidence-unverified]")
}

test_configuration_only_secret_can_be_unscheduled if {
	item := object.union(secret, {"enabled": null, "next_rotation": null, "expectation": {"method": "configuration"}})
	result := deny with input as sample([key], [item], [])
	count(result) == 0
}

test_missing_required_schedule_and_external_evidence_are_distinct if {
	unscheduled := object.union(secret, {"enabled": false, "next_rotation": null})
	master := object.union(unscheduled, {"expectation": {"method": "aws-schedule"}})
	external := object.union(unscheduled, {"name": "external", "expectation": {"method": "external"}})
	result := deny with input as sample([key], [master, external], [])
	count(result) == 2
	some failure in result
	endswith(failure, "[rule: rotation.secret-schedule-disabled]")
	some incomplete in result
	endswith(incomplete, "[rule: rotation.evidence-unverified]")
}

external(current, rotated, next_rotation) := {
	"name": "external-secret",
	"enabled": null,
	"next_rotation": null,
	"expectation": {"method": "external"},
	"external_rotation": {
		"current_version_id": current,
		"record": {
			"version_id": "example-version",
			"rotated_at": rotated,
			"next_rotation": next_rotation,
			"issuer_reference": "https://issuer.example.com/records/123",
		},
	},
}

test_current_external_rotation_record_passes if {
	item := external("example-version", "2026-02-01T00:00:00Z", "2027-02-01T00:00:00Z")
	result := deny with input as sample([], [item], [])
	count(result) == 0
}

test_external_rotation_record_for_current_version_can_confirm_an_overdue_rotation if {
	item := external("example-version", "2025-02-01T00:00:00Z", "2026-02-01T00:00:00Z")
	result := deny with input as sample([], [item], [])
	count(result) == 1
	some msg in result
	endswith(msg, "[rule: rotation.overdue]")
}

test_external_rotation_with_unproven_current_version_or_invalid_time_is_incomplete if {
	every item in [
		external(null, "2026-02-01T00:00:00Z", "2027-02-01T00:00:00Z"),
		external("different-version", "2026-02-01T00:00:00Z", "2027-02-01T00:00:00Z"),
		external("example-version", "2026-03-02T00:00:00Z", "2027-03-02T00:00:00Z"),
	] {
		messages := deny with input as sample([], [item], [])
		count(messages) == 1
		some msg in messages
		endswith(msg, "[rule: rotation.evidence-unverified]")
	}
}

test_retired_fixture_must_be_absent if {
	item := object.union(secret, {"expectation": {"method": "retired-fixture"}})
	result := deny with input as sample([key], [item], [])
	count(result) == 1
	some msg in result
	endswith(msg, "[rule: rotation.fixture-still-present]")
}

derived := {"name": "derived-secret", "enabled": null, "next_rotation": null, "expectation": {
	"method": "derived", "source_name": secret.name,
}}

test_disabled_source_schedule_is_reported_once if {
	source := object.union(secret, {"enabled": false, "next_rotation": null, "expectation": {"method": "aws-schedule"}})
	result := deny with input as sample([key], [source, derived], [])
	count(result) == 1
	some finding in result
	endswith(finding, "[rule: rotation.secret-schedule-disabled]")
}

test_enabled_or_missing_schedule_requires_derived_refresh_evidence if {
	source := object.union(secret, {"expectation": {"method": "aws-schedule"}})
	some secrets in [[derived], [source, derived]]
	result := deny with input as sample([key], secrets, [])
	count(result) == 1
	some finding in result
	endswith(finding, "[rule: rotation.evidence-unverified]")
}
