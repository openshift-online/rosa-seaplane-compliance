package checks.unused_role_permissions

import rego.v1

mature := {
	"id": "AROAEXAMPLE",
	"name": "example",
	"kind": "role",
	"status": "reported",
	"report": {"services": [{"name": "example-service", "last_access": null}]},
}

baseline := {
	"check": "unused-role-permissions",
	"records_verified": true,
	"review_start": "2025-12-01T00:00:00Z",
	"collected_at": "2026-03-01T04:00:00Z",
	"principals": [mature],
	"exceptions": [],
	"problems": [],
}

exception := {
	"principal_id": "AROAEXAMPLE",
	"service": "example-service",
	"starts": "2025-12-01T00:00:00Z",
	"expires": "2026-03-01T04:00:01Z",
}

test_never_accessed_is_a_violation if {
	result := deny with input as baseline
	count(result) == 1
	some denial in result
	contains(denial, "unused-permissions.service")
}

test_matching_exception_is_bounded_and_exact if {
	result := deny with input as object.union(baseline, {"exceptions": [exception]})
	count(result) == 0
	expired := object.union(exception, {"expires": baseline.collected_at})
	count(deny) == 1 with input as object.union(baseline, {"exceptions": [expired]})
	wrong_id := object.union(exception, {"principal_id": "AROAOTHER"})
	count(deny) == 1 with input as object.union(baseline, {"exceptions": [wrong_id]})
}

test_cutoff_is_inclusive if {
	used := object.union(mature, {"report": {"services": [{"name": "example-service", "last_access": baseline.review_start}]}})
	count(deny) == 0 with input as object.union(baseline, {"principals": [used]})
}

test_known_violation_survives_another_failed_report if {
	unavailable := {"kind": "user", "name": "example-user", "status": "unavailable", "problem": "report failed"}
	result := deny with input as object.union(baseline, {"principals": [mature, unavailable]})
	count(result) == 2
	some denial in result
	contains(denial, "unused-permissions.evidence-unverified")
}

test_other_check_ignored if {
	count(deny) == 0 with input as object.union(baseline, {"check": "another-check", "problems": ["gap"]})
}
