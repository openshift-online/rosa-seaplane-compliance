package checks.privileged_role_assumptions

import rego.v1

role := {
	"id": "AROAEXAMPTARGET",
	"name": "example-role",
	"last_used_at": "2026-03-01T12:10:00Z",
	"classified": true,
	"problems": [],
}

session := {
	"id": "example-event",
	"role_id": role.id,
	"actor_id": "role:AROAEXAMPLEACTOR",
	"issued_at": "2026-03-01T12:00:00Z",
	"expires_at": "2026-03-01T13:00:00Z",
	"duration_seconds": 3600,
	"duration_evidence": "expiration",
	"role_verified": true,
	"problems": [],
}

path := {
	"role_id": role.id,
	"actor_id": session.actor_id,
	"starts": "2026-03-01T12:00:00Z",
	"expires": "2026-03-02T00:00:00Z",
}

baseline := {
	"check": "privileged-role-assumptions",
	"scope_verified": true,
	"window": {"start": "2026-03-01T00:00:00Z", "end": "2026-03-02T00:00:00Z"},
	"roles": [role],
	"assumptions": [session],
	"paths": [path],
	"problems": [],
}

test_exact_time_bounded_path_is_approved if {
	count(deny) == 0 with input as baseline
	expired := object.union(path, {"starts": "2026-02-01T00:00:00Z", "expires": session.issued_at})
	denials := deny with input as object.union(baseline, {"paths": [expired]})
	count(denials) == 1
	some denial in denials
	contains(denial, "privileged-session.path")
}

test_session_length_is_independent_of_missing_approval_scope if {
	long := object.union(session, {"duration_seconds": 7200, "expires_at": "2026-03-01T14:00:00Z"})
	denials := deny with input as object.union(baseline, {
		"scope_verified": false,
		"paths": [],
		"problems": ["approval scope unavailable"],
		"assumptions": [long],
	})
	count(denials) == 2
	some denial in denials
	contains(denial, "privileged-session.duration")
}

test_last_use_after_expiration_is_incomplete if {
	later := object.union(role, {"last_used_at": session.expires_at})
	denials := deny with input as object.union(baseline, {"roles": [later]})
	count(denials) == 1
	some denial in denials
	contains(denial, "privileged-session.use-unverified")
}

test_prior_day_session_can_corroborate_last_use if {
	earlier := object.union(session, {"issued_at": "2026-02-28T23:59:00Z", "expires_at": "2026-03-01T00:59:00Z"})
	used := object.union(role, {"last_used_at": "2026-03-01T00:10:00Z"})
	count(deny) == 0 with input as object.union(baseline, {"roles": [used], "assumptions": [earlier], "paths": []})
}

test_other_check_ignored if {
	count(deny) == 0 with input as object.union(baseline, {"check": "another-check", "problems": ["gap"]})
}
