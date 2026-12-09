package checks.cluster_direct_writes

import rego.v1

hours := [hour | some hour in numbers.range(0, 23)]

evidence(totals, positive, invalid, review) := {
	"check": "cluster-direct-writes",
	"regions": [{"region": "test-region", "problems": [], "clusters": [{
		"name": "test-cluster",
		"problems": [],
		"audit": {"positive_hours": positive, "missing_hours": [], "invalid_records": invalid, "totals": totals, "write_review": review},
	}]}],
}

write := {
	"count": 2,
	"actor": "example-controller",
	"impersonated_user": "",
	"verb": "update",
	"target": {"api-group": "coordination.k8s.io", "resource": "leases", "subresource": "", "namespace": "example", "name": "leader"},
	"start": "2026-12-07T00:00:00Z",
	"end": "2026-12-07T12:00:00Z",
	"interactive": false,
	"node_authenticated": true,
}

scope := {
	"id": "reviewed-operation",
	"actor": write.actor,
	"impersonated_user": "",
	"verbs": [write.verb],
	"target": write.target,
	"start": write.start,
	"end": write.end,
	"node_authenticated": true,
}

review(groups) := {
	"groups": groups,
	"controller_scopes": {write.actor: {"leases": [scope]}},
	"operator_scopes": {"exact": [object.union(scope, {"id": "reviewed-id", "impersonated_user": "effective-user"})]},
}

has_rule(messages, rule) if {
	some message in messages
	endswith(message, sprintf("[rule: %s]", [rule]))
}

test_complete_idle_audit_day_passes if {
	result := deny with input as evidence({"writes": 0, "anonymous_writes": 0}, hours, 0, review([]))
	count(result) == 0
}

test_unreviewed_authenticated_activity_is_incomplete if {
	totals := {"writes": 5, "anonymous_writes": 0, "unattributed_writes": 1}
	other := object.union(write, {"target": object.union(write.target, {"name": "unknown"})})
	attribution_missing := object.union(write, {"actor": "", "count": 1})
	result := deny with input as evidence(totals, hours, 0, review([write, other, attribution_missing]))
	count(result) == 1
	has_rule(result, "cluster-writes.approval-unverified")
	some message in result
	contains(message, "3 write or interactive operation(s) require approval review, including 1")
	contains(message, "\"name\":\"unknown\"")
}

test_approved_writes_still_leave_anonymous_writes_as_violations if {
	totals := {"writes": 3, "anonymous_writes": 1, "unattributed_writes": 0}
	result := deny with input as evidence(totals, hours, 0, review([write]))
	count(result) == 1
	has_rule(result, "cluster-writes.anonymous")
}

test_anonymous_write_and_missing_audit_hour_are_distinct if {
	totals := {"writes": 1, "anonymous_writes": 1, "unattributed_writes": 0}
	result := deny with input as evidence(totals, array.slice(hours, 1, 24), 0, review([]))
	count(result) == 2
	has_rule(result, "cluster-writes.anonymous")
	has_rule(result, "cluster-writes.evidence-incomplete")
}

test_unrecognized_stream_data_is_incomplete if {
	result := deny with input as evidence({"writes": 0, "anonymous_writes": 0}, hours, 1, review([]))
	has_rule(result, "cluster-writes.evidence-incomplete")
}

test_write_counts_must_reconcile if {
	totals := {"writes": 3, "anonymous_writes": 0, "approved_writes": 3}
	result := deny with input as evidence(totals, hours, 0, review([write]))
	has_rule(result, "cluster-writes.evidence-incomplete")
}

test_controller_scope_requires_matching_identity_verb_target_and_full_window if {
	matching_scope_ids(review([]), write) == {"reviewed-operation"}
	every difference in [
		{"actor": "another-caller"},
		{"impersonated_user": "effective-user"},
		{"verb": "delete"},
		{"target": object.union(write.target, {"namespace": "other"})},
		{"start": "2026-12-06T23:59:59Z"},
		{"end": "2026-12-07T12:00:01Z"},
		{"node_authenticated": false},
		{"interactive": true},
	] {
		matching_scope_ids(review([]), object.union(write, difference)) == set()
	}
}

test_operator_scope_requires_one_exact_audit_id_and_the_effective_identity if {
	event := object.union(write, {"count": 1, "audit_id": "exact", "impersonated_user": "effective-user"})
	matching_scope_ids(review([]), event) == {"reviewed-id"}
	matching_scope_ids(review([]), object.union(event, {"count": 2})) == set()
	matching_scope_ids(review([]), object.union(event, {"audit_id": "different"})) == set()
	matching_scope_ids(review([]), object.union(event, {"impersonated_user": "different"})) == set()
}

test_verified_lifecycle_only_covers_a_single_event if {
	event := object.union(write, {
		"count": 1, "audit_id": "cleanup", "verb": "delete",
		"lifecycle": {"kind": "namespace-teardown", "audit_id": "delete-namespace"},
	})
	aggregate := object.union(event, {"count": 2})
	unreviewed_groups(review([event, aggregate])) == [aggregate]
}

test_examples_are_bounded_and_ranked_without_hiding_unreviewed_counts if {
	groups := [object.union(write, {"actor": "unknown", "count": n}) | some n in numbers.range(1, 25)]
	count(unreviewed_groups(review(groups))) == 25
	examples := review_examples(groups)
	count(examples) == 20
	examples[0].count == 25
	examples[19].count == 6
}
