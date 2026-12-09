package checks.cluster_audit_security_events

import rego.v1

hours := [hour | some hour in numbers.range(0, 23)]

evidence(totals, positive, invalid, problems) := {
	"check": "cluster-audit-security-events",
	"regions": [{"region": "test-region", "problems": [], "clusters": [{
		"name": "test-cluster", "problems": problems,
		"audit": {"positive_hours": positive, "missing_hours": [], "invalid_records": invalid, "totals": totals},
	}]}],
}

has_rule(messages, rule) if {
	some message in messages
	endswith(message, sprintf("[rule: %s]", [rule]))
}

test_full_day_without_security_candidates_passes if {
	result := deny with input as evidence({"legacy_tokens_used": 0}, hours, 0, [])
	count(result) == 0
}

test_configuration_changes_need_exception_review if {
	totals := {"network_policy_deletions": 1, "rbac_binding_changes": 1, "legacy_tokens_used": 0}
	result := deny with input as evidence(totals, hours, 0, [])
	count(result) == 2
	every msg in result {
		endswith(msg, "[rule: cluster-audit.review-required]")
	}
}

test_only_the_approved_bindings_are_cleared if {
	totals := {"rbac_binding_changes": 2}
	doc := evidence(totals, hours, 0, [])
	changes := [{"approved_by": "approved-binding"}, {"approved_by": null}]
	path := "/regions/0/clusters/0/audit/binding_changes"
	reviewed := json.patch(doc, [{"op": "add", "path": path, "value": changes}])
	result := deny with input as reviewed
	count(result) == 1
	some msg in result
	contains(msg, "1 authorization binding changes need review")
}

test_definite_legacy_token_use_is_a_violation if {
	result := deny with input as evidence({"legacy_tokens_used": 1}, hours, 0, [])
	count(result) == 1
	has_rule(result, "cluster-audit.legacy-token")
}

test_rejected_invalidated_attempt_does_not_assert_use if {
	totals := {"legacy_tokens_used": 0, "invalidated_token_attempts": 2}
	result := deny with input as evidence(totals, hours, 0, [])
	count(result) == 0
}

test_missing_hour_and_response_context_are_incomplete if {
	totals := {"pod_context_missing": 1, "service_context_missing": 0, "legacy_tokens_used": 0}
	result := deny with input as evidence(totals, array.slice(hours, 1, 24), 0, [])
	count(result) == 2
	every msg in result {
		endswith(msg, "[rule: cluster-audit.evidence-incomplete]")
	}
}
