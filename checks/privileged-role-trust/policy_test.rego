package checks.privileged_role_trust

import rego.v1

role := {
	"name": "example-role",
	"max_session_duration": 3600,
	"wildcard_trust": "absent",
	"problems": [],
}

sample(item) := {"check": "privileged-role-trust", "problems": [], "roles": [item]}

test_one_hour_and_no_wildcard_has_no_findings if {
	result := deny with input as sample(role)
	count(result) == 0
}

test_wildcard_and_long_session_are_findings if {
	broad := object.union(role, {"wildcard_trust": "unconditional", "max_session_duration": 43200})
	result := deny with input as sample(broad)
	count(result) == 2
	some msg in result
	endswith(msg, "[rule: privileged-trust.wildcard-principal]")
}

test_session_violation_survives_unknown_trust if {
	part := object.union(role, {"max_session_duration": 7200, "wildcard_trust": null, "problems": ["trust policy could not be assessed"]})
	result := deny with input as sample(part)
	count(result) == 2
	some msg in result
	endswith(msg, "[rule: privileged-trust.session-duration]")
}

test_conditioned_wildcard_is_incomplete if {
	conditioned := object.union(role, {"wildcard_trust": "unresolved"})
	result := deny with input as sample(conditioned)
	count(result) == 1
	some msg in result
	endswith(msg, "[rule: privileged-trust.conditioned-wildcard]")
}

test_zoa_role_with_unexpected_trust_fails if {
	drift := object.union(role, {"zoa_lambda_trust": "mismatch"})
	result := deny with input as sample(drift)
	count(result) == 1
	some msg in result
	endswith(msg, "[rule: privileged-trust.zoa-lambda-principal]")
}

test_unresolved_privilege_preserves_settings_without_claiming_a_violation if {
	candidate := object.union(role, {
		"privilege_unresolved": true,
		"max_session_duration": 7200,
		"wildcard_trust": "unconditional",
		"problems": ["administrator-equivalent permissions could not be determined"],
	})
	result := deny with input as sample(candidate)
	count(result) == 1
	some msg in result
	endswith(msg, "[rule: privileged-trust.evidence-unverified]")
}
