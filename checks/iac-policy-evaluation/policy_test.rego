package checks.iac_policy_evaluation

import rego.v1

sample := {
	"check": "iac-policy-evaluation",
	"applicable": true,
	"providers": [],
	"workloads": [],
	"roles": [],
	"transports": [],
	"exceptions": [],
	"gate": {"configuration_read": true, "required": ["policy"], "expected": ["policy"], "changes": []},
	"problems": [],
}

test_missing_gate_is_a_violation_when_configuration_is_read if {
	gate := {"configuration_read": true, "required": [], "expected": ["policy"], "changes": []}
	result := deny with input as object.union(sample, {"gate": gate})
	count(result) == 1
	some denial in result
	endswith(denial, "[rule: iac.pre-merge-gate]")
}

test_unknown_policy_context_and_failing_transport_are_distinct if {
	connection := {"subject": "db", "plaintext_service": false, "database_tls_modes": ["require"]}
	observation := {"transports": [connection], "problems": ["could not read merge validation"]}
	result := deny with input as object.union(sample, observation)
	count(result) == 2
	some denial in result
	endswith(denial, "[rule: iac.database-transport]")
}

test_exception_is_an_exact_subject_and_rule_match if {
	role := {"subject": "service role", "wildcard": true}
	exception := {"id": "review", "subject": role.subject, "rule": "iac.wildcard-permission"}
	result := deny with input as object.union(sample, {"roles": [role], "exceptions": [exception]})
	count(result) == 0
	role_with_extra_name := object.union(role, {"subject": "service role unrelated"})
	other_result := deny with input as object.union(sample, {"roles": [role_with_extra_name], "exceptions": [exception]})
	count(other_result) == 1
}
