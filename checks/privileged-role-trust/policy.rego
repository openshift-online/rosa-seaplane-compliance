package checks.privileged_role_trust

import rego.v1

applies if input.check == "privileged-role-trust"

with_rule(id, text) := sprintf("%s [rule: %s]", [text, id])

privilege_assessed(role) if object.get(role, "privilege_unresolved", false) == false

deny contains msg if {
	applies
	some role in input.roles
	privilege_assessed(role)
	is_number(role.max_session_duration)
	role.max_session_duration > 3600
	msg := with_rule("privileged-trust.session-duration", sprintf("IAM role %s has a configured maximum session duration of %d seconds", [role.name, role.max_session_duration]))
}

deny contains msg if {
	applies
	some role in input.roles
	privilege_assessed(role)
	object.get(role, "zoa_lambda_trust", null) == null
	role.wildcard_trust == "unconditional"
	msg := with_rule("privileged-trust.wildcard-principal", sprintf("IAM role %s has an unconditional assume-role trust grant for wildcard IAM principals", [role.name]))
}

deny contains msg if {
	applies
	some role in input.roles
	privilege_assessed(role)
	object.get(role, "zoa_lambda_trust", null) == null
	role.wildcard_trust == "unresolved"
	msg := with_rule("privileged-trust.conditioned-wildcard", sprintf("IAM role %s has a wildcard trust grant whose scope requires further review", [role.name]))
}

deny contains msg if {
	applies
	some role in input.roles
	role.zoa_lambda_trust == "mismatch"
	msg := with_rule("privileged-trust.zoa-lambda-principal", sprintf("IAM role %s does not trust only its expected ZOA Lambda role", [role.name]))
}

deny contains msg if {
	applies
	some problem in input.problems
	msg := with_rule("privileged-trust.evidence-unverified", problem)
}

deny contains msg if {
	applies
	some role in input.roles
	some problem in role.problems
	msg := with_rule("privileged-trust.evidence-unverified", sprintf("IAM role %s: %s", [role.name, problem]))
}
