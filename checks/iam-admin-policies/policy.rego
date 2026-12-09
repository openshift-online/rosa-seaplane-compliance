package checks.iam_admin_policies

import rego.v1

applies if input.check == "iam-admin-policies"

with_rule(id, text) := sprintf("%s [rule: %s]", [text, id])

conclusive_deny(principal) if is_string(principal.denied_admin_action)

clear_grant(principal, grant) if {
	grant.conditional == false
	principal.permissions_boundary == false
	principal.explicit_deny == false
	count(principal.problems) == 0
}

deny contains msg if {
	applies
	some principal in input.principals
	some grant in principal.grants
	clear_grant(principal, grant)
	msg := with_rule("iam-admin.unrestricted-grant", sprintf("IAM %s %s has an unconditional all-action, all-resource grant through %s policy %s", [principal.type, principal.name, grant.type, grant.name]))
}

deny contains msg if {
	applies
	some principal in input.principals
	some grant in principal.grants
	not conclusive_deny(principal)
	not clear_grant(principal, grant)
	msg := with_rule("iam-admin.grant-unresolved", sprintf("IAM %s %s has a broad grant through %s policy %s with potentially limiting conditions, exclusions, or incomplete evidence", [principal.type, principal.name, grant.type, grant.name]))
}

deny contains msg if {
	applies
	some problem in input.problems
	msg := with_rule("iam-admin.evidence-unverified", problem)
}

deny contains msg if {
	applies
	some principal in input.principals
	some problem in principal.problems
	msg := with_rule("iam-admin.evidence-unverified", sprintf("IAM %s %s: %s", [principal.type, principal.name, problem]))
}
