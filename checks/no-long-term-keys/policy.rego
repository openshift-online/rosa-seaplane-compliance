# no-long-term-keys. Input: one target collected by checks/no-long-term-keys/collect.
package checks.no_long_term_keys

import rego.v1

applies if input.check == "no-long-term-keys"

# See check.yaml for each denial and its fix.
with_rule(id, text) := sprintf("%s [rule: %s]", [text, id])

inventory_complete if {
	input.collection.complete == true
	time.parse_rfc3339_ns(input.collection.generated_at)
	roots := [principal | some principal in input.principals; principal.principal_type == "root"]
	count(roots) == 1
	is_boolean(roots[0].access_key_present)
	every principal in input.principals {
		is_boolean(principal.console_password_enabled)
	}
}

deny contains msg if {
	applies
	not inventory_complete
	msg := with_rule("credentials.inventory-incomplete", sprintf("%s: credential report generation time, root credential status, or user password status was unavailable", [input.target]))
}

# One denial per principal and credential type, with how many are active (identical
# messages would collapse in a set, hiding a second key).
deny contains msg if {
	applies
	some principal in input.principals
	some credential in principal.credentials
	credential.long_term == true
	credential.active == true
	n := count([c |
		some c in principal.credentials
		c.long_term == true
		c.active == true
		c.credential_type == credential.credential_type
	])
	msg := with_rule("credentials.long-term-active", sprintf(
		"%s: %s %s holds %d active long-term credential(s) (%s)",
		[input.target, principal.principal_type, principal.name, n, credential.credential_type],
	))
}

deny contains msg if {
	applies
	some principal in input.principals
	principal.console_password_enabled == true
	msg := with_rule("credentials.console-password-enabled", sprintf(
		"%s: %s %s has a console password", [input.target, principal.principal_type, principal.name],
	))
}

active_access_key(principal) if {
	some credential in principal.credentials
	credential.credential_type == "access-key"
	credential.long_term == true
	credential.active == true
}

# The active-key rule already reports a root key seen as active in the report.
deny contains msg if {
	applies
	some principal in input.principals
	principal.principal_type == "root"
	principal.access_key_present == true
	not active_access_key(principal)
	msg := with_rule("credentials.root-key-present", sprintf("%s: a root access key exists", [input.target]))
}
