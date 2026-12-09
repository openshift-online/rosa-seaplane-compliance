# no-long-term-keys. Input: one target collected by checks/no-long-term-keys/collect.
package checks.no_long_term_keys

import rego.v1

clean := {
	"check": "no-long-term-keys",
	"target": "regional",
	"target_type": "aws-account",
	"collection": {"complete": true, "source": "credential-report", "generated_at": "2026-01-01T00:00:00Z"},
	"principals": [
		{"principal_type": "root", "name": "root", "credentials": [key(false)], "console_password_enabled": false, "access_key_present": false},
		user("svc", [key(false), key(false)]),
	],
}

key(active) := {"credential_type": "access-key", "long_term": true, "active": active}

user(name, credentials) := {"principal_type": "iam-user", "name": name, "credentials": credentials, "console_password_enabled": false}

inventory(principals) := object.union(clean, {"principals": principals})

test_no_passwords_and_no_active_keys_pass if {
	count(deny) == 0 with input as clean
}

test_root_only_inventory_is_valid if {
	count(deny) == 0 with input as inventory([clean.principals[0]])
}

test_no_principals_is_incomplete if {
	violations := deny with input as inventory([])
	some msg in violations
	contains(msg, "[rule: credentials.inventory-incomplete]")
}

test_active_long_term_key_is_denied_and_named if {
	i := inventory([clean.principals[0], user("svc", [key(true)])])
	violations := deny with input as i
	count(violations) == 1
	some msg in violations
	contains(msg, "regional")
	contains(msg, "svc")
	contains(msg, "active long-term credential")
}

test_root_with_an_active_key_is_denied if {
	root := object.union(clean.principals[0], {"credentials": [key(true)], "access_key_present": true})
	i := inventory([root])
	violations := deny with input as i
	count(violations) == 1
	some msg in violations
	contains(msg, "root")
	contains(msg, "[rule: credentials.long-term-active]")
}

test_root_key_present_without_an_active_key_is_denied if {
	root := object.union(clean.principals[0], {"access_key_present": true})
	violations := deny with input as inventory([root])
	count(violations) == 1
	some msg in violations
	contains(msg, "[rule: credentials.root-key-present]")
}

test_root_console_password_is_denied if {
	root := object.union(clean.principals[0], {"console_password_enabled": true})
	violations := deny with input as inventory([root])
	count(violations) == 1
	some msg in violations
	contains(msg, "root")
	contains(msg, "[rule: credentials.console-password-enabled]")
}

test_iam_user_console_password_is_denied if {
	password_user := object.union(clean.principals[1], {"console_password_enabled": true})
	violations := deny with input as inventory([clean.principals[0], password_user])
	count(violations) == 1
	some msg in violations
	contains(msg, "svc")
	contains(msg, "[rule: credentials.console-password-enabled]")
}

test_two_active_keys_are_one_denial_that_says_two if {
	i := inventory([clean.principals[0], user("svc", [key(true), key(true)])])
	violations := deny with input as i
	count(violations) == 1
	some msg in violations
	contains(msg, "holds 2 active")
}

test_each_principal_is_reported_separately if {
	i := inventory([clean.principals[0], user("a", [key(true)]), user("b", [key(true)])])
	count(deny) == 2 with input as i
}

test_an_active_short_lived_credential_is_not_a_finding if {
	cred := {"credential_type": "session-token", "long_term": false, "active": true}
	i := inventory([clean.principals[0], user("svc", [cred])])
	count(deny) == 0 with input as i
}

test_incomplete_collection_is_denied if {
	i := object.union(clean, {"collection": {"complete": false, "source": "credential-report", "generated_at": "x"}})
	violations := deny with input as i
	some msg in violations
	contains(msg, "incomplete")
}

test_incomplete_collection_with_no_principals_is_still_denied if {
	i := object.union(clean, {"collection": {"complete": false, "source": "x", "generated_at": "x"}, "principals": []})
	count(deny) == 1 with input as i
}

test_missing_collection_block_is_denied if {
	i := json.remove(clean, ["collection"])
	count(deny) >= 1 with input as i
}

test_missing_generation_time_is_incomplete if {
	i := json.remove(clean, [["collection", "generated_at"]])
	violations := deny with input as i
	some msg in violations
	contains(msg, "[rule: credentials.inventory-incomplete]")
}

test_missing_root_summary_does_not_hide_an_active_user_key if {
	root := json.remove(clean.principals[0], ["console_password_enabled", "access_key_present"])
	violations := deny with input as inventory([root, user("svc", [key(true)])])
	count(violations) == 2
	some incomplete in violations
	contains(incomplete, "[rule: credentials.inventory-incomplete]")
	some active in violations
	contains(active, "[rule: credentials.long-term-active]")
}

test_unavailable_iam_user_password_status_is_incomplete if {
	user_without_status := json.remove(clean.principals[1], ["console_password_enabled"])
	violations := deny with input as inventory([clean.principals[0], user_without_status])
	some msg in violations
	contains(msg, "[rule: credentials.inventory-incomplete]")
}

test_ignores_other_ars_evidence if {
	count(deny) == 0 with input as {
		"check": "merges-approved",
		"repository": "openshift-online/example",
		"pull_requests": [],
	}
}

test_ignores_evidence_with_no_ar if {
	count(deny) == 0 with input as {"principals": [{"principal_type": "iam-user", "name": "x", "credentials": [key(true)]}]}
}
