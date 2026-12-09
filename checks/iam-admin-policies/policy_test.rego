package checks.iam_admin_policies

import rego.v1

principal := {
	"type": "role",
	"name": "example-role",
	"permissions_boundary": false,
	"explicit_deny": false,
	"problems": [],
	"grants": [{"name": "example-policy", "type": "managed", "conditional": false}],
}

sample(item, problems) := {
	"check": "iam-admin-policies",
	"problems": problems,
	"principals": [item],
}

test_configured_administrator_grant_fails if {
	result := deny with input as sample(principal, [])
	count(result) == 1
	some msg in result
	endswith(msg, "[rule: iam-admin.unrestricted-grant]")
}

test_permissions_boundary_leaves_grant_unresolved if {
	bounded := object.union(principal, {"permissions_boundary": true})
	result := deny with input as sample(bounded, [])
	count(result) == 1
	some msg in result
	endswith(msg, "[rule: iam-admin.grant-unresolved]")
}

test_conditioned_or_denied_admin_grants_are_incomplete if {
	every variant in [
		object.union(principal, {"grants": [{"name": "example-policy", "type": "managed", "conditional": true}]}),
		object.union(principal, {"explicit_deny": true}),
	] {
		result := deny with input as sample(variant, [])
		count(result) == 1
		some msg in result
		endswith(msg, "[rule: iam-admin.grant-unresolved]")
	}
}

test_inventory_gap_preserves_known_finding_from_other_subject if {
	result := deny with input as sample(principal, ["IAM group inventory could not be read"])
	count(result) == 2
	some msg in result
	endswith(msg, "[rule: iam-admin.unrestricted-grant]")
}

test_global_deny_of_an_admin_action_rules_out_unrestricted_access if {
	bounded := object.union(principal, {"explicit_deny": true, "denied_admin_action": "iam:CreateUser"})
	result := deny with input as sample(bounded, [])
	count(result) == 0
}
