package checks.platform_ui_authentication

import rego.v1

app := {
	"name": "ui",
	"region": "example-region",
	"anonymous_disabled": true,
	"local_auth_disabled": true,
	"provider_approved": true,
	"group_roles_approved": true,
}

evidence := {"check": "platform-ui-authentication", "scope": "rendered", "applications": [app], "problems": []}

test_requires_every_control if {
	count(deny) == 0 with input as evidence
	configured := object.union(app, {"local_auth_disabled": false, "provider_approved": false})
	result := object.union(evidence, {"applications": [configured]})
	reasons := deny with input as result
	count(reasons) == 2
	some reason in reasons
	endswith(reason, "[rule: ui-auth.local-authentication]")
}

test_incomplete_mapping_preserves_violation if {
	configured := object.union(app, {"group_roles_approved": null, "anonymous_disabled": false})
	result := object.union(evidence, {"applications": [configured]})
	reasons := deny with input as result
	count(reasons) == 2
	some reason in reasons
	endswith(reason, "[rule: ui-auth.evidence-unverified]")
}

test_other_checks_are_ignored if {
	count(deny) == 0 with input as {"check": "another-check", "problems": ["unreadable"]}
}
