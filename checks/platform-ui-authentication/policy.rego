package checks.platform_ui_authentication

import rego.v1

applies if input.check == "platform-ui-authentication"

with_rule(rule, text) := sprintf("%s [rule: %s]", [text, rule])

deny contains msg if {
	applies
	some app in input.applications
	app.anonymous_disabled == false
	msg := with_rule("ui-auth.anonymous-access", sprintf("%s in %s allows anonymous access", [app.name, app.region]))
}

deny contains msg if {
	applies
	some app in input.applications
	app.local_auth_disabled == false
	msg := with_rule("ui-auth.local-authentication", sprintf("%s in %s allows unapproved local authentication", [app.name, app.region]))
}

deny contains msg if {
	applies
	some app in input.applications
	app.provider_approved == false
	msg := with_rule("ui-auth.identity-provider", sprintf("%s in %s does not require the approved identity provider", [app.name, app.region]))
}

deny contains msg if {
	applies
	some app in input.applications
	app.group_roles_approved == false
	msg := with_rule("ui-auth.group-mapping", sprintf("%s in %s does not enforce the approved group-role mapping", [app.name, app.region]))
}

deny contains msg if {
	applies
	some app in input.applications
	some key in ["anonymous_disabled", "local_auth_disabled", "provider_approved", "group_roles_approved"]
	app[key] == null
	msg := sprintf("%s in %s: could not evaluate %s [rule: ui-auth.evidence-unverified]", [app.name, app.region, replace(key, "_", " ")])
}

deny contains msg if {
	applies
	some problem in input.problems
	msg := sprintf("%s [rule: ui-auth.evidence-unverified]", [problem])
}

deny contains "missing rendered UI inventory [rule: ui-auth.evidence-unverified]" if {
	applies
	input.scope == "rendered"
	count(input.applications) == 0
	count(input.problems) == 0
}
