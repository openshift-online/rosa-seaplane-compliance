package checks.sign_in_paths_restricted

import rego.v1

route := {
	"name": "log UI route",
	"service": "grafana",
	"auth_before_forward": true,
	"provider_approved": true,
	"log_ui": true,
	"log_access_restricted": true,
}

evidence(selected) := {
	"check": "sign-in-paths-restricted",
	"providers": [{"protocol": "saml", "name": "example-provider", "approved": true}],
	"regions": [{"name": "example-region", "routes": [selected], "missing_services": [], "problems": []}],
	"problems": [],
}

test_approved_route_passes if {
	count(deny) == 0 with input as evidence(route)
}

test_bypass_violates_and_missing_provider_data_remains_incomplete if {
	observed := object.union(route, {"auth_before_forward": false})
	result := object.union(evidence(observed), {"providers": [{"protocol": "saml", "name": "example", "approved": null}]})
	reasons := deny with input as result
	count(reasons) == 2
	some reason in reasons
	endswith(reason, "[rule: sign-in.unprotected-forward]")
	some gap in reasons
	endswith(gap, "[rule: sign-in.evidence-unverified]")
}

test_log_ui_group_approval_is_required if {
	unknown := object.union(route, {"log_access_restricted": null})
	reasons := deny with input as evidence(unknown)
	count(reasons) == 1
	some reason in reasons
	endswith(reason, "[rule: sign-in.evidence-unverified]")
}

test_other_checks_are_ignored if {
	count(deny) == 0 with input as {"check": "another-check", "problems": ["unreadable"]}
}
