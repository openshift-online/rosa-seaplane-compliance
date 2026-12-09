package checks.sign_in_paths_restricted

import rego.v1

applies if input.check == "sign-in-paths-restricted"

deny contains msg if {
	applies
	some provider in input.providers
	provider.approved == false
	msg := sprintf("%s federation provider %s is outside approval [rule: sign-in.unapproved-federation]", [provider.protocol, provider.name])
}

deny contains msg if {
	applies
	some provider in input.providers
	provider.approved == null
	msg := sprintf("%s federation provider %s has no verifiable approval [rule: sign-in.evidence-unverified]", [provider.protocol, provider.name])
}

deny contains msg if {
	applies
	some region in input.regions
	some route in region.routes
	not route.auth_before_forward
	msg := sprintf("%s in %s forwards without requiring authentication [rule: sign-in.unprotected-forward]", [route.name, region.name])
}

deny contains msg if {
	applies
	some region in input.regions
	some route in region.routes
	route.provider_approved == false
	msg := sprintf("%s in %s uses an unapproved login identity or client [rule: sign-in.unapproved-provider]", [route.name, region.name])
}

deny contains msg if {
	applies
	some region in input.regions
	some route in region.routes
	route.auth_before_forward
	route.provider_approved == null
	msg := sprintf("%s in %s could not be matched to the approved identity provider [rule: sign-in.evidence-unverified]", [route.name, region.name])
}

deny contains msg if {
	applies
	some region in input.regions
	some route in region.routes
	route.log_ui
	route.log_access_restricted == false
	msg := sprintf("%s in %s allows log UI sign-in outside the approved groups [rule: sign-in.unrestricted-log-ui]", [route.name, region.name])
}

deny contains msg if {
	applies
	some region in input.regions
	some route in region.routes
	route.log_ui
	route.auth_before_forward
	route.provider_approved == true
	route.log_access_restricted == null
	msg := sprintf("%s in %s lacks verifiable log UI group restriction [rule: sign-in.evidence-unverified]", [route.name, region.name])
}

deny contains msg if {
	applies
	some region in input.regions
	some service in region.missing_services
	msg := sprintf("%s UI path was not found in %s [rule: sign-in.missing-path]", [service, region.name])
}

deny contains msg if {
	applies
	some problem in input.problems
	msg := sprintf("%s [rule: sign-in.evidence-unverified]", [problem])
}

deny contains msg if {
	applies
	some region in input.regions
	some problem in region.problems
	msg := sprintf("%s [rule: sign-in.evidence-unverified]", [problem])
}
