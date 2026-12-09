package checks.dos_protection_settings

import rego.v1

applies if input.check == "dos-protection-settings"

with_rule(id, text) := sprintf("%s [rule: %s]", [text, id])

protected(endpoint) if true in {endpoint.request_throttle, endpoint.web_rate_limit, endpoint.managed_protection}

protected(endpoint) if endpoint.exception != null

unverified(endpoint) if null in {endpoint.request_throttle, endpoint.web_rate_limit, endpoint.managed_protection}

unverified(_) if input.register == null

deny contains msg if {
	applies
	some problem in input.problems
	msg := with_rule("dos.evidence-unverified", problem)
}

deny contains msg if {
	applies
	some region in input.regions
	some problem in region.problems
	msg := with_rule("dos.evidence-unverified", sprintf("%s: %s", [region.name, problem]))
}

deny contains msg if {
	applies
	some region in input.regions
	some endpoint in region.endpoints
	not protected(endpoint)
	unverified(endpoint)
	msg := with_rule("dos.evidence-unverified", sprintf("%s/%s: no applicable protection could be verified", [region.name, endpoint.name]))
}

deny contains msg if {
	applies
	some region in input.regions
	some endpoint in region.endpoints
	not protected(endpoint)
	not unverified(endpoint)
	msg := with_rule("dos.unprotected-entry-point", sprintf("%s/%s: no applicable protection is configured", [region.name, endpoint.name]))
}
