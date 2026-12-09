package checks.dos_protection_settings

import rego.v1

endpoint := {"name": "public-gateway/default", "request_throttle": false,
	"web_rate_limit": false, "managed_protection": false, "exception": null}

evaluate(points) := result if {
	result := deny with input as {"check": "dos-protection-settings", "register": {},
		"problems": [], "regions": [{"name": "example-region", "problems": [], "endpoints": points}]}
}

test_one_verified_control_is_sufficient if {
	protected_endpoint := object.union(endpoint, {"request_throttle": true, "web_rate_limit": null})
	count(evaluate([protected_endpoint])) == 0
}

test_verified_exception_is_sufficient if {
	waived := object.union(endpoint, {"exception": "example-exception", "managed_protection": null})
	count(evaluate([waived])) == 0
}

test_unreadable_exception_register_only_affects_unprotected_endpoint if {
	protected_endpoint := object.union(endpoint, {"request_throttle": true})
	messages := deny with input as {"check": "dos-protection-settings", "register": null, "problems": [],
		"regions": [{"name": "example-region", "problems": [], "endpoints": [protected_endpoint, endpoint]}]}
	count(messages) == 1
	some gap in messages
	endswith(gap, "[rule: dos.evidence-unverified]")
}

test_findings_and_incomplete_evidence_are_independent if {
	unreadable := object.union(endpoint, {"name": "example-lb", "web_rate_limit": null})
	messages := evaluate([endpoint, unreadable])
	count(messages) == 2
	some violation in messages
	endswith(violation, "[rule: dos.unprotected-entry-point]")
	some gap in messages
	endswith(gap, "[rule: dos.evidence-unverified]")
}
