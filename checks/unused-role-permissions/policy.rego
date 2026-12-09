package checks.unused_role_permissions

import rego.v1

applies if input.check == "unused-role-permissions"

with_rule(id, text) := sprintf("%s [rule: %s]", [text, id])

exception_applies(principal, service) if {
	some exception in input.exceptions
	exception.principal_id == principal.id
	exception.service == service.name
	at := time.parse_rfc3339_ns(input.collected_at)
	time.parse_rfc3339_ns(exception.starts) <= at
	at < time.parse_rfc3339_ns(exception.expires)
}

unused(service) if service.last_access == null

unused(service) if {
	service.last_access != null
	time.parse_rfc3339_ns(service.last_access) < time.parse_rfc3339_ns(input.review_start)
}

deny contains msg if {
	applies
	input.records_verified
	some principal in input.principals
	principal.status == "reported"
	some service in principal.report.services
	unused(service)
	not exception_applies(principal, service)
	msg := with_rule("unused-permissions.service", sprintf("%s %s has a grant for %s with no observed access in the 90-day window", [principal.kind, principal.name, service.name]))
}

deny contains msg if {
	applies
	some principal in input.principals
	principal.status == "unavailable"
	msg := with_rule("unused-permissions.evidence-unverified", sprintf("%s %s: %s", [principal.kind, principal.name, principal.problem]))
}

deny contains msg if {
	applies
	some problem in input.problems
	msg := with_rule("unused-permissions.evidence-unverified", problem)
}
