package checks.service_link_protection

import rego.v1

applies if input.check == "service-link-protection"

with_rule(id, text) := sprintf("%s [rule: %s]", [text, id])

deny contains msg if {
	applies
	some problem in input.problems
	msg := with_rule("service-link.evidence-unverified", problem)
}

deny contains msg if {
	applies
	some region in input.regions
	some problem in region.problems
	msg := with_rule("service-link.evidence-unverified", sprintf("%s: %s", [region.region, problem]))
}

deny contains msg if {
	applies
	some region in input.regions
	some path in region.paths
	path.routed == false
	msg := with_rule("service-link.protection-drift", sprintf("%s: approved service link %s has no configured route", [region.region, path.id]))
}

transport_ok(expected, observed) if expected == observed

transport_ok("tls", "mtls") := true

deny contains msg if {
	applies
	some region in input.regions
	some path in region.paths
	path.routed == true
	path.transport != null
	not transport_ok(path.expected.transport, path.transport)
	msg := with_rule("service-link.protection-drift", sprintf("%s: %s does not meet the approved transport protection", [region.region, path.id]))
}

deny contains msg if {
	applies
	some region in input.regions
	some path in region.paths
	path.routed == true
	path.expected.authentication == "aws-iam"
	path.authentication == "other"
	msg := with_rule("service-link.protection-drift", sprintf("%s: %s lacks mandatory AWS IAM authentication", [region.region, path.id]))
}

deny contains msg if {
	applies
	some region in input.regions
	some path in region.paths
	path.routed == null
	msg := with_rule("service-link.evidence-unverified", sprintf("%s: configuration for %s could not be verified", [region.region, path.id]))
}

deny contains msg if {
	applies
	some region in input.regions
	some path in region.paths
	path.routed == true
	path.transport == null
	msg := with_rule("service-link.evidence-unverified", sprintf("%s: transport enforcement for %s could not be verified", [region.region, path.id]))
}

deny contains msg if {
	applies
	some region in input.regions
	some path in region.paths
	path.routed == true
	not authentication_verified(path)
	msg := with_rule("service-link.evidence-unverified", sprintf("%s: approved authentication for %s could not be assessed", [region.region, path.id]))
}

authentication_verified(path) if {
	path.expected.authentication == "aws-iam"
	path.authentication in {"aws-iam", "other"}
}
