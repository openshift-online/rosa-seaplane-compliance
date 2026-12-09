package checks.gateway_request_authentication

import rego.v1

applies if input.check == "gateway-request-authentication"

with_rule(id, text) := sprintf("%s [rule: %s]", [text, id])

coverage_verified(region) if {
	is_number(region.metric_count)
	region.metric_count > 0
	region.access_logs.requests == region.metric_count
}

deny contains msg if {
	applies
	some region in input.regions
	region.access_logs.missing_caller > 0
	msg := with_rule("gateway.missing-caller", sprintf("%s: %d integration attempt(s) had no valid caller ARN in the access log", [region.region, region.access_logs.missing_caller]))
}

deny contains msg if {
	applies
	some region in input.regions
	region.access_logs.unclassified_requests > 0
	msg := with_rule("gateway.unclassified-requests", sprintf("%s: %d request(s) could not be classified", [region.region, region.access_logs.unclassified_requests]))
}

deny contains msg if {
	applies
	some region in input.regions
	not coverage_verified(region)
	requests := object.get(region, ["access_logs", "requests"], null)
	msg := with_rule("gateway.log-coverage-unverified", sprintf("%s: access-log records %v, API Gateway Count %v, collection issues %v", [region.region, requests, region.metric_count, region.problems]))
}

deny contains msg if {
	applies
	count(object.get(input, "regions", [])) == 0
	msg := with_rule("gateway.log-coverage-unverified", "no regional gateway evidence was collected")
}
