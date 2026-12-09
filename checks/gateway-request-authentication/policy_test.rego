package checks.gateway_request_authentication

import rego.v1

sample := {
	"check": "gateway-request-authentication",
	"regions": [{"region": "us-east-1", "metric_count": 2, "problems": [], "access_logs": {
		"requests": 2, "missing_caller": 0, "unclassified_requests": 0,
	}}],
}

test_classified_requests_and_matching_coverage_pass if {
	result := deny with input as sample
	count(result) == 0
}

test_unidentified_forwarding_fails_even_with_a_metric_gap if {
	region := {"region": "us-east-1", "metric_count": null, "problems": ["metric unavailable"],
		"access_logs": {"requests": 2, "missing_caller": 1, "unclassified_requests": 0}}
	result := deny with input as object.union(sample, {"regions": [region]})
	some msg in result
	endswith(msg, "[rule: gateway.missing-caller]")
	count(result) == 2
}

test_uncertain_request_is_incomplete if {
	region := {"region": "us-east-1", "metric_count": 2, "problems": [], "access_logs": {
		"requests": 2, "missing_caller": 0, "unclassified_requests": 1,
	}}
	result := deny with input as object.union(sample, {"regions": [region]})
	some msg in result
	endswith(msg, "[rule: gateway.unclassified-requests]")
	count(result) == 1
}

test_missing_logs_are_incomplete if {
	region := {"region": "us-east-1", "metric_count": 2, "problems": ["read failed"], "access_logs": null}
	result := deny with input as object.union(sample, {"regions": [region]})
	some msg in result
	endswith(msg, "[rule: gateway.log-coverage-unverified]")
}

test_disagreeing_counts_are_incomplete if {
	region := object.union(sample.regions[0], {"metric_count": 3})
	result := deny with input as object.union(sample, {"regions": [region]})
	some msg in result
	endswith(msg, "[rule: gateway.log-coverage-unverified]")
}

test_no_traffic_does_not_confirm_delivery if {
	region := {"region": "us-east-1", "metric_count": 0, "problems": [], "access_logs": {
		"requests": 0, "missing_caller": 0, "unclassified_requests": 0,
	}}
	result := deny with input as object.union(sample, {"regions": [region]})
	some msg in result
	endswith(msg, "[rule: gateway.log-coverage-unverified]")
}
