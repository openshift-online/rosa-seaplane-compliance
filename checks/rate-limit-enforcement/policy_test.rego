package checks.rate_limit_enforcement

import rego.v1

reference := {
	"region": "us-east-1",
	"rules": [{"name": name, "health": "ok"} | some name in {"fail-open", "denial", "pod-denial"}],
	"expected_pods": 2,
	"observed_pods": 2,
	"missing_pods": 0,
	"requests": 30,
	"observed_firing": false,
	"coverage_minutes": 1440,
	"fail_open_seconds": 0,
	"problems": [],
}

doc(region) := {"check": "rate-limit-enforcement", "regions": [region]}

test_covered_day_passes if {
	result := deny with input as doc(reference)
	count(result) == 0
}

test_five_minute_fail_open_remains_violation_with_partial_evidence if {
	result := deny with input as doc(object.union(reference, {"fail_open_seconds": 300, "coverage_minutes": 1280}))
	count(result) == 2
	some finding in result
	endswith(finding, "[rule: rate-limit.fail-open]")
}

test_missing_pod_or_traffic_is_incomplete if {
	some change in [{"missing_pods": 1}, {"requests": 0}, {"expected_pods": 0}]
	result := deny with input as doc(object.union(reference, change))
	count(result) == 1
	some finding in result
	endswith(finding, "[rule: rate-limit.evidence-unverified]")
}

test_unhealthy_rule_violation if {
	rules := [{"name": "alert", "health": "err"}, reference.rules[0], reference.rules[1]]
	result := deny with input as doc(object.union(reference, {"rules": rules}))
	count(result) == 1
	some finding in result
	endswith(finding, "[rule: rate-limit.rule-unhealthy]")
}

middleware := {"disabled_pods": 0, "bypasses": {"disabled": 0, "exempt": 0, "missing_identity": 0}}

test_idle_day_with_scraped_middleware_and_empty_gateway_passes if {
	result := deny with input as doc(object.union(reference, {"requests": 0, "gateway_requests": 0, "middleware": middleware}))
	count(result) == 0
}

test_traffic_with_no_limiter_requests_requires_review if {
	result := deny with input as doc(object.union(reference, {"requests": 0, "gateway_requests": 1, "middleware": middleware}))
	count(result) == 1
	some finding in result
	endswith(finding, "[rule: rate-limit.evidence-unverified]")
}

test_disabled_middleware_is_a_violation if {
	status := object.union(middleware, {"disabled_pods": 1})
	result := deny with input as doc(object.union(reference, {"middleware": status}))
	count(result) == 1
	some finding in result
	endswith(finding, "[rule: rate-limit.disabled]")
}
