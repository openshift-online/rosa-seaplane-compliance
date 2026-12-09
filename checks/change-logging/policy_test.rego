package checks.change_logging

import rego.v1

trail := {
	"name": "example-trail",
	"organization": true,
	"logging": true,
	"management_writes": true,
	"problems": [],
	"monitoring": {"configured": true, "detail": "found filter and alarm"},
}

sample(trails) := {"check": "change-logging", "regions": [{"region": "us-east-1", "trails": trails}]}

test_known_good_trail_establishes_coverage_even_with_incomplete_alternative if {
	unknown := object.union(trail, {"logging": null, "monitoring": {"configured": null, "detail": "read denied"}})
	count(deny) == 0 with input as sample([unknown, trail])
}

test_known_missing_or_stopped_trail_fails if {
	every inventory in [[], [object.union(trail, {"logging": false})], [object.union(trail, {"management_writes": false})]] {
		result := deny with input as sample(inventory)
		count(result) == 1
		some msg in result
		endswith(msg, "[rule: change-logging.management-writes-missing]")
	}
}

test_missing_alarm_is_a_violation_when_no_trail_could_satisfy_it if {
	unmonitored := object.union(trail, {"monitoring": {"configured": false, "detail": "no filter"}})
	stopped := object.union(trail, {"logging": false})
	result := deny with input as sample([unmonitored, stopped])
	count(result) == 1
	some msg in result
	endswith(msg, "[rule: change-logging.trail-change-alarm-missing]")
}

test_unreadable_alternative_alarm_leaves_coverage_incomplete if {
	unmonitored := object.union(trail, {"monitoring": {"configured": false, "detail": "no filter"}})
	unreadable := object.union(trail, {"monitoring": {"configured": null, "detail": "read denied"}})
	result := deny with input as sample([unmonitored, unreadable])
	count(result) == 1
	some msg in result
	endswith(msg, "[rule: change-logging.evidence-unverified]")
}

test_unreadable_selectors_are_incomplete if {
	unknown := object.union(trail, {"management_writes": null, "problems": ["could not read selectors"]})
	result := deny with input as sample([unknown])
	count(result) == 1
	some msg in result
	endswith(msg, "[rule: change-logging.evidence-unverified]")
}

test_unreadable_inventory_is_incomplete if {
	result := deny with input as sample(null)
	count(result) == 1
	some msg in result
	endswith(msg, "[rule: change-logging.evidence-unverified]")
}

test_absent_regional_evidence_is_incomplete if {
	result := deny with input as {"check": "change-logging"}
	count(result) == 1
	some msg in result
	endswith(msg, "[rule: change-logging.evidence-unverified]")
}

test_unrelated_evidence_is_ignored if {
	count(deny) == 0 with input as {"check": "audit-log-protection", "regions": [{"region": "us-east-1", "trails": null}]}
}
