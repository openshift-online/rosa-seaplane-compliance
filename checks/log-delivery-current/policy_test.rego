package checks.log_delivery_current

import rego.v1

source := {"api": "example", "requests": 50, "events": 52, "ingested": 49,
	"traffic_intervals": 5, "traffic_intervals_without_logs": 0, "problems": []}

doc(entry) := {"check": "log-delivery-current", "regions": [{"region": "example-region", "sources": [entry]}]}

test_positive_reconciled_activity if {
	result := deny with input as doc(source)
	count(result) == 0
}

test_no_delivery_with_known_traffic_is_violation if {
	result := deny with input as doc(object.union(source, {"events": 0, "ingested": null}))
	count(result) == 1
	some finding in result
	endswith(finding, "[rule: log-delivery.no-records]")
}

test_no_confirmed_traffic_or_partial_count_is_incomplete if {
	some change in [{"requests": null, "events": 0}, {"requests": 0, "events": 0}, {"events": 25},
		{"traffic_intervals_without_logs": 1}, {"traffic_intervals_without_logs": null}, {"ingested": null}]
	result := deny with input as doc(object.union(source, change))
	count(result) == 1
	some finding in result
	endswith(finding, "[rule: log-delivery.evidence-unverified]")
}
