package checks.log_delivery_current

import rego.v1

applies if input.check == "log-delivery-current"

with_rule(id, text) := sprintf("%s [rule: %s]", [text, id])

stopped(source) if {
	is_number(source.requests)
	source.requests > 0
	source.events == 0
}

delivery_verified(source) if {
	is_number(source.requests)
	source.requests > 0
	is_number(source.events)
	source.events >= source.requests
	is_number(source.traffic_intervals)
	source.traffic_intervals > 0
	source.traffic_intervals_without_logs == 0
	is_number(source.ingested)
	source.ingested > 0
}

deny contains msg if {
	applies
	some region in input.regions
	some source in region.sources
	stopped(source)
	msg := with_rule("log-delivery.no-records", sprintf("%s %s: API Gateway counted %d requests and the scoped log query found zero records", [region.region, source.api, source.requests]))
}

deny contains msg if {
	applies
	some region in input.regions
	some source in region.sources
	some problem in source.problems
	msg := with_rule("log-delivery.evidence-unverified", sprintf("%s %s: %s", [region.region, source.api, problem]))
}

deny contains msg if {
	applies
	some region in input.regions
	some source in region.sources
	not stopped(source)
	not delivery_verified(source)
	msg := with_rule("log-delivery.evidence-unverified", sprintf("%s %s: requests %v, logged events %v, ingested events %v, and five-minute traffic intervals without logs %v of %v", [
		region.region, source.api, source.requests, source.events, source.ingested,
		object.get(source, "traffic_intervals_without_logs", null), object.get(source, "traffic_intervals", null),
	]))
}

deny contains msg if {
	applies
	count(input.regions) == 0
	msg := with_rule("log-delivery.evidence-unverified", "no regional access-log delivery evidence was collected")
}
