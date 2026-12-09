package checks.change_logging

import rego.v1

applies if input.check == "change-logging"

with_rule(id, text) := sprintf("%s [rule: %s]", [text, id])

records_writes(trail) if {
	trail.logging == true
	trail.management_writes == true
}

may_record_writes(trail) if {
	trail.logging != false
	trail.management_writes != false
}

has_write_coverage(region) if {
	some trail in region.trails
	records_writes(trail)
}

possible_write_coverage(region) if {
	some trail in region.trails
	may_record_writes(trail)
}

has_alarm(region) if {
	some trail in region.trails
	records_writes(trail)
	trail.monitoring.configured == true
}

possible_alarm(region) if {
	some trail in region.trails
	may_record_writes(trail)
	trail.monitoring.configured != false
}

alarm_details(region) := concat(" · ", [sprintf("%s (%s)", [trail.name, trail.monitoring.detail]) |
	some trail in region.trails
	may_record_writes(trail)
])

deny contains msg if {
	applies
	count(object.get(input, "regions", [])) == 0
	msg := with_rule("change-logging.evidence-unverified", "no regional trail evidence was collected")
}

deny contains msg if {
	applies
	some region in input.regions
	region.trails == null
	msg := with_rule("change-logging.evidence-unverified", sprintf("Could not read the CloudTrail inventory in %s", [region.region]))
}

deny contains msg if {
	applies
	some region in input.regions
	is_array(region.trails)
	not possible_write_coverage(region)
	msg := with_rule("change-logging.management-writes-missing", sprintf("No active multi-region trail records management writes in %s", [region.region]))
}

deny contains msg if {
	applies
	some region in input.regions
	not has_write_coverage(region)
	possible_write_coverage(region)
	details := concat(" · ", [sprintf("%s (%s)", [trail.name, problem]) |
		some trail in region.trails
		may_record_writes(trail)
		some problem in trail.problems
	])
	msg := with_rule("change-logging.evidence-unverified", sprintf("Management write logging is unverified in %s. %s", [region.region, details]))
}

deny contains msg if {
	applies
	some region in input.regions
	has_write_coverage(region)
	not possible_alarm(region)
	msg := with_rule("change-logging.trail-change-alarm-missing", sprintf("No verified trail-change alarm in %s. %s", [region.region, alarm_details(region)]))
}

deny contains msg if {
	applies
	some region in input.regions
	has_write_coverage(region)
	not has_alarm(region)
	possible_alarm(region)
	msg := with_rule("change-logging.evidence-unverified", sprintf("Trail-change alarm evidence is unverified in %s. %s", [region.region, alarm_details(region)]))
}
