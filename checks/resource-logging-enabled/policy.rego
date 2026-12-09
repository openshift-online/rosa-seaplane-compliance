package checks.resource_logging_enabled

import rego.v1

applies if input.check == "resource-logging-enabled"

with_rule(id, text) := sprintf("%s [rule: %s]", [text, id])

required_cluster_types := {"api", "audit", "authenticator"}
required_access_fields := {"requestId", "requestTime", "httpMethod", "resourcePath", "userArn", "status", "integrationLatency", "errorType"}

deny contains msg if {
	applies
	count(object.get(input, "regions", [])) == 0
	msg := with_rule("resource-logging.evidence-incomplete", "no regional logging inventory was collected")
}

deny contains msg if {
	applies
	some region in input.regions
	some problem in region.problems
	msg := with_rule("resource-logging.evidence-incomplete", sprintf("%s: %s", [region.region, problem]))
}

deny contains msg if {
	applies
	some region in input.regions
	some name in region.missing_clusters
	msg := with_rule("resource-logging.missing-source", sprintf("%s: declared cluster %s is absent", [region.region, name]))
}

deny contains msg if {
	applies
	some region in input.regions
	some gateway in region.gateways
	gateway.present == false
	msg := with_rule("resource-logging.missing-source", sprintf("%s: declared REST API stage %s/%s is absent", [region.region, gateway.name, gateway.stage]))
}

deny contains msg if {
	applies
	some region in input.regions
	some cluster in region.clusters
	is_array(cluster.log_types)
	missing := required_cluster_types - {kind | some kind in cluster.log_types}
	count(missing) > 0
	msg := with_rule("resource-logging.missing-records", sprintf("%s/%s: control-plane log types missing: %s", [region.region, cluster.name, concat(", ", sort(missing))]))
}

deny contains msg if {
	applies
	some region in input.regions
	some gateway in region.gateways
	is_array(gateway.log_fields)
	missing := required_access_fields - {field | some field in gateway.log_fields}
	count(missing) > 0
	msg := with_rule("resource-logging.missing-records", sprintf("%s/%s/%s: stage access log fields missing: %s", [region.region, gateway.name, gateway.stage, concat(", ", sort(missing))]))
}

deny contains msg if {
	applies
	some region in input.regions
	some cluster in region.clusters
	cluster.destination_exists == false
	msg := with_rule("resource-logging.destination", sprintf("%s/%s: declared log group %s is absent", [region.region, cluster.name, cluster.log_group]))
}

stage_destination_wrong(gateway) if gateway.destination_exists == false
stage_destination_wrong(gateway) if gateway.destination_matches == false

deny contains msg if {
	applies
	some region in input.regions
	some gateway in region.gateways
	stage_destination_wrong(gateway)
	msg := with_rule("resource-logging.destination", sprintf("%s/%s/%s: access logs must use the declared group %s", [region.region, gateway.name, gateway.stage, gateway.log_group]))
}
