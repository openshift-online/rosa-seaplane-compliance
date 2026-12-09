package checks.resource_logging_enabled

import rego.v1

cluster := {"name": "test-cluster", "log_group": "/test/cluster", "log_types": sort(required_cluster_types), "destination_exists": true}
stage := {"name": "test-api", "stage": "test", "log_group": "/test/api", "present": true,
          "log_fields": sort(required_access_fields), "destination_matches": true, "destination_exists": true}

check(clusters, gateways, problems) := {"check": "resource-logging-enabled", "regions": [{
	"region": "test-region", "missing_clusters": [], "clusters": clusters, "gateways": gateways, "problems": problems,
}]}

has_rule(messages, rule) if {
	some message in messages
	endswith(message, sprintf("[rule: %s]", [rule]))
}

test_all_configured_passes if {
	messages := deny with input as check([cluster], [stage], [])
	count(messages) == 0
}

test_missing_cluster_audit_log_fails if {
	messages := deny with input as check([object.union(cluster, {"log_types": ["api", "authenticator"]})], [], [])
	count(messages) == 1
	has_rule(messages, "resource-logging.missing-records")
}

test_missing_stage_fails if {
	missing := object.union(stage, {"present": false, "log_fields": null, "destination_exists": null, "destination_matches": null})
	messages := deny with input as check([], [missing], [])
	count(messages) == 1
	has_rule(messages, "resource-logging.missing-source")
}

test_unreadable_destination_is_incomplete if {
	unknown := object.union(cluster, {"destination_exists": null})
	messages := deny with input as check([unknown], [], ["log group unreadable"])
	count(messages) == 1
	has_rule(messages, "resource-logging.evidence-incomplete")
}

test_wrong_destination_is_a_violation if {
	unexpected := object.union(stage, {"destination_matches": false})
	messages := deny with input as check([], [unexpected], [])
	count(messages) == 1
	has_rule(messages, "resource-logging.destination")
}
