package checks.cluster_access_entries

import rego.v1

check(regions) := {"check": "cluster-access-entries", "regions": regions}

region(mode, missing, problems) := {
	"region": "example-region",
	"clusters": [{"name": "example-cluster", "authentication_mode": mode, "problems": []}],
	"missing_clusters": missing,
	"problems": problems,
}

has_rule(messages, rule) if {
	some message in messages
	endswith(message, sprintf("[rule: %s]", [rule]))
}

test_api_only_passes if {
	messages := deny with input as check([region("api", [], [])])
	count(messages) == 0
}

test_each_config_map_mode_fails if {
	every mode in ["config-map", "api-and-config-map"] {
		messages := deny with input as check([region(mode, [], [])])
		has_rule(messages, "cluster-access.authentication-mode")
	}
}

test_confirmed_missing_cluster_fails if {
	messages := deny with input as check([region("api", ["another-cluster"], [])])
	has_rule(messages, "cluster-access.missing-cluster")
}

test_inventory_error_is_incomplete if {
	messages := deny with input as check([region("api", [], ["inventory denied"])])
	count(messages) == 1
	has_rule(messages, "cluster-access.evidence-incomplete")
}

test_valid_empty_inventory_passes if {
	messages := deny with input as check([{"region": "example-region", "clusters": [], "missing_clusters": [], "problems": []}])
	count(messages) == 0
}
