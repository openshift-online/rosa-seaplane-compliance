package checks.compute_hardening

import rego.v1

region := {
	"region": "us-east-1",
	"problems": [],
	"instances": [{"id": "i-example", "metadata_tokens_required": true}],
	"launch_templates": [{"id": "lt-example", "version": 2, "metadata_tokens_required": true}],
	"task_definitions": [{
		"revision": "example:2", "host_namespaces": [],
		"containers": [{"name": "worker", "privileged": false, "read_only_root": true}],
	}],
}

test_complete_inventory_passes if {
	result := deny with input as {"check": "compute-hardening", "regions": [region]}
	count(result) == 0
}

test_inconsistent_inventory_preserves_known_violations if {
	observed := object.union(region, {
		"problems": ["a deployment revision was unavailable"],
		"instances": [{"id": "i-example", "metadata_tokens_required": false}],
		"launch_templates": [{"id": "lt-example", "version": 2, "metadata_tokens_required": false}],
		"task_definitions": [{
			"revision": "example:1", "host_namespaces": ["IPC", "network", "process"],
			"containers": [{"name": "worker", "privileged": true, "read_only_root": false}],
		}],
	})
	result := deny with input as {"check": "compute-hardening", "regions": [observed]}
	rules := {split(message, "[rule: ")[1] | some message in result}
	rules == {
		"compute.inventory-incomplete]", "compute.instance-metadata-tokens-optional]",
		"compute.launch-metadata-tokens-optional]", "compute.host-namespace]", "compute.privileged-container]",
		"compute.writable-container-root]",
	}
	count(result) == 8
}

test_no_regions_is_incomplete if {
	result := deny with input as {"check": "compute-hardening", "regions": []}
	count(result) == 1
	some message in result
	endswith(message, "[rule: compute.inventory-incomplete]")
}

test_other_checks_are_ignored if {
	result := deny with input as {"check": "another-check", "regions": []}
	count(result) == 0
}
