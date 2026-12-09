package checks.network_exposure

import rego.v1

exposure_sample := {
	"check": "network-exposure",
	"problems": [],
	"regions": [{
		"region": "us-east-1",
		"problems": [],
		"expected": [{
			"id": "gateway", "name": "example-api", "hostnames": ["api.example.com"],
			"allow_default": false, "transport": "tls", "authentication": "aws-iam",
			"required_controls": ["stage-throttling"],
		}],
		"apis": [{
			"name": "example-api", "default_endpoint": false, "aliases_complete": true, "stages_complete": true,
			"stages": [{
				"name": "prod", "hostnames": ["api.example.com"], "transport": "tls",
				"routes": {"iam": 1, "other": 0}, "controls": {"stage-throttling": true},
			}],
		}],
	}],
}

test_matching_deployment_passes if {
	result := deny with input as exposure_sample
	count(result) == 0
}

test_absent_inventory_is_incomplete if {
	row := object.union(exposure_sample.regions[0], {"apis": null, "problems": ["inventory denied"]})
	result := deny with input as object.union(exposure_sample, {"regions": [row]})
	count(result) == 1
	some msg in result
	endswith(msg, "[rule: exposure.evidence-unverified]")
}

test_unreadable_mappings_preserve_proven_unauthorized_alias if {
	row := exposure_sample.regions[0]
	api := row.apis[0]
	stage := object.union(api.stages[0], {"hostnames": ["unexpected.example.com"]})
	changed := object.union(api, {"stages": [stage], "aliases_complete": false})
	region := object.union(row, {"apis": [changed], "problems": ["some mappings denied"]})
	result := deny with input as object.union(exposure_sample, {"regions": [region]})
	count(result) == 2
	some msg in result
	endswith(msg, "[rule: exposure.dns-drift]")
}

test_absent_approved_api_in_complete_inventory_fails if {
	row := object.union(exposure_sample.regions[0], {"apis": []})
	result := deny with input as object.union(exposure_sample, {"regions": [row]})
	some msg in result
	endswith(msg, "[rule: exposure.missing-entry]")
}
