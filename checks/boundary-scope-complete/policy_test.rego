package checks.boundary_scope_complete

import rego.v1

home := {"name": "us-east-1", "declared_clusters": ["test-cluster"], "clusters": ["test-cluster"], "pipelines": ["test-pipeline"], "problems": []}
outside := {"name": "us-west-2", "declared_clusters": [], "clusters": [], "pipelines": [], "problems": []}

input_from(regions, statuses) := {
	"check": "boundary-scope-complete",
	"account_matches_snapshot": true,
	"declared_regions": ["us-east-1"],
	"declared_pipelines": ["test-pipeline"],
	"region_status": statuses,
	"regions": regions,
	"problems": [],
}

standard_statuses := [
	{"name": "us-east-1", "opt_in": "opt-in-not-required"},
	{"name": "us-west-2", "opt_in": "opt-in-not-required"},
]

test_default_enabled_regions_without_deployments_are_informational if {
	result := deny with input as input_from([home, outside], standard_statuses)
	count(result) == 0
}

test_deployments_in_other_regions_fail_even_if_pipeline_name_is_declared if {
	out := object.union(outside, {"clusters": ["unexpected-cluster"], "pipelines": ["test-pipeline"]})
	result := deny with input as input_from([home, out], standard_statuses)
	count(result) == 2
	some msg in result
	endswith(msg, "[rule: boundary.pipeline-undeclared]")
}

test_explicit_opt_in_survives_incomplete_deployment_evidence if {
	statuses := array.concat(standard_statuses, [{"name": "ap-south-2", "opt_in": "opted-in"}])
	out := object.union(outside, {"clusters": null, "problems": ["cluster inventory unavailable"]})
	result := deny with input as input_from([home, out], statuses)
	count(result) == 2
	some msg in result
	endswith(msg, "[rule: boundary.region-undeclared]")
}

test_confirmed_empty_declared_inventory_fails if {
	empty := object.union(home, {"clusters": [], "pipelines": []})
	result := deny with input as input_from([empty, outside], standard_statuses)
	count(result) == 2
	some msg in result
	endswith(msg, "[rule: boundary.pipeline-missing]")
}

test_unknown_declared_inventory_has_no_missing_deployment_finding if {
	unreadable := object.union(home, {"clusters": null, "pipelines": null, "problems": ["unknown inventories"]})
	result := deny with input as input_from([unreadable, outside], standard_statuses)
	count(result) == 1
	some msg in result
	endswith(msg, "[rule: boundary.evidence-unverified]")
}

test_account_identity_mismatch_fails if {
	wrong := object.union(input_from([], null), {"account_matches_snapshot": false})
	result := deny with input as wrong
	count(result) == 1
	some msg in result
	endswith(msg, "[rule: boundary.account-mismatch]")
}

test_declared_disabled_region_fails if {
	statuses := [{"name": "us-east-1", "opt_in": "not-opted-in"}]
	result := deny with input as input_from([], statuses)
	count(result) == 1
	some msg in result
	endswith(msg, "[rule: boundary.region-unavailable]")
}
