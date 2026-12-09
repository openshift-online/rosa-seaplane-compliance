package checks.boundary_scope_complete

import rego.v1

applies if input.check == "boundary-scope-complete"

with_rule(id, text) := sprintf("%s [rule: %s]", [text, id])

deny contains msg if {
	applies
	input.account_matches_snapshot == false
	msg := with_rule("boundary.account-mismatch", "the active AWS identity differs from the configured account snapshot")
}

deny contains msg if {
	applies
	some region in input.region_status
	region.opt_in == "opted-in"
	not region.name in input.declared_regions
	msg := with_rule("boundary.region-undeclared", sprintf("AWS region %s is explicitly opted in outside the declared regions", [region.name]))
}

enabled_region(name) if {
	some region in input.region_status
	region.name == name
	region.opt_in != "not-opted-in"
}

deny contains msg if {
	applies
	is_array(input.region_status)
	some name in input.declared_regions
	not enabled_region(name)
	msg := with_rule("boundary.region-unavailable", sprintf("declared AWS region %s is absent from the enabled region inventory", [name]))
}

deny contains msg if {
	applies
	some region in input.regions
	some cluster in region.clusters
	not cluster in region.declared_clusters
	msg := with_rule("boundary.cluster-undeclared", sprintf("%s: EKS cluster %s is undeclared", [region.name, cluster]))
}

deny contains msg if {
	applies
	some region in input.regions
	is_array(region.clusters)
	some cluster in region.declared_clusters
	not cluster in region.clusters
	msg := with_rule("boundary.cluster-missing", sprintf("%s: declared EKS cluster %s was not found", [region.name, cluster]))
}

declared_pipeline(name, region) if {
	region in input.declared_regions
	name in input.declared_pipelines
}

deny contains msg if {
	applies
	some region in input.regions
	some pipeline in region.pipelines
	not declared_pipeline(pipeline, region.name)
	msg := with_rule("boundary.pipeline-undeclared", sprintf("%s: CodePipeline pipeline %s is outside deployment declarations", [region.name, pipeline]))
}

pipeline_inventory_available(name) if {
	some region in input.regions
	region.name == name
	is_array(region.pipelines)
}

declared_pipeline_observed(name) if {
	some region in input.regions
	region.name in input.declared_regions
	name in region.pipelines
}

deny contains msg if {
	applies
	count(input.declared_regions) > 0
	every region in input.declared_regions {
		pipeline_inventory_available(region)
	}
	some name in input.declared_pipelines
	not declared_pipeline_observed(name)
	msg := with_rule("boundary.pipeline-missing", sprintf("declared CodePipeline pipeline %s was not found in the declared regions", [name]))
}

deny contains msg if {
	applies
	some problem in input.problems
	msg := with_rule("boundary.evidence-unverified", problem)
}

deny contains msg if {
	applies
	some region in input.regions
	some problem in region.problems
	msg := with_rule("boundary.evidence-unverified", sprintf("%s: %s", [region.name, problem]))
}
