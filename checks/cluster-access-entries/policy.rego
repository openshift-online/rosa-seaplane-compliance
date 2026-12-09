package checks.cluster_access_entries

import rego.v1

applies if input.check == "cluster-access-entries"

with_rule(id, text) := sprintf("%s [rule: %s]", [text, id])

deny contains msg if {
	applies
	count(object.get(input, "regions", [])) == 0
	msg := with_rule("cluster-access.evidence-incomplete", "no regional cluster inventory was collected")
}

deny contains msg if {
	applies
	some region in input.regions
	some problem in region.problems
	msg := with_rule("cluster-access.evidence-incomplete", sprintf("%s: %s", [region.region, problem]))
}

deny contains msg if {
	applies
	some region in input.regions
	some cluster in region.clusters
	some problem in cluster.problems
	msg := with_rule("cluster-access.evidence-incomplete", sprintf("%s/%s: %s", [region.region, cluster.name, problem]))
}

deny contains msg if {
	applies
	some region in input.regions
	some name in region.missing_clusters
	msg := with_rule("cluster-access.missing-cluster", sprintf("%s: declared cluster %s is absent", [region.region, name]))
}

deny contains msg if {
	applies
	some region in input.regions
	some cluster in region.clusters
	cluster.authentication_mode in {"api-and-config-map", "config-map"}
	msg := with_rule("cluster-access.authentication-mode", sprintf("%s/%s uses %s authentication", [region.region, cluster.name, cluster.authentication_mode]))
}
