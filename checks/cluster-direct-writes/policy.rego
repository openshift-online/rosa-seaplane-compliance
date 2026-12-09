package checks.cluster_direct_writes

import rego.v1

applies if input.check == "cluster-direct-writes"

with_rule(id, text) := sprintf("%s [rule: %s]", [text, id])

deny contains msg if {
	applies
	count(object.get(input, "regions", [])) == 0
	msg := with_rule("cluster-writes.evidence-incomplete", "no regional cluster inventory was collected")
}

deny contains msg if {
	applies
	some region in input.regions
	some problem in region.problems
	msg := with_rule("cluster-writes.evidence-incomplete", sprintf("%s: %s", [region.region, problem]))
}

deny contains msg if {
	applies
	some region in input.regions
	some cluster in region.clusters
	some problem in cluster.problems
	msg := with_rule("cluster-writes.evidence-incomplete", sprintf("%s/%s: %s", [region.region, cluster.name, problem]))
}

deny contains msg if {
	applies
	some region in input.regions
	some cluster in region.clusters
	is_object(cluster.audit)
	count(cluster.audit.positive_hours) != 24
	msg := with_rule("cluster-writes.evidence-incomplete", sprintf("%s/%s: positive audit evidence covers %d of 24 UTC hours", [region.region, cluster.name, count(cluster.audit.positive_hours)]))
}

deny contains msg if {
	applies
	some region in input.regions
	some cluster in region.clusters
	cluster.audit.invalid_records > 0
	msg := with_rule("cluster-writes.evidence-incomplete", sprintf("%s/%s: %d audit stream record(s) could not be recognized", [region.region, cluster.name, cluster.audit.invalid_records]))
}

deny contains msg if {
	applies
	some region in input.regions
	some cluster in region.clusters
	cluster.audit.totals.unresolved_writes > 0
	msg := with_rule("cluster-writes.evidence-incomplete", sprintf("%s/%s: %d write candidate(s) lack a recorded outcome or request classification", [region.region, cluster.name, cluster.audit.totals.unresolved_writes]))
}

deny contains msg if {
	applies
	some region in input.regions
	some cluster in region.clusters
	is_object(cluster.audit)
	not write_counts_reconcile(cluster.audit)
	msg := with_rule("cluster-writes.evidence-incomplete", sprintf("%s/%s: write groups do not account for the observed non-anonymous write total", [region.region, cluster.name]))
}

deny contains msg if {
	applies
	some region in input.regions
	some cluster in region.clusters
	cluster.audit.totals.anonymous_writes > 0
	msg := with_rule("cluster-writes.anonymous", sprintf("%s/%s: %d anonymous mutating or interactive operation(s) succeeded", [region.region, cluster.name, cluster.audit.totals.anonymous_writes]))
}

deny contains msg if {
	applies
	some region in input.regions
	some cluster in region.clusters
	write_counts_reconcile(cluster.audit)
	unreviewed := unreviewed_groups(cluster.audit.write_review)
	count(unreviewed) > 0
	pending := sum([group.count | some group in unreviewed])
	unattributed := sum([group.count | some group in unreviewed; group.actor == ""])
	examples := review_examples(unreviewed)
	msg := with_rule("cluster-writes.approval-unverified", sprintf(
		"%s/%s: %d write or interactive operation(s) require approval review, including %d with an unattributed actor. Largest %d of %d unreviewed groups %s",
		[region.region, cluster.name, pending, unattributed, count(examples), count(unreviewed), json.marshal(examples)],
	))
}

write_counts_reconcile(audit) if {
	groups := object.get(audit, ["write_review", "groups"], [])
	total := sum([group.count | some group in groups])
	total + audit.totals.anonymous_writes == audit.totals.writes
}

unreviewed_groups(review) := [group |
	some group in review.groups
	not verified_lifecycle(group)
	count(matching_scope_ids(review, group)) == 0
]

# The collector joins lifecycle facts to an individual audited write.
verified_lifecycle(group) if {
	group.count == 1
	group.audit_id != ""
	group.lifecycle.audit_id != ""
	group.actor != ""
	group.impersonated_user == ""
	not group.interactive
}

controller_scopes(review, group) := scopes if {
	not group.interactive
	scopes := object.get(review.controller_scopes, [group.actor, group.target.resource], [])
} else := []

operator_scopes(review, group) := scopes if {
	group.count == 1
	scopes := object.get(review.operator_scopes, group.audit_id, [])
} else := []

matching_scope_ids(review, group) := {scope.id |
	some scope in array.concat(controller_scopes(review, group), operator_scopes(review, group))
	scope.actor == group.actor
	scope.impersonated_user == group.impersonated_user
	group.verb in scope.verbs
	scope.start <= group.start
	group.start < group.end
	group.end <= scope.end
	not missing_node_identity(scope, group)
	every field, selector in scope.target {
		group.target[field] == selector
	}
}

missing_node_identity(scope, group) if {
	scope.node_authenticated
	not group.node_authenticated
}

review_examples(groups) := [entry[1] | some entry in array.slice(ranked, 0, min([count(ranked), 20]))] if {
	ranked := sort([[0 - group.count, object.filter(group, {"actor", "impersonated_user", "verb", "target", "count", "start", "end", "audit_id"})] |
		some group in groups
	])
}
