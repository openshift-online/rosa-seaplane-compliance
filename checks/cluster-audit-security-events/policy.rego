package checks.cluster_audit_security_events

import rego.v1

applies if input.check == "cluster-audit-security-events"

with_rule(id, text) := sprintf("%s [rule: %s]", [text, id])

deny contains msg if {
	applies
	count(object.get(input, "regions", [])) == 0
	msg := with_rule("cluster-audit.evidence-incomplete", "no regional cluster inventory was collected")
}

deny contains msg if {
	applies
	some region in input.regions
	some problem in region.problems
	msg := with_rule("cluster-audit.evidence-incomplete", sprintf("%s: %s", [region.region, problem]))
}

deny contains msg if {
	applies
	some region in input.regions
	some cluster in region.clusters
	some problem in cluster.problems
	msg := with_rule("cluster-audit.evidence-incomplete", sprintf("%s/%s: %s", [region.region, cluster.name, problem]))
}

deny contains msg if {
	applies
	some region in input.regions
	some cluster in region.clusters
	is_object(cluster.audit)
	count(cluster.audit.positive_hours) != 24
	msg := with_rule("cluster-audit.evidence-incomplete", sprintf("%s/%s: positive audit evidence covers %d of 24 UTC hours", [region.region, cluster.name, count(cluster.audit.positive_hours)]))
}

deny contains msg if {
	applies
	some region in input.regions
	some cluster in region.clusters
	cluster.audit.invalid_records > 0
	msg := with_rule("cluster-audit.evidence-incomplete", sprintf("%s/%s: %d audit stream record(s) could not be recognized", [region.region, cluster.name, cluster.audit.invalid_records]))
}

review_labels := {
	"admission_annotations": "admitted requests with policy annotations",
	"pod_host_access": "pod writes with host namespace access",
	"anonymous_nonhealth": "successful anonymous requests outside conventional health paths",
}

deny contains msg if {
	applies
	some region in input.regions
	some cluster in region.clusters
	missing := cluster.audit.totals.pod_context_missing + cluster.audit.totals.service_context_missing
	missing > 0
	msg := with_rule("cluster-audit.evidence-incomplete", sprintf("%s/%s: %d pod or service write(s) lack response fields needed for configuration review", [region.region, cluster.name, missing]))
}

deny contains msg if {
	applies
	some region in input.regions
	some cluster in region.clusters
	some counter, label in review_labels
	cluster.audit.totals[counter] > 0
	msg := with_rule("cluster-audit.review-required", sprintf("%s/%s: %d %s need review", [region.region, cluster.name, cluster.audit.totals[counter], label]))
}

deny contains msg if {
	applies
	some region in input.regions
	some cluster in region.clusters
	approved := count([change |
		some change in object.get(cluster.audit, "service_changes", [])
		is_string(change.approved_by)
	])
	review := cluster.audit.totals.external_service_writes - approved
	review > 0
	msg := with_rule("cluster-audit.review-required", sprintf("%s/%s: %d service writes involving external access need review", [region.region, cluster.name, review]))
}

deny contains msg if {
	applies
	some region in input.regions
	some cluster in region.clusters
	teardown := count(object.get(cluster.audit, "namespace_cleanup", []))
	review := cluster.audit.totals.network_policy_deletions - teardown
	review > 0
	msg := with_rule("cluster-audit.review-required", sprintf("%s/%s: %d network isolation policy deletions need review", [region.region, cluster.name, review]))
}

deny contains msg if {
	applies
	some region in input.regions
	some cluster in region.clusters
	approved := count([change |
		some change in object.get(cluster.audit, "binding_changes", [])
		is_string(change.approved_by)
	])
	review := cluster.audit.totals.rbac_binding_changes - approved
	review > 0
	msg := with_rule("cluster-audit.review-required", sprintf("%s/%s: %d authorization binding changes need review", [region.region, cluster.name, review]))
}

missing_binding_context(change) if change.role_ref == null

missing_binding_context(change) if change.subjects == null

deny contains msg if {
	applies
	some region in input.regions
	some cluster in region.clusters
	missing := count([change |
		some change in object.get(cluster.audit, "binding_changes", [])
		missing_binding_context(change)
	])
	missing > 0
	msg := with_rule("cluster-audit.evidence-incomplete", sprintf("%s/%s: %d binding change(s) lack resulting role or subject details", [region.region, cluster.name, missing]))
}

deny contains msg if {
	applies
	some region in input.regions
	some cluster in region.clusters
	cluster.audit.totals.legacy_tokens_used > 0
	msg := with_rule("cluster-audit.legacy-token", sprintf("%s/%s: %d audit record(s) show legacy service account token use", [region.region, cluster.name, cluster.audit.totals.legacy_tokens_used]))
}
