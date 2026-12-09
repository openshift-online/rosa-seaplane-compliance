package checks.eks_provider_insights

import rego.v1

applies if input.check == "eks-provider-insights"

with_rule(id, text) := sprintf("%s [rule: %s]", [text, id])

fresh(insight) if {
	observed := time.parse_rfc3339_ns(input.collected_at)
	refreshed := time.parse_rfc3339_ns(insight.refreshed_at)
	refreshed <= observed
	observed - refreshed <= time.parse_duration_ns("48h")
}

warning_started(insight) := started if {
	started := time.parse_rfc3339_ns(insight.transitioned_at)
	started <= time.parse_rfc3339_ns(insight.refreshed_at)
}

assessed(insight) if {
	fresh(insight)
	insight.status in {"error", "passing"}
}

assessed(insight) if {
	fresh(insight)
	insight.status == "warning"
	warning_started(insight)
}

deny contains msg if {
	applies
	count(object.get(input, "regions", [])) == 0
	msg := with_rule("provider-insights.collection-incomplete", "no regional inventory was collected")
}

deny contains msg if {
	applies
	some region in input.regions
	some problem in region.problems
	msg := with_rule("provider-insights.collection-incomplete", sprintf("%s: %s", [region.region, problem]))
}

deny contains msg if {
	applies
	some region in input.regions
	some cluster in region.clusters
	some problem in cluster.problems
	msg := with_rule("provider-insights.collection-incomplete", sprintf("%s/%s: %s", [region.region, cluster.name, problem]))
}

deny contains msg if {
	applies
	some region in input.regions
	some cluster in region.clusters
	count(cluster.insights) == 0
	msg := with_rule("provider-insights.collection-incomplete", sprintf("%s/%s: no insights were available", [region.region, cluster.name]))
}

deny contains msg if {
	applies
	some region in input.regions
	some cluster in region.clusters
	some insight in cluster.insights
	not assessed(insight)
	msg := with_rule("provider-insights.collection-incomplete", sprintf("%s/%s: insight %s (%s) lacks a current status or warning start time", [region.region, cluster.name, insight.name, insight.id]))
}

deny contains msg if {
	applies
	some region in input.regions
	some cluster in region.clusters
	some insight in cluster.insights
	fresh(insight)
	insight.status == "error"
	msg := with_rule("provider-insights.error", sprintf("%s/%s: insight %s (%s) reports an error", [region.region, cluster.name, insight.name, insight.id]))
}

deny contains msg if {
	applies
	some region in input.regions
	some cluster in region.clusters
	some insight in cluster.insights
	fresh(insight)
	insight.status == "warning"
	time.parse_rfc3339_ns(input.collected_at) - warning_started(insight) > time.parse_duration_ns("720h")
	msg := with_rule("provider-insights.warning-overdue", sprintf("%s/%s: insight %s (%s) has remained in warning since %s", [region.region, cluster.name, insight.name, insight.id, insight.transitioned_at]))
}

deny contains msg if {
	applies
	some region in input.regions
	some cluster in region.clusters
	cluster.support == "unknown"
	msg := with_rule("provider-insights.collection-incomplete", sprintf("%s/%s: the installed cluster version or its support status is unknown", [region.region, cluster.name]))
}

deny contains msg if {
	applies
	some region in input.regions
	some cluster in region.clusters
	cluster.support == "unsupported"
	msg := with_rule("provider-insights.version-unsupported", sprintf("%s/%s: installed cluster version %v is unsupported", [region.region, cluster.name, cluster.version]))
}

deny contains msg if {
	applies
	some region in input.regions
	some cluster in region.clusters
	some addon in cluster.addons
	addon.support == "unknown"
	msg := with_rule("provider-insights.collection-incomplete", sprintf("%s/%s: the installed version or compatibility of add-on %s is unknown", [region.region, cluster.name, addon.name]))
}

deny contains msg if {
	applies
	some region in input.regions
	some cluster in region.clusters
	some addon in cluster.addons
	addon.support == "unsupported"
	msg := with_rule("provider-insights.version-unsupported", sprintf("%s/%s: add-on %s %v is unsupported for cluster version %v, platform %v", [region.region, cluster.name, addon.name, addon.version, cluster.version, cluster.platform_version]))
}
