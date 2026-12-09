package checks.eks_provider_insights

import rego.v1

observed := "2026-03-01T00:00:00Z"

sample := {
	"name": "example-insight",
	"id": "insight-id",
	"status": "passing",
	"refreshed_at": "2026-02-27T00:00:00Z",
	"transitioned_at": null,
}

evidence(insight, support, addon_support) := {
	"check": "eks-provider-insights",
	"collected_at": observed,
	"regions": [{
		"region": "example-region",
		"problems": [],
		"clusters": [{
			"name": "example-cluster",
			"version": "1.34",
			"platform_version": "eks.5",
			"support": support,
			"problems": [],
			"insights": [insight],
			"addons": [{"name": "example", "version": "v1.0.0", "support": addon_support}],
		}],
	}],
}

has_rule(messages, rule) if {
	some message in messages
	endswith(message, sprintf("[rule: %s]", [rule]))
}

test_a_refresh_exactly_48_hours_old_is_eligible_for_a_pass if {
	messages := deny with input as evidence(sample, "standard", "supported")
	count(messages) == 0
}

test_extended_support_passes if {
	messages := deny with input as evidence(sample, "extended", "supported")
	count(messages) == 0
}

test_stale_error_is_incomplete if {
	insight := object.union(sample, {"status": "error", "refreshed_at": "2026-02-26T23:59:59Z"})
	messages := deny with input as evidence(insight, "standard", "supported")
	count(messages) == 1
	has_rule(messages, "provider-insights.collection-incomplete")
}

test_current_error_is_a_violation if {
	messages := deny with input as evidence(object.union(sample, {"status": "error"}), "standard", "supported")
	count(messages) == 1
	has_rule(messages, "provider-insights.error")
}

test_warning_at_30_days_is_not_overdue if {
	insight := object.union(sample, {"status": "warning", "transitioned_at": "2026-01-30T00:00:00Z"})
	messages := deny with input as evidence(insight, "standard", "supported")
	count(messages) == 0
}

test_warning_beyond_30_days_is_overdue if {
	insight := object.union(sample, {"status": "warning", "transitioned_at": "2026-01-29T23:59:59Z"})
	messages := deny with input as evidence(insight, "standard", "supported")
	count(messages) == 1
	has_rule(messages, "provider-insights.warning-overdue")
}

test_warning_with_unknown_start_is_incomplete if {
	messages := deny with input as evidence(object.union(sample, {"status": "warning"}), "standard", "supported")
	count(messages) == 1
	has_rule(messages, "provider-insights.collection-incomplete")
}

test_unsupported_cluster_and_addon_are_distinct_violations if {
	messages := deny with input as evidence(sample, "unsupported", "unsupported")
	count(messages) == 2
	every message in messages {
		endswith(message, "[rule: provider-insights.version-unsupported]")
	}
}

test_no_cluster_in_a_successful_inventory_passes if {
	messages := deny with input as {
		"check": "eks-provider-insights",
		"regions": [{"region": "example-region", "problems": [], "clusters": []}],
	}
	count(messages) == 0
}
