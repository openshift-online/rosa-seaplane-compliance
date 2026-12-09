# merge-gate-enforced. Input: one target collected by checks/merge-gate-enforced/collect.
package checks.merge_gate_enforced

import rego.v1

applies if input.check == "merge-gate-enforced"

# See check.yaml for each denial and its fix.
with_rule(id, text) := sprintf("%s [rule: %s]", [text, id])

deny contains msg if {
	applies
	input.protected == false
	msg := with_rule("merge-gate.no-branch-protection", sprintf("%s: %s has no branch protection configured", [input.repository, input.branch]))
}

deny contains msg if {
	applies
	not input.approval_gate.requires_approval == true
	msg := with_rule("merge-gate.no-approval-required", sprintf(
		"%s: no approval is required before merge to %s (mechanism=%s%s)",
		[input.repository, input.branch, input.approval_gate.mechanism, unapproved_queries_note],
	))
}

unapproved_queries_note := sprintf(", merge rules without an approval requirement for authors: %s", [concat(", ", input.approval_gate.queries_without_approval)]) if {
	count(input.approval_gate.queries_without_approval) > 0
} else := ""

deny contains msg if {
	applies
	input.approval_gate.requires_approval == true
	not input.approval_gate.enforced_on_github == true
	msg := with_rule("merge-gate.approval-not-enforced", sprintf(
		"%s: the approval requirement (%s) is not enforced on GitHub for %s, so a merge can skip it",
		[input.repository, input.approval_gate.mechanism, input.branch],
	))
}

deny contains msg if {
	applies
	not status_checks_required
	msg := with_rule("merge-gate.no-required-checks", sprintf(
		"%s: required_status_checks is missing, null, or has no contexts on %s",
		[input.repository, input.branch],
	))
}

status_checks_required if {
	count(input.protection.required_status_checks.contexts) > 0
}

deny contains msg if {
	applies
	not input.protection.allow_force_pushes.enabled == false
	msg := with_rule("merge-gate.force-pushes-allowed", sprintf(
		"%s: allow_force_pushes.enabled is true (or missing) on %s",
		[input.repository, input.branch],
	))
}

deny contains msg if {
	applies
	not input.protection.enforce_admins.enabled == true
	msg := with_rule("merge-gate.admin-bypass", sprintf(
		"%s: enforce_admins.enabled is false (or missing) on %s, so administrators can bypass the protection",
		[input.repository, input.branch],
	))
}

deny contains msg if {
	applies
	some change in input.register_history.changes
	change.pull_request == null
	msg := with_rule("merge-gate.register-change-bypassed", sprintf("%s: latest change to %s (%s) has no merged PR on %s", [input.repository, change.path, change.commit, input.branch]))
}

deny contains msg if {
	applies
	some change in input.register_history.changes
	change.pull_request != null
	not approved_tide_merge(change)
	msg := with_rule("merge-gate.register-change-bypassed", sprintf("%s: latest change to %s (PR #%d) lacks a Tide merge with Prow labels and independent OWNERS approval", [input.repository, change.path, change.pull_request]))
}

approved_tide_merge(change) if {
	change.tide_merged
	"approved" in change.prow_labels
	"lgtm" in change.prow_labels
	is_string(change.owner_approver)
}

deny contains msg if {
	applies
	some problem in input.register_history.problems
	msg := with_rule("merge-gate.register-history-unverified", sprintf("%s: %s", [input.repository, problem]))
}
