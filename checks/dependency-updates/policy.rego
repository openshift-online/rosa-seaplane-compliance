package checks.dependency_updates

import rego.v1

applies if input.check == "dependency-updates"

with_rule(rule, message) := sprintf("%s [rule: %s]", [message, rule])

no_recent_activity if {
	count(input.activity.proposed) == 0
	count(input.activity.merged) == 0
}

observed_updater if count(input.configured_updaters) > 0
observed_updater if count(input.queue.open) > 0

deny contains with_rule("dependency-updates.unmonitored", "Dependency manifests exist but no approved updater was configured or observed") if {
	applies
	input.applicable
	input.source.complete
	count(input.manifests) > 0
	input.activity.complete
	input.queue.complete
	no_recent_activity
	not observed_updater
}

deny contains with_rule("dependency-updates.stale-activity", "No dependency update was proposed or merged during the observed 14-day window") if {
	applies
	input.applicable
	count(input.manifests) > 0
	input.activity.complete
	no_recent_activity
	observed_updater
}

deny contains with_rule("dependency-updates.overdue", message) if {
	applies
	input.applicable
	some update in input.queue.open
	update.open_weekdays >= input.review_weekdays
	message := sprintf("Dependency update #%v has been open for %v weekdays", [update.number, update.open_weekdays])
}

deny contains with_rule("dependency-updates.evidence-unverified", problem) if {
	applies
	input.applicable
	some problem in input.problems
}

deny contains with_rule("dependency-updates.evidence-unverified", "The source, update activity or open queue is incomplete") if {
	applies
	input.applicable
	count(input.problems) == 0
	some complete in [input.source.complete, input.activity.complete, input.queue.complete]
	not complete
}
