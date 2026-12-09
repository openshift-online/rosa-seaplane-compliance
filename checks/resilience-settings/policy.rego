package checks.resilience_settings

import rego.v1

applies if input.check == "resilience-settings"

with_rule(id, text) := sprintf("%s [rule: %s]", [text, id])

deny contains msg if {
	applies
	some region in input.regions
	some table in region.tables
	table.exists == false
	msg := with_rule("resilience.missing-table", sprintf("%s: expected DynamoDB table %s was absent", [region.region, table.name]))
}

deny contains msg if {
	applies
	some region in input.regions
	some table in region.tables
	table.exists == true
	table.require_pitr
	table.pitr == false
	msg := with_rule("resilience.pitr-disabled", sprintf("%s: required point-in-time recovery is off for %s", [region.region, table.name]))
}

deny contains msg if {
	applies
	some region in input.regions
	some table in region.tables
	table.exists == true
	table.require_deletion_protection
	table.deletion_protection == false
	msg := with_rule("resilience.deletion-protection-disabled", sprintf("%s: required deletion protection is off for %s", [region.region, table.name]))
}

deny contains msg if {
	applies
	some region in input.regions
	some problem in region.problems
	msg := with_rule("resilience.evidence-unverified", sprintf("%s: %s", [region.region, problem]))
}

deny contains msg if {
	applies
	count(input.regions) == 0
	msg := with_rule("resilience.evidence-unverified", "no regional resilience evidence was collected")
}
