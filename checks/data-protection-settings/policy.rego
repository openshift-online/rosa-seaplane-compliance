package checks.data_protection_settings

import rego.v1

applies if input.check == "data-protection-settings"

with_rule(id, text) := sprintf("%s [rule: %s]", [text, id])

deny contains msg if {
	applies
	some region in input.regions
	region.ebs_default == false
	msg := with_rule("data-protection.ebs-default-disabled", sprintf("%s: EBS encryption by default is disabled", [region.region]))
}

deny contains msg if {
	applies
	some region in input.regions
	some volume in region.volumes
	volume.encrypted == false
	msg := with_rule("data-protection.ebs-unencrypted", sprintf("%s: volume %s is unencrypted", [region.region, volume.id]))
}

deny contains msg if {
	applies
	some region in input.regions
	some table in region.tables
	table.key_class in {"aws-owned", "aws-managed"}
	msg := with_rule("data-protection.dynamodb-key-not-customer-managed", sprintf("%s: table %s uses an %s key", [region.region, table.name, table.key_class]))
}

deny contains msg if {
	applies
	some region in input.regions
	some problem in region.problems
	msg := with_rule("data-protection.evidence-unverified", sprintf("%s: %s", [region.region, problem]))
}

deny contains msg if {
	applies
	count(input.regions) == 0
	msg := with_rule("data-protection.evidence-unverified", "no regions were available for storage inventory")
}
