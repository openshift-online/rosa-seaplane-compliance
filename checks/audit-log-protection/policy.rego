package checks.audit_log_protection

import rego.v1

applies if input.check == "audit-log-protection"

with_rule(id, text) := sprintf("%s [rule: %s]", [text, id])

deny contains msg if {
	applies
	some region in input.regions
	region.inventory_complete
	count(region.trails) == 0
	msg := with_rule("audit-protection.trail-missing", sprintf("%s: no CloudTrail trail covers the region", [region.region]))
}

deny contains msg if {
	applies
	some region in input.regions
	some trail in region.trails
	trail.logging == false
	msg := with_rule("audit-protection.trail-stopped", sprintf("%s: trail %s is stopped", [region.region, trail.name]))
}

deny contains msg if {
	applies
	some region in input.regions
	some trail in region.trails
	trail.file_validation == false
	msg := with_rule("audit-protection.validation-disabled", sprintf("%s: trail %s has log-file validation disabled", [region.region, trail.name]))
}

deny contains msg if {
	applies
	some region in input.regions
	some trail in region.trails
	trail.cloudwatch.customer_key == false
	msg := with_rule("audit-protection.log-group-key-missing", sprintf("%s: the CloudWatch destination of trail %s has no KMS key association", [region.region, trail.name]))
}

public_bucket(bucket) if bucket.policy_public == true

public_bucket(bucket) if bucket.public_acl == true

deny contains msg if {
	applies
	public_bucket(input.shared_archive.settings)
	msg := with_rule("audit-protection.public-bucket-setting", sprintf("shared organization archive %s has a public policy or ACL grant", [input.shared_archive.name]))
}

deny contains msg if {
	applies
	some problem in input.shared_archive.problems
	msg := with_rule("audit-protection.evidence-unverified", problem)
}

deny contains msg if {
	applies
	some region in input.regions
	some trail in region.trails
	public_bucket(trail.bucket)
	msg := with_rule("audit-protection.public-bucket-setting", sprintf("%s: trail %s has a destination bucket with a public policy or ACL grant", [region.region, trail.name]))
}

deny contains msg if {
	applies
	some region in input.regions
	some problem in region.problems
	msg := with_rule("audit-protection.evidence-unverified", sprintf("%s: %s", [region.region, problem]))
}

deny contains msg if {
	applies
	count(input.regions) == 0
	msg := with_rule("audit-protection.evidence-unverified", "no configured regions were assessed")
}
