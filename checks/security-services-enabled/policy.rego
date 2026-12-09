package checks.security_services_enabled

import rego.v1

applies if input.check == "security-services-enabled"

with_rule(id, text) := sprintf("%s [rule: %s]", [text, id])

stopped(config) if config.present == false

stopped(config) if config.recording == false

deny contains msg if {
	applies
	some region in input.regions
	stopped(region.config)
	msg := with_rule("security-services.config-stopped", sprintf("%s: the customer-managed Config recorder is absent or stopped", [region.region]))
}

deny contains msg if {
	applies
	some region in input.regions
	region.config.last_status == "FAILURE"
	msg := with_rule("security-services.config-failed", sprintf("%s: Config last reported a recording failure", [region.region]))
}

deny contains msg if {
	applies
	some region in input.regions
	region.config.records_eks == false
	msg := with_rule("security-services.config-eks-excluded", sprintf("%s: the Config recorder excludes the EKS cluster type", [region.region]))
}

deny contains msg if {
	applies
	some region in input.regions
	region.guardduty.enabled == false
	msg := with_rule("security-services.guardduty-disabled", sprintf("%s: GuardDuty is absent or disabled", [region.region]))
}

deny contains msg if {
	applies
	some region in input.regions
	region.guardduty.eks_audit_enabled == false
	msg := with_rule("security-services.eks-audit-disabled", sprintf("%s: GuardDuty EKS audit monitoring is disabled", [region.region]))
}

recent_success(config) if {
	config.last_status == "SUCCESS"
	reported := time.parse_rfc3339_ns(config.last_status_at)
	age := time.parse_rfc3339_ns(input.collected_at) - reported
	age >= 0
	age <= 86400 * 1000000000
}

deny contains msg if {
	applies
	some region in input.regions
	region.config.recording == true
	region.config.last_status != "FAILURE"
	not recent_success(region.config)
	msg := with_rule("security-services.evidence-unverified", sprintf("%s: the recorder lacks a success timestamp in the preceding 24 hours", [region.region]))
}

deny contains msg if {
	applies
	some region in input.regions
	some problem in region.problems
	msg := with_rule("security-services.evidence-unverified", sprintf("%s: %s", [region.region, problem]))
}

deny contains msg if {
	applies
	count(input.regions) == 0
	msg := with_rule("security-services.evidence-unverified", "no configured regions were assessed")
}
