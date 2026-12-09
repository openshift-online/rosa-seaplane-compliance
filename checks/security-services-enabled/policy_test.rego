package checks.security_services_enabled

import rego.v1

config := {"present": true, "recording": true, "last_status": "SUCCESS", "last_status_at": "2026-03-01T22:00:00Z", "records_eks": true}

doc(recorder, detector, problems) := {
	"check": "security-services-enabled",
	"collected_at": "2026-03-02T00:00:00Z",
	"regions": [{"region": "us-east-1", "config": recorder, "guardduty": detector, "problems": problems}],
}

guardduty := {"enabled": true, "eks_audit_enabled": true}

test_current_and_enabled_pass if {
	result := deny with input as doc(config, guardduty, [])
	count(result) == 0
}

test_last_success_older_than_day_is_incomplete if {
	old := object.union(config, {"last_status_at": "2026-02-28T23:59:59Z"})
	result := deny with input as doc(old, guardduty, [])
	count(result) == 1
	some finding in result
	endswith(finding, "[rule: security-services.evidence-unverified]")
}

test_excluded_eks_and_disabled_audit_are_known_findings if {
	excluded := object.union(config, {"records_eks": false})
	result := deny with input as doc(excluded, {"enabled": true, "eks_audit_enabled": false}, [])
	count(result) == 2
	some finding in result
	endswith(finding, "[rule: security-services.config-eks-excluded]")
}

test_confirmed_failure_survives_detector_read_error if {
	failed := object.union(config, {"last_status": "FAILURE"})
	result := deny with input as doc(failed, {"enabled": null}, ["detector read denied"])
	count(result) == 2
	some finding in result
	endswith(finding, "[rule: security-services.config-failed]")
}
