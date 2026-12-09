package checks.certificate_renewal

import rego.v1

certificate := {
	"id": "example-certificate",
	"expires_at": "2026-03-31T00:00:00Z",
	"status": "ISSUED",
	"renewal_status": null,
}

sample(certs, problems) := {
	"check": "certificate-renewal",
	"collected_at": "2026-03-01T00:00:00Z",
	"regions": [{"region": "us-east-1", "certificates": certs, "problems": problems}],
}

test_exactly_thirty_days_remains_passes if {
	result := deny with input as sample([certificate], [])
	count(result) == 0
}

test_below_thirty_days_fails if {
	cert := object.union(certificate, {"expires_at": "2026-03-30T23:59:59Z"})
	result := deny with input as sample([cert], [])
	count(result) == 1
	some msg in result
	endswith(msg, "[rule: certificate.expiring]")
}

test_failed_renewal_survives_partial_evidence if {
	cert := object.union(certificate, {"expires_at": null, "renewal_status": "FAILED"})
	result := deny with input as sample([cert], ["expiry unavailable"])
	count(result) == 2
	some msg in result
	endswith(msg, "[rule: certificate.renewal-failed]")
}

test_acm_revocation_fails if {
	cert := object.union(certificate, {"status": "REVOKED"})
	result := deny with input as sample([cert], [])
	count(result) == 1
	some msg in result
	endswith(msg, "[rule: certificate.unissued]")
}

test_unreadable_inventory_is_incomplete if {
	result := deny with input as sample([], ["inventory unavailable"])
	count(result) == 1
	some msg in result
	endswith(msg, "[rule: certificate.evidence-unverified]")
}

test_verified_empty_inventory_has_no_findings if {
	result := deny with input as sample([], [])
	count(result) == 0
}
