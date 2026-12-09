package checks.certificate_renewal

import rego.v1

applies if input.check == "certificate-renewal"

with_rule(id, text) := sprintf("%s [rule: %s]", [text, id])

deny contains msg if {
	applies
	some region in input.regions
	some cert in region.certificates
	is_string(cert.expires_at)
	expires := time.parse_rfc3339_ns(cert.expires_at)
	deadline := time.add_date(time.parse_rfc3339_ns(input.collected_at), 0, 0, 30)
	expires < deadline
	msg := with_rule("certificate.expiring", sprintf("%s: certificate %s expires at %s", [region.region, cert.id, cert.expires_at]))
}

deny contains msg if {
	applies
	some region in input.regions
	some cert in region.certificates
	is_string(cert.status)
	cert.status != "ISSUED"
	msg := with_rule("certificate.unissued", sprintf("%s: attached certificate %s has status %s", [region.region, cert.id, cert.status]))
}

deny contains msg if {
	applies
	some region in input.regions
	some cert in region.certificates
	cert.renewal_status == "FAILED"
	msg := with_rule("certificate.renewal-failed", sprintf("%s: ACM failed to renew certificate %s", [region.region, cert.id]))
}

deny contains msg if {
	applies
	some region in input.regions
	some problem in region.problems
	msg := with_rule("certificate.evidence-unverified", sprintf("%s: %s", [region.region, problem]))
}

deny contains msg if {
	applies
	count(input.regions) == 0
	msg := with_rule("certificate.evidence-unverified", "no regions were available for ACM inventory")
}
