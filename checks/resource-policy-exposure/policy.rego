package checks.resource_policy_exposure

import rego.v1

applies if input.check == "resource-policy-exposure"

with_rule(id, text) := sprintf("%s [rule: %s]", [text, id])

deny contains msg if {
	applies
	some bucket in input.buckets
	bucket.policy_status == "public"
	msg := with_rule("resource-policy.public-bucket", sprintf("%s: S3 classifies the policy for bucket %s as public", [bucket.region, bucket.name]))
}

deny contains msg if {
	applies
	some problem in input.problems
	msg := with_rule("resource-policy.evidence-unverified", problem)
}
