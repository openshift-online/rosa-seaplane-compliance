check:        "resource-policy-exposure"
target:       string
collected_at: string
listed:       null | (int & >=0)
problems: [...string]
buckets: [...{
	name:          string
	region:        null | string
	policy_status: null | "public" | "not-public" | "no-policy"
}]
