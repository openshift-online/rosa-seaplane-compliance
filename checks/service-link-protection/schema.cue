check:        "service-link-protection"
target:       string
collected_at: string
register: null | {
	repository: string
	path:       string
	branch:     string
	revision:   string
	blob:       string
}
expired_ids: [...string]
problems: [...string]
regions: [...{
	region: string
	problems: [...string]
	paths: [...{
		id: string
		expected: {transport: string, authentication: string}
		routed:         null | bool
		transport:      null | "tls" | "mtls" | "tls-not-required"
		authentication: null | "aws-iam" | "other"
	}]
}]
