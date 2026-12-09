check:        "vpc-traffic-rules"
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
	groups: null | [...{id: string, open_default: bool, public_egress: bool}]
	paths: [...{
		id:          string
		action:      "allow" | "deny"
		routed:      null | bool
		full_access: null | bool
	}]
}]
