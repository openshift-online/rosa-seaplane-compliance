check:        "network-exposure"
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
	expected: [...{
		id:   string
		name: string
		hostnames: [...string]
		allow_default:  bool
		transport:      string
		authentication: string
		required_controls: [...string]
	}]
	apis: null | [...{
		name:             string
		default_endpoint: bool
		aliases_complete: bool
		stages_complete:  bool
		stages: [...{
			name: string
			hostnames: [...string]
			transport: null | "tls" | "mtls"
			routes: null | {iam: int & >=0, other: int & >=0}
			controls: [string]: bool
		}]
	}]
}]
