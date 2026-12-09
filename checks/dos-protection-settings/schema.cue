check:        "dos-protection-settings"
target:       string
collected_at: string
problems: [...string]
register: null | {
	repository: string
	path:       string
	branch:     string
	revision:   string
	blob:       string
}
regions: [...{
	name: string
	problems: [...string]
	endpoints: [...{
		name:               string
		request_throttle:   null | bool
		web_rate_limit:     null | bool
		managed_protection: null | bool
		exception:          null | string
	}]
}]
