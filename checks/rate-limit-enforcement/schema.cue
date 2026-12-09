check:        "rate-limit-enforcement"
target:       string
collected_at: string
covers_date:  string
regions: [...{
	region: string
	rules: [...{name: string, health: string, state: null | string}]
	expected_pods:         null | (int & >=0)
	observed_pods:         null | (int & >=0)
	missing_pods:          null | (int & >=0)
	requests:              null | (number & >=0)
	observed_firing:       null | bool
	coverage_minutes:      null | (int & >=0 & <=1440)
	fail_open_seconds:     null | (int & >=0)
	gateway_requests:      null | (int & >=0)
	gateway_client_errors: null | (int & >=0)
	middleware?: {
		disabled_pods: int & >=0
		bypasses: {
			disabled:         number & >=0
			missing_identity: number & >=0
			exempt:           number & >=0
		}
	}
	problems: [...string]
}]
