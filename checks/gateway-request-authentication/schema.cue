check:        "gateway-request-authentication"
target:       string
collected_at: string
covers_date:  string
regions: [...{
	region:       string
	metric_count: null | (int & >=0)
	problems:     [...string]
	access_logs: null | {
		requests:              int & >=0
		integrated_requests:   int & >=0
		missing_caller:        int & >=0
		unclassified_requests: int & >=0
		forbidden:             int & >=0
		throttled:             int & >=0
		server_errors:         int & >=0
	}
}]
