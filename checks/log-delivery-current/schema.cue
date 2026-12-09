check:        "log-delivery-current"
target:       string
collected_at: string
covers_date:  string
regions: [...{
	region: string
	sources: [...{
		api:                            string
		log_group:                      string
		requests:                       null | (int & >=0)
		events:                         null | (int & >=0)
		ingested:                       null | (int & >=0)
		traffic_intervals:              null | (int & >=0 & <=288)
		traffic_intervals_without_logs: null | (int & >=0 & <=288)
		problems: [...string]
	}]
}]
