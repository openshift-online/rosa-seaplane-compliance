check:        "change-logging"
target:       string
collected_at: string
regions: [...{
	region: string
	trails: null | [...{
		name:              string
		organization:      bool
		logging:           null | bool
		management_writes: null | bool
		problems: [...string]
		monitoring: {
			configured: null | bool
			detail:     string
			if configured == true {
				log_group: string
				filter:    string
				namespace: string
				metric:    string
				alarm:     string
			}
		}
	}]
}]
