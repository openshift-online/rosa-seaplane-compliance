check:        "resource-logging-enabled"
target:       string
collected_at: string
regions: [...{
	region: string
	problems: [...string]
	missing_clusters: [...string]
	clusters: [...{
		name:      string
		log_group: string
		log_types: null | [...string]
		destination_exists: null | bool
	}]
	gateways: [...{
		name:      string
		stage:     string
		log_group: string
		present:   null | bool
		log_fields: null | [...string]
		destination_exists:  null | bool
		destination_matches: null | bool
	}]
}]
