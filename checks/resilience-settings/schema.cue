check:        "resilience-settings"
target:       string
collected_at: string
regions: [...{
	region: string
	source: null | {
		repository: string
		branch:     string
		revision:   string
		path:       string
	}
	tables_listed: null | (int & >=0)
	problems: [...string]
	tables: [...{
		name:                        string
		require_deletion_protection: bool
		require_pitr:                bool
		exists:                      null | bool
		deletion_protection:         null | bool
		pitr:                        null | bool
		recovery_days:               null | (int & >=1 & <=35)
	}]
}]
