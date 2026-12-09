check:        "data-protection-settings"
target:       string
collected_at: string
regions: [...{
	region:         string
	ebs_default:    null | bool
	volumes_listed: null | (int & >=0)
	volumes: [...{id: string, encrypted: bool}]
	tables_listed: null | (int & >=0)
	tables: [...{name: string, key_class: "aws-owned" | "aws-managed" | "customer-managed"}]
	problems: [...string]
}]
