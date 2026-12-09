check:        "security-services-enabled"
target:       string
collected_at: string
regions: [...{
	region:       string
	eks_clusters: null | (int & >=0)
	config: {
		present:        null | bool
		recording:      null | bool
		last_status:    null | string
		last_status_at: null | string
		records_eks:    null | bool
	}
	guardduty: {
		enabled:           null | bool
		eks_audit_enabled: null | bool
	}
	problems: [...string]
}]
