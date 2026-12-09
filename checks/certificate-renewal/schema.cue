check:        "certificate-renewal"
target:       string
collected_at: string
regions: [...{
	region: string
	listed: null | (int & >=0)
	problems: [...string]
	certificates: [...{
		id:             string
		expires_at:     null | string
		status:         null | "PENDING_VALIDATION" | "ISSUED" | "INACTIVE" | "EXPIRED" | "VALIDATION_TIMED_OUT" | "REVOKED" | "FAILED"
		renewal_status: null | "PENDING_AUTO_RENEWAL" | "PENDING_VALIDATION" | "SUCCESS" | "FAILED"
	}]
}]
