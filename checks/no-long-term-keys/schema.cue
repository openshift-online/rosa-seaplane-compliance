// Shape of the evidence no-long-term-keys is evaluated against: the credentials
// each principal holds in one target (an AWS account today), as collected by
// collect. Matches fixtures/.
check:        string
collected_at: string
// Logical name of the target (e.g. "regional"), never an account ID.
target:      string
target_type: string
collection: {
	// Whether the credential report was read. The policy also checks the required fields.
	complete:             bool
	source:               string
	generated_at?:        string
	root_summary_error?:  string
	principals_observed?: int & >=0
}
principals: [...{
	principal_type:            string
	name:                      string
	console_password_enabled?: bool
	// Root only. This includes inactive keys.
	access_key_present?: bool
	credentials: [...{
		credential_type: string
		long_term:       bool
		active:          bool
	}]
}]
