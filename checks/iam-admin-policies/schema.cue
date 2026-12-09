check:        "iam-admin-policies"
target:       string
collected_at: string
problems: [...string]
principals: [...{
	type:                 "user" | "group" | "role"
	name:                 string
	permissions_boundary: bool
	explicit_deny:        bool
	denied_admin_action?: null | string
	problems: [...string]
	grants: [...{
		name:        string
		type:        "inline" | "managed"
		conditional: bool
	}]
	restricted_grants?: [...{
		name:            string
		type:            "inline" | "managed"
		conditional:     bool
		excluded_action: string
	}]
}]
