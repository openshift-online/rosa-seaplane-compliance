check:        "privileged-role-trust"
target:       string
collected_at: string
problems: [...string]
roles: [...{
	name:                 string
	max_session_duration: null | (int & >=3600 & <=43200)
	wildcard_trust:       null | "unconditional" | "unresolved" | "absent"
	privilege_unresolved?: bool
	zoa_lambda_trust?: "match" | "mismatch" | "unresolved"
	problems: [...string]
}]
