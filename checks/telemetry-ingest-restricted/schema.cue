check:        "telemetry-ingest-restricted"
target:       string
collected_at: string
problems: [...string]
register: null | {
	repository: string
	path:       string
	branch:     string
	revision:   string
	blob:       string
}
stages: [...{
	name:   string
	routes: [#WriteRoute & {kind: "metrics"}, #WriteRoute & {kind: "logs"}]
}]

#WriteRoute: {
	kind:          "metrics" | "logs"
	observed:      bool
	authenticated: null | bool
	writer_scope: {
		mode: "bounded" | "broad" | "unverified"
		roles: [...string]
	}
	tenant_mapping: {
		mode:   "fixed" | "unbound" | "unverified"
		tenant: null | string
	}
	approved: null | [...{
		role:   string
		tenant: string
	}]
}
