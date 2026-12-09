package sign_in_paths_restricted

check: "sign-in-paths-restricted"
target: string
collected_at: string
platform: null | {
	repository: string
	branch: string
	revision: =~"^[0-9a-f]{40}$"
}
baseline: null | {
	repository: string
	branch: string
	revision: =~"^[0-9a-f]{40}$"
	path: string
	blob: =~"^[0-9a-f]{40}$"
}
providers: [...{
	name: string
	protocol: string
	issuer: string
	audiences: [...string]
	approved: bool | null
}]
regions: [...{
	name: string
	routes: [...{
		name: string
		service: string
		auth_before_forward: bool
		provider_approved: bool | null
		log_ui: bool
		log_access_restricted: bool | null
	}]
	missing_services: [...string]
	problems: [...string]
}]
problems: [...string]
