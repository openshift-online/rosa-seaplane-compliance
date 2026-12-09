package platform_ui_authentication

check: "platform-ui-authentication"
target: string
collected_at: string
scope: "rendered" | "no-platform-ui"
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
applications: [...{
	name: string
	region: string
	anonymous_disabled: bool | null
	local_auth_disabled: bool | null
	provider_approved: bool | null
	group_roles_approved: bool | null
}]
problems: [...string]
