check:                    "boundary-scope-complete"
target:                   string
collected_at:             string
account_matches_snapshot: null | bool
declared_regions: [...string]
declared_pipelines: [...string]
region_status: null | [...{
	name:   string
	opt_in: "opt-in-not-required" | "opted-in" | "not-opted-in"
}]
problems: [...string]
regions: [...{
	name: string
	declared_clusters: [...string]
	clusters: null | [...string]
	pipelines: null | [...string]
	problems: [...string]
}]
