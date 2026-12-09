check:        "eks-provider-insights"
target:       string
collected_at: string
regions: [...{
	region: string
	problems: [...string]
	clusters: [...{
		name:             string
		version:          null | string
		platform_version: null | string
		support:          "standard" | "extended" | "unsupported" | "unknown"
		problems: [...string]
		insights: [...{
			name:            string
			id:              string
			status:          "passing" | "warning" | "error" | "unknown"
			refreshed_at:    null | string
			transitioned_at: null | string
		}]
		addons: [...{
			name:    string
			version: null | string
			support: "supported" | "unsupported" | "unknown"
		}]
	}]
}]
