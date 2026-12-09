check:        "cluster-access-entries"
target:       string
collected_at: string
regions: [...{
	region: string
	declared_clusters: [...string]
	missing_clusters: [...string]
	problems: [...string]
	clusters: [...{
		name:                string
		authentication_mode: null | "api" | "api-and-config-map" | "config-map"
		problems: [...string]
		entries: null | [...{
			principal: string
			username:  string
			type:      string
			groups: [...string]
			policies: null | [...{
				policy: string
				scope:  "cluster" | "namespace"
				namespaces: [...string]
			}]
		}]
		pod_identities: null | [...{
			id:              string
			namespace:       string
			service_account: string
			role:            string
			target_role:     null | string
		}]
	}]
}]
