check:        "compute-hardening"
collected_at: string
target:       string
regions: [...{
	region: string
	problems: [...string]
	instances: [...{
		id:                       string
		metadata_tokens_required: bool | null
		karpenter:                bool
		launch_template: null | {
			id:      string
			version: int & >0
		}
	}]
	launch_templates: [...{
		id:                       string
		version:                  int & >0
		retired?:                 true
		metadata_tokens_required: bool | null
	}]
	services: [...{
		cluster: string
		name:    string
		revisions: [...string]
	}]
	task_definitions: [...{
		revision: string
		host_namespaces: [...("network" | "process" | "IPC")]
		containers: [...{
			name:           string
			privileged:     bool | null
			read_only_root: bool | null
		}]
	}]
}]
