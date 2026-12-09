check:        "secret-and-key-rotation"
target:       string
collected_at: string
rotation_register?: null | {
	repository: string
	path:       string
	branch:     string
	revision:   string
	blob:       string
}
regions: [...{
	region:         string
	keys_listed:    null | (int & >=0)
	secrets_listed: null | (int & >=0)
	keys: [...{
		id:            string
		enabled:       bool
		next_rotation: null | string
	}]
	secrets: [...{
		name:          string
		enabled:       null | bool
		next_rotation: null | string
		external_rotation?: {
			current_version_id: null | string
			record: null | {
				version_id:       string
				rotated_at:       string
				next_rotation:    string
				issuer_reference: string
			}
		}
		expectation?: {
			id:     string
			method: "aws-schedule" | "derived" | "external" | "configuration" | "retired-fixture"
			if method == "derived" {
				source_name: null | string
			}
		}
	}]
	problems: [...string]
}]
