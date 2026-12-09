import "time"

#Provenance: {
	repository: string
	path:       string
	branch:     string
	revision:   string
	blob:       string
}

check:            "unused-role-permissions"
target:           string
collected_at:     time.Time
review_start:     time.Time
observed_until:   time.Time
records_verified: bool
baseline:         null | #Provenance
exceptions: [...{
	id:           string
	principal_id: string
	service:      string
	starts:       time.Time
	expires:      time.Time
	reference:    string
}]
analyzers: [...{
	id: string
	findings: [...{
		id:   string
		kind: string
	}]
}]
principals: [...{
	id:         string
	name:       string
	kind:       "role" | "user"
	created_at: time.Time
	status:     "reported" | "too-new" | "unavailable"
	problem:    null | (string & !="")
	report: null | {
		completed_at: time.Time
		services: [...{
			name:        string
			last_access: null | time.Time
		}]
	}
	if status == "reported" {
		report:   !=null
		problem:  null
	}
	if status == "too-new" {
		report:   null
		problem:  null
	}
	if status == "unavailable" {
		report:   null
		problem:  !=null
	}
}]
problems: [...string]
