import "time"

#Provenance: {
	repository: string
	path:       string
	branch:     string
	revision:   string
	blob:       string
}

check:          "privileged-role-assumptions"
target:         string
collected_at:   time.Time
covers_date:    string
window:         {start: time.Time, end: time.Time}
scope_verified: bool
baseline:       null | #Provenance
paths: [...{
	id:        string
	role_id:   string
	actor_id:  string
	path:      "just-in-time" | "pipeline"
	starts:    time.Time
	expires:   time.Time
	reference: string
}]
roles: [...{
	id:           string
	name:         string
	last_used_at: null | time.Time
	classified:   bool
	problems:     [...string]
}]
assumptions: [...{
	id:                string
	role_id:           string
	actor_id:          null | string
	region:            string
	issued_at:         time.Time
	expires_at:        null | time.Time
	duration_seconds:  null | (int & >0)
	duration_evidence: null | "expiration" | "request" | "default" | "upper-bound"
	role_verified:     bool
	problems:          [...string]
}]
scans: [...{
	region:   string
	problems: [...string]
}]
problems: [...string]
