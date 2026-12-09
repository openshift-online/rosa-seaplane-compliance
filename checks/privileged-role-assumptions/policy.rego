package checks.privileged_role_assumptions

import rego.v1

applies if input.check == "privileged-role-assumptions"

with_rule(id, text) := sprintf("%s [rule: %s]", [text, id])

in_window(timestamp) if {
	at := time.parse_rfc3339_ns(timestamp)
	time.parse_rfc3339_ns(input.window.start) <= at
	at < time.parse_rfc3339_ns(input.window.end)
}

approved(session) if {
	some path in input.paths
	path.role_id == session.role_id
	path.actor_id == session.actor_id
	at := time.parse_rfc3339_ns(session.issued_at)
	time.parse_rfc3339_ns(path.starts) <= at
	at < time.parse_rfc3339_ns(path.expires)
}

corroborated_use(role) if {
	some session in input.assumptions
	session.role_id == role.id
	session.role_verified
	used := time.parse_rfc3339_ns(role.last_used_at)
	session.expires_at != null
	time.parse_rfc3339_ns(session.issued_at) <= used
	used < time.parse_rfc3339_ns(session.expires_at)
}

deny contains msg if {
	applies
	input.scope_verified
	some role in input.roles
	role.classified
	some session in input.assumptions
	session.role_id == role.id
	session.role_verified
	in_window(session.issued_at)
	session.actor_id != null
	not approved(session)
	msg := with_rule("privileged-session.path", sprintf("Role %s session %s has no approved caller path", [role.name, session.id]))
}

deny contains msg if {
	applies
	some role in input.roles
	role.classified
	some session in input.assumptions
	session.role_id == role.id
	session.role_verified
	in_window(session.issued_at)
	session.duration_evidence in {"expiration", "request"}
	is_number(session.duration_seconds)
	session.duration_seconds > 3600
	msg := with_rule("privileged-session.duration", sprintf("Role %s session %s lasts %v seconds", [role.name, session.id, session.duration_seconds]))
}

deny contains msg if {
	applies
	some role in input.roles
	role.classified
	role.last_used_at != null
	in_window(role.last_used_at)
	not corroborated_use(role)
	msg := with_rule("privileged-session.use-unverified", sprintf("Role %s was used at %s without a matching session", [role.name, role.last_used_at]))
}

deny contains msg if {
	applies
	some problem in input.problems
	msg := with_rule("privileged-session.evidence-unverified", problem)
}

deny contains msg if {
	applies
	some role in input.roles
	some problem in role.problems
	msg := with_rule("privileged-session.evidence-unverified", sprintf("Role %s: %s", [role.name, problem]))
}

deny contains msg if {
	applies
	some scan in input.scans
	some problem in scan.problems
	msg := with_rule("privileged-session.evidence-unverified", sprintf("%s: %s", [scan.region, problem]))
}

deny contains msg if {
	applies
	some session in input.assumptions
	in_window(session.issued_at)
	some problem in session.problems
	msg := with_rule("privileged-session.evidence-unverified", sprintf("Session %s: %s", [session.id, problem]))
}
