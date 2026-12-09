package checks.telemetry_ingest_restricted

import rego.v1

applies if input.check == "telemetry-ingest-restricted"

with_rule(id, text) := sprintf("%s [rule: %s]", [text, id])

route_label(stage, route) := sprintf("%s/%s", [stage.name, route.kind])

known_writer_scope(route) if route.writer_scope.mode == "broad"

known_writer_scope(route) if {
	route.writer_scope.mode == "bounded"
	route.approved != null
}

unapproved_writer(route) if route.writer_scope.mode == "broad"

unapproved_writer(route) if {
	route.writer_scope.mode == "bounded"
	route.approved != null
	expected := {writer.role | some writer in route.approved}
	some role in route.writer_scope.roles
	not role in expected
}

unbound_tenant(route) if route.tenant_mapping.mode == "unbound"

unbound_tenant(route) if {
	route.tenant_mapping.mode == "fixed"
	route.writer_scope.mode == "broad"
}

unbound_tenant(route) if {
	route.tenant_mapping.mode == "fixed"
	route.writer_scope.mode == "bounded"
	route.approved != null
	assigned := {writer.role | some writer in route.approved; writer.tenant == route.tenant_mapping.tenant}
	some role in route.writer_scope.roles
	not role in assigned
}

deny contains msg if {
	applies
	some problem in input.problems
	msg := with_rule("telemetry.evidence-unverified", problem)
}

deny contains msg if {
	applies
	some stage in input.stages
	some route in stage.routes
	not route.observed
	msg := with_rule("telemetry.evidence-unverified", sprintf("%s: the deployed write route was not found", [route_label(stage, route)]))
}

deny contains msg if {
	applies
	some stage in input.stages
	some route in stage.routes
	route.observed
	route.authenticated == null
	msg := with_rule("telemetry.evidence-unverified", sprintf("%s: request authentication is unverified", [route_label(stage, route)]))
}

deny contains msg if {
	applies
	some stage in input.stages
	some route in stage.routes
	route.observed
	not known_writer_scope(route)
	msg := with_rule("telemetry.evidence-unverified", sprintf("%s: the deployed writer boundary or its approved roles are unverified", [route_label(stage, route)]))
}

deny contains msg if {
	applies
	some stage in input.stages
	some route in stage.routes
	route.observed
	route.tenant_mapping.mode == "unverified"
	msg := with_rule("telemetry.evidence-unverified", sprintf("%s: the tenant mapping is unverified", [route_label(stage, route)]))
}

deny contains msg if {
	applies
	some stage in input.stages
	some route in stage.routes
	route.authenticated == false
	msg := with_rule("telemetry.authentication-unrequired", route_label(stage, route))
}

deny contains msg if {
	applies
	some stage in input.stages
	some route in stage.routes
	unapproved_writer(route)
	msg := with_rule("telemetry.writer-scope-broad", route_label(stage, route))
}

deny contains msg if {
	applies
	some stage in input.stages
	some route in stage.routes
	unbound_tenant(route)
	msg := with_rule("telemetry.tenant-unbound", route_label(stage, route))
}
