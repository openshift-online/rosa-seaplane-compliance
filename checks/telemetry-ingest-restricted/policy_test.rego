package checks.telemetry_ingest_restricted

import rego.v1

route := {"kind": "metrics", "observed": true, "authenticated": true,
	"writer_scope": {"mode": "bounded", "roles": ["example-writer"]},
	"tenant_mapping": {"mode": "fixed", "tenant": "example-tenant"},
	"approved": [{"role": "example-writer", "tenant": "example-tenant"}]}

evaluate(write_route) := result if {
	result := deny with input as {"check": "telemetry-ingest-restricted", "problems": [],
		"stages": [{"name": "example-stage", "routes": [write_route]}]}
}

test_matching_approved_role_and_tenant if count(evaluate(route)) == 0

test_wrong_tenant_is_a_violation if {
	changed := object.union(route, {"tenant_mapping": {"mode": "fixed", "tenant": "other-tenant"}})
	some finding in evaluate(changed)
	endswith(finding, "[rule: telemetry.tenant-unbound]")
}

test_broad_access_and_client_tenant_are_independent if {
	changed := object.union(route, {"writer_scope": {"mode": "broad", "roles": []},
		"tenant_mapping": {"mode": "unbound", "tenant": null}, "approved": null})
	count(evaluate(changed)) == 2
	some finding in evaluate(changed)
	endswith(finding, "[rule: telemetry.writer-scope-broad]")
}

test_unreadable_policy_preserves_confirmed_violation if {
	changed := object.union(route, {"writer_scope": {"mode": "unverified", "roles": []},
		"tenant_mapping": {"mode": "unbound", "tenant": null}})
	messages := evaluate(changed)
	count(messages) == 2
	some gap in messages
	endswith(gap, "[rule: telemetry.evidence-unverified]")
	some finding in messages
	endswith(finding, "[rule: telemetry.tenant-unbound]")
}
