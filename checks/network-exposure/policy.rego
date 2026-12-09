package checks.network_exposure

import rego.v1

applies if input.check == "network-exposure"

with_rule(id, text) := sprintf("%s [rule: %s]", [text, id])

deny contains msg if {
	applies
	some problem in input.problems
	msg := with_rule("exposure.evidence-unverified", problem)
}

deny contains msg if {
	applies
	some region in input.regions
	some problem in region.problems
	msg := with_rule("exposure.evidence-unverified", sprintf("%s: %s", [region.region, problem]))
}

registered(region, name) if {
	some item in region.expected
	item.name == name
}

deny contains msg if {
	applies
	some region in input.regions
	some api in region.apis
	count(api.stages) > 0
	not registered(region, api.name)
	msg := with_rule("exposure.unapproved-entry", sprintf("%s: %s has a deployed public stage", [region.region, api.name]))
}

apis_named(region, name) := [api | some api in region.apis; api.name == name]

deny contains msg if {
	applies
	some region in input.regions
	some item in region.expected
	is_array(region.apis)
	count(apis_named(region, item.name)) == 0
	msg := with_rule("exposure.missing-entry", sprintf("%s: no public REST API matches %s", [region.region, item.id]))
}

deny contains msg if {
	applies
	some region in input.regions
	some item in region.expected
	count(apis_named(region, item.name)) > 1
	msg := with_rule("exposure.evidence-unverified", sprintf("%s: more than one public REST API matches %s", [region.region, item.id]))
}

matching_entries contains [region, item, api] if {
	some region in input.regions
	some item in region.expected
	matches := apis_named(region, item.name)
	count(matches) == 1
	api := matches[0]
}

deny contains msg if {
	applies
	some [region, item, api] in matching_entries
	api.aliases_complete
	api.stages_complete
	count(api.stages) == 0
	msg := with_rule("exposure.missing-entry", sprintf("%s: %s has no deployed public stage", [region.region, item.id]))
}

deny contains msg if {
	applies
	some [region, item, api] in matching_entries
	api.default_endpoint
	not item.allow_default
	msg := with_rule("exposure.dns-drift", sprintf("%s: %s has an unapproved execute-api endpoint", [region.region, item.id]))
}

observed_hosts(api) := {host | some stage in api.stages; some host in stage.hostnames}

deny contains msg if {
	applies
	some [region, item, api] in matching_entries
	expected := {host | some host in item.hostnames}
	count(observed_hosts(api) - expected) > 0
	msg := with_rule("exposure.dns-drift", sprintf("%s: %s has an unapproved custom hostname", [region.region, item.id]))
}

deny contains msg if {
	applies
	some [region, item, api] in matching_entries
	api.aliases_complete
	api.stages_complete
	expected := {host | some host in item.hostnames}
	count(expected - observed_hosts(api)) > 0
	msg := with_rule("exposure.dns-drift", sprintf("%s: %s lacks an approved custom hostname mapping", [region.region, item.id]))
}

transport_ok(expected, observed) if expected == observed

transport_ok("tls", "mtls") := true

deny contains msg if {
	applies
	some [region, item, api] in matching_entries
	some stage in api.stages
	stage.transport != null
	not transport_ok(item.transport, stage.transport)
	msg := with_rule("exposure.protection-drift", sprintf("%s: %s/%s does not meet the approved transport protection", [region.region, item.id, stage.name]))
}

deny contains msg if {
	applies
	some [region, item, api] in matching_entries
	item.authentication == "aws-iam"
	some stage in api.stages
	stage.routes.other > 0
	msg := with_rule("exposure.protection-drift", sprintf("%s: %s/%s has %d deployed route(s) without mandatory IAM authentication", [region.region, item.id, stage.name, stage.routes.other]))
}

deny contains msg if {
	applies
	some [region, item, _] in matching_entries
	item.authentication != "aws-iam"
	msg := with_rule("exposure.evidence-unverified", sprintf("%s: %s declares an authentication mode outside the check's scope", [region.region, item.id]))
}

deny contains msg if {
	applies
	some [region, item, api] in matching_entries
	some stage in api.stages
	some control in item.required_controls
	stage.controls[control] == false
	msg := with_rule("exposure.protection-drift", sprintf("%s: %s/%s lacks required control %s", [region.region, item.id, stage.name, control]))
}

deny contains msg if {
	applies
	some [region, item, api] in matching_entries
	some stage in api.stages
	some control in item.required_controls
	object.get(stage.controls, control, null) == null
	msg := with_rule("exposure.evidence-unverified", sprintf("%s: required control %s could not be verified for %s/%s", [region.region, control, item.id, stage.name]))
}
