package checks.compute_hardening

import rego.v1

applies if input.check == "compute-hardening"

with_rule(id, text) := sprintf("%s [rule: %s]", [text, id])

deny contains msg if {
	applies
	count(object.get(input, "regions", [])) == 0
	msg := with_rule("compute.inventory-incomplete", "no regional compute inventory was collected")
}

deny contains msg if {
	applies
	some region in input.regions
	some problem in region.problems
	msg := with_rule("compute.inventory-incomplete", sprintf("%s: %s", [region.region, problem]))
}

deny contains msg if {
	applies
	some region in input.regions
	some instance in region.instances
	instance.metadata_tokens_required == false
	msg := with_rule("compute.instance-metadata-tokens-optional", sprintf("%s: %s allows metadata requests without a token", [region.region, instance.id]))
}

deny contains msg if {
	applies
	some region in input.regions
	some template in region.launch_templates
	template.metadata_tokens_required == false
	msg := with_rule("compute.launch-metadata-tokens-optional", sprintf("%s: %s version %d allows metadata requests without a token", [region.region, template.id, template.version]))
}

deny contains msg if {
	applies
	some region in input.regions
	some definition in region.task_definitions
	some namespace in definition.host_namespaces
	msg := with_rule("compute.host-namespace", sprintf("%s: %s requests the host %s namespace", [region.region, definition.revision, namespace]))
}

deny contains msg if {
	applies
	some region in input.regions
	some definition in region.task_definitions
	some container in definition.containers
	container.privileged == true
	msg := with_rule("compute.privileged-container", sprintf("%s: %s container %s is privileged", [region.region, definition.revision, container.name]))
}

deny contains msg if {
	applies
	some region in input.regions
	some definition in region.task_definitions
	some container in definition.containers
	container.read_only_root == false
	msg := with_rule("compute.writable-container-root", sprintf("%s: %s container %s has a writable root filesystem", [region.region, definition.revision, container.name]))
}
