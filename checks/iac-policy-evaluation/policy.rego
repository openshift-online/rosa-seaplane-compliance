package checks.iac_policy_evaluation

import rego.v1

applies if input.check == "iac-policy-evaluation"

with_rule(rule, message) := sprintf("%s [rule: %s]", [message, rule])

excepted(rule, subject) if {
	some exception in input.exceptions
	exception.rule == rule
	exception.subject == subject
}

provider_unlocked(provider) if not provider.version_pinned
provider_unlocked(provider) if not provider.hashes_verified

deny contains with_rule("iac.provider-lock", sprintf("%s lacks a locked version or package checksum", [subject])) if {
	applies
	input.applicable
	some provider in input.providers
	provider_unlocked(provider)
	subject := sprintf("%s / %s", [provider.root, provider.provider])
	not excepted("iac.provider-lock", subject)
}

elevated(container) if container.privileged
elevated(container) if container.can_escalate
elevated(container) if container.runs_as_root

deny contains with_rule("iac.workload-privilege", sprintf("%s has privileged mode, privilege escalation, or an explicit root user", [subject])) if {
	applies
	input.applicable
	some pod in input.workloads
	some container in pod.containers
	elevated(container)
	subject := sprintf("%s / %s", [pod.subject, container.name])
	not excepted("iac.workload-privilege", subject)
}

deny contains with_rule("iac.host-access", sprintf("%s has declared host access", [pod.subject])) if {
	applies
	input.applicable
	some pod in input.workloads
	some enabled in [pod.host_network, pod.host_pid, pod.host_ipc, pod.host_path, pod.host_ports]
	enabled
	not excepted("iac.host-access", pod.subject)
}

deny contains with_rule("iac.wildcard-permission", sprintf("%s grants wildcard permissions", [role.subject])) if {
	applies
	input.applicable
	some role in input.roles
	role.wildcard
	not excepted("iac.wildcard-permission", role.subject)
}

deny contains with_rule("iac.service-transport", sprintf("%s declares a plaintext in-cluster connection", [connection.subject])) if {
	applies
	input.applicable
	some connection in input.transports
	connection.plaintext_service
	not excepted("iac.service-transport", connection.subject)
}

deny contains with_rule("iac.database-transport", sprintf("%s declares a database connection without verify-full", [connection.subject])) if {
	applies
	input.applicable
	some connection in input.transports
	some mode in connection.database_tls_modes
	mode != "verify-full"
	not excepted("iac.database-transport", connection.subject)
}

deny contains with_rule("iac.pre-merge-gate", sprintf("Validation context %s is not a required merge gate", [context])) if {
	applies
	input.applicable
	input.gate.configuration_read
	some context in input.gate.expected
	not context in input.gate.required
	not excepted("iac.pre-merge-gate", context)
}

deny contains with_rule("iac.pre-merge-result", sprintf("Change #%v has no successful pre-merge result for %s", [change.change, context.name])) if {
	applies
	input.applicable
	some change in input.gate.changes
	some context in change.contexts
	not context.successful
	subject := sprintf("%v / %s", [change.change, context.name])
	not excepted("iac.pre-merge-result", subject)
}

deny contains with_rule("iac.evidence-unverified", problem) if {
	applies
	some problem in input.problems
}

deny contains with_rule("iac.evidence-unverified", "The required pre-merge validation configuration is unreadable") if {
	applies
	input.applicable
	not input.gate.configuration_read
	count(input.problems) == 0
}
