check: "iac-policy-evaluation"
target: string & !=""
collected_at: #time

#time: string & =~"^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$"
#revision: string & =~"^[0-9a-f]{40}$"

source: {branch: string & !="", revision: #revision}
environment: string & !=""
applicable: bool
merge_window: {start: #time, end: #time}
source_files: int & >=0
terraform_files: int & >=0
renders: [...string]
chart_sources: [...{repository: string & !="", revision: #revision, path: string & !="", scope: string & !=""}]
providers: [...{root: string & !="", provider: string & !="", version_pinned: bool, hashes_verified: bool}]
workloads: [...{
    subject: string & !=""
    containers: [...{name: string & !="", privileged: bool, can_escalate: bool, runs_as_root: bool}]
    host_network: bool
    host_pid: bool
    host_ipc: bool
    host_path: bool
    host_ports: bool
}]
roles: [...{subject: string & !="", wildcard: bool}]
transports: [...{subject: string & !="", plaintext_service: bool, database_tls_modes: [...string]}]
gate: {
    configuration_read: bool
    required: [...string]
    expected: [...string]
    changes: [...{
        change: int & >0
        revision: #revision
        merged_at: #time
        contexts: [...{name: string & !="", successful: bool}]
    }]
}
exceptions: [...{id: string & !="", rule: string & !="", subject: string & !=""}]
exception_source: {
    repository: string & !=""
    path: string & !=""
    branch: string & !=""
    revision: #revision
    blob: #revision
} | null
problems: [...string]
