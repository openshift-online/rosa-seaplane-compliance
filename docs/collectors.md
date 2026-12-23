# Collectors

Collectors read one target and write normalized facts for its policy. The runner validates that evidence against CUE before invoking Rego. See [adding a check](adding-a-check.md) for the collector contract.

| Source | Reader | Evidence |
| --- | --- | --- |
| AWS IAM credentials | [iam.py](../collectors/aws/iam.py) | Credential reports and root password and key presence |
| AWS IAM policies and trust | [iam_policy.py](../collectors/aws/iam_policy.py) | Default policy versions, principal and group assignments, permissions boundaries and role trust |
| CloudWatch Logs access grants | [log_access.py](../collectors/aws/log_access.py) | IAM actions and resource matches for declared audit log groups and their streams, with exact reader approvals from the private register |
| CloudTrail management writes | [cloud_changes.py](../collectors/aws/cloud_changes.py) | Successful management writes by normalized actor, API source and action. Reads configured delivery logs or regional event history and retains collection caps. |
| CloudTrail session history | [sts_activity.py](../collectors/aws/sts_activity.py) | Successful sessions for the searched role inventory, with normalized callers and issued durations. Findings group sessions by role and caller. |
| AWS CodePipeline | [codepipeline.py](../collectors/aws/codepipeline.py) | Push filters, recent executions and applied revision receipts. GitHub supplies the changed files for each merge. |
| CloudWatch Logs Insights | [logs_insights.py](../collectors/aws/logs_insights.py), [eks_audit.py](../collectors/aws/eks_audit.py) | Audit coverage, grouped EKS activity and gateway log intervals |
| Request-completion audit trail | [api_audit.py](../collectors/api_audit.py), [loki.py](../collectors/loki.py) | Forwarding attempts from the declared gateway access log group and structured application completion events from the labelled Loki stream. Pair using the extended gateway ID. |
| AWS API Gateway | [gateway.py](../collectors/aws/gateway.py), [telemetry.py](../collectors/aws/telemetry.py) | Stage and log format configuration, deployed routes, resource policy and tenant header mappings |
| AWS public entry points | [dos.py](../collectors/aws/dos.py), [aws-public-entry-points](../checks/aws-public-entry-points/collect) | Public gateways, load balancers, custom domains, distributions, throttling, WAF and Shield settings |
| AWS VPC networking | [network.py](../collectors/aws/network.py), [aws-security-group-egress](../checks/aws-security-group-egress/collect) | Endpoint policy facts, outbound rules and managed prefix-list entries in enabled regions |
| AWS network zones | [zones.py](../collectors/aws/zones.py), [aws-network-zone-filter-rules](../checks/aws-network-zone-filter-rules/collect) | Tag-selected zone instances, their member subnets and the ordered ingress and egress rules of each associated network ACL, with the declared zones and flows from the private register |
| AWS federation and load balancer sign-in | [sign_in_paths.py](../collectors/aws/sign_in_paths.py) | Identity providers, issuer details and ordered public listener actions |
| AWS EKS | [eks.py](../collectors/aws/eks.py), [eks-cluster-configuration](../checks/eks-cluster-configuration/collect) | Cluster discovery, authentication mode, access policies and provider insights |
| AWS Security Hub CSPM | [security_hub.py](../collectors/aws/security_hub.py) | Standards readiness, control enablement, active findings and resource scope for the audit, data, identity, network, compute, detection, key and backup checks |
| Security Hub finding feeds | [aws-best-practices](../checks/aws-best-practices/collect), [aws-identity-baseline](../checks/aws-identity-baseline/collect) | Foundational best-practice failures and IAM Access Analyzer unused access |
| AWS Inspector | [aws-vulnerability-findings](../checks/aws-vulnerability-findings/collect) | Scanner readiness, active package findings, reported fixes and exploitation, EPSS and correlated EC2 internet paths |
| AWS EventBridge, CloudWatch and SNS | [alert_inventory.py](../collectors/aws/alert_inventory.py) | Finding event patterns, compatible enabled targets, alarm actions and transition times, and referenced topics' confirmed receivers |
| AWS running nodes and instance profiles | [node_inventory.py](../collectors/aws/node_inventory.py), [node-image-baseline](../checks/node-image-baseline/collect) | Node tags, AMI provenance, instance metadata options, launch times, role permission documents and the provisioning revision used to resolve AMI pins |
| AWS cloud resource residue | [leftovers.py](../collectors/aws/leftovers.py), [leftover-cloud-resources](../checks/leftover-cloud-resources/collect) | Volumes, public addresses, security groups, load balancer targets, DNS aliases and exact cluster resource tags. Provider DNS corroborates unmatched aliases when available. |
| AWS store retention | [data-store-retention](../checks/data-store-retention/collect) | DynamoDB point-in-time recovery, RDS restore points and backup windows, S3 versioning and lifecycle, and AWS Backup recovery points |
| AWS boundary inventory | [boundary.py](../collectors/aws/boundary.py), [boundary-scope-complete](../checks/boundary-scope-complete/collect) | Enabled regions, cluster and pipeline placements, and logical snapshot account names |
| AWS Secrets Manager | [secret_versions.py](../collectors/aws/secret_versions.py), [secret-rotation-records](../checks/secret-rotation-records/collect) | Primary secret inventory, rotation settings, and the current version identifier and creation time of externally rotated secrets |
| GitHub and Prow | [github.py](../collectors/github/github.py), [commits.py](../collectors/github/commits.py), [dependency_updates.py](../collectors/github/dependency_updates.py) | First-parent history, pull requests, approval and status evidence, branch rules and updater activity |
| GitHub deployment reviews | [deployment_reviews.py](../collectors/github/deployment_reviews.py), [image-build-validation](../checks/image-build-validation/collect) | Merge-time file and revision evidence, exact build and contract check runs, runbook changes and attributable independent reviews |
| Private registers | [registers.py](../collectors/github/registers.py) | Scoped active records and provenance pinned to one private revision |
| Versioned Helm workload manifests | [source_tree.py](../collectors/github/source_tree.py), [iac_configuration.py](../collectors/iac_configuration.py) | Declared chart inventory, rendered pod settings, RBAC rules and selected interface configuration |
| Prometheus through API Gateway | [prometheus.py](../collectors/prometheus.py), [sigv4.py](../collectors/aws/sigv4.py) | Application health and synchronization, historical rule evaluation, alert history and limiter enablement |
| Kubernetes metrics and probe samples | [kube_metrics.py](../collectors/kube_metrics.py), [network-path-probes](../checks/network-path-probes/collect) | Replica and disruption budget measurements, pod and container observations, management namespaces, and TCP results for declared network paths |
| Private registry identity | [registry_account.py](../collectors/aws/registry_account.py) | Account identity from a scoped registry metadata parameter or the configured private account configuration file |
| Published run history | [history.py](../tool/history.py), [findings-resolved-in-time](../checks/findings-resolved-in-time/collect) | Complete daily runs and first, last and closure observations for findings. An event closure requires complete evidence for the original UTC day. |

## Registers

Use `read_register()` or `read_registers()` with the environment and any account or region selectors. A batch pins its reads to one revision and returns active entries with provenance. A missing region or `global` covers every region in the scoped account. A named region covers only that region. Account-global IAM settings require an approval that covers the whole account.

For GitHub registers, an entry starts on the later of its authored date and the first appearance in the latest 100 file revisions. Definitions and exception subject patterns live in [the scoped schemas](../registers/schema/). Discovery establishes which resources are in scope. Registers supply reviewed expectations and expiring exceptions. Raise a collection error when a required register cannot be read.

`cloud-automation` entries identify an exact actor and list any sensitive actions approved for its scope. An entry with `status: proposed` stays in the evidence for review. Only `status: approved` can satisfy the policy.

The repository checks include the configured register repository and branch in their normal targets. Daily merge review walks the first-parent changes it can observe and reviews their pull requests and CI evidence.

## Shared collection helpers

[Aws.list()](../collectors/aws/client.py) uses the AWS CLI's combined pages and raises when the expected response key is missing. [envelope()](../collectors/runtime.py) adds the check ID, target, collection timestamp and event date.

Each Security Hub control check declares the verified provider ID, scope and measurement in `controls.yaml`. Both required standards must be ready before finding evaluation. A missing account assessment, warning or unavailable status leaves coverage incomplete. An empty resource scope can pass after a complete listing.

Logs Insights queries select their own fields. Use `aggregate=True` for a stats query. Verify the source's coverage even when the query succeeds, and distinguish a legitimate row cap from a failed read.

Use [the shared fakes](../tests/fakes.py) for offline AWS and GitHub collector tests. Keep service normalization tests with the collector that uses them.
