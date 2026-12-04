# KSI check plan

**Status:** proposal, version 2, 2026-12-03. **Scope:** the 35 in-phase KSIs for FedRAMP 20x Class C: the 32 without
checks (23 automatable, 9 hybrid) and the 3 whose checks exist (`KSI-CMT-VTD`, `KSI-CMT-LMC`, `KSI-IAM-SNU`). The 11
human-process KSIs are out of scope. Every check is described in the [check catalogue](ksi-check-catalogue.md).
This replaces the unverified data-source guesses in [ksi-backlog.md](ksi-backlog.md).

**How it was made:** static analysis of the platform repositories (Terraform, Argo CD, Helm, CI, docs) with no access
to the AWS accounts, clusters or GitHub settings. Version 1 picked the cheapest two checks per KSI. A strict
independent review then judged it inadequate or only conditional for every KSI, so version 2 was rebuilt quality
first: simplicity only decides between options that already meet the bar below.

## Summary

- **35 KSIs: 29 adequate, 6 conditional** on decisions still open (`SVC-VCM`, `IAM-APM`, `IAM-SUS`, `MLA-ALA`,
  `MLA-OSM`, `SVC-RUD`). Version 1 had 0 adequate (18 inadequate, 17 conditional).
- **88 checks:** the 48 kept from version 1 (the 7 existing ones included), all strengthened, and 40 new. Two
  version 1 checks were dropped as forgeable or self-attested. Each KSI has 4 to 10 checks.
- **Build order:** 61 checks on sources the runner reads
  today (wave 1), 10 after access grants (wave 2) and 17 after new components (wave 3).
- **Expect red first.** Most checks fail against today's code; they measure real gaps. The fixes are planned in a
  private remediation backlog.
- **In-cluster layer without Red Hat ACS.** A read-only Kubernetes snapshot collector inside each VPC, built-in Pod
  Security Admission and ValidatingAdmissionPolicy, GuardDuty EKS audit-log monitoring, Inspector for nodes and ECR,
  and an image signature and SBOM verifier in the runner. No KSI needs ACS (see [rhacs-evaluation.md](rhacs-evaluation.md)).

## Quality bar

A KSI is adequate when its checks, together:

1. **Cover the whole statement:** every clause of the Class C statement is evidenced by some check.
2. **Cover the whole scope:** every in-boundary account, region, cluster (regional, management and hosted control
   planes), repository and pipeline. Class C asks for "accuracy and completeness".
3. **Have integrity:** no forgeable source, no silent empty result, no vacuous pass.
4. **Are independent:** at least two methods that would fail independently (different sources, or state and event).
5. **Cover every layer that applies:** AWS, Kubernetes, application and SDLC.
6. **Would satisfy a strict assessor**, judged against the KSI's related controls.
7. Only then, **are the simplest** of the options that meet 1 to 6.

### Rules every check follows

The plan assumes the runner and evidence collection themselves meet compliance requirements (scheduling, identity,
storage and history are out of scope).

1. No observation, no pass: record how many items were judged; zero items is not_applicable only when an independent inventory read proves zero resources, never counts as pass, and is shown separately in the SDR.
2. Prove positive coverage: every declared target, region, cluster, namespace and app appears, and windowed sources cover the whole window. Partial responses, warnings, truncation, throttling, page caps or a non-Complete query make the result incomplete. Every event check carries a positive control (heartbeat, canary or known-actor event) per account, region or cluster.
3. Absence of a required control or artifact (no trail, recorder, register, or a stale review) is a violation; incomplete means only 'could not read'.
4. Authoritative sources first: read AWS facts from AWS APIs, not from the metrics store. Until ingest is restricted to declared writers and tenant-bound, a metrics- or Loki-only check is corroboration and never one of a KSI's two methods.
5. Self-asserted data never proves a fact alone (tags, session names, Kubernetes usernames, comment text, labels, typed approved-by fields). Bind to immutable identifiers (principalId, role ARN, user.extra.arn, event IDs, PR review records) and check edit history.
6. Event checks cover the full UTC day; state checks are credited only to the day collected and never backfilled; the daily result is the worst of that day's runs; every run is published.
7. Registers (exceptions, allowlists, inventories, data-store register, deadlines, bot lists) are read from the default branch of a non-public repo at a recorded SHA. Approval comes from PR review data by a non-author in a named group; every entry expires; results show 'pass with N exceptions'.
8. Reconcile scope every run: discover accounts, regions, clusters (HCPs included), pipelines and repos; undeclared targets fail; checks apply only to the targets they name (per-check selectors and a not_applicable result).
9. Pin and verify tool semantics: validate Prowler IDs against the pinned install, use a repo-tracked --config-file, keep a code reading and a real-run fixture per ID, and add a direct AWS read where Prowler does not test the fact. Check PromQL metric names, labels and rule health before judging; send partial_response=false.
10. Protect the evidence sources: an event that weakens logging, metrics or evidence configuration (StopLogging, DeleteTrail, PutEventSelectors, log-group deletion or retention cuts, EKS audit logging off, edits to the read-only role, gateway policy changes) fails the day for every dependent check.
11. Pair every state check with an event check over the same resources, so a fix-before-run-and-revert shows up.
12. Static analysis of git counts as intent and at most once among a KSI's methods.
13. Any new in-boundary component, reader or scanner must be usable under FIPS (FIPS-validated crypto, FIPS endpoints); undocumented FIPS status blocks adoption.
14. The in-cluster reader never reads Secrets; secret facts come from the audit log or metadata sources.
15. Human review and request records use a non-public tracker with a machine-checked template; the closer is a human in a named reviewer team, stateReason is completed, the body is not edited after close.

## Coverage by KSI

"Conditions" are what must hold for the version 2 verdict, beyond the rules above.

| KSI | Name | v1 → v2 | Checks (ranked) | Conditions |
|---|---|---|---|---|
| CNA-MAT | Minimizing Attack Surface | conditional → **adequate** | `network-exposure`, `cluster-rbac-privileges`, `workload-privileges`, `namespace-network-isolation`, `vpc-traffic-rules`, `node-image-baseline`, `cluster-access-entries`, `cluster-audit-security-events`, `protection-weakening-changes`, `security-findings-triaged` | In-VPC read-only Kubernetes snapshot collector covers RC, every MC and HCP namespaces; Logs Insights grant on EKS audit log groups; GuardDuty with EKS audit-log monitoring; Exposure register in a non-public repo, non-author approved, entries expire; Every enabled region and in-boundary account scanned, or a region-deny SCP proven |
| CNA-RNT | Restricting Network Traffic | conditional → **adequate** | `vpc-traffic-rules`, `network-exposure`, `protection-weakening-changes`, `network-flow-review`, `namespace-network-isolation`, `security-findings-triaged`, `dos-protection-settings` | Egress pass bar decided (proxy, firewall or zero-egress); VPC flow logs in RC and MC VPCs plus Logs Insights grant; GuardDuty enabled in every enabled region; Kubernetes snapshot collector |
| CNA-ULN | Using Logical Networking | inadequate → **adequate** | `vpc-traffic-rules`, `namespace-network-isolation`, `network-flow-review`, `cluster-audit-security-events`, `network-exposure` | CNI enforcement read directly (eks:DescribeAddon enableNetworkPolicy), not through Prowler; VPC flow logs plus Logs Insights grant; Snapshot collector covers HCP namespaces on every MC |
| CNA-DFP | Defining Functionality and Privileges | inadequate → **adequate** | `workload-privileges`, `cluster-rbac-privileges`, `cluster-access-entries`, `node-image-baseline`, `compute-hardening`, `cluster-audit-security-events`, `iac-policy-evaluation`, `iam-admin-policies` | Kubernetes snapshot collector; PSA labels and ValidatingAdmissionPolicies deployed through Argo CD; Privileged exceptions (HCP namespaces, installers) reviewed and expiring; Logs Insights grant on EKS audit logs |
| SVC-VCM | Validating Communications | inadequate → **conditional** | `service-link-protection`, `gateway-request-authentication`, `telemetry-ingest-restricted`, `namespace-network-isolation`, `network-flow-review`, `certificate-renewal`, `iac-policy-evaluation`, `data-protection-settings` | Decision on in-cluster service-to-service hops: FIPS-validated TLS or mTLS everywhere, or written expiring exemptions; Flow register maintained and reconciled by network-flow-review; Logs Insights grant on API Gateway access logs; Ingest restricted to declared MC writer roles |
| CNA-EIS | Enforcing Intended State | inadequate → **adequate** | `security-services-enabled`, `iac-drift-reconcile`, `cluster-objects-managed`, `workload-privileges`, `cluster-audit-security-events`, `node-image-baseline`, `running-image-scan-coverage`, `apps-healthy` | AWS Config, GuardDuty and Inspector deployed with full coverage; Scheduled drift run re-applies or auto-reverts; PSA and ValidatingAdmissionPolicies deployed; Kubernetes snapshot collector |
| CNA-IBP | Implementing Best Practices | conditional → **adequate** | `provider-baseline-aws`, `eks-provider-insights`, `cluster-audit-security-events`, `workload-privileges`, `component-support-status`, `data-protection-settings` | PSA audit level restricted on every namespace; Exception register approved by a non-author and expiring; DNS-shard and ECR accounts scanned |
| CNA-RVP | Reviewing Protections | inadequate → **adequate** | `dos-protection-settings`, `gateway-request-authentication`, `protection-effectiveness-probe`, `security-findings-triaged`, `periodic-reviews-recorded`, `rate-limit-enforcement` | Enrolled test identity for the probe in each environment; Logs Insights grant; CloudWatch GetMetricData verified in the role; GuardDuty enabled; Review record cites the period's results |
| SVC-ACM | Automating Configuration Management | inadequate → **adequate** | `iac-drift-reconcile`, `cloud-inventory-reconcile`, `cluster-objects-managed`, `cluster-direct-writes`, `manual-cloud-changes`, `cluster-access-entries`, `node-image-baseline`, `apps-healthy` | Drift run covers every Terraform root (platform, central bootstrap, rosa-seaplane-internal) and the pipeline definitions; Pipeline exports the IaC-managed resource list; Logs Insights grant in wave 1; Kubernetes snapshot collector |
| SVC-EIS | Evaluating and Improving Security | conditional → **adequate** | `findings-resolved-in-time`, `security-findings-triaged`, `dependency-vulnerability-alerts`, `running-image-scan-coverage`, `node-os-vulnerabilities`, `dependency-updates`, `provider-baseline-aws`, `periodic-reviews-recorded` | Remediation deadlines per severity decided; GuardDuty and Inspector findings feeds |
| MLA-EVC | Evaluating Configurations | conditional → **adequate** | `iac-policy-evaluation`, `provider-baseline-aws`, `merges-approved`, `merge-gate-enforced`, `ci-periodic-jobs`, `cluster-audit-security-events` | IaC scan required pre-merge in every IaC repo, with required checks bound to the CI app; rosa-seaplane-internal applied from a pipeline, or each laptop apply flagged; Prow job results reachable |
| CMT-RMV | Redeploying vs Modifying | conditional → **adequate** | `manual-cloud-changes`, `cluster-direct-writes`, `node-image-baseline`, `cluster-objects-managed`, `iac-drift-reconcile`, `changes-deployed` | Logs Insights grant in wave 1; Both event checks show positive controls; 'Where reasonable' exceptions (HCP changes through the API and DynamoDB) recorded |
| IAM-AAM | Automating Account Management | conditional → **adequate** | `iam-principals-managed`, `manual-cloud-changes`, `cluster-objects-managed`, `cluster-direct-writes`, `human-access-roster`, `boundary-scope-complete` | Pipeline exports the IaC-managed IAM list; app-interface role-membership export; Kubernetes snapshot collector; All in-boundary accounts reachable (HCP account included) |
| IAM-APM | Adopting Passwordless Methods | inadequate → **conditional** | `authn-context-enforced`, `sign-in-paths-restricted`, `no-long-term-keys`, `long-term-key-use`, `platform-ui-authentication`, `github-org-authentication` | IdP releases an authentication-method attribute usable in trust policies and recorded in CloudTrail; otherwise the core clause is attestation only; Argo CD and log UIs authenticate every user through the IdP; GitHub token with org settings read |
| IAM-ELP | Ensuring Least Privilege | conditional → **adequate** | `iam-admin-policies`, `unused-role-permissions`, `cluster-rbac-privileges`, `resource-policy-exposure`, `cluster-access-entries`, `log-access-principals`, `platform-api-grants`, `periodic-reviews-recorded` | Kubernetes snapshot collector; IAM Access Analyzer (account zone of trust), or a parser that marks unsupported constructs incomplete; Read grant on the authz tables; Allowlist review commits in a non-public repo |
| IAM-JIT | Authorizing Just-in-Time | inadequate → **adequate** | `privileged-role-assumptions`, `privileged-role-trust`, `cluster-rbac-privileges`, `operator-access-approvals`, `cluster-access-entries`, `periodic-reviews-recorded` | Target human privileged-access model decided (sets the pass bar); Dedicated runner identity, excluded by role ARN; Read grant on ZOA tables; Kubernetes snapshot collector |
| IAM-SNU | Securing Non-User Authentication | conditional → **adequate** | `no-long-term-keys`, `long-term-key-use`, `cluster-access-entries`, `node-image-baseline`, `cluster-audit-security-events`, `secret-and-key-rotation` | HCP account reachable or excluded with a reason; Machine-credential register covers non-AWS secrets; Logs Insights grant on EKS audit logs |
| IAM-SUS | Responding to Suspicious Activity | inadequate → **conditional** | `suspicious-activity-response`, `security-services-enabled`, `privileged-alert-followup`, `security-findings-triaged` | GuardDuty in every enabled region with EKS audit-log monitoring; Containment automation per privileged class, including IdP session revocation for humans; Scheduled drills per class; Alerts reach subscribed receivers (PagerDuty enabled) |
| MLA-ALA | Authorizing Log Access | inadequate → **conditional** | `log-access-principals`, `log-query-attribution`, `privileged-role-assumptions`, `sign-in-paths-restricted`, `platform-ui-authentication`, `gateway-request-authentication`, `periodic-reviews-recorded` | Sensitivity classes in the log inventory and tags on every store; A JIT audit-log reader role exists; Per-user identity in log UIs; Decision whether Loki holds audit-class data (it has no per-user authorization); Confirm which log read APIs CloudTrail records |
| MLA-LET | Logging Event Types | conditional → **adequate** | `resource-logging-enabled`, `log-delivery-current`, `hosted-cluster-audit`, `automated-log-review-coverage`, `protection-weakening-changes` | Inventory names event types, monitor and review topic, in a non-public repo; HCP kube-apiserver audit delivered to a platform-only store; Trails in every in-boundary account |
| MLA-OSM | Operating SIEM Capability | inadequate → **conditional** | `central-log-delivery`, `audit-log-protection`, `trail-digest-validation`, `log-delivery-current`, `telemetry-ingest-restricted`, `automated-log-review-coverage`, `protection-weakening-changes`, `periodic-reviews-recorded` | SIEM or central store chosen and deployed in the log account with Object Lock; Runner reach to the log account and a payer read of SCPs; Loki included with restricted ingest, or excluded explicitly |
| MLA-RVL | Reviewing Logs | inadequate → **adequate** | `automated-log-review-coverage`, `security-findings-triaged`, `periodic-reviews-recorded`, `cluster-direct-writes`, `gateway-request-authentication`, `manual-cloud-changes`, `change-logging` | GuardDuty delegated admin; Alerts routed to subscribed receivers; Per-user log access so reviewer queries are attributable; Scheduled runner opens tracked findings for each violation |
| CMT-LMC | Logging Changes | conditional → **adequate** | `change-logging`, `manual-cloud-changes`, `cluster-direct-writes`, `changes-deployed`, `hosted-cluster-audit`, `log-delivery-current`, `central-log-delivery` | Trails in central and MC accounts; DynamoDB data events on the control tables; HCP audit delivered; DNS-shard account reachable |
| SVC-SIN | Securing Information | conditional → **adequate** | `data-protection-settings`, `resource-policy-exposure`, `hosted-cluster-encryption`, `protection-weakening-changes`, `service-link-protection`, `audit-log-protection` | FIPS-approved TLS policy list decided; HostedCluster spec read from the snapshot; DR account reachable once backups land |
| SVC-ASM | Automating Secret Management | conditional → **adequate** | `secret-and-key-rotation`, `rotation-events-observed`, `certificate-renewal`, `cluster-direct-writes`, `repo-secret-scanning`, `resource-policy-exposure` | Secrets register with a maximum age per class; LookupEvents returns rotation events (verify); Secret scanning enabled and readable; Logs Insights grant |
| SVC-PRR | Preventing Residual Risk | conditional → **adequate** | `leftover-cloud-resources`, `hosted-cluster-teardown-complete`, `post-change-procedure-review`, `merges-approved` | DNS-shard account reachable; Platform API read for the live cluster set |
| SVC-RUD | Removing Unwanted Data | inadequate → **conditional** | `removal-request-completion`, `data-removal-requests`, `data-store-retention`, `hosted-cluster-teardown-complete` | Removal intake, SLA and backup-removal bound decided per customer agreement; Canary removal through the real channel each period; Logs Insights grant and Platform API read; DR account reachable |
| CNA-OFA | Optimizing for Availability | inadequate → **adequate** | `recovery-time-observed`, `workload-redundancy`, `resilience-settings`, `ci-periodic-jobs` | RTO per service in the register; CloudWatch GetMetricData grant verified; HostedCluster availability read from the snapshot; Prow job results reachable |
| RPL-ABO | Aligning Backups with Objectives | conditional → **adequate** | `data-store-retention`, `backup-jobs-observed`, `resilience-settings`, `periodic-reviews-recorded`, `protection-weakening-changes` | Data-store register exists and is approved; AWS Backup with vault lock and a DR-account copy; HCP etcd backup job; DR account reachable |
| RPL-TRC | Testing Recovery Capabilities | inadequate → **adequate** | `restore-drill-results`, `restore-events-observed`, `ci-periodic-jobs`, `recovery-time-observed`, `periodic-reviews-recorded` | AWS Backup restore testing and an HCP etcd restore drill; RTO/RPO register; Exercise records link run IDs |
| SCR-MON | Monitoring Supply Chain Risk | inadequate → **adequate** | `running-image-scan-coverage`, `dependency-vulnerability-alerts`, `node-os-vulnerabilities`, `running-images`, `dependency-updates` | Quay pull credential and cross-org ECR read; Dependabot alerts enabled on every repo and readable; Inspector supports the bootc AMI, or a build-time scan is used; A monitor chosen for Terraform providers and Helm charts; Image inventory from the snapshot, or ingest restricted |
| SCR-MIT | Mitigating Supply Chain Risk | conditional → **adequate** | `running-image-provenance`, `dependency-vulnerability-alerts`, `running-images`, `periodic-reviews-recorded`, `component-support-status`, `merges-approved` | Signing keys and Enterprise Contract policy defined; Supply-chain review topic in the review convention; Exception register |
| SVC-VRI | Validating Resource Integrity | inadequate → **adequate** | `running-image-provenance`, `trail-digest-validation`, `node-image-baseline`, `iac-policy-evaluation` | Trails in every account (a missing trail fails); Verifier keys for Konflux, Red Hat and upstream images; Verifier built FIPS-capable if the runner is in the boundary; Residual: Argo CD and pipeline commit-signature verification; signed commits count only as supporting evidence |
| PIY-GIV | Generating Inventories | inadequate → **adequate** | `cloud-inventory-reconcile`, `boundary-scope-complete`, `running-images`, `cluster-objects-managed`, `running-image-provenance`, `iam-principals-managed` | AWS Config aggregator; Org account list through a delegated read; Kubernetes snapshot collector; Platform API read |
| CMT-VTD | Validating Throughout Deployment | conditional → **adequate** | `merges-approved`, `merge-gate-enforced`, `ci-periodic-jobs`, `changes-deployed`, `image-build-validation` | Compliance repo protected; required checks bound to CI apps; admins enforced; Post-deploy validation step in RC and MC pipelines; Prow job results reachable |

## Build order

1. **Wave 1 (61 checks):** sources the runner reads today, plus the Logs Insights read grant (cheap, and the main
   unforgeable event source for EKS audit and API Gateway logs). Extend the 7 existing checks first.
2. **Wave 2 (10 checks):** access grants (GitHub security APIs, Platform API, ZOA and authz tables, Prow results,
   registry reads).
3. **Wave 3 (17 checks):** new components: the in-VPC Kubernetes snapshot collector, GuardDuty, Inspector,
   Config, VPC flow logs, trails into a log-archive account, AWS Backup with restore testing, the drift run,
   containment automation and drills, the image supply-chain verifier, synthetic probes and canaries.

The [catalogue](ksi-check-catalogue.md) lists every check under its wave.

## Components and access grants

Ranked by recommendation, then by assurance gained.

| Component or grant | KSIs | Effort | Assurance gain | Recommendation | Why |
|---|---|---|---|---|---|
| Org-level read for evidence: SCPs and the organization account list, from the payer or a delegated admin | 2 | M | high | do | Needed to prove tamper-protection SCPs and boundary completeness; neither is readable from member accounts. |
| Telemetry ingest restriction: RHOBS receive and push limited to declared MC writer roles, tenant bound to caller identity | 8 | M | high | do | Until this lands, every metrics- and Loki-backed check counts only as corroboration. |
| Logs Insights read grant (EKS audit, API Gateway access logs, CloudTrail log group, flow logs), moved to wave 1 | 12 | S | high | do | Cheapest unforgeable in-cluster and API event source; EKS writes the audit log. |
| In-VPC read-only Kubernetes snapshot collector (ClusterRole without Secrets, EKS access entry per RC and MC, FIPS-validated client, runner-only S3 drop) | 15 | M | high | do | The only exact, unforgeable source for RBAC, pod privileges, NetworkPolicies and HostedClusters; endpoints are private, so it must run in each VPC (ZOA Lambda pattern). |
| GuardDuty, org-delegated, every enabled region, with agentless EKS audit-log monitoring | 7 | M | high | do | AWS-generated detection and automated log review; managed service with FIPS endpoints. May already be org-wide (verify). |
| Trails in central and MC (or an org trail) to a log-archive bucket with Object Lock in the log account, plus SCPs denying logging tampering | 6 | M | high | do | Only RC has a trail; standing admin can delete in-account logs. |
| Image supply-chain verifier in the runner (cosign, Enterprise Contract, SBOM vulnerability match; FIPS build) with a quay pull credential and cross-org ECR read | 5 | M | high | do | The only cryptographic software-integrity method and uniform scanning across registries, with no in-cluster component. |
| Scheduled Terraform drift run: every root incl. rosa-seaplane-internal and bootstrap, plan exported before apply, re-apply or auto-revert, IaC-managed resource list exported, pipeline definitions compared with the rendered spec | 6 | M | high | do | The only AWS-layer drift and enforcement evidence. |
| Containment automation and per-class drills (EventBridge on findings, session revocation, key deactivation, access-entry removal, ZOA termination, IdP session revoke) | 2 | M | high | do | Nothing disables or secures a privileged principal today. |
| AWS Backup with vault lock, DR-account copy and restore testing, plus an HCP etcd backup job and restore drill | 4 | L | high | do | No restore test and no etcd backup exist; managed service with FIPS endpoints. |
| Registers and review records in a non-public repo, read from main with PR-review approval (exceptions, exposure, flow, data-store, log-source, machine-credential, vendor lifecycle) | 1 | S | high | do | Self-typed approvals and public registers undermine every exception-based pass. |
| Built-in Pod Security Admission labels and ValidatingAdmissionPolicies applied through Argo CD (no Kyverno) | 7 | S | medium | do | Native to EKS 1.34, so no new component or FIPS question; makes the definition preventive with results in the audit log. |
| VPC flow logs for RC and MC VPCs | 5 | M | medium | do | Observed-flow evidence; VPC CNI gives pods VPC IPs. |
| Inspector v2 (EC2 through SSM, ECR enhanced, Lambda) | 4 | M | medium | do | Covers node OS packages; managed, no new agent. Verify rhel-bootc support. |
| AWS Config recorder and aggregator | 3 | M | medium | do | Authoritative cloud inventory to reconcile against direct reads. |
| HCP kube-apiserver audit to a platform-only store (audit webhook or forwarder to CloudWatch) | 4 | M | medium | do | Gives hosted control-plane audit a platform-only store. |
| GitHub grants and settings: Dependabot alerts, dependency-graph SBOM, secret-scanning alerts, org settings read; enable Dependabot and secret scanning on every repo | 5 | S | medium | do | Dependabot is disabled on rosa-seaplane-internal and several SBOMs are empty. |
| Read grants: Platform API (live cluster list), ZOA session and audit tables, authz grant tables | 6 | S | medium | do | Authoritative application-layer facts instead of metrics. |
| IAM Access Analyzer, external access with the account as zone of trust | 4 | S | medium | do | Free, managed policy reasoning that flags org-wide grants; replaces a custom parser. |
| Runner egress to Prow job results | 4 | S | medium | do | ci-periodic-jobs is now in three minimum sets. |
| app-interface role-membership export | 1 | M | medium | do | Human account lifecycle is managed outside these repos. |
| Synthetic test identities and canaries (protection probe, removal canary tenant) | 3 | M | medium | do | Prove protections and removal channels work, so passes are not vacuous. |
| IdP authentication-method attribute (SAML session tag or OIDC acr) required by role trust policies | 1 | M | high | decision-needed | The only automated route to phishing-resistant MFA evidence; depends on what the SSO owners can release. |
| Service mesh or per-service TLS/mTLS for in-cluster hops | 2 | L | medium | decision-needed | Only way to authenticate pod-to-pod traffic; a mesh is a new privileged data-path component with FIPS builds documented for OpenShift, not EKS. |
| GuardDuty Runtime Monitoring agent | 3 | M | low | decision-needed | Privileged DaemonSet on every node, HCP slots included, with undocumented FIPS status; audit-log monitoring already meets the KSIs. |
| Network Access Analyzer scopes run by a scheduled platform job | 3 | M | low | optional | Adds computed-path assurance; not needed for adequate, and Start* is a write action the read-only runner should not hold. |
| Security Hub with FSBP | 2 | M | low | optional | Prowler's FSBP framework covers it; enable only if already org-wide. |
| IAM Access Analyzer unused access | 1 | S | low | optional | Could replace unused-role-permissions; paid. |
| Loki ruler | 1 | S | low | optional | Rules over pod logs; useful once ingest is restricted. |
| Kyverno with policy reports | 2 | M | low | skip | New privileged webhook with no documented FIPS build; VAP plus the snapshot covers the same ground. |
| Red Hat ACS | 4 | L | low | skip | No KSI needs it to reach its verdict. FIPS documented only for OpenShift, Central on EKS 'Limited', no compliance scans on EKS, no OS node scanning on Amazon Linux/RHEL, privileged Collector, admission fails open by default, no Sensor path from MCs, Cloud Service has no FedRAMP authorization. |

## The in-cluster layer

The runner cannot see inside the clusters today, and the EKS endpoints are private, so any Kubernetes reader has to
run inside each VPC.

| Option | Covers | Assurance | Effort | Cons | Verdict |
|---|---|---|---|---|---|
| k8s-api-readonly | RBAC, pod securityContext and PSA labels, NetworkPolicy specs, Services, Argo CD Applications, HostedClusters (encryption, HA, audit config), managedFields, ExternalSecret status on RC, MCs and HCP namespaces | High: exact and unforgeable state; pairs with the EKS audit log for events | M: ClusterRole without Secrets via Argo CD, access entry via Terraform, in-VPC collector per account (private endpoints) | New standing read principal to govern; snapshot only; must never list Secrets; collector must use FIPS-validated crypto (Go FIPS module or UBI9 OpenSSL in FIPS mode) | Do: the primary in-cluster state source |
| admission-policy-reports | PSA (enforce baseline, audit restricted) and ValidatingAdmissionPolicies (registry allowlist, digest pin, no privileged or host access, no LB/NodePort outside a list, no non-GitOps writers, HostedCluster KMS encryption); results in EKS audit annotations | Medium-high as preventive enforcement with unforgeable event evidence; cannot judge existing objects or require a NetworkPolicy | S-M: built into EKS 1.34, applied through Argo CD, evidence through the Logs Insights grant | HCP namespaces need privileged exceptions; HyperShift and kube-applier exemptions; a bad policy can block writes. Kyverno would add reports but is a new privileged webhook with no documented FIPS build | Do with built-in VAP and PSA; skip Kyverno |
| guardduty-eks-runtime | Agentless EKS audit-log findings (anonymous access, admin bindings, exposed dashboards, suspicious exec) with per-cluster coverage; the runtime agent adds process and network detections | Medium: AWS-generated detection and automated review, not posture or definition | M: org-delegated enablement, priced per event and per vCPU for runtime | Does not cover HCP kube-apiservers; runtime agent is privileged on every node with undocumented FIPS status | Do audit-log monitoring; runtime agent decision-needed |
| inspector | Node OS packages through SSM, continuous ECR rescans, Lambda; EC2 network reachability; coverage list as an AWS-held inventory | Medium: authoritative for nodes and ECR; no Kubernetes posture | M: per-instance and per-image pricing, existing SSM agent | quay, Red Hat and public images are not in ECR; shared ECR is in another org; rhel-bootc support unverified. Managed service with FIPS endpoints, no new agent | Do for nodes and ECR; runner-side SBOM scan for other registries |
| acs | Image CVEs across registries (4h rescans), deploy-time and signature policies, RBAC view, network graph, runtime detection | Low incremental: every capability is covered by the options above or the runner-side verifier | L plus per-core subscriptions | FIPS documented only for OpenShift; Central on EKS 'Limited'; no compliance scans on EKS; no OS-package node scanning on Amazon Linux/RHEL; Collector privileged; admission fails open by default; no Sensor path from MCs; Cloud Service has no FedRAMP authorization | Skip for this plan; revisit only if Red Hat documents FIPS on EKS and full Central support off OpenShift |

## Open decisions

- Boundary: are the DR, log, HCP, DNS-shard and shared ECR accounts and stage mc02 in or out (reason and owner)?
- Regions: scan every enabled region, or enforce a region-deny SCP and prove it through a payer or delegated read role?
- In-cluster layer: approve the in-VPC read-only Kubernetes snapshot collector (where it runs, FIPS build, S3 drop) plus built-in PSA and VAP. No KSI needs ACS: close that question or state what would reopen it.
- GuardDuty Runtime Monitoring agent: adopt only if its FIPS status is confirmed (audit-log monitoring is needed regardless).
- Egress pass bar for production: proxy, firewall or zero-egress?
- Which internet entry points are intended per environment, and who approves the exposure register?
- In-cluster service-to-service hops (load balancer to pod, pod to pod, data stores): per-service TLS, mesh mTLS (FIPS), or written expiring exemptions?
- Target model for human privileged access (ZOA with approvals, or SAML with ticket session tags); it sets the JIT and JIT log-reader pass bars.
- Can the IdP release an authentication-method attribute usable in trust policies and logged by CloudTrail? If not, IAM-APM's core clause stays attestation.
- SIEM or central store choice, whether Loki is inside the tamper-resistant boundary, and where HCP kube-apiserver audit goes.
- Which data stores hold federal customer data; owners of RPO, RTO and retention; the removal-from-backup bound per customer agreement.
- Where agency data-removal requests are taken, and with what SLA.
- Remediation deadlines per severity, exception expiry rules, and the risk-owner group that approves registers.
- Should the drift run re-apply or auto-revert, and will rosa-seaplane-internal applies move to a pipeline?
- Which non-public tracker holds review records (internal GitHub repo or Jira)?
- What monitors Terraform providers and Helm charts for vulnerabilities (Dependabot cannot)?
- Are synthetic probes, canaries and drills (protection probe, removal canary, containment drill, HCP restore) allowed in production, and with which test identities?

## Verify in the environment

Each item needs someone with access to confirm it before the check that depends on it is built.

- Prowler 5.52 IDs and semantics for every curated list (not installed locally): AWS_IAM as authorizer, rds_* on Aurora, redis on Valkey, recorder lastStatus/allSupported, Security Hub standards, any SG egress check.
- Whether org-level CloudTrail, GuardDuty, Security Hub, Config or Inspector already cover these accounts (rosa-seaplane-internal/docs/design/aws-account-minting-phase1.md:738).
- Whether SecurityAudit/ViewOnlyAccess grant codepipeline:GetPipeline, logs:DescribeLogStreams, EKS insights/access-entry reads, iam:GenerateServiceLastAccessedDetails, iam:SimulatePrincipalPolicy, ListVirtualMFADevices, dynamodb:DescribeContinuousBackups and s3:GetLifecycleConfiguration.
- The GitHub token can read branch protection today, and the IaC contexts are required on main (Prow config in openshift/release).
- LookupEvents' 2 calls/s budget covers daily MC write volume (HyperShift, Karpenter, controllers).
- Which CloudWatch Logs read APIs CloudTrail records as management events.
- Where AssumeRoleWithSAML and federated ConsoleLogin events land, and what MFAUsed they record.
- LookupEvents returns Secrets Manager RotationFailed/RotationSucceeded events.
- KSM exposes kube_networkpolicy_spec_ingress_rules, kube_pod_info host_network, image_spec, and PV/namespace phase.
- cert-manager metrics are scraped on both cluster types; the YACE ACM metric name.
- HCP router NLBs are internet-facing, and default VPC/SG/NACL state in each account.
- Renovate automerge merges as the bot (merges-approved expected to fail).
- Quay security and Red Hat catalog APIs are readable without credentials.
- Read-only role exists and works in integration; apply it in stage.

## Remediation

The fixes that make these checks pass are planned in a private remediation backlog, kept in the internal
repository next to the security findings register, because it describes weaknesses in detail.
