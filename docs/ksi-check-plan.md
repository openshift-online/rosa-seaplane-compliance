# KSI check plan

This plan covers 35 FedRAMP 20x Class C Key Security Indicators (KSIs) with automated evidence. The
[check catalogue](ksi-check-catalogue.md) maps all 88 checks to their KSIs and describes the evidence and
decision rules. The 11 KSIs handled through human processes are outside this build.

Start in integration and verify the evidence there before expanding to stage. Production is planned.
The catalogue defines intended coverage. Read permissions, event delivery, and deployed controls are
verified in the target environment as each check is implemented.

## Build order

| Wave | Focus | Start here |
|---|---|---|
| 1 · 61 checks | AWS APIs, GitHub, CodePipeline, Prometheus and CloudWatch Logs Insights | Extend the seven existing checks. Collect change-logging evidence from CloudTrail, CloudWatch Logs, CloudWatch alarms and SNS. Add enabled-region and EKS discovery and grant scoped Logs Insights query access to EKS audit and API Gateway access logs. Start the private evidence registers alongside those readers. |
| 2 · 10 checks | Additional evidence access | Add access to GitHub security data, Prow results, private registries, role membership, operator and authorization records, and CloudTrail log archives. |
| 3 · 17 checks | New evidence producers and controls | Deploy read-only Kubernetes snapshots, central log delivery, and findings feeds. Add drift runs, backup and restore tests, containment drills, and API protection probes. |

In Wave 1, use API Gateway access logs to review customer API requests. Read deployed network settings
and schedule connection tests for allowed and denied paths in integration. Use the Kubernetes snapshot
to review deployed NetworkPolicies when it is available.

Waves indicate when work starts. A check can ship the rules supported by current evidence and record the
remaining gaps. For example, certificate renewal can start with ACM and add cert-manager when the snapshot
exists. The AWS Foundational Security Best Practices baseline uses Security Hub CSPM only after FSBP
coverage is verified across the boundary. Defer that evidence if coverage is unavailable.

## Evidence rules

- **Scope.** Compare declared accounts, regions, clusters, repositories and pipelines against discovery on
  each run. Record what was evaluated. An undeclared in-boundary target fails, and an independently verified
  empty scope is `not_applicable`. Confirmed missing controls fail. Unreadable or partial evidence is incomplete.
- **Sources.** Read AWS configuration through service APIs and reuse collectors across checks. Use audit
  events to corroborate state. Rendered Git configuration shows intended state and counts once toward a KSI.
  Prometheus and Loki are corroboration until ingestion authenticates each writer and binds it to its tenant.
- **Coverage.** Cover every clause and applicable layer. Use at least two independent evidence methods
  per KSI. Use the full UTC day and a positive control for event checks. Credit state checks on
  the collection day. Report the worst result for the day and keep each run. A change that weakens evidence
  capture fails the dependent checks for that day.
- **Attribution.** Bind evidence to stable identities and records, such as a role ARN, principal ID, event ID
  or PR review. Read registers from the configured private repository and branch at a recorded commit. The
  repository checks verify register change approval by the named reviewer group. Enforce expiry where
  applicable and count exceptions in results. Use private, validated templates for reviews and requests.
  Verify closure by an independent reviewer and check for edits after closure.
- **Build and access.** Build shipped components and tools through Konflux. Use FIPS-validated cryptography
  and FIPS endpoints where required in the boundary. Use scoped read access for collection. The Kubernetes
  snapshot excludes Secrets.

The initial in-cluster sources are the read-only snapshot, EKS audit events from Pod Security Admission
and ValidatingAdmissionPolicy, and agentless GuardDuty EKS audit monitoring. Inspector covers supported
nodes and ECR images. Signature, provenance and SBOM checks cover running images across registries.

## Decisions for implementation

| Decide or verify | Needed for |
|---|---|
| Boundary accounts and regions, including who owns exclusions, and which read roles can cover them. Confirm centralized AWS service coverage in integration. | Scope discovery, audit and detection evidence, and the optional FSBP baseline |
| Owners and reviewers for the private registers. Approve expected entry points, network paths, retention, recovery objectives, and exception and remediation deadlines. | Checks that compare live state with approved expectations |
| The privileged access path and the authentication-method attribute the identity provider can supply. | Just-in-time access and phishing-resistant sign-in evidence |
| Where audit logs are retained, who can query them, which services review them, and where hosted control-plane audit logs are delivered. | Log access, review and protection evidence |
| The required egress and service-to-service protections, including the TLS policies allowed in the boundary. | Traffic restrictions and communications validation |
| The authoritative removal intake, SLA and backup deletion limits. Define test identities and permitted probes or drills before enabling them. | Removal, recovery and protection effectiveness evidence |
| How pipeline drift is reconciled, which tests and IaC checks are required before merge, and what monitors Terraform providers and Helm charts. | Deployment, configuration and supply-chain evidence |

Track security findings and fixes in the private remediation backlog. Checks can record confirmed failures
while remediation proceeds.
