# Red Hat ACS: evaluation for ROSA Seaplane

**Status:** input for a decision, 2026-12-03. **No decision has been made.** This page does not recommend for or
against Red Hat Advanced Cluster Security (RHACS). It lists what RHACS would add, what it would cost, the
alternatives, and the questions that decide it.

Product facts were checked against Red Hat's public documentation for RHACS 5.0 (current release) and the support
matrix ([access.redhat.com/articles/7045053](https://access.redhat.com/articles/7045053)). Platform facts come from
the platform code. Nothing was tested on a live cluster.

## Why the question matters

The compliance runner reads AWS APIs, GitHub, CodePipeline, Prowler and the platform's Prometheus through its
metrics gateway. It has no access to the Kubernetes API of any cluster, and the EKS endpoints are private-only.
Two consequences:

- **Blind spots inside the clusters.** Pod security settings, RBAC, admission decisions, runtime behavior and
  image signatures are invisible to the runner. Planned checks see the clusters only through kube-state-metrics.
- **Weak evidence where it does see.** Metric series are not bound to the identity of the cluster that wrote
  them, so metrics-based checks count only as corroboration until the write path is restricted.

RHACS is one way to close both. It is not the only one (see [Alternatives](#alternatives)).

## What RHACS would add on EKS

| Capability | What it gives here | Verified notes |
|---|---|---|
| Running-image vulnerability management | Scans the images actually running on the regional and management clusters, including hosted control-plane images and images from quay.io, registry.redhat.io and public ECR. Inspector covers only ECR, EC2 and Lambda. | Scanner V4 (the only scanner in 5.0); active images rescanned every 4 h; delegated scanning for registries reachable only from the cluster. |
| Deploy-time policy and admission control | Blocks or flags privileged containers, `latest` tags, missing limits, unapproved registries and fixable high-severity CVEs. | Default policies exist. The admission webhook **fails open by default** (configurable). |
| Image signature verification | Verifies cosign or keyless signatures, and Red Hat's release key, at admission. | Supported; the Red Hat release-key policy ships disabled. |
| Runtime detection | Process and network activity per pod, alerts on suspicious behavior (for example a shell in a container). | Collector uses CORE_BPF; Amazon Linux supported; **Collector runs privileged**. |
| Network graph and policy generation | Observed flows and generated NetworkPolicies, which would help write default-deny policies for namespaces that have none today. | No CNI requirement documented; nothing specific on EKS enforcement. |
| RBAC and secrets visibility | Service accounts, roles, bindings and cluster-admin grants per cluster. | Available through the API; the UI dashboard is deprecated. |
| One read-only evidence API | Alerts, policies and vulnerability exports through a read-only token: a source outside the metrics path. | Analyst role is read-only; `/v1/alerts`, `/v1/export/vuln-mgmt/workloads`. Tokens expire after 1 year; OIDC machine-to-machine exchange exists. |
| Notifiers | Violations and audit events to Splunk, syslog (CEF), PagerDuty or a webhook, feeding a SIEM. | Documented in 5.0. |

KSIs it would strengthen: supply-chain monitoring and mitigation (`SCR-MON`, `SCR-MIT`), resource integrity
(`SVC-VRI`), functionality and privileges (`CNA-DFP`), intended-state enforcement (`CNA-EIS`), least privilege inside
the clusters (`IAM-ELP`), and runtime signals for suspicious activity and the SIEM (`IAM-SUS`, `MLA-OSM`).

## What it would cost

| Concern | Detail | Why it matters here |
|---|---|---|
| **FIPS** | The only documented FIPS claim is "FIPS ready, validated on OpenShift 4.12 in FIPS mode". Nothing for EKS or non-OpenShift nodes; RHACS is not on Red Hat's FIPS page. | A FedRAMP blocker for an in-boundary component until Red Hat confirms otherwise. The platform's own FIPS posture is also still open. |
| **Central support on EKS** | Support is "Limited" off OpenShift: Red Hat may ask for issues to be reproduced on OpenShift. | The platform runs no OpenShift cluster of its own. The fully supported routes are Central on OpenShift or the Cloud Service. |
| **Cloud Service** | No FedRAMP authorization found (ISO 27001/17/18, PCI DSS, SOC 2); hosted only in us-east-1 and eu-west-1. | Evidence and vulnerability data would leave the boundary. |
| **No compliance scans on EKS** | The CIS/NIST compliance scans were removed for non-OpenShift clusters in 5.0; Compliance 2.0 is OpenShift-only. | RHACS gives no benchmark evidence here; controls would be expressed as tagged policies. |
| **No node OS scanning on Amazon Linux or RHEL** | OS-package node scanning is RHCOS-only. Other nodes get Kubernetes component and runtime CVEs only. | Node vulnerabilities still need another tool (for example Inspector). |
| **Privileged DaemonSet everywhere** | Collector is privileged and tolerates all taints by default, so it also runs on hosted control-plane slot nodes. Default request 340 MiB per node, limit 3.5 GiB. | A new privileged component next to customer control planes; a cost on every node of every management cluster. |
| **Admission blast radius** | Failing closed could block Argo CD and HyperShift reconciliation during an outage; failing open weakens the control. | Needs a deliberate per-policy choice and an outage drill. |
| **Connectivity** | Sensor opens a gRPC stream to Central on 443; AWS ALB/ELB need a `wss://` endpoint; no outbound proxy for Sensor is documented. | Management clusters have NAT egress today, but no private path to the regional account. A zero-egress production would need PrivateLink or a Central per cluster. |
| **Central database** | External PostgreSQL needs a superuser; RDS and Aurora are not named; database operations are third-party support. Otherwise an in-cluster database with a 100 GiB EBS volume. | One more stateful store to back up, size and evidence. |
| **Install method** | Direct Helm installs are deprecated since 4.11; on EKS 5.0 recommends the Operator (installed by the `rhacs-operator` chart). | Fits Argo CD as custom resources, but adds an operator to every cluster. |
| **Licensing** | EKS needs RHACS subscriptions (per core band); not included through OpenShift Platform Plus for non-OpenShift clusters. | Ongoing cost proportional to cluster size. |
| **Operating burden** | Central upgrades (Sensor must stay within 3 major versions), registration secrets (a lost connection needs a new one), backups, access control, its own logs and vulnerabilities. | RHACS itself would be in scope of the same KSIs. |

## Alternatives

The quality-first reassessment of the [KSI check plan](ksi-check-plan.md) compared these options KSI by KSI. Its
finding: **no KSI needs RHACS to reach an adequate verdict.** The combination below covers the in-cluster layer, with
less new privileged software and no undocumented FIPS status.

| Option | Covers | Reassessment verdict |
|---|---|---|
| Read-only Kubernetes snapshot collector inside each VPC (ClusterRole without Secrets, EKS access entry, FIPS-validated client) | RBAC, pod security settings and Pod Security labels, NetworkPolicy specs, Services, Argo CD Applications, HostedClusters (encryption, HA, audit), on regional and management clusters and hosted control-plane namespaces | **Do.** The primary in-cluster state source: exact and unforgeable. A new standing read principal to govern. |
| Built-in Pod Security Admission and ValidatingAdmissionPolicy | Preventive rules (registry allowlist, digest pins, no privileged or host access, no stray load balancers, HostedCluster encryption); results in the EKS audit log | **Do** (built into EKS, no new component). Kyverno skipped: a new privileged webhook with no documented FIPS build. |
| GuardDuty EKS audit-log monitoring | AWS-generated detection on Kubernetes audit events, per cluster | **Do.** The runtime agent (privileged DaemonSet, undocumented FIPS status) is a separate decision. |
| Inspector v2 | Node OS packages, ECR images, Lambda | **Do** for nodes and ECR. Images from quay.io and Red Hat registries need the runner-side verifier. |
| Image supply-chain verifier in the runner | Signatures (cosign, Enterprise Contract) and SBOM vulnerability matching for every running image, across registries | **Do.** The only cryptographic integrity method; no in-cluster component. |
| Red Hat ACS | Image CVEs across registries, deploy-time and signature policies, RBAC view, network graph, runtime detection | **Low added assurance** once the options above exist, plus the costs listed earlier. Revisit if Red Hat documents FIPS on EKS and full Central support off OpenShift. |

What RHACS would still add over this combination: runtime process detection without the GuardDuty agent, a
network graph built from observed flows, and generated NetworkPolicies. Whether those are worth its costs is the
decision.

## Questions that decide it

1. Can Red Hat state FIPS support for RHACS components on EKS with non-RHCOS nodes? If not, RHACS cannot sit
   inside the FedRAMP boundary.
2. Where would Central run, at what support level: on EKS ("Limited"), on an OpenShift cluster, or as the Cloud
   Service (outside the boundary)?
3. Is runtime process detection or an observed-flow network graph worth RHACS's costs, given that the alternatives
   already bring every KSI to adequate?
4. What is the licensing cost at the expected node count, including hosted control-plane slot nodes?
5. Who operates Central, its database and its upgrades?

## If it were adopted

A safe order, for planning only:

1. **Decide** the five questions above.
2. **Regional cluster, inform-only:** Central (or Cloud Service) and a SecuredCluster on the regional cluster,
   admission in audit mode, no enforcement. Operator custom resources in a new Argo CD chart directory; the
   registration secret through External Secrets within the existing secret-path constraints; ServiceMonitors so
   its metrics reach Prometheus; a read-only (Analyst) token for the runner.
3. **Management clusters:** SecuredClusters with a resource budget for Collector on slot nodes and the chosen
   Sensor-to-Central path.
4. **Enforcement:** per-policy admission enforcement and signature verification, starting with low-risk policies,
   with an outage drill for the fail-open or fail-closed choice.
5. **Notifiers:** violations and audit events to the SIEM and PagerDuty.
