# KSI check catalogue

Each entry names the KSIs it supports, the evidence to collect, and the decision the check makes.
See the [check plan](ksi-check-plan.md) for shared evidence rules and build order. The wave identifies
when implementation starts. Some checks need a later evidence source to complete their coverage.

HCP means hosted control plane. RPO is the maximum acceptable data loss measured in time. RTO is the
maximum acceptable time to restore service. An approved register is a reviewed record of expected
resources, policies or exceptions, managed as described in the check plan.

## Wave 1

### `apps-healthy`

**KSIs** `CNA-EIS`, `SVC-ACM`

**Evidence** Render the Argo CD applications from Git and reconcile the configured regional and
management clusters with EKS ListClusters. Read argocd_app_info from Prometheus over the full UTC day.

**Test** Each expected application must report, stay synced and healthy, and have auto-sync on. Rendered
ApplicationSets must enable prune and self-heal. Missing applications or partial samples make the result
incomplete. The metrics are corroboration pending trusted ingestion.

### `audit-log-protection`

**KSIs** `MLA-OSM`, `SVC-SIN`

**Evidence** Read trail settings and status from CloudTrail, retention and KMS associations from
CloudWatch Logs, and public access, Object Lock and bucket policy from S3. Read key settings from KMS,
log-sharing configuration from CloudWatch Logs and IAM, and applicable SCPs from Organizations.

**Test** A required trail must exist, use log-file validation, and deliver to a non-public bucket
and an encrypted log group with approved retention. Accept S3-managed encryption for CloudTrail
log delivery. Flag unapproved log sharing and unrestricted
CloudTrail access. When the archive is in scope, require Object Lock in COMPLIANCE mode, a log-account
key, and policies and SCPs that deny unauthorized deletion, logging changes and retention reductions.

### `automated-log-review-coverage`

**KSIs** `MLA-LET`, `MLA-OSM`, `MLA-RVL`

**Evidence** Reconcile the private log-source inventory with GuardDuty detector settings, CloudWatch
alarms and alarm history, Thanos or SIEM rules, and notification subscriptions.

**Test** Each audit-class source needs the automated reviewer named in the inventory. Verify that the
reviewer is active, alarms have actions enabled and have not stayed in INSUFFICIENT_DATA beyond the
allowed window, and notifications go to approved, confirmed receivers.

### `boundary-scope-complete`

**KSIs** `IAM-AAM`, `PIY-GIV`

**Evidence** Read the account snapshot and, when available, the AWS Organizations account list for the
in-scope OUs. Enumerate enabled regions, CodePipeline pipelines, EKS clusters, and GitHub organization
repositories.

**Test** Compare discovery with the approved boundary on each run. Flag undeclared targets and exclusions
that lack an owner or a boundary reason. Report a discovery source that cannot be read as incomplete.

### `certificate-renewal`

**KSIs** `SVC-ASM`, `SVC-VCM`

**Evidence** List ACM certificates and read DescribeCertificate, including RenewalSummary. Render the
expected cert-manager Certificates from Git and read their status from the Kubernetes snapshot.

**Test** Flag an ACM API certificate with less than 30 days remaining or a failed managed renewal. A
cert-manager Certificate must be Ready and renew within a day of its scheduled renewal time. The ACM
rules can run independently while the snapshot is pending.

### `change-logging`

**KSIs** `CMT-LMC`, `MLA-RVL`

**Evidence** Read CloudTrail trail status and event selectors. Follow each trail's CloudWatch Logs
destination to its metric filters and the alarms attached to those metrics.

**Test** In each configured region, verify an active multi-region trail records management writes and
has an enabled alarm for the metric emitted on CreateTrail, UpdateTrail, DeleteTrail, StartLogging and
StopLogging events. An organization trail can satisfy the test. A log group owned by another account
requires evidence from its owner. Notification delivery, other change types and data events require
separate evidence.

### `changes-deployed`

**KSIs** `CMT-LMC`, `CMT-RMV`, `CMT-VTD`

**Evidence** Read CodePipeline definitions, executions and Apply and validation outputs. Compare the last
applied SHA with the approved branch in GitHub and render the expected trigger paths at the merged SHA.

**Test** Flag failed, stalled or contradictory executions, pipeline trigger definitions that differ from
Git, and relevant merged changes older than the allowed deployment lag. Each applied revision must
resolve to an approved merge. The execution must start through automation and pass post-deploy
validation.

### `cluster-access-entries`

**KSIs** `CNA-DFP`, `CNA-MAT`, `IAM-ELP`, `IAM-JIT`, `IAM-SNU`, `SVC-ACM`

**Evidence** Enumerate EKS clusters by account. Read DescribeCluster, ListAccessEntries,
ListAssociatedAccessPolicies and Pod Identity associations. Compare with the approved cluster, principal
and workload-role maps in Git.

**Test** Require each declared cluster and EKS API-only authentication. Flag cluster-wide admin grants
outside the allowlist and unexpected Pod Identity bindings. Record the principal and username mapping
used to attribute Kubernetes audit events.

### `cluster-audit-security-events`

**KSIs** `CNA-DFP`, `CNA-EIS`, `CNA-IBP`, `CNA-MAT`, `CNA-ULN`, `IAM-SNU`, `MLA-EVC`

**Evidence** Query each cluster's EKS audit stream in CloudWatch Logs Insights for the UTC day. Keep
each successful binding change's audit ID, actor, verb, binding, namespace, resulting role reference
and subjects in private evidence. Compare those fields with the approved binding scopes and
time-bounded exceptions. For temporary ZOA bindings, compare the created role's permissions with the
reviewed action revision and verify role cleanup. For HyperShift router Services, compare the actor,
control-plane owner, scheme and HTTPS port with the reviewed publishing scope.
For NetworkPolicy deletions, retain audit IDs that link the namespace
controller's cleanup to the original namespace deletion and completed finalization of the same namespace UID.

**Test** Flag recorded admission-policy violations, admitted pods using host namespaces, binding changes
outside approved scopes, NetworkPolicy deletions outside verified namespace teardown, and changes exposing Services. Flag legacy
Secret-based service account tokens and anonymous requests outside conventional health endpoints.
An hour without audit evidence is incomplete.

### `cluster-direct-writes`

**KSIs** `CMT-LMC`, `CMT-RMV`, `IAM-AAM`, `MLA-RVL`, `SVC-ACM`, `SVC-ASM`

**Evidence** Query EKS audit logs for creates, updates, patches, deletes, exec, attach, port forwarding
and ephemeral containers. Identify writers by authenticated IAM principal or Kubernetes username.
Group activity by actor, impersonated identity, target and verb in CloudWatch. Rego matches each
group against the reviewed controller scopes and their validity windows. It checks reviewed operator
records against a single audit ID, actor, target and approval window. The private evidence retains
all groups and the reviewed scope IDs. The finding shows the 20 largest groups that still need review.
Match namespace cleanup
and garbage collection during teardown to the deletion and finalization of the same namespace UID.
For ZOA writes, look up the execution ID from the authenticated or impersonated service account and
record the matching Trusted Action, application revision, cluster and execution time in private
evidence. Verify temporary roles, service accounts, Jobs, credential Secrets and Job pod cleanup
against the reviewed rules and the audited execution lifecycle. TokenReview and SubjectAccessReview
are audit events whose responses leave no stored object.

**Test** Flag unexplained human or undeclared writes, including RBAC, service account and Secret changes.
Scope controller exceptions by the actor, resource and namespace, including the kube-applier's declared
hosted control-plane resources. Disabled logging or a missing audit hour makes event coverage incomplete.

### `component-support-status`

**KSIs** `CNA-IBP`, `SCR-MIT`

**Evidence** Resolve each Argo CD application's chart, application and base image versions from
Chart.lock, values and image pins. Read installed EKS add-ons and AWS-supported versions. Compare against
an approved vendor lifecycle register.

**Test** Flag unsupported versions whose exception has expired or is missing. Record the version and the
lifecycle record used in the decision.

### `compute-hardening`

**KSIs** `CNA-DFP`

**Evidence** Enumerate running EC2 instances and the launch template versions and Karpenter node settings
that govern them. Resolve each running ECS service to its task definition revision through ECS.

**Test** Require IMDSv2 on instances and their launch settings. Flag task definitions with privileged
containers, host networking, shared host namespaces or writable container root filesystems. Record the
revisions evaluated and apply only scoped, approved exceptions.

### `data-protection-settings`

**KSIs** `CNA-IBP`, `SVC-SIN`, `SVC-VCM`

**Evidence** Enumerate live stores and endpoints. Read encryption and public-access settings from S3,
DynamoDB, RDS, ElastiCache, EC2, EKS, CloudWatch Logs and SNS. Read transport settings and per-method or
per-URL authorization from ELBv2, API Gateway, CloudFront and Lambda.

**Test** Require encryption at rest, customer-managed keys where required (including DynamoDB), EBS
encryption by default, and private access where declared. Check TLS-only S3 bucket policies and
listeners, approved FIPS TLS policies, HTTPS redirection, and TLS on Aurora and Valkey links. Check each
REST method and Lambda URL for the declared authorization. Report transport rules separately for SVC-VCM
and account for every inventoried resource.

### `data-removal-requests`

**KSIs** `SVC-RUD`

**Evidence** Read the authoritative private request intake, closure history and links to
removal-request-completion evidence. Include the scheduled canary in the review period.

**Test** Require at least one request or canary in each test period. A named reviewer other than the
opener must close each request within the agreed SLA and link deletion evidence, including backups when
applicable.

### `data-store-retention`

**KSIs** `RPL-ABO`, `SVC-RUD`

**Evidence** Compare the approved register with live RDS, DynamoDB, S3, CloudWatch Logs and AWS Backup
inventories. Read PITR windows, lifecycle settings, snapshots, noncurrent versions and recovery points,
including off-account copies.

**Test** Flag unlisted stores and a missing or stale register. Each store must meet its RPO and minimum
retention and have any required off-account copy. Every copy must stay within the maximum retention and
backup-removal limits.

### `dependency-updates`

**KSIs** `SCR-MON`, `SVC-EIS`

**Evidence** Read dependency manifests at the default branch SHA and use the approved bot list to
identify merged and open update PRs through GitHub.

**Test** Measure the cadence of merged updates and the oldest open update. Flag missing updates or
overdue PRs against the team's thresholds, including the 14-day coverage window for monitored repos.

### `dos-protection-settings`

**KSIs** `CNA-RNT`, `CNA-RVP`

**Evidence** Discover internet-facing API Gateway stages, CloudFront distributions and load balancers,
including HyperShift-created load balancers. Read API throttles, WAF associations and rate rules, and
Shield Advanced protections.

**Test** Each entry point needs a protection applicable to its type, such as a stage or method throttle,
a rate-based WAF rule, Shield Advanced, or a reviewed exception.

### `eks-provider-insights`

**KSIs** `CNA-IBP`

**Evidence** List and describe EKS insights, including misconfiguration findings. Compare cluster and
installed add-on versions with EKS standard-support data.

**Test** Flag an ERROR insight, a WARNING open more than 30 days, or an unsupported version unless
excepted. Insight data older than 48 hours is incomplete.

### `findings-resolved-in-time`

**KSIs** `SVC-EIS`

**Evidence** Read per-environment daily results, the required check inventory, the approved severity
deadlines and exceptions, and the runner heartbeat monitor. Track violations and incomplete evidence from
first observation through closure.

**Test** Flag overdue unresolved findings and missed required runs. Track opened and closed totals.
Verify non-author approval for changes to the required check inventory and exception register.

### `gateway-request-authentication`

**KSIs** `CNA-RVP`, `MLA-ALA`, `MLA-RVL`, `SVC-VCM`

**Evidence** Query both REST API access-log groups in CloudWatch Logs Insights and compare the log counts
with API Gateway Count metrics for the same scope and interval. Use integration fields to identify
forwarded requests. Consult Seaplane API application logs when investigating enrollment or Cedar denials.
Read the declared RHOBS route policies and approved telemetry writer roles.

**Test** On both gateways, unsigned or invalid requests must receive a 4xx from the gateway before
forwarding. Each Seaplane API integration attempt must have an authenticated AWS caller ARN in the
gateway log. Verify through application evidence that the identity reaches protected routes. A signed
request that Seaplane API denies for missing account enrollment or Cedar grants is an expected
application denial. For RHOBS, verify each forwarded caller against the policy for its route, including
the approved writer roles on telemetry write routes. Require expected hourly writer evidence and
complete query coverage. Report 403, 429 and 5xx totals and check attribution of Loki reads.

### `hosted-cluster-teardown-complete`

**KSIs** `SVC-PRR`, `SVC-RUD`

**Evidence** Read HCP lifecycle rules, persistent volume and namespace state from Prometheus for each
management cluster. Cross-check teardown against EC2 volumes, ELBv2 load balancers and CloudTrail
DeleteVolume events.

**Test** A teardown must finish within its time bound. Flag residual volumes, load balancers and
namespaces that remain terminating over the window. Require healthy recording rules and per-cluster
coverage. An independently verified day with no teardown is not applicable.

### `iac-policy-evaluation`

**KSIs** `CNA-DFP`, `MLA-EVC`, `SVC-VCM`, `SVC-VRI`

**Evidence** Read the platform, infrastructure and chart repositories at recorded SHAs. Render Terraform
and Helm inputs per environment and evaluate the files with Conftest. Verify the required pre-merge
context through GitHub.

**Test** Check provider lock hashes, workload security contexts, host access, wildcard RBAC, TLS for
in-cluster services, and verify-full on database connections. Flag high-severity misconfigurations
outside approved exceptions. The render is evidence of intended configuration.

### `iam-admin-policies`

**KSIs** `CNA-DFP`, `IAM-ELP`

**Evidence** Use IAM GetAccountAuthorizationDetails, GetPolicyVersion and ListEntitiesForPolicy to
enumerate inline and attached permissions, principals and trust policies. Preserve the admin-equivalent
role inventory for the privileged-access checks.

**Test** Flag attached administrator policies, unrestricted inline permissions, broadly assumable roles
and escalation paths, such as a principal that can pass a privileged role to a service it can launch.
Apply documented policy conditions, boundaries and approved exceptions. Unresolved policy constructs make
the affected assessment incomplete.

### `iam-principals-managed`

**KSIs** `IAM-AAM`, `PIY-GIV`

**Evidence** Enumerate IAM users, groups, roles and policies with GetAccountAuthorizationDetails. Compare
them with the pipeline's IaC IAM inventory and approved service-linked principals. Correlate recently
created or updated principals and policies with CloudTrail events.

**Test** Flag unexpected principals, a recent creation or policy update without its corresponding event,
and identities with available last-use evidence that have been unused for 90 days without review.

### `image-build-validation`

**KSIs** `CMT-VTD`

**Evidence** Diff image pins merged during the window, resolve each newly pinned digest to its source
commit using build provenance, and read the expected Konflux app's check-runs for that commit.

**Test** The pinned image's on-push build and Enterprise Contract evaluation must have succeeded. Report
absent or mismatched source-commit and build evidence.

### `leftover-cloud-resources`

**KSIs** `SVC-PRR`

**Evidence** Read EC2 addresses, security groups and CSI volumes, Route 53 records, CloudFront origins,
Secrets Manager and KMS metadata, and ELBv2 load balancers. Resolve references across accounts, including
the DNS-shard account, and compare cluster-owned resources with the Platform API's live cluster
inventory.

**Test** Flag unused or dangling resources and per-cluster artifacts whose owning cluster has gone away
after the approved grace period. Evaluate on the daily run and after destroy executions. An unreadable
cross-account reference or live cluster inventory makes the corresponding decision incomplete.

### `log-access-principals`

**KSIs** `IAM-ELP`, `MLA-ALA`

**Evidence** Read the audit-store inventory and IAM, S3, CloudWatch Logs, KMS, DynamoDB and API Gateway
policies for its log groups, buckets, transcript stores, tables and Loki routes. Use Access Analyzer and
supported IAM simulation to evaluate the applicable permissions.

**Test** Flag audit readers or log writers outside their sensitivity-class allowlist and sensitivity tags
that disagree with the inventory. Record which access paths were evaluated. Unsupported policy contexts
remain incomplete.

### `log-delivery-current`

**KSIs** `CMT-LMC`, `MLA-LET`, `MLA-OSM`

**Evidence** Map each approved log-source selector to its destination and event types. Read CloudWatch
IncomingLogEvents, CloudTrail GetTrailStatus, delivery errors and canary records over the UTC day.

**Test** Each required source must meet its silence limit and show the applicable capture canary. Flag
unlisted sources, stopped delivery, subscription errors and missing inventory review. Record the
inventory SHA cited by the review.

### `log-query-attribution`

**KSIs** `MLA-ALA`

**Evidence** Read the CloudTrail management and delivered data events that cover CloudWatch Logs queries,
audited log-read APIs and S3 archive object reads across the in-scope regions. Match immutable identities
and queried resources to the sensitivity register.

**Test** Each audited read must use a principal approved for that class. Shared UI roles reading
audit-class logs fail. Require the runner's daily query canary and verify which read APIs emit usable
audit records before crediting full coverage.

### `long-term-key-use`

**KSIs** `IAM-APM`, `IAM-SNU`

**Evidence** Read IAM key and password last-use evidence and query CloudTrail in each enabled region for
key use, CreateAccessKey, ConsoleLogin, GetSessionToken, GetFederationToken and AssumeRoleWithSAML.

**Test** Flag long-term key use, newly created access keys, direct root or IAM user sign-in or session
creation, and use of an unapproved SAML provider. Truncated searches or missing regional coverage are
incomplete.

### `manual-cloud-changes`

**KSIs** `CMT-LMC`, `CMT-RMV`, `IAM-AAM`, `MLA-RVL`, `SVC-ACM`

**Evidence** Read the full UTC day of CloudTrail management events in each enabled region and in-scope
account, including DNS. Join role sessions to pipeline executions, declared automation, linked services,
and approved operator or ticket records.

**Test** Flag undeclared writes or interactive sessions without an approved reason, and IAM or EKS
identity changes outside the permitted automation paths. A successful pipeline execution must have
corresponding observed writes where expected. Flag incomplete scans and retain the evidence for confirmed
violations.

### `merge-gate-enforced`

**KSIs** `CMT-VTD`, `MLA-EVC`

**Evidence** Read GitHub branch protection and rulesets, Prow Tide configuration and the approved
per-repository list of required contexts. Identify each required check's GitHub App.

**Test** Require enforceable independent review and required CI and IaC contexts, including for
administrators. Flag unauthorized ruleset bypass, force pushes and runner overrides that weaken the gate.
Record commit-signature enforcement as supporting evidence.

### `merges-approved`

**KSIs** `CMT-VTD`, `MLA-EVC`, `SCR-MIT`, `SVC-PRR`

**Evidence** Walk first-parent commits on each protected branch for the UTC day. Join commits to merged
PRs, reviews, as-of-merge Prow approval events and check runs from the expected CI apps.

**Test** Flag a direct push, missing non-author approval, or a required check absent or unsuccessful on
the final revision. Changes to runbooks, procedures and the register follow their review requirements. An
independently verified day with no merges or direct pushes is not applicable.

### `network-exposure`

**KSIs** `CNA-MAT`, `CNA-RNT`, `CNA-ULN`

**Evidence** Enumerate EKS endpoints, EC2 interfaces and public addresses, Lambda URLs, API Gateway APIs,
load balancers and CloudFront distributions. Read EC2 subnet, security-group, NACL and endpoint settings,
and relevant WAF and load-balancer attributes.

**Test** Match internet-reachable entry points and ingress to the approved exposure register. Flag
unauthorized public paths or ingress, an open default security group, and missing required WAF or desync
protection. Reconcile accounts and enabled regions against inventory before crediting coverage.

### `network-path-probes`

**KSIs** `CNA-RNT`, `CNA-ULN`

**Evidence** Run scheduled connection tests from declared workloads or subnets. Read the results from
the platform job and match the source, destination, protocol and port to the approved network paths.
Include allowed and denied ingress, egress, cross-namespace and cross-HCP-slot paths where applicable.

**Test** Flag a successful connection on a denied path or a failed connection on an allowed path when
the probe and destination are healthy. Before crediting a blocked path, verify that the source ran the
test and the destination responded over an approved path in the same run. Mark missing or stale
results, untested paths and failed probe controls as incomplete.

### `no-long-term-keys`

**KSIs** `IAM-APM`, `IAM-SNU`

**Evidence** Read the IAM credential report and its GeneratedTime for IAM user passwords and the status
of root and IAM user access keys. Read GetAccountSummary to establish root password and key presence.

**Test** Flag an active IAM user access key, any root access key, or a console password on root or an IAM
user. Missing credential status is incomplete.

### `node-image-baseline`

**KSIs** `CMT-RMV`, `CNA-DFP`, `CNA-EIS`, `CNA-MAT`, `IAM-SNU`, `SVC-ACM`, `SVC-VRI`

**Evidence** Enumerate running nodes and EC2 launch settings, including Karpenter, managed node groups
and HCP slots. Read node role policies and user data, and compare the running AMI IDs against Git pins
and the approved image build list.

**Test** Require a reviewed AMI that enforces the image signature policy, IMDSv2 with hop limit 1, and
node age within the configured expiry plus grace. Flag unapproved signature-policy overrides or node
roles that allow interactive SSM sessions.

### `periodic-reviews-recorded`

**KSIs** `CNA-RVP`, `IAM-ELP`, `IAM-JIT`, `MLA-ALA`, `MLA-OSM`, `MLA-RVL`, `RPL-ABO`, `RPL-TRC`, `SCR-MIT`, `SVC-EIS`

**Evidence** Read approved private review records with template, timeline, reviewer identity and evidence
links. Include access, log, supply-chain, recovery and protection reviews, and corroborate log review
with attributable queries.

**Test** Each topic needs a completed record within its cadence, closed or approved by a named human
reviewer other than the opener. Flag edits after closure, missing evidence links or an overdue topic.

### `platform-ui-authentication`

**KSIs** `IAM-APM`, `MLA-ALA`

**Evidence** Render Argo CD and Grafana configuration from the platform repositories for each
environment. Use the Kubernetes snapshot to check the applied configuration when available.

**Test** Argo CD must disable the local admin and other unapproved local accounts. Argo CD and Grafana
must require the approved identity provider, disable anonymous and basic-auth access, and map roles from
approved group claims. Report rendered configuration as intent.

### `post-change-procedure-review`

**KSIs** `SVC-PRR`

**Evidence** Use GitHub to match merged PRs touching teardown or lifecycle paths to affected runbooks and
independent review records.

**Test** Each relevant PR must update the linked procedure or have a recorded procedure review from a
non-author before merge.

### `privileged-role-assumptions`

**KSIs** `IAM-JIT`, `MLA-ALA`

**Evidence** Use the admin-equivalent IAM role inventory and declared audit-log roles to look up
CloudTrail AssumeRole events across enabled regions. Match the actor by principal ID and compare
RoleLastUsed with observed events.

**Test** Flag a privileged session outside the approved just-in-time or pipeline path, or longer than one
hour. Exclude the runner only by its declared ARN. Role use with no matching event is incomplete.

### `privileged-role-trust`

**KSIs** `IAM-JIT`

**Evidence** Read IAM role trust policies and session settings for the admin-equivalent roles identified
by iam-admin-policies. Compare them with the approved broker, pipeline roles and expiring exceptions.

**Test** Privileged roles must trust only approved paths and have a maximum session duration of one hour.
A human path must require SourceIdentity and an attributable ticket or session tag. Flag standing or
organization-wide exceptions without approval and expiry.

### `protection-weakening-changes`

**KSIs** `CNA-MAT`, `CNA-RNT`, `MLA-LET`, `MLA-OSM`, `RPL-ABO`, `SVC-SIN`

**Evidence** Scan CloudTrail write management events across enabled regions for the full UTC day.
Classify changes to network paths, encryption and public access, backup settings, key lifecycle and the
evidence collection path. Link pipeline writes to approved changes.

**Test** Flag unapproved weakening, including looser ingress or egress, disabled protection, reduced
retention, deleted snapshots or logging changes. Require a positive observation per account and region.
Propagate confirmed weakening of evidence capture to dependent checks.

### `provider-baseline-aws`

**KSIs** `CNA-IBP`, `MLA-EVC`, `SVC-EIS`

**Evidence** Use the [AWS Foundational Security Best Practices (FSBP)
standard](https://docs.aws.amazon.com/securityhub/latest/userguide/fsbp-standard.html) in Security Hub
CSPM. Read enabled standards and controls, control findings, and account and region coverage.

**Test** Flag failed applicable controls outside approved exceptions. Reconcile enabled controls and read
coverage with the declared scope. Missing or stale assessments remain incomplete. Defer the baseline if
organization coverage cannot be established.

### `rate-limit-enforcement`

**KSIs** `CNA-RVP`

**Evidence** Read the regional Thanos rules API, the RateLimitFailOpenActive alert, and per-pod
limiter configuration and decision counts over the UTC day. Record API Gateway request and 4xx
counts for the review.

**Test** Flag a disabled limiter, an active fail-open alert or a sustained fail-open ratio, and
unhealthy rules. Missing minute samples or bypasses that still need authorization review leave
the result incomplete. A quiet period has coverage when all running pods report their limiter
configuration and decision counters.

### `recovery-time-observed`

**KSIs** `CNA-OFA`, `RPL-TRC`

**Evidence** Read CloudWatch API Gateway metrics, RDS failover or reboot events, and the HostedCluster
availability timeline from the snapshot evidence stream. Join each outage to the recovery objective in
the register.

**Test** Measure from the start of each outage to restored availability and flag recovery past the
registered RTO. Missing observations or an unverified outage boundary make the result incomplete.

### `removal-request-completion`

**KSIs** `SVC-RUD`

**Evidence** Join approved removal requests to API Gateway DELETE records by request and caller. Read the
resulting cluster state through the Platform API, CloudTrail deletion events for etcd volumes and OIDC
keys, and compaction evidence from the data store.

**Test** Require verified deletion within the SLA, including an API not-found result, required volume and
key deletion, and tombstone compaction within 24 hours. An enrolled canary must demonstrate the full path
each test period.

### `resilience-settings`

**KSIs** `CNA-OFA`, `RPL-ABO`

**Evidence** Inventory the workloads and data stores in scope. Read Aurora and ElastiCache replication
and failover, ELB and Lambda subnet placement, RDS and DynamoDB deletion protection, configured backup
settings and KMS key state through the service APIs.

**Test** Check required multi-AZ placement, failover, deletion protection, PITR, backups and S3
versioning against the approved objectives. Verify required off-account or cross-region copies and usable
keys with the approved deletion waiting period. Apply only reviewed backup exclusions.

### `resource-logging-enabled`

**KSIs** `MLA-LET`

**Evidence** Read EKS control-plane logging, API Gateway stage log destinations and fields, ELB
access-log attributes, Aurora log exports and CloudFront log delivery. Read CloudTrail event selectors
for the declared DynamoDB control tables.

**Test** Reconcile each live resource with the approved log inventory or an explicit exclusion. Require
the listed event types and approved destinations. A confirmed missing configuration fails. Incomplete
inventory or configuration reads are incomplete evidence.

### `resource-policy-exposure`

**KSIs** `IAM-ELP`, `SVC-ASM`, `SVC-SIN`

**Evidence** Enumerate resource policies for S3, KMS, Secrets Manager, DynamoDB, SNS, ECR, Lambda and API
Gateway. Use IAM Access Analyzer for supported external-access findings and evaluate policy conditions
against the approved trust boundaries.

**Test** Flag unapproved external access, including broad grants scoped only by organization ID where the
access boundary is narrower. A policy or access path that cannot be evaluated is incomplete.

### `restore-events-observed`

**KSIs** `RPL-TRC`

**Evidence** Find restore operations in CloudTrail and read restored-resource creation and availability
from RDS, DynamoDB, EC2 and AWS Backup. Match each event to the store's recovery-test interval in the
register.

**Test** Require a restore event in each declared interval. Measure recovery from the initiating event to
resource availability, compare with the RTO, and verify deletion of scratch copies.

### `rotation-events-observed`

**KSIs** `SVC-ASM`

**Evidence** Read Secrets Manager and KMS rotation events from the delivered CloudTrail records and
correlate them with the due dates and resource identities in the credential register.

**Test** Each due credential must show a successful rotation in its interval. Flag failed rotations and a
missing success in a verified event window. Verify delivery of the relevant event types before relying on
absence.

### `running-images`

**KSIs** `PIY-GIV`, `SCR-MIT`, `SCR-MON`

**Evidence** Inventory running containers and node images from kube-state-metrics and the Kubernetes
snapshot when available. Read ECS, Lambda and CodeBuild image configuration through AWS APIs. Reconcile
regional and management cluster inventory with EKS and hosted clusters with the Platform API.

**Test** Flag unapproved registries, unpinned references, missing per-node coverage and conflicting
observations for the same workload. Reject partial metric responses and mark gateway-only results as
corroboration pending trusted ingestion.

### `secret-and-key-rotation`

**KSIs** `IAM-SNU`, `SVC-ASM`

**Evidence** Read Secrets Manager rotation metadata, KMS rotation status and history, ACM renewal and
expiry, IAM key age, and approved metadata for non-AWS machine credentials and hosted-cluster OIDC keys.
Inspect Lambda, ECS and launch configuration for unapproved inline secret settings without retaining
values.

**Test** Reconcile credentials with the private register. Flag unregistered credentials, disabled or
overdue rotation, certificate expiry, and secret material placed directly in workload configuration.
Link a derived secret to the source credential's schedule and verify that rotation refreshes it.
For externally rotated credentials, match the reviewed issuer record to the current secret version and
check the next rotation deadline. Treat a missing record or an unmatched version as incomplete.
Require a reviewed exception for credentials that cannot rotate.

### `security-services-enabled`

**KSIs** `CNA-EIS`, `IAM-SUS`

**Evidence** Read AWS Config recorder status and recording scope, GuardDuty detectors and EKS audit
protection settings, Inspector coverage and ECR scanning configuration, and EventBridge findings routes
and invocation metrics. Check Security Hub where it is declared.

**Test** Require successful Config recording within 24 hours with the required resource types, GuardDuty
EKS audit protection in each in-scope account and region, and Inspector coverage for declared resources.
Reconcile clusters with enabled GuardDuty accounts and regions. Verify the separate EKS audit delivery
path per cluster and working findings routes. Flag unapproved archive filters, missing required coverage
and failed route invocations.

### `service-link-protection`

**KSIs** `SVC-SIN`, `SVC-VCM`

**Evidence** Read the approved flow register and match each flow to ELBv2 listeners and targets, API
Gateway integrations, RDS parameters, ElastiCache TLS and authentication settings, and gateway and
kube-applier resource policies.

**Test** Require the declared protocol, TLS and authentication for each hop. Resource policies must
restrict calls to declared senders. An unprotected hop needs an approved, expiring exception.

### `sign-in-paths-restricted`

**KSIs** `IAM-APM`, `MLA-ALA`

**Evidence** Read IAM SAML and OIDC providers and ELBv2 listener rules in each account. Inspect the
listener action order, issuer and the group-based authorization at the log UI.

**Test** Allow only approved identity providers. Each UI listener must authenticate with the approved
issuer before forwarding, and log UI access must be limited to the approved group. Flag any forwarding
path that bypasses authentication.

### `telemetry-ingest-restricted`

**KSIs** `MLA-OSM`, `SVC-VCM`

**Evidence** Read API Gateway resource and stage policies and integration configuration for the metrics
and logs write routes. Match allowed role ARNs to the declared management-cluster writers and verify the
tenant mapping.

**Test** Each write route must accept only declared writer principals and derive the tenant from the
authenticated identity. Flag user-supplied tenant headers that can override that mapping. CloudWatch
access logs can corroborate the allowed writers.

### `unused-role-permissions`

**KSIs** `IAM-ELP`

**Evidence** Generate and poll IAM service-last-accessed reports for each in-scope role and user. Record
principals too new for the 90-day window. Read Access Analyzer unused-access findings if configured.

**Test** Flag granted services unused for 90 days outside the approved list. An unsuccessful, timed-out
or incomplete report is incomplete evidence for the affected principal.

### `vpc-traffic-rules`

**KSIs** `CNA-MAT`, `CNA-RNT`, `CNA-ULN`

**Evidence** Read EC2 security groups, NACLs, subnets, route tables and endpoint policies, resolve IPv4,
IPv6, prefix lists and security-group references, and read RAM shares and the EKS VPC CNI add-on
configuration.

**Test** Flag unrestricted IPv4 or IPv6 egress, 443-to-anywhere egress outside the approved list, open
default controls, unapproved routes or shares, and full-access endpoint policies. Require the Amazon VPC
CNI add-on to enable network policy. Verify that HCP slot NACLs deny other slots and the primary CIDR
before allowing approved ports.

### `workload-redundancy`

**KSIs** `CNA-OFA`

**Evidence** Render the expected workloads from Git. Read Deployment, StatefulSet and disruption-budget
status through kube-state-metrics, node zone spread from EC2, and HostedCluster availability and etcd
status from the Kubernetes snapshot.

**Test** Require at least two available replicas and a healthy disruption budget for expected workloads,
except approved singletons. Karpenter nodes must span at least two zones, and each hosted control plane
must show high availability with all three etcd replicas healthy.

## Wave 2

### `ci-periodic-jobs`

**KSIs** `CMT-VTD`, `CNA-OFA`, `MLA-EVC`, `RPL-TRC`

**Evidence** Read the declared Prow nightly end-to-end and rebuild jobs. Pin job names to a recorded
openshift/release SHA and collect tested revisions, results, JUnit suites and timestamps.

**Test** Require each expected job to finish successfully within 36 hours, with the expected suites and
nonzero test counts. Compare the rebuild time with the RTO and the tested revision with the allowed lag
from the deployed revision.

### `dependency-vulnerability-alerts`

**KSIs** `SCR-MIT`, `SCR-MON`, `SVC-EIS`

**Evidence** Read GitHub Dependabot alert records, dismissal history and the dependency-graph SBOM.
Compare the ecosystems present with the approved monitor for each, including Terraform and Helm.

**Test** Flag disabled monitoring, an empty or missing SBOM for a declared ecosystem, a high or critical
alert past its deadline, and a dismissal without an attributable human reviewer and reason.

### `github-org-authentication`

**KSIs** `IAM-APM`

**Evidence** Read GitHub organization authentication settings and membership and collaborator records
using organization settings access.

**Test** Verify that every member and outside collaborator with write access is subject to required
two-factor authentication or SAML single sign-on. Record the policy and the scope it actually covers.

### `human-access-roster`

**KSIs** `IAM-AAM`

**Evidence** Read 90 days of CloudTrail AssumeRoleWithSAML events and the identity platform's
role-membership export. Join sessions with roster entries by stable identity.

**Test** Flag subjects who used roles outside the roster and memberships unused for 90 days that were
retained beyond the removal SLA.

### `operator-access-approvals`

**KSIs** `IAM-JIT`

**Evidence** Read the operator service's session, execution and audit records. Join write and break-glass
sessions to their authenticated requester, approver, ticket and end time.

**Test** Each covered session needs an independent approver, a valid ticket reference and a duration
within the approved bound.

### `platform-api-grants`

**KSIs** `IAM-ELP`

**Evidence** Read Cedar authorization grants and their scopes from the Platform API's authorization
DynamoDB tables. Compare grants with the approved role and resource mapping.

**Test** Flag wildcard or administrative grants outside the reviewed list, including grants whose scope
exceeds the declared purpose.

### `repo-secret-scanning`

**KSIs** `SVC-ASM`

**Evidence** Read each repository's GitHub secret-scanning and push-protection settings and open alerts.
Use the approved response deadlines for alert age.

**Test** Require both controls on each in-scope repository. Flag any open alert past its deadline. Record
unavailable repository or alert access as incomplete.

### `running-image-provenance`

**KSIs** `PIY-GIV`, `SCR-MIT`, `SVC-VRI`

**Evidence** For each running digest, resolve OCI referrers and verify signatures and provenance using
approved Konflux, Red Hat and upstream trust roots. Evaluate Konflux attestations with Enterprise
Contract.

**Test** Require valid signatures and provenance for every running digest, including hosted-cluster
payloads. Require the configured scan attestations and an attached SBOM for Konflux images. Flag a
missing or invalid artifact unless covered by an approved exception.

### `running-image-scan-coverage`

**KSIs** `CNA-EIS`, `SCR-MON`, `SVC-EIS`

**Evidence** Reconcile running digests with SBOMs and current vulnerability data for every registry.
Match SBOM packages daily and read registry scan reports where they are available and less than 24 hours
old.

**Test** Each running digest needs a current assessment and a nonempty SBOM. Flag missing coverage and
fixable critical vulnerabilities past the approved deadline. Verify the scanner build and cryptography
for its deployment boundary.

### `trail-digest-validation`

**KSIs** `MLA-OSM`, `SVC-VRI`

**Evidence** Read the required trails through CloudTrail and validate the previous UTC day's digest chain
and log files in S3. Cross-check trail status and StopLogging and DeleteTrail events.

**Test** Flag missing required trails, missing files, digest gaps and integrity mismatches. Validate
delivery and contents in the designated log archive once it is in scope.

## Wave 3

### `authn-context-enforced`

**KSIs** `IAM-APM`

**Evidence** Read IAM role trust policies, CloudTrail federated role assumptions and ALB OIDC settings.
Match SAML session tags or OIDC authentication context to the IdP's approved phishing-resistant value.

**Test** Privileged role trust and sign-in paths must require the approved method, and each covered
assumption must carry evidence of it. If the IdP cannot expose the attribute, record the IdP's
attestation and leave the automated coverage gap open.

### `backup-jobs-observed`

**KSIs** `RPL-ABO`

**Evidence** Match AWS Backup jobs and recovery points to the registered stores. Read backup records from
the hosted-cluster etcd job for that store type. Verify encryption keys and required disaster-recovery
copies.

**Test** Flag failed jobs and stores whose latest successful recovery point is older than its RPO.
Require customer-managed encryption and each off-account copy called for by the register.

### `central-log-delivery`

**KSIs** `CMT-LMC`, `MLA-OSM`

**Evidence** Read subscription filters and exports from CloudWatch Logs and delivered records from the
designated central store. Include all approved audit sources, hosted-cluster logs and any in-scope Loki
streams.

**Test** Each source must reach the central store within its silence limit. Reconcile delivered counts
with the source over the UTC day and flag delivery errors, missing streams and count discrepancies.

### `cloud-inventory-reconcile`

**KSIs** `PIY-GIV`, `SVC-ACM`

**Evidence** Compare native AWS resource enumeration with the AWS Config aggregator, the pipelines'
IaC-managed resource inventory and CloudTrail creator evidence. Read each recorder's health and recording
scope.

**Test** Each expected resource must appear in Config and be explained by IaC or an approved controller.
Require successful recent recorder evidence and coverage of required regional and global resources.

### `cluster-objects-managed`

**KSIs** `CMT-RMV`, `CNA-EIS`, `IAM-AAM`, `PIY-GIV`, `SVC-ACM`

**Evidence** Compare the Kubernetes snapshot with declared Git manifests, Argo CD applications and
tracked controller identities for platform and hosted control-plane namespaces. Read object managers and
reconciliation status.

**Test** Flag unmanaged objects and unapproved manual managers. Require expected Applications to be
synced with prune and self-heal, HostedClusters to reconcile successfully, and ExternalSecrets to be
Ready.

### `cluster-rbac-privileges`

**KSIs** `CNA-DFP`, `CNA-MAT`, `IAM-ELP`, `IAM-JIT`

**Evidence** Read Kubernetes Roles, ClusterRoles and their bindings from the snapshot. Resolve bindings
to the effective rule sets and compare them with scoped, expiring exceptions.

**Test** Flag broad admin, wildcard, cluster-wide Secret read, escalation, binding or impersonation
privileges outside approved scope. Flag grants to anonymous or every authenticated identity and any
expired break-glass binding.

### `hosted-cluster-audit`

**KSIs** `CMT-LMC`, `MLA-LET`

**Evidence** Reconcile the Platform API's live hosted clusters with their kube-apiserver log streams in a
platform-controlled store. Read delivery timestamps and hourly volume for each stream.

**Test** Each live hosted cluster must deliver audit events within the allowed delay and show evidence in
each hour. Require a destination whose write access is restricted to the platform.

### `hosted-cluster-encryption`

**KSIs** `SVC-SIN`

**Evidence** Read the HostedCluster secretEncryption configuration from the Kubernetes snapshot and
enumerate associated CSI volumes in EC2. Reconcile the two inventories by owning cluster.

**Test** Require KMS-backed secret encryption and customer-managed keys on the cluster's volumes. Flag
mismatches and mark an unresolved cluster-to-volume association incomplete.

### `iac-drift-reconcile`

**KSIs** `CMT-RMV`, `CNA-EIS`, `SVC-ACM`

**Evidence** Read scheduled Terraform plans and output records in CodePipeline for every platform,
bootstrap and internal root. Compare pipeline definitions with the rendered Git spec. Verify the hashed
plan summary recorded before apply and read the exported resource inventory.

**Test** Require a successful drift run within 24 hours. Any drift must be explained and reconciled
through the approved apply or revert path within that window. Flag definitions that diverge from Git and
missing plan or inventory evidence.

### `namespace-network-isolation`

**KSIs** `CNA-MAT`, `CNA-RNT`, `CNA-ULN`, `SVC-VCM`

**Evidence** Read namespace, pod, NetworkPolicy and Service objects from the Kubernetes snapshot,
including hosted control-plane namespaces. Use [vpc-traffic-rules](#vpc-traffic-rules) to confirm that
the network plugin has policy enforcement enabled and [network-path-probes](#network-path-probes) to
verify connectivity on the tested paths.

**Test** Require default-deny ingress and egress for namespaces with workloads, isolate hosted control
planes, and restrict gateway-backed workloads to their declared paths. Flag unapproved externally exposed
Services. Metrics can corroborate observed scope.

### `node-os-vulnerabilities`

**KSIs** `SCR-MON`, `SVC-EIS`

**Evidence** Read Inspector v2 coverage and findings for running EC2 nodes. For an unsupported node OS,
match each running AMI to its build-time scan and findings.

**Test** Each node needs recent scan evidence, with active Inspector coverage and a scan within 24 hours
when supported. Flag uncovered nodes and fixable critical findings past their deadline.

### `privileged-alert-followup`

**KSIs** `IAM-SUS`

**Evidence** Join dated privileged-identity violations from the compliance runner to CloudTrail
containment events or attributable incident closure records. Use the approved responder roster and SLA.

**Test** Require each alert to have verified containment or a closure by a named human responder within
the agreed window.

### `protection-effectiveness-probe`

**KSIs** `CNA-RVP`

**Evidence** Run scheduled, enrolled test requests against the declared REST APIs and telemetry write
route. Compare the response codes with the access-log records for the same requests.

**Test** Unsigned requests must receive 403 and an enrolled burst above the limit must receive 429. Flag
unexpected responses or missed runs.

### `restore-drill-results`

**KSIs** `RPL-TRC`

**Evidence** Read AWS Backup restore tests and hosted-cluster etcd drill results. Correlate recovery
points, CloudTrail initiation and resource availability with a validation record stored outside the drill
job's write access.

**Test** Each store needs a successful drill within its interval. Verify RTO, RPO and restored data or
service checks, and corroborate cleanup of scratch copies.

### `security-findings-triaged`

**KSIs** `CNA-MAT`, `CNA-RNT`, `CNA-RVP`, `IAM-SUS`, `MLA-RVL`, `SVC-EIS`

**Evidence** Collect GuardDuty, Inspector and declared Security Hub findings, CloudWatch alarm
transitions and their CloudTrail or incident history. Verify delivery and acknowledgment of the scheduled
sample finding.

**Test** Require attributable triage with a reason within the SLA and closure or an approved exception by
the severity deadline. A stale feed or missing notification sample is incomplete.

### `suspicious-activity-response`

**KSIs** `IAM-SUS`

**Evidence** Join GuardDuty findings, EventBridge delivery, containment records from AWS, the IdP and
operator service, and scheduled drill results. Include each declared privileged-principal class.

**Test** A high-severity finding must trigger verified containment within the SLA. Require a working
route and a periodic drill for each class, such as revoking a session or removing an EKS grant. Flag
unreasoned archive actions and missed drills.

### `workload-privileges`

**KSIs** `CNA-DFP`, `CNA-EIS`, `CNA-IBP`, `CNA-MAT`

**Evidence** Read pod security contexts, namespace Pod Security Admission labels and
ValidatingAdmissionPolicy bindings from the Kubernetes snapshot. Compare workload settings with the
applicable Pod Security Standards and scoped exceptions.

**Test** Flag privileged settings, host namespaces or hostPath, unapproved capabilities, root execution
or missing seccomp. Flag absent enforcement labels or policy bindings and expired exceptions.
