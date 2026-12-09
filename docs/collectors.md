# Collectors

Start with the check’s executable `collect`. The runner calls it once per target, validates its JSON against `schema.cue`, and passes the evidence to Conftest. Event checks select a UTC day. State checks observe the source at collection time.

The [event window](../lib/day_window.py) includes the start of the selected UTC day and excludes the next midnight. It defaults to yesterday with a 120-minute settling period. Use `RSC_DATE` to select a completed day within the 90-day history window.

## Source collectors

| Source | Code | Evidence returned |
|---|---|---|
| AWS IAM | [iam.py](../collectors/aws/iam.py) | Credential reports, users’ access keys, root key presence and last-use records |
| AWS IAM policy metadata | [iam_policy.py](../collectors/aws/iam_policy.py) | Direct administrator grants, action exclusions, trust policies and configured session duration |
| AWS IAM service activity | [iam_access.py](../collectors/aws/iam_access.py) | Role and user inventory, paginated last-access reports, and configured unused-access findings |
| AWS CloudTrail | [cloudtrail.py](../collectors/aws/cloudtrail.py) | Regional event samples for a key or the root user, with counts and search coverage |
| AWS role sessions | [sts_activity.py](../collectors/aws/sts_activity.py) | Regional and global session issuance, caller identity, session lifetime and scan coverage |
| AWS CodePipeline | [codepipeline.py](../collectors/aws/codepipeline.py) | Pipeline executions and applied revisions |
| AWS CloudWatch Logs Insights | [logs_insights.py](../collectors/aws/logs_insights.py) | Completed query rows and scan statistics for one approved log group and time window |
| AWS CloudWatch metrics | [metric_counts.py](../collectors/aws/metric_counts.py) | Daily request and ingestion counts for a complete UTC window |
| GitHub and Prow | [commits.py](../collectors/github/commits.py), [repository.sh](../collectors/github/repository.sh), [prow_tide_gate.py](../collectors/github/prow_tide_gate.py) | Merged commits, ancestry comparisons, PR reviews, required statuses, branch protection and Tide configuration |
| Baseline registers | [registers.py](../collectors/github/registers.py) | Active entries, expiry status, declared scope and file provenance at a pinned private GitHub revision |
| AWS network configuration | [network.py](../collectors/aws/network.py) | Public REST API stages and domain mappings, security-group rules, and VPC gateway endpoint routes and policies |
| Public endpoint protections | [dos.py](../collectors/aws/dos.py) | Public stages, load balancers and content distributions, with rate and managed protection settings |
| Telemetry ingress | [telemetry.py](../collectors/aws/telemetry.py) | Deployed write-route authentication, resource policy role bounds and tenant routing |
| Platform sign-in | [sign_in_paths.py](../collectors/aws/sign_in_paths.py), [ui_authentication.py](../collectors/ui_authentication.py) | Deployed federation and listener actions, plus UI authentication configured in Helm |
| Dependency updates | [dependency_updates.py](../collectors/github/dependency_updates.py) | Dependency inventory, updater configuration and pull request history |
| Infrastructure policy | [iac_configuration.py](../collectors/iac_configuration.py), [iac_gate.py](../collectors/github/iac_gate.py) | Pinned Terraform and chart inputs, rendered workloads, and required merge checks |
| AWS Certificate Manager | [acm.py](../collectors/aws/acm.py) | Attached certificate inventory, expiration, and managed renewal status |
| AWS storage encryption | [storage_encryption.py](../collectors/aws/storage_encryption.py) | EBS encryption defaults and volume settings, and the KMS key class for DynamoDB tables |
| AWS DynamoDB | [dynamodb.py](../collectors/aws/dynamodb.py) | Regional table inventory and table metadata for encryption and resilience checks |
| AWS credential rotation | [credential_rotation.py](../collectors/aws/credential_rotation.py) | KMS automatic rotation and Secrets Manager schedule metadata |
| AWS EKS | [eks.py](../collectors/aws/eks.py) | Cluster discovery and description, with expected cluster names derived from configured log groups |
| EKS audit events | [eks_audit.py](../collectors/aws/eks_audit.py) | Scoped CloudWatch audit coverage and normalized activity evidence |
| AWS boundary discovery | [boundary.py](../collectors/aws/boundary.py) | Account identity, region availability, clusters, and pipelines |
| AWS S3 policy exposure | [s3_policy.py](../collectors/aws/s3_policy.py) | S3 bucket inventory and the provider's public policy classification |
| Prometheus through AWS API Gateway | [prometheus.py](../collectors/prometheus.py), [gateway.py](../collectors/aws/gateway.py), [sigv4.py](../collectors/aws/sigv4.py) | Instant and range query results from the regional metrics gateway |
| CloudTrail change logging | [change-logging collector](../checks/change-logging/collect) | Trail status, management event selectors, and the metric filter and alarm on each trail's CloudWatch Logs destination |

Each source collector can be called independently of a check. For a single-source example, [no-long-term-keys/collect](../checks/no-long-term-keys/collect) reads an IAM credential report, takes its normalized list of principals, and adds the target and collection timestamps.

A check can instantiate `RegisterReader(Gh(), config["records"])` once, with `config` from
`environment.load()`, then call `read(name, environment=config["name"])` for `entry-points` and
`network-paths` at the same configured branch revision. The reader validates the files and records the
repository, branch, revision, path and blob. Treat a `RegisterError` as incomplete evidence.
`records.branch` defaults to `main` when omitted or empty. The repository checks automatically
include the configured repository and branch and report their findings independently of the network
results. The runner stores the results under `runs/`.
[`merge-gate-enforced`](../checks/merge-gate-enforced/check.yaml) follows the latest write to
each baseline file and its `OWNERS` file back to a Tide merge and verifies the Prow labels
and independent `OWNERS` approval at merge time. [`merges-approved`](../checks/merges-approved/check.yaml) audits non-author review
and required CI for PRs in its UTC window.
Each YAML scope groups entries by environment, account, and region. The reader fills in those fields
for check consumers. Entry-point DNS settings give the expected custom hostnames and whether an API
Gateway default endpoint may serve traffic. Apply entries only within their declared scope and retain
`provenance` with the result. An entry with an `expires` date stops authorizing the resource or path
at midnight UTC on that date.

Additional reviewed records use these fields and files in the private register directory.

- An entry point can carry a `dos-exception` with a reason and UTC expiry. A telemetry entry can
  list `telemetry-writers` with the route, exact role ARN and assigned tenant for each writer.
- `iam-activity.yaml` declares audit-log reader roles per account and records time-bounded
  session paths by stable role and actor ID. It can also record unused-permission exceptions.
- `identity-providers.yaml` records approved federation providers, UI group mappings and the
  identity provider's evidence for group restrictions on the log UI client.
- `iac-exceptions.yaml` records reviewed infrastructure policy exceptions by repository, rule,
  subject and expiry.

[The network evidence builder](../collectors/network_baseline.py) uses `entry-points` for
[`network-exposure`](../checks/network-exposure/check.yaml) and `network-paths` for
[`vpc-traffic-rules`](../checks/vpc-traffic-rules/check.yaml) and
[`service-link-protection`](../checks/service-link-protection/check.yaml). Each check compares
only the resource types and paths it supports. Missing scope or unreadable configuration
produces incomplete evidence. A DynamoDB gateway endpoint and route establish a configured path.
An endpoint policy that explicitly denies insecure transport establishes TLS enforcement for that path.

Logs Insights queries select their own evidence fields or aggregate counts. Use `aggregate=True` for
aggregation queries and split busy windows when the service caps event rows. A completed query can
return zero rows. The caller must establish log delivery and window coverage before judging the result.

For a check that combines sources, [long-term-key-use/collect](../checks/long-term-key-use/collect) selects the account, regions, and event window. Its [evidence builder](../checks/long-term-key-use/iam_key_usage.py) joins IAM’s key inventory and last-use records to CloudTrail events. A failed regional lookup is recorded as incomplete coverage. The [Rego policy](../checks/long-term-key-use/policy.rego) evaluates the resulting evidence.

## Where to make a change

| Change | Location |
|---|---|
| Add an API read, handle pagination, or normalize a source response | The service module under `collectors/`. AWS readers share [client.py](../collectors/aws/client.py) for profile selection, throttling retries and error handling. |
| Select the target, time window or sources for a check | `checks/<id>/collect`. A complex join or time-series calculation can live in a Python module beside it. |
| Explain the purpose, covered requirements, limits and remediation | `check.yaml` fields `description`, `requirements`, `limits` and `rules`. Python evidence builders that publish limitations read the same `limits` list. |
| Change the evidence fields or the conditions that produce a finding | `schema.cue` describes the evidence. `policy.rego` defines denials. For checks using derived fields, follow the entry point to their calculation. |
| Exercise edge cases | Source parser and request-signing tests in `tests/`, fake-service tests beside each check for the executable collector, and Rego tests and fixtures for policy behavior. Run `make test`. |
