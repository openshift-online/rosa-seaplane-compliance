# Credentials

`make test` uses local fixtures. `make sync` reads public FedRAMP data over HTTPS. Live runs need read access to the selected targets.

## GitHub

Create a fine-grained personal access token for the repositories listed in `environments/<env>.yaml`, including the private platform repository. Use the organization as the resource owner. Grant read access to Administration (branch protection), Pull requests, Commit statuses, Contents (branches and comparisons), and Metadata. The collectors also read public Prow configuration. Use a short expiration and keep the token in your shell's secret store or the ignored `.envrc`. Set `GITHUB_TOKEN` for `gh`. Check for a conflicting `GH_TOKEN` if access differs from the token you selected.

Fine-grained tokens expose commit statuses on private repositories. When a required check run cannot be read, the merge policy records incomplete evidence. An unreadable repository produces a target error in `results.json`. The remaining targets still run.

Baseline files use the repository, branch, and directory under `records` in the environment
definition. An empty or omitted branch uses `main`. The reader uses repository metadata, Git
references, and file contents. The branch protection and merge checks include the configured source
automatically. The verification CLI prints counts and the source revision.
A local validation checks a proposal's schema and scope before review.
The branch protection check also reads the baseline repository's commit history, pull requests,
changed files, issue timelines and comments for Prow approval evidence.

```sh
python -m tool registers validate ../rosa-seaplane-internal/compliance/registers/entry-points.yaml
python -m tool registers verify entry-points --env integration
```

## AWS

Run `kinit` before collection. A ticket usually lasts about ten hours. Renew it if the collector reports “Kerberos authentication failed”.

The runner sets up one temporary AWS config for the run. It reads the logical accounts and regions from `environments/<env>.yaml` and resolves account IDs from the sibling `rosa-seaplane-internal/infra/accounts/<snapshot>/terragrunt-accounts.json`. It uses the sibling `rosa-seaplane/scripts/dev/cached_saml_credentials_process.py` through `uv` for the SAML login. Override the checkout with `RSC_SEAPLANE_REPO` or the snapshot file with `RSC_ACCOUNTS_FILE`.

Each AWS target uses its account's `rsc-<account>-ro` profile. These profiles chain from the platform admin login into the compliance read-only role. The temporary config is removed after the run. Keep exported AWS mock credentials out of the collection shell.

### Admin-only role setup

The role definition and reasons for each permission are in [aws-readonly-role.yaml](../environments/aws-readonly-role.yaml). The role exists in integration. Stage requires separate setup by an authorized administrator.

```sh
python -m tool aws-role plan --env stage
python -m tool aws-role apply --env stage --yes
python -m tool aws-role verify --env stage
```

Use `--account <logical-name>` for a single account. Removal is a separate manual command, `python -m tool aws-role delete --env stage --yes`. Regular collection never runs either write command.

### Logs Insights

Each account's `log-query-groups` in the environment YAML lists the exact groups its role can query
in each region. After applying the updated role in integration, `aws-role verify` runs a five-minute
count query against each configured group and simulates denial for an unlisted group. The regional
and `management-mc01` accounts own the declared integration groups. EKS query permissions are at
log-group scope. A check that needs only audit events filters for the audit streams.

```bash
python -m tool aws-role plan --env integration --account regional
python -m tool aws-role apply --env integration --account regional --yes
python -m tool aws-role verify --env integration --account regional
```

Repeat for `management-mc01` to verify its EKS group.

### ZOA execution records

The `zoa-execution-tables` map in the environment definition names the account, region and table
that hold ZOA execution records. `cluster-direct-writes` uses that account's compliance role
for execution metadata. Each cluster's own role reads its EKS audit stream.

The grant allows `dynamodb:GetItem` for selected metadata on the declared table. When the table
uses a KMS key, `aws-role apply` resolves that key from the table and grants `kms:Decrypt` through
DynamoDB for that table's encryption context. `aws-role verify` checks the metadata read, denial
of a full-item read, and denial of a read of action parameters.

### Organization trail archive

Set `RSC_AUDIT_ARCHIVE_ROLE_ARN` and `RSC_AUDIT_ARCHIVE_BUCKET` in the private
environment used for `aws-role plan`, `apply`, `verify`, and `make run`. The archive
owner provides a role that trusts the central account's compliance role and can
read the public-access block, policy status, and ACL of the named bucket.
`aws-role apply --account central` grants assumption of that exact role. The
collector reads the shared bucket once under the central target and supplies the
role's account ID as the expected bucket owner. Each account collects its own
trail configuration and bucket settings for its other trails.

## Local trust center

`make push` needs local filesystem access. Set `TRUSTCENTER_DIR` to change the storage directory. Restrict access to its private side. If shared artifacts have a published address, set `TRUSTCENTER_BASE_URI` before running `make sdr` to include links to them.
