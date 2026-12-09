# Add a check

See the [collector source index](collectors.md) for existing readers and where to document a check.

1. Create `checks/<id>/`. In `check.yaml`, set `id`, a neutral `title`, `kind`, `targets`, `frequency`, `requirements`, `description`, `limits` and `rules`. Each requirement has a dataset ID and a `why`. Each denial rule has a title, a fix and a kind of `violation` or `incomplete`. The per-target timeout defaults to 30 minutes.
   Use a short title that names the subject and one or two sentences explaining what the check observes. Put scope exceptions in `limits` and corrective actions in the rule’s `fix`.
   An account check can set `account` to a logical account name from the environment, such as `regional`.
2. Write executable `collect <target-name>`. It runs from the repository root. Read `RSC_ROOT`, `RSC_ENV`, `RSC_CHECK`, `RSC_TARGET` and `RSC_OUT`. Event checks receive `RSC_DATE`. AWS targets receive `RSC_ACCOUNT` and the read-only `AWS_PROFILE`. Target types are `repos`, `accounts`, `pipelines` and `clusters`.
3. Write one JSON document to `RSC_OUT` with `check`, `target`, `collected_at` (UTC seconds ending in Z), and `covers_date` for event checks. Normalize source data in the collector. Describe the evidence shape in `schema.cue`. Fail with a nonzero exit and a reason on stderr when collection fails.
4. Write `policy.rego` in `package checks.<id_with_underscores>` using `import rego.v1`. Define `applies if input.check == "<id>"` and guard every denial with it. Return strings ending in `[rule: <id>]`. Use the existing `with_rule` convention. Explain any gaps in `check.yaml`.
5. Include `policy_test.rego`, `fixtures/pass.json`, `fixtures/fail.json` and fake-service collector tests for success, failure and incomplete reads. Use synthetic targets.
6. Run `make test`. With access, run `make run CHECK=<id>` and inspect its run folder. Write any explanation of a requirement in `sdr/`. The builder finds the check through `requirements`.

## Mistakes we already made

- Judge the required contexts on the last commit. The overall GitHub status rollup includes Tide and unrelated pending or neutral contexts.
- Prow approval uses labels and non-author commands before the merge. Read comments and review bodies. GitHub's review decision alone misses these approvals.
- Page merged pull requests by update time until the earliest update is older than the UTC day.
- A private repository needs Commit statuses read. Treat required check runs the token cannot see as incomplete.
- Handle missing evidence and unreachable targets explicitly. A complete day with zero events can pass.
- CloudTrail LookupEvents accepts one filter at a time, up to 50 events per call, at two calls per second per account and region. It covers 90 days of management events. Filter by key or user. Drop events exactly at the exclusive end of the day.
- Guard every Rego denial. Every policy can be evaluated against another check's fixture.
- In Bash, capture the command status immediately. After an `if`, `$?` can be zero. Commands inside functions called by `if` need explicit error handling.
- Build fake account IDs at runtime. Random hashes can contain runs of account-length digits.
- IAM rejects parentheses and semicolons in tag values. The role tool checks tags before applying them.
- Use the tested SigV4 helper for metrics queries. Spaces and commas in query strings can invalidate signatures produced by curl.
- Renew expired Kerberos tickets with `kinit`. Keep mock AWS credentials out of live runs.
- Investigate failing checks against the source evidence. Preserve real findings.
