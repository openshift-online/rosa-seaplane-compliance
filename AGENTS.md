# ROSA Seaplane Compliance - Claude Instructions

Layout and commands are in [README.md](README.md); how to write a check is in
[docs/adding-a-check.md](docs/adding-a-check.md). Each check lives in
`checks/<id>/` (`check.yaml`, `collect`, `schema.cue`, `policy.rego`, tests and
fixtures); shared source readers live in `collectors/`.

## Rule: checks are certification-agnostic

This project's checks will be reused across multiple certifications
(FedRAMP 20x Class C, Canadian Protected B/ITSG-33, others later), not just one.
Keep a check's `id`, `title`, `description`, collector, `schema.cue` and
`policy.rego` framework-neutral: never put a certification's vocabulary or IDs
in them.

Framework-specific identity (KSI IDs, NIST controls, ITSG-33 controls, etc.)
belongs only in the `requirements` list of `check.yaml` and in `sdr/`. Adding a
certification should mean adding requirement entries and that certification's
own records, never changing a check's collector, schema or policy.

## Rule: Rego policies are source-neutral when they can be

Keep Rego policies (`checks/<id>/policy.rego`) neutral to the evidence source
(GitHub, GitLab, AWS, etc.). The source-specific gathering belongs in
`collectors/` and the check's `collect`, which normalize into the shape
described by `schema.cue`; adding a source should mean adding a collector, not a
new policy.

When a policy cannot stay neutral and leaks a source's vocabulary, name the check
(and so its directory and Rego package) for that source, e.g.
`github-default-branch-merge-review` with package
`checks.github_default_branch_merge_review`, so the coupling is explicit.

## Rule: the repository is public

Never commit credentials, account IDs, ARNs containing account IDs, personal
logins, internal hosts, raw evidence or generated reports. Fixtures use
synthetic values.

## Rule: we're a stakeholder in complytime and complypack, not just a consumer

This project's checks are meant to run on the `complytime`/`complyctl` and
`complypack` tooling (https://github.com/complytime/complytime and
https://github.com/complytime/complypack). That integration is currently parked;
[docs/gemara-complyctl.md](docs/gemara-complyctl.md) explains why, and the
contract the checks must keep so it stays cheap to bring back. Do not break that
contract.

We have influence over those tools' direction. When we hit a gap, rough edge, or
missing feature in that tooling, default to contributing the fix/feature
upstream to those repos rather than just working around it locally.
