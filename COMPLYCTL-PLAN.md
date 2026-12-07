# Re-wiring Gemara and complyctl: analysis and implementation plan

Written 2026-12-01. Proposed integration for ROSA Seaplane's FedRAMP 20x Class C evidence and SDR workflow.

## 1. Short version

- **Trust Center handoff.** ROSA authors the checks and Rego. The proposed integration generates
  Gemara content from those checks and produces per-target Layer 5 EvaluationLogs with complyctl.
  Confirm the accepted format, scan ownership, and delivery destination with the Trust Center team.
- **FedRAMP reporting.** Supply the Class C SDR in JSON and human-readable formats with traceable
  evidence references. The existing SDR builder combines results with check mappings, narratives,
  coverage gaps, and historical metrics. Reuse it for results from complyctl.
- **Current output.** The runner writes `results.json` and the repo builds the SDR. The integration
  would add Gemara artifacts and scan output for the evidence handoff.
- **Recommendation: make complyctl the evaluator, and its L5 EvaluationLog the official result of every
  run.** Keep everything that works today and build the SDR *from* the L5 logs:
  - **Kept:** collectors, `check.yaml`, Rego, CUE schemas, fixtures, the SDR texts in `sdr/`, history and
    metrics, the report.
  - **Generated from `check.yaml`, never written by hand:** the Gemara catalogs, policies and mappings.
  - **The handoff becomes:** L5 logs, plus OSCAL and SARIF for free, plus an SDR JSON derived from those
    logs.
- **It works today, with caveats.** The fixture experiment used local complyctl, complypack and OPA
  provider builds (section 4):
  - **One complyctl target per repo or account gives a separate L5 log per target**, and the logs pass
    the Gemara v1.6.0 schema. Per-target results are not a blocker.
  - **Caveat 1: only the first denial survives.** Each requirement on each target keeps one message.
  - **Caveat 2: no "incomplete".** Incomplete evidence, and a Rego `warn`, both come out as `Failed`.
  - **Caveat 3: missing evidence is a false pass.** A target missing one check's evidence reports
    `Passed`.
  - **Caveat 4: a stale cache.** Adding targets breaks the scan until you regenerate.

  None of these block adoption: a thin wrapper fixes each one (section 6). Each is also a small upstream
  fix we should contribute (section 8).
- **Upstream has nothing for FedRAMP 20x.** No KSI catalog, no SDR export, no trust center component,
  and no push from complyctl to anywhere. The L5 → SDR step is ours to build, and to offer upstream.
- **A registry is needed only at pack time.** complyctl can scan from a local OCI layout.
- **Confirm delivery with the Trust Center team.** Section 9 lists the open questions,
  including where to deliver the logs while the long-term ingestion path is being established.

## 2. Trust Center handoff

The proposed handoff includes per-target Gemara EvaluationLogs as supporting evidence and the
FedRAMP SDR in JSON and human-readable formats for publication. The SDR should link to the
scan artifacts through URIs that authorized reviewers can resolve. Confirm which artifacts the
Trust Center can ingest and who owns scanning, transport, and SDR generation before delivery.

What FedRAMP itself requires:
- **CDS-CSO-UTC:** the provider must use a trust center to share its Certification Data.
- **CDS-TRC-HMR and CDS-TRC-PAC:** the data must be available in human- and machine-readable form, with
  programmatic access.
- **Both FedRAMP formats and Gemara can be certification data.** "FedRAMP Certification Data" (FRD-CRD,
  FRD-ART) covers every artifact, not just the FedRAMP-format JSONs.
- **The SDR can link to the logs.** `ksiEvidence[].evidenceLocation` in the SDR schema is a URI, and
  `evidenceType` allows `Log` and `Report`.

## 3. What we produce today, and what complyctl would add

| Today (after PR #13) | With complyctl |
|---|---|
| `runs/<day>/<run>/evidence/<type>/<target>/<check>.json` | Same facts. The runner now writes one folder per target (section 6.2). |
| `results.json`: one result per check and target (`pass`, `fail`, `incomplete`, `error`), every denial message | **One Gemara L5 EvaluationLog per target**: the official result. `results.json` stays as an index derived from the logs. |
| `findings.md` | Same, built from all the denials (section 6.4). |
| Nothing | One OSCAL assessment-results file and one SARIF file per target, from the same scan. |
| `out/sdr.json`, `sdr.html`, `metrics.json` | Same files, built from the L5-backed results. `ksiEvidence` links to the L5 logs. |
| Gemara catalog, policy, mappings: none | Generated from `checks/*/check.yaml`. A complypack is published with the Rego and the CUE schemas. |

## 4. Experiment results (2026-12-01)

### Setup

- **Versions:** the builds already on this laptop.
  - complyctl `v1.2.1-0.20261123090651-a0420edf0aae`, a `main` build.
  - complypack `v0.1.1-0.20261123090947-c2e310124ece`.
  - The OPA provider installed is `v0.3.1-0.20261109102156-5d7352fc8dff+dirty`. That is a local build,
    **not** the v0.3.0 named in `docs/gemara-complyctl.md`.
  - conftest v0.71.1.
- **Inputs:** two checks (`merge-gate-enforced`, `merges-approved`), the committed fixtures, the local
  registry on port 5050.
- **Isolation:** `XDG_DATA_HOME` was pointed at a scratch directory. Everything lives in
  `/tmp/rsc-spike/`, which you can delete.

### Findings

| # | Question | Result |
|---|---|---|
| 1 | Per-target results? | **Yes, with one complyctl target per evidence target**, each with its own `input_path` folder. A single `complyctl scan --policy-id X` writes one EvaluationLog, one OSCAL file, one SARIF file and one Markdown report **per target**, and each target gets its correct pass or fail. With one target pointed at the whole evidence tree, all repos collapse into one result: that is where the old "one result per AR" came from. |
| 2 | Exit code when requirements fail? | **0.** The help says "0 Scan completed (findings are reported, not errors), 1 Operational error". This refutes the old doc's "exits non-zero when a requirement fails". |
| 3 | Do all denials survive? | **No.** A fixture with 10 denials gives **one** message, the first. That holds in L5 (`message`, `description`), OSCAL and SARIF alike. `steps` repeats the input path 10 times and `evidence.payload` is empty. The provider's internal results file (`.complytime/opa/results/*.json`) does have every finding, with its `filename`, but complyctl drops them. |
| 4 | Does "incomplete" survive? | **No.** An incomplete-only denial becomes `Failed`. Rewriting it as a Rego `warn` **also** gives `Failed`. Gemara's result enum has `Needs Review`, `Unknown` and `Not Run`, but the OPA provider never emits them. |
| 5 | Missing evidence? | **A false `Passed`** when the target folder has other checks' files but none for this check: the guard makes the policy vacuous. A completely empty folder gives an operational error (exit 1, "no eligible input"). |
| 6 | Adding targets to `complytime.yaml`? | **Breaks the scan:** "Reusing generated artifacts… unchanged since last generate", then "target is missing from generate index", exit 1. `complyctl generate --policy-id X` fixes it. This is a new upstream bug. |
| 7 | Changed evidence at the same path? | Read fresh on the next scan. Only generation is cached. |
| 8 | Is the complypack cache shared? | **Yes, and it collides.** It lives at `~/Library/Caches/complytime/complypacks/<evaluator>/<version>/`, keyed by evaluator and the complypack.yaml `version` only, **not** by pack id or digest. My experiment pack (`opa`, `0.1.0`) overwrote the cached old rosa-seaplane pack, which also declared `opa`, `0.1.0`. I deleted that cache folder afterwards, so the next `complyctl get` downloads again. Upstream bug. |
| 9 | Schema-valid? | **Yes.** The L5 log passes `cue vet -d '#EvaluationLog' github.com/gemaraproj/gemara@v1.6.0` (a deliberately broken copy fails), as do the generated `#ControlCatalog` and `#Policy`. The log declares `gemara-version: v1.5.0`. |
| 10 | What leaks into the output? | The absolute input path (`/Users/...`), `Collected on host "<hostname>"` (plus the machine-id when `/etc/machine-id` exists), and `file:///scan` in SARIF. Our `tool/leaks.py` rejects `/Users/` and `file://`. Run in a container or CI with neutral paths, and set `COMPLYTIME_MACHINE_ID_FILE`. |
| 11 | Can policies load without a registry? | **Yes, at scan time.** With digest-pinned URLs in `complytime.yaml`, `complyctl get --from-oci-layout <dir>` imported both artifacts and the scan worked with the registry container **stopped**. Local Gemara files are not accepted, only OCI. `oras push --oci-layout` writes the policy straight into a layout. Only `complypack pack` still needs a registry: it can only push. An ephemeral local registry at pack time is enough. |

### Upstream state as of 2026-12-01

- **Versions:**
  - complyctl: latest release v1.2.0 (2026-11-06). `main` at `7f0724b0` (2026-11-30) differs from the
    installed build only by dependency and CI bumps.
  - complypack: v0.1.0, no feature work since.
  - Gemara: v1.6.0. `main` has an unreleased **breaking** Policy change (#566), so pin v1.6.0.
- **OPA provider:**
  - Still flagged testing-only.
  - Latest release v0.3.0. `main` is 78 commits ahead, with unreleased breaking changes (input
    exclusion, retained `conftest.json` evidence).
  - `main` is Linux-only now: it has `_linux.go` files with no macOS counterpart, and releases are
    built for Linux only.
  - The installed build is a dirty local build. **Pin a clean v0.3.0 or a clean commit.**
- **Why there is no "incomplete":** the result vocabulary is limited **in complyctl itself**. The
  provider gRPC enum is PASSED/FAILED/SKIPPED/ERROR, mapped to Passed/Failed/Not Applicable/Unknown, so
  complyctl can never produce `Needs Review`. The provider turns both `deny` and `warn` into fail, and
  gives a synthetic `Passed` to any requirement with no findings.
- **Generation index:** still keyed by input path in v0.3.0 and `main`, so two policies over one
  `input_path` overwrite each other. No upstream issue exists. The design in section 6 never points two
  policies at one folder, so it is not affected.
- **Log identity and version:** `metadata.id` and the reference-ids in the L5 log are the **OCI
  repository path**, not the Gemara policy id. `gemara-version` is stamped `v1.5.0`.
- **Output formats:** OSCAL is version 2.0.0 (one finding per control, an observation per requirement).
  SARIF leaves out passed requirements.
- **No push anywhere:** complyctl removed its OTLP export (complyctl#606), and ComplyBeacon (renamed
  `complytime-collector-components`, "not ready for production") gets nothing from complyctl.
- **The closest upstream sink** is the `complytime-core` ingest proof of concept. It takes one **JSON**
  EvaluationLog per subject, with header `X-Subject-ID` equal to `target.id`, so per-target logs written
  with `--log-format json` are the right unit.
- **Nothing in the complytime, complytime-labs or gemaraproj orgs** mentions FedRAMP 20x, KSIs, SDRs or a
  trust center. There is no public Gemara KSI catalog, and no public tool that turns Gemara or L5 logs
  into an SDR.
- **Earlier claims, re-checked:**
  - complypack has no glob, and the int-vs-float64 bug is still present. Neither has an upstream issue.
  - `${VAR}` is expanded only in target variables, by design.

## 5. Options considered

| Option | What it means | Verdict |
|---|---|---|
| **A. complyctl is the evaluator (recommended)** | complyctl's L5 log is the official verdict of every run. Our SDR, metrics and report are derived from it. Gemara content is generated from `check.yaml`. | Produces the proposed ComplyTime handoff and supplies scan results to the SDR builder. Costs a registry and the tool installs, plus wrapper code for the caveats until upstream fixes land. |
| B. Side adapter (the `borrar/` draft) | Keep `conftest` as the evaluator. An opt-in `make gemara` re-scans a finished run and compares. | Two sources of truth, and the Trust Center would get a log that is not what our SDR is based on. Fine as a demo, not as the handoff. |
| C. Write L5 ourselves | Turn `results.json` into a Gemara EvaluationLog with our own code, no complyctl. | Keeps full detail with less tooling. Use as a fallback if the Trust Center accepts EvaluationLogs generated by the runner. |

## 6. Recommended design (option A)

### Where each Gemara layer comes from

| Layer | Source and owner | Artifact or workflow |
|---|---|---|
| **L1 · Guidance** | ProdSec supplies the Class C guidance catalog. Confirm the catalog and revision in decision 4. | Pin and reference the inherited catalog. If it is unavailable, generate `ksi-guidance.yaml` from the Class C statements in `fedramp/rules.json` and record the dataset version and commit from `fedramp/SOURCE.yaml`. |
| **L2 · Controls** | ROSA maintainers author each check in `checks/<id>/check.yaml`. | Generate one control and one assessment requirement (AR) per check, with stable IDs. Use the check description for the control objective, title for the AR text, and target type for applicability. |
| **L3 · Policy** | The check definitions supply target type, frequency, and kind. The adapter supplies the OPA executor and evaluation-method overrides. | Generate one policy per target type. Each policy imports the L2 catalog and schedules the applicable ARs. |
| **L4 · Sensitive activities** | Merges, deployments, credential use, and cluster operations happen in the monitored environments. ROSA collectors observe those activities. | The existing runner writes validated JSON to `evidence/<type>/<target>/<check>.json` in the completed run. Gemara has no separate L4 document schema. [Runner layout](README.md#what-we-generate-today) |
| **L5 · Evaluation** | The OPA provider evaluates the existing per-check Rego against the target's evidence. The complypack binds each Rego package to its AR. | complyctl will emit an EvaluationLog per target. The runner's diagnostic results retain the full denial list and distinguish incomplete evidence from violations as described in §6.3. |
| **L6 · Enforcement** | A merge gate or remediation system supplies a record when it takes action. | Deferred. A future EnforcementLog would cite the system's record of the target, action, time, and outcome. |
| **L7 · Audit and continuous monitoring** | ROSA builds the SDR and KSI metrics from check results and history. Assessors supply independent audit judgments. | The SDR and KSI history support review today. A future Gemara AuditLog would require assessor-authored conclusions and evidence references. [SDR authoring guide](SDR.md) |

**L2 → L1 mapping.** Generate a Gemara MappingDocument from each check's `requirements[]`.
Use the L2 AR as the source, the inherited L1 guideline as the target, `supports` as the
relationship, and `why` as the rationale. Resolve each KSI ID against the pinned L1 catalog
and use an explicit crosswalk if ProdSec assigns different guideline IDs. Validate every
target before publishing the generated artifacts.

For example, `merges-approved` generates `RSC.MERGES-APPROVED.AR01`. That AR supports the
L1 guidelines for `KSI-CMT-VTD` and `KSI-CMT-LMC`. The repositories policy schedules the AR
daily, and each repository's L5 log reports its verdict under that AR ID.
[Check definition](checks/merges-approved/check.yaml)

### 6.1 Generate the Gemara content from the checks: never maintain it twice

`tool/gemara.py` writes a deterministic, gitignored tree under `build/gemara/`:

| Output | Built from | Notes |
|---|---|---|
| `catalog.yaml`, `#ControlCatalog` (L2) | Every `check.yaml`: one control and one AR per check | IDs derived from the check id, for example control `RSC.MERGES-APPROVED`, AR `RSC.MERGES-APPROVED.AR01`. `title` becomes the AR text, `description` the objective. Applicability groups are `repos`, `accounts`, `pipelines`, `clusters`. Stays certification-neutral. |
| `policy-<target-type>.yaml`, `#Policy` (L3), **one per target type** | The checks of that type: `frequency`, and `kind` mapped to the method type (`state` → `Intent`, `event` → `Behavioral`; overrides go in a small adapter file) | One policy per type, so a repo target is never scanned against an account check, which would be a vacuous `Passed` (finding 5). |
| `mappings/*.yaml`, `#MappingDocument` | `requirements[]` (`id`, `why`) | AR → KSI, `relationship: supports`, `rationale` = `why`. See decision 4 for whose L1 IDs to target. |
| `ksi-guidance.yaml`, `#GuidanceCatalog` (L1) | `fedramp/rules.json` | Only if ProdSec's L1 is not used (decision 4). Credit "generated from github.com/FedRAMP/rules @ <commit>". Never name FedRAMP as the author. |
| `complypack/` | Every `policy.rego`, a generated `complytime-mapping.json` (`checks.<pkg>` → AR), `complypack.yaml` with every `schema.cue` as a platform schema | Set `version` to a content hash (for example `0.0.0-<sha12>`) to avoid the cache collision (finding 8). |

Validation goes into `make test`:
- `cue vet` against a pinned Gemara release;
- `complypack validate-policy` and `test-policy` per check against its fixtures;
- a reference check, with expected sets computed from the inputs;
- generating twice and comparing byte for byte.

### 6.2 `make run`: collect as today, evaluate with complyctl

1. **§6.2.1 implemented in `make run`.** The runner places validated evidence at
   `evidence/<type>/<target>/<check>.json`, with target names percent-encoded for paths.
   Target type distinguishes an account named `regional` from a cluster with the same name.
2. **§6.2.2 implemented in the runner.** Every collector writes to a private temporary directory.
   The runner validates its output against the collector contract and CUE schema before evaluating
   it with Conftest and moving it into the target directory. Errors are recorded in `results.json`
   with diagnostics under `logs/`. The future scan step must check the chosen policy scope against
   `results.json` and the target's evidence files so that errored and omitted checks cannot pass
   through absence of input.
3. **Publish and scan:**
   - **Package** into a local OCI layout under `build/oci/`: the catalog and policies with
     `oras push --oci-layout`. For the complypack, run `complypack pack` against a throwaway local
     registry, then `oras copy --to-oci-layout`, until upstream item 6 lands. The digests go into
     `complytime.yaml`, and `complyctl get --from-oci-layout build/oci` imports them. No long-lived
     registry is needed. Real releases are pushed to a real registry, signed.
   - **Workspace:** render a fresh complyctl workspace **inside the run folder**
     (`runs/<day>/<run>/complyctl/`), with one target per evidence target and an absolute `input_path`.
     Starting fresh every run sidesteps the stale cache (finding 6).
   - **Scan:** for each target type, run `complyctl generate`, then
     `complyctl scan --policy-id <type> --format all --log-format json`. JSON is the unit the ingest
     paths expect (one log per subject, `target.id` = subject).
   - **Where outputs land:** scan outputs always go to `<workspace>/.complytime/scan/` with timestamped
     names, and `metadata.id` is the OCI repository path. The runner must map files to targets by
     `target.id`, never by filename.
   - **No policy collisions:** each target folder is scanned by exactly one policy, so the provider's
     input-path-keyed index never collides.
   - **Exit codes:** exit 1 is a run error. Failed requirements are findings, not errors.
4. **Derive `results.json`** from the L5 logs: one result per (check, target), plus run identity and tool
   versions. The SDR, history and report code keep reading `results.json`, so they barely change.

### 6.3 Keep the distinctions that L5 cannot carry yet

Until upstream fixes land, two things are lost in L5: every denial except the first, and the difference
between incomplete and failed. The recommendation:
- **Keep the per-file `conftest` evaluation** (`tool/evaluate.py`, already written and fast) **as
  diagnostics only.** It feeds `findings.md` and splits L5's `Failed` into `fail` and `incomplete` in
  `results.json`, using the rule kinds in `check.yaml`.
- **Make the run fail when the two disagree.** If L5 says `Passed` where conftest found denials, or the
  reverse, the run is an error, so the two can never drift silently.
- **Delete this layer** once the provider carries every denial and maps `warn` to `Needs Review`
  (section 8). At that point incomplete rules become `warn`.

This matters for the shared outputs. `metrics.json` counts `incomplete` and `error` as `unknown`, and only
`fail` as `fail`. Without this layer, every unreadable PR history would show as a failed day on the Trust
Center.

### 6.4 SDR and handoff

- **`tool/sdr.py`:** each linked check adds a `ksiEvidence` item with `evidenceType: Log` pointing to its
  L5 logs (once there is a URI base). The text says which tool produced the verdict. Status rules are
  unchanged.
- **`trustcenter/stub.py`:** add the L5 logs, plus OSCAL and SARIF, as a third class, "evidence", next to
  private and shared. Later this becomes an upload to the Evidence Locker. Whether the messages, which name
  logins, IAM users and repositories, may go to agencies is decision 6.
- **Leaks:** run scans with neutral absolute paths (for example a container mounting `/evidence/<run>`)
  and `COMPLYTIME_MACHINE_ID_FILE`, and run `leaks.guard` on every artifact that crosses the boundary.
  Logs must not be edited after complyctl writes them, so they stay its genuine output.

### 6.5 What stays exactly as it is

The collectors and source readers, `check.yaml` (unless decision 3 moves the KSI links), the Rego and its
tests, the CUE schemas, the fixtures, `sdr/` and its schemas, `environments/`, AWS access, the day windows,
history and metrics, and the report UI.

## 7. Implementation plan

Rough sizes: S is under a day, M is 1–3 days, L is 3–5 days.

**Phase 0: align (before code).** Send the questions in section 9 to the Trust Center team, and the
decision 4 question to ProdSec. Meanwhile, pin the tool versions (see section 10).

**Phase 1: generate and validate Gemara content (M).** No behavior change.
- Add `tool/gemara.py`, and `build/` to `.gitignore`.
- Add the validations from 6.1 to `make test`.
- Fill `INSTALL.md` with complyctl, complypack, the OPA provider (install location and
  `XDG_DATA_HOME` on macOS), oras and the local registry.

**Phase 2: complyctl evaluates `make run` (L).**
- Add `tool/complyctl.py`: publish, render the workspace, generate, scan, parse L5.
- Use the runner's target directories for complyctl inputs. Check the evidence inventory against
  the chosen policy scope before scanning. Derive reconciled results from L5 and runner diagnostics.
- Testing:
  - An end-to-end test over the fixtures through complyctl, covering an all-pass run, one failing target
    among passing ones, an incomplete-only denial, a collector error, a missing file, and a target added
    since the last run.
  - Then one live run in integration.

**Phase 3: SDR from L5, plus the handoff (S–M).**
- `ksiEvidence` links to the logs, and the stub gets its "evidence" class.
- Rewrite `docs/gemara-complyctl.md` from "parked" to how it works now. Update `README.md`,
  `docs/adding-a-check.md`, and `CLAUDE.md`, whose paths still point at `gemara/*`, `opa/*/policy/*.rego`
  and `evidence/*.sh`, layouts that no longer exist.

**Phase 4: upstream (start in parallel with phase 1, see section 8).** As each fix lands, delete the
workaround it replaces: placeholders, the diagnostics layer, the forced regeneration, the hashed version.

**Phase 5: delivery (depends on section 9 answers).**
- Agree on an interim delivery destination with the Trust Center team.
- Integrate with the long-term evidence ingestion path once it is available.
- CI or a container with a real registry and signature verification (complyctl prints "Configure
  verification: in complytime.yaml").

## 8. Upstream contributions (complytime-providers, complyctl, complypack)

In order of impact on us:
1. **The OPA provider should carry every denial into L5:** each message with its input `filename` and a
   `sha256` digest of the file, in `evidence[].payload` or `source`. The provider already has them;
   complyctl drops them.
2. **Give "incomplete" a result.** This needs **two** changes:
   - complyctl adds `NEEDS_REVIEW` to the provider gRPC enum, which today is
     PASSED/FAILED/SKIPPED/ERROR.
   - The OPA provider maps conftest `warn` to it.

   A smaller first step, with no proto change: the provider maps `warn` to `ERROR`, which complyctl
   already writes as `Unknown`. That matches how our metrics treat incomplete (`unknown`).
3. **The OPA provider should report `Not Run` when no input matched a requirement's package.** This needs
   a small convention, for example the mapping file naming the field that identifies an input's check.
   It removes the false pass for good.
4. **complyctl should invalidate its generation cache when targets or variables change** (finding 6).
5. **complyctl should key the complypack cache by pack id and digest,** not evaluator and version
   (finding 8).
6. **complypack should be able to write a pack to a local OCI layout** (`pack --oci-layout`).
   complyctl already reads layouts with `get --from-oci-layout`, so this one flag removes the registry
   from tests and CI completely.
6b. **The OPA provider's generation index should be keyed by policy as well as input path**, and the
    provider's `main` should build on macOS again (or say plainly that it is Linux-only).
7. **SDR export:** explore reusing the SDR builder's result conversion in complyctl or a downstream
   `gemaraconv` step. Coordinate the input contract and ownership with the ComplyTime maintainers.
8. **Policy fixture validation:** `complypack test-policy` decodes JSON numbers as float64, so CUE
   `int` fails. Re-check it before filing.

## 9. Decisions and questions

For the Trust Center and ComplyTime teams:

1. **What does the Trust Center ingest?** Confirm whether it accepts L5 logs, the SDR, or both.
2. **Where should we deliver artifacts?** Agree on an interim destination, naming, and cadence.
3. **Who owns each step?** Confirm who runs complyctl, transports the evidence, and builds the SDR.
4. **How detailed should the shared evidence be?** Agree on which per-target details reviewers can access.

For ROSA maintainers:

1. **Option A, B or C** (section 5). I recommend A.
2. **The diagnostics layer (6.3):** keep `conftest` for details and incomplete until upstream fixes, or
   accept the lossy L5 straight away?
3. **Where the KSI links live.** The `requirements` in `check.yaml` today, generating the mapping
   documents, or hand-written Gemara mapping documents in `mappings/`? `CLAUDE.md` says framework IDs
   belong only in `mappings/*.mapping.yaml`, so that adding a certification never edits a check. The
   redesign moved them into `check.yaml`.
4. **L1 catalog revision.** Identify the inherited Class C catalog and its guideline IDs. Use the
   pinned FedRAMP dataset if the inherited catalog is unavailable.
5. **Gemara IDs:** derived from the check ids (recommended, stable), or the old `RSC.CMT.CTRL01.AR01`
   style?
6. **L5 logs in the shared output, or private only?** This is the boundary question in 6.4.

## 10. Risks

- **The tools move fast, and the OPA provider is the weakest link.**
  - It is flagged testing-only upstream. Its `main` is Linux-only, with unreleased breaking changes.
  - Pin: complyctl v1.2.0 or the current `main` (they differ only by dependency bumps), complypack
    v0.1.0 or `main`, a **clean** OPA provider v0.3.0, Gemara schema v1.6.0, conftest v0.71.1.
  - Record the pins in each run's `tools`, and re-run the experiment before any upgrade.
  - Run production scans in a Linux container: that matches upstream's target platform and keeps
    laptop paths and host names out of the logs.
- **Until upstream fixes land, the official L5 log is less detailed than our diagnostics.** The
  consistency check keeps the two honest.
- **The registry comes back, but only for packing.** It was one reason for the removal. Scans read a
  local OCI layout, and upstream item 6 removes the registry entirely.
- **Delivery dependencies.** Confirm the ingestion path and the team responsible for operating it
  before publishing artifacts.

## 11. Reproducing the experiment

The original local experiment used this scratch layout under `/tmp/rsc-spike/`:
- `gemara/` holds the catalog and policy, `pack/` and `pack2/` the Rego (the warn variant is in `pack2/`),
  and `run/` the evidence.
- `work/.complytime/` holds the config and the scan outputs, with the providers in `xdg/`.
- Run commands with `XDG_DATA_HOME=/tmp/rsc-spike/xdg`, from `/tmp/rsc-spike/work`.
- The local registry holds `localhost:5050/rsc-spike/...`.
- The registry-free run is in `work2/`, with `layout/` and `xdg2/`: digest-pinned URLs, imported with
  `complyctl get --from-oci-layout /tmp/rsc-spike/layout`.
- Each `get` overwrites `~/Library/Caches/complytime/complypacks/opa/0.1.0` (finding 8). Delete it
  afterwards.
