# Per-digest evidence store (#241 §7)

Persisted baseline evidence for every blessed tool binary, keyed by content:
`<tool>/<sha256:0:12>/` holds the three-axis record and the build record for that exact digest; `<tool>/acks.jsonl`
holds the recorded residual-risk sign-offs. This store is what makes honest candidate
evaluation possible — a diff needs a recorded baseline — and it is deliberately **in-repo**:
every ack is an attributed commit, every baseline is reviewable history.

## Schema (adopted, #241 §7)

Records are **JSONL** — one JSON object per line — chosen over prose (not machine-readable),
whole-document JSON (noisy diffs, fumbled hand-edits), and CSV (can't hold alias arrays). JSONL
keeps line-diff and copy-paste-to-sign-off virtues while every line is structured and jq/serde
parseable. The schema borrows established vocabularies rather than inventing one:

- **vuln.jsonl** — line 1 is a scan header aligned to the **in-toto vulns v0.2** predicate
  (`scanner{uri, version, digest, db{uri, version, lastUpdate}}`, `scanFinishedOn`) — this is
  the recorded **instrument** (#241 §5). Each subsequent line is an advisory **instance tuple**:
  `{id, aliases[], package, version, kind}`. Never a bare ID — Cargo coexists semver-major
  versions, so one advisory can have multiple simultaneous instances and instance-count changes
  are signal (#241 §6). `aliases` carries CVE/GHSA/RUSTSEC for cross-scanner canonicalization.
- **mal.jsonl** — VirusTotal panel snapshot: `{subject, panelDate, detections{malicious,total},
  flags[{engine,result}], sandbox{state, verdicts[{name,category,confidence,classification[]}],
  firstSubmission, readOn}, timesSubmitted, source}`. `detections.total` counts verdict-bearing
  engines (malicious+suspicious+undetected+harmless); below `policy/floors.json`
  `mal.min_verdict_engines` the panel is INCOMPLETE and the record is UNEVALUATED (#347 step 1).
  `sandbox.state` is what the panel STATED when read: `ANALYZED` (≥1 sandbox verdict, each
  recorded) or `NOT READY` (none yet — sandbox analysis lags the AV panel and some files are
  never sandboxed; not "no behaviors"). `NOT READY` means pending only for
  `policy/cadence.json` `sandbox_not_ready_days` after `firstSubmission`; past that bound the
  monitor says so, and the answer is a resubmission (vt-submit) or an ack that the digest ships
  unsandboxed. Records written before #347 carry a bare `sandbox: []`
  and read as `UNSTATED`. A `malicious` sandbox verdict is a floor; `suspicious` is UNEVALUATED
  until #347's per-item sign-off exists. The monitor prints each pinned digest's line ready to
  append verbatim. Written from schedule/dispatch runs only — PR workflows never call VT.
- **caps.toml** — the cackle-generated capability inventory; its `[api.*]` sections ARE the
  instrument it was measured with, so it stays native TOML (converting would sever that
  identity). A `caps.UNEVALUATED` file in its place records *why* no data exists — fail-secure:
  absence of evidence is recorded, never implied clean.
- **build.jsonl** — cargo's own record of the build that produced the digest. Line 1 is a header:
  `{schema, subject{name, sha256}, format, producerRun, rawRecord{sha256, store, asset}}`. Each
  further line is one message from cargo's documented JSON output
  (`--message-format=json-render-diagnostics`, The Cargo Book "JSON messages"), sorted:
  `compiler-artifact` (package_id, target kind/crate_types/name, profile, features) and
  `build-script-executed` (package_id, cfgs, env, linked_libs, linked_paths). Runner paths are
  dropped; nothing is added. The raw stdout is in the `tools` store, named
  `<binary asset without .exe>.build-<sha256:0:12>.jsonl`, and is a subject of the same producer
  provenance statement as the binary. `candidate-advance digest` writes it for a candidate;
  `build-record baseline --run <id>` writes it for every pin that producer run reproduced.
- **acks.jsonl** — sign-offs aligned to **OpenVEX** (`status` ∈ not_affected/affected/fixed/
  under_investigation, `justification`, `impact_statement`/`status_notes`, `action_statement`,
  `author`, `timestamp`). Our records are an OpenVEX-*aligned profile* (a `schema` field names
  it), because OpenVEX permits no extension fields and mal/caps findings are not
  "vulnerabilities"; the vuln subset is cleanly exportable to conformant OpenVEX.
  Caps acks therefore carry `status: reviewed` (an inventory is signed, not a vulnerability status);
  mal acks keep `not_affected` for false positives, which is a real OpenVEX meaning.
  A vuln ack carries the ruling, OpenVEX status and the native `cyclonedx` object, with a
  one-line `status_notes`; measured facts live in the product's VDR fields, not in the notes.
  **An ack names what it signs (#380).** A caps ack carries `evidence_sha256`, the sha256 of the
  exact `caps.toml` bytes reviewed; it covers that content and nothing else, so a rewritten
  inventory under a blessed digest is RAISE-uncovered until signed again (the gate prints the
  template with the new hash). A mal ack covers one finding, `finding.engine` **and**
  `finding.result`: an engine renaming its verdict on the same bytes is a new detection. Acks
  lacking those fields fail the quality bar and are not counted. The 43 caps acks that predate the
  field were bound (2026-11-11) to the `caps.toml` content at the commit each ack first appeared in;
  five of them signed inventories the Bubblewrap refresh (#381) rewrote a day later, and each of
  those digests carries a fresh ack for the rewritten content.
  A vuln ack names the binary it is about, `product.digest`, and covers that binary only: a new
  build of the same package version is judged afresh, so a reachability ruling made for one
  build never carries into a build that might link a caller. A digest-bound vuln ack carries an
  OpenVEX status that immutable bytes can carry (`not_affected`, `affected`,
  `under_investigation`) and a `cyclonedx.state` pointing the same way (`not_affected` or
  `false_positive`; `exploitable`; `in_triage`), and only `not_affected` carries a
  justification. `affected` is a decision: it carries OpenVEX's required `action_statement`
  (only `affected` does; the VDR publishes it as the vulnerability's `recommendation`) and a
  CycloneDX `response` of distinct CycloneDX values (`can_not_fix`, `will_not_fix`, `update`,
  `rollback`, `workaround_available`). `under_investigation` records that no decision is made
  and covers nothing. Sign-off text that is empty or a placeholder in any case (`todo`, `TBD`,
  `n/a`, ...) fails the quality bar. Vuln acks without a digest are history: they pass the
  quality bar as before and cover nothing. A multi-target tool signs each target's digest. An `acks.jsonl` edit makes the
  gate judge every pinned digest of that tool with the edited statements, and the monitor
  re-checks coverage of every carried instance on each run, so a withdrawn statement surfaces.
  Statements are a sequence, never edited or deleted; for an instance in a binary, the LAST
  statement naming that binary is the one that counts (#251). When `monitor-vuln` classifies an instance as GONE (RustSec withdrew the
  advisory or narrowed its `[versions]`; the bytes did not change, so never `fixed`) it prints a
  `not_affected` / `vulnerable_code_not_present` statement to append, carrying the DB commit as a
  CycloneDX-style property `hp-thermal:observed-absent-at-db`. A statement grounded that way is
  void as coverage once the DB reports the instance again, so a reappearance is signed off afresh.
  `fixed` is rejected on the vuln axis; `not_affected` needs a `justification` (CISA VEX minimum
  requirements). Layout and file names here are repo-local; the vocabulary is OpenVEX / CycloneDX.
  `monitor-vuln` also checks each baseline's `rawPayload` against the `tools` release store (GitHub's
  asset digest vs the recorded sha256, no download); a missing or mismatched backing report makes
  the pin UNEVALUATED.

Raw scanner payloads (full `cargo audit --json`, full VT panels) and raw build records are point-in-time and
non-reproducible; they go to the content-addressed `tools` release store referenced by hash
(#225 doctrine) rather than bloating the repo. Retention is **defined but unarmed**: keep raw
payloads for current-pinned digests + last N supersessions; prune only unreferenced payloads
older than the threshold, and only with a pruning-log entry (the ledger records its own
truncation). Triggered by store size, not calendar.

## Lifecycle — scan the live frontier only (#226/#241)

- **Evidence is written at bless time** and becomes the next bump's baseline.
- **The knowledge-delta rescan (supply-chain-monitor) runs ONLY on the live frontier** — the digests
  currently pinned in `TOOLS.lock` (constant N) plus any candidate under evaluation. Superseded
  records are immutable audit trail, never re-scanned: no gate consumes a finding on a binary
  nobody runs, so scanning it is unactionable noise. This bounds VT quota + CI to O(pinned), flat.
- **Candidate scans are contemporaneous with the baseline rev** — same advisory-DB commit, same
  cackle instrument, same-era VT panels (#241 §5). Recorded baselines are audit trail and the
  knowledge-delta input, never the comparison input for gating.

## Bless cycle — `cargo xtask candidate-advance`

The steps that turn a re-frozen candidate branch into a bless PR are stages of one command, run
on the maintainer's machine with the maintainer's `gh` session and signing key (CI gains nothing;
nothing merges): `digest --run <producer run>` (verifies the run built THIS branch's lock, writes
the digest, retires a superseded never-blessed digest per rule 2), `vuln --auditor … --lock-provenance …`
(record-vuln + raw payload upload, verified in the store), `caps` (dispatch, wait, verify the
header names this lock, commit), `mal` (VT lookup first, submit only if absent, re-read, record),
`summary [--pr N]` (title and body generated from this directory). `status` shows what is recorded
and what is missing. Each stage refuses to run without its precondition and commits what it wrote.

## VDR — `cargo xtask vdr emit|check` (#396)

Each product digest's measurement record can be emitted as a CycloneDX 1.6 Vulnerability
Disclosure Report (`vdr.cdx.json`, pre-build lifecycle): components from the frozen lock (or the
release SBOM for the app), every RustSec finding from the custody-verified raw payload as a
`vulnerabilities[]` entry (RustSec source, alias references, CVSS or `severity: info` ratings,
`affects` by component bom-ref), the instruments in `metadata.tools.components` with hashes.
`analysis` is filled only from an ack's native `cyclonedx` ruling (state, justification,
response), never mapped from OpenVEX fields; acks without one are reported as burn-down.
`analysis` comes from the statement the gate takes as covering the finding in this digest
(`gate::governing_vuln_statement`), read through the gate's quality bar; a statement about another
digest supplies nothing. `firstIssued` / `lastUpdated` are the earliest and latest ack for the
instance in this digest. Each finding's
`affects[].versions` lists the measured version as `affected` and every patched or unaffected
requirement from the advisory as an `unaffected` Package URL `vers` range. Facts go in fields,
not prose: `analysis.detail` is a one-line summary, never a second copy of what the fields say. The
document is deterministic for the same inputs, so `vdr check` can regenerate and compare.
For a tool, each component's `scope` comes from the pinned binary itself: the emitter downloads
the content-addressed asset, checks it is the digest, reads the cargo-auditable `.dep-v0` list
(runtime and build kinds). That list is the RESOLVED graph, a superset of what was compiled:
on cargo-audit 5e1bf935c84c, 23 of 329 listed packages (defmt, quinn, ...) appear in no compile
line of the producer log. So only absence is decisive: a lock package missing from the list was
not built and is marked `excluded`; a listed one gets no scope. `evidence.identity` states the
method per component: manifest analysis always, the binary's list when it names the package.
"Code not present" is therefore measured in the report, not asserted in an ack; "code present"
is not claimed. Tool reports also carry the same resolved graph as `dependencies[]`, and a
package in the binary that the frozen lock does not list fails the emitter; both phases appear
in `metadata.lifecycles` (pre-build lock, post-build binary). The app's report links its release
SBOM by BOM-Link (`externalReferences` type `bom`, `urn:cdx:<serial>/<version>`) instead of
copying its graph. `serialNumber` is fixed per subject and `version` is the revision: identical
content keeps the committed version, changed content takes the next, so a published version
never changes meaning.
A `vdr.cdx.json` is committed beside the evidence of every live-frontier digest (each
`TOOLS.lock` pin and the latest release); the supply-chain workflow regenerates each pinned
tool's report and every release's report and fails on any difference, admitting the app's release
SBOM only after its provenance verifies. When a bless supersedes a tool digest, that digest's last
report stays committed as history and is no longer regenerated. A revision (rule 2) carries its
own report: the same `serialNumber`, the version after the superseded record's. The gate holds
every committed report to that ledger: never deleted, a changed one keeps its `serialNumber`
and takes a higher version, a new one is a current subject's, and each carries the
`serialNumber` derived from the digest directory it sits in.
A release's report is published by `release-vdr.yml` as an attestation to the shipped exe, never
as a release asset (a published release is immutable); `release-advance anchor` records each
revision's bundle beside the report as `vdr.v<version>.sigstore.jsonl`.

## Reachability records — `cargo xtask reach emit|check` (#520)

A `not_affected` vuln ack whose justification is about the code (`vulnerable_code_not_in_execute_path`,
`vulnerable_code_not_present`, `vulnerable_code_cannot_be_controlled_by_adversary`,
`inline_mitigations_already_exist`) covers only with `evidence_sha256`, the sha256 of the search
it rests on: `reach/<advisory>-<h12>.sarif` in the record directory the frozen lock selects
(the digest's, or `rev/<lock>/`). `h12` hashes the emitter format, the instance and the
advisory's affected functions as the asking scan states them, so a changed function list or
emitter names a new file. `component_not_present` needs no record: the VDR measures presence
from the binary.

The record is SARIF 2.1.0, built only from checkout inputs: the TOOLS.lock repo and rev, the
`tools/patches/<tool>` patches applied as the producer applies them (to git objects, not a
working tree), and every registry package in the reverse-dependency closure of the affected
package in the frozen lock, each `.crate` refused unless its sha256 is the lock checksum and read
in memory. Searched: Rust files outside each package's `tests/`, `benches/` and `examples/`, and
each `Cargo.toml`. Rule `<A>` lists every occurrence of an affected function's name; rule
`<A>/crate` lists every reference to the affected package from another package (a `p::` path,
`extern crate p`, or the name in a manifest).

The gate covers such an ack only when that file is committed, hashes to `evidence_sha256`, and
regenerates byte for byte; one that does not reproduce, or a regeneration that cannot run, is
UNEVALUATED and cannot be acked past. Records are add-only: the gate refuses an edited or deleted
record or any other file under `reach/`, and reproduces every record a change adds. The monitor
checks the record is present, hashes to the ack, and is named for the advisory's current
functions; the VDR publishes a code claim only with the record it names.

Every `not_affected` statement except `component_not_present` needs a record, whatever its
justification; a digest-bound one names one of OpenVEX's five justifications and the CycloneDX
justification that says the same thing. `component_not_present` is measured, not taken on its
word: the gate and the monitor cover it, and the VDR publishes it, only where the pinned binary's
`.dep-v0` and its custody-verified build record scope the component `excluded`.

A text search is not a call graph: it misses calls through trait dispatch, generic or trait-object
code in crates that do not depend on the package, macro- and build.rs-generated code, symbol
renames and std. The file filter goes by position: a target moved by `path = "..."` into
`tests/`, `benches/` or `examples/`, a `#[path]` module there, a non-`.rs` file pulled in by
`include!`, or a `Cargo.toml` inside a source directory can put compiled code outside what is
searched. A symlink in the tool tree is followed as a checkout presents it (a link to a file is
searched at the link's path with the file's content, a link to a directory with its files); a
link out of the tree, to nothing or to another link fails the record, as do a crate file outside
its `name-version/` root, a pax path together with a GNU long name, and a lock package from a
source other than crates.io or a path. An advisory without affected functions yields a record of the dependents only.
Regeneration needs github.com and static.crates.io through ambient `git` and `curl`; an outage
makes such acks UNEVALUATED. Records are never edited or removed on their own; the gate
admits a record's removal only together with its digest's whole evidence directory, which the
VDR ledger and the revision rules refuse while that directory holds a report or a revision.

## Rules

1. **Acks bind to instances, not classes** — a new digest, engine, advisory instance, inventory
   content or verdict string is never covered by an old ack.
2. **Blessed evidence is immutable** — a digest that was ever pinned in `TOOLS.lock` on `main`
   keeps its evidence forever (forensic history), even after a later bless supersedes it. It is
   never edited: **a corrected measurement of a blessed digest is appended as a new revision
   bound to its lock, with reason and date** (`xtask/src/evidence_rev.rs`):

   ```text
   <tool>/<digest>/                     revision 1, the bless-time record
   <tool>/<digest>/rev/<lock-sha256>/   a later revision: revision.json, vuln.jsonl, caps.toml,
                                        build.jsonl, vdr.cdx.json
   ```

   Every reader of the lock-bound records (`vuln.jsonl`, `caps.toml`, `build.jsonl`,
   `vdr.cdx.json`) takes the one measured against the current `tools/locks/<tool>.lock`; none
   matching is an error, never a fallback. `mal.jsonl` stays at the digest: it describes bytes.
   A line whose digest the base commit already pins is a revision candidate whenever any of the
   tool's producer inputs changed (frozen lock, patches, build args, rustflags), and its upstream
   rev may not change. The gate admits a revision only when the new lock removes packages and
   changes nothing else, `revision.json` supersedes the base lock and names the patches the
   change carries, the build record is custody-verified from a producer run that rebuilt the same
   digest from exactly that lock and those patches and matches the superseded record message for
   message, and the vulnerability rows equal the raw payload, whose advisory-db commit is the
   header's and descends from the superseded record's, and a re-scan of the lock by the same
   scanner at that commit. A change that pins or revises a blessed digest leaves its root records
   byte for byte; an edit to them is its own PR (rule 4). Records under `rev/` are append-only and
   an admitted revision takes no new record; its `vdr.cdx.json` is re-emitted like any report.
   A revision only narrows: a lock never widens under one digest, so a narrowing is never undone,
   and a wider build is a new digest. A change that pins a digest anew may select only a revision
   the base commit already holds. `candidate-advance digest --reason …` writes one.
   **Candidate evidence is retired with the candidate**: a digest that was measured on a
   candidate branch but never blessed (its lock was re-frozen, its producer run superseded)
   has its evidence directory, its stored raw payload and any ack bound to it removed on that
   branch before the bless PR merges, so `main` only ever records digests that were real. The
   candidate branch's commit history keeps the measurements; nothing on `main` refers to them.
3. Consumer: `cargo xtask gate` (first-party Rust — no external pinned tool, no python runtime)
   diffs baseline↔candidate, applies the #241 verdict algebra, and fails a bump PR until every
   RAISE item is covered by a committed ack, printing the exact ack lines to add. Committing them
   **is** the sign-off; closing the PR is the reject. The floors it judges by are the base
   commit's (`supply-chain/policy/floors.json`): a change that lowers one takes effect for the
   changes after it, never for itself, and a policy that does not load blocks every change.
   Its code is not yet the base commit's: the job builds and runs the change's own `xtask/`,
   `.cargo/config.toml` and workflow, so the gate judges a change made in good faith, not one
   written to defeat it.
4. **Evidence edits on the live frontier are candidates too (#380).** A PR that changes a pinned
   digest's `caps.toml` / `caps.UNEVALUATED` / `mal.jsonl` without touching TOOLS.lock is evaluated
   on the axes it touched, against the base commit's record (the workflow extracts that tree). An
   edited `vuln.jsonl` under a pinned digest is UNEVALUATED: baselines are written by the bless
   flow and backed by a stored raw payload, never edited in place. Changed `acks.jsonl` files are
   quality-checked even when nothing else changed; edits under non-frontier digests are listed in
   the report and not evaluated.
5. **Every reader reads the same input.** `tools/TOOLS.lock` has one grammar
   (`gate::tools_lock_problems`): every line, comments included, holds only ASCII graphic
   characters, spaces and tabs, so no locale or invisible character decides what a line says;
   the text before `#` is five fields; name and target are lowercase and every word starts and
   ends alphanumeric; one pin per (name, target); a digest names one pin; every target of a tool
   builds from one (repo, rev). Any other file is refused, never partly read. `fetch-tools`
   refuses the same files before any line is used (a test runs its bash against the gate's
   cases), and the workflows' `grep | sed | read` readers of the pins agree on a file that
   passes. A pin is unchanged only when the same (name, target) has the same repo, rev and
   digest; the same digest under another repo or rev is refused.
   The gate and `vdr check` read the working tree only when it is the index under `tools/` and
   `supply-chain/`: regular files whose bytes, unfiltered, are their blobs, nothing untracked.
   They refuse two spellings, differing only by case, of a path or of a name a reader opens
   (a pin's lock, patches, build args, rustflags, evidence records): the Windows checkout would
   read one through the other. `cargo-audit` reads `.cargo/audit.toml` from its working
   directory, so every xtask scan (`gate::audit_isolated`) and `deps-audit` scan a copy of the
   lock, or the binary by absolute path, in a fresh empty directory. The producer's pre-build
   posture scan (evidence, not a gate) does not yet.

## Known open items (bootstrap, 2026-08-21)

- `cargo-audit` (8), `cargo-cyclonedx` (5), `cargo-acl` (2) vuln instances are recorded but
  **unacked** — pending triage. Their next bump PR RAISEs on every unacked carried instance
  until triaged; that is the grandfathering guard (#241 §4) working as designed.
- `cargo-audit` caps axis is UNEVALUATED (instrument-poison follow-up, #50).
- The vuln baselines were text-mode scans; raw JSON not retained. `--json` mode + release-store
  retention begins with the `candidate-eval` workflow.

## Products

The store holds one directory per **product** named by the digest of the bytes it describes.
Products are the build tools (one per `TOOLS.lock` name) and `hp-thermal` itself: a release's
shipped `hp-thermal.exe` digest (from the Release's SHA256SUMS) gets the same `vuln.jsonl`
(app lock vantage, written by `record-vuln`) and `mal.jsonl` (VirusTotal panel, recorded from
the monitor's `release:hp-thermal.exe` lookup) as a tool, under the same floors and acks
semantics. Capabilities for the app are measured by `verify-caps`/BinSkim on the exe, not by
cackle (Windows-only crate tree), so there is no `caps.toml` for `hp-thermal`.
The app's records are written by `cargo xtask release-advance <status|vuln|mal|anchor> --tag vX.Y.Z`
on an `evidence/*` branch (digest from the Release's SHA256SUMS; lock from the tag; VT lookup
first, submit only if absent), the counterpart of `candidate-advance` for tools.

`anchor` copies a release's original attestations, the Sigstore bundles GitHub stores for the
exe's digest, into `provenance.sigstore.jsonl`, `sbom.sigstore.jsonl`, and where the release has
them `sarif.sigstore.jsonl` and `vsa.sigstore.jsonl`. The digest is hashed from the published
exe. An original verifies against a release workflow at the tag's ref and commit, was made by
the tag push, and was logged before the release was published; every provenance subject must
still match its published file. Any other attestation signed at the tag stops the stage. VDR
revisions are anchored as `vdr.v<version>.sigstore.jsonl`: signed by `release-vdr.yml` at
`refs/heads/main`, dispatched, logged after the release was published, one serial. Each
bundle carries its Rekor inclusion proof, so the record checks against the public log without
GitHub's attestation store. Anchors are never replaced.

`toolchain/` holds the pinned toolchain's records, keyed by the channel manifest's sha256 in
tools/TOOLCHAIN.lock. `<sha256>/cargo-vuln.jsonl` is the advisory set of the crates compiled
into that toolchain's cargo, std's crates.io dependencies, and cargo's and std's path crates
(`cargo xtask cargo-crates record`, #267). Line 1 names the cargo (version, commit), the
scanned set (targets, features, rustflags, graph host, counts, path crates, sha256 of the
scanned lock) and both instruments: cargo-audit with its DB commit, and GitHub's advisory
database with the number of Rust advisories it returned per type, which a later run may not
undercut. Each further line is an instance tuple with its `source` (`rustsec`, `github`,
`crates.io index`). One `vuln-set` ack in `toolchain/acks.jsonl` signs it: `status: reviewed`,
`product.digest` the manifest sha256, `evidence_sha256` the sha256 of the file. It covers those
bytes for that pin only; a re-recorded file needs a new signature. The `cargo-crates` workflow
prints the signed instances as KNOWN and fails on any other, on an absolute floor and on
malware.
