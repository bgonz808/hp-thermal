//! `cargo xtask freeze` — turn an explored candidate into a REPRODUCIBLE build input (#241).
//!
//! The promotion pipeline's trust boundary. Exploration reasons about un-vetted newer
//! versions; freezing captures one specific resolution as a committed artifact, after which
//! the candidate is 100% pinned and every later build is `--locked` against THIS lock. Put
//! precisely: **non-`--locked` is a discovery property, never a build-output property.** We
//! never bless a floating build — we bless the frozen resolution that discovery proposed.
//!
//! `--base tools/locks/<tool>.lock` applies the directives atop an EXISTING frozen
//! resolution instead of upstream's lock. A curated lock's history is not replayable as
//! precise-updates (cargo-audit's rand 0.9->0.10 crossing came through the explorer's
//! escalation ladder), so incremental fixes need the curated tree as their starting point;
//! "before" is then the posture we actually ship. The lockfile SHAPE invariant runs in both
//! modes: directives may move versions and prune, never introduce a package name.
//!
//! `--patches tools/patches/<tool>` stages the tool's patches onto the checkout before the
//! lock, in the producer's order, `git apply --check`ed first (fail-closed supersession).
//! A patch can change what the manifest requires, so the lock is then reconciled with the patched
//! manifest (`cargo update --workspace`): removals only, any added package or moved version is
//! refused. With `--patches`, `--update` is optional.
//! `--require-improvement` refuses a run that fixes zero instances: with "no regression"
//! already enforced, that is the other half of the strictly-better certificate the autonomous
//! path needs. Every directive is attempted and every refusal reported before failing; on any
//! refusal nothing is written and no delta is computed -- a partial set is not the reviewed set.
//!
//! Output is `tools/locks/<tool>.lock`: a resolved Cargo.lock that the producer builds with
//! INSTEAD of upstream's. Deliberately a convention-based path rather than a 6th TOOLS.lock
//! column — `gate::parse_tools_lock` requires exactly 5 fields, so a 6-column line would be
//! SILENTLY SKIPPED (a tool left unverified), and bash `read -r name repo rev target sha`
//! would fold the extra field into `sha` and break digest verification. Adding a file breaks
//! no parser; changing the format breaks several.
//!
//! Safety properties, all enforced here rather than assumed:
//!   * every target version is checked NON-YANKED and PAST SOAK on crates.io before use;
//!   * so is every other entry the freeze adds to the starting lock as staged (after --base
//!     and --patches), compared in full (name, version, source, checksum): a crates.io entry
//!     must also pin the checksum crates.io publishes; another source is refused, and so is a
//!     path entry under a name the starting lock did not carry as one, unless it is accepted
//!     like a new package name (a `lock-shape` statement plus --accept-new-package);
//!   * the advisory delta is computed at ONE DB state (before vs after, same instrument);
//!   * a freeze that introduces a GENUINELY NEW advisory — a new (advisory, package) key, or
//!     a second vulnerable resident version — is refused by default (#255 §4). The same
//!     advisory carried onto a bumped version is reported as UNFIXED but never blocks:
//!     refusal keys on risk, not version movement. Trading one advisory for another
//!     remains a human decision (--allow-added-advisories records it deliberately);
//!   * nothing is blessed: the digest still comes from a producer run over this lock, and the
//!     #241 gate still evaluates it. This only makes the candidate reproducible.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::process::Command;

use crate::explore::{age_days, line_of, parse_ver};
use crate::gate::{Instance, extract_instances, run_audit};

/// One `pkg=version` (or `pkg@current=version`) promotion directive.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Directive {
    pub package: String,
    pub version: String,
    /// The CURRENT resident version to move, for multi-version crates (#255 §2). Cargo
    /// coexists semver-incompatible versions of one crate (e.g. getrandom 0.2.7 AND
    /// 0.3.3), making a bare `-p pkg` spec ambiguous; `pkg@current` selects exactly one
    /// copy, leaving the others untouched.
    pub at: Option<String>,
}

impl Directive {
    /// The cargo package spec: `pkg@current` when disambiguated, else the bare name.
    pub fn spec(&self) -> String {
        match &self.at {
            Some(cur) => format!("{}@{cur}", self.package),
            None => self.package.clone(),
        }
    }
}

/// Enumerate `*.patch` files under an ABSOLUTE patches dir, sorted (producer order). Every
/// returned path is absolute so it survives a `git apply` whose cwd is the staged checkout.
pub fn patch_files(abs_dir: &std::path::Path) -> std::io::Result<Vec<PathBuf>> {
    let mut files: Vec<PathBuf> = std::fs::read_dir(abs_dir)?
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.extension().is_some_and(|x| x == "patch"))
        .collect();
    files.sort();
    Ok(files)
}

/// Parse `pkg=version` / `pkg@current=version`. Rejects empty halves and non-semver
/// versions on BOTH sides of `@` — a directive names concrete crates.io releases,
/// never ranges or tags.
pub fn parse_directive(s: &str) -> Result<Directive, String> {
    let (left, v) = s
        .split_once('=')
        .ok_or_else(|| format!("directive '{s}' must be <package>[@current]=<version>"))?;
    let (p, at) = match left.split_once('@') {
        Some((p, cur)) => {
            if parse_ver(cur.trim()).is_none() {
                return Err(format!(
                    "directive '{s}': current version '{cur}' is not concrete MAJOR.MINOR.PATCH"
                ));
            }
            (p, Some(cur.trim().to_string()))
        }
        None => (left, None),
    };
    if p.trim().is_empty() || v.trim().is_empty() {
        return Err(format!("directive '{s}' has an empty package or version"));
    }
    if parse_ver(v.trim()).is_none() {
        return Err(format!(
            "directive '{s}': '{v}' is not a concrete MAJOR.MINOR.PATCH release"
        ));
    }
    Ok(Directive {
        package: p.trim().to_string(),
        version: v.trim().to_string(),
        at,
    })
}

/// Verify a directive's target is safe to adopt: exists, not yanked, and past soak.
/// Returns the version's age in days.
/// The set of package NAMES in a Cargo.lock. Names, not (name, version): the shape invariant
/// asks "did anything new enter the tree", and a version move is not entry. Parses the
/// `[[package]]` / `name = "..."` lines directly -- xtask carries one dependency by design,
/// and this is the only field the invariant needs.
pub fn lock_package_names(path: &Path) -> Result<BTreeSet<String>, String> {
    let text = std::fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
    Ok(lock_package_names_from_str(&text))
}

/// Pure form of `lock_package_names`, so the invariant is testable without a filesystem.
pub fn lock_package_names_from_str(text: &str) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    let mut in_pkg = false;
    for line in text.lines() {
        let l = line.trim();
        if l == "[[package]]" {
            in_pkg = true;
            continue;
        }
        if l.starts_with('[') {
            in_pkg = false;
            continue;
        }
        if in_pkg
            && let Some(rest) = l.strip_prefix("name = \"")
            && let Some(end) = rest.find('"')
        {
            out.insert(rest[..end].to_string());
        }
    }
    out
}

/// `name -> resident versions` of a Cargo.lock (several when semver-incompatible copies coexist).
/// The lock change a patched manifest may make on its own: removals only. Returns what was
/// pruned (`name version`); an added package or a moved version is refused, because no
/// directive reviewed it.
pub fn prune_only(before: &str, after: &str) -> Result<Vec<String>, String> {
    let (b, a) = (lock_package_versions(before), lock_package_versions(after));
    let missing = |from: &BTreeMap<String, Vec<String>>, to: &BTreeMap<String, Vec<String>>| {
        let mut out = Vec::new();
        for (n, vs) in from {
            for v in vs {
                if !to.get(n).is_some_and(|x| x.contains(v)) {
                    out.push(format!("{n} {v}"));
                }
            }
        }
        out
    };
    let added = missing(&a, &b);
    if !added.is_empty() {
        return Err(format!(
            "the patched manifest adds or moves {}: a reviewed directive must make that change",
            added.join(", ")
        ));
    }
    Ok(missing(&b, &a))
}

pub fn lock_package_versions(text: &str) -> BTreeMap<String, Vec<String>> {
    let mut out: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut in_pkg = false;
    let mut name: Option<String> = None;
    for line in text.lines() {
        let l = line.trim();
        if l == "[[package]]" {
            in_pkg = true;
            name = None;
            continue;
        }
        if l.starts_with('[') {
            in_pkg = false;
            continue;
        }
        if !in_pkg {
            continue;
        }
        if let Some(rest) = l.strip_prefix("name = \"") {
            name = rest.split('"').next().map(str::to_string);
        } else if let Some(rest) = l.strip_prefix("version = \"")
            && let Some(n) = &name
            && let Some(v) = rest.split('"').next()
        {
            out.entry(n.clone()).or_default().push(v.to_string());
        }
    }
    out
}

/// One `[[package]]` entry's provenance fields.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct LockEntry {
    pub source: Option<String>,
    pub checksum: Option<String>,
}

/// `(name, version) -> {source, checksum}` of a Cargo.lock.
pub fn lock_entries(text: &str) -> BTreeMap<(String, String), LockEntry> {
    let mut out: BTreeMap<(String, String), LockEntry> = BTreeMap::new();
    let mut in_pkg = false;
    let (mut name, mut version): (Option<String>, Option<String>) = (None, None);
    let mut cur = LockEntry::default();
    let flush = |out: &mut BTreeMap<(String, String), LockEntry>,
                 name: &mut Option<String>,
                 version: &mut Option<String>,
                 cur: &mut LockEntry| {
        if let (Some(n), Some(v)) = (name.take(), version.take()) {
            out.insert((n, v), std::mem::take(cur));
        }
        *cur = LockEntry::default();
    };
    for line in text.lines() {
        let l = line.trim();
        if l == "[[package]]" {
            flush(&mut out, &mut name, &mut version, &mut cur);
            in_pkg = true;
            continue;
        }
        if l.starts_with('[') {
            flush(&mut out, &mut name, &mut version, &mut cur);
            in_pkg = false;
            continue;
        }
        if !in_pkg {
            continue;
        }
        let field = |k: &str| {
            l.strip_prefix(k)
                .and_then(|r| r.split('"').next())
                .map(str::to_string)
        };
        if let Some(v) = field("name = \"") {
            name = Some(v);
        } else if let Some(v) = field("version = \"") {
            version = Some(v);
        } else if let Some(v) = field("source = \"") {
            cur.source = Some(v);
        } else if let Some(v) = field("checksum = \"") {
            cur.checksum = Some(v);
        }
    }
    flush(&mut out, &mut name, &mut version, &mut cur);
    out
}

/// The crates.io registry source string every fleet dependency must carry.
pub const CRATES_IO_SOURCE: &str = "registry+https://github.com/rust-lang/crates.io-index";

/// Identical (name, version) on both sides whose recorded checksums DIFFER: the registry served
/// different bytes for a version we already vetted. Never acceptable; no flag.
pub fn checksum_mismatches(
    after: &BTreeMap<(String, String), LockEntry>,
    prior: &BTreeMap<(String, String), LockEntry>,
) -> Vec<(String, String, String, String)> {
    let mut out = Vec::new();
    for (k, pe) in prior {
        if let (Some(ae), Some(pc)) = (after.get(k), &pe.checksum)
            && let Some(ac) = &ae.checksum
            && ac != pc
        {
            out.push((k.0.clone(), k.1.clone(), pc.clone(), ac.clone()));
        }
    }
    out
}

/// Entries whose source is not the crates.io index (git, path, another registry) and that the
/// prior blessed lock did not already carry with that same source. The root package has no
/// source and is skipped.
pub fn foreign_sources(
    after: &BTreeMap<(String, String), LockEntry>,
    prior: &BTreeMap<(String, String), LockEntry>,
) -> Vec<(String, String, String)> {
    let mut out = Vec::new();
    for (k, ae) in after {
        let Some(src) = &ae.source else { continue };
        if src == CRATES_IO_SOURCE {
            continue;
        }
        let known = prior
            .iter()
            .any(|(pk, pe)| pk.0 == k.0 && pe.source.as_deref() == Some(src.as_str()));
        if !known {
            out.push((k.0.clone(), k.1.clone(), src.clone()));
        }
    }
    out
}

/// crates.io login of the account that published `pkg@version` (None when the API omits it).
pub fn published_by(pkg: &str, version: &str) -> Result<Option<String>, String> {
    let url = format!("https://crates.io/api/v1/crates/{pkg}/{version}");
    let out = Command::new("curl")
        .args(["-q", "-sSfL", "-H", "User-Agent: hp-thermal-freeze", &url])
        .output()
        .map_err(|e| format!("curl: {e}"))?;
    if !out.status.success() {
        return Err(format!("{pkg} {version} not found on crates.io"));
    }
    let v: serde_json::Value =
        serde_json::from_slice(&out.stdout).map_err(|e| format!("crates.io JSON: {e}"))?;
    Ok(v.pointer("/version/published_by/login")
        .and_then(|l| l.as_str())
        .map(str::to_string))
}

/// Which directive an advisory instance traces to: the one naming its package, else transitive.
pub fn attribute<'a>(inst_package: &str, directives: &'a [Directive]) -> Option<&'a Directive> {
    directives.iter().find(|d| d.package == inst_package)
}

/// Highest resident version by canonical semver (`parse_ver`); unparseable versions sort last.
fn max_version(vs: &[String]) -> Option<&String> {
    vs.iter().max_by_key(|v| parse_ver(v))
}

/// Resident versions grouped by semver LINE (major, or 0.minor): Cargo coexists lines, and a
/// dependent switching from `syn ^3` to `syn ^2` is upstream choosing a line, not a rollback.
fn by_line(vs: &[String]) -> BTreeMap<(u64, u64), Vec<String>> {
    let mut m: BTreeMap<(u64, u64), Vec<String>> = BTreeMap::new();
    for v in vs {
        if let Some(pv) = parse_ver(v) {
            m.entry(line_of(pv)).or_default().push(v.clone());
        }
    }
    m
}

/// Rollbacks WITHIN a semver line: for every (package, line) resident on both sides, the
/// highest `after` version is lower than the highest `prior` version. `(name, prior, after)`.
/// A line present only in `prior` is not a downgrade (see `dropped_lines`): upstream's manifest
/// no longer resolves that line, and a directive cannot cross lines without a manifest change.
pub fn downgrades(
    after: &BTreeMap<String, Vec<String>>,
    prior: &BTreeMap<String, Vec<String>>,
) -> Vec<(String, String, String)> {
    let mut out = Vec::new();
    for (n, pv) in prior {
        let Some(av) = after.get(n) else { continue };
        let (pl, al) = (by_line(pv), by_line(av));
        for (line, pvs) in &pl {
            let Some(avs) = al.get(line) else { continue };
            if let (Some(p), Some(a)) = (max_version(pvs), max_version(avs))
                && let (Some(pp), Some(aa)) = (parse_ver(p), parse_ver(a))
                && aa < pp
            {
                out.push((n.clone(), p.clone(), a.clone()));
            }
        }
    }
    out
}

/// Semver lines we shipped that the new resolution no longer contains at all (`name line-max`):
/// reported, never auto-restored — that is upstream's dependency choice, reviewed through the
/// caps and vuln axes like any other change to the tree.
pub fn dropped_lines(
    after: &BTreeMap<String, Vec<String>>,
    prior: &BTreeMap<String, Vec<String>>,
) -> Vec<String> {
    let mut out = Vec::new();
    for (n, pv) in prior {
        let al = after.get(n).map(|v| by_line(v)).unwrap_or_default();
        for (line, pvs) in by_line(pv) {
            if !al.contains_key(&line)
                && let Some(p) = max_version(&pvs)
            {
                out.push(format!("{n} {p}"));
            }
        }
    }
    out
}

/// Directives that lift every within-line rollback back to the prior blessed version, skipping
/// packages the explicit directives already name. `at` is the resident version in that line, so
/// the spec stays unambiguous when several lines coexist.
pub fn carry_forward_directives(
    start: &BTreeMap<String, Vec<String>>,
    prior: &BTreeMap<String, Vec<String>>,
    explicit: &[Directive],
) -> Vec<Directive> {
    downgrades(start, prior)
        .into_iter()
        .filter(|(n, _, _)| !explicit.iter().any(|d| &d.package == n))
        .map(|(n, p, a)| Directive {
            package: n,
            version: p,
            at: Some(a),
        })
        .collect()
}

/// The `cargo update -p` spec for a directive against the lock AS IT STANDS: bare when exactly
/// one version of the package is resident (unambiguous, and immune to an earlier directive
/// having moved it), `pkg@current` when several coexist.
pub fn spec_for(resident: &BTreeMap<String, Vec<String>>, d: &Directive) -> String {
    match resident.get(&d.package) {
        Some(vs) if vs.len() == 1 => d.package.clone(),
        Some(vs) => match &d.at {
            Some(cur) if vs.contains(cur) => format!("{}@{cur}", d.package),
            _ => {
                // `at` went stale (an earlier move re-resolved it): the copy in the TARGET's
                // semver line is the one meant, when exactly one is resident there.
                let target_line = parse_ver(&d.version).map(line_of);
                let same_line: Vec<&String> = vs
                    .iter()
                    .filter(|v| parse_ver(v).map(line_of) == target_line)
                    .collect();
                match same_line.as_slice() {
                    [one] => format!("{}@{one}", d.package),
                    _ => d.package.clone(),
                }
            }
        },
        None => d.spec(),
    }
}

/// Is the package already at or above the directive's version within the target's line? Then
/// the move is moot (a sibling bump already carried it) and must not be attempted: `--precise`
/// to a LOWER version would be the rollback this machinery exists to prevent.
/// Does the live lock still hold ANY copy of the directive's semver line? Carry-forward
/// directives are computed before the explicit moves run; when an explicit move drops a whole
/// line (insta 1.49 sheds serde_yaml 0.8 and with it indexmap 1.x), there is nothing left to
/// restore, and `--precise` on the bare name would drag the SURVIVING line down across lines.
pub fn line_resident(resident: &BTreeMap<String, Vec<String>>, d: &Directive) -> bool {
    let Some(target) = parse_ver(&d.version) else {
        return true;
    };
    resident
        .get(&d.package)
        .into_iter()
        .flatten()
        .filter_map(|v| parse_ver(v))
        .any(|v| line_of(v) == line_of(target))
}

pub fn already_satisfied(resident: &BTreeMap<String, Vec<String>>, d: &Directive) -> bool {
    let Some(target) = parse_ver(&d.version) else {
        return false;
    };
    resident
        .get(&d.package)
        .into_iter()
        .flatten()
        .filter_map(|v| parse_ver(v))
        .any(|v| line_of(v) == line_of(target) && v >= target)
}

/// Names present after the directives that were not present before. Non-empty means the
/// change was not a drop-in, whatever the advisory delta says.
pub fn added_package_names(before: &BTreeSet<String>, after: &BTreeSet<String>) -> Vec<String> {
    after.difference(before).cloned().collect()
}

/// In-repo workspaces freeze-propose covers alongside the TOOLS.lock tools, so one soaked fix
/// lands in the tools, the app and xtask in the same batch. Frozen with `--workspace <dir>`.
pub const IN_REPO_WORKSPACES: &[&str] = &["app", "xtask"];

/// Where a proposal's lock for `name` belongs: an in-repo workspace's own Cargo.lock, else the
/// tool's frozen lock.
pub fn proposal_lock_path(name: &str) -> PathBuf {
    if IN_REPO_WORKSPACES.contains(&name) {
        PathBuf::from(name).join("Cargo.lock")
    } else {
        PathBuf::from("tools/locks").join(format!("{name}.lock"))
    }
}

/// Copy an in-repo workspace for freezing, without build output or VCS metadata.
fn copy_workspace(src: &Path, dst: &Path) -> std::io::Result<()> {
    std::fs::create_dir_all(dst)?;
    for e in std::fs::read_dir(src)? {
        let e = e?;
        let name = e.file_name();
        if name == "target" || name == ".git" {
            continue;
        }
        let (from, to) = (e.path(), dst.join(&name));
        if e.file_type()?.is_dir() {
            copy_workspace(&from, &to)?;
        } else {
            std::fs::copy(&from, &to)?;
        }
    }
    Ok(())
}

/// One `[[package]]` entry in full. All four fields are its identity: the same name and version
/// from another source, or with other bytes, is a different entry.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct LockRecord {
    pub name: String,
    pub version: String,
    pub source: Option<String>,
    pub checksum: Option<String>,
}

/// Every `[[package]]` entry of a Cargo.lock, twins included (`lock_entries` keys on name and
/// version, so two sources of one version collapse there).
pub fn lock_records(text: &str) -> BTreeSet<LockRecord> {
    let mut out = BTreeSet::new();
    let mut cur: Option<LockRecord> = None;
    let field = |l: &str, k: &str| {
        l.strip_prefix(k)
            .and_then(|r| r.split('"').next())
            .map(str::to_string)
    };
    for line in text.lines() {
        let l = line.trim();
        if l.starts_with('[') {
            if let Some(r) = cur.take() {
                out.insert(r);
            }
            if l == "[[package]]" {
                cur = Some(LockRecord {
                    name: String::new(),
                    version: String::new(),
                    source: None,
                    checksum: None,
                });
            }
            continue;
        }
        let Some(r) = cur.as_mut() else { continue };
        if let Some(v) = field(l, "name = \"") {
            r.name = v;
        } else if let Some(v) = field(l, "version = \"") {
            r.version = v;
        } else if let Some(v) = field(l, "source = \"") {
            r.source = Some(v);
        } else if let Some(v) = field(l, "checksum = \"") {
            r.checksum = Some(v);
        }
    }
    if let Some(r) = cur.take() {
        out.insert(r);
    }
    out
}

/// Entries a freeze added, sorted for judgment.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Additions {
    /// crates.io entries with a checksum: the registry judges each (soak, yank, checksum).
    pub registry: Vec<LockRecord>,
    /// Path entries under a name the starting lock did not carry as one: refused unless
    /// accepted like a new package name.
    pub new_paths: Vec<LockRecord>,
    /// Refused outright, with the reason.
    pub refused: Vec<String>,
}

/// Entries present after a freeze and not before, compared in full: directive targets, carried
/// versions and the resolver's own picks alike, so the registry vouches for the exact bytes the
/// lock pins. A path entry (no source) passes under a name the starting lock already carried as
/// a path entry (typically the checkout's own crates, whose version a rev or patch may move);
/// under any other name it is returned in `new_paths` for the reviewed lock-shape exception.
pub fn lock_additions(before: &BTreeSet<LockRecord>, after: &BTreeSet<LockRecord>) -> Additions {
    let path_names: BTreeSet<&str> = before
        .iter()
        .filter(|r| r.source.is_none())
        .map(|r| r.name.as_str())
        .collect();
    let mut out = Additions::default();
    for r in after.difference(before) {
        let (n, v) = (&r.name, &r.version);
        match r.source.as_deref() {
            None if path_names.contains(n.as_str()) => {}
            None => out.new_paths.push(r.clone()),
            Some(CRATES_IO_SOURCE) if r.checksum.is_some() => out.registry.push(r.clone()),
            Some(CRATES_IO_SOURCE) => out
                .refused
                .push(format!("{n} {v}: a crates.io entry without a checksum")),
            Some(s) => out.refused.push(format!(
                "{n} {v} <- {s}: not crates.io, so the registry cannot vouch for it"
            )),
        }
    }
    out
}

/// Judge crates.io's record of one exact version (`/api/v1/crates/{package}/{version}`): it must
/// echo the request, not be yanked, be at least `soak_days` old and carry a sha256 checksum.
/// Returns (age in whole days, checksum). Every missing or malformed field refuses.
pub fn judge_registry_version(
    v: &serde_json::Value,
    package: &str,
    version: &str,
    now_epoch: i64,
    soak_days: i64,
) -> Result<(i64, String), String> {
    let field = |k: &str| v.pointer(&format!("/version/{k}"));
    let echoed = (
        field("crate").and_then(|x| x.as_str()),
        field("num").and_then(|x| x.as_str()),
    );
    if echoed != (Some(package), Some(version)) {
        return Err(format!(
            "{package} {version}: crates.io answered for {echoed:?}, not the version asked"
        ));
    }
    match field("yanked").and_then(|y| y.as_bool()) {
        Some(false) => {}
        Some(true) => {
            return Err(format!(
                "{package} {version} is YANKED — never a promotion target"
            ));
        }
        None => return Err(format!("{package} {version}: no yanked flag")),
    }
    let created = field("created_at")
        .and_then(|c| c.as_str())
        .ok_or_else(|| format!("{package} {version}: no publish date"))?;
    let age = age_days(created, now_epoch)
        .ok_or_else(|| format!("{package} {version}: unparseable publish date"))?;
    if age < soak_days {
        return Err(format!(
            "{package} {version} is {age}d old — has not soaked ({soak_days}d required)"
        ));
    }
    let sum = field("checksum")
        .and_then(|c| c.as_str())
        .filter(|c| c.len() == 64 && c.bytes().all(|b| b.is_ascii_hexdigit()))
        .ok_or_else(|| format!("{package} {version}: no sha256 checksum"))?;
    Ok((age, sum.to_ascii_lowercase()))
}

/// Fetch and judge crates.io's record of one exact version (see `judge_registry_version`).
pub fn registry_version(
    package: &str,
    version: &str,
    now_epoch: i64,
    soak_days: i64,
) -> Result<(i64, String), String> {
    let url = format!("https://crates.io/api/v1/crates/{package}/{version}");
    // -q first: no .curlrc. https only, and no redirects.
    let out = Command::new("curl")
        .args([
            "-q",
            "-sSf",
            "--proto",
            "=https",
            "-H",
            "User-Agent: hp-thermal-freeze",
            &url,
        ])
        .output()
        .map_err(|e| format!("curl: {e}"))?;
    // An instrument failure is UNEVALUATED, never a verdict: freeze-propose pages on the marker.
    if !out.status.success() {
        return Err(format!(
            "UNEVALUATED: {package} {version}: crates.io API request failed ({}): {}",
            out.status,
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).map_err(|e| {
        format!("UNEVALUATED: {package} {version}: crates.io answered unparseable JSON ({e})")
    })?;
    judge_registry_version(&v, package, version, now_epoch, soak_days)
}

pub fn check_target(d: &Directive, now_epoch: i64, soak_days: i64) -> Result<i64, String> {
    registry_version(&d.package, &d.version, now_epoch, soak_days).map(|(age, _)| age)
}

/// A quality-passing `lock-shape` statement accepting package `name` for `tool`.
pub fn lock_shape_accepted(acks: &crate::gate::Acks, tool: &str, name: &str) -> bool {
    acks.entries.iter().any(|a| {
        a.get("axis").and_then(|v| v.as_str()) == Some("lock-shape")
            && a.pointer("/product/name").and_then(|v| v.as_str()) == Some(tool)
            && a.pointer("/package/name").and_then(|v| v.as_str()) == Some(name)
    })
}

/// The statement a maintainer commits to accept a new package name. `status_notes` is empty on
/// purpose: the quality bar refuses it until the review is written down.
pub fn lock_shape_template(tool: &str, name: &str) -> String {
    serde_json::json!({
        "schema": "hp-thermal/evidence-ack/v1",
        "axis": "lock-shape",
        "product": {"name": tool},
        "package": {"name": name},
        "status": "reviewed",
        "status_notes": "",
        "author": "",
        "timestamp": "",
        "refs": []
    })
    .to_string()
}

/// Instances present after the freeze but not before — the thing a freeze must never add.
pub fn added_instances(before: &BTreeSet<Instance>, after: &BTreeSet<Instance>) -> Vec<Instance> {
    let key = |i: &Instance| (i.id.clone(), i.package.clone(), i.version.clone());
    let before_keys: BTreeSet<_> = before.iter().map(key).collect();
    after
        .iter()
        .filter(|i| !before_keys.contains(&key(i)))
        .cloned()
        .collect()
}

/// Instances removed by the freeze — the improvement being claimed.
pub fn removed_instances(before: &BTreeSet<Instance>, after: &BTreeSet<Instance>) -> Vec<Instance> {
    let key = |i: &Instance| (i.id.clone(), i.package.clone(), i.version.clone());
    let after_keys: BTreeSet<_> = after.iter().map(key).collect();
    before
        .iter()
        .filter(|i| !after_keys.contains(&key(i)))
        .cloned()
        .collect()
}

/// Instances present, unchanged, on both sides (same id, package, version): the residue a
/// certified change leaves for the maintainer. Listed by name so the output IS the queue.
pub fn carried_instances(before: &BTreeSet<Instance>, after: &BTreeSet<Instance>) -> Vec<Instance> {
    let key = |i: &Instance| (i.id.clone(), i.package.clone(), i.version.clone());
    let bk: BTreeSet<_> = before.iter().map(key).collect();
    after
        .iter()
        .filter(|i| bk.contains(&key(i)))
        .cloned()
        .collect()
}

/// Split the instance-level "added" set into what actually matters for REFUSAL (#255 §4).
///
/// Instance tuples (id, package, version) stay the identity for evidence and acks
/// (#241 §6), but the refusal rule must key on RISK, not on version movement: a bump
/// that carries the SAME advisory onto the new version (h2 0.3.13 -> 0.3.27, both
/// hit by RUSTSEC-2026-0258) did not fix that advisory — but it introduced no new
/// risk either, and refusing it blocks a batch that is otherwise a pure improvement.
///
/// Per (advisory-id, package) key:
///   * key absent before, present after            -> GENUINE regression (refuse);
///   * key present in both, instance COUNT grew    -> GENUINE regression (a second
///     vulnerable resident version doubles exposure — the #241 §6 case);
///   * key present in both, count same/shrunk, but
///     the version moved                           -> UNFIXED-carried (report, allow).
///
/// The (id, package) pair — not the bare id — is the key because warning kinds
/// without an advisory id (`yanked`) use the kind as the id: bare-id keying would
/// let a NEWLY-yanked package hide behind any pre-existing yanked finding.
pub fn split_regressions(
    before: &BTreeSet<Instance>,
    after: &BTreeSet<Instance>,
) -> (Vec<Instance>, Vec<Instance>) {
    use std::collections::BTreeMap;
    let count_by_key = |set: &BTreeSet<Instance>| -> BTreeMap<(String, String), usize> {
        let mut m = BTreeMap::new();
        for i in set {
            *m.entry((i.id.clone(), i.package.clone())).or_insert(0) += 1;
        }
        m
    };
    let before_counts = count_by_key(before);
    let after_counts = count_by_key(after);
    let mut genuine = Vec::new();
    let mut unfixed = Vec::new();
    for inst in added_instances(before, after) {
        let k = (inst.id.clone(), inst.package.clone());
        let was = before_counts.get(&k).copied().unwrap_or(0);
        let now = after_counts.get(&k).copied().unwrap_or(0);
        if was == 0 || now > was {
            genuine.push(inst);
        } else {
            unfixed.push(inst);
        }
    }
    (genuine, unfixed)
}

fn git(args: &[&str], cwd: Option<&Path>) -> Result<(), String> {
    let mut c = Command::new("git");
    c.args(args);
    if let Some(d) = cwd {
        c.current_dir(d);
    }
    let st = c.status().map_err(|e| format!("git: {e}"))?;
    st.success()
        .then_some(())
        .ok_or_else(|| format!("git {:?} failed", args))
}

pub fn run(args: &[String]) -> i32 {
    let mut tool = String::new();
    let mut repo = String::new();
    let mut rev = String::new();
    // --workspace <dir>: freeze an IN-REPO workspace (IN_REPO_WORKSPACES) instead of cloning a
    // pinned upstream rev. Its own Cargo.lock is the starting point; everything after the
    // checkout is the same machinery.
    let mut workspace: Option<PathBuf> = None;
    let mut directives: Vec<String> = Vec::new();
    let mut out_dir = PathBuf::from("tools/locks");
    let mut soak = crate::explore::SOAK_DAYS;
    let mut now_epoch: i64 = 0;
    let mut allow_added = false;
    let mut dry_run = false;
    // --base <lock>: apply directives atop an EXISTING frozen resolution instead of upstream's
    // lock. Needed because a curated lock's history is not replayable as precise-updates (the
    // cargo-audit rand 0.9->0.10 crossing used the explorer's escalation ladder); without this,
    // incremental fixes had to be applied by hand-verified staged checkout, outside freeze's
    // soak/yank/advisory-delta ladder. The "before" posture becomes the base lock's posture.
    let mut base: Option<PathBuf> = None;
    // --patches <dir>: stage tools/patches/<tool>/*.patch onto the checkout BEFORE the lock,
    // in the producer's exact order. A curated lock built against patched manifests (cargo-vet's
    // keystone) cannot be resolved against unpatched ones; without staging, --base would
    // re-resolve the tree instead of applying directives atop it. Each patch is `git apply
    // --check`ed first: a patch that no longer applies is a hard stop, same as the producer.
    let mut patches: Option<PathBuf> = None;
    // --require-improvement: refuse unless at least one instance is FIXED. freeze alone only
    // refuses regressions (genuinely added); the autonomous "strictly better" certificate needs
    // the other half -- a change that fixes nothing is not better, however clean its delta
    // (measured: ruzstd 0.8.3 is newer than 0.8.2 and clears nothing, 0 fixed / 2 -> 2).
    let mut require_improvement = false;
    // --accept-new-package <name>: a REVIEWED exception to the lockfile shape invariant. The
    // invariant refuses any new package name because that is the shape a smuggled crate takes;
    // when a legitimate fix cannot avoid pulling one in (tokio 1.51 -> windows-link), the human
    // review the refusal asks for is recorded as a `lock-shape` statement in the tool's ack
    // lattice, and this flag names the package. Without the statement the flag does nothing:
    // the acceptance lives in a signed, committed line, not in a command-line argument.
    let mut accept_new: Vec<String> = Vec::new();
    let mut evidence_dir = PathBuf::from("supply-chain/evidence");
    // --prior-lock <lock>: the resolution we PREVIOUSLY blessed for this tool (tools/locks/<tool>.lock
    // on main). A rev bump starts from upstream's committed lock, which may be months older than
    // our curation, so without this the "delta" would be measured against a baseline we never
    // shipped: 122 packages resolved LOWER than our blessed cargo-vet lock when v0.10.3 was first
    // frozen (2026-11-12). Three effects: names already in the prior lock are not "new" to the
    // shape invariant (they were blessed, for this tool); every package resolved below its prior
    // version is a REGRESSION and refuses the write unless --allow-downgrade names it; and
    // --carry-forward adds directives that lift such packages back to the prior version first.
    let mut prior_lock: Option<PathBuf> = None;
    let mut carry_forward = false;
    let mut allow_downgrade: Vec<String> = Vec::new();
    // --allow-publisher-change <pkg>: an explicit target published by a different crates.io
    // account than the version we ship is the maintainer-takeover shape; refused unless named
    // after review.
    let mut allow_publisher_change: Vec<String> = Vec::new();
    let mut soak_overridden = false;
    let mut now_overridden = false;
    let mut it = args.iter().skip(1);
    while let Some(a) = it.next() {
        match a.as_str() {
            "--tool" => tool = it.next().cloned().unwrap_or_default(),
            "--repo" => repo = it.next().cloned().unwrap_or_default(),
            "--rev" => rev = it.next().cloned().unwrap_or_default(),
            "--workspace" => workspace = it.next().map(PathBuf::from),
            "--update" => {
                if let Some(v) = it.next() {
                    directives.push(v.clone());
                }
            }
            "--out-dir" => {
                if let Some(v) = it.next() {
                    out_dir = v.into();
                }
            }
            // TIME/POLICY OVERRIDES ARE RESEARCH-ONLY (see the guard below `--dry-run`):
            // they can only ever produce a report, never a written lock. Tracked so the guard
            // can tell "maintainer passed a value" from "default".
            "--soak-days" => {
                soak = it.next().and_then(|v| v.parse().ok()).unwrap_or(soak);
                soak_overridden = true;
            }
            "--now-epoch" => {
                now_epoch = it.next().and_then(|v| v.parse().ok()).unwrap_or(0);
                now_overridden = now_epoch != 0;
            }
            // Escape hatch for a deliberate, reviewed trade — never the default.
            "--allow-added-advisories" => allow_added = true,
            // Evaluate + report the full delta, write NOTHING. The safe way to try a batch:
            // see which directives are reachable and what they'd buy before committing a lock.
            "--dry-run" => dry_run = true,
            "--base" => base = it.next().map(PathBuf::from),
            "--patches" => patches = it.next().map(PathBuf::from),
            "--require-improvement" => require_improvement = true,
            "--accept-new-package" => {
                if let Some(v) = it.next() {
                    accept_new.push(v.clone());
                }
            }
            "--evidence" => {
                if let Some(v) = it.next() {
                    evidence_dir = PathBuf::from(v);
                }
            }
            "--prior-lock" => prior_lock = it.next().map(PathBuf::from),
            "--carry-forward" => carry_forward = true,
            "--allow-downgrade" => {
                if let Some(v) = it.next() {
                    allow_downgrade.push(v.clone());
                }
            }
            "--allow-publisher-change" => {
                if let Some(v) = it.next() {
                    allow_publisher_change.push(v.clone());
                }
            }
            other => {
                eprintln!("freeze: unknown arg {other}");
                return 2;
            }
        }
    }
    // FAIL-CLOSED (#264): a soak verdict computed against overridden time or a loosened
    // threshold is a RESEARCH result, not a safety result. Such a run may print a report but
    // must never produce a lock, because a lock carries no record of the clock that judged it
    // -- downstream (gate, producer, bless) would read a forged-soak lock as indistinguishable
    // from an honest one. Refusing to WRITE is the property that makes the override safe: it
    // cannot manufacture a belief in safety that was never checked.
    if (now_overridden || soak_overridden) && !dry_run {
        eprintln!(
            "freeze: --now-epoch / --soak-days are research-only overrides and require --dry-run.
                    A lock records no evidence of the clock or threshold used, so a written lock
                    must always be judged by real time against the committed policy (#264)."
        );
        return 2;
    }
    if workspace.is_some() && (patches.is_some() || !repo.is_empty() || !rev.is_empty()) {
        eprintln!(
            "freeze: --workspace freezes an in-repo workspace; it takes no --repo, --rev or --patches"
        );
        return 2;
    }
    if workspace.is_some() {
        repo = "in-repo".into();
        rev = workspace
            .as_ref()
            .map(|w| w.display().to_string())
            .unwrap_or_default();
    }
    if tool.is_empty()
        || repo.is_empty()
        || rev.is_empty()
        || (directives.is_empty() && patches.is_none())
    {
        eprintln!(
            "usage: cargo xtask freeze --tool <name> --repo <owner/repo> --rev <sha> \\\n\
             \x20         --update <pkg>[@cur]=<ver> [--update ...] [--soak-days N] [--out-dir DIR] [--dry-run]\n\
             \x20         (--update is optional with --patches: a patches-only freeze reconciles the lock)"
        );
        return 2;
    }
    if now_overridden || soak_overridden {
        println!(
            "# RESEARCH RUN -- overridden instruments: now-epoch={} soak-days={}. Dry-run only;
             # no lock can be written from this run, and its soak verdicts are NOT safety claims.",
            if now_overridden {
                now_epoch.to_string()
            } else {
                "real".into()
            },
            soak
        );
    }
    if now_epoch == 0 {
        now_epoch = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0);
    }

    // 1. Parse + SAFETY-CHECK every directive before touching a repo.
    let mut parsed = Vec::new();
    for d in &directives {
        match parse_directive(d) {
            Ok(p) => parsed.push(p),
            Err(e) => {
                eprintln!("freeze: {e}");
                return 2;
            }
        }
    }
    println!(
        "# freeze {tool} @ {} ({} directive(s))",
        &rev[..12.min(rev.len())],
        parsed.len()
    );
    for p in &parsed {
        match check_target(p, now_epoch, soak) {
            Ok(age) => println!(
                "  target OK: {} {} ({age}d old, not yanked)",
                p.package, p.version
            ),
            Err(e) => {
                eprintln!("  REFUSED: {e}");
                return 1;
            }
        }
    }

    // 2. Clone at the pinned rev, or copy the in-repo workspace.
    let work = std::env::temp_dir().join(format!("freeze-{tool}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&work);
    if let Some(ws) = &workspace {
        if let Err(e) = copy_workspace(ws, &work) {
            eprintln!("freeze: cannot copy workspace {}: {e}", ws.display());
            let _ = std::fs::remove_dir_all(&work);
            return 1;
        }
    } else {
        let url = format!("https://github.com/{repo}");
        if let Err(e) = git(&["init", "-q", work.to_str().unwrap_or_default()], None)
            .and_then(|_| git(&["remote", "add", "origin", &url], Some(&work)))
            .and_then(|_| {
                git(
                    &["fetch", "-q", "--depth", "1", "origin", &rev],
                    Some(&work),
                )
            })
            .and_then(|_| git(&["checkout", "-q", "FETCH_HEAD"], Some(&work)))
        {
            eprintln!("freeze: {e}");
            return 1;
        }
    }
    let lock = work.join("Cargo.lock");
    if !lock.exists() {
        eprintln!("freeze: {repo}@{rev} has no root Cargo.lock — cannot freeze");
        let _ = std::fs::remove_dir_all(&work);
        return 1;
    }

    // 2a. --patches: stage the tool's patches onto the clean checkout first, producer order.
    // `git apply --check` before `git apply`, and a patch that fails to apply stops the run --
    // the same fail-closed supersession rule build-tools.yml enforces.
    if let Some(pdir) = &patches {
        // `git apply` runs with cwd = the staged checkout: patch paths must be absolute.
        // `absolute`, not `canonicalize` (git rejects its `\?\` form).
        let pdir = match std::path::absolute(pdir) {
            Ok(a) => a,
            Err(e) => {
                eprintln!(
                    "freeze: --patches {} cannot be absolutized: {e}",
                    pdir.display()
                );
                let _ = std::fs::remove_dir_all(&work);
                return 1;
            }
        };
        let files: Vec<PathBuf> = match patch_files(&pdir) {
            Ok(f) => f,
            Err(e) => {
                eprintln!("freeze: --patches {} unreadable: {e}", pdir.display());
                let _ = std::fs::remove_dir_all(&work);
                return 1;
            }
        };
        for pf in &files {
            let Some(pfs) = pf.to_str() else {
                eprintln!("freeze: patch path is not UTF-8: {}", pf.display());
                let _ = std::fs::remove_dir_all(&work);
                return 1;
            };
            if git(&["apply", "--check", pfs], Some(&work)).is_err()
                || git(&["apply", pfs], Some(&work)).is_err()
            {
                eprintln!(
                    "freeze: patch {} no longer applies to {repo}@{rev} -- superseded or \
                     conflicting; refresh or drop it (fail-closed)",
                    pf.display()
                );
                let _ = std::fs::remove_dir_all(&work);
                return 1;
            }
            println!("# patch applied: {}", pf.display());
        }
    }

    // 2b. --base: the existing frozen resolution REPLACES upstream's lock as the starting
    // point, so directives apply atop the curation and "before" is the posture we actually
    // ship. Unreadable base = stop; never silently fall back to upstream's lock, which would
    // make the delta describe a tree we do not build.
    if let Some(b) = &base {
        match std::fs::read(b) {
            Ok(bytes) => {
                if let Err(e) = std::fs::write(&lock, bytes) {
                    eprintln!(
                        "freeze: cannot stage --base {} into the checkout: {e}",
                        b.display()
                    );
                    let _ = std::fs::remove_dir_all(&work);
                    return 1;
                }
                println!(
                    "# base: {} (directives apply atop this resolution)",
                    b.display()
                );
            }
            Err(e) => {
                eprintln!("freeze: --base {} unreadable: {e}", b.display());
                let _ = std::fs::remove_dir_all(&work);
                return 1;
            }
        }
    }
    // Snapshot the package NAME set before any directive runs. A drop-in may move versions
    // and may prune transitive packages, but it must never INTRODUCE a package name: a new
    // name entering through a "fix" is exactly the shape of a smuggled or squatted crate,
    // and no advisory delta would notice it. Checked after the directives, below.
    let names_before = match lock_package_names(&lock) {
        Ok(n) => n,
        Err(e) => {
            eprintln!("freeze: cannot read package names from the starting lock: {e}");
            let _ = std::fs::remove_dir_all(&work);
            return 1;
        }
    };
    // And every entry in full: whatever this run adds is judged against it, below.
    let records_before = match std::fs::read_to_string(&lock) {
        Ok(t) => lock_records(&t),
        Err(e) => {
            eprintln!("freeze: cannot read the starting lock: {e}");
            let _ = std::fs::remove_dir_all(&work);
            return 1;
        }
    };

    // 2c. --prior-lock: what we last blessed for this tool. Read once; used for carry-forward
    // directives here, for the shape invariant and the regression check below.
    let prior: Option<BTreeMap<String, Vec<String>>> = match &prior_lock {
        None => None,
        Some(pl) => match std::fs::read_to_string(pl) {
            Ok(t) => Some(lock_package_versions(&t)),
            Err(e) => {
                eprintln!("freeze: --prior-lock {} unreadable: {e}", pl.display());
                let _ = std::fs::remove_dir_all(&work);
                return 1;
            }
        },
    };
    // 2d. Publisher continuity (per explicit directive): the account that published the target
    // must be the one that published the version we ship, unless the change was reviewed.
    {
        let start_v = std::fs::read_to_string(&lock)
            .map(|t| lock_package_versions(&t))
            .unwrap_or_default();
        for d in &parsed {
            let cur = d.at.clone().or_else(|| {
                let target_line = parse_ver(&d.version).map(line_of);
                start_v.get(&d.package).and_then(|vs| {
                    vs.iter()
                        .find(|v| parse_ver(v).map(line_of) == target_line)
                        .cloned()
                })
            });
            let Some(cur) = cur else { continue };
            if cur == d.version {
                continue;
            }
            match (
                published_by(&d.package, &cur),
                published_by(&d.package, &d.version),
            ) {
                (Ok(Some(a)), Ok(Some(b))) if a != b => {
                    if allow_publisher_change.contains(&d.package) {
                        println!(
                            "  publisher change allowed by flag: {} {cur} ({a}) -> {} ({b})",
                            d.package, d.version
                        );
                    } else {
                        eprintln!(
                            "  REFUSED: {} {cur} was published by `{a}`, {} by `{b}` -- a new \
                             publisher on a crate we ship is reviewed before it is adopted \
                             (--allow-publisher-change {} after review)",
                            d.package, d.version, d.package
                        );
                        let _ = std::fs::remove_dir_all(&work);
                        return 1;
                    }
                }
                (Ok(_), Ok(_)) => {}
                (Err(e), _) | (_, Err(e)) => {
                    eprintln!(
                        "  REFUSED: publisher continuity for {} is UNKNOWN ({e}) -- not read as unchanged",
                        d.package
                    );
                    let _ = std::fs::remove_dir_all(&work);
                    return 1;
                }
            }
        }
    }

    let mut carried_directives: Vec<Directive> = Vec::new();
    if carry_forward {
        let Some(prior) = &prior else {
            eprintln!("freeze: --carry-forward needs --prior-lock");
            let _ = std::fs::remove_dir_all(&work);
            return 1;
        };
        let start = match std::fs::read_to_string(&lock) {
            Ok(t) => lock_package_versions(&t),
            Err(e) => {
                eprintln!("freeze: cannot read the starting lock: {e}");
                let _ = std::fs::remove_dir_all(&work);
                return 1;
            }
        };
        let carried = carry_forward_directives(&start, prior, &parsed);
        if carried.is_empty() {
            println!("# carry-forward: nothing resolved below the prior blessed lock");
        }
        for d in &carried {
            // A previously blessed version still has to be non-yanked today.
            match check_target(d, now_epoch, soak) {
                Ok(_) => println!(
                    "# carry-forward: {} {} -> {} (prior blessed version)",
                    d.package,
                    d.at.as_deref().unwrap_or("?"),
                    d.version
                ),
                Err(e) => {
                    eprintln!("  REFUSED: carry-forward {}: {e}", d.package);
                    let _ = std::fs::remove_dir_all(&work);
                    return 1;
                }
            }
        }
        carried_directives = carried;
    }

    // 3. Advisory posture BEFORE (the starting lock), at this DB state.
    let before = match run_audit(&lock, false) {
        Ok(a) => extract_instances(&a),
        Err(e) => {
            eprintln!("freeze: baseline audit failed: {e}");
            let _ = std::fs::remove_dir_all(&work);
            return 1;
        }
    };

    // 3a. Patches can change what the manifest requires (a feature dropped, a dependency gone),
    //     leaving the starting lock stale: `cargo build --locked` still builds, but `cargo
    //     metadata --locked`, which cargo-auditable runs inside every build, refuses. Reconcile
    //     before any directive. `cargo update --workspace` re-resolves without moving a
    //     dependency's version, so the only acceptable effect is a removal (`prune_only`).
    if patches.is_some() {
        let start = std::fs::read_to_string(&lock).unwrap_or_default();
        let out = Command::new("cargo")
            .current_dir(&work)
            .args(["update", "--workspace"])
            .env_remove("CARGO")
            .env_remove("RUSTC")
            .env_remove("RUSTUP_TOOLCHAIN")
            .output();
        let ok = match out {
            Ok(o) if o.status.success() => true,
            Ok(o) => {
                eprintln!(
                    "freeze: cargo update --workspace failed on the patched manifest: {}",
                    String::from_utf8_lossy(&o.stderr).trim()
                );
                false
            }
            Err(e) => {
                eprintln!("freeze: cannot run cargo update --workspace: {e}");
                false
            }
        };
        if !ok {
            let _ = std::fs::remove_dir_all(&work);
            return 1;
        }
        let now = std::fs::read_to_string(&lock).unwrap_or_default();
        match prune_only(&start, &now) {
            Ok(pruned) if pruned.is_empty() => {
                println!("# lock agrees with the patched manifest (nothing to prune)")
            }
            Ok(pruned) => {
                for p in pruned {
                    println!("  pruned by the patched manifest: {p}");
                }
            }
            Err(e) => {
                eprintln!("  REFUSED: {e}");
                let _ = std::fs::remove_dir_all(&work);
                return 1;
            }
        }
    }

    // 4. Apply the directives. `cargo update --precise` moves ONLY the named packages
    //    (plus whatever their own requirements force), keeping the rest of upstream's
    //    vetted resolution intact — minimal deviation, recorded in full by the lock diff.
    // Apply EVERY directive and report EVERY refusal before failing. Stopping at the first one
    // turned a ten-directive batch into ten cycles of discovery (the same defect fixed in the
    // caps gate, #305, and the producer loop, #324). Nothing is written on any refusal: a
    // partial set is not the set that was reviewed, so no delta is computed for it either.
    // One `cargo update -p --precise` attempt; Ok(true) moved, Ok(false) already satisfied,
    // Err(reason) unreachable (cargo's own words: the requirement that caps the move).
    let attempt = |p: &Directive| -> Result<bool, String> {
        let resident = std::fs::read_to_string(&lock)
            .map(|t| lock_package_versions(&t))
            .unwrap_or_default();
        if already_satisfied(&resident, p) {
            return Ok(false);
        }
        let spec = spec_for(&resident, p);
        let out = Command::new("cargo")
            .current_dir(&work)
            .args(["update", "-p", &spec, "--precise", &p.version])
            .env_remove("CARGO")
            .env_remove("RUSTC")
            .env_remove("RUSTUP_TOOLCHAIN")
            .output()
            .map_err(|e| format!("cannot run cargo update: {e}"))?;
        if out.status.success() {
            return Ok(true);
        }
        let err = String::from_utf8_lossy(&out.stderr);
        let why: Vec<&str> = err
            .lines()
            .filter(|l| !l.trim().is_empty() && !l.contains("Updating crates.io index"))
            .take(6)
            .collect();
        Err(format!(
            "cargo update -p {spec} --precise {} failed — unreachable from this tree's \
             requirements:\n      {}",
            p.version,
            why.join("\n      ")
        ))
    };
    let mut refused: Vec<String> = Vec::new();
    // Explicit directives are the fixes; they move first and a failure is a hard refusal.
    for p in &parsed {
        match attempt(p) {
            Ok(true) => println!("  updated {} -> {}", p.package, p.version),
            Ok(false) => println!(
                "  {} already at or above {} in its line (moved by a sibling)",
                p.package, p.version
            ),
            Err(why) => {
                eprintln!("  REFUSED: {why}");
                refused.push(format!("{}={}", p.package, p.version));
            }
        }
    }
    // Carry-forward moves can depend on each other (icu_collections needs icu_normalizer to have
    // moved first): apply in passes until a pass makes no progress; what remains is unreachable
    // under the new rev's requirements and is reported with cargo's reason.
    let mut pending = carried_directives.clone();
    let mut carried_count = 0usize;
    let mut moot: Vec<String> = Vec::new();
    while !pending.is_empty() {
        let mut next = Vec::new();
        let mut last_err: BTreeMap<String, String> = BTreeMap::new();
        for p in &pending {
            // A carried line an explicit move removed entirely is moot, not unreachable: the
            // explicit directive owns that change and `dropped_lines` reports it below.
            let resident = std::fs::read_to_string(&lock)
                .map(|t| lock_package_versions(&t))
                .unwrap_or_default();
            if !line_resident(&resident, p) {
                moot.push(format!("{} {}", p.package, p.version));
                continue;
            }
            match attempt(p) {
                Ok(true) => {
                    carried_count += 1;
                    println!(
                        "  carried {} -> {} (prior blessed version)",
                        p.package, p.version
                    );
                }
                Ok(false) => {}
                Err(why) => {
                    last_err.insert(p.package.clone(), why);
                    next.push(p.clone());
                }
            }
        }
        if next.len() == pending.len() {
            for p in &next {
                eprintln!(
                    "  REFUSED: carry-forward {}={}: {}",
                    p.package,
                    p.version,
                    last_err.get(&p.package).map(String::as_str).unwrap_or("?")
                );
                refused.push(format!("{}={}", p.package, p.version));
            }
            break;
        }
        pending = next;
    }
    if !carried_directives.is_empty() {
        println!(
            "# carry-forward: {carried_count} of {} prior versions restored",
            carried_directives.len()
        );
    }
    if !moot.is_empty() {
        println!(
            "  carry-forward lines removed by an explicit move (nothing left to restore): {}",
            moot.join(", ")
        );
    }
    if !refused.is_empty() {
        eprintln!(
            "freeze: {} directive(s) unreachable: {refused:?} -- no lock written, no delta \
             computed (a partial set is not the reviewed set)",
            refused.len()
        );
        let _ = std::fs::remove_dir_all(&work);
        return 1;
    }

    // 5. Advisory posture AFTER — same DB state (--no-fetch), so the diff isolates the
    //    resolution change from advisory-DB drift (#241 §5).
    // LOCKFILE SHAPE INVARIANT. Precise-updates of named packages may change versions and may
    // prune transitive packages that the new versions no longer need; they may never ADD a
    // package name. `cargo update -p <name>` already refuses a name absent from the graph
    // (measured: "package ID specification `rustlss` did not match any packages"), so this is
    // the belt to that brace -- it catches a new transitive dependency riding in on a version
    // bump, which is the shape a smuggled crate would take and which no advisory delta sees.
    // Hard refusal, dry-run included: a certificate is not issued for a tree that grew.
    let names_after = match lock_package_names(&lock) {
        Ok(n) => n,
        Err(e) => {
            eprintln!("freeze: cannot read package names from the updated lock: {e}");
            let _ = std::fs::remove_dir_all(&work);
            return 1;
        }
    };
    let mut added_names = added_package_names(&names_before, &names_after);
    if let Some(prior) = &prior {
        let (known, novel): (Vec<String>, Vec<String>) =
            added_names.into_iter().partition(|n| prior.contains_key(n));
        for n in &known {
            println!(
                "  carried name `{n}`: not in upstream's lock, but in the prior blessed lock for \
                 this tool — already in service, not a new party"
            );
        }
        added_names = novel;
    }
    if !added_names.is_empty() {
        // Each new name must be BOTH named on the command line and covered by a quality-passing
        // `lock-shape` statement for this tool. Either half alone refuses.
        let acks = crate::gate::load_acks(&evidence_dir.join(&tool).join("acks.jsonl"))
            .unwrap_or_else(|e| {
                eprintln!("  ack lattice unreadable ({e}) -- treating as NO acceptances");
                crate::gate::Acks {
                    entries: Vec::new(),
                    rejected: Vec::new(),
                }
            });
        let unaccepted: Vec<&String> = added_names
            .iter()
            .filter(|n| !(accept_new.contains(*n) && lock_shape_accepted(&acks, &tool, n)))
            .collect();
        if !unaccepted.is_empty() {
            eprintln!(
                "  REFUSED: the directives INTRODUCED package name(s) {added_names:?} -- a drop-in \
                 may move versions and prune, never add. Review the new dependency by hand before \
                 any bless (lockfile shape invariant). To accept a reviewed name: commit a \
                 `lock-shape` statement for it in supply-chain/evidence/{tool}/acks.jsonl AND pass \
                 --accept-new-package <name>:\n    {}",
                unaccepted
                    .iter()
                    .map(|n| lock_shape_template(&tool, n))
                    .collect::<Vec<_>>()
                    .join("\n    ")
            );
            let _ = std::fs::remove_dir_all(&work);
            return 1;
        }
        for n in &added_names {
            println!(
                "  ACCEPTED new package name `{n}` under a reviewed lock-shape statement in \
                 supply-chain/evidence/{tool}/acks.jsonl (shape invariant exception, recorded)"
            );
        }
    }
    let pruned: Vec<&String> = names_before.difference(&names_after).collect();
    if !pruned.is_empty() {
        println!("  pruned (no longer needed by the new versions): {pruned:?}");
    }
    // Strictly better is measured against what WE shipped, not against upstream's lock: a
    // package resolved below its previously blessed version is a regression (fixed bugs lost,
    // possibly fixed advisories lost), whatever the advisory delta says. Refused unless named.
    if let Some(prior) = &prior {
        let after_v = match std::fs::read_to_string(&lock) {
            Ok(t) => lock_package_versions(&t),
            Err(e) => {
                eprintln!("freeze: cannot read the updated lock: {e}");
                let _ = std::fs::remove_dir_all(&work);
                return 1;
            }
        };
        // Same version, different bytes: tampering or registry corruption, never acceptable.
        let (after_e, prior_e) = (
            std::fs::read_to_string(&lock)
                .map(|t| lock_entries(&t))
                .unwrap_or_default(),
            prior_lock
                .as_ref()
                .and_then(|p| std::fs::read_to_string(p).ok())
                .map(|t| lock_entries(&t))
                .unwrap_or_default(),
        );
        let bad_sums = checksum_mismatches(&after_e, &prior_e);
        if !bad_sums.is_empty() {
            eprintln!(
                "  REFUSED: {} identical package version(s) carry a DIFFERENT checksum than the prior \
                 blessed lock -- the registry served other bytes for a version we vetted: {}",
                bad_sums.len(),
                bad_sums
                    .iter()
                    .map(|(n, v, p, a)| format!("{n} {v} prior {}.. now {}..", &p[..12], &a[..12]))
                    .collect::<Vec<_>>()
                    .join(", ")
            );
            let _ = std::fs::remove_dir_all(&work);
            return 1;
        }
        let foreign = foreign_sources(&after_e, &prior_e);
        if !foreign.is_empty() {
            eprintln!(
                "  REFUSED: {} package(s) resolve from a source other than crates.io that the prior \
                 lock did not carry: {}",
                foreign.len(),
                foreign
                    .iter()
                    .map(|(n, v, src)| format!("{n} {v} <- {src}"))
                    .collect::<Vec<_>>()
                    .join(", ")
            );
            let _ = std::fs::remove_dir_all(&work);
            return 1;
        }
        let regressed = downgrades(&after_v, prior);
        let dropped = dropped_lines(&after_v, prior);
        if !dropped.is_empty() {
            println!(
                "  lines we shipped that this resolution no longer contains (upstream's dependency \
                 choice, not a rollback; reviewed through caps/vuln): {}",
                dropped.join(", ")
            );
        }
        let blocking: Vec<&(String, String, String)> = regressed
            .iter()
            .filter(|(n, _, _)| !allow_downgrade.contains(n))
            .collect();
        for (n, from, to) in &regressed {
            if allow_downgrade.contains(n) {
                println!("  downgrade allowed by flag: {n} {from} -> {to}");
            }
        }
        if !blocking.is_empty() {
            eprintln!(
                "  REFUSED: {} package(s) resolve BELOW the prior blessed lock ({}): {} -- not strictly \
                 better than what we ship. Use --carry-forward to lift them to the prior versions, \
                 or --allow-downgrade <pkg> for a reviewed exception.",
                blocking.len(),
                prior_lock
                    .as_ref()
                    .map(|p| p.display().to_string())
                    .unwrap_or_default(),
                blocking
                    .iter()
                    .map(|(n, f, t)| format!("{n} {f}->{t}"))
                    .collect::<Vec<_>>()
                    .join(", ")
            );
            let _ = std::fs::remove_dir_all(&work);
            return 1;
        }
    }

    // Judge every entry this run added to the starting lock as staged: directive targets, carried versions, and whatever the
    // resolver picked for their new requirements (`--precise` moves only the named package and
    // resolves anything it newly needs at a release of cargo's choosing, typically the newest
    // compatible one). Compared in full, so a source swap or other bytes count as additions too.
    // The judged text is the text written: the work lock is re-read and compared before writing.
    let judged = match std::fs::read_to_string(&lock) {
        Ok(t) => t,
        Err(e) => {
            eprintln!("freeze: cannot read the updated lock: {e}");
            let _ = std::fs::remove_dir_all(&work);
            return 1;
        }
    };
    let adds = lock_additions(&records_before, &lock_records(&judged));
    let mut bad = adds.refused;
    if !adds.new_paths.is_empty() {
        // The same reviewed exception the name invariant honors, never a flag alone.
        let acks = crate::gate::load_acks(&evidence_dir.join(&tool).join("acks.jsonl"))
            .unwrap_or_else(|e| {
                eprintln!("  ack lattice unreadable ({e}) -- treating as NO acceptances");
                crate::gate::Acks {
                    entries: Vec::new(),
                    rejected: Vec::new(),
                }
            });
        for r in &adds.new_paths {
            if accept_new.contains(&r.name) && lock_shape_accepted(&acks, &tool, &r.name) {
                println!(
                    "  ACCEPTED path entry {} {} under a reviewed lock-shape statement",
                    r.name, r.version
                );
            } else {
                bad.push(format!(
                    "{} {}: a path entry under a name the starting lock did not carry as one; \
                     accept it like a new package name (lock-shape statement and \
                     --accept-new-package)",
                    r.name, r.version
                ));
            }
        }
    }
    for r in &adds.registry {
        let pinned = r.checksum.as_deref().unwrap_or_default();
        match registry_version(&r.name, &r.version, now_epoch, soak) {
            Ok((age, sum)) if sum.eq_ignore_ascii_case(pinned) => println!(
                "  added {} {} ({age}d old, not yanked, checksum as published)",
                r.name, r.version
            ),
            Ok((_, sum)) => bad.push(format!(
                "{} {}: the lock pins checksum {pinned}, crates.io publishes {sum}",
                r.name, r.version
            )),
            Err(e) => bad.push(e),
        }
    }
    if !bad.is_empty() {
        eprintln!(
            "  REFUSED: added entries not judged acceptable ({}):\n    {}",
            bad.len(),
            bad.join("\n    ")
        );
        let _ = std::fs::remove_dir_all(&work);
        return 1;
    }

    let after = match run_audit(&lock, true) {
        Ok(a) => extract_instances(&a),
        Err(e) => {
            eprintln!("freeze: post-update audit failed: {e}");
            let _ = std::fs::remove_dir_all(&work);
            return 1;
        }
    };
    let removed = removed_instances(&before, &after);
    // #255 §4: refusal keys on RISK, not version movement. The same advisory carried
    // onto a bumped version ("unfixed") is reported loudly but never blocks; only a
    // genuinely new (advisory, package) — or a grown instance count — refuses.
    let (genuine, unfixed) = split_regressions(&before, &after);
    println!(
        "\n# advisory delta at one DB state: {} fixed / {} unfixed-carried / {} genuinely added \
         ({} -> {} instances)",
        removed.len() - unfixed.len(),
        unfixed.len(),
        genuine.len(),
        before.len(),
        after.len()
    );
    // "Strictly better" needs BOTH halves: no regression (genuinely added == 0, enforced
    // below) AND an actual improvement. A change that fixes nothing is not better however
    // clean its delta; under --require-improvement it is refused, and no lock is written.
    let fixed_count = removed.len() - unfixed.len();
    if require_improvement && fixed_count == 0 {
        eprintln!(
            "  REFUSED: --require-improvement set and the directives fix 0 instance(s) as measured \n             by RustSec -- newer is not better on this axis; nothing to certify, no lock written. \n             A fix outside RustSec's view (vendored C library, root store, behaviour) needs its \n             own evidence through the maintainer queue, not this flag."
        );
        let _ = std::fs::remove_dir_all(&work);
        return 1;
    }
    let unfixed_keys: BTreeSet<(String, String)> = unfixed
        .iter()
        .map(|i| (i.id.clone(), i.package.clone()))
        .collect();
    for i in &removed {
        if unfixed_keys.contains(&(i.id.clone(), i.package.clone())) {
            continue; // shown below as unfixed movement, not as a fix
        }
        println!("  - {} {} {}  (fixed)", i.id, i.package, i.version);
    }
    for i in &unfixed {
        println!(
            "  ~ {} {}: still present at {} — this bump did NOT fix it",
            i.id, i.package, i.version
        );
    }
    let via = |pkg: &str| -> String {
        let all: Vec<Directive> = parsed
            .iter()
            .chain(carried_directives.iter())
            .cloned()
            .collect();
        match attribute(pkg, &all) {
            Some(d) => format!("via directive {}={}", d.package, d.version),
            None => "transitive".to_string(),
        }
    };
    // #357: the instances that remain ARE the human queue; name them, do not just count them.
    for i in carried_instances(&before, &after) {
        println!(
            "  = {} {} {} ({})  (carried, unchanged)",
            i.id, i.package, i.version, i.kind
        );
    }
    for i in &genuine {
        println!(
            "  + {} {} {}  <-- GENUINELY ADDED ({})",
            i.id,
            i.package,
            i.version,
            via(&i.package)
        );
    }
    if !genuine.is_empty() && !allow_added {
        eprintln!(
            "\nfreeze: REFUSED — this resolution introduces {} genuinely new advisory \
             instance(s)\n(new advisory on a package, or a second vulnerable resident \
             version). Freezing is for\nprovable non-regressions; trading one advisory for \
             another is a human decision.\nRe-run with --allow-added-advisories to record \
             that trade deliberately.",
            genuine.len()
        );
        let _ = std::fs::remove_dir_all(&work);
        return 1;
    }
    if removed.is_empty() {
        println!("  (no advisory instance removed — freeze records a resolution change only)");
    }

    if dry_run {
        println!(
            "
# DRY RUN — no lock written. Re-run without --dry-run to commit this resolution."
        );
        let _ = std::fs::remove_dir_all(&work);
        return 0;
    }

    // 6. Emit the frozen lock. From here the candidate is fully pinned: the producer builds
    //    `--locked` against THIS file, and the resulting digest is what the gate evaluates.
    if let Err(e) = std::fs::create_dir_all(&out_dir) {
        eprintln!("freeze: mkdir {}: {e}", out_dir.display());
        let _ = std::fs::remove_dir_all(&work);
        return 1;
    }
    let dest = out_dir.join(format!("{tool}.lock"));
    match std::fs::read_to_string(&lock) {
        Ok(now) if now == judged => {}
        Ok(_) => {
            eprintln!("freeze: REFUSED — the work lock changed on disk after it was judged");
            let _ = std::fs::remove_dir_all(&work);
            return 1;
        }
        Err(e) => {
            eprintln!("freeze: cannot re-read the work lock: {e}");
            let _ = std::fs::remove_dir_all(&work);
            return 1;
        }
    }
    if let Err(e) = std::fs::write(&dest, &judged) {
        eprintln!("freeze: write {}: {e}", dest.display());
        let _ = std::fs::remove_dir_all(&work);
        return 1;
    }
    let _ = std::fs::remove_dir_all(&work);
    println!(
        "\n# wrote {} — commit it, then run build-tools.yml (which builds --locked against it)\n\
         # and bless the produced digest through `xtask gate`. Nothing is blessed here.",
        dest.display()
    );
    0
}

#[cfg(test)]
mod tests {
    use super::*;

    fn inst(id: &str, pkg: &str, ver: &str) -> Instance {
        Instance {
            id: id.into(),
            package: pkg.into(),
            version: ver.into(),
            kind: "vulnerability".into(),
        }
    }

    #[test]
    fn a_workspace_copy_leaves_build_output_and_vcs_behind() {
        let root = std::env::temp_dir().join(format!("ws-copy-{}", std::process::id()));
        let (src, dst) = (root.join("src"), root.join("dst"));
        let _ = std::fs::remove_dir_all(&root);
        for d in ["src", "target/debug", ".git", ".cargo"] {
            std::fs::create_dir_all(src.join(d)).unwrap();
        }
        for f in [
            "Cargo.toml",
            "Cargo.lock",
            "src/main.rs",
            ".cargo/config.toml",
            "target/debug/x.exe",
            ".git/HEAD",
        ] {
            std::fs::write(src.join(f), b"x").unwrap();
        }
        copy_workspace(&src, &dst).unwrap();
        for f in [
            "Cargo.toml",
            "Cargo.lock",
            "src/main.rs",
            ".cargo/config.toml",
        ] {
            assert!(dst.join(f).is_file(), "{f} copied");
        }
        assert!(!dst.join("target").exists() && !dst.join(".git").exists());
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn a_workspace_freeze_takes_no_upstream_or_patches_and_maps_its_lock() {
        let argv = |extra: &[&str]| -> Vec<String> {
            [
                "freeze",
                "--tool",
                "xtask",
                "--workspace",
                "xtask",
                "--update",
                "a=1.0.1",
            ]
            .iter()
            .chain(extra)
            .map(|s| s.to_string())
            .collect()
        };
        assert_eq!(run(&argv(&["--repo", "o/r"])), 2);
        assert_eq!(run(&argv(&["--rev", &"a".repeat(40)])), 2);
        assert_eq!(run(&argv(&["--patches", "tools/patches/x"])), 2);
        assert_eq!(
            proposal_lock_path("app"),
            PathBuf::from("app").join("Cargo.lock")
        );
        assert_eq!(
            proposal_lock_path("xtask"),
            PathBuf::from("xtask").join("Cargo.lock")
        );
        assert_eq!(
            proposal_lock_path("cargo-vet"),
            PathBuf::from("tools/locks").join("cargo-vet.lock")
        );
    }

    fn rec(name: &str, version: &str, source: Option<&str>, sum: Option<&str>) -> LockRecord {
        LockRecord {
            name: name.into(),
            version: version.into(),
            source: source.map(str::to_string),
            checksum: sum.map(str::to_string),
        }
    }

    #[test]
    fn lock_records_keep_twins_that_lock_entries_collapses() {
        let reg = CRATES_IO_SOURCE;
        let text = format!(
            "version = 4\n\n[[package]]\nname = \"foo\"\nversion = \"1.0.0\"\n\
             source = \"git+https://example.invalid/foo#abc\"\n\n\
             [[package]]\nname = \"foo\"\nversion = \"1.0.0\"\nsource = \"{reg}\"\n\
             checksum = \"aa\"\n\n[[package]]\nname = \"tool\"\nversion = \"0.1.0\"\n\n\
             [metadata]\nx = \"y\"\n"
        );
        assert_eq!(
            lock_entries(&text).len(),
            2,
            "foo's two sources collapse there"
        );
        let r = lock_records(&text);
        assert_eq!(r.len(), 3);
        assert!(r.contains(&rec(
            "foo",
            "1.0.0",
            Some("git+https://example.invalid/foo#abc"),
            None
        )));
        assert!(r.contains(&rec("foo", "1.0.0", Some(reg), Some("aa"))));
        assert!(r.contains(&rec("tool", "0.1.0", None, None)));
    }

    #[test]
    fn every_added_entry_is_judged_in_full() {
        let reg = Some(CRATES_IO_SOURCE);
        let git = Some("git+https://example.invalid/foo#abc");
        let before: BTreeSet<LockRecord> = [
            rec("env_logger", "0.11.2", reg, Some("e1")),
            rec("quote", "1.0.35", reg, Some("q1")),
            rec("foo", "1.2.3", reg, Some("f1")),
            rec("tool", "0.1.0", None, None),
        ]
        .into();
        let after: BTreeSet<LockRecord> = [
            rec("env_logger", "0.11.8", reg, Some("e2")), // a directive target: judged too
            rec("quote", "1.0.35", reg, Some("q1")),      // resident, unchanged
            rec("quote", "1.0.40", reg, Some("q2")),      // the resolver's own pick
            rec("jiff", "0.2.46", reg, Some("j1")),       // a new name
            rec("foo", "1.2.3", reg, Some("f9")),         // same version, other bytes
            rec("foo", "1.2.3", git, None),               // same version, other source
            rec("side", "0.1.0", git, None),              // another source
            rec("bare", "1.0.0", reg, None),              // crates.io without a checksum
            rec("tool", "0.2.0", None, None),             // the checkout's own crate, moved
            rec("vendored", "2.0.0", None, None),         // a path entry under a new name
        ]
        .into();
        let a = lock_additions(&before, &after);
        let judged: Vec<(&str, &str)> = a
            .registry
            .iter()
            .map(|r| (r.name.as_str(), r.version.as_str()))
            .collect();
        assert_eq!(
            judged,
            [
                ("env_logger", "0.11.8"),
                ("foo", "1.2.3"),
                ("jiff", "0.2.46"),
                ("quote", "1.0.40")
            ]
        );
        assert_eq!(a.registry[1].checksum.as_deref(), Some("f9"));
        let refused = a.refused.join("\n");
        for who in ["bare 1.0.0", "foo 1.2.3 <- git+", "side 0.1.0 <- git+"] {
            assert!(refused.contains(who), "{who} not refused: {refused}");
        }
        assert_eq!(a.refused.len(), 3);
        // a path entry under a new name waits for the lock-shape exception; the moved one passes
        assert_eq!(a.new_paths, [rec("vendored", "2.0.0", None, None)]);
        assert_eq!(lock_additions(&before, &before), Additions::default());
    }

    #[test]
    fn the_registry_record_must_answer_for_the_exact_version() {
        let now = 1_787_356_800; // 2026-08-22T00:00:00Z
        let sum = "ab".repeat(32);
        let rec = |c: &str, n: &str, y: serde_json::Value, at: &str, s: &str| serde_json::json!({"version": {"crate": c, "num": n, "yanked": y, "created_at": at, "checksum": s}});
        let ok = rec("foo", "1.0.0", false.into(), "2026-08-01T00:00:00Z", &sum);
        assert_eq!(
            judge_registry_version(&ok, "foo", "1.0.0", now, 7),
            Ok((21, sum.clone()))
        );
        let refuse = [
            rec("bar", "1.0.0", false.into(), "2026-08-01T00:00:00Z", &sum),
            rec("foo", "1.0.1", false.into(), "2026-08-01T00:00:00Z", &sum),
            rec("foo", "1.0.0", true.into(), "2026-08-01T00:00:00Z", &sum),
            rec(
                "foo",
                "1.0.0",
                serde_json::Value::Null,
                "2026-08-01T00:00:00Z",
                &sum,
            ),
            rec("foo", "1.0.0", "false".into(), "2026-08-01T00:00:00Z", &sum),
            rec("foo", "1.0.0", false.into(), "2026-08-20T00:00:00Z", &sum),
            rec("foo", "1.0.0", false.into(), "yesterday", &sum),
            rec("foo", "1.0.0", false.into(), "2026-08-01T00:00:00Z", "ab"),
            serde_json::json!({}),
        ];
        for v in refuse {
            assert!(
                judge_registry_version(&v, "foo", "1.0.0", now, 7).is_err(),
                "{v}"
            );
        }
    }

    #[test]
    fn directive_parsing_requires_concrete_version() {
        assert_eq!(
            parse_directive("futures-util=0.3.34").unwrap(),
            Directive {
                package: "futures-util".into(),
                version: "0.3.34".into(),
                at: None
            }
        );
        assert!(parse_directive("futures-util").is_err(), "missing '='");
        assert!(parse_directive("=0.3.34").is_err(), "empty package");
        assert!(parse_directive("futures-util=").is_err(), "empty version");
        assert!(
            parse_directive("futures-util=^0.3").is_err(),
            "range, not concrete"
        );
        assert!(
            parse_directive("futures-util=v0.3.34").is_err(),
            "tag-style, not semver"
        );
        assert!(
            parse_directive("x=1.0.0-rc.1").is_err(),
            "pre-release is not promotable"
        );
    }

    #[test]
    fn directive_at_version_disambiguates_multi_version_crates() {
        // #255 §2: getrandom coexists at 0.2.x and 0.3.x; pkg@current selects one copy.
        let d = parse_directive("getrandom@0.2.7=0.2.17").unwrap();
        assert_eq!(d.package, "getrandom");
        assert_eq!(d.at.as_deref(), Some("0.2.7"));
        assert_eq!(d.version, "0.2.17");
        assert_eq!(d.spec(), "getrandom@0.2.7");
        // bare form unchanged
        let b = parse_directive("webpki=0.22.4").unwrap();
        assert_eq!(b.at, None);
        assert_eq!(b.spec(), "webpki");
        // malformed @ forms refuse
        assert!(
            parse_directive("getrandom@=0.2.17").is_err(),
            "empty current"
        );
        assert!(
            parse_directive("getrandom@^0.2=0.2.17").is_err(),
            "range current"
        );
    }

    #[test]
    fn added_and_removed_are_instance_tuple_exact() {
        let before: BTreeSet<Instance> = [inst("A", "p", "1"), inst("B", "q", "2")].into();
        let after: BTreeSet<Instance> = [inst("B", "q", "2"), inst("C", "r", "3")].into();
        assert_eq!(added_instances(&before, &after), vec![inst("C", "r", "3")]);
        assert_eq!(
            removed_instances(&before, &after),
            vec![inst("A", "p", "1")]
        );
    }

    #[test]
    fn same_advisory_new_version_counts_as_added() {
        // A second vulnerable copy is a REGRESSION a bare-ID diff would miss (#241 §6).
        let before: BTreeSet<Instance> = [inst("A", "p", "1.0")].into();
        let after: BTreeSet<Instance> = [inst("A", "p", "1.0"), inst("A", "p", "2.0")].into();
        assert_eq!(
            added_instances(&before, &after),
            vec![inst("A", "p", "2.0")]
        );
        assert!(removed_instances(&before, &after).is_empty());
    }

    #[test]
    fn pure_improvement_adds_nothing() {
        let before: BTreeSet<Instance> = [inst("A", "p", "1"), inst("B", "q", "2")].into();
        let after: BTreeSet<Instance> = [inst("B", "q", "2")].into();
        assert!(added_instances(&before, &after).is_empty());
        assert_eq!(removed_instances(&before, &after).len(), 1);
    }

    // ---- #255 §4: refusal keys on risk, not version movement ----

    #[test]
    fn same_advisory_moved_version_is_unfixed_not_genuine() {
        // The real h2 case: RUSTSEC-2026-0258 on 0.3.13 before, on 0.3.27 after.
        // Same advisory, same package, moved version: report as unfixed, do not refuse.
        let before: BTreeSet<Instance> = [inst("RUSTSEC-2026-0258", "h2", "0.3.13")].into();
        let after: BTreeSet<Instance> = [inst("RUSTSEC-2026-0258", "h2", "0.3.27")].into();
        let (genuine, unfixed) = split_regressions(&before, &after);
        assert!(genuine.is_empty(), "version movement must not refuse");
        assert_eq!(unfixed, vec![inst("RUSTSEC-2026-0258", "h2", "0.3.27")]);
    }

    #[test]
    fn new_advisory_key_is_genuine() {
        let before: BTreeSet<Instance> = [inst("A", "p", "1")].into();
        let after: BTreeSet<Instance> = [inst("A", "p", "1"), inst("B", "q", "2")].into();
        let (genuine, unfixed) = split_regressions(&before, &after);
        assert_eq!(genuine, vec![inst("B", "q", "2")]);
        assert!(unfixed.is_empty());
    }

    #[test]
    fn grown_instance_count_is_genuine() {
        // Same advisory gains a SECOND vulnerable resident version: doubled exposure,
        // the #241 §6 regression — refuse even though the (id, package) key existed.
        let before: BTreeSet<Instance> = [inst("A", "p", "1.0")].into();
        let after: BTreeSet<Instance> = [inst("A", "p", "1.0"), inst("A", "p", "2.0")].into();
        let (genuine, unfixed) = split_regressions(&before, &after);
        assert_eq!(genuine, vec![inst("A", "p", "2.0")]);
        assert!(unfixed.is_empty());
    }

    #[test]
    fn lock_shape_acceptance_needs_a_quality_statement_for_that_tool_and_name() {
        let line = |tool: &str, name: &str, notes: &str| {
            format!(
                r#"{{"schema":"hp-thermal/evidence-ack/v1","axis":"lock-shape","product":{{"name":"{tool}"}},"package":{{"name":"{name}"}},"status":"reviewed","status_notes":"{notes}","author":"a","timestamp":"2026-11-12","refs":[]}}"#
            )
        };
        let dir = std::env::temp_dir().join(format!("freeze-shape-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let p = dir.join("acks.jsonl");
        std::fs::write(
            &p,
            format!(
                "{}\n{}\n{}\n",
                line(
                    "cargo-vet",
                    "windows-link",
                    "Microsoft windows-rs sub-crate, already in the app graph"
                ),
                line("cargo-vet", "evil", ""),
                line("cargo-deny", "windows-link", "other tool")
            ),
        )
        .unwrap();
        let acks = crate::gate::load_acks(&p).unwrap();
        assert!(lock_shape_accepted(&acks, "cargo-vet", "windows-link"));
        assert!(
            !lock_shape_accepted(&acks, "cargo-vet", "evil"),
            "placeholder notes are quality-rejected"
        );
        assert!(
            !lock_shape_accepted(&acks, "cargo-vet", "other"),
            "unnamed package"
        );
        assert!(
            !lock_shape_accepted(&acks, "cargo-audit", "windows-link"),
            "per tool"
        );
        assert!(lock_shape_template("t", "p").contains(r#""axis":"lock-shape""#));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn prior_lock_helpers_measure_regressions_and_resolve_specs_against_the_live_lock() {
        let lock = |pairs: &[(&str, &str)]| -> BTreeMap<String, Vec<String>> {
            let mut m: BTreeMap<String, Vec<String>> = BTreeMap::new();
            for (n, v) in pairs {
                m.entry(n.to_string()).or_default().push(v.to_string());
            }
            m
        };
        let prior = lock(&[
            ("flate2", "1.1.9"),
            ("miniz_oxide", "0.8.9"),
            ("adler2", "2.0.1"),
            ("only-prior", "1.0.0"),
            ("syn", "3.0.3"),
            ("toml", "0.8.23"),
            ("toml", "1.1.4+spec-1.1.0"),
        ]);
        let start = lock(&[
            ("flate2", "1.0.24"),
            ("miniz_oxide", "0.5.3"),
            ("miniz_oxide", "0.8.2"),
            ("adler", "1.0.2"),
            ("newer", "9.9.9"),
            ("syn", "2.0.111"),
            ("toml", "0.8.22"),
        ]);
        let d = downgrades(&start, &prior);
        assert_eq!(
            d,
            vec![
                (
                    "flate2".to_string(),
                    "1.1.9".to_string(),
                    "1.0.24".to_string()
                ),
                (
                    "miniz_oxide".to_string(),
                    "0.8.9".to_string(),
                    "0.8.2".to_string()
                ),
                (
                    "toml".to_string(),
                    "0.8.23".to_string(),
                    "0.8.22".to_string()
                ),
            ],
            "within-line rollbacks only: 0.5.3 is another line, syn 3->2 is a line switch, not a rollback"
        );
        assert_eq!(
            dropped_lines(&start, &prior),
            vec![
                "adler2 2.0.1".to_string(),
                "only-prior 1.0.0".to_string(),
                "syn 3.0.3".to_string(),
                "toml 1.1.4+spec-1.1.0".to_string()
            ],
            "lines we shipped that are gone (whole packages included) are reported, never carried"
        );
        let explicit = [Directive {
            package: "flate2".into(),
            version: "1.1.9".into(),
            at: None,
        }];
        let cf = carry_forward_directives(&start, &prior, &explicit);
        assert_eq!(cf.len(), 2, "explicitly named packages are not duplicated");
        assert_eq!(
            (
                cf[0].package.as_str(),
                cf[0].version.as_str(),
                cf[0].at.as_deref()
            ),
            ("miniz_oxide", "0.8.9", Some("0.8.2")),
            "at = the resident version IN THAT LINE"
        );
        assert_eq!(
            spec_for(&start, &cf[0]),
            "miniz_oxide@0.8.2",
            "two lines resident -> disambiguate"
        );
        assert_eq!(
            spec_for(&start, &explicit[0]),
            "flate2",
            "one copy resident -> bare spec"
        );
        let moved = Directive {
            package: "flate2".into(),
            version: "1.1.9".into(),
            at: Some("1.0.0".into()),
        };
        assert_eq!(
            spec_for(&start, &moved),
            "flate2",
            "stale @current is ignored when unambiguous"
        );
        let gone = Directive {
            package: "x".into(),
            version: "1".into(),
            at: Some("0".into()),
        };
        assert_eq!(
            spec_for(&start, &gone),
            "x@0",
            "unknown package falls back to the written spec"
        );
        let gone_line = Directive {
            package: "indexmap".into(),
            version: "1.9.3".into(),
            at: Some("1.9.1".into()),
        };
        let only_two = lock(&[("indexmap", "2.12.0")]);
        assert!(
            !line_resident(&only_two, &gone_line),
            "line 1.x gone -> moot, never --precise across lines"
        );
        assert!(line_resident(
            &lock(&[("indexmap", "1.9.1"), ("indexmap", "2.12.0")]),
            &gone_line
        ));
        assert!(line_resident(
            &only_two,
            &Directive {
                package: "indexmap".into(),
                version: "2.3.0".into(),
                at: None
            }
        ));
        let text = "[[package]]\nname = \"a\"\nversion = \"1.0.0\"\n\n[[package]]\nname = \"a\"\nversion = \"2.0.0\"\n\n[metadata]\nk = \"v\"\n";
        assert_eq!(lock_package_versions(text)["a"], ["1.0.0", "2.0.0"]);
    }

    #[test]
    fn lock_entries_checksum_continuity_and_foreign_sources() {
        let prior = lock_entries(concat!(
            "[[package]]\nname = \"a\"\nversion = \"1.0.0\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\nchecksum = \"aaaa000000000000\"\n\n",
            "[[package]]\nname = \"g\"\nversion = \"0.1.0\"\nsource = \"git+https://example.org/g#abc\"\n\n",
            "[[package]]\nname = \"root\"\nversion = \"0.1.0\"\n"
        ));
        assert_eq!(
            prior[&("a".to_string(), "1.0.0".to_string())]
                .checksum
                .as_deref(),
            Some("aaaa000000000000")
        );
        assert_eq!(
            prior[&("root".to_string(), "0.1.0".to_string())],
            LockEntry::default()
        );
        let after = lock_entries(concat!(
            "[[package]]\nname = \"a\"\nversion = \"1.0.0\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\nchecksum = \"bbbb000000000000\"\n\n",
            "[[package]]\nname = \"g\"\nversion = \"0.2.0\"\nsource = \"git+https://example.org/g#def\"\n\n",
            "[[package]]\nname = \"p\"\nversion = \"1.0.0\"\nsource = \"path+file:///tmp/p\"\n\n",
            "[[package]]\nname = \"root\"\nversion = \"0.1.0\"\n"
        ));
        let m = checksum_mismatches(&after, &prior);
        assert_eq!(m.len(), 1);
        assert_eq!(
            (m[0].0.as_str(), m[0].1.as_str()),
            ("a", "1.0.0"),
            "same version, different bytes"
        );
        let f = foreign_sources(&after, &prior);
        assert_eq!(
            f.len(),
            2,
            "a git source whose pinned rev moved is a new source (new bytes); a path source is new"
        );
        assert_eq!(f[0].0, "g");
        assert_eq!(f[1].0, "p");
        assert!(foreign_sources(&prior, &prior).is_empty());
        let d = [Directive {
            package: "a".into(),
            version: "1.0.0".into(),
            at: None,
        }];
        assert_eq!(
            attribute("a", &d).map(|x| x.version.as_str()),
            Some("1.0.0")
        );
        assert!(attribute("zzz", &d).is_none());
    }

    #[test]
    fn version_moves_and_prunes_are_not_added_names() {
        // A drop-in: rustls bumps, ppv-lite86 is pruned. The name set may shrink or hold; the
        // invariant is about ENTRY only.
        let before = lock_package_names_from_str(
            "[[package]]\nname = \"rustls\"\nversion = \"0.23.40\"\n\n[[package]]\nname = \"ppv-lite86\"\nversion = \"0.2.21\"\n",
        );
        let after =
            lock_package_names_from_str("[[package]]\nname = \"rustls\"\nversion = \"0.23.46\"\n");
        assert!(added_package_names(&before, &after).is_empty());
    }

    #[test]
    fn a_new_package_name_is_refused_whatever_the_advisory_delta_says() {
        // The smuggle shape: the named target moves, and an unrelated crate rides in with it.
        // The advisory delta could be perfectly clean; the shape invariant still refuses.
        let before =
            lock_package_names_from_str("[[package]]\nname = \"rustls\"\nversion = \"0.23.40\"\n");
        let after = lock_package_names_from_str(
            "[[package]]\nname = \"rustls\"\nversion = \"0.23.46\"\n\n[[package]]\nname = \"rustls-helper\"\nversion = \"0.1.0\"\n",
        );
        assert_eq!(
            added_package_names(&before, &after),
            vec!["rustls-helper".to_string()]
        );
    }

    #[test]
    fn lock_name_parsing_ignores_metadata_tables() {
        // `[metadata]` and `[[patch.unused]]` tables carry `name =` lines that are not packages.
        let names = lock_package_names_from_str(
            "[[package]]\nname = \"real\"\nversion = \"1.0.0\"\n\n[[patch.unused]]\nname = \"ghost\"\nversion = \"0.0.1\"\n",
        );
        assert_eq!(names.into_iter().collect::<Vec<_>>(), vec!["real"]);
    }

    #[test]
    fn newly_yanked_package_cannot_hide_behind_existing_yanked_findings() {
        // `yanked` warnings use the kind as the id, so the key must be (id, PACKAGE):
        // a pre-existing yanked finding on one package must not launder a NEW yanked
        // package as "unfixed movement".
        let before: BTreeSet<Instance> = [inst("yanked", "futures-util", "0.3.21")].into();
        let after: BTreeSet<Instance> = [
            inst("yanked", "futures-util", "0.3.21"),
            inst("yanked", "xml-rs", "0.8.19"),
        ]
        .into();
        let (genuine, unfixed) = split_regressions(&before, &after);
        assert_eq!(genuine, vec![inst("yanked", "xml-rs", "0.8.19")]);
        assert!(unfixed.is_empty());
    }

    #[test]
    fn shrunk_count_with_moved_version_is_unfixed_only() {
        // Two vulnerable copies collapse to one still-vulnerable copy at a new version:
        // progress (one copy eliminated) plus an unfixed remainder — never a refusal.
        let before: BTreeSet<Instance> = [inst("A", "p", "1.0"), inst("A", "p", "2.0")].into();
        let after: BTreeSet<Instance> = [inst("A", "p", "3.0")].into();
        let (genuine, unfixed) = split_regressions(&before, &after);
        assert!(genuine.is_empty());
        assert_eq!(unfixed, vec![inst("A", "p", "3.0")]);
    }
    #[test]
    fn prune_only_admits_removals_and_refuses_additions_or_moves() {
        let lock = |pkgs: &[(&str, &str)]| {
            pkgs.iter()
                .map(|(n, v)| format!("[[package]]\nname = \"{n}\"\nversion = \"{v}\"\n"))
                .collect::<Vec<_>>()
                .join("\n")
        };
        let before = lock(&[
            ("flate2", "1.1.9"),
            ("libz-sys", "1.1.31"),
            ("miniz_oxide", "0.8.9"),
        ]);
        let pruned = lock(&[("flate2", "1.1.9"), ("miniz_oxide", "0.8.9")]);
        assert_eq!(
            prune_only(&before, &pruned).unwrap(),
            vec!["libz-sys 1.1.31"]
        );
        assert!(prune_only(&before, &before).unwrap().is_empty());
        let added = lock(&[
            ("flate2", "1.1.9"),
            ("miniz_oxide", "0.8.9"),
            ("zlib-rs", "0.5.0"),
        ]);
        assert!(
            prune_only(&before, &added)
                .unwrap_err()
                .contains("zlib-rs 0.5.0")
        );
        let moved = lock(&[("flate2", "1.1.9"), ("miniz_oxide", "0.9.1")]);
        assert!(
            prune_only(&before, &moved)
                .unwrap_err()
                .contains("miniz_oxide 0.9.1")
        );
    }

    #[test]
    fn patch_files_are_absolute_sorted_and_only_patches() {
        // The staged checkout is `git apply`'s cwd, so a relative patch path would be looked
        // up under the clone. Every enumerated path must therefore be absolute.
        let dir = std::env::temp_dir().join(format!("xtask-patchfiles-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        for n in ["0002-b.patch", "0001-a.patch", "README.md"] {
            std::fs::write(dir.join(n), "x").unwrap();
        }
        let rel = pathdiff_relative(&dir);
        let abs = std::path::absolute(&rel).unwrap();
        let files = patch_files(&abs).unwrap();
        let names: Vec<String> = files
            .iter()
            .map(|p| p.file_name().unwrap().to_string_lossy().into_owned())
            .collect();
        assert_eq!(names, ["0001-a.patch", "0002-b.patch"]);
        assert!(files.iter().all(|p| p.is_absolute()), "{files:?}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A relative spelling of `abs` from the cwd when one exists (same drive on Windows);
    /// otherwise `abs` itself. Enough to exercise the absolutize path in CI and locally.
    fn pathdiff_relative(abs: &std::path::Path) -> PathBuf {
        let cwd = std::env::current_dir().unwrap();
        match abs.strip_prefix(&cwd) {
            Ok(r) => r.to_path_buf(),
            Err(_) => abs.to_path_buf(),
        }
    }

    #[test]
    fn carried_instances_are_named_not_counted() {
        let before: BTreeSet<Instance> = [
            inst("A", "p", "1"),
            inst("B", "q", "2"),
            inst("C", "r", "3"),
        ]
        .into();
        let after: BTreeSet<Instance> = [
            inst("B", "q", "2"),
            inst("C", "r", "4"),
            inst("D", "s", "1"),
        ]
        .into();
        // B unchanged -> carried; C moved version -> unfixed (not carried); D -> genuine; A -> fixed
        assert_eq!(
            carried_instances(&before, &after),
            vec![inst("B", "q", "2")]
        );
    }
}
