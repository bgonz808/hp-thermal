//! `cargo xtask cargo-crates`: advisories against the crates compiled into the pinned
//! toolchain's cargo (#267).
//!
//! `toolchain-advisories` reads what Rust and cargo publish about themselves. A crate compiled
//! into cargo (gix, tar, curl, ...) publishes under its own name, on neither of those lists,
//! and cargo's dependencies are in no lock of ours, so no other scan sees them.
//!
//! WHAT IS COMPILED. rust-lang/rust builds cargo from its `src/tools/cargo` submodule as a
//! workspace of its own, `--locked` (`--enable-locked-deps`, src/ci/run.sh) and with
//! `--features all-static` (`--enable-cargo-native-static`, read by `prepare_tool_cargo` in
//! src/bootstrap/src/core/build_steps/tool.rs). This fetches cargo's source at the commit the
//! installed cargo reports (`cargo -Vv`), once the channel manifest's sha256 matches
//! tools/TOOLCHAIN.lock and its cargo version names the same commit, and asks the pinned cargo
//! for that build's unit graph for each host this repo runs cargo on. Nothing is compiled and
//! no build script runs. Target units are exact; host units (build scripts, proc macros) are
//! those of the machine running the graph, which can differ from the Linux build's own, and
//! none of them ships in the binary.
//!
//! SOURCES. RustSec through the blessed cargo-audit (digest measured against TOOLS.lock), and
//! GitHub's advisory database queried by package name (types `reviewed` and `malware`), each
//! range compared here. RustSec does not carry every GitHub advisory: gix GHSA-q54r-jf2p-rfr2
//! is on GitHub only. A GitHub advisory that a RustSec advisory for the same package and
//! version lists as an alias is reported once, under the RustSec id. Yanked versions are read
//! from the crates.io index (yanked.rs).
//!
//! RULES. Each toolchain pin has a baseline, supply-chain/evidence/toolchain/<manifest
//! sha256>/cargo-vuln.jsonl, written by `record` and signed by one `vuln-set` review in
//! supply-chain/evidence/toolchain/acks.jsonl, bound to the file's sha256. `monitor` prints
//! every baseline instance as KNOWN on each run, and fails on: no baseline or no matching
//! review; a baseline recorded for another cargo or another compiled set; an instance not in
//! the baseline (bump the toolchain, or re-record and sign again); an absolute floor
//! (policy/floors.json) or a malware advisory, which no review accepts; any fetch or parse it
//! cannot complete.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use serde_json::{Value, json};

use crate::freeze::{LockEntry, lock_records};
use crate::gate::Instance;

const CARGO_GIT: &str = "https://github.com/rust-lang/cargo.git";
const CRATES_IO: &str = "registry+https://github.com/rust-lang/crates.io-index";
const MANIFEST_PREFIX: &str = "https://static.rust-lang.org/dist/";
/// The hosts this repo runs cargo on (windows-2025 and ubuntu runners).
const TARGETS: &[&str] = &["x86_64-pc-windows-msvc", "x86_64-unknown-linux-gnu"];
/// What rust-lang/rust's dist builds pass for cargo (module doc).
const FEATURES: &str = "all-static";
const EVIDENCE_DIR: &str = "supply-chain/evidence/toolchain";
const RECORD: &str = "cargo-vuln.jsonl";
const SCHEMA: &str = "hp-thermal/evidence-vuln/v1";
/// Negative control for the GitHub query: a reviewed advisory that has stood since 2020 (time
/// 0.1/0.2, CVE-2020-26235). A response without it proves nothing, so the run cannot say.
const SENTINEL: (&str, &str) = ("time", "GHSA-wcg3-cvx6-7396");
/// Package names per GitHub query; all 317 of today's fit in one URL, with room.
const QUERY_CHUNK: usize = 200;

fn s<'a>(v: &'a Value, path: &[&str]) -> &'a str {
    let mut cur = v;
    for p in path {
        match cur.get(p) {
            Some(n) => cur = n,
            None => return "",
        }
    }
    cur.as_str().unwrap_or("")
}

fn ver_string(v: crate::toolchain::RustVer) -> String {
    format!("{}.{}.{}", v.major, v.minor, v.patch)
}

// ---------- the pinned cargo ----------

/// The pinned toolchain's cargo, every field verified against tools/TOOLCHAIN.lock.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Pin {
    pub channel: String,
    pub manifest_sha256: String,
    /// The cargo crate version (`0.102.0`), from the digest-verified manifest.
    pub version: String,
    /// The installed cargo's 40-hex commit (`cargo -Vv`), which the manifest names.
    pub commit: String,
}

fn fetch_manifest(lock_text: &str, dest: &Path) -> Result<(), String> {
    let url = crate::toolchain::lock_field(lock_text, "manifest-url")
        .ok_or("TOOLCHAIN.lock has no manifest-url")?;
    if !url.starts_with(MANIFEST_PREFIX) {
        return Err(format!(
            "TOOLCHAIN.lock manifest-url {url} is not under {MANIFEST_PREFIX}"
        ));
    }
    let st = Command::new("curl")
        .args([
            "-q",
            "-sSfL",
            "--proto",
            "=https",
            "--max-time",
            "120",
            &url,
            "-o",
        ])
        .arg(dest)
        .status()
        .map_err(|e| format!("cannot run curl: {e}"))?;
    if !st.success() {
        return Err(format!("curl {url} failed ({st})"));
    }
    Ok(())
}

fn resolve_pin(toolchain_lock: &Path, manifest: Option<&Path>, work: &Path) -> Result<Pin, String> {
    let lock_text = std::fs::read_to_string(toolchain_lock)
        .map_err(|e| format!("cannot read {}: {e}", toolchain_lock.display()))?;
    let channel = crate::toolchain::lock_field(&lock_text, "channel")
        .ok_or_else(|| format!("{} has no channel", toolchain_lock.display()))?;
    let manifest_sha256 = crate::toolchain::lock_field(&lock_text, "sha256")
        .ok_or_else(|| format!("{} has no sha256", toolchain_lock.display()))?;
    let fetched = work.join("channel-manifest.toml");
    let manifest = match manifest {
        Some(p) => p.to_path_buf(),
        None => {
            fetch_manifest(&lock_text, &fetched)?;
            fetched
        }
    };
    let c = crate::toolchain::pinned_cargo(&channel, &manifest, toolchain_lock)?;
    Ok(Pin {
        channel,
        manifest_sha256,
        version: ver_string(c.crate_ver),
        commit: c.commit,
    })
}

// ---------- cargo's source ----------

fn git(dir: Option<&Path>, args: &[&str]) -> Result<String, String> {
    let mut c = Command::new("git");
    if let Some(d) = dir {
        c.arg("-C").arg(d);
    }
    let o = c
        .args(["-c", "core.autocrlf=false"])
        .args(args)
        .stdin(Stdio::null())
        .output()
        .map_err(|e| format!("cannot run git: {e}"))?;
    if !o.status.success() {
        return Err(format!(
            "git {} failed: {}",
            args.join(" "),
            String::from_utf8_lossy(&o.stderr).trim()
        ));
    }
    Ok(String::from_utf8_lossy(&o.stdout).into_owned())
}

/// cargo's source at `commit` in `dir`: fetched when `dir` does not exist, then required to be
/// exactly that commit with nothing added, changed or ignored. An untracked crate under
/// `crates/` would join cargo's workspace and change the graph.
fn ensure_source(dir: &Path, commit: &str) -> Result<(), String> {
    if !dir.exists() {
        let d = dir.to_string_lossy();
        git(None, &["init", "-q", &d])?;
        git(
            Some(dir),
            &["fetch", "-q", "--depth", "1", CARGO_GIT, commit],
        )?;
        git(Some(dir), &["checkout", "-q", "--detach", "FETCH_HEAD"])?;
    }
    let head = git(Some(dir), &["rev-parse", "--verify", "HEAD^{commit}"])?;
    if head.trim() != commit {
        return Err(format!(
            "{} is at {}, the pinned cargo is {commit}",
            dir.display(),
            head.trim()
        ));
    }
    let st = git(
        Some(dir),
        &[
            "status",
            "--porcelain",
            "--untracked-files=all",
            "--ignored",
        ],
    )?;
    if !st.trim().is_empty() {
        let first: Vec<&str> = st.lines().take(5).collect();
        return Err(format!(
            "{} is not a clean checkout of {commit}: {}",
            dir.display(),
            first.join("; ")
        ));
    }
    Ok(())
}

// ---------- the unit graph ----------

/// The environment cargo sees: only what locating the toolchain, git, the network and temp
/// directories needs. RUSTFLAGS, CARGO_* and user config change which units a graph has.
const ENV_KEEP: &[&str] = &[
    "PATH",
    "PATHEXT",
    "SYSTEMROOT",
    "SYSTEMDRIVE",
    "WINDIR",
    "TEMP",
    "TMP",
    "TMPDIR",
    "HOME",
    "USERPROFILE",
    "APPDATA",
    "LOCALAPPDATA",
    "PROGRAMDATA",
    "RUSTUP_HOME",
    "HTTP_PROXY",
    "HTTPS_PROXY",
    "NO_PROXY",
    "SSL_CERT_FILE",
    "SSL_CERT_DIR",
];

fn unit_graph(channel: &str, manifest: &Path, target: &str, work: &Path) -> Result<String, String> {
    let mut c = Command::new("rustup");
    c.env_clear();
    for k in ENV_KEEP {
        if let Some(v) = std::env::var_os(k) {
            c.env(k, v);
        }
    }
    // A CARGO_HOME of its own: no user config, and the downloads (checked against cargo's
    // lock) stay out of the runner's cache.
    let o = c
        .env("CARGO_HOME", work.join("cargo-home"))
        .env("CARGO_TARGET_DIR", work.join("target"))
        .current_dir(work)
        .args([
            "run",
            channel,
            "cargo",
            "build",
            "--unit-graph",
            "-Z",
            "unstable-options",
        ])
        .args([
            "--release",
            "--locked",
            "--features",
            FEATURES,
            "--target",
            target,
        ])
        .arg("--manifest-path")
        .arg(manifest)
        .stdin(Stdio::null())
        .output()
        .map_err(|e| format!("cannot run rustup: {e}"))?;
    if !o.status.success() {
        let err = String::from_utf8_lossy(&o.stderr);
        let tail: Vec<&str> = err.lines().rev().take(8).collect();
        return Err(format!(
            "cargo build --unit-graph --target {target} failed ({}): {}",
            o.status,
            tail.into_iter().rev().collect::<Vec<_>>().join(" | ")
        ));
    }
    String::from_utf8(o.stdout).map_err(|_| "unit graph is not UTF-8".into())
}

/// `path+file://` url of a directory as cargo prints it in package ids. A path that would
/// need percent-encoding does not match and fails closed.
fn file_url(dir: &Path) -> String {
    let p = dir.to_string_lossy().replace('\\', "/");
    if p.starts_with('/') {
        format!("path+file://{p}")
    } else {
        format!("path+file:///{p}")
    }
}

/// The crates.io packages one unit graph compiles.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Graph {
    pub units: usize,
    pub crates: BTreeMap<(String, String), LockEntry>,
    /// Of `crates`, those with a unit for the target (not only for the build host).
    pub target: BTreeSet<(String, String)>,
}

/// Classify every unit of `graph` (cargo's `--unit-graph` JSON). Roots must be cargo itself at
/// `src_url` and `version`; crates.io units must be in cargo's lock with a checksum; path units
/// must be inside the source tree. Anything else fails.
pub fn analyze(
    graph: &str,
    cargo_lock: &str,
    src_url: &str,
    version: &str,
) -> Result<Graph, String> {
    let g: Value =
        serde_json::from_str(graph).map_err(|e| format!("unit graph is not JSON ({e})"))?;
    if g.get("version").and_then(Value::as_u64) != Some(1) {
        return Err("unit graph: unsupported format version (expected 1)".into());
    }
    let units = g
        .get("units")
        .and_then(Value::as_array)
        .ok_or("unit graph: no `units` array")?;
    let roots = g
        .get("roots")
        .and_then(Value::as_array)
        .ok_or("unit graph: no `roots` array")?;
    if roots.is_empty() {
        return Err("unit graph: no root".into());
    }
    for root in roots {
        let id = root
            .as_u64()
            .and_then(|i| units.get(usize::try_from(i).ok()?))
            .and_then(|u| u.get("pkg_id"))
            .and_then(Value::as_str)
            .ok_or("unit graph: root index out of range")?;
        let (url, name, ver) = crate::unit_graph::parse_pkg_id(id)?;
        if url != src_url || name != "cargo" || ver != version {
            return Err(format!(
                "unit graph: root is `{id}`, expected cargo@{version} at {src_url}"
            ));
        }
    }
    // cargo's lock lists some of its own crates twice, from its tree and from crates.io, at one
    // version (cargo-platform 0.3.3): only the crates.io entries can answer for a crates.io unit.
    let lock: BTreeMap<(String, String), LockEntry> = lock_records(cargo_lock)
        .into_iter()
        .filter(|r| r.source.as_deref() == Some(CRATES_IO))
        .map(|r| {
            (
                (r.name, r.version),
                LockEntry {
                    source: r.source,
                    checksum: r.checksum,
                },
            )
        })
        .collect();
    let inside = format!("{src_url}/");
    let mut out = Graph {
        units: units.len(),
        ..Graph::default()
    };
    for u in units {
        let id = u
            .get("pkg_id")
            .and_then(Value::as_str)
            .ok_or("unit graph: a unit has no pkg_id")?;
        let (url, name, ver) = crate::unit_graph::parse_pkg_id(id)?;
        if url == CRATES_IO {
            let key = (name, ver);
            let entry = lock.get(&key).ok_or_else(|| {
                format!(
                    "{}@{} is compiled but is not in cargo's Cargo.lock",
                    key.0, key.1
                )
            })?;
            if entry.checksum.is_none() {
                return Err(format!(
                    "{}@{}: cargo's lock carries no checksum",
                    key.0, key.1
                ));
            }
            if !u.get("platform").is_none_or(Value::is_null) {
                out.target.insert(key.clone());
            }
            out.crates.insert(key, entry.clone());
        } else if url != src_url && !url.starts_with(&inside) {
            return Err(format!(
                "`{id}` is neither crates.io nor cargo's own source ({src_url})"
            ));
        }
    }
    Ok(out)
}

/// Everything the pinned cargo compiles, over every target in `TARGETS`.
#[derive(Debug)]
pub struct Compiled {
    pub crates: BTreeMap<(String, String), LockEntry>,
    pub host_only: BTreeSet<(String, String)>,
    pub lock_packages: usize,
    pub units: Vec<(String, usize)>,
    pub graph_host: String,
    pub lock_text: String,
}

fn compile_set(pin: &Pin, src: &Path, work: &Path) -> Result<Compiled, String> {
    ensure_source(src, &pin.commit)?;
    let manifest = src.join("Cargo.toml");
    let cargo_lock = std::fs::read_to_string(src.join("Cargo.lock"))
        .map_err(|e| format!("cannot read cargo's Cargo.lock: {e}"))?;
    let src_url = file_url(src);
    let mut crates = BTreeMap::new();
    let mut target = BTreeSet::new();
    let mut units = Vec::new();
    for t in TARGETS {
        let g = analyze(
            &unit_graph(&pin.channel, &manifest, t, work)?,
            &cargo_lock,
            &src_url,
            &pin.version,
        )?;
        units.push(((*t).to_string(), g.units));
        crates.extend(g.crates);
        target.extend(g.target);
    }
    // The graph must not have touched the tree it was computed from.
    ensure_source(src, &pin.commit)?;
    let host_only = crates
        .keys()
        .filter(|k| !target.contains(*k))
        .cloned()
        .collect();
    let vv = crate::toolchain::pinned_output(&pin.channel, "rustc", &["-vV"])?;
    let graph_host = vv
        .lines()
        .find_map(|l| l.strip_prefix("host:"))
        .map(|h| h.trim().to_string())
        .ok_or("rustc -vV reports no host")?;
    let lock_text = crate::unit_graph::render_lock_with(
        &format!(
            "# crates.io packages compiled into cargo {} ({}), from its Cargo.lock\n\
             # (xtask cargo-crates, #267): {}, --features {FEATURES}, --locked.\n",
            pin.version,
            &pin.commit[..12],
            TARGETS.join(", ")
        ),
        &crates,
    );
    Ok(Compiled {
        crates,
        host_only,
        lock_packages: lock_records(&cargo_lock).len(),
        units,
        graph_host,
        lock_text,
    })
}

// ---------- crate versions and GitHub ranges ----------

/// A semver version for ordering: build metadata dropped, pre-release kept.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SemVer {
    core: [u64; 3],
    pre: Vec<String>,
}

/// `1.2.3`, `1.2.3-rc.1`, `0.4.90+curl-8.21.0`; with `partial`, also `1.2` and `1` (missing
/// parts are 0), as GitHub writes some range bounds.
pub fn parse_semver(s: &str, partial: bool) -> Option<SemVer> {
    let s = s.trim();
    let s = s.split_once('+').map_or(s, |(a, _)| a);
    let (core, pre) = match s.split_once('-') {
        Some((c, p)) => (c, p.split('.').map(str::to_string).collect::<Vec<_>>()),
        None => (s, Vec::new()),
    };
    if pre.iter().any(String::is_empty) {
        return None;
    }
    let parts: Vec<&str> = core.split('.').collect();
    if parts.is_empty() || parts.len() > 3 || (!partial && parts.len() != 3) {
        return None;
    }
    let mut out = [0u64; 3];
    for (i, p) in parts.iter().enumerate() {
        if p.is_empty() || !p.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        out[i] = p.parse().ok()?;
    }
    Some(SemVer { core: out, pre })
}

impl Ord for SemVer {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        use std::cmp::Ordering;
        match self.core.cmp(&other.core) {
            Ordering::Equal => {}
            o => return o,
        }
        // A pre-release sorts before its release.
        match (self.pre.is_empty(), other.pre.is_empty()) {
            (true, true) => return Ordering::Equal,
            (true, false) => return Ordering::Greater,
            (false, true) => return Ordering::Less,
            (false, false) => {}
        }
        for (a, b) in self.pre.iter().zip(&other.pre) {
            let o = match (a.parse::<u64>(), b.parse::<u64>()) {
                (Ok(x), Ok(y)) => x.cmp(&y),
                (Ok(_), Err(_)) => Ordering::Less,
                (Err(_), Ok(_)) => Ordering::Greater,
                (Err(_), Err(_)) => a.cmp(b),
            };
            if o != Ordering::Equal {
                return o;
            }
        }
        self.pre.len().cmp(&other.pre.len())
    }
}

impl PartialOrd for SemVer {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

/// Does GitHub's `vulnerable_version_range` (`>= 0.63.0, <= 0.89.0`, `< 0.62`, `= 2.0.0-beta.5`)
/// contain `version`? Every clause must hold. An unparseable clause is an error, never a no.
pub fn range_contains(range: &str, version: &str) -> Result<bool, String> {
    let v = parse_semver(version, false)
        .ok_or_else(|| format!("cannot parse crate version {version:?}"))?;
    let mut any = false;
    let mut all = true;
    for clause in range.split(',') {
        let c = clause.trim();
        let (op, rest) = [">=", "<=", ">", "<", "="]
            .iter()
            .find_map(|op| c.strip_prefix(op).map(|r| (*op, r)))
            .ok_or_else(|| format!("range {range:?}: clause {c:?} has no operator"))?;
        let b = parse_semver(rest, true)
            .ok_or_else(|| format!("range {range:?}: cannot parse bound {:?}", rest.trim()))?;
        any = true;
        all &= match op {
            ">=" => v >= b,
            "<=" => v <= b,
            ">" => v > b,
            "<" => v < b,
            _ => v == b,
        };
    }
    if !any {
        return Err(format!("range {range:?} has no clause"));
    }
    Ok(all)
}

/// crates.io treats names that differ only in case or `-`/`_` as one.
fn norm(name: &str) -> String {
    name.to_ascii_lowercase().replace('_', "-")
}

/// GitHub's advisories for the compiled packages, evaluated here.
#[derive(Debug, Default)]
pub struct Ghsa {
    pub instances: BTreeSet<Instance>,
    pub cvss: BTreeMap<String, String>,
    pub cve: BTreeMap<String, String>,
    pub advisories: usize,
    pub withdrawn: usize,
}

/// Evaluate GitHub advisories (`GET /advisories?affects=...`) against `compiled`. `queried` is
/// the set of names asked for. An advisory naming none of them, an unknown type, or a range
/// that does not parse is an error: the answer for that package would be a guess.
pub fn ghsa_evaluate(
    advisories: &[Value],
    compiled: &BTreeSet<(String, String)>,
    queried: &BTreeSet<String>,
) -> Result<Ghsa, Vec<String>> {
    let queried: BTreeSet<String> = queried.iter().map(|n| norm(n)).collect();
    let mut by_name: BTreeMap<String, Vec<&(String, String)>> = BTreeMap::new();
    for k in compiled {
        by_name.entry(norm(&k.0)).or_default().push(k);
    }
    let mut out = Ghsa::default();
    let mut errors = Vec::new();
    for a in advisories {
        let id = s(a, &["ghsa_id"]);
        if !id.starts_with("GHSA-") {
            errors.push(format!("an advisory has no GHSA id: {}", s(a, &["url"])));
            continue;
        }
        if !a.get("withdrawn_at").is_none_or(Value::is_null) {
            out.withdrawn += 1;
            continue;
        }
        out.advisories += 1;
        let kind = match s(a, &["type"]) {
            "reviewed" => "vulnerability",
            "malware" => "malware",
            t => {
                errors.push(format!(
                    "{id}: advisory type {t:?} is not one this check reads"
                ));
                continue;
            }
        };
        let Some(vulns) = a.get("vulnerabilities").and_then(Value::as_array) else {
            errors.push(format!("{id}: no `vulnerabilities` array"));
            continue;
        };
        let mut named = false;
        for v in vulns {
            if s(v, &["package", "ecosystem"]) != "rust" {
                continue;
            }
            let name = norm(s(v, &["package", "name"]));
            named |= queried.contains(&name);
            for (pkg, ver) in by_name.get(&name).into_iter().flatten() {
                let range = s(v, &["vulnerable_version_range"]);
                if range.trim().is_empty() {
                    errors.push(format!("{id} {pkg}: no vulnerable_version_range"));
                    continue;
                }
                match range_contains(range, ver) {
                    Ok(true) => {
                        out.instances.insert(Instance {
                            id: id.to_string(),
                            package: pkg.clone(),
                            version: ver.clone(),
                            kind: kind.to_string(),
                        });
                    }
                    Ok(false) => {}
                    Err(e) => errors.push(format!("{id} {pkg} {ver}: {e}")),
                }
            }
        }
        if !named {
            errors.push(format!(
                "{id}: returned for packages none of which was queried"
            ));
        }
        let vector = [
            &["cvss_severities", "cvss_v4", "vector_string"][..],
            &["cvss_severities", "cvss_v3", "vector_string"][..],
            &["cvss", "vector_string"][..],
        ]
        .iter()
        .map(|p| s(a, p))
        .find(|v| !v.is_empty());
        if let Some(v) = vector {
            out.cvss.insert(id.to_string(), v.to_string());
        }
        if !s(a, &["cve_id"]).is_empty() {
            out.cve
                .insert(id.to_string(), s(a, &["cve_id"]).to_string());
        }
    }
    if errors.is_empty() {
        Ok(out)
    } else {
        Err(errors)
    }
}

/// `gh api /advisories` for `names`, every page, as one list.
fn ghsa_fetch(names: &[String], kind: &str) -> Result<Vec<Value>, String> {
    let mut all = Vec::new();
    for chunk in names.chunks(QUERY_CHUNK) {
        let o = Command::new("gh")
            .args(["api", "-X", "GET", "/advisories", "-f", "ecosystem=rust"])
            .args(["-f", &format!("affects={}", chunk.join(","))])
            .args(["-f", &format!("type={kind}"), "-f", "per_page=100"])
            .args(["--paginate", "--slurp"])
            .stdin(Stdio::null())
            .output()
            .map_err(|e| format!("cannot run gh: {e}"))?;
        if !o.status.success() {
            return Err(format!(
                "gh api /advisories (type {kind}) failed: {}",
                String::from_utf8_lossy(&o.stderr).trim()
            ));
        }
        let pages: Value = serde_json::from_slice(&o.stdout)
            .map_err(|e| format!("gh api /advisories: not JSON ({e})"))?;
        let Some(pages) = pages.as_array() else {
            return Err("gh api /advisories: expected an array of pages".into());
        };
        for p in pages {
            let Some(list) = p.as_array() else {
                return Err("gh api /advisories: a page is not an array".into());
            };
            all.extend(list.iter().cloned());
        }
    }
    Ok(all)
}

/// GitHub's reviewed and malware advisories for the compiled packages. The reviewed query also
/// asks for the sentinel package and must return its advisory.
fn ghsa_scan(compiled: &BTreeSet<(String, String)>) -> Result<Ghsa, Vec<String>> {
    let mut names: BTreeSet<String> = compiled.iter().map(|k| k.0.clone()).collect();
    names.insert(SENTINEL.0.to_string());
    let names: Vec<String> = names.into_iter().collect();
    let mut list = Vec::new();
    for kind in ["reviewed", "malware"] {
        list.extend(ghsa_fetch(&names, kind).map_err(|e| vec![e])?);
    }
    if !list.iter().any(|a| s(a, &["ghsa_id"]) == SENTINEL.1) {
        return Err(vec![format!(
            "GitHub's answer lacks {} ({}), which it has published since 2020: the query is not \
             returning advisories, so it cannot say",
            SENTINEL.1, SENTINEL.0
        )]);
    }
    let queried: BTreeSet<String> = names.into_iter().collect();
    ghsa_evaluate(&list, compiled, &queried)
}

/// Each RustSec instance's id and aliases, by (package, version).
type RustsecAliases = BTreeMap<(String, String), Vec<(String, BTreeSet<String>)>>;

/// The RustSec instances of a cargo-audit report, as `RustsecAliases`.
fn rustsec_aliases(audit: &Value) -> RustsecAliases {
    let mut m: RustsecAliases = BTreeMap::new();
    let mut add = |e: &Value| {
        let id = s(e, &["advisory", "id"]);
        if id.is_empty() {
            return;
        }
        let aliases = e
            .pointer("/advisory/aliases")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
            .map(str::to_string)
            .collect();
        m.entry((
            s(e, &["package", "name"]).to_string(),
            s(e, &["package", "version"]).to_string(),
        ))
        .or_default()
        .push((id.to_string(), aliases));
    };
    for e in audit
        .pointer("/vulnerabilities/list")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        add(e);
    }
    for arr in audit
        .get("warnings")
        .and_then(Value::as_object)
        .into_iter()
        .flat_map(|w| w.values())
    {
        for e in arr.as_array().into_iter().flatten() {
            add(e);
        }
    }
    m
}

/// Drop GitHub instances a RustSec instance for the same package and version already reports
/// (its aliases name the GHSA id or its CVE). Returns `GHSA = RUSTSEC` for each one dropped.
pub fn fold(ghsa: &mut Ghsa, aliases: &RustsecAliases) -> Vec<String> {
    let mut folded = Vec::new();
    let cve = ghsa.cve.clone();
    ghsa.instances.retain(|i| {
        let key = (i.package.clone(), i.version.clone());
        let same =
            aliases.get(&key).into_iter().flatten().find(|(_, al)| {
                al.contains(&i.id) || cve.get(&i.id).is_some_and(|c| al.contains(c))
            });
        match same {
            Some((rid, _)) => {
                folded.push(format!("{} = {rid}", i.id));
                false
            }
            None => true,
        }
    });
    folded
}

// ---------- the scan ----------

struct Scan {
    instances: BTreeSet<Instance>,
    cvss: BTreeMap<String, String>,
    aliases: BTreeMap<String, Vec<String>>,
    db_commit: String,
    db_updated: String,
    ghsa_advisories: usize,
    folded: Vec<String>,
}

fn scan(
    auditor: &Path,
    lock: &Path,
    lock_text: &str,
    compiled: &BTreeSet<(String, String)>,
) -> Result<Scan, Vec<String>> {
    let argv: Vec<String> = ["audit", "--json", "--file"]
        .iter()
        .map(|a| (*a).to_string())
        .chain([lock.display().to_string()])
        .collect();
    let out =
        crate::gate::audit_isolated(&auditor.to_string_lossy(), &argv).map_err(|e| vec![e])?;
    // cargo-audit exits non-zero when it has findings; unparseable output is the error signal.
    let audit: Value = serde_json::from_slice(&out.stdout).map_err(|e| {
        vec![format!(
            "cargo-audit output is not JSON ({e}); stderr: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        )]
    })?;
    let db_commit = s(&audit, &["database", "last-commit"]).to_string();
    let db_updated = s(&audit, &["database", "last-updated"]).to_string();
    if db_commit.is_empty() {
        return Err(vec![
            "cargo-audit report names no advisory-DB commit: cannot say which DB answered".into(),
        ]);
    }
    let mut instances = crate::gate::extract_instances(&audit);
    let mut errors = Vec::new();
    match crate::yanked::Index::default().yanked_instances(lock_text) {
        Ok(y) => instances.extend(y),
        Err(e) => errors.push(format!(
            "yanked check: {} lookup(s) failed: {}",
            e.len(),
            e.iter().take(5).cloned().collect::<Vec<_>>().join("; ")
        )),
    }
    let mut ghsa = match ghsa_scan(compiled) {
        Ok(g) => g,
        Err(e) => {
            errors.extend(e);
            Ghsa::default()
        }
    };
    if !errors.is_empty() {
        return Err(errors);
    }
    let ra = rustsec_aliases(&audit);
    let folded = fold(&mut ghsa, &ra);
    let mut aliases: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for v in ra.values() {
        for (id, al) in v {
            aliases.insert(id.clone(), al.iter().cloned().collect());
        }
    }
    for (id, c) in &ghsa.cve {
        aliases.insert(id.clone(), vec![c.clone()]);
    }
    let mut cvss = crate::floors::extract_cvss(&audit);
    cvss.extend(ghsa.cvss.clone());
    instances.extend(ghsa.instances.iter().cloned());
    Ok(Scan {
        instances,
        cvss,
        aliases,
        db_commit,
        db_updated,
        ghsa_advisories: ghsa.advisories,
        folded,
    })
}

fn source_of(id: &str) -> &'static str {
    if id.starts_with("RUSTSEC-") {
        "rustsec"
    } else if id.starts_with("GHSA-") {
        "github"
    } else {
        "crates.io index"
    }
}

/// Lines that no review can accept: absolute floors, and malware.
fn stops(floors: &crate::floors::Floors, sc: &Scan) -> Vec<String> {
    let mut v = floors.vuln_stops(&sc.instances, &sc.cvss);
    for i in sc.instances.iter().filter(|i| i.kind == "malware") {
        v.push(format!(
            "{} {} {}: a malware advisory: code published to attack, which no review accepts",
            i.id, i.package, i.version
        ));
    }
    v
}

// ---------- the record ----------

/// `<evidence>/<manifest sha256>/cargo-vuln.jsonl`, with `/` separators so logs read the same on
/// every runner.
pub fn record_path(evidence: &Path, manifest_sha256: &str) -> PathBuf {
    let base = evidence.to_string_lossy().replace('\\', "/");
    PathBuf::from(format!("{}/{manifest_sha256}/{RECORD}", base.trim_end_matches('/')))
}

/// A record's header and instances. Every line must parse: a skipped line would drop an
/// instance from the reviewed set.
pub fn parse_record(text: &str) -> Result<(Value, BTreeSet<Instance>), String> {
    let mut lines = text
        .lines()
        .enumerate()
        .filter(|(_, l)| !l.trim().is_empty());
    let (_, first) = lines.next().ok_or("record is empty")?;
    let header: Value =
        serde_json::from_str(first).map_err(|e| format!("record line 1: not JSON ({e})"))?;
    if s(&header, &["schema"]) != SCHEMA || s(&header, &["subject", "name"]) != "cargo" {
        return Err(format!("record header is not a {SCHEMA} record for cargo"));
    }
    let mut set = BTreeSet::new();
    for (n, l) in lines {
        let v: Value = serde_json::from_str(l)
            .map_err(|e| format!("record line {}: not JSON ({e})", n + 1))?;
        let f = |k: &str| {
            v.get(k)
                .and_then(Value::as_str)
                .filter(|x| !x.is_empty())
                .map(str::to_string)
                .ok_or_else(|| format!("record line {}: no `{k}`", n + 1))
        };
        set.insert(Instance {
            id: f("id")?,
            package: f("package")?,
            version: f("version")?,
            kind: f("kind")?,
        });
    }
    Ok((header, set))
}

/// The `vuln-set` review that signs exactly these record bytes for this pin, if one does.
fn review<'a>(
    acks: &'a crate::gate::Acks,
    manifest_sha256: &str,
    record_sha256: &str,
) -> Option<&'a Value> {
    acks.entries.iter().rev().find(|a| {
        s(a, &["axis"]) == "vuln-set"
            && s(a, &["product", "name"]) == "cargo"
            && s(a, &["product", "digest"]) == manifest_sha256
            && s(a, &["evidence_sha256"]) == record_sha256
            && s(a, &["status"]) == "reviewed"
    })
}

fn render_record(header: &Value, sc: &Scan) -> String {
    let mut text = header.to_string();
    text.push('\n');
    for i in &sc.instances {
        let row = json!({
            "id": i.id,
            "aliases": sc.aliases.get(&i.id).cloned().unwrap_or_default(),
            "package": i.package,
            "version": i.version,
            "kind": i.kind,
            "source": source_of(&i.id),
        });
        text.push_str(&row.to_string());
        text.push('\n');
    }
    text
}

fn compiled_summary(pin: &Pin, c: &Compiled) -> String {
    format!(
        "# cargo {} ({}) in {}: {} crates.io packages compiled (of {} in its Cargo.lock; {} only \
         for the build host), {}; --features {FEATURES}, --locked, graph host {}",
        pin.version,
        &pin.commit[..12],
        pin.channel,
        c.crates.len(),
        c.lock_packages,
        c.host_only.len(),
        c.units
            .iter()
            .map(|(t, n)| format!("{t} {n} units"))
            .collect::<Vec<_>>()
            .join(", "),
        c.graph_host
    )
}

// ---------- commands ----------

struct Opts {
    mode: String,
    src: Option<PathBuf>,
    out: Option<PathBuf>,
    auditor: Option<PathBuf>,
    manifest: Option<PathBuf>,
    toolchain_lock: PathBuf,
    tools_lock: PathBuf,
    evidence: PathBuf,
    floors: PathBuf,
}

const USAGE: &str = "usage: xtask cargo-crates <lock|record|monitor> --src <dir> [--out <lock>] \
    [--auditor <cargo-audit>] [--manifest <channel manifest>] [--toolchain-lock P] \
    [--tools-lock P] [--evidence D] [--floors P]\n  \
    --src: cargo's source; fetched at the pinned commit if the directory does not exist.\n  \
    --auditor: the blessed cargo-audit (default $PINNED_TOOLS_DIR/cargo-audit).";

fn parse_opts(args: &[String]) -> Result<Opts, String> {
    let mut o = Opts {
        mode: args.get(1).cloned().unwrap_or_default(),
        src: None,
        out: None,
        auditor: None,
        manifest: None,
        toolchain_lock: PathBuf::from("tools/TOOLCHAIN.lock"),
        tools_lock: PathBuf::from("tools/TOOLS.lock"),
        evidence: PathBuf::from(EVIDENCE_DIR),
        floors: PathBuf::from(crate::floors::DEFAULT_PATH),
    };
    let mut it = args.iter().skip(2);
    while let Some(a) = it.next() {
        let mut val = || {
            it.next()
                .map(PathBuf::from)
                .ok_or(format!("{a} needs a value"))
        };
        match a.as_str() {
            "--src" => o.src = Some(val()?),
            "--out" => o.out = Some(val()?),
            "--auditor" => o.auditor = Some(val()?),
            "--manifest" => o.manifest = Some(val()?),
            "--toolchain-lock" => o.toolchain_lock = val()?,
            "--tools-lock" => o.tools_lock = val()?,
            "--evidence" => o.evidence = val()?,
            "--floors" => o.floors = val()?,
            other => return Err(format!("unknown argument {other}")),
        }
    }
    if !matches!(o.mode.as_str(), "lock" | "record" | "monitor") || o.src.is_none() {
        return Err("a mode and --src are required".into());
    }
    Ok(o)
}

fn work_dir() -> Result<PathBuf, String> {
    let d = std::env::temp_dir().join(format!("xtask-cargo-crates-{}", std::process::id()));
    std::fs::create_dir_all(&d).map_err(|e| format!("{}: {e}", d.display()))?;
    Ok(d)
}

pub fn run(args: &[String]) -> i32 {
    let o = match parse_opts(args) {
        Ok(o) => o,
        Err(e) => {
            eprintln!("cargo-crates: {e}\n{USAGE}");
            return 2;
        }
    };
    match execute(&o) {
        Ok(code) => code,
        Err(e) => {
            println!("UNEVALUATED: {e}");
            println!(
                "\n# FAIL -- cannot say (fail-closed: a check that could not run never reads as clean)"
            );
            1
        }
    }
}

fn execute(o: &Opts) -> Result<i32, String> {
    let work = work_dir()?;
    let src = std::path::absolute(o.src.as_deref().unwrap_or(Path::new(".")))
        .map_err(|e| format!("--src: {e}"))?;
    let pin = resolve_pin(&o.toolchain_lock, o.manifest.as_deref(), &work)?;
    let c = compile_set(&pin, &src, &work)?;
    println!("{}", compiled_summary(&pin, &c));
    let lock = o
        .out
        .clone()
        .unwrap_or_else(|| work.join("cargo-crates.lock"));
    if let Some(dir) = lock.parent().filter(|d| !d.as_os_str().is_empty()) {
        std::fs::create_dir_all(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    }
    std::fs::write(&lock, &c.lock_text).map_err(|e| format!("{}: {e}", lock.display()))?;
    let lock_sha = crate::sha256::sha256_hex(c.lock_text.as_bytes());
    if o.mode == "lock" {
        println!("wrote {} (sha256 {lock_sha})", lock.display());
        return Ok(0);
    }

    let auditor = match &o.auditor {
        Some(a) => a.clone(),
        None => PathBuf::from(std::env::var_os("PINNED_TOOLS_DIR").ok_or(
            "no --auditor and no PINNED_TOOLS_DIR: the scan runs only the blessed cargo-audit",
        )?)
        .join(format!("cargo-audit{}", std::env::consts::EXE_SUFFIX)),
    };
    let (auditor_digest, auditor_version) =
        crate::record_vuln::measure_auditor(&auditor, &o.tools_lock)?;
    let keys: BTreeSet<(String, String)> = c.crates.keys().cloned().collect();
    let sc = scan(&auditor, &lock, &c.lock_text, &keys).map_err(|e| e.join("\n  UNEVALUATED: "))?;
    println!(
        "# sources: RustSec via cargo-audit {auditor_version} ({}), db {} ({}); GitHub advisories: \
         {} for these packages ({} reported under a RustSec id){}",
        &auditor_digest[..12],
        &sc.db_commit[..12.min(sc.db_commit.len())],
        sc.db_updated,
        sc.ghsa_advisories,
        sc.folded.len(),
        if sc.folded.is_empty() {
            String::new()
        } else {
            format!(": {}", sc.folded.join(", "))
        }
    );
    let floors = crate::floors::load(&o.floors)?;
    let hard = stops(&floors, &sc);
    let path = record_path(&o.evidence, &pin.manifest_sha256);

    if o.mode == "record" {
        let header = json!({
            "schema": SCHEMA,
            "subject": {
                "name": "cargo",
                "version": pin.version,
                "commit": pin.commit,
                "toolchain": {"channel": pin.channel, "manifestSha256": pin.manifest_sha256},
            },
            "compiled": {
                "targets": TARGETS,
                "features": [FEATURES],
                "locked": true,
                "graphHost": c.graph_host,
                "packages": c.crates.len(),
                "lockPackages": c.lock_packages,
                "lockSha256": lock_sha,
            },
            "scanner": {
                "uri": "github.com/rustsec/rustsec#cargo-audit",
                "version": auditor_version,
                "digest": auditor_digest,
                "db": {"uri": "github.com/rustsec/advisory-db", "version": sc.db_commit, "lastUpdate": sc.db_updated},
            },
            "github": {
                "uri": "https://api.github.com/advisories",
                "types": ["reviewed", "malware"],
                "advisories": sc.ghsa_advisories,
                "reportedUnderRustsec": sc.folded,
            },
            "scanFinishedOn": crate::eox::fmt_days(crate::eox::today_days()),
        });
        let text = render_record(&header, &sc);
        if let Some(d) = path.parent() {
            std::fs::create_dir_all(d).map_err(|e| format!("{}: {e}", d.display()))?;
        }
        std::fs::write(&path, &text).map_err(|e| format!("{}: {e}", path.display()))?;
        let sha = crate::sha256::sha256_hex(text.as_bytes());
        let mut by_kind: BTreeMap<&str, usize> = BTreeMap::new();
        for i in &sc.instances {
            *by_kind.entry(i.kind.as_str()).or_default() += 1;
            println!(
                "  {} {} {} [{}] ({})",
                i.id,
                i.package,
                i.version,
                i.kind,
                source_of(&i.id)
            );
        }
        println!(
            "wrote {} ({} instances {by_kind:?}; sha256 {sha})",
            path.display(),
            sc.instances.len()
        );
        for h in &hard {
            println!("  HARD-STOP: {h}");
        }
        println!(
            "sign the review by committing this line to {}/acks.jsonl (fill status_notes / author / timestamp):",
            o.evidence.display()
        );
        println!(
            "  {}",
            json!({
                "schema": "hp-thermal/evidence-ack/v1",
                "axis": "vuln-set",
                "product": {"name": "cargo", "digest": pin.manifest_sha256, "channel": pin.channel, "commit": pin.commit},
                "evidence_sha256": sha,
                "status": "reviewed",
                "status_notes": "",
                "author": "",
                "timestamp": "",
                "refs": ["#267"],
            })
        );
        return Ok(i32::from(!hard.is_empty()));
    }

    // monitor
    let mut fail = false;
    let text = std::fs::read_to_string(&path).map_err(|e| {
        format!(
            "no baseline for this toolchain pin at {} ({e}): record it (xtask cargo-crates record) and sign its review",
            path.display()
        )
    })?;
    let (header, baseline) = parse_record(&text)?;
    let record_sha = crate::sha256::sha256_hex(text.as_bytes());
    let acks = crate::gate::load_acks(&o.evidence.join("acks.jsonl"))?;
    if !acks.rejected.is_empty() {
        return Err(format!(
            "ack lines rejected and not counted:\n    {}",
            acks.rejected.join("\n    ")
        ));
    }
    let signed = review(&acks, &pin.manifest_sha256, &record_sha).ok_or_else(|| {
        format!(
            "{} (sha256 {record_sha}) has no `vuln-set` review in {}/acks.jsonl: an unsigned baseline accepts nothing",
            path.display(),
            o.evidence.display()
        )
    })?;
    for (field, want) in [
        (&["subject", "commit"][..], pin.commit.as_str()),
        (&["subject", "version"][..], pin.version.as_str()),
        (
            &["subject", "toolchain", "manifestSha256"][..],
            pin.manifest_sha256.as_str(),
        ),
        (&["compiled", "lockSha256"][..], lock_sha.as_str()),
    ] {
        if s(&header, field) != want {
            return Err(format!(
                "the baseline's {} is {:?}, this run's is {want:?}: the reviewed set is not this \
                 cargo's (graph host then {:?}, now {:?})",
                field.join("."),
                s(&header, field),
                s(&header, &["compiled", "graphHost"]),
                c.graph_host
            ));
        }
    }
    let base_db = s(&header, &["scanner", "db", "version"]);
    crate::monitor::db_descends(&crate::monitor::advisory_db_dir(), base_db, &sc.db_commit)?;
    println!(
        "# baseline: {} ({} instances, db {}), reviewed by {} on {}",
        path.display(),
        baseline.len(),
        &base_db[..12.min(base_db.len())],
        s(signed, &["author"]),
        s(signed, &["timestamp"])
    );
    let (new, carried, gone) = crate::monitor::classify(&baseline, &sc.instances);
    for i in &carried {
        println!(
            "  KNOWN: {} {} {} [{}] -- in the reviewed baseline",
            i.id, i.package, i.version, i.kind
        );
    }
    for i in &gone {
        println!(
            "  resolved: {} {} {} (no longer reported)",
            i.id, i.package, i.version
        );
    }
    for i in &new {
        println!(
            "  NEW: {} {} {} [{}] -- not in the reviewed baseline: bump the toolchain, or re-record \
             (xtask cargo-crates record) and sign the review again",
            i.id, i.package, i.version, i.kind
        );
        fail = true;
    }
    for h in &hard {
        println!("  HARD-STOP: {h}");
        fail = true;
    }
    if std::env::var_os("GITHUB_ACTIONS").is_some() && !carried.is_empty() {
        println!(
            "::warning::the pinned cargo carries {} known advisory instance(s) (reviewed baseline); see the log",
            carried.len()
        );
    }
    println!(
        "\n# {}",
        if fail {
            "FAIL -- an advisory instance outside the reviewed baseline, or an absolute floor"
        } else {
            "PASS -- every advisory instance in the pinned cargo is in its reviewed baseline"
        }
    );
    Ok(i32::from(fail))
}

#[cfg(test)]
mod tests {
    use super::*;

    const SRC: &str = "path+file:///C:/t/cargo-src";
    const LOCK: &str = "version = 4\n\n[[package]]\nname = \"cargo\"\nversion = \"0.102.0\"\n\n\
        [[package]]\nname = \"gix\"\nversion = \"0.85.0\"\n\
        source = \"registry+https://github.com/rust-lang/crates.io-index\"\nchecksum = \"aa\"\n\n\
        [[package]]\nname = \"cc\"\nversion = \"1.2.0\"\n\
        source = \"registry+https://github.com/rust-lang/crates.io-index\"\nchecksum = \"bb\"\n\n\
        [[package]]\nname = \"rustls\"\nversion = \"0.23.0\"\n\
        source = \"registry+https://github.com/rust-lang/crates.io-index\"\nchecksum = \"cc\"\n";

    fn graph(units: &[(&str, bool)], roots: &str) -> String {
        let u: Vec<String> = units
            .iter()
            .map(|(id, target)| {
                let p = if *target {
                    "\"x86_64-pc-windows-msvc\""
                } else {
                    "null"
                };
                format!("{{\"pkg_id\":\"{id}\",\"platform\":{p}}}")
            })
            .collect();
        format!(
            "{{\"version\":1,\"units\":[{}],\"roots\":{roots}}}",
            u.join(",")
        )
    }
    fn ok_units() -> Vec<(String, bool)> {
        vec![
            (format!("{SRC}#cargo@0.102.0"), true),
            (format!("{SRC}/crates/cargo-util#0.3.0"), true),
            (format!("{CRATES_IO}#gix@0.85.0"), true),
            (format!("{CRATES_IO}#cc@1.2.0"), false),
        ]
    }
    fn run_on(units: &[(String, bool)], roots: &str) -> Result<Graph, String> {
        let u: Vec<(&str, bool)> = units.iter().map(|(a, b)| (a.as_str(), *b)).collect();
        analyze(&graph(&u, roots), LOCK, SRC, "0.102.0")
    }

    #[test]
    fn graph_keeps_compiled_crates_only_and_labels_host_units() {
        let g = run_on(&ok_units(), "[0]").unwrap();
        let keys: Vec<_> = g.crates.keys().map(|k| k.0.as_str()).collect();
        // rustls is in the lock and not compiled
        assert_eq!(keys, ["cc", "gix"]);
        assert!(g.target.contains(&("gix".into(), "0.85.0".into())));
        assert!(!g.target.contains(&("cc".into(), "1.2.0".into())));
    }

    #[test]
    fn graph_refuses_wrong_roots_foreign_sources_and_unlocked_crates() {
        assert!(run_on(&ok_units(), "[]").is_err());
        assert!(
            run_on(&ok_units(), "[2]").is_err(),
            "root is a crates.io package"
        );
        assert!(
            run_on(&ok_units(), "[1]").is_err(),
            "root is a workspace member"
        );
        let units = ok_units();
        let u: Vec<(&str, bool)> = units.iter().map(|(a, b)| (a.as_str(), *b)).collect();
        let g = graph(&u, "[0]");
        assert!(
            analyze(&g, LOCK, SRC, "0.103.0").is_err(),
            "version is not the pinned cargo's"
        );
        for bad in [
            format!("{CRATES_IO}#gix@0.86.0"),
            format!("{CRATES_IO}#evil@1.0.0"),
            "git+https://example.com/x#x@1.0.0".to_string(),
            "registry+https://example.com/index#gix@0.85.0".to_string(),
            format!("{SRC}-evil/x#x@1.0.0"),
            "path+file:///C:/elsewhere#x@1.0.0".to_string(),
        ] {
            let mut u = ok_units();
            u.push((bad.clone(), true));
            assert!(run_on(&u, "[0]").is_err(), "{bad} was accepted");
        }
        let no_sum = LOCK.replace("checksum = \"aa\"\n", "");
        assert!(analyze(&g, &no_sum, SRC, "0.102.0").is_err());
        assert!(
            analyze(
                &g.replace("\"version\":1", "\"version\":2"),
                LOCK,
                SRC,
                "0.102.0"
            )
            .is_err()
        );
    }

    #[test]
    fn a_crates_io_twin_of_a_workspace_crate_is_found() {
        // cargo-platform 0.3.3: in cargo's tree and on crates.io, at one version
        let lock = format!(
            "{LOCK}\n[[package]]\nname = \"cargo-platform\"\nversion = \"0.3.3\"\n\n\
             [[package]]\nname = \"cargo-platform\"\nversion = \"0.3.3\"\n\
             source = \"registry+https://github.com/rust-lang/crates.io-index\"\nchecksum = \"dd\"\n"
        );
        let mut units = ok_units();
        units.push((format!("{SRC}/crates/cargo-platform#0.3.3"), true));
        units.push((format!("{CRATES_IO}#cargo-platform@0.3.3"), false));
        let u: Vec<(&str, bool)> = units.iter().map(|(a, b)| (a.as_str(), *b)).collect();
        let g = analyze(&graph(&u, "[0]"), &lock, SRC, "0.102.0").unwrap();
        let e = &g.crates[&("cargo-platform".to_string(), "0.3.3".to_string())];
        assert_eq!(e.checksum.as_deref(), Some("dd"));
        // the reverse order in the lock reads the same
        let rev = lock.replace(
            "[[package]]\nname = \"cargo-platform\"\nversion = \"0.3.3\"\n\n",
            "",
        ) + "\n[[package]]\nname = \"cargo-platform\"\nversion = \"0.3.3\"\n";
        assert!(analyze(&graph(&u, "[0]"), &rev, SRC, "0.102.0").is_ok());
    }

    #[test]
    fn semver_orders_prerelease_and_ignores_build_metadata() {
        let v = |s: &str| parse_semver(s, true).unwrap();
        assert!(v("1.0.0-alpha") < v("1.0.0-alpha.1"));
        assert!(v("1.0.0-alpha.1") < v("1.0.0-alpha.beta"));
        assert!(v("1.0.0-beta.2") < v("1.0.0-beta.11"));
        assert!(v("1.0.0-rc.1") < v("1.0.0"));
        assert_eq!(v("0.4.90+curl-8.21.0"), v("0.4.90"));
        assert_eq!(v("0.62"), v("0.62.0"));
        assert!(
            parse_semver("0.62", false).is_none(),
            "a crate version is never partial"
        );
        for bad in ["", "1.x.0", "1.2.3.4", "1.2.3-", "v1.2.3", "1..2"] {
            assert!(parse_semver(bad, true).is_none(), "{bad:?}");
        }
    }

    #[test]
    fn github_ranges() {
        let c = |r: &str, v: &str| range_contains(r, v).unwrap();
        assert!(c(">= 0.63.0, <= 0.89.0", "0.85.0"));
        assert!(!c(">= 0.63.0, <= 0.89.0", "0.90.0"));
        assert!(c("< 0.62", "0.61.9"));
        assert!(!c("< 0.62", "0.62.0"));
        assert!(c("<= 0.4.45", "0.4.45"));
        assert!(!c("<= 0.4.45", "0.4.46"));
        assert!(c("= 2.0.0-beta.5", "2.0.0-beta.5"));
        assert!(!c("= 2.0.0-beta.5", "2.0.0"));
        assert!(c("< 1.1.30", "1.1.29"));
        assert!(c("> 300.0.0", "300.6.1+3.6.3"));
        for bad in ["", "0.4.45", "~> 1.0", ">= 1.0, ", "< 1.x"] {
            assert!(range_contains(bad, "1.0.0").is_err(), "{bad:?}");
        }
        assert!(range_contains("< 1.0.0", "1.0").is_err());
    }

    fn adv(id: &str, kind: &str, withdrawn: bool, vulns: &[(&str, Option<&str>)]) -> Value {
        json!({
            "ghsa_id": id, "type": kind, "cve_id": "CVE-2026-1",
            "withdrawn_at": if withdrawn { json!("2026-06-30T00:00:00Z") } else { Value::Null },
            "cvss_severities": {"cvss_v3": {"vector_string": null}, "cvss_v4": {"vector_string": "CVSS:4.0/AV:L"}},
            "vulnerabilities": vulns.iter().map(|(n, r)| json!({
                "package": {"ecosystem": "rust", "name": n}, "vulnerable_version_range": r
            })).collect::<Vec<_>>(),
        })
    }
    fn compiled() -> BTreeSet<(String, String)> {
        [
            ("gix", "0.85.0"),
            ("tar", "0.4.46"),
            ("serde_json", "1.0.150"),
        ]
        .iter()
        .map(|(a, b)| ((*a).to_string(), (*b).to_string()))
        .collect()
    }
    fn queried() -> BTreeSet<String> {
        ["gix", "tar", "serde_json", "time"]
            .iter()
            .map(|s| (*s).to_string())
            .collect()
    }

    #[test]
    fn github_advisories_are_evaluated_here() {
        let list = vec![
            adv(
                "GHSA-aaaa",
                "reviewed",
                false,
                &[("gix", Some(">= 0.63.0, <= 0.89.0"))],
            ),
            adv(
                "GHSA-bbbb",
                "reviewed",
                false,
                &[("tar", Some("<= 0.4.45"))],
            ),
            adv("GHSA-cccc", "reviewed", true, &[("gix", Some("< 0.83.0"))]),
            adv(
                "GHSA-dddd",
                "malware",
                false,
                &[("serde-json", Some(">= 1.0.0"))],
            ),
            adv(
                "GHSA-eeee",
                "reviewed",
                false,
                &[("time", Some("< 0.2.23"))],
            ),
        ];
        let g = ghsa_evaluate(&list, &compiled(), &queried()).unwrap();
        let got: Vec<(&str, &str, &str)> = g
            .instances
            .iter()
            .map(|i| (i.id.as_str(), i.package.as_str(), i.kind.as_str()))
            .collect();
        // tar 0.4.46 is past the range; the withdrawn one is skipped; `serde-json` names serde_json
        assert_eq!(
            got,
            [
                ("GHSA-aaaa", "gix", "vulnerability"),
                ("GHSA-dddd", "serde_json", "malware")
            ]
        );
        assert_eq!((g.advisories, g.withdrawn), (4, 1));
        assert_eq!(g.cvss["GHSA-aaaa"], "CVSS:4.0/AV:L");
    }

    #[test]
    fn github_answers_that_cannot_be_read_fail() {
        for bad in [
            adv("GHSA-aaaa", "reviewed", false, &[("gix", None)]),
            adv("GHSA-aaaa", "reviewed", false, &[("gix", Some("~ 0.8"))]),
            adv(
                "GHSA-aaaa",
                "unreviewed",
                false,
                &[("gix", Some("< 1.0.0"))],
            ),
            adv(
                "GHSA-aaaa",
                "reviewed",
                false,
                &[("left-pad", Some("< 1.0.0"))],
            ),
            adv("", "reviewed", false, &[("gix", Some("< 1.0.0"))]),
            json!({"ghsa_id": "GHSA-aaaa", "type": "reviewed", "withdrawn_at": null}),
        ] {
            assert!(
                ghsa_evaluate(std::slice::from_ref(&bad), &compiled(), &queried()).is_err(),
                "{bad}"
            );
        }
    }

    #[test]
    fn a_github_advisory_rustsec_aliases_is_reported_once() {
        let mut g = ghsa_evaluate(
            &[
                adv("GHSA-aaaa", "reviewed", false, &[("gix", Some("< 1.0.0"))]),
                adv(
                    "GHSA-bbbb",
                    "reviewed",
                    false,
                    &[("serde_json", Some("< 1.0.157"))],
                ),
            ],
            &compiled(),
            &queried(),
        )
        .unwrap();
        let audit = json!({"vulnerabilities": {"list": [
            {"advisory": {"id": "RUSTSEC-2026-0650", "aliases": ["GHSA-bbbb"]}, "package": {"name": "serde_json", "version": "1.0.150"}},
            // same GHSA id named for another version: not the same instance
            {"advisory": {"id": "RUSTSEC-2026-0001", "aliases": ["GHSA-aaaa"]}, "package": {"name": "gix", "version": "0.84.0"}}
        ]}});
        let folded = fold(&mut g, &rustsec_aliases(&audit));
        assert_eq!(folded, ["GHSA-bbbb = RUSTSEC-2026-0650"]);
        assert_eq!(g.instances.len(), 1);
        assert_eq!(g.instances.iter().next().unwrap().id, "GHSA-aaaa");
        // a matching CVE folds too
        let mut g2 = ghsa_evaluate(
            &[adv(
                "GHSA-cccc",
                "reviewed",
                false,
                &[("tar", Some("<= 0.4.46"))],
            )],
            &compiled(),
            &queried(),
        )
        .unwrap();
        let audit = json!({"warnings": {"unsound": [
            {"advisory": {"id": "RUSTSEC-2026-0002", "aliases": ["CVE-2026-1"]}, "package": {"name": "tar", "version": "0.4.46"}}
        ]}});
        assert_eq!(fold(&mut g2, &rustsec_aliases(&audit)).len(), 1);
        assert!(g2.instances.is_empty());
    }

    #[test]
    fn records_parse_strictly() {
        let h = format!("{{\"schema\":\"{SCHEMA}\",\"subject\":{{\"name\":\"cargo\"}}}}");
        let row = r#"{"id":"GHSA-aaaa","aliases":[],"package":"gix","version":"0.85.0","kind":"vulnerability","source":"github"}"#;
        let (_, set) = parse_record(&format!("{h}\n{row}\n")).unwrap();
        assert_eq!(set.len(), 1);
        assert!(parse_record("").is_err());
        assert!(parse_record(&format!("{h}\n{{broken\n")).is_err());
        assert!(
            parse_record(&format!(
                "{h}\n{}\n",
                row.replace("\"kind\":\"vulnerability\",", "")
            ))
            .is_err()
        );
        let other = h.replace("\"cargo\"", "\"cargo-audit\"");
        assert!(parse_record(&format!("{other}\n{row}\n")).is_err());
    }

    fn acks_from(lines: &[Value]) -> crate::gate::Acks {
        let dir = std::env::temp_dir().join(format!(
            "cargo-crates-acks-{}-{}",
            std::process::id(),
            lines.len()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let p = dir.join("acks.jsonl");
        let text: String = lines.iter().map(|l| format!("{l}\n")).collect();
        std::fs::write(&p, text).unwrap();
        let a = crate::gate::load_acks(&p).unwrap();
        let _ = std::fs::remove_dir_all(&dir);
        a
    }

    #[test]
    fn a_review_signs_one_record_for_one_pin() {
        let (m, r) = ("a".repeat(64), "b".repeat(64));
        let good = json!({"schema": "hp-thermal/evidence-ack/v1", "axis": "vuln-set",
            "product": {"name": "cargo", "digest": m}, "evidence_sha256": r, "status": "reviewed",
            "status_notes": "read every instance", "author": "x", "timestamp": "2026-12-30", "refs": ["#267"]});
        let a = acks_from(std::slice::from_ref(&good));
        assert!(a.rejected.is_empty(), "{:?}", a.rejected);
        assert!(review(&a, &m, &r).is_some());
        assert!(
            review(&a, &m, &"c".repeat(64)).is_none(),
            "other record bytes"
        );
        assert!(review(&a, &"c".repeat(64), &r).is_none(), "other pin");
        // quality: a vuln-set line must be `reviewed`, name its record's sha256, and say why
        let mut wrong = good.clone();
        wrong["status"] = json!("not_affected");
        let mut no_sha = good.clone();
        no_sha["evidence_sha256"] = json!("");
        let mut no_notes = good;
        no_notes["status_notes"] = json!("");
        let a = acks_from(&[wrong, no_sha, no_notes]);
        assert_eq!(a.rejected.len(), 3, "{:?}", a.rejected);
        assert!(review(&a, &m, &r).is_none());
    }

    #[test]
    fn rendered_records_round_trip() {
        let mut instances = BTreeSet::new();
        instances.insert(Instance {
            id: "RUSTSEC-2026-0650".into(),
            package: "serde_json".into(),
            version: "1.0.150".into(),
            kind: "vulnerability".into(),
        });
        instances.insert(Instance {
            id: "yanked".into(),
            package: "x".into(),
            version: "1.0.0".into(),
            kind: "yanked".into(),
        });
        let sc = Scan {
            instances: instances.clone(),
            cvss: BTreeMap::new(),
            aliases: BTreeMap::new(),
            db_commit: String::new(),
            db_updated: String::new(),
            ghsa_advisories: 0,
            folded: Vec::new(),
        };
        let h = json!({"schema": SCHEMA, "subject": {"name": "cargo"}});
        let text = render_record(&h, &sc);
        assert_eq!(parse_record(&text).unwrap().1, instances);
        assert!(text.contains("\"source\":\"crates.io index\""));
    }

    #[test]
    fn malware_is_a_stop_whatever_the_floors_say() {
        let floors = crate::floors::parse(
            r#"{"schema":"hp-thermal/floors/v1","vuln":{},"mal":{"hard_stop_malicious_engines":3,"hard_stop_on_sandbox_malicious":true,"min_verdict_engines":50},"caps":{"hard_stop_new_grants":[]}}"#,
        );
        let Ok(floors) = floors else {
            // the floors schema moved: this test must be updated, not skipped
            panic!("floors fixture no longer parses: {floors:?}");
        };
        let mut instances = BTreeSet::new();
        instances.insert(Instance {
            id: "GHSA-mmmm".into(),
            package: "evil".into(),
            version: "1.0.0".into(),
            kind: "malware".into(),
        });
        let sc = Scan {
            instances,
            cvss: BTreeMap::new(),
            aliases: BTreeMap::new(),
            db_commit: String::new(),
            db_updated: String::new(),
            ghsa_advisories: 1,
            folded: Vec::new(),
        };
        assert_eq!(stops(&floors, &sc).len(), 1);
    }

    #[test]
    fn file_urls_match_cargo_package_ids() {
        assert_eq!(file_url(Path::new("C:\\t\\cargo-src")), SRC);
        assert_eq!(
            file_url(Path::new("/tmp/cargo-src")),
            "path+file:///tmp/cargo-src"
        );
    }
}
