//! `cargo xtask cargo-crates`: advisories against the crates compiled into the pinned
//! toolchain's cargo (#267).
//!
//! `toolchain-advisories` reads what Rust and cargo publish about themselves. A crate compiled
//! into cargo (gix, tar, curl, ...) publishes under its own name, on neither of those lists,
//! and cargo's dependencies are in no lock of ours, so no other scan sees them.
//!
//! WHAT IS SCANNED. rust-lang/rust builds cargo from its `src/tools/cargo` submodule as a
//! workspace of its own, `--locked` (`--enable-locked-deps`, src/ci/run.sh), with
//! `--features all-static` (`--enable-cargo-native-static`, read by `prepare_tool_cargo` in
//! src/bootstrap/src/core/build_steps/tool.rs) and `--cfg=windows_raw_dylib` (every ToolTarget
//! build, src/bootstrap/src/core/builder/cargo.rs). This fetches cargo's source at the commit
//! the installed cargo reports (`cargo -Vv`), once the channel manifest's sha256 matches
//! tools/TOOLCHAIN.lock and its cargo version names the same commit, into a new directory, and
//! asks the pinned cargo for that build's unit graph for each host this repo runs cargo on.
//! Nothing is compiled and no build script runs. Scanned:
//!   * every crates.io package in those graphs. Host units (build scripts, proc macros) are the
//!     graph host's and can differ from the Linux build's own; some build what is linked
//!     (openssl-src builds the OpenSSL in the Linux binary);
//!   * every crates.io entry of the toolchain's library/Cargo.lock: std's dependencies are
//!     linked too, and all of them are taken rather than modeling std's own build;
//!   * cargo's in-tree crates (cargo-util, crates-io, ...) and std's path crates with a
//!     published version (compiler_builtins, std_detect, ...), by name and version. cargo
//!     itself is toolchain-advisories' (its ranges mix two numberings).
//! Not modeled: bootstrap's `-Ctarget-feature=±crt-static`; a compiled manifest that keys a
//! dependency on it is UNEVALUATED. C libraries built from vendored source (libgit2, curl,
//! SQLite, libssh2, zlib, OpenSSL) are seen only through advisories filed under their `-sys`
//! crate.
//!
//! SOURCES. RustSec through the blessed cargo-audit (digest measured against TOOLS.lock, its
//! settings required to be the defaults), GitHub's advisory database (every Rust advisory of
//! types `reviewed` and `malware`, names and ranges matched here: GitHub's `affects` filter
//! does not equate `-` and `_`; RustSec lacks some, e.g. gix GHSA-q54r-jf2p-rfr2), and the
//! crates.io index for yanks. Each GitHub enumeration must return full pages, its sentinel
//! advisory (the oldest, last), as many Rust entries as GraphQL counts before and after it, and
//! at least as many advisories as the baseline's run saw. A reviewed GitHub advisory that a
//! RustSec advisory for the same package and version lists as an alias is reported once, under
//! the RustSec id; floors and malware are judged before that, on every advisory from both
//! sources.
//!
//! RULES. Each toolchain pin has a baseline, supply-chain/evidence/toolchain/<manifest
//! sha256>/cargo-vuln.jsonl, written by `record` and signed by one `vuln-set` review in
//! supply-chain/evidence/toolchain/acks.jsonl, bound to the file's sha256. `monitor` prints
//! every baseline instance as KNOWN on each run, and fails on: no baseline or no matching
//! review; a baseline recorded for another cargo or another scanned set; an instance not in the
//! baseline, a changed kind included (bump the toolchain, or re-record and sign again); an
//! absolute floor (policy/floors.json), a malware advisory or a RustSec `malicious` category,
//! which no review accepts; an instance that leaves without its source still answering for it;
//! any fetch or parse it cannot complete.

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
const GRAPH_RUSTFLAGS: &str = "--cfg=windows_raw_dylib";
const EVIDENCE_DIR: &str = "supply-chain/evidence/toolchain";
const RECORD: &str = "cargo-vuln.jsonl";
const SCHEMA: &str = "hp-thermal/evidence-vuln/v1";
/// Negative controls, one per GitHub enumeration, which must return it: the oldest-published
/// advisory of each type, last in the order GitHub sends (hyper, 2021-07-12; rustdecimal,
/// 2022-08-11), so a list cut short loses it.
const SENTINEL_REVIEWED: &str = "GHSA-f3pg-qwvg-p99c";
const SENTINEL_MALWARE: &str = "GHSA-7pwq-f4pq-78gm";
const PAGE: usize = 100;
/// cargo-audit's default informational kinds. A report whose settings differ was filtered by a
/// config file (`$CARGO_HOME/audit.toml`), which this run did not write.
const AUDIT_INFORMATIONAL: &[&str] = &["notice", "unmaintained", "unsound"];
/// The settings cargo-audit 0.22 reports. A report with any other key cannot be judged unfiltered.
const AUDIT_SETTINGS: &[&str] = &[
    "ignore",
    "informational_warnings",
    "severity",
    "target_arch",
    "target_os",
];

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

fn shown(p: &Path) -> String {
    p.display().to_string().replace('\\', "/")
}

// ---------- the work directory ----------

/// A new, empty directory for one run, removed when dropped unless kept. cargo reads
/// `.cargo/config(.toml)` in every ancestor of its working directory, and such a file can
/// change which units a graph has, so none may exist above it.
struct Work {
    dir: PathBuf,
    keep: bool,
}

impl Drop for Work {
    fn drop(&mut self) {
        if self.keep {
            eprintln!("cargo-crates: kept {}", shown(&self.dir));
        } else {
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }
}

/// A `.cargo/config(.toml)` in an ancestor of `dir`, as written or with links resolved (cargo
/// walks the physical path on Unix).
fn ancestor_config(dir: &Path) -> Option<PathBuf> {
    let physical = std::fs::canonicalize(dir).ok();
    [Some(dir.to_path_buf()), physical]
        .into_iter()
        .flatten()
        .flat_map(|d| {
            d.ancestors()
                .flat_map(|a| ["config", "config.toml"].map(|f| a.join(".cargo").join(f)))
                .collect::<Vec<_>>()
        })
        .find(|p| std::fs::symlink_metadata(p).is_ok())
}

fn no_config_above(dir: &Path) -> Result<(), String> {
    match ancestor_config(dir) {
        Some(p) => Err(format!(
            "{} would apply to the unit graph (cargo reads config from every ancestor of its \
             working directory); pass a --work-root without one",
            shown(&p)
        )),
        None => Ok(()),
    }
}

fn new_work(root: &Path, keep: bool) -> Result<Work, String> {
    let root = std::path::absolute(root).map_err(|e| format!("--work-root: {e}"))?;
    no_config_above(&root)?;
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.subsec_nanos())
        .unwrap_or(0);
    for n in 0..100 {
        let d = root.join(format!(
            "xtask-cargo-crates-{}-{nanos}-{n}",
            std::process::id()
        ));
        match std::fs::create_dir(&d) {
            Ok(()) => return Ok(Work { dir: d, keep }),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(e) => return Err(format!("{}: {e}", shown(&d))),
        }
    }
    Err(format!("no new work directory under {}", shown(&root)))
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
        .map_err(|e| format!("cannot read {}: {e}", shown(toolchain_lock)))?;
    let channel = crate::toolchain::lock_field(&lock_text, "channel")
        .ok_or_else(|| format!("{} has no channel", shown(toolchain_lock)))?;
    let manifest_sha256 = crate::toolchain::lock_field(&lock_text, "sha256")
        .ok_or_else(|| format!("{} has no sha256", shown(toolchain_lock)))?;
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

/// cargo's source at `commit`, fetched into `dir`, which must not exist: a checkout this run
/// did not make could carry index flags (`skip-worktree`) that hide edits from `git status`.
fn fetch_source(dir: &Path, commit: &str) -> Result<(), String> {
    if dir.exists() {
        return Err(format!("{} already exists", shown(dir)));
    }
    let d = dir.to_string_lossy();
    git(None, &["init", "-q", &d])?;
    git(
        Some(dir),
        &["fetch", "-q", "--depth", "1", CARGO_GIT, commit],
    )?;
    git(Some(dir), &["checkout", "-q", "--detach", "FETCH_HEAD"])?;
    verify_source(dir, commit)
}

/// `dir` is exactly `commit`, with nothing added, changed or ignored: an untracked crate under
/// `crates/` would join cargo's workspace and change the graph.
fn verify_source(dir: &Path, commit: &str) -> Result<(), String> {
    let head = git(Some(dir), &["rev-parse", "--verify", "HEAD^{commit}"])?;
    if head.trim() != commit {
        return Err(format!(
            "{} is at {}, the pinned cargo is {commit}",
            shown(dir),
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
            shown(dir),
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
    // A CARGO_HOME of its own: no `$CARGO_HOME/config.toml`, and the downloads (checked against
    // cargo's lock) stay in the work directory. Ancestor configs are refused by `new_work`.
    let o = c
        .env("CARGO_HOME", work.join("cargo-home"))
        .env("CARGO_TARGET_DIR", work.join("target"))
        .env("RUSTFLAGS", GRAPH_RUSTFLAGS)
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

/// The packages one unit graph compiles.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Graph {
    pub units: usize,
    pub crates: BTreeMap<(String, String), LockEntry>,
    /// Of `crates`, those with a unit for the target (not only for the build host).
    pub target: BTreeSet<(String, String)>,
    /// cargo's in-tree crates other than cargo itself.
    pub in_tree: BTreeSet<(String, String)>,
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
    let lock = registry_entries(cargo_lock);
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
        let key = (name, ver);
        if url == CRATES_IO {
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
        } else if url.starts_with(&inside) {
            out.in_tree.insert(key);
        } else if url != src_url {
            return Err(format!(
                "`{id}` is neither crates.io nor cargo's own source ({src_url})"
            ));
        }
    }
    Ok(out)
}

/// The crates.io entries of a Cargo.lock. cargo's lists some of its own crates twice, from its
/// tree and from crates.io, at one version (cargo-platform 0.3.3): only the crates.io entry can
/// answer for a crates.io unit, and `lock_entries` would collapse the two.
fn registry_entries(lock: &str) -> BTreeMap<(String, String), LockEntry> {
    lock_records(lock)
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
        .collect()
}

/// A Cargo.toml that mentions `crt-static`, or holds an escape that could spell it: bootstrap
/// sets it per target and the graph does not model it. TOML has more ways to key a dependency
/// on it than a reader here should guess at; no compiled manifest has either today.
fn mentions_crt_static(manifest: &str) -> bool {
    manifest.contains("crt-static") || ["\\u", "\\U", "\\x"].iter().any(|e| manifest.contains(e))
}

/// Every compiled crates.io package's manifest, as cargo extracted it under `cargo_home`.
fn crt_static_check(
    cargo_home: &Path,
    src: &Path,
    crates: &BTreeMap<(String, String), LockEntry>,
) -> Result<(), String> {
    let roots: Vec<PathBuf> = std::fs::read_dir(cargo_home.join("registry").join("src"))
        .map_err(|e| format!("{}: {e}", shown(&cargo_home.join("registry/src"))))?
        .filter_map(Result::ok)
        .map(|e| e.path())
        .collect();
    let mut manifests: Vec<PathBuf> = Vec::new();
    for (n, v) in crates.keys() {
        let m = roots
            .iter()
            .map(|r| r.join(format!("{n}-{v}")).join("Cargo.toml"))
            .find(|p| p.is_file())
            .ok_or_else(|| format!("{n}@{v}: no extracted manifest to check for crt-static"))?;
        manifests.push(m);
    }
    let mut stack = vec![src.to_path_buf()];
    while let Some(d) = stack.pop() {
        for e in std::fs::read_dir(&d).map_err(|e| format!("{}: {e}", shown(&d)))? {
            let p = e.map_err(|e| e.to_string())?.path();
            if p.is_dir() && p.file_name().is_some_and(|f| f != ".git") {
                stack.push(p);
            } else if p.file_name().is_some_and(|f| f == "Cargo.toml") {
                manifests.push(p);
            }
        }
    }
    for m in manifests {
        let t = std::fs::read_to_string(&m).map_err(|e| format!("{}: {e}", shown(&m)))?;
        if mentions_crt_static(&t) {
            return Err(format!(
                "{} mentions crt-static, which bootstrap sets per target and this graph does \
                 not model",
                shown(&m)
            ));
        }
    }
    Ok(())
}

/// Everything scanned for the pinned cargo.
#[derive(Debug)]
pub struct Compiled {
    /// cargo's compiled crates.io packages and std's lock entries, for cargo-audit and yanks.
    pub registry: BTreeMap<(String, String), LockEntry>,
    pub cargo_crates: usize,
    pub std_crates: usize,
    pub in_tree: BTreeSet<(String, String)>,
    pub host_only: BTreeSet<(String, String)>,
    pub lock_packages: usize,
    pub units: Vec<(String, usize)>,
    pub graph_host: String,
    /// The lock cargo-audit reads; its comment names the in-tree crates, so its sha256 binds
    /// everything scanned.
    pub lock_text: String,
}

fn compile_set(pin: &Pin, work: &Path) -> Result<Compiled, String> {
    let src = work.join("cargo-src");
    fetch_source(&src, &pin.commit)?;
    let manifest = src.join("Cargo.toml");
    let cargo_lock = std::fs::read_to_string(src.join("Cargo.lock"))
        .map_err(|e| format!("cannot read cargo's Cargo.lock: {e}"))?;
    let src_url = file_url(&src);
    let mut crates = BTreeMap::new();
    let mut target = BTreeSet::new();
    let mut in_tree = BTreeSet::new();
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
        in_tree.extend(g.in_tree);
    }
    // The graph must not have touched the tree it was computed from, and nothing may have
    // appeared above it while it ran.
    verify_source(&src, &pin.commit)?;
    no_config_above(work)?;
    crt_static_check(&work.join("cargo-home"), &src, &crates)?;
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
    let sysroot = crate::toolchain::pinned_output(&pin.channel, "rustc", &["--print", "sysroot"])?;
    let std_lock_path =
        PathBuf::from(sysroot.trim()).join("lib/rustlib/src/rust/library/Cargo.lock");
    let std_lock = std::fs::read_to_string(&std_lock_path).map_err(|e| {
        format!(
            "cannot read {} ({e}); is rust-src installed?",
            shown(&std_lock_path)
        )
    })?;
    let std = registry_entries(&std_lock);
    if std.is_empty() || std.values().any(|e| e.checksum.is_none()) {
        return Err(format!(
            "{}: no crates.io entries, or one without a checksum",
            shown(&std_lock_path)
        ));
    }
    // std's path crates: those with a published version (compiler_builtins, std_detect, ...) are
    // matched by name like cargo's in-tree crates; 0.0.0 marks one never published. Any other
    // source is not modeled here.
    for r in lock_records(&std_lock) {
        match r.source.as_deref() {
            Some(CRATES_IO) => {}
            None if r.version == "0.0.0" => {}
            None => {
                in_tree.insert((r.name, r.version));
            }
            Some(other) => {
                return Err(format!(
                    "{}: {}@{} comes from {other}, which this check does not read",
                    shown(&std_lock_path),
                    r.name,
                    r.version
                ));
            }
        }
    }
    let mut registry = crates.clone();
    for (k, e) in &std {
        match registry.get(k) {
            Some(c) if c.checksum != e.checksum => {
                return Err(format!(
                    "{}@{} has one checksum in cargo's lock and another in std's",
                    k.0, k.1
                ));
            }
            Some(_) => {}
            None => {
                registry.insert(k.clone(), e.clone());
            }
        }
    }
    let lock_text = crate::unit_graph::render_lock_with(
        &format!(
            "# Scanned for cargo {} ({}) (xtask cargo-crates, #267): the crates.io packages of its\n\
             # unit graphs ({}; --locked, --features {FEATURES}, {GRAPH_RUSTFLAGS}) and every\n\
             # crates.io entry of the toolchain's library/Cargo.lock.\n\
             # In-tree and std path crates, matched by name: {}\n",
            pin.version,
            &pin.commit[..12],
            TARGETS.join(", "),
            in_tree
                .iter()
                .map(|(n, v)| format!("{n}@{v}"))
                .collect::<Vec<_>>()
                .join(" ")
        ),
        &registry,
    );
    Ok(Compiled {
        cargo_crates: crates.len(),
        std_crates: std.len(),
        registry,
        in_tree,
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

/// GitHub's advisories for the scanned packages, evaluated here.
#[derive(Debug, Default)]
pub struct Ghsa {
    /// Every instance, before any is reported under a RustSec id.
    pub instances: BTreeSet<Instance>,
    /// CVSS vectors by advisory id: 4.0 and 3.x separately, so a floor reads both.
    pub cvss_v4: BTreeMap<String, String>,
    pub cvss_v3: BTreeMap<String, String>,
    pub cve: BTreeMap<String, String>,
    /// Every advisory id GitHub returned, withdrawn and out-of-range ones included.
    pub returned: BTreeSet<String>,
    /// Advisories returned per type, withdrawn included: a count that only grows.
    pub enumerated: BTreeMap<String, usize>,
    /// Advisories, not withdrawn, that name a scanned package.
    pub relevant: usize,
}

/// Evaluate GitHub's Rust advisories against `scanned`, matching names as crates.io does
/// (case, `-`/`_`). An unknown type, or a range that does not parse for a scanned package, is
/// an error: the answer for that package would be a guess.
pub fn ghsa_evaluate(
    advisories: &[Value],
    scanned: &BTreeSet<(String, String)>,
) -> Result<Ghsa, Vec<String>> {
    let mut by_name: BTreeMap<String, Vec<&(String, String)>> = BTreeMap::new();
    for k in scanned {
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
        if out.returned.insert(id.to_string()) {
            *out.enumerated
                .entry(s(a, &["type"]).to_string())
                .or_default() += 1;
        }
        if !a.get("withdrawn_at").is_none_or(Value::is_null) {
            continue;
        }
        let Some(vulns) = a.get("vulnerabilities").and_then(Value::as_array) else {
            errors.push(format!("{id}: no `vulnerabilities` array"));
            continue;
        };
        let mut named = false;
        for v in vulns {
            if s(v, &["package", "ecosystem"]) != "rust" {
                continue;
            }
            let Some(keys) = by_name.get(&norm(s(v, &["package", "name"]))) else {
                continue;
            };
            named = true;
            let range = s(v, &["vulnerable_version_range"]);
            for (pkg, ver) in keys {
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
            continue;
        }
        out.relevant += 1;
        for (map, path) in [
            (
                &mut out.cvss_v4,
                &["cvss_severities", "cvss_v4", "vector_string"][..],
            ),
            (
                &mut out.cvss_v3,
                &["cvss_severities", "cvss_v3", "vector_string"][..],
            ),
        ] {
            if !s(a, path).is_empty() {
                map.insert(id.to_string(), s(a, path).to_string());
            }
        }
        if !out.cvss_v3.contains_key(id) && !s(a, &["cvss", "vector_string"]).is_empty() {
            out.cvss_v3
                .insert(id.to_string(), s(a, &["cvss", "vector_string"]).to_string());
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

/// Every Rust advisory of one type, every page, as one list. GitHub's `affects` filter matches
/// the name as written (`block_buffer` is not `block-buffer`), so nothing is filtered there:
/// names are matched here, as crates.io matches them.
fn ghsa_fetch(kind: &str) -> Result<Vec<Value>, String> {
    let o = Command::new("gh")
        .args(["api", "-X", "GET", "/advisories", "-f", "ecosystem=rust"])
        .args([
            "-f",
            &format!("type={kind}"),
            "-f",
            &format!("per_page={PAGE}"),
        ])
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
    pages_flat(&pages)
}

/// The pages of one enumeration as one list. Every page but the last holds `PAGE`: a short page
/// in the middle lost advisories on the way.
pub fn pages_flat(pages: &Value) -> Result<Vec<Value>, String> {
    let pages = pages
        .as_array()
        .ok_or("gh api /advisories: expected an array of pages")?;
    let mut all = Vec::new();
    for (i, p) in pages.iter().enumerate() {
        let list = p
            .as_array()
            .ok_or("gh api /advisories: a page is not an array")?;
        let last = i + 1 == pages.len();
        if list.len() > PAGE || (!last && list.len() != PAGE) {
            return Err(format!(
                "gh api /advisories: page {} of {} holds {} advisories, expected {PAGE}",
                i + 1,
                pages.len(),
                list.len()
            ));
        }
        all.extend(list.iter().cloned());
    }
    Ok(all)
}

/// GraphQL's count of Rust vulnerability entries (package and range pairs, withdrawn included)
/// for one classification: an independent total for the REST enumeration.
fn ghsa_total(classification: &str) -> Result<u64, String> {
    let q = format!(
        "{{ securityVulnerabilities(ecosystem: RUST, classifications: [{classification}], first: 1) {{ totalCount }} }}"
    );
    let o = Command::new("gh")
        .args(["api", "graphql", "-f", &format!("query={q}")])
        .stdin(Stdio::null())
        .output()
        .map_err(|e| format!("cannot run gh: {e}"))?;
    if !o.status.success() {
        return Err(format!(
            "gh api graphql ({classification} total) failed: {}",
            String::from_utf8_lossy(&o.stderr).trim()
        ));
    }
    let v: Value =
        serde_json::from_slice(&o.stdout).map_err(|e| format!("gh api graphql: not JSON ({e})"))?;
    v.pointer("/data/securityVulnerabilities/totalCount")
        .and_then(Value::as_u64)
        .ok_or_else(|| format!("gh api graphql: no totalCount in {v}"))
}

/// Rust vulnerability entries in a REST enumeration, to set against GraphQL's total.
pub fn rust_entries(list: &[Value]) -> u64 {
    let n = list
        .iter()
        .flat_map(|a| {
            a.get("vulnerabilities")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
        })
        .filter(|v| s(v, &["package", "ecosystem"]) == "rust")
        .count();
    u64::try_from(n).unwrap_or(u64::MAX)
}

/// The enumeration agrees with GraphQL's totals taken before and after it.
pub fn totals_agree(kind: &str, before: u64, rest: u64, after: u64) -> Result<(), String> {
    if before == rest && rest == after {
        Ok(())
    } else {
        Err(format!(
            "{kind}: GitHub's REST enumeration has {rest} Rust entries, GraphQL counted {before} \
             before and {after} after: incomplete, or the database changed during the run; run \
             again"
        ))
    }
}

/// An answer must carry its sentinel advisory, or it proves nothing.
pub fn has_sentinel(list: &[Value], id: &str) -> Result<(), String> {
    if list.iter().any(|a| s(a, &["ghsa_id"]) == id) {
        Ok(())
    } else {
        Err(format!(
            "GitHub returned {} advisories without the sentinel {id}: it is not answering in \
             full, so it cannot say",
            list.len()
        ))
    }
}

/// An enumeration smaller than the baseline's lost advisories on the way (withdrawn ones are
/// still returned), so it cannot say.
pub fn enumeration_complete(
    baseline: &BTreeMap<String, usize>,
    now: &BTreeMap<String, usize>,
) -> Result<(), String> {
    for (kind, n) in baseline {
        let got = now.get(kind).copied().unwrap_or(0);
        if got < *n {
            return Err(format!(
                "GitHub returned {got} {kind} Rust advisories; the baseline's run saw {n}: an \
                 incomplete answer cannot say"
            ));
        }
    }
    Ok(())
}

/// GitHub's reviewed and malware Rust advisories, evaluated against `scanned`.
fn ghsa_scan(scanned: &BTreeSet<(String, String)>) -> Result<Ghsa, Vec<String>> {
    let mut list = Vec::new();
    for (kind, class, sid) in [
        ("reviewed", "GENERAL", SENTINEL_REVIEWED),
        ("malware", "MALWARE", SENTINEL_MALWARE),
    ] {
        let before = ghsa_total(class).map_err(|e| vec![e])?;
        let got = ghsa_fetch(kind).map_err(|e| vec![e])?;
        let after = ghsa_total(class).map_err(|e| vec![e])?;
        has_sentinel(&got, sid).map_err(|e| vec![format!("{kind}: {e}")])?;
        totals_agree(kind, before, rust_entries(&got), after).map_err(|e| vec![e])?;
        list.extend(got);
    }
    ghsa_evaluate(&list, scanned)
}

// ---------- RustSec, through cargo-audit ----------

/// Each RustSec instance's id and aliases, by (package, version).
type RustsecAliases = BTreeMap<(String, String), Vec<(String, BTreeSet<String>)>>;

/// What one cargo-audit report says, once it is shown to be unfiltered and complete.
#[derive(Debug, Default)]
pub struct Audit {
    pub instances: BTreeSet<Instance>,
    pub cvss: BTreeMap<String, String>,
    pub aliases: RustsecAliases,
    /// `id package version` of advisories in RustSec's `malicious` category.
    pub malicious: Vec<String>,
    pub db_commit: String,
    pub db_updated: String,
}

/// Read a cargo-audit `--json` report of a lock with `packages` entries. Settings other than
/// the defaults, another package count, or no DB commit is an error: the report was filtered,
/// read another lock, or cannot say which DB answered.
pub fn read_audit(audit: &Value, packages: usize) -> Result<Audit, String> {
    let st = audit
        .get("settings")
        .ok_or("cargo-audit report has no settings")?;
    let keys: BTreeSet<&str> = st
        .as_object()
        .ok_or("cargo-audit settings are not an object")?
        .keys()
        .map(String::as_str)
        .collect();
    let known: BTreeSet<&str> = AUDIT_SETTINGS.iter().copied().collect();
    if keys != known {
        return Err(format!(
            "cargo-audit reports settings {keys:?}, this check knows {known:?}: an unknown \
             setting may filter the report, so it cannot say"
        ));
    }
    let empty = |k: &str| {
        st.get(k)
            .and_then(Value::as_array)
            .is_some_and(Vec::is_empty)
    };
    let info: BTreeSet<&str> = st
        .get("informational_warnings")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .collect();
    if !empty("ignore")
        || !empty("target_arch")
        || !empty("target_os")
        || !st.get("severity").is_some_and(Value::is_null)
        || info
            != AUDIT_INFORMATIONAL
                .iter()
                .copied()
                .collect::<BTreeSet<&str>>()
    {
        return Err(format!(
            "cargo-audit ran with settings other than the defaults ({st}): a config file \
             (.cargo/audit.toml, $CARGO_HOME/audit.toml) filtered the report"
        ));
    }
    let n = audit
        .pointer("/lockfile/dependency-count")
        .and_then(Value::as_u64);
    if n != u64::try_from(packages).ok() {
        return Err(format!(
            "cargo-audit read {n:?} packages, the lock holds {packages}"
        ));
    }
    let db_commit = s(audit, &["database", "last-commit"]).to_string();
    if db_commit.is_empty() {
        return Err(
            "cargo-audit report names no advisory-DB commit: cannot say which DB answered".into(),
        );
    }
    let mut out = Audit {
        instances: crate::gate::extract_instances(audit),
        cvss: crate::floors::extract_cvss(audit),
        db_commit,
        db_updated: s(audit, &["database", "last-updated"]).to_string(),
        ..Audit::default()
    };
    let mut add = |e: &Value| {
        let id = s(e, &["advisory", "id"]);
        if id.is_empty() {
            return;
        }
        let (pkg, ver) = (s(e, &["package", "name"]), s(e, &["package", "version"]));
        let cats = e.pointer("/advisory/categories").and_then(Value::as_array);
        if cats
            .into_iter()
            .flatten()
            .any(|c| c.as_str() == Some("malicious"))
        {
            out.malicious.push(format!("{id} {pkg} {ver}"));
        }
        let aliases = e
            .pointer("/advisory/aliases")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
            .map(str::to_string)
            .collect();
        out.aliases
            .entry((pkg.to_string(), ver.to_string()))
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
    Ok(out)
}

/// RustSec advisories for cargo's in-tree crates, read from the DB clone cargo-audit used:
/// cargo-audit cannot match a path crate, so any advisory filed under one of their names is
/// UNEVALUATED, to be read by hand.
fn in_tree_rustsec(
    db: &Path,
    db_commit: &str,
    in_tree: &BTreeSet<(String, String)>,
) -> Result<(), String> {
    let head = git(Some(db), &["rev-parse", "HEAD"])?;
    if head.trim() != db_commit {
        return Err(format!(
            "advisory-DB clone {} is at {}, cargo-audit reported {db_commit}",
            shown(db),
            head.trim()
        ));
    }
    if !db.join("crates").is_dir() {
        return Err(format!("{} has no crates/ tree", shown(db)));
    }
    for (n, v) in in_tree {
        if db.join("crates").join(n).exists() {
            return Err(format!(
                "RustSec has advisories for {n}, one of cargo's in-tree crates (here {v}); this \
                 check does not read their ranges: read crates/{n}/ in the advisory DB by hand"
            ));
        }
    }
    Ok(())
}

// ---------- the verdict ----------

/// Drop reviewed GitHub instances a RustSec instance for the same package and version already
/// reports (its aliases name the GHSA id or its CVE). Malware is never dropped. Returns the kept
/// instances and `GHSA = RUSTSEC` for each one dropped.
pub fn fold(ghsa: &Ghsa, aliases: &RustsecAliases) -> (BTreeSet<Instance>, Vec<String>) {
    let mut kept = BTreeSet::new();
    let mut folded = Vec::new();
    for i in &ghsa.instances {
        let key = (i.package.clone(), i.version.clone());
        let same = aliases.get(&key).into_iter().flatten().find(|(_, al)| {
            al.contains(&i.id) || ghsa.cve.get(&i.id).is_some_and(|c| al.contains(c))
        });
        match same {
            Some((rid, _)) if i.kind != "malware" => folded.push(format!("{} = {rid}", i.id)),
            _ => {
                kept.insert(i.clone());
            }
        }
    }
    (kept, folded)
}

/// Lines no review accepts, judged on every instance from both sources before any is folded:
/// an absolute floor on any of its vectors, a malware advisory, a RustSec `malicious` category.
pub fn stops(floors: &crate::floors::Floors, audit: &Audit, ghsa: &Ghsa) -> Vec<String> {
    let mut v: BTreeSet<String> = BTreeSet::new();
    v.extend(floors.vuln_stops(&audit.instances, &audit.cvss));
    v.extend(floors.vuln_stops(&ghsa.instances, &ghsa.cvss_v4));
    v.extend(floors.vuln_stops(&ghsa.instances, &ghsa.cvss_v3));
    for i in ghsa.instances.iter().filter(|i| i.kind == "malware") {
        v.insert(format!(
            "{} {} {}: a malware advisory: code published to attack, which no review accepts",
            i.id, i.package, i.version
        ));
    }
    for m in &audit.malicious {
        v.insert(format!(
            "{m}: RustSec files it as malicious, which no review accepts"
        ));
    }
    v.into_iter().collect()
}

struct Scan {
    instances: BTreeSet<Instance>,
    aliases: BTreeMap<String, Vec<String>>,
    db_commit: String,
    db_updated: String,
    ghsa_relevant: usize,
    ghsa_enumerated: BTreeMap<String, usize>,
    ghsa_returned: BTreeSet<String>,
    folded: Vec<String>,
    stops: Vec<String>,
}

fn scan(
    auditor: &Path,
    lock: &Path,
    c: &Compiled,
    floors: &crate::floors::Floors,
) -> Result<Scan, Vec<String>> {
    let argv: Vec<String> = ["audit", "--json", "--file"]
        .iter()
        .map(|a| (*a).to_string())
        .chain([lock.display().to_string()])
        .collect();
    let out =
        crate::gate::audit_isolated(&auditor.to_string_lossy(), &argv).map_err(|e| vec![e])?;
    // cargo-audit exits non-zero when it has findings; unparseable output is the error signal.
    let report: Value = serde_json::from_slice(&out.stdout).map_err(|e| {
        vec![format!(
            "cargo-audit output is not JSON ({e}); stderr: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        )]
    })?;
    let audit = read_audit(&report, c.registry.len()).map_err(|e| vec![e])?;
    let mut errors = Vec::new();
    if let Err(e) = in_tree_rustsec(
        &crate::monitor::advisory_db_dir(),
        &audit.db_commit,
        &c.in_tree,
    ) {
        errors.push(e);
    }
    let mut instances = audit.instances.clone();
    match crate::yanked::Index::default().yanked_instances(&c.lock_text) {
        Ok(y) => instances.extend(y),
        Err(e) => errors.push(format!(
            "yanked check: {} lookup(s) failed: {}",
            e.len(),
            e.iter().take(5).cloned().collect::<Vec<_>>().join("; ")
        )),
    }
    let mut scanned: BTreeSet<(String, String)> = c.registry.keys().cloned().collect();
    scanned.extend(c.in_tree.iter().cloned());
    let ghsa = match ghsa_scan(&scanned) {
        Ok(g) => g,
        Err(e) => {
            errors.extend(e);
            Ghsa::default()
        }
    };
    if !errors.is_empty() {
        return Err(errors);
    }
    let stops = stops(floors, &audit, &ghsa);
    let (kept, folded) = fold(&ghsa, &audit.aliases);
    let mut aliases: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for v in audit.aliases.values() {
        for (id, al) in v {
            aliases.insert(id.clone(), al.iter().cloned().collect());
        }
    }
    for (id, cve) in &ghsa.cve {
        aliases.insert(id.clone(), vec![cve.clone()]);
    }
    instances.extend(kept);
    Ok(Scan {
        instances,
        aliases,
        db_commit: audit.db_commit,
        db_updated: audit.db_updated,
        ghsa_relevant: ghsa.relevant,
        ghsa_enumerated: ghsa.enumerated,
        ghsa_returned: ghsa.returned,
        folded,
        stops,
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

/// Baseline against this run, on the whole instance: a kind that changed (unsound to
/// vulnerability) is a new instance, not a known one.
pub fn classify(
    baseline: &BTreeSet<Instance>,
    fresh: &BTreeSet<Instance>,
) -> (Vec<Instance>, Vec<Instance>, Vec<Instance>) {
    (
        fresh.difference(baseline).cloned().collect(),
        fresh.intersection(baseline).cloned().collect(),
        baseline.difference(fresh).cloned().collect(),
    )
}

/// Why a baseline instance is no longer reported, or an error when nothing answers for it: a
/// GitHub advisory GitHub stopped returning, or a RustSec advisory whose file left the DB.
/// `folded` is this run's `GHSA = RUSTSEC` list.
pub fn gone_reason(
    i: &Instance,
    ghsa_returned: &BTreeSet<String>,
    folded: &[String],
    db: &Path,
) -> Result<String, String> {
    if let Some(f) = folded
        .iter()
        .find(|f| f.split(" = ").next() == Some(i.id.as_str()))
    {
        return Ok(format!("now reported under a RustSec id ({f})"));
    }
    if i.id.starts_with("GHSA-") {
        if ghsa_returned.contains(&i.id) {
            Ok("GitHub withdrew it or narrowed its range".into())
        } else {
            Err(format!(
                "{} {} {}: GitHub no longer returns the advisory at all, so withdrawn and missing \
                 cannot be told apart",
                i.id, i.package, i.version
            ))
        }
    } else if i.id.starts_with("RUSTSEC-") {
        let f = db
            .join("crates")
            .join(&i.package)
            .join(format!("{}.md", i.id));
        if f.is_file() {
            Ok("RustSec withdrew it or narrowed its range".into())
        } else {
            Err(format!(
                "{} {} {}: the advisory file {} is not in the DB",
                i.id,
                i.package,
                i.version,
                shown(&f)
            ))
        }
    } else {
        Ok("registry state changed".into())
    }
}

// ---------- the record ----------

/// `<evidence>/<manifest sha256>/cargo-vuln.jsonl`, with `/` separators so logs read the same on
/// every runner.
pub fn record_path(evidence: &Path, manifest_sha256: &str) -> PathBuf {
    let base = evidence.to_string_lossy().replace('\\', "/");
    PathBuf::from(format!(
        "{}/{manifest_sha256}/{RECORD}",
        base.trim_end_matches('/')
    ))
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

fn render_record(
    header: &Value,
    instances: &BTreeSet<Instance>,
    aliases: &BTreeMap<String, Vec<String>>,
) -> String {
    let mut text = header.to_string();
    text.push('\n');
    for i in instances {
        let row = json!({
            "id": i.id,
            "aliases": aliases.get(&i.id).cloned().unwrap_or_default(),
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
         for the build host), {} from std's lock, {} path crates (cargo's and std's); {}; --features {FEATURES}, \
         --locked, {GRAPH_RUSTFLAGS}, graph host {}",
        pin.version,
        &pin.commit[..12],
        pin.channel,
        c.cargo_crates,
        c.lock_packages,
        c.host_only.len(),
        c.std_crates,
        c.in_tree.len(),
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
    work_root: PathBuf,
    keep: bool,
    out: Option<PathBuf>,
    auditor: Option<PathBuf>,
    manifest: Option<PathBuf>,
    toolchain_lock: PathBuf,
    tools_lock: PathBuf,
    evidence: PathBuf,
    floors: PathBuf,
}

const USAGE: &str = "usage: xtask cargo-crates <lock|record|monitor> [--work-root <dir>] [--keep] \
    [--out <lock>] [--auditor <cargo-audit>] [--manifest <channel manifest>] \
    [--toolchain-lock P] [--tools-lock P] [--evidence D] [--floors P]\n  \
    --work-root: where the run's own directory is made (default: the temp directory); no \
    .cargo/config may be above it.\n  \
    --auditor: the blessed cargo-audit (default $PINNED_TOOLS_DIR/cargo-audit).";

fn parse_opts(args: &[String]) -> Result<Opts, String> {
    let mut o = Opts {
        mode: args.get(1).cloned().unwrap_or_default(),
        work_root: std::env::temp_dir(),
        keep: false,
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
        if a == "--keep" {
            o.keep = true;
            continue;
        }
        let mut val = || {
            it.next()
                .map(PathBuf::from)
                .ok_or(format!("{a} needs a value"))
        };
        match a.as_str() {
            "--work-root" => o.work_root = val()?,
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
    if !matches!(o.mode.as_str(), "lock" | "record" | "monitor") {
        return Err("a mode is required".into());
    }
    Ok(o)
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
    let work = new_work(&o.work_root, o.keep)?;
    let pin = resolve_pin(&o.toolchain_lock, o.manifest.as_deref(), &work.dir)?;
    let c = compile_set(&pin, &work.dir)?;
    println!("{}", compiled_summary(&pin, &c));
    let lock = o
        .out
        .clone()
        .unwrap_or_else(|| work.dir.join("cargo-crates.lock"));
    if let Some(dir) = lock.parent().filter(|d| !d.as_os_str().is_empty()) {
        std::fs::create_dir_all(dir).map_err(|e| format!("{}: {e}", shown(dir)))?;
    }
    std::fs::write(&lock, &c.lock_text).map_err(|e| format!("{}: {e}", shown(&lock)))?;
    let lock_sha = crate::sha256::sha256_hex(c.lock_text.as_bytes());
    if o.mode == "lock" {
        println!("wrote {} (sha256 {lock_sha})", shown(&lock));
        return Ok(0);
    }

    let auditor = match &o.auditor {
        Some(a) => a.clone(),
        None => PathBuf::from(
            std::env::var_os("PINNED_TOOLS_DIR")
                .filter(|d| !d.is_empty())
                .ok_or(
                    "no --auditor and PINNED_TOOLS_DIR is unset or empty: the scan runs only \
                     the blessed cargo-audit",
                )?,
        )
        .join(format!("cargo-audit{}", std::env::consts::EXE_SUFFIX)),
    };
    let (auditor_digest, auditor_version) =
        crate::record_vuln::measure_auditor(&auditor, &o.tools_lock)?;
    let floors = crate::floors::load(&o.floors)?;
    let sc = scan(&auditor, &lock, &c, &floors).map_err(|e| e.join("\n  UNEVALUATED: "))?;
    println!(
        "# sources: RustSec via cargo-audit {auditor_version} ({}), db {} ({}); GitHub: {:?} Rust \
         advisories, {} naming these packages ({} reported under a RustSec id){}",
        &auditor_digest[..12],
        &sc.db_commit[..12.min(sc.db_commit.len())],
        sc.db_updated,
        sc.ghsa_enumerated,
        sc.ghsa_relevant,
        sc.folded.len(),
        if sc.folded.is_empty() {
            String::new()
        } else {
            format!(": {}", sc.folded.join(", "))
        }
    );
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
            "scanned": {
                "targets": TARGETS,
                "features": [FEATURES],
                "rustflags": GRAPH_RUSTFLAGS,
                "locked": true,
                "graphHost": c.graph_host,
                "cargoCrates": c.cargo_crates,
                "cargoLockPackages": c.lock_packages,
                "stdCrates": c.std_crates,
                "inTree": c.in_tree.iter().map(|(n, v)| format!("{n}@{v}")).collect::<Vec<_>>(),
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
                "enumerated": sc.ghsa_enumerated,
                "advisories": sc.ghsa_relevant,
                "reportedUnderRustsec": sc.folded,
            },
            "scanFinishedOn": crate::eox::fmt_days(crate::eox::today_days()),
        });
        let text = render_record(&header, &sc.instances, &sc.aliases);
        if let Some(d) = path.parent() {
            std::fs::create_dir_all(d).map_err(|e| format!("{}: {e}", shown(d)))?;
        }
        std::fs::write(&path, &text).map_err(|e| format!("{}: {e}", shown(&path)))?;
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
            shown(&path),
            sc.instances.len()
        );
        for h in &sc.stops {
            println!("  HARD-STOP: {h}");
        }
        println!(
            "sign the review by committing this line to {}/acks.jsonl (fill status_notes / author / timestamp):",
            shown(&o.evidence)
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
        return Ok(i32::from(!sc.stops.is_empty()));
    }

    // monitor
    let text = std::fs::read_to_string(&path).map_err(|e| {
        format!(
            "no baseline for this toolchain pin at {} ({e}): record it (xtask cargo-crates record) and sign its review",
            shown(&path)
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
            shown(&path),
            shown(&o.evidence)
        )
    })?;
    for (field, want) in [
        (&["subject", "commit"][..], pin.commit.as_str()),
        (&["subject", "version"][..], pin.version.as_str()),
        (
            &["subject", "toolchain", "manifestSha256"][..],
            pin.manifest_sha256.as_str(),
        ),
        (&["scanned", "lockSha256"][..], lock_sha.as_str()),
    ] {
        if s(&header, field) != want {
            return Err(format!(
                "the baseline's {} is {:?}, this run's is {want:?}: the reviewed set is not this \
                 cargo's (graph host then {:?}, now {:?})",
                field.join("."),
                s(&header, field),
                s(&header, &["scanned", "graphHost"]),
                c.graph_host
            ));
        }
    }
    let db = crate::monitor::advisory_db_dir();
    let base_db = s(&header, &["scanner", "db", "version"]);
    crate::monitor::db_descends(&db, base_db, &sc.db_commit)?;
    let base_enum: BTreeMap<String, usize> = header
        .pointer("/github/enumerated")
        .and_then(Value::as_object)
        .filter(|m| !m.is_empty())
        .ok_or("the baseline records no GitHub enumeration counts")?
        .iter()
        .map(|(k, v)| {
            v.as_u64()
                .and_then(|n| usize::try_from(n).ok())
                .map(|n| (k.clone(), n))
                .ok_or_else(|| format!("the baseline's github.enumerated.{k} is not a count"))
        })
        .collect::<Result<_, _>>()?;
    enumeration_complete(&base_enum, &sc.ghsa_enumerated)?;
    println!(
        "# baseline: {} ({} instances, db {}), reviewed by {} on {}",
        shown(&path),
        baseline.len(),
        &base_db[..12.min(base_db.len())],
        s(signed, &["author"]),
        s(signed, &["timestamp"])
    );
    let (new, carried, gone) = classify(&baseline, &sc.instances);
    let mut fail = false;
    let mut unevaluated = Vec::new();
    for i in &carried {
        println!(
            "  KNOWN: {} {} {} [{}] -- in the reviewed baseline",
            i.id, i.package, i.version, i.kind
        );
    }
    for i in &gone {
        let same =
            |n: &&Instance| (&n.id, &n.package, &n.version) == (&i.id, &i.package, &i.version);
        if let Some(n) = new.iter().find(same) {
            println!(
                "  changed: {} {} {} [{}] -- now [{}], which is NEW below",
                i.id, i.package, i.version, i.kind, n.kind
            );
            continue;
        }
        match gone_reason(i, &sc.ghsa_returned, &sc.folded, &db) {
            Ok(why) => println!(
                "  resolved: {} {} {} [{}] -- {why}",
                i.id, i.package, i.version, i.kind
            ),
            Err(e) => unevaluated.push(e),
        }
    }
    for i in &new {
        println!(
            "  NEW: {} {} {} [{}] -- not in the reviewed baseline: bump the toolchain, or re-record \
             (xtask cargo-crates record) and sign the review again",
            i.id, i.package, i.version, i.kind
        );
        fail = true;
    }
    for h in &sc.stops {
        println!("  HARD-STOP: {h}");
        fail = true;
    }
    for e in &unevaluated {
        println!("  UNEVALUATED: {e}");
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
            "FAIL -- an instance outside the reviewed baseline, an absolute floor or malware, or one \
             that left unexplained"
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
    fn inst(id: &str, pkg: &str, ver: &str, kind: &str) -> Instance {
        Instance {
            id: id.into(),
            package: pkg.into(),
            version: ver.into(),
            kind: kind.into(),
        }
    }

    #[test]
    fn graph_keeps_compiled_crates_only_and_labels_host_units() {
        let g = run_on(&ok_units(), "[0]").unwrap();
        let keys: Vec<_> = g.crates.keys().map(|k| k.0.as_str()).collect();
        // rustls is in the lock and not compiled
        assert_eq!(keys, ["cc", "gix"]);
        assert!(g.target.contains(&("gix".into(), "0.85.0".into())));
        assert!(!g.target.contains(&("cc".into(), "1.2.0".into())));
        // in-tree crates are kept by name and version; cargo itself is not among them
        let in_tree: Vec<_> = g.in_tree.iter().map(|k| k.0.as_str()).collect();
        assert_eq!(in_tree, ["cargo-util"]);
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
        let rev = lock.replace(
            "[[package]]\nname = \"cargo-platform\"\nversion = \"0.3.3\"\n\n",
            "",
        ) + "\n[[package]]\nname = \"cargo-platform\"\nversion = \"0.3.3\"\n";
        assert!(analyze(&graph(&u, "[0]"), &rev, SRC, "0.102.0").is_ok());
    }

    #[test]
    fn manifests_that_could_key_on_crt_static_are_refused() {
        for m in [
            "[target.'cfg(target_feature = \"crt-static\")'.dependencies]\nx = \"1\"\n",
            "[ target.'cfg(target_feature = \"crt-static\")'.dependencies ]\n",
            "[target]\n'cfg(target_feature = \"crt-static\")'.dependencies.x = \"1\"\n",
            "[target.\"cfg(target_feature = \\\"crt\\u002Dstatic\\\")\".dependencies]\n",
            "# crt-static\n",
        ] {
            assert!(mentions_crt_static(m), "{m}");
        }
        assert!(!mentions_crt_static(
            "[target.'cfg(windows)'.dependencies]\nx = \"1\"\n"
        ));
    }

    #[test]
    fn no_cargo_config_may_sit_above_the_work_directory() {
        let root = std::env::temp_dir().join(format!("cargo-crates-cfg-{}", std::process::id()));
        let deep = root.join("a").join("b");
        std::fs::create_dir_all(&deep).unwrap();
        assert!(ancestor_config(&deep).is_none() || ancestor_config(&root).is_some());
        std::fs::create_dir_all(root.join(".cargo")).unwrap();
        std::fs::write(root.join(".cargo").join("config.toml"), "[build]\n").unwrap();
        assert_eq!(
            ancestor_config(&deep),
            Some(root.join(".cargo").join("config.toml"))
        );
        assert!(new_work(&deep, false).is_err());
        let _ = std::fs::remove_dir_all(&root);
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
        assert!(c(">= 0", "0.1.0"));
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
            "cvss_severities": {"cvss_v3": {"vector_string": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}, "cvss_v4": {"vector_string": "CVSS:4.0/AV:L/AC:L/AT:N/PR:L/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"}},
            "vulnerabilities": vulns.iter().map(|(n, r)| json!({
                "package": {"ecosystem": "rust", "name": n}, "vulnerable_version_range": r
            })).collect::<Vec<_>>(),
        })
    }
    fn scanned() -> BTreeSet<(String, String)> {
        [
            ("gix", "0.85.0"),
            ("tar", "0.4.46"),
            ("serde_json", "1.0.150"),
        ]
        .iter()
        .map(|(a, b)| ((*a).to_string(), (*b).to_string()))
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
        let g = ghsa_evaluate(&list, &scanned()).unwrap();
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
        // relevant: named a scanned package and not withdrawn (time is not scanned)
        assert_eq!(g.relevant, 3);
        // every id returned is remembered and counted, withdrawn and out of range included
        assert_eq!(g.returned.len(), 5);
        let want: BTreeMap<String, usize> =
            [("malware".to_string(), 1), ("reviewed".to_string(), 4)].into();
        assert_eq!(g.enumerated, want);
        assert!(g.cvss_v4["GHSA-aaaa"].starts_with("CVSS:4.0/AV:L"));
        assert!(g.cvss_v3["GHSA-aaaa"].starts_with("CVSS:3.1/AV:N"));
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
            adv("", "reviewed", false, &[("gix", Some("< 1.0.0"))]),
            json!({"ghsa_id": "GHSA-aaaa", "type": "reviewed", "withdrawn_at": null}),
        ] {
            assert!(
                ghsa_evaluate(std::slice::from_ref(&bad), &scanned()).is_err(),
                "{bad}"
            );
        }
        // an advisory for a package not scanned is read, not an error, whatever its range
        let other = adv("GHSA-aaaa", "reviewed", false, &[("left-pad", Some("~ 1"))]);
        assert!(ghsa_evaluate(std::slice::from_ref(&other), &scanned()).is_ok());
    }

    #[test]
    fn a_github_answer_needs_its_sentinel_and_no_fewer_advisories() {
        let one = adv(
            "GHSA-f3pg-qwvg-p99c",
            "reviewed",
            false,
            &[("hyper", Some("< 0.14.10"))],
        );
        assert!(has_sentinel(std::slice::from_ref(&one), SENTINEL_REVIEWED).is_ok());
        assert!(has_sentinel(&[], SENTINEL_REVIEWED).is_err());
        assert!(has_sentinel(std::slice::from_ref(&one), SENTINEL_MALWARE).is_err());
        let m = |r: usize, w: usize| -> BTreeMap<String, usize> {
            [("reviewed".to_string(), r), ("malware".to_string(), w)].into()
        };
        assert!(enumeration_complete(&m(1659, 33), &m(1659, 33)).is_ok());
        assert!(enumeration_complete(&m(1659, 33), &m(1700, 33)).is_ok());
        assert!(enumeration_complete(&m(1659, 33), &m(1600, 33)).is_err());
        assert!(
            enumeration_complete(&m(1659, 33), &[("reviewed".to_string(), 1659)].into()).is_err()
        );
        // pages: every one but the last is full
        let page = |n: usize| Value::Array(vec![json!({}); n]);
        assert_eq!(
            pages_flat(&json!([page(100), page(100), page(59)]))
                .unwrap()
                .len(),
            259
        );
        assert_eq!(pages_flat(&json!([page(33)])).unwrap().len(), 33);
        assert!(pages_flat(&json!([page(100), page(99), page(59)])).is_err());
        assert!(pages_flat(&json!([page(101)])).is_err());
        assert!(pages_flat(&json!({"message": "rate limited"})).is_err());
        // totals: REST must equal GraphQL before and after
        let two = adv(
            "GHSA-x",
            "reviewed",
            false,
            &[("a", Some("< 1.0.0")), ("b", Some("< 1.0.0"))],
        );
        assert_eq!(rust_entries(&[one, two]), 3);
        assert!(totals_agree("reviewed", 2589, 2589, 2589).is_ok());
        assert!(totals_agree("reviewed", 2589, 2489, 2589).is_err());
        assert!(totals_agree("reviewed", 2589, 2589, 2590).is_err());
    }

    fn audit_report(entries: Value, settings: Value, count: u64) -> Value {
        json!({"database": {"last-commit": "3231c6234257", "last-updated": "x"},
               "lockfile": {"dependency-count": count}, "settings": settings,
               "vulnerabilities": {"list": entries}, "warnings": {}})
    }
    fn defaults() -> Value {
        json!({"target_arch": [], "target_os": [], "severity": null, "ignore": [],
               "informational_warnings": ["unmaintained", "unsound", "notice"]})
    }

    #[test]
    fn a_filtered_or_partial_audit_report_is_refused() {
        assert!(read_audit(&audit_report(json!([]), defaults(), 3), 3).is_ok());
        assert!(
            read_audit(&audit_report(json!([]), defaults(), 2), 3).is_err(),
            "another lock"
        );
        for (k, v) in [
            ("ignore", json!(["RUSTSEC-2026-0650"])),
            ("informational_warnings", json!([])),
            ("severity", json!("high")),
            ("target_os", json!(["linux"])),
        ] {
            let mut st = defaults();
            st[k] = v;
            assert!(
                read_audit(&audit_report(json!([]), st, 3), 3).is_err(),
                "{k}"
            );
        }
        let mut extra = defaults();
        extra["ignore_packages"] = json!([]);
        assert!(
            read_audit(&audit_report(json!([]), extra, 3), 3).is_err(),
            "unknown key"
        );
        let mut no_db = audit_report(json!([]), defaults(), 3);
        no_db["database"] = Value::Null;
        assert!(read_audit(&no_db, 3).is_err());
        assert!(read_audit(&json!({"lockfile": {"dependency-count": 3}}), 3).is_err());
    }

    fn floors() -> crate::floors::Floors {
        crate::floors::load(
            &Path::new(env!("CARGO_MANIFEST_DIR")).join("../supply-chain/policy/floors.json"),
        )
        .unwrap()
    }

    #[test]
    fn floors_and_malware_are_judged_before_folding() {
        // the arrayref shape: GitHub's reviewed advisory floors on its vector; RustSec's twin has
        // no CVSS, lists the GHSA as an alias, and is in the `malicious` category
        let ghsa = ghsa_evaluate(
            &[
                adv("GHSA-aaaa", "reviewed", false, &[("gix", Some("< 1.0.0"))]),
                adv("GHSA-mmmm", "malware", false, &[("tar", Some(">= 0"))]),
            ],
            &scanned(),
        )
        .unwrap();
        let report = audit_report(
            json!([
                {"advisory": {"id": "RUSTSEC-2026-0260", "aliases": ["GHSA-aaaa"], "cvss": null, "categories": ["malicious"]}, "package": {"name": "gix", "version": "0.85.0"}},
                {"advisory": {"id": "RUSTSEC-2026-0261", "aliases": ["GHSA-mmmm"], "cvss": null}, "package": {"name": "tar", "version": "0.4.46"}}
            ]),
            defaults(),
            3,
        );
        let audit = read_audit(&report, 3).unwrap();
        let st = stops(&floors(), &audit, &ghsa);
        assert!(
            st.iter()
                .any(|s| s.starts_with("GHSA-aaaa gix") && s.contains("floor")),
            "{st:?}"
        );
        assert!(
            st.iter()
                .any(|s| s.starts_with("GHSA-mmmm tar") && s.contains("malware")),
            "{st:?}"
        );
        assert!(
            st.iter()
                .any(|s| s.starts_with("RUSTSEC-2026-0260 gix") && s.contains("malicious")),
            "{st:?}"
        );
        // folding then reports the reviewed one once, and never drops the malware one
        let (kept, folded) = fold(&ghsa, &audit.aliases);
        assert_eq!(folded, ["GHSA-aaaa = RUSTSEC-2026-0260"]);
        assert_eq!(
            kept.iter().map(|i| i.id.as_str()).collect::<Vec<_>>(),
            ["GHSA-mmmm"]
        );
    }

    #[test]
    fn folding_needs_the_same_package_and_version() {
        let ghsa = ghsa_evaluate(
            &[
                adv("GHSA-aaaa", "reviewed", false, &[("gix", Some("< 1.0.0"))]),
                adv(
                    "GHSA-bbbb",
                    "reviewed",
                    false,
                    &[("serde_json", Some("< 1.0.157"))],
                ),
            ],
            &scanned(),
        )
        .unwrap();
        let report = audit_report(
            json!([
                {"advisory": {"id": "RUSTSEC-2026-0650", "aliases": ["GHSA-bbbb"]}, "package": {"name": "serde_json", "version": "1.0.150"}},
                {"advisory": {"id": "RUSTSEC-2026-0001", "aliases": ["GHSA-aaaa"]}, "package": {"name": "gix", "version": "0.84.0"}}
            ]),
            defaults(),
            3,
        );
        let (kept, folded) = fold(&ghsa, &read_audit(&report, 3).unwrap().aliases);
        assert_eq!(folded, ["GHSA-bbbb = RUSTSEC-2026-0650"]);
        assert_eq!(
            kept.iter().map(|i| i.id.as_str()).collect::<Vec<_>>(),
            ["GHSA-aaaa"]
        );
        // a matching CVE folds too
        let report = audit_report(
            json!([{"advisory": {"id": "RUSTSEC-2026-0002", "aliases": ["CVE-2026-1"]}, "package": {"name": "gix", "version": "0.85.0"}}]),
            defaults(),
            3,
        );
        let (kept, _) = fold(&ghsa, &read_audit(&report, 3).unwrap().aliases);
        assert!(kept.iter().all(|i| i.id != "GHSA-aaaa"));
    }

    #[test]
    fn a_changed_kind_is_new_and_a_departure_must_be_explained() {
        let base: BTreeSet<Instance> = [
            inst("RUSTSEC-1", "a", "1.0.0", "unsound"),
            inst("GHSA-x", "b", "1.0.0", "vulnerability"),
        ]
        .into();
        let fresh: BTreeSet<Instance> = [inst("RUSTSEC-1", "a", "1.0.0", "vulnerability")].into();
        let (new, carried, gone) = classify(&base, &fresh);
        assert_eq!(new.len(), 1);
        assert!(carried.is_empty());
        assert_eq!(gone.len(), 2);
        let db = std::env::temp_dir().join(format!("cargo-crates-db-{}", std::process::id()));
        std::fs::create_dir_all(db.join("crates").join("a")).unwrap();
        let none: Vec<String> = Vec::new();
        let gr = |i: Instance, returned: &BTreeSet<String>, folded: &[String]| {
            gone_reason(&i, returned, folded, &db)
        };
        let ghsa_x = || inst("GHSA-x", "b", "1.0.0", "vulnerability");
        let rs1 = || inst("RUSTSEC-1", "a", "1.0.0", "unsound");
        let returned: BTreeSet<String> = BTreeSet::new();
        assert!(
            gr(ghsa_x(), &returned, &none).is_err(),
            "GitHub no longer returns it"
        );
        // now reported under a RustSec id: said so, not "withdrawn"
        let why = gr(ghsa_x(), &returned, &["GHSA-x = RUSTSEC-9".to_string()]).unwrap();
        assert!(why.contains("RUSTSEC-9"), "{why}");
        let returned: BTreeSet<String> = ["GHSA-x".to_string()].into();
        assert!(gr(ghsa_x(), &returned, &none).is_ok());
        assert!(gr(rs1(), &returned, &none).is_err(), "no advisory file");
        std::fs::write(db.join("crates").join("a").join("RUSTSEC-1.md"), "x").unwrap();
        assert!(gr(rs1(), &returned, &none).is_ok());
        assert!(gr(inst("yanked", "c", "1.0.0", "yanked"), &returned, &none).is_ok());
        let _ = std::fs::remove_dir_all(&db);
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
        let instances: BTreeSet<Instance> = [
            inst(
                "RUSTSEC-2026-0650",
                "serde_json",
                "1.0.150",
                "vulnerability",
            ),
            inst("yanked", "x", "1.0.0", "yanked"),
        ]
        .into();
        let h = json!({"schema": SCHEMA, "subject": {"name": "cargo"}});
        let text = render_record(&h, &instances, &BTreeMap::new());
        assert_eq!(parse_record(&text).unwrap().1, instances);
        assert!(text.contains("\"source\":\"crates.io index\""));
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
