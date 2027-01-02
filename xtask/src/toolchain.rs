//! `cargo xtask toolchain-advisories` -- the vuln axis for the TOOLCHAIN (#267).
//!
//! WHY THIS EXISTS. `cargo-audit` answers questions about a Cargo.lock, and std, rustc,
//! cargo and rustdoc appear in no lockfile. So the vuln axis has always been structurally
//! blind to the toolchain -- not clean, blind -- while toolchain vulnerabilities are real
//! and have been severe (CVE-2024-24576 "BatBadBut", CVSS 10.0 critical).
//!
//! WHY NOT THE RUSTSEC advisory-db WE ALREADY FETCH. It does ship a `rust/` tree
//! (`rust/std`, `rust/cargo`, `rust/rustdoc`), which looks like the obvious source and is
//! NOT usable as the primary one: measured 2026-08-24, its newest entry is dated
//! 2022-01-16 while the database itself was current that day, and CVE-2024-24576 is absent
//! from it entirely. A source that is stale in exactly the region we care about would
//! manufacture the most dangerous result available -- a confident "no advisories".
//!
//! SOURCES OF RECORD are therefore GitHub Security Advisories on `rust-lang/rust` (std,
//! rustc, rustdoc: CVE-2024-24576 / CVE-2024-43402 / CVE-2025-11233) and on `rust-lang/cargo`,
//! which publishes cargo's own and does not mirror them to rust-lang/rust (CVE-2026-5222 and
//! CVE-2026-5223, 2026-05-25, are on cargo's list only). Both are published by the Rust
//! Security Response WG, machine-readable, and carry per-package version ranges.
//!
//! ONE VERSION PER PACKAGE. std, rustc and rustdoc ranges are Rust release numbers and are
//! compared with the pinned rustc. cargo ranges use two numberings: the cargo crate's own
//! (`< 0.97.0`) and Rust release numbers (`>= 1.60.0, < 1.72`). Crate-numbered bounds are
//! compared with the cargo crate version in the channel manifest (`[pkg.cargo] version`), which
//! is read only after its digest matches tools/TOOLCHAIN.lock and its commit matches the
//! installed cargo; release-numbered bounds with that cargo's `-V`. A range mixing the two, any
//! other major, or a package name this file does not map is UNEVALUATED, never skipped.
//!
//! NOT COVERED HERE: advisories against the crates compiled into cargo (gix, tar, curl, ...).
//! They publish under those crates' names, on neither list above; `cargo-crates`
//! (cargo_crates.rs) checks them against the crate graph cargo is built from (#267).
//!
//! SEPARATION OF CONCERNS. The workflow performs the fetch and hands this command a file;
//! this command performs no network I/O. That keeps least privilege legible (the job needs
//! only a read-only token), keeps xtask dependency-free, and makes every decision here
//! unit-testable against fixtures rather than against a live API.
//!
//! FAIL-CLOSED THROUGHOUT. Every uncertainty resolves to "cannot say", never to "fine":
//! an unreadable or empty advisory set, an unparseable version range, or an unresolvable
//! toolchain version each fail the command. The failure mode being defended against is a
//! watcher that reports silence because it is broken, which is indistinguishable from
//! silence because there is nothing to report (#223).

use std::path::Path;
use std::process::Command;

use serde_json::Value;

/// A Rust version, with the pre-release flag kept because it changes ordering.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RustVer {
    pub major: u64,
    pub minor: u64,
    pub patch: u64,
    /// True for `-nightly` / `-beta`. A pre-release sorts BEFORE the release of the same
    /// number (1.99.0-nightly < 1.99.0), which is the conservative reading: a nightly does
    /// not yet contain a fix that shipped in its own release number.
    pub pre: bool,
}

impl RustVer {
    fn key(self) -> (u64, u64, u64, u8) {
        (self.major, self.minor, self.patch, u8::from(!self.pre))
    }
}

impl PartialOrd for RustVer {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for RustVer {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        self.key().cmp(&other.key())
    }
}

/// Parse `1.99.0`, `1.77.2`, `1.99.0-nightly`, or a bare `1.77` (treated as `1.77.0`).
pub fn parse_ver(s: &str) -> Option<RustVer> {
    let s = s.trim();
    let (core, pre) = match s.split_once('-') {
        Some((c, _)) => (c, true),
        None => (s, false),
    };
    let mut it = core.split('.');
    let major = it.next()?.parse().ok()?;
    let minor = it.next().unwrap_or("0").parse().ok()?;
    let patch = it.next().unwrap_or("0").parse().ok()?;
    if it.next().is_some() {
        return None;
    }
    Some(RustVer {
        major,
        minor,
        patch,
        pre,
    })
}

/// Does `v` fall inside a GitHub advisory `vulnerable_version_range`?
///
/// Supported shapes are the ones GitHub actually emits for this repository, e.g.
/// `< 1.77.2`, `>= 1.0.0, < 1.58.1`, `<= 1.2.3`, `= 1.2.3`. Anything else is an ERROR
/// rather than a false: a range we cannot read is a question we cannot answer, and the
/// caller must treat it as unevaluated instead of as safe.
pub fn range_contains(range: &str, v: RustVer) -> Result<bool, String> {
    let mut all = true;
    for (op, bound) in parse_range(range)? {
        let ok = match op {
            ">=" => v >= bound,
            "<=" => v <= bound,
            "<" => v < bound,
            ">" => v > bound,
            "=" => v == bound,
            _ => unreachable!(),
        };
        all &= ok;
    }
    Ok(all)
}

/// The clauses of a range, each an operator and its bound. Errors as `range_contains` does.
fn parse_range(range: &str) -> Result<Vec<(&'static str, RustVer)>, String> {
    let mut out = Vec::new();
    for clause in range.split(',') {
        let clause = clause.trim();
        if clause.is_empty() {
            continue;
        }
        let (op, rest) = if let Some(r) = clause.strip_prefix(">=") {
            (">=", r)
        } else if let Some(r) = clause.strip_prefix("<=") {
            ("<=", r)
        } else if let Some(r) = clause.strip_prefix('<') {
            ("<", r)
        } else if let Some(r) = clause.strip_prefix('>') {
            (">", r)
        } else if let Some(r) = clause.strip_prefix('=') {
            ("=", r)
        } else {
            return Err(format!("unrecognized range clause {clause:?}"));
        };
        let bound =
            parse_ver(rest).ok_or_else(|| format!("unparseable version in clause {clause:?}"))?;
        out.push((op, bound));
    }
    if out.is_empty() {
        return Err(format!("range {range:?} has no clauses"));
    }
    Ok(out)
}

/// The pinned toolchain's versions, one per numbering an advisory range can use.
#[derive(Debug, Clone, Copy)]
pub struct Versions {
    /// `rustc -V`: std, rustc and rustdoc ship at this release number.
    pub rustc: RustVer,
    /// The cargo crate version (`0.102.0-nightly`), from the digest-verified manifest.
    pub cargo_crate: RustVer,
    /// `cargo -V` (`1.101.0-nightly`): cargo at the Rust release number it ships in.
    pub cargo_release: RustVer,
}

/// The version a package's range is about. An error is an UNEVALUATED advisory: a package
/// this does not map, or a cargo range whose numbering cannot be told, is a question this
/// cannot answer, and answering "not affected" instead is the failure this file exists to stop.
pub fn version_for(pkg: &str, range: &str, v: &Versions) -> Result<RustVer, String> {
    match pkg.to_ascii_lowercase().as_str() {
        // "Rust" is how GHSA-phjm-8x66-qw4r (CVE-2019-16760) names the toolchain.
        "std" | "rustc" | "rustdoc" | "rust" => Ok(v.rustc),
        "cargo" => {
            let mut majors: Vec<u64> = parse_range(range)?.iter().map(|(_, b)| b.major).collect();
            majors.dedup();
            match majors.as_slice() {
                [0] => Ok(v.cargo_crate),
                [1] => Ok(v.cargo_release),
                _ => Err(format!(
                    "cargo range {range:?} is neither all crate-numbered (0.x) nor all \
                     release-numbered (1.x)"
                )),
            }
        }
        other => Err(format!(
            "package {other:?} has no version mapping in toolchain-advisories; map it before \
             trusting silence about it"
        )),
    }
}

/// One finding, already worded for the report.
#[derive(Debug, PartialEq, Eq)]
pub enum Finding {
    Affected(String),
    Unevaluated(String),
}

/// Evaluate every package entry of every advisory against the pinned versions.
pub fn evaluate(list: &[Value], v: &Versions) -> Vec<Finding> {
    let mut out = Vec::new();
    for adv in list {
        let ghsa = adv.get("ghsa_id").and_then(Value::as_str).unwrap_or("?");
        let cve = adv.get("cve_id").and_then(Value::as_str).unwrap_or("-");
        let sev = adv.get("severity").and_then(Value::as_str).unwrap_or("?");
        let vulns = adv
            .get("vulnerabilities")
            .and_then(Value::as_array)
            .map(Vec::as_slice)
            .unwrap_or_default();
        // An advisory that names no package cannot be placed, so it is not a pass.
        if vulns.is_empty() {
            out.push(Finding::Unevaluated(format!(
                "{ghsa} ({cve}): advisory lists no affected package"
            )));
            continue;
        }
        for vuln in vulns {
            let pkg = vuln
                .get("package")
                .and_then(|p| p.get("name"))
                .and_then(Value::as_str)
                .unwrap_or("?");
            let range = vuln
                .get("vulnerable_version_range")
                .and_then(Value::as_str)
                .unwrap_or("");
            if range.is_empty() {
                out.push(Finding::Unevaluated(format!(
                    "{ghsa} ({cve}) {pkg}: advisory carries no version range"
                )));
                continue;
            }
            let ver = match version_for(pkg, range, v) {
                Ok(ver) => ver,
                Err(why) => {
                    out.push(Finding::Unevaluated(format!("{ghsa} ({cve}) {pkg}: {why}")));
                    continue;
                }
            };
            match range_contains(range, ver) {
                Ok(true) => {
                    let patched = vuln
                        .get("patched_versions")
                        .and_then(Value::as_str)
                        .unwrap_or("?");
                    out.push(Finding::Affected(format!(
                        "{ghsa} ({cve}) severity={sev} {pkg} range={range:?} patched={patched}"
                    )));
                }
                Ok(false) => {}
                Err(why) => out.push(Finding::Unevaluated(format!("{ghsa} ({cve}) {pkg}: {why}"))),
            }
        }
    }
    out
}

/// `version` of one `[pkg.<name>]` table in a rustup channel manifest. Line-oriented, like
/// install-toolchain's awk: table headers and `key = "value"` lines are all this reads, and the
/// table's own keys precede its `[pkg.<name>.target.*]` subtables.
pub fn manifest_pkg_version(text: &str, pkg: &str) -> Result<String, String> {
    let header = format!("[pkg.{pkg}]");
    let mut inside = false;
    for line in text.lines() {
        let line = line.trim();
        if line.starts_with('[') {
            if inside {
                break;
            }
            inside = line == header;
            continue;
        }
        if inside
            && let Some((k, val)) = line.split_once('=')
            && k.trim() == "version"
        {
            return Ok(val.trim().trim_matches('"').to_string());
        }
    }
    Err(format!("channel manifest has no {header} version"))
}

/// Split a manifest cargo version, `0.102.0-nightly (29c5daa1a 2026-10-07)`, into the crate
/// version and cargo's own short commit. (The table's `git_commit_hash` is rust-lang/rust's
/// commit, not cargo's.)
pub fn split_cargo_version(s: &str) -> Result<(RustVer, String), String> {
    let (ver, rest) = s
        .split_once(" (")
        .ok_or_else(|| format!("unexpected manifest cargo version {s:?}"))?;
    let ver = parse_ver(ver).ok_or_else(|| format!("cannot parse cargo crate version {ver:?}"))?;
    let commit = rest.split_whitespace().next().unwrap_or("");
    if commit.len() < 7 || !commit.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(format!("manifest cargo version {s:?} carries no commit"));
    }
    Ok((ver, commit.to_string()))
}

/// The installed cargo's release version and full commit, from `cargo -Vv`:
/// `cargo 1.101.0-nightly (29c5daa1a 2026-10-07)` ... `commit-hash: 29c5daa1afc2...`.
pub fn parse_cargo_vv(text: &str) -> Result<(RustVer, String), String> {
    let token = text
        .split_whitespace()
        .nth(1)
        .ok_or_else(|| format!("unexpected cargo -Vv output: {text:?}"))?;
    let ver = parse_ver(token).ok_or_else(|| format!("cannot parse cargo version {token:?}"))?;
    let commit = text
        .lines()
        .find_map(|l| l.trim().strip_prefix("commit-hash:"))
        .map(str::trim)
        .filter(|c| c.len() == 40 && c.bytes().all(|b| b.is_ascii_hexdigit()))
        .ok_or_else(|| format!("cargo -Vv reports no commit-hash: {text:?}"))?;
    Ok((ver, commit.to_string()))
}

/// The value of one `key value` line of tools/TOOLCHAIN.lock.
pub(crate) fn lock_field(lock: &str, key: &str) -> Option<String> {
    lock.lines()
        .filter(|l| !l.trim_start().starts_with('#'))
        .find_map(|l| {
            let mut it = l.split_whitespace();
            (it.next() == Some(key)).then(|| it.next().map(str::to_string))?
        })
}

/// Run `<tool> <args>` from the PINNED channel and return its stdout.
///
/// Deliberately the PINNED channel rather than an ambient `rustc`: the question is what
/// the build actually uses, and an ambient toolchain can differ from the committed pin.
pub(crate) fn pinned_output(channel: &str, tool: &str, args: &[&str]) -> Result<String, String> {
    let out = Command::new("rustup")
        .args(["run", channel, tool])
        .args(args)
        .output()
        .map_err(|e| format!("cannot run rustup for channel {channel}: {e}"))?;
    if !out.status.success() {
        return Err(format!(
            "rustup run {channel} {tool} {} failed: {}",
            args.join(" "),
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    Ok(String::from_utf8_lossy(&out.stdout).to_string())
}

/// Resolve the pinned channel's rustc to a concrete version.
fn resolve_version(channel: &str) -> Result<RustVer, String> {
    let text = pinned_output(channel, "rustc", &["--version"])?;
    // "rustc 1.99.0-nightly (6f72b5dd5 2026-07-22)"
    let token = text
        .split_whitespace()
        .nth(1)
        .ok_or_else(|| format!("unexpected rustc --version output: {text:?}"))?;
    parse_ver(token).ok_or_else(|| format!("cannot parse rustc version {token:?}"))
}

/// The pinned cargo: its crate version, release version and full commit.
pub(crate) struct PinnedCargo {
    pub crate_ver: RustVer,
    pub release: RustVer,
    pub commit: String,
}

/// The pinned cargo's two version numbers. The crate version is read from the channel
/// manifest only after the manifest's sha256 matches tools/TOOLCHAIN.lock (the reviewed
/// commitment install-toolchain checked before installing) and the commit it names for cargo
/// is the installed cargo's, so the number belongs to the binary that runs.
fn resolve_cargo(
    channel: &str,
    manifest: &Path,
    lock: &Path,
) -> Result<(RustVer, RustVer), String> {
    pinned_cargo(channel, manifest, lock).map(|c| (c.crate_ver, c.release))
}

/// `resolve_cargo`, with the installed cargo's full commit (`cargo -Vv`).
pub(crate) fn pinned_cargo(
    channel: &str,
    manifest: &Path,
    lock: &Path,
) -> Result<PinnedCargo, String> {
    let lock_text = std::fs::read_to_string(lock)
        .map_err(|e| format!("cannot read {}: {e}", lock.display()))?;
    let want_channel = lock_field(&lock_text, "channel")
        .ok_or_else(|| format!("{} has no channel", lock.display()))?;
    if want_channel != channel {
        return Err(format!(
            "{} pins {want_channel}, but the channel under evaluation is {channel}",
            lock.display()
        ));
    }
    let want = lock_field(&lock_text, "sha256")
        .ok_or_else(|| format!("{} has no sha256", lock.display()))?;
    let bytes =
        std::fs::read(manifest).map_err(|e| format!("cannot read {}: {e}", manifest.display()))?;
    let got = crate::sha256::sha256_hex(&bytes);
    if got != want {
        return Err(format!(
            "channel manifest {} has sha256 {got}, TOOLCHAIN.lock commits {want}",
            manifest.display()
        ));
    }
    let text = String::from_utf8(bytes).map_err(|_| "channel manifest is not UTF-8".to_string())?;
    let (crate_ver, short) = split_cargo_version(&manifest_pkg_version(&text, "cargo")?)?;
    let (release, commit) = parse_cargo_vv(&pinned_output(channel, "cargo", &["-Vv"])?)?;
    if !commit.starts_with(&short) {
        return Err(format!(
            "installed cargo is commit {commit}, the pinned manifest names {short}"
        ));
    }
    Ok(PinnedCargo {
        crate_ver,
        release,
        commit,
    })
}

/// A GitHub advisory list from `path`, refusing anything but a non-empty array.
fn load_list(path: &str, repo: &str) -> Result<Vec<Value>, String> {
    let text = std::fs::read_to_string(path).map_err(|e| format!("cannot read {path}: {e}"))?;
    let doc: Value =
        serde_json::from_str(&text).map_err(|e| format!("{path} is not valid JSON: {e}"))?;
    let Value::Array(list) = doc else {
        return Err(format!("{path}: expected a JSON array of advisories"));
    };
    // An EMPTY advisory set is not evidence of safety. Both repositories have published
    // advisories, so zero means the fetch failed, was rate-limited, or the API shape
    // changed -- all of which must read as "cannot say", never as "clean" (#223).
    if list.is_empty() {
        return Err(format!(
            "{repo} advisory set is EMPTY. This is treated as a FETCH FAILURE, not as an \
             all-clear: {repo} has known published advisories."
        ));
    }
    Ok(list)
}

fn channel_from_toolchain_file(path: &Path) -> Option<String> {
    let t = std::fs::read_to_string(path).ok()?;
    for line in t.lines() {
        let line = line.trim();
        if let Some(rest) = line.strip_prefix("channel") {
            let rest = rest.trim_start_matches([' ', '=']).trim();
            return Some(rest.trim_matches('"').to_string());
        }
    }
    None
}

pub fn run(args: &[String]) -> i32 {
    let mut rust_list = String::new();
    let mut cargo_list = String::new();
    let mut manifest = String::new();
    let mut lock = String::from("tools/TOOLCHAIN.lock");
    let mut channel: Option<String> = None;
    let mut toolchain_file = String::from("app/rust-toolchain.toml");
    let mut it = args.iter().skip(1);
    while let Some(a) = it.next() {
        match a.as_str() {
            "--advisories" => rust_list = it.next().cloned().unwrap_or_default(),
            "--cargo-advisories" => cargo_list = it.next().cloned().unwrap_or_default(),
            "--manifest" => manifest = it.next().cloned().unwrap_or_default(),
            "--toolchain-lock" => lock = it.next().cloned().unwrap_or(lock),
            "--channel" => channel = it.next().cloned(),
            "--toolchain-file" => toolchain_file = it.next().cloned().unwrap_or(toolchain_file),
            other => {
                eprintln!("toolchain-advisories: unknown argument {other}");
                return 2;
            }
        }
    }
    // All three inputs are required: a run without cargo's list or the manifest would report
    // cargo clean by never looking at it.
    if rust_list.is_empty() || cargo_list.is_empty() || manifest.is_empty() {
        eprintln!(
            "usage: xtask toolchain-advisories --advisories <rust-lang/rust.json> \
             --cargo-advisories <rust-lang/cargo.json> --manifest <channel-manifest.toml> \
             [--toolchain-lock <path>] [--channel <ch>] [--toolchain-file <path>]"
        );
        return 2;
    }

    let channel = match channel.or_else(|| channel_from_toolchain_file(Path::new(&toolchain_file)))
    {
        Some(c) => c,
        None => {
            eprintln!("toolchain-advisories: no channel given and none found in {toolchain_file}");
            return 1;
        }
    };
    let resolved = resolve_version(&channel).and_then(|rustc| {
        let (cargo_crate, cargo_release) =
            resolve_cargo(&channel, Path::new(&manifest), Path::new(&lock))?;
        Ok(Versions {
            rustc,
            cargo_crate,
            cargo_release,
        })
    });
    let lists = load_list(&rust_list, "rust-lang/rust")
        .and_then(|r| Ok((r, load_list(&cargo_list, "rust-lang/cargo")?)));
    let (vers, (rust, cargo)) = match resolved.and_then(|v| Ok((v, lists?))) {
        Ok(x) => x,
        Err(e) => {
            eprintln!("toolchain-advisories: {e}");
            return 1;
        }
    };

    let show = |v: RustVer| {
        format!(
            "{}.{}.{}{}",
            v.major,
            v.minor,
            v.patch,
            if v.pre { "-pre" } else { "" }
        )
    };
    println!(
        "# toolchain advisories (#267) -- channel {channel}: rustc {}, cargo {} (crate {}, per the digest-verified manifest)",
        show(vers.rustc),
        show(vers.cargo_release),
        show(vers.cargo_crate)
    );
    println!(
        "# sources: GitHub Security Advisories, rust-lang/rust ({} entries), rust-lang/cargo ({} entries)",
        rust.len(),
        cargo.len()
    );

    let findings: Vec<Finding> = evaluate(&rust, &vers)
        .into_iter()
        .chain(evaluate(&cargo, &vers))
        .collect();
    let (mut affected, mut unevaluated) = (0, 0);
    for f in &findings {
        match f {
            Finding::Affected(s) => {
                println!("  AFFECTED {s}");
                affected += 1;
            }
            Finding::Unevaluated(s) => {
                println!("  UNEVALUATED {s}");
                unevaluated += 1;
            }
        }
    }
    if affected > 0 || unevaluated > 0 {
        eprintln!(
            "toolchain-advisories: {affected} affected, {unevaluated} unevaluated -- \
             an unevaluated advisory is NOT a pass"
        );
        return 1;
    }
    println!("# no advisory applies to this toolchain, and every advisory was evaluable");
    0
}

#[cfg(test)]
mod tests {
    use super::*;

    fn v(s: &str) -> RustVer {
        parse_ver(s).unwrap()
    }

    #[test]
    fn nightly_sorts_before_its_own_release() {
        // Conservative and load-bearing: a fix that shipped in 1.99.0 is NOT present in
        // 1.99.0-nightly, so a `< 1.99.0` advisory must still apply to that nightly.
        assert!(v("1.99.0-nightly") < v("1.99.0"));
        assert!(range_contains("< 1.99.0", v("1.99.0-nightly")).unwrap());
        assert!(!range_contains("< 1.99.0", v("1.99.0")).unwrap());
    }

    #[test]
    fn batbadbut_does_not_apply_to_a_modern_toolchain() {
        // CVE-2024-24576, the real shape from the API.
        assert!(!range_contains("< 1.77.2", v("1.99.0-nightly")).unwrap());
        assert!(range_contains("< 1.77.2", v("1.70.0")).unwrap());
    }

    #[test]
    fn compound_ranges_are_intersected() {
        assert!(range_contains(">= 1.0.0, < 1.58.1", v("1.50.0")).unwrap());
        assert!(!range_contains(">= 1.0.0, < 1.58.1", v("1.60.0")).unwrap());
        assert!(!range_contains(">= 1.0.0, < 1.58.1", v("0.9.0")).unwrap());
    }

    #[test]
    fn unreadable_range_is_an_error_not_a_false() {
        // The whole point: a range we cannot parse is a question we cannot answer. If this
        // returned Ok(false) the watcher would silently under-report.
        assert!(range_contains("~1.2.3", v("1.2.0")).is_err());
        assert!(range_contains("< not-a-version", v("1.2.0")).is_err());
    }

    #[test]
    fn version_parsing_handles_the_shapes_github_emits() {
        assert_eq!(v("1.77.2").patch, 2);
        assert_eq!(v("1.77").patch, 0);
        assert!(v("1.99.0-nightly").pre);
        assert!(!v("1.99.0").pre);
        assert!(parse_ver("1.2.3.4").is_none());
        assert!(parse_ver("").is_none());
    }

    fn pinned() -> Versions {
        Versions {
            rustc: v("1.101.0-nightly"),
            cargo_crate: v("0.102.0-nightly"),
            cargo_release: v("1.101.0-nightly"),
        }
    }

    fn adv(ghsa: &str, pkg: &str, range: &str) -> Value {
        serde_json::json!({
            "ghsa_id": ghsa, "cve_id": "CVE-0000-0000", "severity": "medium",
            "vulnerabilities": [{"package": {"name": pkg}, "vulnerable_version_range": range,
                                 "patched_versions": "?"}]
        })
    }

    #[test]
    fn cargo_crate_numbered_ranges_use_the_crate_version() {
        // CVE-2026-5222/5223, the real shape from rust-lang/cargo: `cargo < 0.97.0`.
        let list = [adv("GHSA-p688-r7jv-fm6f", "cargo", "< 0.97.0")];
        assert!(evaluate(&list, &pinned()).is_empty());
        let old = Versions {
            cargo_crate: v("0.96.0"),
            ..pinned()
        };
        assert!(matches!(evaluate(&list, &old)[..], [Finding::Affected(_)]));
        // A nightly of the fixing version does not yet carry the fix.
        let pre = Versions {
            cargo_crate: v("0.97.0-nightly"),
            ..pinned()
        };
        assert!(matches!(evaluate(&list, &pre)[..], [Finding::Affected(_)]));
    }

    #[test]
    fn cargo_release_numbered_ranges_use_the_release_version() {
        // CVE-2023-40030: `cargo >= 1.60.0, < 1.72`. Compared with the crate version (0.x)
        // this would read "not affected" for every cargo ever shipped.
        let list = [adv("GHSA-wrrj-h57r-vx9p", "cargo", ">= 1.60.0, < 1.72")];
        assert!(evaluate(&list, &pinned()).is_empty());
        let old = Versions {
            cargo_release: v("1.70.0"),
            ..pinned()
        };
        assert!(matches!(evaluate(&list, &old)[..], [Finding::Affected(_)]));
    }

    #[test]
    fn a_cargo_range_mixing_numberings_is_unevaluated() {
        let list = [adv("GHSA-x", "cargo", ">= 0.60.0, < 1.72")];
        assert!(matches!(
            evaluate(&list, &pinned())[..],
            [Finding::Unevaluated(_)]
        ));
        assert!(version_for("cargo", "< 2.0.0", &pinned()).is_err());
    }

    #[test]
    fn std_rustc_rustdoc_and_rust_use_rustc() {
        for pkg in ["std", "rustc", "rustdoc", "Rust"] {
            assert_eq!(
                version_for(pkg, "< 1.0.0", &pinned()).unwrap(),
                v("1.101.0-nightly")
            );
        }
        let list = [adv("GHSA-y", "std", "< 1.77.2")];
        assert!(evaluate(&list, &pinned()).is_empty());
    }

    #[test]
    fn an_unmapped_package_is_unevaluated_not_skipped() {
        // Previously every range was compared with rustc, whatever package it named.
        let list = [adv("GHSA-z", "clippy", "< 0.1.200")];
        assert!(matches!(
            evaluate(&list, &pinned())[..],
            [Finding::Unevaluated(_)]
        ));
    }

    #[test]
    fn an_advisory_naming_no_package_is_unevaluated() {
        for a in [
            serde_json::json!({"ghsa_id": "GHSA-n", "vulnerabilities": []}),
            serde_json::json!({"ghsa_id": "GHSA-n"}),
        ] {
            assert!(matches!(
                evaluate(&[a], &pinned())[..],
                [Finding::Unevaluated(_)]
            ));
        }
    }

    #[test]
    fn manifest_cargo_version_is_read_from_its_own_table() {
        let m = "[pkg.cargo-x]\nversion = \"9.9.9 (aaaaaaaaa 2026-01-01)\"\n\
                 [pkg.cargo]\nversion = \"0.102.0-nightly (29c5daa1a 2026-10-07)\"\n\
                 git_commit_hash = \"a30aa9064df6a504b6a323c6884a2f4cfbfff666\"\n\n\
                 [pkg.cargo.target.x86_64-pc-windows-msvc]\nversion = \"1.2.3\"\n";
        let got = manifest_pkg_version(m, "cargo").unwrap();
        assert_eq!(got, "0.102.0-nightly (29c5daa1a 2026-10-07)");
        let (crate_ver, short) = split_cargo_version(&got).unwrap();
        assert_eq!(crate_ver, v("0.102.0-nightly"));
        assert_eq!(short, "29c5daa1a");
        assert!(manifest_pkg_version("[pkg.rustc]\nversion = \"1\"\n", "cargo").is_err());
        assert!(split_cargo_version("0.102.0").is_err());
        assert!(split_cargo_version("0.102.0 (not-hex 2026-10-07)").is_err());
    }

    #[test]
    fn cargo_vv_gives_the_release_and_full_commit() {
        let out = "cargo 1.101.0-nightly (29c5daa1a 2026-10-07)\nrelease: 1.101.0-nightly\n\
                   commit-hash: 29c5daa1afc262323364e039bb70c83372cc702c\n\
                   commit-date: 2026-10-07\n";
        let (rel, commit) = parse_cargo_vv(out).unwrap();
        assert_eq!(rel, v("1.101.0-nightly"));
        assert!(commit.starts_with("29c5daa1a"));
        assert!(parse_cargo_vv("cargo 1.101.0-nightly\n").is_err());
    }

    #[test]
    fn lock_fields_skip_comments() {
        let lock = include_str!("../../tools/TOOLCHAIN.lock");
        assert!(lock_field(lock, "channel").is_some());
        let sha = lock_field(lock, "sha256").unwrap();
        assert!(sha.len() == 64 && sha.bytes().all(|b| b.is_ascii_hexdigit()));
        assert_eq!(
            lock_field("# channel nope\nchannel  real\n", "channel").unwrap(),
            "real"
        );
    }
}
