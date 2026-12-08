//! Yanked versions, read from the crates.io index directly rather than from cargo-audit.
//!
//! WHY. cargo-audit's yanked report cannot be read as complete the way the monitor runs it:
//!   * with `--no-fetch` (every scan after the first, so one run reads one advisory-DB state) it
//!     reads only index entries already cached locally -- rustsec `cached_index.rs`: "If this is
//!     a sparse index, it only allows reading of index entries that are already cached locally".
//!     An uncached crate is printed to stderr and left out of the JSON;
//!   * in JSON mode cargo-audit is quiet (`is_quiet()`), so when the index cannot be opened or
//!     updated at all it skips the yanked check without a word.
//!
//! Measured 2026-12-07: pin-project-lite 0.2.17 (yanked) in four tools' locks, absent from that
//! week's monitor run while freeze-propose's fetching scan listed it.
//!
//! This reads each crates.io package's index file (`index.crates.io`, the sparse protocol) once
//! per run. A fetch or parse failure, or an exact version the index does not list, is an error:
//! the caller reports UNEVALUATED, never "not yanked".

use std::collections::{BTreeSet, HashMap};
use std::process::Command;

use crate::freeze::{CRATES_IO_SOURCE, lock_records};
use crate::gate::Instance;

/// The sparse-index path of a crate (cargo's layout: 1/, 2/, 3/<c>/, then <ab>/<cd>/).
pub fn index_path(name: &str) -> String {
    let n = name.to_ascii_lowercase();
    match n.len() {
        1 => format!("1/{n}"),
        2 => format!("2/{n}"),
        3 => format!("3/{}/{n}", &n[..1]),
        _ => format!("{}/{}/{n}", &n[..2], &n[2..4]),
    }
}

/// `(version, yanked)` for every line of a crate's index file.
pub fn parse_index(text: &str) -> Result<Vec<(String, bool)>, String> {
    let mut out = Vec::new();
    let mut seen = std::collections::HashSet::new();
    for (i, line) in text
        .lines()
        .enumerate()
        .filter(|(_, l)| !l.trim().is_empty())
    {
        let v: serde_json::Value =
            serde_json::from_str(line).map_err(|e| format!("index line {}: {e}", i + 1))?;
        let vers = v.get("vers").and_then(|x| x.as_str());
        let yanked = v.get("yanked").and_then(|x| x.as_bool());
        match (vers, yanked) {
            // A version listed twice is not an index file this parser can trust.
            (Some(vers), Some(_)) if !seen.insert(vers.to_string()) => {
                return Err(format!("index line {}: version {vers} listed twice", i + 1));
            }
            (Some(vers), Some(y)) => out.push((vers.to_string(), y)),
            _ => return Err(format!("index line {}: no vers/yanked", i + 1)),
        }
    }
    if out.is_empty() {
        return Err("empty index file".into());
    }
    Ok(out)
}

/// Is this exact version yanked? A version the index does not list is an error, not a "no".
pub fn yanked_in(versions: &[(String, bool)], version: &str) -> Result<bool, String> {
    versions
        .iter()
        .find(|(v, _)| v == version)
        .map(|(_, y)| *y)
        .ok_or_else(|| format!("version {version} is not in the index"))
}

/// One run's view of the index: each crate's file is fetched once, whichever lock asks first.
#[derive(Default)]
pub struct Index {
    cache: HashMap<String, Result<Vec<(String, bool)>, String>>,
}

impl Index {
    fn versions(&mut self, name: &str) -> &Result<Vec<(String, bool)>, String> {
        self.cache
            .entry(name.to_string())
            .or_insert_with(|| fetch(name))
    }

    /// Every crates.io package of a Cargo.lock whose exact version is yanked, as the same
    /// `yanked` instances cargo-audit reports. Any lookup that fails is returned as an error.
    pub fn yanked_instances(&mut self, lock_text: &str) -> Result<BTreeSet<Instance>, Vec<String>> {
        let mut out = BTreeSet::new();
        let mut errors = Vec::new();
        for r in lock_records(lock_text) {
            if r.source.as_deref() != Some(CRATES_IO_SOURCE) {
                continue;
            }
            match self.versions(&r.name) {
                Err(e) => errors.push(format!("{} {}: {e}", r.name, r.version)),
                Ok(vs) => match yanked_in(vs, &r.version) {
                    Ok(true) => {
                        out.insert(Instance {
                            id: "yanked".into(),
                            package: r.name.clone(),
                            version: r.version.clone(),
                            kind: "yanked".into(),
                        });
                    }
                    Ok(false) => {}
                    Err(e) => errors.push(format!("{}: {e}", r.name)),
                },
            }
        }
        if errors.is_empty() {
            Ok(out)
        } else {
            Err(errors)
        }
    }

    #[cfg(test)]
    fn seed(&mut self, name: &str, versions: Result<Vec<(String, bool)>, String>) {
        self.cache.insert(name.to_string(), versions);
    }
}

fn fetch(name: &str) -> Result<Vec<(String, bool)>, String> {
    let url = format!("https://index.crates.io/{}", index_path(name));
    // A run makes ~1,300 of these requests, so one dropped connection must not make a tool
    // UNEVALUATED. Each retry is a FRESH curl process whose output alone is kept: curl's own
    // --retry-all-errors resets an output file but not a pipe, so a partial first attempt would
    // be captured ahead of the full retry. A crate the index truly lacks still fails, after the
    // retries; a successful response that does not parse fails at once.
    let mut last = String::new();
    for attempt in 0..4 {
        if attempt > 0 {
            std::thread::sleep(std::time::Duration::from_secs(1));
        }
        // -q first: no .curlrc. https only, no redirects.
        let out = Command::new("curl")
            .args([
                "-q",
                "-sSf",
                "--proto",
                "=https",
                "-H",
                "User-Agent: hp-thermal-monitor",
                &url,
            ])
            .output()
            .map_err(|e| format!("curl: {e}"))?;
        if out.status.success() {
            return parse_index(&String::from_utf8_lossy(&out.stdout));
        }
        last = format!(
            "index request failed ({}): {}",
            out.status,
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    Err(format!("{last} (4 attempts)"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn index_paths_follow_cargos_layout() {
        assert_eq!(index_path("a"), "1/a");
        assert_eq!(index_path("cc"), "2/cc");
        assert_eq!(index_path("url"), "3/u/url");
        assert_eq!(index_path("serde_json"), "se/rd/serde_json");
        assert_eq!(index_path("Inflector"), "in/fl/inflector");
    }

    #[test]
    fn an_exact_version_is_looked_up_and_a_missing_one_refuses() {
        let text = "{\"name\":\"p\",\"vers\":\"0.2.17\",\"yanked\":true}\n\
                    {\"name\":\"p\",\"vers\":\"0.2.19\",\"yanked\":false}\n";
        let vs = parse_index(text).unwrap();
        assert_eq!(yanked_in(&vs, "0.2.17"), Ok(true));
        assert_eq!(yanked_in(&vs, "0.2.19"), Ok(false));
        assert!(
            yanked_in(&vs, "0.2.18").is_err(),
            "absent is not 'not yanked'"
        );
        assert!(parse_index("").is_err());
        assert!(
            parse_index("{\"vers\":\"1.0.0\"}").is_err(),
            "no yanked flag"
        );
        assert!(parse_index("not json").is_err());
        let twice = "{\"vers\":\"0.2.17\",\"yanked\":false}
{\"vers\":\"0.2.17\",\"yanked\":true}
";
        assert!(
            parse_index(twice).is_err(),
            "a duplicated version entry refuses"
        );
    }

    #[test]
    fn only_crates_io_entries_are_judged_and_every_failure_surfaces() {
        let reg = CRATES_IO_SOURCE;
        let lock = format!(
            "[[package]]\nname = \"pin-project-lite\"\nversion = \"0.2.17\"\nsource = \"{reg}\"\n\n\
             [[package]]\nname = \"url\"\nversion = \"2.5.9\"\nsource = \"{reg}\"\n\n\
             [[package]]\nname = \"side\"\nversion = \"0.1.0\"\nsource = \"git+https://example.invalid/side#abc\"\n\n\
             [[package]]\nname = \"tool\"\nversion = \"0.1.0\"\n"
        );
        let mut ix = Index::default();
        ix.seed("pin-project-lite", Ok(vec![("0.2.17".into(), true)]));
        ix.seed("url", Ok(vec![("2.5.9".into(), false)]));
        let got = ix.yanked_instances(&lock).unwrap();
        assert_eq!(
            got.iter()
                .map(|i| (
                    i.id.as_str(),
                    i.package.as_str(),
                    i.version.as_str(),
                    i.kind.as_str()
                ))
                .collect::<Vec<_>>(),
            [("yanked", "pin-project-lite", "0.2.17", "yanked")]
        );
        let mut ix = Index::default();
        ix.seed("pin-project-lite", Err("index request failed".into()));
        ix.seed("url", Ok(vec![("2.5.8".into(), false)]));
        let errs = ix.yanked_instances(&lock).unwrap_err();
        assert_eq!(errs.len(), 2, "{errs:?}");
    }
}
