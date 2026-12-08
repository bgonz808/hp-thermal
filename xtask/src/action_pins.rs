//! `cargo xtask action-pins` -- every action repository resolves to ONE commit SHA repo-wide (#358).
//!
//! Three workflows added in 2026-08 pinned `actions/upload-artifact` to v4.6.2 while the rest of
//! the repository had been on v7.0.1 for a month; nothing noticed until Dependabot did (#351). A
//! split pin is two reviews of one dependency that can disagree silently, so it is refused here.
//!
//! THE RULE. Every `uses: <owner>/<repo>[/<path>]@<ref>` in `.github/workflows/` and
//! `.github/actions/` must name a 40-hex commit, and each `<owner>/<repo>` must resolve to exactly
//! one SHA across all of them. The key is the REPOSITORY, so a monorepo's sub-actions
//! (`github/codeql-action/init`, `/analyze`, `/upload-sarif`) share one SHA. Local actions
//! (`./...`) and `docker://` images are out of scope.
//!
//! ALLOWANCES. A legitimate split (a staged rollout, one consumer blocked on a runner or runtime
//! requirement) is declared in `SPLITS` with an issue and an expiry date. An undeclared split
//! fails; so does an expired allowance, and so does an allowance whose split has gone: an
//! allowance must keep earning its place, as in `allowances.rs`.
//!
//! PARSE. Line-based: a `uses:` key at the start of a line (optionally a `- ` list item). A
//! `uses:` inside a `run:` script or a comment is not at that position and is not read.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

/// A declared, reviewed split: `repo` may resolve to exactly the SHAs in `shas` until `expires`
/// (YYYY-MM-DD, inclusive).
struct Split {
    repo: &'static str,
    shas: &'static [&'static str],
    issue: &'static str,
    expires: &'static str,
    why: &'static str,
}

/// None today: every action repository resolves to one SHA.
const SPLITS: &[Split] = &[];

/// One `uses:` reference.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Use {
    /// `owner/repo`, lowercased (GitHub resolves both case-insensitively).
    pub repo: String,
    pub reference: String,
    /// `file:line`, for the report.
    pub at: String,
}

/// The `uses:` references of one YAML file. Local actions and docker images are skipped.
pub fn parse_uses(file: &str, text: &str) -> Vec<Use> {
    let mut out = Vec::new();
    for (i, line) in text.lines().enumerate() {
        let l = line.trim_start();
        let l = l.strip_prefix("- ").map(str::trim_start).unwrap_or(l);
        let Some(rest) = l.strip_prefix("uses:") else {
            continue;
        };
        let value = rest.split(" #").next().unwrap_or("").trim();
        let value = value.trim_matches(|c| c == '"' || c == '\'');
        if value.is_empty() || value.starts_with("./") || value.starts_with("docker://") {
            continue;
        }
        let (path, reference) = value.split_once('@').unwrap_or((value, ""));
        let mut seg = path.split('/');
        let repo = match (seg.next(), seg.next()) {
            (Some(o), Some(r)) if !o.is_empty() && !r.is_empty() => format!("{o}/{r}"),
            _ => path.to_string(),
        };
        out.push(Use {
            repo: repo.to_ascii_lowercase(),
            reference: reference.to_string(),
            at: format!("{file}:{}", i + 1),
        });
    }
    out
}

fn is_sha(r: &str) -> bool {
    r.len() == 40
        && r.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// `repo -> sha -> [file:line]`.
pub type Pins = BTreeMap<String, BTreeMap<String, Vec<String>>>;

/// Group the references by repository and SHA; a reference that is not a 40-hex SHA is a finding.
pub fn group(uses: &[Use]) -> (Pins, Vec<String>) {
    let mut pins: Pins = BTreeMap::new();
    let mut findings = Vec::new();
    for u in uses {
        if !is_sha(&u.reference) {
            findings.push(format!(
                "{}: {}@{} is not pinned to a 40-hex commit SHA",
                u.at, u.repo, u.reference
            ));
            continue;
        }
        pins.entry(u.repo.clone())
            .or_default()
            .entry(u.reference.clone())
            .or_default()
            .push(u.at.clone());
    }
    (pins, findings)
}

/// Every split not covered by a live allowance, every expired allowance, and every allowance
/// whose split no longer exists. `today` is YYYY-MM-DD; ISO dates compare as strings.
fn judge(pins: &Pins, splits: &[Split], today: &str) -> Vec<String> {
    let mut findings = Vec::new();
    for (repo, shas) in pins {
        if shas.len() < 2 {
            continue;
        }
        let have: BTreeSet<&str> = shas.keys().map(String::as_str).collect();
        let report = shas
            .iter()
            .map(|(s, at)| format!("{} in {}", &s[..12], at.join(", ")))
            .collect::<Vec<_>>()
            .join("; ");
        match splits.iter().find(|s| s.repo == repo) {
            None => findings.push(format!(
                "{repo} resolves to {} SHAs: {report}. Move every use to one SHA, or declare the \
                 split in SPLITS with an issue and an expiry",
                shas.len()
            )),
            Some(s) if s.expires < today => findings.push(format!(
                "{repo}: the split allowance ({}) expired {}: {report}",
                s.issue, s.expires
            )),
            Some(s) if have != s.shas.iter().copied().collect::<BTreeSet<_>>() => {
                findings.push(format!(
                    "{repo}: the SHAs in use differ from the declared split ({}): {report}",
                    s.issue
                ))
            }
            Some(_) => {}
        }
    }
    for s in splits {
        if pins.get(s.repo).is_none_or(|shas| shas.len() < 2) {
            findings.push(format!(
                "{}: the split allowance ({}) is obsolete -- one SHA or none in use; delete it ({})",
                s.repo, s.issue, s.why
            ));
        }
    }
    findings
}

fn yaml_files(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(rd) = std::fs::read_dir(dir) else {
        return;
    };
    let mut entries: Vec<PathBuf> = rd.flatten().map(|e| e.path()).collect();
    entries.sort();
    for p in entries {
        if p.is_dir() {
            yaml_files(&p, out);
        } else if p.extension().is_some_and(|x| x == "yml" || x == "yaml") {
            out.push(p);
        }
    }
}

fn today_utc() -> String {
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    // civil_from_days (Howard Hinnant), the inverse of explore's days_from_civil.
    let z = secs.div_euclid(86_400) + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!("{y:04}-{m:02}-{d:02}")
}

pub fn run(_args: &[String]) -> i32 {
    let mut files = Vec::new();
    for d in [".github/workflows", ".github/actions"] {
        yaml_files(Path::new(d), &mut files);
    }
    if files.is_empty() {
        eprintln!("action-pins: no workflow or action files found (run from the repository root)");
        return 2;
    }
    let mut uses = Vec::new();
    for f in &files {
        match std::fs::read_to_string(f) {
            Ok(t) => uses.extend(parse_uses(&f.display().to_string().replace('\\', "/"), &t)),
            Err(e) => {
                eprintln!("action-pins: {}: {e}", f.display());
                return 2;
            }
        }
    }
    let (pins, mut findings) = group(&uses);
    findings.extend(judge(&pins, SPLITS, &today_utc()));
    if findings.is_empty() {
        println!(
            "action-pins: {} references across {} files; {} action repositories, one SHA each",
            uses.len(),
            files.len(),
            pins.len()
        );
        return 0;
    }
    for f in &findings {
        eprintln!("  {f}");
    }
    eprintln!("action-pins: {} finding(s) (#358)", findings.len());
    1
}

#[cfg(test)]
mod tests {
    use super::*;

    const A: &str = "3d3c42e5aac5ba805825da76410c181273ba90b1";
    const B: &str = "915412ff23e8b7659517e607487dbeae018f2934";

    #[test]
    fn parse_reads_uses_keys_only() {
        let y = format!(
            "steps:\n  - uses: actions/checkout@{A}  # v7.0.1\n    with:\n      x: 1\n  \
             - name: s\n    uses: \"github/codeql-action/init@{B}\" # v4\n  \
             - uses: ./.github/actions/fetch-tools\n  - uses: docker://alpine@sha256:00\n  \
             - run: |\n      echo \"uses: evil/thing@main\"\n      # uses: also/not@main\n"
        );
        let u = parse_uses("w.yml", &y);
        assert_eq!(
            u.iter()
                .map(|u| (u.repo.as_str(), u.reference.as_str(), u.at.as_str()))
                .collect::<Vec<_>>(),
            [
                ("actions/checkout", A, "w.yml:2"),
                ("github/codeql-action", B, "w.yml:6")
            ]
        );
    }

    #[test]
    fn a_repository_split_across_shas_fails_and_sub_actions_share_one_key() {
        let mut uses = parse_uses(
            "a.yml",
            &format!(
                "- uses: github/codeql-action/init@{B}\n- uses: github/codeql-action/analyze@{B}\n"
            ),
        );
        let (pins, f) = group(&uses);
        assert!(f.is_empty() && judge(&pins, &[], "2026-12-07").is_empty());
        uses.extend(parse_uses(
            "b.yml",
            &format!("- uses: github/codeql-action/upload-sarif@{A}\n"),
        ));
        let (pins, _) = group(&uses);
        let j = judge(&pins, &[], "2026-12-07");
        assert_eq!(j.len(), 1);
        assert!(
            j[0].contains("github/codeql-action resolves to 2 SHAs") && j[0].contains("b.yml:1")
        );
    }

    #[test]
    fn a_tag_or_branch_reference_is_a_finding() {
        let (_, f) = group(&parse_uses("a.yml", "- uses: actions/checkout@v4\n"));
        assert_eq!(f.len(), 1);
        assert!(f[0].contains("not pinned to a 40-hex commit SHA"));
        let (_, f) = group(&parse_uses(
            "a.yml",
            &format!("- uses: actions/checkout@{}\n", A.to_ascii_uppercase()),
        ));
        assert_eq!(f.len(), 1, "upper-case hex is not how GitHub writes a SHA");
    }

    #[test]
    fn a_split_allowance_is_live_until_it_expires_and_must_match_and_keep_earning() {
        let text =
            format!("- uses: actions/upload-artifact@{A}\n- uses: actions/upload-artifact@{B}\n");
        let (pins, _) = group(&parse_uses("a.yml", &text));
        let split = |shas: &'static [&'static str], expires: &'static str| Split {
            repo: "actions/upload-artifact",
            shas,
            issue: "#1",
            expires,
            why: "test",
        };
        assert!(judge(&pins, &[split(&[A, B], "2026-12-31")], "2026-12-07").is_empty());
        assert!(
            judge(&pins, &[split(&[A, B], "2026-12-07")], "2026-12-07").is_empty(),
            "inclusive"
        );
        assert!(judge(&pins, &[split(&[A, B], "2026-12-06")], "2026-12-07")[0].contains("expired"));
        assert!(judge(&pins, &[split(&[A], "2026-12-31")], "2026-12-07")[0].contains("differ"));
        let (one, _) = group(&parse_uses(
            "a.yml",
            &format!("- uses: actions/upload-artifact@{A}\n"),
        ));
        assert!(judge(&one, &[split(&[A, B], "2026-12-31")], "2026-12-07")[0].contains("obsolete"));
    }

    #[test]
    fn today_is_a_calendar_date() {
        let t = today_utc();
        assert_eq!(t.len(), 10);
        assert!(t.as_str() > "2026-01-01" && t.as_bytes()[4] == b'-' && t.as_bytes()[7] == b'-');
    }
}
