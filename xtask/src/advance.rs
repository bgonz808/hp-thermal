//! `cargo xtask candidate-advance <stage> --tool <name> [...]` — the bless cycle as stages.
//!
//! A candidate branch (`candidate/<tool>-<ref>`) carries a re-frozen lock; turning it into a
//! bless PR is a fixed sequence that was run by hand until 2026-11-12: read the producer's
//! digest into TOOLS.lock, record the vuln baseline, measure caps, read the VT panel, write
//! the PR text. Every step is deterministic, every step has a precondition the previous one
//! established, and every hand-run of it produced at least one slip (a defaulted seed, a stale
//! PR title, an orphaned raw payload). This module makes the sequence a program.
//!
//! Privilege model: unchanged. The command runs on the maintainer's machine with the
//! maintainer's `gh` session and signing key, exactly as the hand-run steps did. CI gains
//! nothing. It never merges, never touches `main`, and never bypasses the gate — the gate still
//! evaluates the branch this produced.
//!
//! Stages (each refuses to run when its precondition is missing; each commits what it wrote):
//!   status   — what the branch records for the tool's current digest, what is missing.
//!   digest   — `--run <producer run>`: verify the run built THIS branch's lock, read the
//!              digest from its TOOLS.lock-format table, write it into TOOLS.lock, and record
//!              the run's build record (`build.jsonl`, verified against the producer's
//!              statement). A superseded never-blessed digest is retired per
//!              supply-chain/evidence/README.md rule 2.
//!   vuln     — record-vuln with the digest-pinned auditor, upload the raw payload, verify it.
//!   caps     — dispatch caps-measure (seed = main's blessed inventory unless `--seed`), wait,
//!              verify the header names THIS lock, commit the inventory.
//!   mal      — VT lookup first; submit only if absent; re-read after the panel; record.
//!   summary  — PR title and body generated from the evidence; `--pr N` edits the PR.
//!   auto     — `--run <freeze-propose run>`: every stage above as one command, from the run's
//!              proposals to a bless PR with its evidence (see `stage_auto`). It stops at the first
//!              exception, VT is lookup-only unless `--submit-vt`, and it reports whether the
//!              batch is AUTO-ELIGIBLE (`auto_eligibility`) without acting on it.

use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant};

use serde_json::Value;

use crate::gate::{ToolLine, parse_tools_lock};

const ZERO: &str = "0000000000000000000000000000000000000000000000000000000000000000";
const TOOLS_LOCK: &str = "tools/TOOLS.lock";
const STORE_TAG: &str = "tools";

// ---------- process helpers ----------

fn run_capture(prog: &str, args: &[&str]) -> Result<String, String> {
    let out = Command::new(prog)
        .args(args)
        .output()
        .map_err(|e| format!("cannot run {prog}: {e}"))?;
    if !out.status.success() {
        return Err(format!(
            "{prog} {} failed ({}): {}",
            args.join(" "),
            out.status,
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

pub(crate) fn git(args: &[&str]) -> Result<String, String> {
    run_capture("git", args)
}

pub(crate) fn gh(args: &[&str]) -> Result<String, String> {
    run_capture("gh", args)
}

pub(crate) fn gh_json(args: &[&str]) -> Result<Value, String> {
    let s = gh(args)?;
    serde_json::from_str(&s).map_err(|e| format!("gh {}: unparseable JSON ({e})", args.join(" ")))
}

pub(crate) fn s(v: &Value, path: &[&str]) -> String {
    let mut cur = v;
    for p in path {
        cur = &cur[*p];
    }
    match cur {
        Value::String(x) => x.clone(),
        Value::Null => String::new(),
        other => other.to_string(),
    }
}

pub(crate) fn is_hex64(x: &str) -> bool {
    x.len() == 64 && x.bytes().all(|b| b.is_ascii_hexdigit())
}

fn lock_rel_of(ctx: &Ctx) -> String {
    crate::evidence_rev::lock_rel(&ctx.tool)
}

pub(crate) fn short(d: &str) -> &str {
    &d[..d.len().min(12)]
}

// ---------- branch / lock context ----------

struct Ctx {
    tool: String,
    target: String,
    branch: String,
    no_commit: bool,
}

impl Ctx {
    fn evidence_dir(&self, digest: &str) -> PathBuf {
        PathBuf::from("supply-chain/evidence")
            .join(&self.tool)
            .join(digest)
    }
    /// Where this branch records the lock-bound evidence of `digest` (`vuln.jsonl`, `caps.toml`,
    /// `build.jsonl`): in place for a candidate, `rev/<lock>/` for a digest main pins whose
    /// revision 1 was measured against another lock (evidence README rule 2). The second value
    /// is whether that is a revision.
    fn record_dir(&self, digest: &str) -> Result<(PathBuf, bool), String> {
        let pinned = main_pins(&self.tool, digest)?;
        crate::evidence_rev::write_dir(
            Path::new("supply-chain/evidence"),
            &self.tool,
            digest,
            &self.lock_sha()?,
            pinned,
        )
    }
    /// The record the branch's lock selects; while stages are still running, the directory
    /// they write. Never a record measured under another lock.
    fn read_dir(&self, digest: &str) -> Result<PathBuf, String> {
        crate::evidence_rev::current(
            Path::new("supply-chain/evidence"),
            Path::new("tools/locks"),
            &self.tool,
            digest,
        )
        .map(|r| r.dir)
        .or_else(|e| self.record_dir(digest).map(|(d, _)| d).map_err(|_| e))
    }
    fn acks_path(&self) -> PathBuf {
        PathBuf::from("supply-chain/evidence")
            .join(&self.tool)
            .join("acks.jsonl")
    }
    fn lock_path(&self) -> PathBuf {
        PathBuf::from("tools/locks").join(format!("{}.lock", self.tool))
    }
    fn entry(&self) -> Result<ToolLine, String> {
        let text = std::fs::read_to_string(TOOLS_LOCK).map_err(|e| format!("{TOOLS_LOCK}: {e}"))?;
        tools_lock_entry(&text, &self.tool, &self.target)
    }
    fn lock_sha(&self) -> Result<String, String> {
        let b = std::fs::read(self.lock_path())
            .map_err(|e| format!("{}: {e}", self.lock_path().display()))?;
        Ok(crate::sha256::sha256_hex(&b))
    }
    fn commit(&self, paths: &[&Path], msg: &str) -> Result<(), String> {
        if self.no_commit {
            println!("  (--no-commit) left staged: {msg}");
            for p in paths {
                git(&["add", "-A", &p.to_string_lossy()])?;
            }
            return Ok(());
        }
        for p in paths {
            git(&["add", "-A", &p.to_string_lossy()])?;
        }
        let staged = git(&["diff", "--cached", "--name-only"])?;
        if staged.trim().is_empty() {
            println!("  nothing to commit (already recorded)");
            return Ok(());
        }
        git(&["commit", "-q", "-S", "-m", msg])?;
        let head = git(&["log", "-1", "--format=%h %G?"])?;
        println!("  committed {} — {msg}", head.trim());
        Ok(())
    }
}

fn current_branch() -> Result<String, String> {
    let b = git(&["rev-parse", "--abbrev-ref", "HEAD"])?
        .trim()
        .to_string();
    if !b.starts_with("candidate/") {
        return Err(format!(
            "candidate-advance runs on a candidate/* branch, not `{b}` — it never writes to main"
        ));
    }
    Ok(b)
}

pub(crate) fn tools_lock_entry(text: &str, tool: &str, target: &str) -> Result<ToolLine, String> {
    let all = parse_tools_lock(text);
    let mine: Vec<&ToolLine> = all.iter().filter(|t| t.name == tool).collect();
    if mine.is_empty() {
        return Err(format!("{TOOLS_LOCK}: no entry for {tool}"));
    }
    mine.iter()
        .find(|t| t.target == target)
        .map(|t| (*t).clone())
        .ok_or_else(|| {
            format!(
                "{TOOLS_LOCK}: {tool} has no {target} entry (targets: {})",
                mine.iter()
                    .map(|t| t.target.as_str())
                    .collect::<Vec<_>>()
                    .join(", ")
            )
        })
}

/// Rewrite one tool's digest and trailing comment in TOOLS.lock, re-aligning the data rows to
/// the two-space column layout the file documents. Comment and blank lines are untouched.
pub(crate) fn rewrite_tools_lock(
    text: &str,
    tool: &str,
    target: &str,
    new_sha: &str,
    new_comment: &str,
) -> Result<String, String> {
    struct Row {
        fields: Vec<String>,
        comment: String,
    }
    let mut rows: Vec<Option<Row>> = Vec::new();
    let mut hit = 0usize;
    for line in text.lines() {
        let trimmed = line.trim_start();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            rows.push(None);
            continue;
        }
        let (data, comment) = match line.find('#') {
            Some(i) => (&line[..i], line[i..].trim_end().to_string()),
            None => (line, String::new()),
        };
        let mut fields: Vec<String> = data.split_whitespace().map(str::to_string).collect();
        if fields.len() != 5 {
            return Err(format!("{TOOLS_LOCK}: malformed row `{line}`"));
        }
        let mut comment = comment;
        if fields[0] == tool && fields[3] == target {
            fields[4] = new_sha.to_string();
            comment = format!("# {new_comment}");
            hit += 1;
        }
        rows.push(Some(Row { fields, comment }));
    }
    if hit != 1 {
        return Err(format!(
            "{TOOLS_LOCK}: expected exactly one {tool} {target} row, found {hit}"
        ));
    }
    let mut widths = [0usize; 4];
    for r in rows.iter().flatten() {
        for (i, w) in widths.iter_mut().enumerate() {
            *w = (*w).max(r.fields[i].len());
        }
    }
    let mut out = String::new();
    let lines: Vec<&str> = text.lines().collect();
    for (i, r) in rows.iter().enumerate() {
        match r {
            None => out.push_str(lines[i]),
            Some(r) => {
                for (j, w) in widths.iter().enumerate() {
                    out.push_str(&format!("{:<w$}  ", r.fields[j], w = *w));
                }
                out.push_str(&r.fields[4]);
                if !r.comment.is_empty() {
                    out.push_str("  ");
                    out.push_str(&r.comment);
                }
            }
        }
        out.push('\n');
    }
    Ok(out)
}

// ---------- run logs ----------

/// `gh run view --log` lines are `job\tstep\t<timestamp> <message>` with the step's ANSI
/// colouring embedded; return just the message.
pub(crate) fn log_message(line: &str) -> String {
    let msg = line.rsplit('\t').next().unwrap_or(line);
    let msg = strip_ansi(msg);
    let msg = msg.trim_start_matches('\u{feff}');
    match msg.split_once(' ') {
        Some((ts, rest)) if ts.len() >= 20 && ts.ends_with('Z') && ts.contains('T') => {
            rest.to_string()
        }
        _ => msg.to_string(),
    }
}

fn strip_ansi(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\u{1b}' && chars.peek() == Some(&'[') {
            chars.next();
            for d in chars.by_ref() {
                if d.is_ascii_alphabetic() {
                    break;
                }
            }
            continue;
        }
        out.push(c);
    }
    out
}

/// The producer prints each tool's TOOLS.lock-format row (`name repo rev target sha256`). The
/// digest for (tool, target) must agree with the branch's repo and rev — a row for another rev
/// is another build — and must be unique.
pub(crate) fn producer_digest(log: &str, entry: &ToolLine) -> Result<String, String> {
    let mut found: Vec<String> = Vec::new();
    for line in log.lines() {
        let m = log_message(line);
        let f: Vec<&str> = m.split_whitespace().collect();
        if f.len() >= 5 && f[0] == entry.name && f[3] == entry.target && is_hex64(f[4]) {
            if f[1] != entry.repo || f[2] != entry.rev {
                return Err(format!(
                    "producer row is for {} @ {}, the branch pins {} @ {} — wrong run or stale branch",
                    f[1], f[2], entry.repo, entry.rev
                ));
            }
            if !found.iter().any(|x| x == f[4]) {
                found.push(f[4].to_string());
            }
        }
    }
    match found.as_slice() {
        [one] => Ok(one.clone()),
        [] => Err(format!(
            "no TOOLS.lock-format row for {} {} in the run log",
            entry.name, entry.target
        )),
        many => Err(format!(
            "conflicting digests in the run log: {}",
            many.join(", ")
        )),
    }
}

/// The monitor prints `record (mal.jsonl line for <evidence dir>/): {json}` for each frontier
/// digest it read, and `... not in VT corpus ...` for one VT has never seen.
pub(crate) fn mal_record_line(log: &str, tool: &str, digest: &str) -> Option<Value> {
    let key = format!("record (mal.jsonl line for supply-chain/evidence/{tool}/{digest}/): ");
    log.lines()
        .map(log_message)
        .filter_map(|m| m.find(&key).map(|i| m[i + key.len()..].trim().to_string()))
        .filter_map(|j| serde_json::from_str::<Value>(&j).ok())
        .find(|v| s(v, &["subject", "sha256"]) == digest)
}

pub(crate) fn mal_absent(log: &str, digest: &str) -> bool {
    log.lines()
        .map(log_message)
        .any(|m| m.contains(digest) && m.contains("not in VT corpus"))
}

// ---------- GitHub Actions ----------

pub(crate) fn wait_run(id: &str, timeout: Duration) -> Result<String, String> {
    let start = Instant::now();
    // Jobs held by an environment (tools-publish waits for the maintainer): reported each time
    // the held set changes, since a later job is held only once the one before it finishes.
    let mut held_before: Vec<String> = Vec::new();
    loop {
        let v = gh_json(&["run", "view", id, "--json", "status,conclusion,jobs"])?;
        if s(&v, &["status"]) == "completed" {
            return Ok(s(&v, &["conclusion"]));
        }
        let held: Vec<String> = v["jobs"]
            .as_array()
            .into_iter()
            .flatten()
            .filter(|j| s(j, &["status"]) == "waiting")
            .map(|j| s(j, &["name"]))
            .collect();
        if !held.is_empty() && held != held_before {
            println!(
                "# run {id}: {} waiting for a deployment approval (Actions -> the run -> Review deployments)",
                held.join(", ")
            );
        }
        held_before = held;
        if start.elapsed() > timeout {
            return Err(format!(
                "run {id} still {} after {:?}",
                s(&v, &["status"]),
                timeout
            ));
        }
        std::thread::sleep(Duration::from_secs(30));
    }
}

/// Dispatch a workflow on the branch and return the id of the run it created: the newest run of
/// that workflow on the branch created at or after the dispatch instant. A run that predates the
/// dispatch is someone else's and is never adopted.
pub(crate) fn dispatch(
    workflow: &str,
    branch: &str,
    inputs: &[(&str, &str)],
) -> Result<String, String> {
    let before = gh_json(&[
        "run",
        "list",
        "--workflow",
        workflow,
        "--branch",
        branch,
        "--limit",
        "1",
        "--json",
        "databaseId",
    ])?;
    let prev = before[0]["databaseId"].as_u64();
    let mut args: Vec<String> = vec![
        "workflow".into(),
        "run".into(),
        workflow.into(),
        "--ref".into(),
        branch.into(),
    ];
    for (k, v) in inputs {
        args.push("-f".into());
        args.push(format!("{k}={v}"));
    }
    let argv: Vec<&str> = args.iter().map(String::as_str).collect();
    gh(&argv)?;
    let start = Instant::now();
    loop {
        std::thread::sleep(Duration::from_secs(15));
        let v = gh_json(&[
            "run",
            "list",
            "--workflow",
            workflow,
            "--branch",
            branch,
            "--limit",
            "1",
            "--json",
            "databaseId,status",
        ])?;
        if let Some(id) = v[0]["databaseId"].as_u64()
            && Some(id) != prev
        {
            return Ok(id.to_string());
        }
        if start.elapsed() > Duration::from_secs(180) {
            return Err(format!(
                "{workflow}: dispatched on {branch} but no new run appeared in 3 minutes"
            ));
        }
    }
}

/// The workflows a stage dispatches run GitHub's copy of the branch: TOOLS.lock, the lock and
/// the evidence they read are whatever was pushed. Refuse unless the local branch is pushed
/// (HEAD equals origin/<branch>); a run on a stale copy looks up the previous digest and records
/// nothing for this one (2026-11-22: mal on six unpushed stage commits).
fn require_pushed(branch: &str) -> Result<String, String> {
    git(&["fetch", "--quiet", "origin", branch])?;
    let local = git(&["rev-parse", "HEAD"])?.trim().to_string();
    let remote = git(&["rev-parse", &format!("origin/{branch}")])?
        .trim()
        .to_string();
    if local != remote {
        let ahead =
            git(&["rev-list", "--count", &format!("origin/{branch}..HEAD")]).unwrap_or_default();
        return Err(format!(
            "{branch} is not pushed (HEAD {}, origin {}, {} commit(s) ahead): the dispatched workflow reads GitHub's copy; `git push origin {branch}` first",
            short(&local),
            short(&remote),
            ahead.trim()
        ));
    }
    Ok(local)
}

/// `dispatch` on the candidate branch, after `require_pushed`; the run it adopts must have
/// checked out exactly that commit (the branch can move between the check and the dispatch).
fn dispatch_pushed(ctx: &Ctx, workflow: &str, inputs: &[(&str, &str)]) -> Result<String, String> {
    let head = require_pushed(&ctx.branch)?;
    let id = dispatch(workflow, &ctx.branch, inputs)?;
    let v = gh_json(&["run", "view", &id, "--json", "headSha"])?;
    let built = s(&v, &["headSha"]);
    if built != head {
        return Err(format!(
            "{workflow} run {id} checked out {}, not HEAD {}: the branch moved; rerun the stage",
            short(&built),
            short(&head)
        ));
    }
    Ok(id)
}

pub(crate) fn run_log(id: &str) -> Result<String, String> {
    gh(&["run", "view", id, "--log"])
}

pub(crate) fn download_artifact(id: &str, name: &str) -> Result<PathBuf, String> {
    let dir = std::env::temp_dir().join(format!("candidate-advance-{name}-{id}"));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    gh(&[
        "run",
        "download",
        id,
        "-n",
        name,
        "-D",
        &dir.to_string_lossy(),
    ])?;
    Ok(dir)
}

pub(crate) fn find_file(dir: &Path, name: &str) -> Option<PathBuf> {
    let rd = std::fs::read_dir(dir).ok()?;
    for e in rd.flatten() {
        let p = e.path();
        if p.is_dir() {
            if let Some(f) = find_file(&p, name) {
                return Some(f);
            }
        } else if p.file_name().is_some_and(|n| n == name) {
            return Some(p);
        }
    }
    None
}

// ---------- evidence helpers ----------

pub(crate) fn read_jsonl(path: &Path) -> Vec<Value> {
    std::fs::read_to_string(path)
        .map(|t| {
            t.lines()
                .filter(|l| !l.trim().is_empty())
                .filter_map(|l| serde_json::from_str(l).ok())
                .collect()
        })
        .unwrap_or_default()
}

/// Ack lines not bound to `digest` (any axis). Lines that do not parse are kept verbatim —
/// this never silently drops a statement it cannot read.
pub(crate) fn acks_without_digest(text: &str, digest: &str) -> (String, usize) {
    let mut kept = String::new();
    let mut dropped = 0usize;
    for l in text.lines() {
        if l.trim().is_empty() {
            continue;
        }
        let bound = serde_json::from_str::<Value>(l)
            .map(|v| s(&v, &["product", "digest"]) == digest)
            .unwrap_or(false);
        if bound {
            dropped += 1;
        } else {
            kept.push_str(l);
            kept.push('\n');
        }
    }
    (kept, dropped)
}

fn caps_header(caps: &str, key: &str) -> Option<String> {
    let prefix = format!("# {key}: ");
    caps.lines()
        .find(|l| l.starts_with(&prefix))
        .map(|l| l[prefix.len()..].to_string())
}

pub(crate) fn caps_sections(caps: &str) -> Vec<String> {
    caps.lines()
        .filter(|l| l.starts_with("[pkg."))
        .map(|l| {
            l.trim_matches(|c| c == '[' || c == ']')
                .trim_start_matches("pkg.")
                .to_string()
        })
        .collect()
}

fn blessed_on_main(ctx: &Ctx, digest: &str) -> Result<bool, String> {
    git(&["fetch", "--quiet", "origin", "main"])?;
    let spec = format!("origin/main:supply-chain/evidence/{}/{digest}", ctx.tool);
    Ok(Command::new("git")
        .args(["cat-file", "-e", &spec])
        .status()
        .map(|st| st.success())
        .unwrap_or(false))
}

/// Whether main's TOOLS.lock pins `digest` for `tool` (any target).
fn main_pins(tool: &str, digest: &str) -> Result<bool, String> {
    git(&["fetch", "--quiet", "origin", "main"])?;
    let text = git(&["show", &format!("origin/main:{TOOLS_LOCK}")])?;
    Ok(parse_tools_lock(&text)
        .iter()
        .any(|l| l.name == tool && l.sha == digest))
}

fn main_entry(ctx: &Ctx) -> Result<Option<ToolLine>, String> {
    git(&["fetch", "--quiet", "origin", "main"])?;
    let text = git(&["show", &format!("origin/main:{TOOLS_LOCK}")])?;
    Ok(tools_lock_entry(&text, &ctx.tool, &ctx.target).ok())
}

// ---------- stages ----------

fn stage_status(ctx: &Ctx) -> Result<(), String> {
    let e = ctx.entry()?;
    println!("{} [{}] on {}", ctx.tool, ctx.target, ctx.branch);
    println!("  rev     {}", e.rev);
    if e.sha == ZERO {
        println!("  digest  ZERO — run `digest --run <producer run id>` first");
        return Ok(());
    }
    println!("  digest  {}", e.sha);
    let dir = ctx.read_dir(&e.sha);
    let lock_sha = ctx.lock_sha()?;
    if let Err(err) = &dir {
        println!("  lock-bound records: none under this branch's lock ({err})");
    }
    match crate::evidence_rev::current(
        Path::new("supply-chain/evidence"),
        Path::new("tools/locks"),
        &ctx.tool,
        &e.sha,
    ) {
        Ok(r) => match r.revision {
            Some(rv) => println!(
                "  record  revision for lock {} (supersedes {}; {}: {})",
                short(&rv.lock),
                short(&rv.supersedes),
                rv.date,
                rv.reason
            ),
            None => println!("  record  revision 1"),
        },
        Err(err) => println!("  record  NONE SELECTED: {err}"),
    }
    for f in ["vuln.jsonl", "caps.toml", "mal.jsonl"] {
        let p = match (&dir, f) {
            (_, "mal.jsonl") => ctx.evidence_dir(&e.sha).join(f),
            (Ok(d), _) => d.join(f),
            (Err(_), _) => continue,
        };
        if !p.exists() {
            println!("  {f:<10} MISSING");
            continue;
        }
        match f {
            "vuln.jsonl" => {
                let rows = read_jsonl(&p);
                println!(
                    "  {f:<10} {} instance(s); {}",
                    rows.len().saturating_sub(1),
                    rows.first()
                        .map(|h| s(h, &["lockProvenance"]))
                        .unwrap_or_default()
                );
            }
            "caps.toml" => {
                let t = std::fs::read_to_string(&p).unwrap_or_default();
                let subj = caps_header(&t, "subject").unwrap_or_default();
                let ok = subj.contains(&lock_sha);
                println!(
                    "  {f:<10} {} sections; header lock {}",
                    caps_sections(&t).len(),
                    if ok {
                        "matches the branch lock"
                    } else {
                        "DOES NOT MATCH the branch lock — re-measure"
                    }
                );
                if let Some(seed) = caps_header(&t, "seed") {
                    println!("             seed {seed}");
                }
            }
            _ => {
                let rows = read_jsonl(&p);
                if let Some(last) = rows.last() {
                    println!(
                        "  {f:<10} {} record(s); last: {}/{} on {}, sandbox {}",
                        rows.len(),
                        s(last, &["detections", "malicious"]),
                        s(last, &["detections", "total"]),
                        s(last, &["panelDate"]),
                        s(last, &["sandbox", "state"])
                    );
                }
            }
        }
    }
    let acks = read_jsonl(&ctx.acks_path());
    let bound = acks
        .iter()
        .filter(|a| s(a, &["product", "digest"]) == e.sha)
        .count();
    println!("  acks       {bound} bound to this digest");
    Ok(())
}

fn stage_digest(ctx: &Ctx, run_id: &str, reason: Option<&str>) -> Result<(), String> {
    let e = ctx.entry()?;
    let v = gh_json(&[
        "run",
        "view",
        run_id,
        "--json",
        "conclusion,headBranch,headSha,workflowName,url",
    ])?;
    if s(&v, &["conclusion"]) != "success" {
        return Err(format!(
            "run {run_id} concluded `{}`, not success",
            s(&v, &["conclusion"])
        ));
    }
    if s(&v, &["headBranch"]) != ctx.branch {
        return Err(format!(
            "run {run_id} built branch `{}`, this is `{}`",
            s(&v, &["headBranch"]),
            ctx.branch
        ));
    }
    let head_sha = s(&v, &["headSha"]);
    if Command::new("git")
        .args(["cat-file", "-e", &head_sha])
        .status()
        .map(|x| !x.success())
        .unwrap_or(true)
    {
        git(&["fetch", "--quiet", "origin", &head_sha])?;
    }
    let lock = ctx.lock_path().to_string_lossy().into_owned();
    let same_lock = Command::new("git")
        .args(["diff", "--quiet", &head_sha, "HEAD", "--", &lock])
        .status()
        .map(|x| x.success())
        .unwrap_or(false);
    if !same_lock {
        return Err(format!(
            "{lock} differs between the run's commit {} and HEAD — the digest would not be this lock's",
            short(&head_sha)
        ));
    }
    println!(
        "  run {run_id} ({}) built {} at {}",
        s(&v, &["workflowName"]),
        ctx.branch,
        short(&head_sha)
    );
    let log = run_log(run_id)?;
    let new = producer_digest(&log, &e)?;
    println!("  producer digest {new}");
    if new == e.sha {
        println!("  TOOLS.lock already records it");
    } else {
        if e.sha != ZERO {
            retire_superseded(ctx, &e.sha)?;
        }
        let text = std::fs::read_to_string(TOOLS_LOCK).map_err(|e| e.to_string())?;
        let comment = format!(
            "{}, producer run {run_id}",
            ctx.branch.trim_start_matches("candidate/")
        );
        let out = rewrite_tools_lock(&text, &ctx.tool, &ctx.target, &new, &comment)?;
        std::fs::write(TOOLS_LOCK, out).map_err(|e| e.to_string())?;
    }
    let (dir, is_rev) = match ctx.record_dir(&new) {
        Ok(x) => x,
        // Pinned on main under an unchanged lock: nothing to revise; what is recorded is
        // re-verified below, never rewritten.
        Err(e) => {
            let root = ctx.evidence_dir(&new);
            let measured = crate::evidence_rev::record_lock(&root, &ctx.tool, &new).ok();
            if main_pins(&ctx.tool, &new)? && measured.as_deref() == Some(ctx.lock_sha()?.as_str())
            {
                (root, false)
            } else {
                return Err(e);
            }
        }
    };
    if is_rev {
        // Same bytes, another lock: a revision (evidence README rule 2). The run above built
        // this branch's lock and reproduced the pinned digest; its record goes in the revision.
        let reason = reason
            .filter(|r| !r.trim().is_empty())
            .ok_or("a revision needs --reason <why the lock changed>")?;
        let main_lock = git(&["show", &format!("origin/main:{}", lock_rel_of(ctx))])?;
        let url = s(&v, &["url"]);
        let text = crate::evidence_rev::revision_json(
            &ctx.tool,
            &new,
            &ctx.lock_sha()?,
            &crate::sha256::sha256_hex(main_lock.as_bytes()),
            reason,
            &crate::eox::fmt_days(crate::eox::today_days()),
            &url,
            &crate::evidence_rev::patches_of(Path::new("."), &ctx.tool)?,
        );
        std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
        std::fs::write(dir.join(crate::evidence_rev::REVISION_FILE), text)
            .map_err(|e| e.to_string())?;
        println!(
            "  revision {} for lock {}",
            dir.display(),
            short(&ctx.lock_sha()?)
        );
    }
    let record = dir.join(crate::build_record::FILE);
    if let Ok(text) = std::fs::read_to_string(&record) {
        // Already recorded: proven, not assumed.
        crate::build_record::verify_custody(&text, &ctx.tool, &ctx.target, &new)
            .map_err(|e| format!("{}: {e}", record.display()))?;
        println!("  {} already recorded; custody verified", record.display());
    } else {
        let raw = crate::build_record::record_line(&log, &ctx.tool, &ctx.target, &new)?
            .ok_or_else(|| {
                format!(
                    "run {run_id} logged no build record for {} {} {}",
                    ctx.tool,
                    ctx.target,
                    short(&new)
                )
            })?;
        let text = crate::build_record::fetch_evidence(&ctx.tool, &ctx.target, &new, &raw, run_id)?;
        std::fs::create_dir_all(record.parent().unwrap()).map_err(|e| e.to_string())?;
        std::fs::write(&record, text).map_err(|e| e.to_string())?;
        println!("  build record {} verified and recorded", short(&raw));
    }
    ctx.commit(
        &[
            Path::new(TOOLS_LOCK),
            &PathBuf::from("supply-chain/evidence").join(&ctx.tool),
        ],
        &format!(
            "candidate: {} digest {} (producer run {run_id})",
            ctx.tool,
            short(&new)
        ),
    )
}

/// supply-chain/evidence/README.md rule 2: a digest ever pinned on main keeps its evidence;
/// a never-blessed candidate digest is retired with the candidate — evidence directory, stored
/// raw payload, and any ack bound to it.
fn retire_superseded(ctx: &Ctx, old: &str) -> Result<(), String> {
    if blessed_on_main(ctx, old)? {
        println!(
            "  prior digest {} is blessed on main — evidence kept (immutable)",
            short(old)
        );
        return Ok(());
    }
    let dir = ctx.evidence_dir(old);
    if !dir.exists() {
        println!(
            "  prior digest {} has no evidence on this branch",
            short(old)
        );
        return Ok(());
    }
    let header = read_jsonl(&dir.join("vuln.jsonl")).into_iter().next();
    if let Some(h) = header {
        let asset = s(&h, &["rawPayload", "asset"]);
        let store = s(&h, &["rawPayload", "store"]);
        if store == "tools release" && !asset.is_empty() {
            match gh(&["release", "delete-asset", STORE_TAG, &asset, "-y"]) {
                Ok(_) => println!("  retired raw payload {asset} from the {STORE_TAG} release"),
                Err(e) => println!("  raw payload {asset}: {e} (already gone?)"),
            }
        }
    }
    git(&["rm", "-r", "-q", &dir.to_string_lossy()])?;
    println!("  retired evidence {}", dir.display());
    let acks = ctx.acks_path();
    if let Ok(text) = std::fs::read_to_string(&acks) {
        let (kept, dropped) = acks_without_digest(&text, old);
        if dropped > 0 {
            std::fs::write(&acks, kept).map_err(|e| e.to_string())?;
            println!("  retired {dropped} ack(s) bound to {}", short(old));
        }
    }
    Ok(())
}

fn stage_vuln(ctx: &Ctx, auditor: &Path, provenance: &str) -> Result<(), String> {
    let e = ctx.entry()?;
    if e.sha == ZERO {
        return Err("digest is ZERO — run the digest stage first".into());
    }
    let raw_dir = std::env::temp_dir().join(format!("candidate-advance-raw-{}", ctx.tool));
    let _ = std::fs::remove_dir_all(&raw_dir);
    // The instrument must be the auditor blessed on MAIN, never the branch's own pin: for a
    // cargo-audit candidate the branch's TOOLS.lock names the candidate itself, which would audit
    // its own lock. record-vuln checks the auditor's digest against the lock it is given.
    let main_lock =
        std::env::temp_dir().join(format!("candidate-advance-main-tools-{}.lock", ctx.tool));
    git(&["fetch", "--quiet", "origin", "main"])?;
    let main_text = git(&["show", "origin/main:tools/TOOLS.lock"])?;
    std::fs::write(&main_lock, main_text).map_err(|e| format!("{}: {e}", main_lock.display()))?;
    let (dir, _) = ctx.record_dir(&e.sha)?;
    let args: Vec<String> = [
        "record-vuln",
        "--record-dir",
        &dir.to_string_lossy(),
        "--tools-lock",
        &main_lock.to_string_lossy(),
        "--tool",
        &ctx.tool,
        "--digest",
        &e.sha,
        "--auditor",
        &auditor.to_string_lossy(),
        "--lock",
        &ctx.lock_path().to_string_lossy(),
        "--out-raw",
        &raw_dir.to_string_lossy(),
        "--lock-provenance",
        provenance,
    ]
    .iter()
    .map(|x| x.to_string())
    .collect();
    if crate::record_vuln::run(&args) != 0 {
        return Err("record-vuln failed".into());
    }
    let header = read_jsonl(&dir.join("vuln.jsonl"))
        .into_iter()
        .next()
        .ok_or("vuln.jsonl has no header")?;
    let asset = s(&header, &["rawPayload", "asset"]);
    let want = s(&header, &["rawPayload", "sha256"]);
    let file = raw_dir.join(&asset);
    gh(&[
        "release",
        "upload",
        STORE_TAG,
        &file.to_string_lossy(),
        "--clobber",
    ])?;
    let store = crate::monitor::store_digests(STORE_TAG)?;
    match store.get(&asset) {
        Some(got) if *got == want => println!(
            "  raw payload {asset} stored and verified ({})",
            short(&want)
        ),
        Some(got) => return Err(format!("stored {asset} has sha {got}, header says {want}")),
        None => {
            return Err(format!(
                "{asset} not visible in the {STORE_TAG} release after upload"
            ));
        }
    }
    let vdr = emit_vdr(ctx, &e.sha)?;
    ctx.commit(
        &[&dir, &vdr],
        &format!(
            "candidate: {} {} vuln baseline + VDR (record-vuln, measured)",
            ctx.tool,
            short(&e.sha)
        ),
    )
}

/// The CycloneDX VDR beside the record (#396). supply-chain.yml requires one for every pinned
/// digest and regenerates it to compare, so it is written from the evidence by the stage that
/// measures, and rewritten by `summary` once statements or reach records land after it.
fn emit_vdr(ctx: &Ctx, digest: &str) -> Result<PathBuf, String> {
    let args: Vec<String> = ["vdr", "emit", "--product", &ctx.tool, "--digest", digest]
        .iter()
        .map(|x| x.to_string())
        .collect();
    if crate::vdr::run(&args) != 0 {
        return Err("vdr emit failed".into());
    }
    Ok(ctx.read_dir(digest)?.join("vdr.cdx.json"))
}

fn stage_caps(
    ctx: &Ctx,
    seed: Option<&str>,
    existing_run: Option<&str>,
    wait: Duration,
) -> Result<(), String> {
    let e = ctx.entry()?;
    if e.sha == ZERO {
        return Err("digest is ZERO — run the digest stage first".into());
    }
    let id = match existing_run {
        Some(id) => id.to_string(),
        None => {
            let mut inputs = vec![("tool", ctx.tool.as_str())];
            if let Some(sd) = seed {
                inputs.push(("seed_digest", sd));
            }
            let id = dispatch_pushed(ctx, "caps-measure.yml", &inputs)?;
            println!(
                "  caps-measure run {id} dispatched (seed: {})",
                seed.unwrap_or("main's blessed inventory")
            );
            id
        }
    };
    let c = wait_run(&id, wait)?;
    if c != "success" {
        return Err(format!("caps-measure run {id} concluded `{c}`"));
    }
    let dir = download_artifact(&id, &format!("caps-measure-{}", ctx.tool))?;
    let f = find_file(&dir, "caps.toml").ok_or("artifact has no caps.toml")?;
    let text = std::fs::read_to_string(&f).map_err(|e| e.to_string())?;
    let lock_sha = ctx.lock_sha()?;
    let subject = caps_header(&text, "subject").unwrap_or_default();
    if !subject.contains(&lock_sha) {
        return Err(format!(
            "caps.toml header names another lock ({subject}); the branch lock is {lock_sha} — not recorded"
        ));
    }
    let (dir, _) = ctx.record_dir(&e.sha)?;
    let dest = dir.join("caps.toml");
    std::fs::create_dir_all(dest.parent().unwrap()).map_err(|e| e.to_string())?;
    std::fs::copy(&f, &dest).map_err(|e| e.to_string())?;
    let seed_line = caps_header(&text, "seed").unwrap_or_default();
    println!(
        "  caps.toml: {} sections; seed {seed_line}",
        caps_sections(&text).len()
    );
    let seed12 = seed_line
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .chars()
        .take(12)
        .collect::<String>();
    ctx.commit(
        &[&dir],
        &format!(
            "candidate: {} {} caps measured (run {id}, seed {seed12})",
            ctx.tool,
            short(&e.sha)
        ),
    )
}

fn stage_mal(
    ctx: &Ctx,
    no_submit: bool,
    panel_wait: Duration,
    wait: Duration,
) -> Result<(), String> {
    let e = ctx.entry()?;
    if e.sha == ZERO {
        return Err("digest is ZERO — run the digest stage first".into());
    }
    // 1. lookup — never upload before asking.
    let m1 = dispatch_pushed(ctx, "supply-chain-monitor.yml", &[])?;
    println!("  monitor (lookup) run {m1}");
    let _ = wait_run(&m1, wait)?; // the monitor's exit code is its own contract; the log decides
    let mut log = run_log(&m1)?;
    let mut record = mal_record_line(&log, &ctx.tool, &e.sha);
    let mut source_run = m1.clone();
    if record.is_none() {
        if !mal_absent(&log, &e.sha) {
            return Err(format!(
                "monitor run {m1} neither recorded {} nor reported it absent — read the run before deciding",
                short(&e.sha)
            ));
        }
        if no_submit {
            return Err("digest is not in the VT corpus and --no-submit was given".into());
        }
        // 2. absent -> one submission, lookup-first inside the workflow too.
        let sub = dispatch_pushed(ctx, "vt-submit.yml", &[("only", ctx.tool.as_str())])?;
        println!("  vt-submit run {sub}");
        let c = wait_run(&sub, wait)?;
        if c != "success" {
            return Err(format!("vt-submit run {sub} concluded `{c}`"));
        }
        println!("  waiting {:?} for the panel", panel_wait);
        std::thread::sleep(panel_wait);
        // 3. re-read.
        let m2 = dispatch_pushed(ctx, "supply-chain-monitor.yml", &[])?;
        println!("  monitor (record) run {m2}");
        let _ = wait_run(&m2, wait)?;
        log = run_log(&m2)?;
        record = mal_record_line(&log, &ctx.tool, &e.sha);
        source_run = m2;
    }
    let rec = record.ok_or_else(|| {
        format!(
            "monitor run {source_run} printed no record line for {} — not recorded",
            short(&e.sha)
        )
    })?;
    if s(&rec, &["schema"]) != "hp-thermal/evidence-mal/v1" {
        return Err(format!("record line has schema `{}`", s(&rec, &["schema"])));
    }
    let path = ctx.evidence_dir(&e.sha).join("mal.jsonl");
    let line = serde_json::to_string(&rec).map_err(|e| e.to_string())?;
    let existing = std::fs::read_to_string(&path).unwrap_or_default();
    if existing.lines().any(|l| l == line) {
        println!("  identical record already present");
    } else {
        std::fs::create_dir_all(path.parent().unwrap()).map_err(|e| e.to_string())?;
        let mut out = existing;
        if !out.is_empty() && !out.ends_with('\n') {
            out.push('\n');
        }
        out.push_str(&line);
        out.push('\n');
        std::fs::write(&path, out).map_err(|e| e.to_string())?;
    }
    let (m, t, st) = (
        s(&rec, &["detections", "malicious"]),
        s(&rec, &["detections", "total"]),
        s(&rec, &["sandbox", "state"]),
    );
    println!("  VT {m}/{t}, sandbox {st}");
    ctx.commit(
        &[&ctx.evidence_dir(&e.sha)],
        &format!(
            "candidate: {} {} mal record (VT {m}/{t}, sandbox {st}; monitor run {source_run})",
            ctx.tool,
            short(&e.sha)
        ),
    )
}

fn stage_summary(ctx: &Ctx, pr: Option<&str>) -> Result<(), String> {
    let e = ctx.entry()?;
    if e.sha != ZERO && ctx.read_dir(&e.sha)?.join("vuln.jsonl").is_file() {
        let vdr = emit_vdr(ctx, &e.sha)?;
        ctx.commit(
            &[&vdr],
            &format!("candidate: {} {} VDR (vdr emit)", ctx.tool, short(&e.sha)),
        )?;
    }
    let (title, body, _) = summary_text(ctx)?;
    println!("{title}\n\n{body}");
    if let Some(n) = pr {
        edit_pr(n, &title, &body)?;
    }
    Ok(())
}

fn edit_pr(n: &str, title: &str, body: &str) -> Result<(), String> {
    let tmp = std::env::temp_dir().join(format!("candidate-advance-pr-{n}.md"));
    std::fs::write(&tmp, body).map_err(|e| e.to_string())?;
    gh(&[
        "pr",
        "edit",
        n,
        "--title",
        title,
        "--body-file",
        &tmp.to_string_lossy(),
    ])?;
    println!("PR #{n} title and body updated");
    Ok(())
}

/// The summary of one (tool, target) as (title, body, outcome for `auto_eligibility`).
fn summary_text(ctx: &Ctx) -> Result<(String, String, ToolOutcome), String> {
    let e = ctx.entry()?;
    if e.sha == ZERO {
        return Err("digest is ZERO — nothing to summarise".into());
    }
    let dir = crate::evidence_rev::current(
        Path::new("supply-chain/evidence"),
        Path::new("tools/locks"),
        &ctx.tool,
        &e.sha,
    )?
    .dir;
    let vuln = read_jsonl(&dir.join("vuln.jsonl"));
    let caps = std::fs::read_to_string(dir.join("caps.toml")).unwrap_or_default();
    let mal = read_jsonl(&ctx.evidence_dir(&e.sha).join("mal.jsonl"));
    let prior = main_entry(ctx)?;
    let header = vuln.first().cloned().unwrap_or(Value::Null);
    let instances: Vec<String> = vuln
        .iter()
        .skip(1)
        .map(|i| {
            format!(
                "{} ({} {})",
                s(i, &["id"]),
                s(i, &["package"]),
                s(i, &["version"])
            )
        })
        .collect();
    let tools_text = std::fs::read_to_string(TOOLS_LOCK).unwrap_or_default();
    let producer = tools_text
        .lines()
        .find(|l| l.split_whitespace().next() == Some(ctx.tool.as_str()) && l.contains(&e.sha))
        .and_then(|l| l.split("producer run ").nth(1))
        .map(|r| {
            r.split(|c: char| !c.is_ascii_digit())
                .next()
                .unwrap_or("")
                .to_string()
        })
        .unwrap_or_default();
    let prior_caps = prior
        .as_ref()
        .and_then(|p| {
            git(&[
                "show",
                &format!(
                    "origin/main:supply-chain/evidence/{}/{}/caps.toml",
                    ctx.tool, p.sha
                ),
            ])
            .ok()
        })
        .unwrap_or_default();
    let (before, after) = (caps_sections(&prior_caps), caps_sections(&caps));
    let added: Vec<&String> = after.iter().filter(|x| !before.contains(x)).collect();
    let removed: Vec<&String> = before.iter().filter(|x| !after.contains(x)).collect();
    let patches: Vec<String> = std::fs::read_dir(format!("tools/patches/{}", ctx.tool))
        .map(|rd| {
            rd.flatten()
                .map(|x| x.file_name().to_string_lossy().into_owned())
                .filter(|n| n.ends_with(".patch"))
                .collect()
        })
        .unwrap_or_default();
    let last_mal = mal.last().cloned().unwrap_or(Value::Null);
    let rev_from = prior
        .as_ref()
        .map(|p| short(&p.rev)[..8].to_string())
        .unwrap_or("none".into());
    let title = format!(
        "bless: {} {} -> {} — {} advisory instance(s), caps {} -> {} sections, VT {}/{}",
        ctx.tool,
        rev_from,
        &e.rev[..8],
        instances.len(),
        before.len(),
        after.len(),
        s(&last_mal, &["detections", "malicious"]),
        s(&last_mal, &["detections", "total"]),
    );
    let mut body = String::new();
    body.push_str(&format!(
        "`{}` {} -> {} on `{}`.\n\n",
        ctx.tool,
        prior
            .as_ref()
            .map(|p| p.rev.clone())
            .unwrap_or("none".into()),
        e.rev,
        ctx.branch
    ));
    body.push_str(&format!(
        "- **Lock:** {}\n",
        s(&header, &["lockProvenance"])
    ));
    if !patches.is_empty() {
        body.push_str(&format!(
            "- **Patches:** `tools/patches/{}/` — {}\n",
            ctx.tool,
            patches.join(", ")
        ));
    }
    body.push_str(&format!(
        "- **Digest:** `{}` (producer run {producer}).\n",
        e.sha
    ));
    body.push_str(&format!(
        "- **caps:** {}; {} -> {} sections; added: {}; removed: {}.\n",
        caps_header(&caps, "seed").unwrap_or("no caps.toml".into()),
        before.len(),
        after.len(),
        if added.is_empty() {
            "none".to_string()
        } else {
            added
                .iter()
                .map(|x| format!("`{x}`"))
                .collect::<Vec<_>>()
                .join(", ")
        },
        if removed.is_empty() {
            "none".to_string()
        } else {
            removed
                .iter()
                .map(|x| format!("`{x}`"))
                .collect::<Vec<_>>()
                .join(", ")
        },
    ));
    body.push_str(&format!(
        "- **vuln:** {} instance(s){} — scanner {} {} @ advisory-db {}.\n",
        instances.len(),
        if instances.is_empty() {
            String::new()
        } else {
            format!(": {}", instances.join("; "))
        },
        s(&header, &["scanner", "version"]),
        short(&s(&header, &["scanner", "digest"])),
        short(&s(&header, &["scanner", "db", "version"])),
    ));
    body.push_str(&format!(
        "- **mal:** VT {}/{} on {}, sandbox {} ({}).\n",
        s(&last_mal, &["detections", "malicious"]),
        s(&last_mal, &["detections", "total"]),
        s(&last_mal, &["panelDate"]),
        s(&last_mal, &["sandbox", "state"]),
        s(&last_mal, &["source"]),
    ));
    body.push_str("\nGenerated by `cargo xtask candidate-advance summary` from the evidence directory; the gate table on this PR is the verdict.\n");
    let outcome = ToolOutcome {
        tool: ctx.tool.clone(),
        target: ctx.target.clone(),
        caps_added: added.len(),
        malicious: s(&last_mal, &["detections", "malicious"]).parse().ok(),
    };
    Ok((title, body, outcome))
}

// ---------- auto: the stages as one command ----------

/// A batch may land with nobody reading the evidence only when every move is this old: past the
/// window in which a broken or malicious release is usually noticed and yanked. The proposal
/// soak (SOAK_DAYS) is lower because a human still reads that evidence.
pub(crate) const AUTO_AGE_DAYS: i64 = 30;
/// Low churn: a batch that moves more lock entries than this is a human read, however old.
pub(crate) const AUTO_MAX_MOVES: usize = 10;

/// One lock entry a batch moves; `from` is None for a name the lock did not have.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Move {
    pub tool: String,
    pub name: String,
    pub from: Option<String>,
    pub to: String,
    pub age_days: Option<i64>,
}

/// What the evidence says about one (tool, target) after its stages ran.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ToolOutcome {
    pub tool: String,
    pub target: String,
    pub caps_added: usize,
    pub malicious: Option<u64>,
}

/// Same major, same minor, newer patch, no pre-release: the only move eligible without a reader.
fn patch_level(from: &str, to: &str) -> bool {
    let v = |x: &str| -> Option<(u64, u64, u64)> {
        let core = x.split(['-', '+']).next()?;
        let mut it = core.split('.').map(|p| p.parse::<u64>().ok());
        Some((it.next()??, it.next()??, it.next()??))
    };
    match (v(from), v(to)) {
        (Some(a), Some(b)) => a.0 == b.0 && a.1 == b.1 && b.2 > a.2 && !to.contains('-'),
        _ => false,
    }
}

/// The lock entries `new` moves relative to `old`, per name.
pub(crate) fn lock_moves(tool: &str, old: &str, new: &str) -> Vec<Move> {
    use std::collections::{BTreeMap, BTreeSet};
    let versions = |text: &str| {
        let mut m: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        for r in crate::freeze::lock_records(text) {
            m.entry(r.name).or_default().insert(r.version);
        }
        m
    };
    let (o, n) = (versions(old), versions(new));
    let mut out = Vec::new();
    for (name, nv) in &n {
        let ov = o.get(name).cloned().unwrap_or_default();
        let gone: Vec<&String> = ov.difference(nv).collect();
        for to in nv.difference(&ov) {
            out.push(Move {
                tool: tool.to_string(),
                name: name.clone(),
                from: gone.first().map(|s| s.to_string()),
                to: to.clone(),
                age_days: None,
            });
        }
    }
    out
}

/// Every reason a batch is NOT auto-eligible; empty means it is. Eligible: every move a
/// patch-level step of a name the lock already had, at least AUTO_AGE_DAYS old; at most
/// AUTO_MAX_MOVES moves; no capability section added; VT 0 malicious; the gate passed; and no
/// statement (ack) added on the branch, so nothing needed a human decision.
pub(crate) fn auto_eligibility(
    moves: &[Move],
    tools: &[ToolOutcome],
    gate_ok: Option<bool>,
    acks_changed: bool,
) -> Vec<String> {
    let mut why = Vec::new();
    if moves.len() > AUTO_MAX_MOVES {
        why.push(format!(
            "{} lock moves (more than {AUTO_MAX_MOVES})",
            moves.len()
        ));
    }
    for m in moves {
        match &m.from {
            None => why.push(format!(
                "{}: {} {} is a name the lock did not have",
                m.tool, m.name, m.to
            )),
            Some(f) if !patch_level(f, &m.to) => why.push(format!(
                "{}: {} {f} -> {} is not a patch-level step",
                m.tool, m.name, m.to
            )),
            Some(_) => {}
        }
        match m.age_days {
            Some(a) if a >= AUTO_AGE_DAYS => {}
            Some(a) => why.push(format!(
                "{}: {} {} is {a}d old (unattended needs {AUTO_AGE_DAYS}d)",
                m.tool, m.name, m.to
            )),
            None => why.push(format!("{}: {} {} age unknown", m.tool, m.name, m.to)),
        }
    }
    for t in tools {
        if t.caps_added > 0 {
            why.push(format!(
                "{} {}: {} capability section(s) added",
                t.tool, t.target, t.caps_added
            ));
        }
        match t.malicious {
            Some(0) => {}
            Some(n) => why.push(format!("{} {}: VT {n} malicious", t.tool, t.target)),
            None => why.push(format!("{} {}: no VT record", t.tool, t.target)),
        }
    }
    match gate_ok {
        Some(true) => {}
        Some(false) => why.push("the gate did not pass".into()),
        None => why.push("no gate verdict".into()),
    }
    if acks_changed {
        why.push("the branch adds statements (acks): a human decided something".into());
    }
    why
}

/// Main's pinned windows cargo-audit: the vuln stage's instrument, never the branch's own pin.
/// Fetched from the `tools` release into a new private directory (`private_dir`), refused if
/// anything else is in it, held open without write or delete sharing from hashing through
/// execution, then checked against main's digest AND its SLSA provenance exactly as fetch-tools
/// checks it.
struct Auditor {
    exe: PathBuf,
    _hold: std::fs::File,
}

#[cfg(windows)]
fn hold_read_only(p: &Path) -> std::io::Result<std::fs::File> {
    use std::os::windows::fs::OpenOptionsExt;
    // FILE_SHARE_READ only: others may read or execute it, none may write, rename or delete.
    std::fs::OpenOptions::new().read(true).share_mode(1).open(p)
}

#[cfg(not(windows))]
fn hold_read_only(p: &Path) -> std::io::Result<std::fs::File> {
    std::fs::File::open(p)
}

/// A new directory only the current user (with SYSTEM and Administrators) can open: under the
/// per-user local app data rather than TEMP, with inherited ACEs removed and the DACL checked
/// before anything is put in it. `create_dir`, not `create_dir_all`: one that exists is not ours.
#[cfg(windows)]
fn private_dir(label: &str) -> Result<PathBuf, String> {
    let base = std::env::var_os("LOCALAPPDATA")
        .map(PathBuf::from)
        .ok_or("LOCALAPPDATA is unset")?
        .join("hp-thermal");
    std::fs::create_dir_all(&base).map_err(|e| format!("{}: {e}", base.display()))?;
    let nonce = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let dir = base.join(format!("{label}-{}-{nonce}", std::process::id()));
    std::fs::create_dir(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    let who = run_capture("whoami", &["/user", "/fo", "csv", "/nh"])?;
    let sid = who
        .trim()
        .rsplit(',')
        .next()
        .map(|x| x.trim_matches('"').to_string())
        .filter(|x| x.starts_with("S-1-"))
        .ok_or_else(|| format!("cannot read the current user's SID from `{}`", who.trim()))?;
    let d = dir.to_string_lossy().into_owned();
    // SYSTEM, Administrators, the current user; nothing inherited from the parent.
    run_capture(
        "icacls",
        &[
            &d,
            "/inheritance:r",
            "/grant:r",
            "*S-1-5-18:(OI)(CI)F",
            "*S-1-5-32-544:(OI)(CI)F",
            &format!("*{sid}:(OI)(CI)F"),
        ],
    )?;
    let acl = run_capture("icacls", &[&d])?;
    let aces = acl.lines().filter(|l| l.contains(":(")).count();
    if aces != 3 {
        return Err(format!(
            "{d}: expected exactly 3 access entries after icacls, found {aces}"
        ));
    }
    Ok(dir)
}

#[cfg(not(windows))]
fn private_dir(label: &str) -> Result<PathBuf, String> {
    use std::os::unix::fs::DirBuilderExt;
    let nonce = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let dir = std::env::temp_dir().join(format!("{label}-{}-{nonce}", std::process::id()));
    std::fs::DirBuilder::new()
        .mode(0o700)
        .create(&dir)
        .map_err(|e| format!("{}: {e}", dir.display()))?;
    Ok(dir)
}

fn fetch_main_auditor() -> Result<Auditor, String> {
    use std::io::Read;
    git(&["fetch", "--quiet", "origin", "main"])?;
    let main_lock = git(&["show", "origin/main:tools/TOOLS.lock"])?;
    let e = tools_lock_entry(&main_lock, "cargo-audit", "windows-x86_64")?;
    // The blessed tools link with /DEPENDENTLOADFLAG:0x800 (#304), so their imports resolve from
    // System32 only; the private directory covers the rest (runtime loads, swapping the exe).
    let dir = private_dir("candidate-advance-auditor")?;
    let asset = format!("cargo-audit-{}.exe", &e.sha[..12]);
    gh(&[
        "release",
        "download",
        STORE_TAG,
        "-p",
        &asset,
        "-D",
        &dir.to_string_lossy(),
    ])?;
    let names: Vec<String> = std::fs::read_dir(&dir)
        .map_err(|err| err.to_string())?
        .flatten()
        .map(|x| x.file_name().to_string_lossy().into_owned())
        .collect();
    if names != [asset.clone()] {
        return Err(format!(
            "the auditor directory holds {names:?}, not exactly {asset}"
        ));
    }
    let exe = dir.join(&asset);
    let mut hold = hold_read_only(&exe).map_err(|err| format!("{}: {err}", exe.display()))?;
    let mut bytes = Vec::new();
    hold.read_to_end(&mut bytes)
        .map_err(|err| err.to_string())?;
    let got = crate::sha256::sha256_hex(&bytes);
    if got != e.sha {
        return Err(format!(
            "fetched cargo-audit hashes {}, main pins {}; not used",
            short(&got),
            short(&e.sha)
        ));
    }
    let repo = gh(&[
        "repo",
        "view",
        "--json",
        "nameWithOwner",
        "--jq",
        ".nameWithOwner",
    ])?;
    let repo = repo.trim();
    let identity = format!(
        "^https://github\\.com/{}/\\.github/workflows/build-tools-pipeline\\.yml@refs/heads/(main|candidate/[A-Za-z0-9._/-]+)$",
        repo.replace('.', "\\.")
    );
    gh(&[
        "attestation",
        "verify",
        &exe.to_string_lossy(),
        "--repo",
        repo,
        "--cert-identity-regex",
        &identity,
        "--deny-self-hosted-runners",
    ])
    .map_err(|err| format!("no valid provenance attestation for {asset}: {err}"))?;
    println!(
        "  auditor: main's cargo-audit {} (digest and SLSA provenance verified)",
        short(&e.sha)
    );
    Ok(Auditor { exe, _hold: hold })
}

/// The open PR whose head is `branch`, or a new draft one.
fn ensure_pr(branch: &str, title: &str) -> Result<String, String> {
    let v = gh_json(&[
        "pr", "list", "--head", branch, "--state", "open", "--json", "number",
    ])?;
    if let Some(n) = v[0]["number"].as_u64() {
        return Ok(n.to_string());
    }
    let url = gh(&[
        "pr",
        "create",
        "--draft",
        "--base",
        "main",
        "--head",
        branch,
        "--title",
        title,
        "--body",
        "Evidence in progress (`cargo xtask candidate-advance auto`).",
    ])?;
    url.trim()
        .rsplit('/')
        .next()
        .filter(|n| n.chars().all(|c| c.is_ascii_digit()) && !n.is_empty())
        .map(str::to_string)
        .ok_or_else(|| format!("gh pr create printed no PR URL: {url}"))
}

/// The gate's verdict for exactly `head`: the candidate-eval.yml `pull_request` run on that
/// commit, with the PR's head re-checked before and after reading it. Some(pass) once that run
/// finished; None if it did not within `wait`. A PR whose head moved is an error.
fn gate_verdict(pr: &str, head: &str, wait: Duration) -> Result<Option<bool>, String> {
    let pr_head = || -> Result<String, String> {
        Ok(s(
            &gh_json(&["pr", "view", pr, "--json", "headRefOid"])?,
            &["headRefOid"],
        ))
    };
    let start = Instant::now();
    loop {
        if pr_head()? != head {
            return Err(format!("PR #{pr} no longer points at {}", short(head)));
        }
        let runs = gh_json(&[
            "run",
            "list",
            "--workflow",
            "candidate-eval.yml",
            "--commit",
            head,
            "--event",
            "pull_request",
            "--limit",
            "5",
            "--json",
            "databaseId,headSha,status,conclusion",
        ])?;
        // The NEWEST run for this commit decides, and only once it finished: an older completed
        // run is never read while a newer one is queued or running.
        let done = runs
            .as_array()
            .into_iter()
            .flatten()
            .filter(|r| s(r, &["headSha"]) == head)
            .max_by_key(|r| r["databaseId"].as_u64().unwrap_or(0))
            .filter(|r| s(r, &["status"]) == "completed")
            .map(|r| s(r, &["conclusion"]) == "success");
        if let Some(pass) = done {
            if pr_head()? != head {
                return Err(format!("PR #{pr} moved while its gate was read"));
            }
            return Ok(Some(pass));
        }
        if start.elapsed() > wait {
            return Ok(None);
        }
        std::thread::sleep(Duration::from_secs(30));
    }
}

/// Every check run on exactly `head`: Some(true) once all completed as success, neutral or
/// skipped; Some(false) once any completed otherwise; None if some were still running at `wait`.
fn checks_verdict(head: &str, wait: Duration) -> Result<Option<bool>, String> {
    let repo = gh(&[
        "repo",
        "view",
        "--json",
        "nameWithOwner",
        "--jq",
        ".nameWithOwner",
    ])?;
    let start = Instant::now();
    loop {
        let v = gh_json(&[
            "api",
            &format!(
                "repos/{}/commits/{head}/check-runs?per_page=100",
                repo.trim()
            ),
        ])?;
        let runs: Vec<&Value> = v["check_runs"].as_array().into_iter().flatten().collect();
        let failed = runs.iter().any(|r| {
            s(r, &["status"]) == "completed"
                && !matches!(
                    s(r, &["conclusion"]).as_str(),
                    "success" | "neutral" | "skipped"
                )
        });
        if failed {
            return Ok(Some(false));
        }
        if !runs.is_empty() && runs.iter().all(|r| s(r, &["status"]) == "completed") {
            return Ok(Some(true));
        }
        if start.elapsed() > wait {
            return Ok(None);
        }
        std::thread::sleep(Duration::from_secs(30));
    }
}

/// Paths a lock-fix bless may change: the rebuilt tools' locks, TOOLS.lock, and their evidence;
/// for an in-repo workspace (given as `@name`), only its own Cargo.lock. Anything else on the
/// branch is reported, and makes the batch not auto-eligible.
fn out_of_scope(changed: &str, tools: &[String]) -> Vec<String> {
    changed
        .split(['\0', '\n'])
        .filter(|p| !p.is_empty())
        .filter(|p| {
            *p != TOOLS_LOCK
                && !tools.iter().any(|t| match t.strip_prefix('@') {
                    // an in-repo workspace: only its own Cargo.lock
                    Some(w) => *p == format!("{w}/Cargo.lock"),
                    None => {
                        *p == format!("tools/locks/{t}.lock")
                            || p.starts_with(&format!("supply-chain/evidence/{t}/"))
                    }
                })
        })
        .map(str::to_string)
        .collect()
}

/// TOOLS.lock rows whose repo, rev or set of targets differ from main's, and digest changes on
/// tools this batch did not rebuild: a lock-fix bless moves only the rebuilt tools' digests.
fn tools_lock_drift(main: &str, head: &str, tools: &[String]) -> Vec<String> {
    let key = |l: &ToolLine| (l.name.clone(), l.target.clone());
    let (m, h) = (parse_tools_lock(main), parse_tools_lock(head));
    let mut why = Vec::new();
    let mk: Vec<_> = m.iter().map(key).collect();
    let hk: Vec<_> = h.iter().map(key).collect();
    if mk != hk {
        why.push("TOOLS.lock rows differ from main's (a tool or target added or removed)".into());
    }
    for a in &h {
        if let Some(b) = m.iter().find(|b| key(b) == key(a)) {
            if a.repo != b.repo || a.rev != b.rev {
                why.push(format!(
                    "TOOLS.lock moves {} {} to another repo or rev",
                    a.name, a.target
                ));
            }
            if a.sha != b.sha && !tools.contains(&a.name) {
                why.push(format!(
                    "TOOLS.lock moves {} {}, which this batch did not rebuild",
                    a.name, a.target
                ));
            }
        }
    }
    why
}

fn push(branch: &str) -> Result<(), String> {
    git(&["push", "--quiet", "-u", "origin", branch])?;
    Ok(())
}

struct AutoOpts {
    run: String,
    producer_run: Option<String>,
    submit_vt: bool,
    wait: Duration,
    producer_wait: Duration,
    panel_wait: Duration,
}

/// From a freeze-propose run to a bless PR with its evidence. Every write is a stage's own
/// (signed commits on a candidate/* branch, the raw payload upload); it never merges, never
/// touches main, and never submits to VT unless asked. It stops at the first exception.
fn stage_auto(o: &AutoOpts) -> Result<(), String> {
    if !git(&["status", "--porcelain"])?.trim().is_empty() {
        return Err("the working tree has uncommitted changes".into());
    }
    git(&["fetch", "--quiet", "origin", "main"])?;
    let here = git(&["rev-parse", "--abbrev-ref", "HEAD"])?
        .trim()
        .to_string();
    let applied = |b: &str| -> bool {
        git(&["log", "--format=%s", &format!("origin/main..{b}")])
            .map(|l| {
                l.lines().any(|s| {
                    s.starts_with("freeze-apply:") && s.ends_with(&format!("run {})", o.run))
                })
            })
            .unwrap_or(false)
    };
    let branch = if here.starts_with("candidate/") && applied(&here) {
        println!(
            "# resuming {here}: it carries freeze-apply of run {}",
            o.run
        );
        here
    } else {
        let b = format!("candidate/auto-{}", o.run);
        git(&["checkout", "-q", "-b", &b, "origin/main"])?;
        println!("# {b} from origin/main");
        crate::freeze_apply::apply(&o.run, false)?;
        b
    };
    // The tools this batch rebuilds: every tool whose frozen lock the branch changed.
    // --no-renames: a rename lists both paths; -z: paths split on NUL, never on a newline.
    let changed = git(&[
        "diff",
        "--name-only",
        "--no-renames",
        "-z",
        "origin/main...HEAD",
        "--",
        "tools/locks",
    ])?;
    let tools: Vec<String> = changed
        .split('\0')
        .filter_map(|l| l.strip_prefix("tools/locks/")?.strip_suffix(".lock"))
        .map(str::to_string)
        .collect();
    // In-repo workspaces (freeze::IN_REPO_WORKSPACES) whose Cargo.lock the branch changed: no
    // producer or evidence stage; their judges are ci and vet, read below.
    let ws_paths: Vec<String> = crate::freeze::IN_REPO_WORKSPACES
        .iter()
        .map(|w| {
            crate::freeze::proposal_lock_path(w)
                .to_string_lossy()
                .replace('\\', "/")
        })
        .collect();
    let mut ws_args = vec![
        "diff",
        "--name-only",
        "--no-renames",
        "-z",
        "origin/main...HEAD",
        "--",
    ];
    ws_args.extend(ws_paths.iter().map(String::as_str));
    let workspaces: Vec<String> = git(&ws_args)?
        .split('\0')
        .filter(|p| !p.is_empty())
        .filter_map(|p| p.split('/').next().map(str::to_string))
        .collect();
    if tools.is_empty() && workspaces.is_empty() {
        return Err("the branch changes no tools/locks/*.lock and no in-repo Cargo.lock".into());
    }
    // The branch's locks must be exactly the run's verified proposal: a resumed branch is held to
    // what freeze-propose computed, not to whatever it carries now.
    let (_, proposed) = crate::freeze_apply::fetch_proposal(&o.run)?;
    let mut proposed_tools: Vec<String> = proposed.keys().cloned().collect();
    proposed_tools.sort();
    let mut have: Vec<String> = tools.iter().chain(workspaces.iter()).cloned().collect();
    have.sort();
    if proposed_tools != have {
        return Err(format!(
            "the branch changes locks for {have:?}; run {} proposed {proposed_tools:?}",
            o.run
        ));
    }
    for (t, text) in &proposed {
        let rel = crate::freeze::proposal_lock_path(t);
        if std::fs::read_to_string(&rel).map_err(|e| format!("{}: {e}", rel.display()))? != *text {
            return Err(format!(
                "{} is not run {}'s proposed lock",
                rel.display(),
                o.run
            ));
        }
    }
    let tools_text = std::fs::read_to_string(TOOLS_LOCK).map_err(|e| e.to_string())?;
    let ctxs: Vec<Ctx> = parse_tools_lock(&tools_text)
        .iter()
        .filter(|p| tools.contains(&p.name))
        .map(|p| Ctx {
            tool: p.name.clone(),
            target: p.target.clone(),
            branch: branch.clone(),
            no_commit: false,
        })
        .collect();
    println!(
        "# tools: {}",
        ctxs.iter()
            .map(|c| format!("{} {}", c.tool, c.target))
            .collect::<Vec<_>>()
            .join(", ")
    );
    push(&branch)?;
    let pr = ensure_pr(
        &branch,
        &format!(
            "candidate: {} (freeze-propose run {})",
            tools.join(", "),
            o.run
        ),
    )?;
    println!("# PR #{pr}");
    let producer = match &o.producer_run {
        _ if ctxs.is_empty() => String::new(),
        Some(id) => id.clone(),
        None => {
            require_pushed(&branch)?;
            let id = dispatch("build-tools.yml", &branch, &[])?;
            println!("# producer run {id} dispatched");
            id
        }
    };
    // The producer's jobs deploy to the tools-publish environment, which waits for the
    // maintainer's approval: wait_run reports each held job.
    let auditor = if ctxs.is_empty() {
        None
    } else {
        let c = wait_run(&producer, o.producer_wait)?;
        if c != "success" {
            return Err(format!("producer run {producer} concluded `{c}`"));
        }
        Some(fetch_main_auditor()?)
    };
    let reason = format!("freeze-apply of freeze-propose run {}", o.run);
    let provenance = format!(
        "frozen by freeze-propose run {} (#405), applied with freeze-apply",
        o.run
    );
    // Each stage for every tool before the next stage: a stop that needs a maintainer (most
    // often a digest VT has never seen) then comes after everything else is recorded.
    for ctx in &ctxs {
        println!("## digest: {} {}", ctx.tool, ctx.target);
        stage_digest(ctx, &producer, Some(&reason))?;
    }
    push(&branch)?;
    for ctx in &ctxs {
        println!("## vuln: {} {}", ctx.tool, ctx.target);
        let exe = &auditor.as_ref().ok_or("no auditor")?.exe;
        stage_vuln(ctx, exe, &provenance)?;
    }
    push(&branch)?;
    for ctx in &ctxs {
        println!("## caps: {} {}", ctx.tool, ctx.target);
        stage_caps(ctx, None, None, o.wait)?;
        push(&branch)?;
    }
    for ctx in &ctxs {
        println!("## mal: {} {}", ctx.tool, ctx.target);
        stage_mal(ctx, !o.submit_vt, o.panel_wait, o.wait)?;
        push(&branch)?;
    }
    // One title and body for the batch, then the gate's verdict.
    let mut titles = Vec::new();
    let mut body = format!(
        "Built and recorded by `cargo xtask candidate-advance auto` from freeze-propose run {} (producer run {producer}).\n\n",
        o.run
    );
    let mut outcomes = Vec::new();
    for ctx in &ctxs {
        let (title, b, outcome) = summary_text(ctx)?;
        titles.push(title.trim_start_matches("bless: ").to_string());
        body.push_str(&format!("### {} {}\n\n{b}\n", ctx.tool, ctx.target));
        outcomes.push(outcome);
    }
    for w in &workspaces {
        let rel = crate::freeze::proposal_lock_path(w);
        let old = git(&[
            "show",
            &format!("origin/main:{}", rel.to_string_lossy().replace('\\', "/")),
        ])
        .unwrap_or_default();
        let new = std::fs::read_to_string(&rel).map_err(|e| e.to_string())?;
        titles.push(format!("{w} lock"));
        body.push_str(&format!(
            "### {w} (in-repo `{}`)\n\n{}\n\nJudged by ci and vet on this PR, not the tool gate.\n\n",
            rel.display(),
            crate::freeze_apply::lock_changes(&old, &new)
                .iter()
                .map(|c| format!("- {c}"))
                .collect::<Vec<_>>()
                .join("\n")
        ));
    }
    let title = format!("bless: {}", titles.join("; "));
    push(&branch)?;
    let head = require_pushed(&branch)?;
    let gate = if ctxs.is_empty() {
        None
    } else {
        println!("# waiting for the gate on PR #{pr} at {}", short(&head));
        gate_verdict(&pr, &head, o.wait)?
    };
    println!("# waiting for every check on {}", short(&head));
    let checks = checks_verdict(&head, o.wait)?;
    // Eligibility for an unattended landing: reported, never acted on.
    let mut moves = Vec::new();
    for t in tools.iter().chain(workspaces.iter()) {
        let rel = crate::freeze::proposal_lock_path(t)
            .to_string_lossy()
            .replace('\\', "/");
        let old = git(&["show", &format!("origin/main:{rel}")]).unwrap_or_default();
        let new = std::fs::read_to_string(&rel).map_err(|e| e.to_string())?;
        moves.extend(lock_moves(t, &old, &new));
    }
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    for m in &mut moves {
        m.age_days = crate::freeze::registry_version(&m.name, &m.to, now, 0)
            .ok()
            .map(|(a, _)| a);
    }
    let acks_changed = git(&[
        "diff",
        "--name-only",
        "--no-renames",
        "-z",
        "origin/main...HEAD",
        "--",
        "supply-chain/evidence",
    ])?
    .split('\0')
    .any(|l| l.ends_with("acks.jsonl"));
    // The tool gate judges the tools; every check on the head (ci, vet, scan, the gate itself)
    // judges the whole batch. A workspace-only batch has no tool gate to wait for.
    let verdict = match (ctxs.is_empty(), gate, checks) {
        (true, _, c) => c,
        (false, Some(true), Some(true)) => Some(true),
        (false, Some(false), _) | (false, _, Some(false)) => Some(false),
        _ => None,
    };
    let mut why = auto_eligibility(&moves, &outcomes, verdict, acks_changed);
    let changed_all = git(&[
        "diff",
        "--name-only",
        "--no-renames",
        "-z",
        "origin/main...HEAD",
    ])?;
    let mut in_scope: Vec<String> = tools.clone();
    in_scope.extend(workspaces.iter().map(|w| format!("@{w}")));
    for p in out_of_scope(&changed_all, &in_scope) {
        why.push(format!("the branch changes {p}, outside a lock-fix bless"));
    }
    let main_tools = git(&["show", "origin/main:tools/TOOLS.lock"])?;
    let head_tools = std::fs::read_to_string(TOOLS_LOCK).map_err(|e| e.to_string())?;
    why.extend(tools_lock_drift(&main_tools, &head_tools, &tools));
    body.push_str(&format!(
        "### Auto-eligibility\n\n{}\n",
        if why.is_empty() {
            format!(
                "AUTO-ELIGIBLE: every move is a patch-level step at least {AUTO_AGE_DAYS} days old, nothing was added on any axis, and nothing needed a statement."
            )
        } else {
            format!(
                "Not auto-eligible:\n{}",
                why.iter()
                    .map(|w| format!("- {w}"))
                    .collect::<Vec<_>>()
                    .join("\n")
            )
        }
    ));
    edit_pr(&pr, &title, &body)?;
    println!(
        "# gate: {}",
        match gate {
            Some(true) => "PASS",
            Some(false) => "FAIL: read the evidence comment on the PR",
            None => "not finished",
        }
    );
    if why.is_empty() {
        println!("# AUTO-ELIGIBLE");
    } else {
        println!("# not auto-eligible: {}", why.join("; "));
    }
    println!("# PR #{pr} is ready for review; candidate-advance never merges.");
    Ok(())
}

// ---------- entry ----------

pub fn run(args: &[String]) -> i32 {
    let usage = "usage: cargo xtask candidate-advance <status|digest|vuln|caps|mal|summary> --tool <name> [--target windows-x86_64] [--no-commit]\n\
                 \x20 digest  --run <producer run id> [--reason <text>: required when it records a revision]\n\
                 \x20 vuln    --auditor <digest-pinned cargo-audit exe> --lock-provenance <text>\n\
                 \x20 caps    [--seed <digest>] [--run <existing caps-measure run>] [--wait-minutes N]\n\
                 \x20 mal     [--no-submit] [--panel-wait-seconds N] [--wait-minutes N]\n\
                 \x20 summary [--pr <number>]\n\
                 \x20 auto    --run <freeze-propose run> [--producer-run <id>] [--submit-vt] [--producer-wait-minutes N] [--wait-minutes N]";
    let Some(stage) = args.get(1).map(String::as_str) else {
        eprintln!("{usage}");
        return 2;
    };
    let mut tool = String::new();
    let mut target = "windows-x86_64".to_string();
    let mut no_commit = false;
    let mut run_id: Option<String> = None;
    let mut auditor: Option<PathBuf> = None;
    let mut provenance = String::new();
    let mut seed: Option<String> = None;
    let mut no_submit = false;
    let mut panel_wait = 540u64;
    let mut wait_minutes = 60u64;
    let mut pr: Option<String> = None;
    let mut reason: Option<String> = None;
    let mut producer_run: Option<String> = None;
    let mut submit_vt = false;
    let mut producer_wait_minutes = 180u64;
    let mut it = args.iter().skip(2);
    while let Some(a) = it.next() {
        match a.as_str() {
            "--tool" => tool = it.next().cloned().unwrap_or_default(),
            "--target" => target = it.next().cloned().unwrap_or(target),
            "--no-commit" => no_commit = true,
            "--run" => run_id = it.next().cloned(),
            "--auditor" => auditor = it.next().map(PathBuf::from),
            "--lock-provenance" => provenance = it.next().cloned().unwrap_or_default(),
            "--seed" => seed = it.next().cloned(),
            "--no-submit" => no_submit = true,
            "--panel-wait-seconds" => {
                panel_wait = it.next().and_then(|v| v.parse().ok()).unwrap_or(panel_wait)
            }
            "--wait-minutes" => {
                wait_minutes = it
                    .next()
                    .and_then(|v| v.parse().ok())
                    .unwrap_or(wait_minutes)
            }
            "--pr" => pr = it.next().cloned(),
            "--reason" => reason = it.next().cloned(),
            "--producer-run" => producer_run = it.next().cloned(),
            "--submit-vt" => submit_vt = true,
            "--producer-wait-minutes" => {
                producer_wait_minutes = it
                    .next()
                    .and_then(|v| v.parse().ok())
                    .unwrap_or(producer_wait_minutes)
            }
            other => {
                eprintln!("candidate-advance: unknown argument {other}\n{usage}");
                return 2;
            }
        }
    }
    if stage == "auto" {
        let Some(run) = run_id else {
            eprintln!("candidate-advance auto: --run <freeze-propose run id> is required\n{usage}");
            return 2;
        };
        let o = AutoOpts {
            run,
            producer_run,
            submit_vt,
            wait: Duration::from_secs(wait_minutes * 60),
            producer_wait: Duration::from_secs(producer_wait_minutes * 60),
            panel_wait: Duration::from_secs(panel_wait),
        };
        return match stage_auto(&o) {
            Ok(()) => 0,
            Err(e) => {
                eprintln!("candidate-advance auto: stopped — {e}");
                1
            }
        };
    }
    if tool.is_empty() {
        eprintln!("candidate-advance: --tool is required\n{usage}");
        return 2;
    }
    let branch = match current_branch() {
        Ok(b) => b,
        Err(e) => {
            eprintln!("candidate-advance: {e}");
            return 2;
        }
    };
    let ctx = Ctx {
        tool,
        target,
        branch,
        no_commit,
    };
    let wait = Duration::from_secs(wait_minutes * 60);
    let res = match stage {
        "status" => stage_status(&ctx),
        "digest" => match run_id {
            Some(id) => stage_digest(&ctx, &id, reason.as_deref()),
            None => Err("digest needs --run <producer run id>".into()),
        },
        "vuln" => match auditor {
            Some(a) if !provenance.is_empty() => stage_vuln(&ctx, &a, &provenance),
            _ => Err("vuln needs --auditor <exe> and --lock-provenance <text>".into()),
        },
        "caps" => stage_caps(&ctx, seed.as_deref(), run_id.as_deref(), wait),
        "mal" => stage_mal(&ctx, no_submit, Duration::from_secs(panel_wait), wait),
        "summary" => stage_summary(&ctx, pr.as_deref()),
        other => Err(format!("unknown stage `{other}`\n{usage}")),
    };
    match res {
        Ok(()) => 0,
        Err(e) => {
            eprintln!("candidate-advance {stage}: {e}");
            1
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const LOCK: &str = "# TOOLS.lock\n#   name repo rev target sha256\n\
cargo-deny   EmbarkStudios/cargo-deny  aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa  windows-x86_64  1111111111111111111111111111111111111111111111111111111111111111  # v0.18\n\
cargo-vet mozilla/cargo-vet bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb windows-x86_64 0000000000000000000000000000000000000000000000000000000000000000 # candidate\n\
cargo-auditable  rust-secure-code/cargo-auditable  cccccccccccccccccccccccccccccccccccccccc  linux-x86_64  2222222222222222222222222222222222222222222222222222222222222222  # v0.7.7\n";

    #[test]
    #[cfg(windows)]
    fn the_auditor_directory_is_new_private_and_never_reused() {
        let a = private_dir("xtask-test-private").unwrap();
        let b = private_dir("xtask-test-private").unwrap();
        assert_ne!(a, b, "a second call gets a new directory");
        std::fs::write(a.join("probe"), b"x").expect("the current user can write it");
        let acl = run_capture("icacls", &[&a.to_string_lossy()]).unwrap();
        assert_eq!(acl.lines().filter(|l| l.contains(":(")).count(), 3, "{acl}");
        assert!(!acl.contains("(I)"), "no inherited entries: {acl}");
        let _ = std::fs::remove_dir_all(&a);
        let _ = std::fs::remove_dir_all(&b);
    }

    #[test]
    fn an_in_repo_workspace_may_change_only_its_own_lock() {
        let ws = vec!["@xtask".to_string()];
        assert_eq!(
            out_of_scope("xtask/Cargo.lock\0xtask/Cargo.toml\0app/Cargo.lock\0", &ws),
            ["xtask/Cargo.toml", "app/Cargo.lock"]
        );
    }

    #[test]
    fn a_lock_fix_bless_may_touch_only_its_locks_tools_lock_and_evidence() {
        let tools = vec!["cargo-deny".to_string()];
        let changed = "tools/TOOLS.lock\ntools/locks/cargo-deny.lock\nsupply-chain/evidence/cargo-deny/abc/vuln.jsonl\n\
                       .github/workflows/ci.yml\ntools/locks/cargo-vet.lock\nsupply-chain/evidence/cargo-vet/x/acks.jsonl\n";
        assert_eq!(
            out_of_scope(changed, &tools),
            [
                ".github/workflows/ci.yml",
                "tools/locks/cargo-vet.lock",
                "supply-chain/evidence/cargo-vet/x/acks.jsonl"
            ]
        );
        let row = |name: &str, rev: char, sha: char| {
            format!(
                "{name} o/r {} windows-x86_64 {}\n",
                rev.to_string().repeat(40),
                sha.to_string().repeat(64)
            )
        };
        let main = [row("cargo-deny", 'a', '1'), row("cargo-vet", 'b', '2')].concat();
        assert!(
            tools_lock_drift(
                &main,
                &[row("cargo-deny", 'a', '3'), row("cargo-vet", 'b', '2')].concat(),
                &tools
            )
            .is_empty()
        );
        let moved_rev = tools_lock_drift(
            &main,
            &[row("cargo-deny", 'c', '3'), row("cargo-vet", 'b', '2')].concat(),
            &tools,
        );
        assert!(
            moved_rev.iter().any(|w| w.contains("another repo or rev")),
            "{moved_rev:?}"
        );
        let other = tools_lock_drift(
            &main,
            &[row("cargo-deny", 'a', '1'), row("cargo-vet", 'b', '9')].concat(),
            &tools,
        );
        assert!(
            other.iter().any(|w| w.contains("did not rebuild")),
            "{other:?}"
        );
        let rows = tools_lock_drift(&main, &row("cargo-deny", 'a', '1'), &tools);
        assert!(rows.iter().any(|w| w.contains("rows differ")), "{rows:?}");
    }

    #[test]
    fn only_a_patch_step_in_the_same_minor_is_patch_level() {
        assert!(patch_level("1.0.150", "1.0.157"));
        assert!(patch_level("0.2.17", "0.2.19"));
        assert!(!patch_level("1.0.157", "1.0.150"), "not a downgrade");
        assert!(
            !patch_level("0.2.17", "0.3.0"),
            "a 0.x minor is a breaking line"
        );
        assert!(
            !patch_level("1.4.2", "1.5.0"),
            "a minor step is a human read"
        );
        assert!(!patch_level("2.5.8", "3.0.0"));
        assert!(!patch_level("1.0.0", "1.0.1-rc.1"), "no pre-release");
        assert!(!patch_level("x", "1.0.1"));
    }

    #[test]
    fn lock_moves_pair_each_new_version_with_the_one_it_replaced() {
        let reg = crate::freeze::CRATES_IO_SOURCE;
        let entry = |n: &str, v: &str| {
            format!("[[package]]\nname = \"{n}\"\nversion = \"{v}\"\nsource = \"{reg}\"\n\n")
        };
        let old = [
            entry("url", "2.5.8"),
            entry("serde_json", "1.0.150"),
            entry("memchr", "2.8.3"),
        ]
        .concat();
        let new = [
            entry("url", "2.5.9"),
            entry("serde_json", "1.0.157"),
            entry("memchr", "2.8.3"),
            entry("jiff", "0.2.46"),
        ]
        .concat();
        let mut m = lock_moves("t", &old, &new);
        m.sort_by(|a, b| a.name.cmp(&b.name));
        let got: Vec<(&str, Option<&str>, &str)> = m
            .iter()
            .map(|x| (x.name.as_str(), x.from.as_deref(), x.to.as_str()))
            .collect();
        assert_eq!(
            got,
            [
                ("jiff", None, "0.2.46"),
                ("serde_json", Some("1.0.150"), "1.0.157"),
                ("url", Some("2.5.8"), "2.5.9")
            ]
        );
    }

    #[test]
    fn auto_eligibility_needs_every_axis_clean_and_old_patch_moves() {
        let mv = |name: &str, from: Option<&str>, to: &str, age: Option<i64>| Move {
            tool: "t".into(),
            name: name.into(),
            from: from.map(str::to_string),
            to: to.into(),
            age_days: age,
        };
        let ok_tool = ToolOutcome {
            tool: "t".into(),
            target: "windows-x86_64".into(),
            caps_added: 0,
            malicious: Some(0),
        };
        let good = [mv("url", Some("2.5.8"), "2.5.9", Some(38))];
        assert!(
            auto_eligibility(&good, std::slice::from_ref(&ok_tool), Some(true), false).is_empty()
        );
        type Case<'a> = (Vec<Move>, ToolOutcome, Option<bool>, bool, &'a str);
        let cases: Vec<Case> = vec![
            (
                vec![mv("serde_json", Some("1.0.150"), "1.0.157", Some(22))],
                ok_tool.clone(),
                Some(true),
                false,
                "22d old",
            ),
            (
                vec![mv("jiff", None, "0.2.46", Some(90))],
                ok_tool.clone(),
                Some(true),
                false,
                "did not have",
            ),
            (
                vec![mv("x", Some("1.4.2"), "1.5.0", Some(90))],
                ok_tool.clone(),
                Some(true),
                false,
                "not a patch-level",
            ),
            (
                vec![mv("x", Some("1.0.0"), "1.0.1", None)],
                ok_tool.clone(),
                Some(true),
                false,
                "age unknown",
            ),
            (
                good.to_vec(),
                ToolOutcome {
                    caps_added: 2,
                    ..ok_tool.clone()
                },
                Some(true),
                false,
                "capability",
            ),
            (
                good.to_vec(),
                ToolOutcome {
                    malicious: Some(1),
                    ..ok_tool.clone()
                },
                Some(true),
                false,
                "malicious",
            ),
            (
                good.to_vec(),
                ToolOutcome {
                    malicious: None,
                    ..ok_tool.clone()
                },
                Some(true),
                false,
                "no VT record",
            ),
            (
                good.to_vec(),
                ok_tool.clone(),
                Some(false),
                false,
                "gate did not pass",
            ),
            (
                good.to_vec(),
                ok_tool.clone(),
                None,
                false,
                "no gate verdict",
            ),
            (
                good.to_vec(),
                ok_tool.clone(),
                Some(true),
                true,
                "statements",
            ),
        ];
        for (moves, tool, gate, acks, want) in cases {
            let why = auto_eligibility(&moves, &[tool], gate, acks);
            assert!(
                why.iter().any(|w| w.contains(want)),
                "want {want:?} in {why:?}"
            );
        }
        let many: Vec<Move> = (0..=AUTO_MAX_MOVES)
            .map(|i| mv(&format!("c{i}"), Some("1.0.0"), "1.0.1", Some(90)))
            .collect();
        assert!(
            auto_eligibility(&many, &[ok_tool], Some(true), false)
                .iter()
                .any(|w| w.contains("lock moves"))
        );
    }

    #[test]
    fn rewrite_replaces_one_row_and_realigns_the_table() {
        let new = "e".repeat(64);
        let out = rewrite_tools_lock(
            LOCK,
            "cargo-vet",
            "windows-x86_64",
            &new,
            "v0.10.3, producer run 42",
        )
        .unwrap();
        let rows = parse_tools_lock(&out);
        assert_eq!(rows.len(), 3);
        let vet = rows.iter().find(|r| r.name == "cargo-vet").unwrap();
        assert_eq!(vet.sha, new);
        assert_eq!(rows[0].sha, "1".repeat(64), "other rows untouched");
        assert!(
            out.lines()
                .any(|l| l.ends_with("# v0.10.3, producer run 42"))
        );
        assert!(
            out.starts_with("# TOOLS.lock\n#   name"),
            "comment lines kept verbatim"
        );
        // aligned: every data row's repo column starts at the same byte offset
        let offs: Vec<usize> = out
            .lines()
            .filter(|l| !l.starts_with('#'))
            .zip(rows.iter())
            .map(|(l, r)| l.find(r.repo.as_str()).unwrap())
            .collect();
        assert!(offs.iter().all(|o| *o == offs[0]), "{out}");
        assert!(
            rewrite_tools_lock(LOCK, "cargo-vet", "linux-x86_64", &new, "x").is_err(),
            "no such target"
        );
        assert!(rewrite_tools_lock(LOCK, "nope", "windows-x86_64", &new, "x").is_err());
    }

    #[test]
    fn producer_digest_requires_matching_repo_and_rev_and_uniqueness() {
        let e = ToolLine {
            name: "cargo-vet".into(),
            repo: "mozilla/cargo-vet".into(),
            rev: "b".repeat(40),
            target: "windows-x86_64".into(),
            sha: ZERO.into(),
        };
        let good = format!(
            "build\tTable\t2026-11-12T18:00:00.0000000Z cargo-vet  mozilla/cargo-vet  {}  windows-x86_64  {}  # v0.10.3\n",
            "b".repeat(40),
            "e".repeat(64)
        );
        assert_eq!(producer_digest(&good, &e).unwrap(), "e".repeat(64));
        let dup = format!("{good}{good}");
        assert_eq!(
            producer_digest(&dup, &e).unwrap(),
            "e".repeat(64),
            "same row twice is one digest"
        );
        let other_rev = good.replace(&"b".repeat(40), &"c".repeat(40));
        assert!(
            producer_digest(&other_rev, &e)
                .unwrap_err()
                .contains("wrong run")
        );
        let two = format!("{good}{}", good.replace(&"e".repeat(64), &"f".repeat(64)));
        assert!(
            producer_digest(&two, &e)
                .unwrap_err()
                .contains("conflicting")
        );
        assert!(producer_digest("nothing here\n", &e).is_err());
    }

    #[test]
    fn log_message_strips_job_step_timestamp_and_ansi() {
        let l = "evaluate\tGate\t\u{feff}2026-11-12T18:09:43.3743940Z \u{1b}[36;1mecho hi\u{1b}[0m";
        assert_eq!(log_message(l), "echo hi");
        assert_eq!(log_message("plain text"), "plain text");
    }

    #[test]
    fn mal_record_and_absence_are_read_from_the_monitor_log() {
        let d = "d".repeat(64);
        let rec = format!(
            "monitor\tLookup\t2026-11-12T19:00:00.0000000Z       record (mal.jsonl line for supply-chain/evidence/cargo-vet/{d}/): {{\"schema\":\"hp-thermal/evidence-mal/v1\",\"subject\":{{\"name\":\"cargo-vet\",\"sha256\":\"{d}\"}},\"detections\":{{\"malicious\":0,\"total\":71}}}}\n"
        );
        let v = mal_record_line(&rec, "cargo-vet", &d).unwrap();
        assert_eq!(v["detections"]["total"], 71);
        assert!(
            mal_record_line(&rec, "cargo-deny", &d).is_none(),
            "another tool's line is not ours"
        );
        let absent = format!(
            "monitor\tLookup\t2026-11-12T19:00:00.0000000Z ##[warning]tool:cargo-vet:windows-x86_64 ({d}): not in VT corpus - dispatch vt-submit.yml\n"
        );
        assert!(mal_absent(&absent, &d));
        assert!(!mal_absent(&rec, &d));
    }

    #[test]
    fn acks_bound_to_a_digest_are_dropped_and_unparseable_lines_kept() {
        let d = "d".repeat(64);
        let text = format!(
            "{{\"axis\":\"caps\",\"product\":{{\"name\":\"t\",\"digest\":\"{d}\"}}}}\n\
             {{\"axis\":\"vuln\",\"product\":{{\"name\":\"t\",\"package\":\"x\"}}}}\n\
             not json at all\n\
             {{\"axis\":\"mal\",\"product\":{{\"name\":\"t\",\"digest\":\"{}\"}}}}\n",
            "a".repeat(64)
        );
        let (kept, dropped) = acks_without_digest(&text, &d);
        assert_eq!(dropped, 1);
        assert_eq!(kept.lines().count(), 3);
        assert!(kept.contains("not json at all"));
    }

    #[test]
    fn caps_sections_and_headers() {
        let caps = "# subject: x; frozen tools/locks/x.lock sha256 abc\n# seed: def; cackle exit 0\n[common]\n[pkg.a]\nallow_unsafe = true\n[pkg.b-c]\n[api.net]\n";
        assert_eq!(
            caps_sections(caps),
            vec!["a".to_string(), "b-c".to_string()]
        );
        assert_eq!(caps_header(caps, "seed").unwrap(), "def; cackle exit 0");
        assert!(caps_header(caps, "generated").is_none());
    }
}
