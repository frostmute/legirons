use anyhow::{anyhow, Context, Result};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::fs::{self, File, OpenOptions};
use std::io::Read;
use std::os::fd::AsRawFd;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::thread;
use std::time::{Duration, SystemTime};
use uuid::Uuid;

const DEFAULT_MAX_AGE: Duration = Duration::from_secs(30 * 24 * 60 * 60);
const MAX_METADATA_BYTES: u64 = 64 * 1024;
const LOCK_FILE_NAME: &str = "run.lock";
const TAIL_READ_BUF_BYTES: usize = 8 * 1024;

#[derive(Debug, Clone)]
pub struct PruneOptions {
    pub older_than: Option<Duration>,
    pub keep: Option<usize>,
    pub dry_run: bool,
}

impl PruneOptions {
    pub fn from_cli(older_than: Option<&str>, keep: Option<usize>, dry_run: bool) -> Result<Self> {
        let older_than = match older_than {
            Some(spec) => Some(parse_duration(spec)?),
            None if keep.is_none() => Some(DEFAULT_MAX_AGE),
            None => None,
        };
        Ok(Self {
            older_than,
            keep,
            dry_run,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SkippedRun {
    pub path: PathBuf,
    pub reason: String,
}

#[derive(Debug, Default)]
pub struct PruneReport {
    pub removed: Vec<PathBuf>,
    pub would_remove: Vec<PathBuf>,
    pub kept: Vec<PathBuf>,
    pub skipped: Vec<SkippedRun>,
}

#[derive(Debug, Clone, Serialize)]
pub struct RunSummary {
    pub run_id: String,
    pub start_ts: Option<String>,
    pub command: Option<String>,
    pub args: Vec<String>,
    pub cwd: Option<String>,
    pub status: String,
    pub exit_code: Option<i32>,
    pub live: bool,
    pub approvals: usize,
    pub denials: usize,
    pub mcp_calls: usize,
    pub corrupt_lines: usize,
}

#[derive(Debug, Clone, Serialize)]
pub struct RunDetail {
    pub run_id: String,
    pub path: PathBuf,
    pub metadata: Option<Value>,
    pub live: bool,
    pub status: String,
    pub exit_code: Option<i32>,
    pub approvals: usize,
    pub denials: usize,
    pub mcp_calls: usize,
    pub events: Vec<Value>,
    pub corrupt_lines: usize,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TailReport {
    pub emitted: usize,
    pub corrupt_lines: usize,
    pub saw_exit: bool,
}

/// Exclusive non-blocking advisory lock held for the lifetime of a supervised run.
pub struct RunLock {
    path: PathBuf,
    file: Option<File>,
}

impl RunLock {
    pub fn acquire(run_dir: &Path) -> Result<Self> {
        let path = run_dir.join(LOCK_FILE_NAME);
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(&path)
            .with_context(|| format!("failed to create run lock '{}'", path.display()))?;
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600))
            .with_context(|| format!("failed to set permissions on '{}'", path.display()))?;
        let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
        if rc != 0 {
            let err = std::io::Error::last_os_error();
            let _ = fs::remove_file(&path);
            return Err(err).context("failed to lock run directory");
        }
        Ok(Self {
            path,
            file: Some(file),
        })
    }

    pub fn release(&mut self) {
        if let Some(file) = self.file.take() {
            let _ = fs::remove_file(&self.path);
            drop(file);
        }
    }
}

impl Drop for RunLock {
    fn drop(&mut self) {
        self.release();
    }
}

#[derive(Deserialize)]
struct PartialMetadata {
    start_ts: Option<String>,
}

struct Candidate {
    path: PathBuf,
    name: String,
    timestamp: SystemTime,
    files: Vec<PathBuf>,
}

pub fn parse_duration(input: &str) -> Result<Duration> {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return Err(anyhow!("duration must not be empty"));
    }
    let split = trimmed
        .find(|ch: char| !ch.is_ascii_digit())
        .ok_or_else(|| anyhow!("duration '{trimmed}' must end with s, m, h, d, or w"))?;
    let (number_part, unit_part) = trimmed.split_at(split);
    if number_part.is_empty() {
        return Err(anyhow!("duration '{trimmed}' is missing a numeric value"));
    }
    let value: u64 = number_part
        .parse()
        .with_context(|| format!("invalid duration number '{number_part}'"))?;
    let multiplier: u64 = match unit_part {
        "s" => 1,
        "m" => 60,
        "h" => 60 * 60,
        "d" => 24 * 60 * 60,
        "w" => 7 * 24 * 60 * 60,
        _ => {
            return Err(anyhow!(
                "invalid duration unit '{unit_part}'; expected s, m, h, d, or w"
            ));
        }
    };
    let secs = value
        .checked_mul(multiplier)
        .ok_or_else(|| anyhow!("duration '{trimmed}' overflows"))?;
    Ok(Duration::from_secs(secs))
}

pub fn prune_runs(
    runs_root: &Path,
    options: &PruneOptions,
    now: SystemTime,
) -> Result<PruneReport> {
    let mut report = PruneReport::default();
    let root_meta = match fs::symlink_metadata(runs_root) {
        Ok(meta) => meta,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(report),
        Err(err) => {
            return Err(err).with_context(|| {
                format!("cannot inspect runs directory '{}'", runs_root.display())
            });
        }
    };
    if !root_meta.file_type().is_dir() {
        return Err(anyhow!(
            "runs directory '{}' is not a real directory",
            runs_root.display()
        ));
    }

    let mut candidates = Vec::new();
    for entry in fs::read_dir(runs_root)
        .with_context(|| format!("cannot read runs directory '{}'", runs_root.display()))?
    {
        let entry = match entry {
            Ok(entry) => entry,
            Err(err) => {
                report.skipped.push(SkippedRun {
                    path: runs_root.to_path_buf(),
                    reason: format!("failed to read directory entry: {err}"),
                });
                continue;
            }
        };
        let path = entry.path();
        let file_name = entry.file_name();
        let Some(name) = file_name.to_str() else {
            report.skipped.push(SkippedRun {
                path,
                reason: "non-UTF-8 entry name".to_owned(),
            });
            continue;
        };
        let meta = match fs::symlink_metadata(&path) {
            Ok(meta) => meta,
            Err(err) => {
                report.skipped.push(SkippedRun {
                    path,
                    reason: format!("cannot stat entry: {err}"),
                });
                continue;
            }
        };
        if meta.file_type().is_symlink() {
            report.skipped.push(SkippedRun {
                path,
                reason: "refusing to follow symlink".to_owned(),
            });
            continue;
        }
        if !meta.file_type().is_dir() {
            report.skipped.push(SkippedRun {
                path,
                reason: "not a run directory".to_owned(),
            });
            continue;
        }
        if Uuid::parse_str(name).is_err() {
            report.skipped.push(SkippedRun {
                path,
                reason: "directory name is not a UUID".to_owned(),
            });
            continue;
        }
        match inspect_run_dir(&path, &meta) {
            Ok(files) => {
                let timestamp = read_run_timestamp(&path, &meta);
                candidates.push(Candidate {
                    path,
                    name: name.to_owned(),
                    timestamp,
                    files,
                });
            }
            Err(reason) => report.skipped.push(SkippedRun { path, reason }),
        }
    }

    candidates.sort_by(|a, b| {
        b.timestamp
            .cmp(&a.timestamp)
            .then_with(|| b.name.cmp(&a.name))
    });

    let cutoff = options.older_than.and_then(|age| now.checked_sub(age));

    for (index, candidate) in candidates.into_iter().enumerate() {
        let protected_by_keep = options.keep.is_some_and(|keep| index < keep);
        let too_old = match cutoff {
            Some(cutoff) => candidate.timestamp <= cutoff,
            None => true,
        };
        let should_prune = !protected_by_keep && too_old;
        if !should_prune {
            report.kept.push(candidate.path);
            continue;
        }
        if options.dry_run {
            report.would_remove.push(candidate.path);
            continue;
        }
        match remove_run_dir(&candidate) {
            Ok(()) => report.removed.push(candidate.path),
            Err(reason) => report.skipped.push(SkippedRun {
                path: candidate.path,
                reason,
            }),
        }
    }

    Ok(report)
}

fn inspect_run_dir(
    run_dir: &Path,
    _dir_meta: &fs::Metadata,
) -> std::result::Result<Vec<PathBuf>, String> {
    let entries = fs::read_dir(run_dir).map_err(|err| format!("cannot read directory: {err}"))?;
    let mut files = Vec::new();
    for entry in entries {
        let entry = entry.map_err(|err| format!("cannot read entry: {err}"))?;
        let name = entry.file_name();
        let name_str = name
            .to_str()
            .ok_or_else(|| "unexpected non-UTF-8 entry inside run directory".to_owned())?;
        let entry_path = entry.path();
        let meta = fs::symlink_metadata(&entry_path)
            .map_err(|err| format!("cannot stat '{name_str}': {err}"))?;
        if meta.file_type().is_symlink() {
            return Err(format!(
                "refusing to prune directory containing symlink '{name_str}'"
            ));
        }
        match name_str {
            "control.sock" => return Err("run appears live (control.sock present)".to_owned()),
            "wrappers" => return Err("run appears live (wrappers directory present)".to_owned()),
            LOCK_FILE_NAME => {
                if !meta.file_type().is_file() {
                    return Err("run.lock is not a regular file".to_owned());
                }
                if is_lock_held(&entry_path)? {
                    return Err("run is live (run.lock held)".to_owned());
                }
                files.push(entry_path);
            }
            "metadata.json" | "events.jsonl" => {
                if !meta.file_type().is_file() {
                    return Err(format!("'{name_str}' is not a regular file"));
                }
                files.push(entry_path);
            }
            _ => {
                return Err(format!(
                    "unexpected entry '{name_str}' inside run directory"
                ));
            }
        }
    }
    Ok(files)
}

fn is_lock_held(path: &Path) -> std::result::Result<bool, String> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)
        .map_err(|err| format!("cannot open run.lock: {err}"))?;
    let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
    if rc == 0 {
        let _ = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_UN) };
        Ok(false)
    } else {
        let err = std::io::Error::last_os_error();
        if err.raw_os_error() == Some(libc::EWOULDBLOCK) {
            Ok(true)
        } else {
            Err(format!("cannot check run.lock: {err}"))
        }
    }
}

fn read_run_metadata_value(run_dir: &Path) -> Option<Value> {
    let metadata_path = run_dir.join("metadata.json");
    let file = open_private_readonly(&metadata_path).ok()?;
    let meta = file.metadata().ok()?;
    if !meta.file_type().is_file() || meta.len() > MAX_METADATA_BYTES {
        return None;
    }
    let mut text = String::new();
    file.take(MAX_METADATA_BYTES)
        .read_to_string(&mut text)
        .ok()?;
    serde_json::from_str::<Value>(&text).ok()
}

fn open_private_readonly(path: &Path) -> std::io::Result<File> {
    OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)
}

fn is_run_live(run_dir: &Path) -> bool {
    if fs::symlink_metadata(run_dir.join("control.sock")).is_ok() {
        return true;
    }
    if fs::symlink_metadata(run_dir.join("wrappers")).is_ok() {
        return true;
    }
    let lock_path = run_dir.join(LOCK_FILE_NAME);
    if fs::symlink_metadata(&lock_path).is_ok() {
        return is_lock_held(&lock_path).unwrap_or(true);
    }
    false
}

fn parse_events_file(run_dir: &Path) -> (Vec<Value>, usize) {
    let path = run_dir.join("events.jsonl");
    let Ok(mut file) = open_private_readonly(&path) else {
        return (Vec::new(), 0);
    };
    let mut raw = Vec::new();
    if file.read_to_end(&mut raw).is_err() {
        return (Vec::new(), 1);
    }
    let mut events = Vec::new();
    let mut corrupt = 0;
    for chunk in raw.split(|&byte| byte == b'\n') {
        let trimmed = chunk.strip_suffix(b"\r").unwrap_or(chunk);
        if trimmed.iter().all(|byte| byte.is_ascii_whitespace()) {
            continue;
        }
        match serde_json::from_slice::<Value>(trimmed) {
            Ok(value) => events.push(value),
            Err(_) => corrupt += 1,
        }
    }
    (events, corrupt)
}

fn summarize_events(events: &[Value], live: bool) -> (String, Option<i32>, usize, usize, usize) {
    let mut approvals = 0;
    let mut denials = 0;
    let mut mcp_calls = 0;
    let mut exit_status: Option<String> = None;
    let mut exit_code: Option<i32> = None;

    for event in events {
        match event.get("type").and_then(Value::as_str) {
            Some("approval.required") => approvals += 1,
            Some("tool.deny") => denials += 1,
            Some("mcp.completed") => mcp_calls += 1,
            Some("process.exit") => {
                exit_status = event
                    .get("status")
                    .and_then(Value::as_str)
                    .map(str::to_owned);
                exit_code = event
                    .get("exit_code")
                    .and_then(Value::as_i64)
                    .and_then(|code| i32::try_from(code).ok());
            }
            _ => {}
        }
    }

    let status = if let Some(code) = exit_code {
        format!("exit {code}")
    } else if let Some(raw_status) = exit_status {
        raw_status
    } else if live {
        "live".to_owned()
    } else {
        "incomplete".to_owned()
    };
    (status, exit_code, approvals, denials, mcp_calls)
}

fn collect_run_dirs(runs_root: &Path) -> Result<Vec<(String, PathBuf, SystemTime)>> {
    let root_meta = match fs::symlink_metadata(runs_root) {
        Ok(meta) => meta,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(err) => {
            return Err(err).with_context(|| {
                format!("cannot inspect runs directory '{}'", runs_root.display())
            });
        }
    };
    if !root_meta.file_type().is_dir() {
        return Err(anyhow!(
            "runs directory '{}' is not a real directory",
            runs_root.display()
        ));
    }

    let mut runs = Vec::new();
    for entry in fs::read_dir(runs_root)
        .with_context(|| format!("cannot read runs directory '{}'", runs_root.display()))?
    {
        let Ok(entry) = entry else {
            continue;
        };
        let file_name = entry.file_name();
        let Some(name) = file_name.to_str() else {
            continue;
        };
        if Uuid::parse_str(name).is_err() {
            continue;
        }
        let path = entry.path();
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
            continue;
        }
        let ts = read_run_timestamp(&path, &meta);
        runs.push((name.to_owned(), path, ts));
    }

    runs.sort_by(|a, b| b.2.cmp(&a.2).then_with(|| b.0.cmp(&a.0)));
    Ok(runs)
}

pub fn list_runs(runs_root: &Path, limit: Option<usize>) -> Result<Vec<RunSummary>> {
    let mut dirs = collect_run_dirs(runs_root)?;
    if let Some(limit) = limit {
        dirs.truncate(limit);
    }

    let mut summaries = Vec::with_capacity(dirs.len());
    for (run_id, path, _) in dirs {
        let metadata = read_run_metadata_value(&path);
        let live = is_run_live(&path);
        let (events, corrupt_lines) = parse_events_file(&path);
        let (status, exit_code, approvals, denials, mcp_calls) = summarize_events(&events, live);
        let start_ts = metadata
            .as_ref()
            .and_then(|value| value.get("start_ts"))
            .and_then(Value::as_str)
            .map(str::to_owned);
        let command = metadata
            .as_ref()
            .and_then(|value| value.get("command"))
            .and_then(Value::as_str)
            .map(str::to_owned);
        let args = metadata
            .as_ref()
            .and_then(|value| value.get("args"))
            .and_then(Value::as_array)
            .map(|items| {
                items
                    .iter()
                    .filter_map(Value::as_str)
                    .map(str::to_owned)
                    .collect()
            })
            .unwrap_or_default();
        let cwd = metadata
            .as_ref()
            .and_then(|value| value.get("cwd"))
            .and_then(Value::as_str)
            .map(str::to_owned);

        summaries.push(RunSummary {
            run_id,
            start_ts,
            command,
            args,
            cwd,
            status,
            exit_code,
            live,
            approvals,
            denials,
            mcp_calls,
            corrupt_lines,
        });
    }
    Ok(summaries)
}

pub fn resolve_run_dir(runs_root: &Path, selector: &str) -> Result<(String, PathBuf)> {
    let trimmed = selector.trim();
    if trimmed.is_empty() {
        return Err(anyhow!("run selector must not be empty"));
    }
    if trimmed == "latest" {
        let dirs = collect_run_dirs(runs_root)?;
        let Some((run_id, path, _)) = dirs.into_iter().next() else {
            return Err(anyhow!("no runs found in '{}'", runs_root.display()));
        };
        return Ok((run_id, path));
    }
    if trimmed == "." || trimmed == ".." || trimmed.contains('/') || trimmed.contains('\\') {
        return Err(anyhow!("invalid run selector '{trimmed}'"));
    }

    let exact_path = runs_root.join(trimmed);
    if let Ok(meta) = fs::symlink_metadata(&exact_path) {
        if meta.file_type().is_symlink() {
            return Err(anyhow!("refusing to follow symlink for run '{trimmed}'"));
        }
        if meta.file_type().is_dir() && Uuid::parse_str(trimmed).is_ok() {
            return Ok((trimmed.to_owned(), exact_path));
        }
    }

    let mut matches: Vec<(String, PathBuf)> = collect_run_dirs(runs_root)?
        .into_iter()
        .filter(|(name, _, _)| name.starts_with(trimmed))
        .map(|(name, path, _)| (name, path))
        .collect();
    match matches.len() {
        0 => Err(anyhow!(
            "no run matching '{trimmed}' in '{}'",
            runs_root.display()
        )),
        1 => Ok(matches.remove(0)),
        count => Err(anyhow!(
            "run selector '{trimmed}' is ambiguous ({count} matches)"
        )),
    }
}

pub fn show_run(runs_root: &Path, selector: &str) -> Result<RunDetail> {
    let (run_id, path) = resolve_run_dir(runs_root, selector)?;
    let metadata = read_run_metadata_value(&path);
    let live = is_run_live(&path);
    let (events, corrupt_lines) = parse_events_file(&path);
    let (status, exit_code, approvals, denials, mcp_calls) = summarize_events(&events, live);
    Ok(RunDetail {
        run_id,
        path,
        metadata,
        live,
        status,
        exit_code,
        approvals,
        denials,
        mcp_calls,
        events,
        corrupt_lines,
    })
}

pub fn tail_run<F>(
    runs_root: &Path,
    selector: &str,
    follow: bool,
    poll_interval: Duration,
    max_idle_polls: Option<usize>,
    mut on_event: F,
) -> Result<TailReport>
where
    F: FnMut(&Value) -> Result<()>,
{
    let (_run_id, path) = resolve_run_dir(runs_root, selector)?;
    let events_path = path.join("events.jsonl");
    let mut file = open_private_readonly(&events_path)
        .with_context(|| format!("cannot open events log '{}'", events_path.display()))?;
    let mut buf = [0u8; TAIL_READ_BUF_BYTES];
    let mut pending = Vec::new();
    let mut report = TailReport::default();
    let mut idle_polls = 0usize;

    loop {
        let read_bytes = file
            .read(&mut buf)
            .with_context(|| format!("failed reading '{}'", events_path.display()))?;
        if read_bytes > 0 {
            idle_polls = 0;
            pending.extend_from_slice(&buf[..read_bytes]);
            while let Some(newline_pos) = pending.iter().position(|&byte| byte == b'\n') {
                let mut line: Vec<u8> = pending.drain(..=newline_pos).collect();
                line.pop();
                let trimmed = line.strip_suffix(b"\r").unwrap_or(&line);
                if trimmed.iter().all(|byte| byte.is_ascii_whitespace()) {
                    continue;
                }
                match serde_json::from_slice::<Value>(trimmed) {
                    Ok(value) => {
                        if value.get("type").and_then(Value::as_str) == Some("process.exit") {
                            report.saw_exit = true;
                        }
                        on_event(&value)?;
                        report.emitted += 1;
                    }
                    Err(_) => report.corrupt_lines += 1,
                }
            }
            continue;
        }

        if !follow || report.saw_exit {
            if !pending.iter().all(|byte| byte.is_ascii_whitespace()) {
                report.corrupt_lines += 1;
            }
            break;
        }

        idle_polls += 1;
        if max_idle_polls.is_some_and(|limit| idle_polls >= limit) {
            if !pending.iter().all(|byte| byte.is_ascii_whitespace()) {
                report.corrupt_lines += 1;
            }
            break;
        }
        thread::sleep(poll_interval);
    }

    Ok(report)
}

pub fn format_event_line(event: &Value) -> String {
    let ts = event.get("ts").and_then(Value::as_str).unwrap_or("-");
    let kind = event
        .get("type")
        .and_then(Value::as_str)
        .unwrap_or("unknown");
    let field_str = |key: &str| event.get(key).and_then(Value::as_str).unwrap_or("-");

    let detail = match kind {
        "process.start" => format!(
            "pid={} cmd={} cwd={}",
            event.get("pid").and_then(Value::as_u64).unwrap_or(0),
            field_str("command"),
            field_str("cwd")
        ),
        "process.exit" => match event.get("exit_code").and_then(Value::as_i64) {
            Some(code) => format!("status={} exit_code={code}", field_str("status")),
            None => format!("status={}", field_str("status")),
        },
        "process.signal" => format!("signal={}", field_str("signal")),
        "tool.request" => {
            let argv = event
                .get("argv")
                .and_then(Value::as_array)
                .map(|items| {
                    items
                        .iter()
                        .filter_map(Value::as_str)
                        .collect::<Vec<_>>()
                        .join(" ")
                })
                .unwrap_or_default();
            format!("{} {} ({argv})", field_str("tool"), field_str("operation"))
        }
        "tool.allow" => match event.get("approval_id").and_then(Value::as_str) {
            Some(id) => format!(
                "{} {} approval={id}",
                field_str("tool"),
                field_str("operation")
            ),
            None => format!("{} {}", field_str("tool"), field_str("operation")),
        },
        "tool.deny" => format!(
            "{} {} rule={} reason={}",
            field_str("tool"),
            field_str("operation"),
            field_str("rule_id"),
            field_str("reason")
        ),
        "mcp.completed" => format!(
            "request={} outcome={} elapsed_ms={}",
            field_str("request_id"),
            field_str("outcome"),
            event.get("elapsed_ms").and_then(Value::as_u64).unwrap_or(0)
        ),
        "approval.required" | "approval.activated" => format!(
            "id={} rule={} {} {}",
            field_str("approval_id"),
            field_str("rule_id"),
            field_str("tool"),
            field_str("operation")
        ),
        "approval.approved" | "approval.killed" => format!(
            "id={} source={}",
            field_str("approval_id"),
            field_str("source")
        ),
        "approval.denied" => match event.get("source").and_then(Value::as_str) {
            Some(source) => format!(
                "id={} source={source} reason={}",
                field_str("approval_id"),
                field_str("reason")
            ),
            None => format!(
                "id={} reason={}",
                field_str("approval_id"),
                field_str("reason")
            ),
        },
        "approval.expired" => format!("id={}", field_str("approval_id")),
        "approval.cancelled" => format!(
            "id={} reason={}",
            field_str("approval_id"),
            field_str("reason")
        ),
        "run.kill_requested" => format!("source={}", field_str("source")),
        "supervisor.descendant_detected" => format!(
            "pgid={}",
            event
                .get("process_group")
                .and_then(Value::as_i64)
                .unwrap_or(0)
        ),
        "supervisor.cleanup" => format!(
            "pgid={} signal={} result={}",
            event
                .get("process_group")
                .and_then(Value::as_i64)
                .unwrap_or(0),
            field_str("signal"),
            field_str("result")
        ),
        _ => serde_json::to_string(event).unwrap_or_default(),
    };

    format!("{ts}  {kind:<30}  {detail}")
}

fn read_run_timestamp(run_dir: &Path, dir_meta: &fs::Metadata) -> SystemTime {
    let fallback = dir_meta.modified().unwrap_or(SystemTime::UNIX_EPOCH);
    let metadata_path = run_dir.join("metadata.json");
    let Ok(file) = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(&metadata_path)
    else {
        return fallback;
    };
    let Ok(meta) = file.metadata() else {
        return fallback;
    };
    if !meta.file_type().is_file() || meta.len() > MAX_METADATA_BYTES {
        return fallback;
    }
    let mut text = String::new();
    if file
        .take(MAX_METADATA_BYTES)
        .read_to_string(&mut text)
        .is_err()
    {
        return fallback;
    }
    let Ok(parsed) = serde_json::from_str::<PartialMetadata>(&text) else {
        return fallback;
    };
    let Some(start_ts) = parsed.start_ts else {
        return fallback;
    };
    let Ok(dt) = start_ts.parse::<jiff::Timestamp>() else {
        return fallback;
    };
    SystemTime::try_from(dt).unwrap_or(fallback)
}

fn remove_run_dir(candidate: &Candidate) -> std::result::Result<(), String> {
    // Re-check lock right before deleting files to minimize any race with another process.
    let lock_path = candidate.path.join(LOCK_FILE_NAME);
    let mut lock_file = None;
    if lock_path.exists() {
        let file = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(&lock_path)
            .map_err(|err| format!("cannot open run.lock: {err}"))?;
        let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
        if rc != 0 {
            return Err("run is live (run.lock held)".to_owned());
        }
        lock_file = Some(file);
    }
    for file_path in &candidate.files {
        match fs::remove_file(file_path) {
            Ok(()) => {}
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
            Err(err) => {
                return Err(format!("failed to remove '{}': {err}", file_path.display()));
            }
        }
    }
    drop(lock_file);
    fs::remove_dir(&candidate.path).map_err(|err| {
        format!(
            "failed to remove run directory '{}': {err}",
            candidate.path.display()
        )
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;

    fn make_run(root: &Path, id: &str, start_ts: &str) -> PathBuf {
        let dir = root.join(id);
        fs::create_dir(&dir).unwrap();
        let metadata = format!(r#"{{"run_id":"{id}","start_ts":"{start_ts}"}}"#);
        fs::write(dir.join("metadata.json"), metadata).unwrap();
        fs::write(dir.join("events.jsonl"), "{}\n").unwrap();
        dir
    }

    #[test]
    fn parses_durations_strictly() {
        assert_eq!(
            parse_duration("30d").unwrap(),
            Duration::from_secs(30 * 86_400)
        );
        assert_eq!(
            parse_duration("12h").unwrap(),
            Duration::from_secs(12 * 3_600)
        );
        assert_eq!(parse_duration("45m").unwrap(), Duration::from_secs(45 * 60));
        assert_eq!(parse_duration("15s").unwrap(), Duration::from_secs(15));
        assert_eq!(
            parse_duration("2w").unwrap(),
            Duration::from_secs(2 * 604_800)
        );
        assert!(parse_duration("").is_err());
        assert!(parse_duration("30").is_err());
        assert!(parse_duration("-5d").is_err());
        assert!(parse_duration("5y").is_err());
    }

    #[test]
    fn dry_run_and_prune_respect_age_and_keep() {
        let temp = tempfile::tempdir().unwrap();
        let old1 = make_run(
            temp.path(),
            &Uuid::new_v4().to_string(),
            "2026-01-01T00:00:00Z",
        );
        let old2 = make_run(
            temp.path(),
            &Uuid::new_v4().to_string(),
            "2026-06-01T00:00:00Z",
        );
        let recent = make_run(
            temp.path(),
            &Uuid::new_v4().to_string(),
            "2026-12-17T00:00:00Z",
        );
        let now = SystemTime::try_from("2026-12-18T00:00:00Z".parse::<jiff::Timestamp>().unwrap())
            .unwrap();

        let dry = prune_runs(
            temp.path(),
            &PruneOptions {
                older_than: Some(Duration::from_secs(30 * 86_400)),
                keep: Some(2),
                dry_run: true,
            },
            now,
        )
        .unwrap();
        assert_eq!(dry.would_remove, vec![old1.clone()]);
        assert_eq!(dry.kept.len(), 2);
        assert!(old1.exists());

        let report = prune_runs(
            temp.path(),
            &PruneOptions {
                older_than: Some(Duration::from_secs(30 * 86_400)),
                keep: Some(2),
                dry_run: false,
            },
            now,
        )
        .unwrap();
        assert_eq!(report.removed, vec![old1.clone()]);
        assert!(!old1.exists());
        assert!(old2.exists());
        assert!(recent.exists());
    }

    #[test]
    fn live_runs_are_never_pruned() {
        let temp = tempfile::tempdir().unwrap();
        let locked = make_run(
            temp.path(),
            &Uuid::new_v4().to_string(),
            "2020-01-01T00:00:00Z",
        );
        let _guard = RunLock::acquire(&locked).unwrap();

        let with_wrappers = make_run(
            temp.path(),
            &Uuid::new_v4().to_string(),
            "2020-01-01T00:00:00Z",
        );
        fs::create_dir(with_wrappers.join("wrappers")).unwrap();

        let with_socket = make_run(
            temp.path(),
            &Uuid::new_v4().to_string(),
            "2020-01-01T00:00:00Z",
        );
        let _listener =
            std::os::unix::net::UnixListener::bind(with_socket.join("control.sock")).unwrap();

        let now = SystemTime::now();
        let report = prune_runs(
            temp.path(),
            &PruneOptions {
                older_than: Some(Duration::from_secs(0)),
                keep: None,
                dry_run: false,
            },
            now,
        )
        .unwrap();
        assert!(report.removed.is_empty());
        assert_eq!(report.skipped.len(), 3);
        assert!(locked.exists());
        assert!(with_wrappers.exists());
        assert!(with_socket.exists());
    }

    #[test]
    fn symlinks_and_unexpected_contents_are_skipped() {
        let temp = tempfile::tempdir().unwrap();
        let target = tempfile::tempdir().unwrap();

        let symlink_run = temp.path().join(Uuid::new_v4().to_string());
        symlink(target.path(), &symlink_run).unwrap();

        let inner_symlink = make_run(
            temp.path(),
            &Uuid::new_v4().to_string(),
            "2020-01-01T00:00:00Z",
        );
        symlink(
            "/etc/hosts",
            inner_symlink.join("events.jsonl").with_file_name("extra"),
        )
        .unwrap();

        let unexpected = make_run(
            temp.path(),
            &Uuid::new_v4().to_string(),
            "2020-01-01T00:00:00Z",
        );
        fs::write(unexpected.join("notes.txt"), "keep me").unwrap();

        let non_uuid = temp.path().join("not-a-uuid");
        fs::create_dir(&non_uuid).unwrap();

        let report = prune_runs(
            temp.path(),
            &PruneOptions {
                older_than: Some(Duration::from_secs(0)),
                keep: None,
                dry_run: false,
            },
            SystemTime::now(),
        )
        .unwrap();
        assert!(report.removed.is_empty());
        assert_eq!(report.skipped.len(), 4);
        assert!(target.path().exists());
        assert!(symlink_run.symlink_metadata().is_ok());
        assert!(inner_symlink.exists());
        assert!(unexpected.exists());
        assert!(non_uuid.exists());
    }

    #[test]
    fn stale_unlocked_run_lock_allows_pruning() {
        let temp = tempfile::tempdir().unwrap();
        let stale = make_run(
            temp.path(),
            &Uuid::new_v4().to_string(),
            "2020-01-01T00:00:00Z",
        );
        fs::write(stale.join(LOCK_FILE_NAME), "").unwrap();

        let report = prune_runs(
            temp.path(),
            &PruneOptions {
                older_than: Some(Duration::from_secs(0)),
                keep: None,
                dry_run: false,
            },
            SystemTime::now(),
        )
        .unwrap();
        assert_eq!(report.removed, vec![stale.clone()]);
        assert!(!stale.exists());
    }

    #[test]
    fn list_runs_orders_newest_first_counts_events_and_skips_invalid() {
        let temp = tempfile::tempdir().unwrap();
        let older_id = Uuid::new_v4().to_string();
        let newer_id = Uuid::new_v4().to_string();

        let older = temp.path().join(&older_id);
        fs::create_dir(&older).unwrap();
        fs::write(
            older.join("metadata.json"),
            format!(
                r#"{{"run_id":"{older_id}","command":"claude","args":["--help"],"cwd":"/tmp/a","start_ts":"2026-12-01T10:00:00Z"}}"#
            ),
        )
        .unwrap();
        fs::write(
            older.join("events.jsonl"),
            concat!(
                r#"{"ts":"2026-12-01T10:00:00Z","type":"process.start","pid":10,"command":"claude","cwd":"/tmp/a"}"#,
                "\n",
                r#"{"ts":"2026-12-01T10:00:01Z","type":"approval.required","approval_id":"a1"}"#,
                "\n",
                r#"{"ts":"2026-12-01T10:00:02Z","type":"tool.deny","tool":"mcp","operation":"del","rule_id":"r","reason":"no"}"#,
                "\n",
                r#"{"ts":"2026-12-01T10:00:03Z","type":"mcp.completed","request_id":"req1","elapsed_ms":42,"outcome":"success"}"#,
                "\n",
                r#"{"ts":"2026-12-01T10:00:04Z","type":"process.exit","pid":10,"status":"exited","exit_code":0}"#,
                "\n",
            ),
        )
        .unwrap();

        let newer = temp.path().join(&newer_id);
        fs::create_dir(&newer).unwrap();
        let _lock = RunLock::acquire(&newer).unwrap();
        fs::write(
            newer.join("metadata.json"),
            format!(
                r#"{{"run_id":"{newer_id}","command":"sh","args":[],"cwd":"/tmp/b","start_ts":"2026-12-19T10:00:00Z"}}"#
            ),
        )
        .unwrap();
        fs::write(newer.join("events.jsonl"), "{truncated").unwrap();

        fs::create_dir(temp.path().join("not-a-uuid")).unwrap();
        symlink(&older, temp.path().join(Uuid::new_v4().to_string())).unwrap();

        let list = list_runs(temp.path(), None).unwrap();
        assert_eq!(list.len(), 2);
        assert_eq!(list[0].run_id, newer_id);
        assert!(list[0].live);
        assert_eq!(list[0].status, "live");
        assert_eq!(list[0].corrupt_lines, 1);

        assert_eq!(list[1].run_id, older_id);
        assert!(!list[1].live);
        assert_eq!(list[1].status, "exit 0");
        assert_eq!(list[1].approvals, 1);
        assert_eq!(list[1].denials, 1);
        assert_eq!(list[1].mcp_calls, 1);
        assert_eq!(list[1].corrupt_lines, 0);

        let limited = list_runs(temp.path(), Some(1)).unwrap();
        assert_eq!(limited.len(), 1);
        assert_eq!(limited[0].run_id, newer_id);
    }

    #[test]
    fn show_and_resolve_handle_latest_prefix_and_corrupt_trailing_line() {
        let temp = tempfile::tempdir().unwrap();
        let id = Uuid::new_v4().to_string();
        let dir = temp.path().join(&id);
        fs::create_dir(&dir).unwrap();
        fs::write(
            dir.join("metadata.json"),
            format!(
                r#"{{"run_id":"{id}","command":"git","args":["status"],"cwd":"/tmp","start_ts":"2026-12-19T12:00:00Z","enforcement":{{"audit":{{"level":"observe","mechanism":"local_jsonl","scope":"events"}}}}}}"#
            ),
        )
        .unwrap();
        fs::write(
            dir.join("events.jsonl"),
            concat!(
                r#"{"ts":"2026-12-19T12:00:01Z","type":"approval.approved","approval_id":"ap_1","source":"web"}"#,
                "\n",
                r#"{"ts":"2026-12-19T12:00:02Z","type":"mcp.completed","request_id":"req_1","elapsed_ms":123,"outcome":"success"}"#,
                "\n",
                "{\"ts\":\"partial",
            ),
        )
        .unwrap();

        let by_latest = show_run(temp.path(), "latest").unwrap();
        assert_eq!(by_latest.run_id, id);
        assert_eq!(by_latest.events.len(), 2);
        assert_eq!(by_latest.corrupt_lines, 1);
        assert_eq!(by_latest.mcp_calls, 1);

        let prefix = &id[..8];
        let (resolved, _) = resolve_run_dir(temp.path(), prefix).unwrap();
        assert_eq!(resolved, id);
        assert!(resolve_run_dir(temp.path(), "../escape").is_err());

        let approved_line = format_event_line(&by_latest.events[0]);
        assert!(approved_line.contains("source=web"));
        let mcp_line = format_event_line(&by_latest.events[1]);
        assert!(mcp_line.contains("elapsed_ms=123"));
    }

    #[test]
    fn tail_run_skips_partial_line_and_follows_until_process_exit() {
        let temp = tempfile::tempdir().unwrap();
        let id = Uuid::new_v4().to_string();
        let dir = temp.path().join(&id);
        fs::create_dir(&dir).unwrap();
        fs::write(
            dir.join("metadata.json"),
            format!(r#"{{"run_id":"{id}","start_ts":"2026-12-19T12:00:00Z"}}"#),
        )
        .unwrap();
        let events_path = dir.join("events.jsonl");
        let partial = r#"{"ts":"2026-12-19T12:00:00Z","type":"process.start""#;
        fs::write(&events_path, partial).unwrap();

        let writer_path = events_path.clone();
        let writer = thread::spawn(move || {
            use std::io::Write;
            thread::sleep(Duration::from_millis(40));
            let mut file = OpenOptions::new().append(true).open(writer_path).unwrap();
            writeln!(file, r#","pid":7,"command":"sh","cwd":"/tmp"}}"#).unwrap();
            writeln!(
                file,
                r#"{{"ts":"2026-12-19T12:00:01Z","type":"process.exit","pid":7,"status":"exited","exit_code":0}}"#
            )
            .unwrap();
        });

        let mut seen = Vec::new();
        let report = tail_run(
            temp.path(),
            &id,
            true,
            Duration::from_millis(15),
            Some(200),
            |event| {
                seen.push(event.clone());
                Ok(())
            },
        )
        .unwrap();
        writer.join().unwrap();

        assert!(report.saw_exit);
        assert_eq!(report.emitted, 2);
        assert_eq!(report.corrupt_lines, 0);
        assert_eq!(seen[0]["type"], "process.start");
        assert_eq!(seen[1]["type"], "process.exit");
    }
}
