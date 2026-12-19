use clap::Parser;
use legiron::{cli, ipc, policy, runs, supervisor, wrappers};
use std::ffi::OsString;
use std::io::Write;
use std::net::{IpAddr, ToSocketAddrs};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::process::CommandExt;
use std::os::unix::process::ExitStatusExt;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

fn main() -> ExitCode {
    if std::env::args_os().nth(1).as_deref()
        == Some(std::ffi::OsStr::new("--legiron-internal-resolve"))
    {
        return run_internal_resolver();
    }

    if wrappers::detect_wrapper_mode() {
        return run_git_wrapper();
    }

    let cli = cli::CliArgs::parse();
    let (command, args, policy) = match &cli.subcommand {
        cli::Subcommand::Run {
            command,
            args,
            policy,
        } => (command, args, policy),
        cli::Subcommand::Runs {
            command: cli::RunsCommand::List { limit, json },
        } => return run_list(*limit, *json),
        cli::Subcommand::Runs {
            command: cli::RunsCommand::Show { id, json },
        } => return run_show(id, *json),
        cli::Subcommand::Runs {
            command: cli::RunsCommand::Tail { id, follow, json },
        } => return run_tail(id, *follow, *json),
        cli::Subcommand::Runs {
            command:
                cli::RunsCommand::Prune {
                    older_than,
                    keep,
                    dry_run,
                },
        } => return run_prune(older_than.as_deref(), *keep, *dry_run),
    };
    let run_id = cli.run_id();
    let run_dir = match cli.run_dir(&run_id) {
        Ok(path) => path,
        Err(error) => return fail(&format!("cannot create run directory: {error:#}")),
    };
    let cwd = match std::env::current_dir() {
        Ok(path) => path,
        Err(error) => return fail(&format!("cannot determine current directory: {error}")),
    };

    let mut supervisor = supervisor::Supervisor::new(run_id, run_dir);
    if let Ok(executable) = std::env::current_exe() {
        supervisor.set_resolver_executable(executable);
    }
    supervisor.set_policy_path(policy.clone());
    match supervisor.run(command, args, &cwd.to_string_lossy()) {
        Ok(status) => exit_status_code(status),
        Err(error) => fail(&format!("{error:#}")),
    }
}

fn run_internal_resolver() -> ExitCode {
    let mut args = std::env::args_os().skip(2);
    let (Some(host), Some(port), None) = (args.next(), args.next(), args.next()) else {
        return ExitCode::FAILURE;
    };
    let (Some(host), Some(port)) = (host.to_str(), port.to_str()) else {
        return ExitCode::FAILURE;
    };
    if !valid_resolver_host(host)
        || port.is_empty()
        || port.len() > 5
        || !port.bytes().all(|byte| byte.is_ascii_digit())
    {
        return ExitCode::FAILURE;
    }
    let Ok(port) = port.parse::<u16>() else {
        return ExitCode::FAILURE;
    };
    if port == 0 {
        return ExitCode::FAILURE;
    }
    let Ok(addresses) = (host, port).to_socket_addrs() else {
        return ExitCode::FAILURE;
    };
    let mut unique = Vec::with_capacity(16);
    for address in addresses {
        if !unique.contains(&address) {
            unique.push(address);
            if unique.len() == 16 {
                break;
            }
        }
    }
    if unique.is_empty() {
        return ExitCode::FAILURE;
    }
    let stdout = std::io::stdout();
    let mut output = stdout.lock();
    for address in unique {
        if writeln!(output, "{address}").is_err() {
            return ExitCode::FAILURE;
        }
    }
    ExitCode::SUCCESS
}

fn valid_resolver_host(host: &str) -> bool {
    if host.parse::<IpAddr>().is_ok() {
        return true;
    }
    !host.is_empty()
        && host.len() <= 253
        && host.trim_end_matches('.').split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && label
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
        })
        && !host.ends_with("..")
}

fn exit_status_code(status: std::process::ExitStatus) -> ExitCode {
    if let Some(code) = status.code() {
        return ExitCode::from(code as u8);
    }
    let signal = status.signal().unwrap_or(1);
    ExitCode::from((128 + signal).min(255) as u8)
}

fn run_git_wrapper() -> ExitCode {
    let socket = match std::env::var_os("LEGIRON_CONTROL_SOCKET") {
        Some(value) => PathBuf::from(value),
        None => return fail("LEGIRON_CONTROL_SOCKET is not set; refusing intercepted action"),
    };
    let token = match std::env::var("LEGIRON_RUN_TOKEN") {
        Ok(value) if !value.is_empty() => value,
        _ => return fail("LEGIRON_RUN_TOKEN is not set; refusing intercepted action"),
    };
    let cwd = match std::env::current_dir() {
        Ok(path) => path,
        Err(_) => return fail("cannot determine current directory; refusing intercepted action"),
    };
    let expected_executable = match wrappers::discover_real_binary("git") {
        Some(path) => path,
        None => return fail("cannot resolve real git executable; refusing intercepted action"),
    };

    let execution_args: Vec<OsString> = std::env::args_os().skip(1).collect();
    let mut logical_argv = Vec::with_capacity(execution_args.len() + 1);
    logical_argv.push("git".to_owned());
    for argument in &execution_args {
        let Some(argument) = argument.to_str() else {
            return fail(
                "non-UTF-8 git argument cannot be authorized; refusing intercepted action",
            );
        };
        logical_argv.push(argument.to_owned());
    }

    let response = match ipc::connect_and_request(&socket, &token, "git", &logical_argv, &cwd) {
        Ok(response) => response,
        Err(error) if error.kind() == std::io::ErrorKind::InvalidData => {
            return fail("invalid control plane response; refusing intercepted action")
        }
        Err(_) => return fail("control plane unavailable; refusing intercepted action"),
    };

    match response.decision.as_str() {
        "allow" | "allow_and_log" => {
            let Some(authorization) = response.authorization else {
                return fail(
                    "control plane omitted the authorized action; refusing intercepted action",
                );
            };
            let Some(cwd_text) = cwd.to_str() else {
                return fail("non-UTF-8 cwd cannot be authorized; refusing intercepted action");
            };
            if authorization.argv != logical_argv || authorization.cwd != cwd_text {
                return fail(
                    "control plane authorized a different action; refusing intercepted action",
                );
            }
            if authorization.executable != expected_executable
                || !valid_resolved_executable(&authorization.executable)
            {
                return fail(
                    "control plane returned a mismatched git executable; refusing intercepted action",
                );
            }
            let error = std::process::Command::new(&authorization.executable)
                .args(&execution_args)
                .exec();
            fail(&format!(
                "cannot execute resolved git '{}': {error}",
                authorization.executable.display()
            ))
        }
        "deny" => {
            let operation = policy::git_operation(&logical_argv);
            if operation.is_empty() {
                eprintln!("legiron: blocked `git`");
            } else {
                eprintln!("legiron: blocked `git {operation}`");
            }
            eprintln!(
                "rule: {}",
                response.rule_id.as_deref().unwrap_or("policy.denied")
            );
            eprintln!(
                "reason: {}",
                response
                    .reason
                    .as_deref()
                    .unwrap_or("policy denied the action")
            );
            ExitCode::from(1)
        }
        _ => fail("invalid control plane decision; refusing intercepted action"),
    }
}

fn valid_resolved_executable(path: &Path) -> bool {
    if !path.is_absolute() {
        return false;
    }
    let Ok(canonical) = std::fs::canonicalize(path) else {
        return false;
    };
    if canonical != path {
        return false;
    }
    std::fs::metadata(path)
        .is_ok_and(|metadata| metadata.is_file() && metadata.permissions().mode() & 0o111 != 0)
}

fn run_list(limit: Option<usize>, json: bool) -> ExitCode {
    let root = match cli::runs_root() {
        Ok(root) => root,
        Err(error) => return fail(&format!("cannot determine runs directory: {error:#}")),
    };
    let summaries = match runs::list_runs(&root, limit) {
        Ok(summaries) => summaries,
        Err(error) => return fail(&format!("failed to list runs: {error:#}")),
    };
    let stdout = std::io::stdout();
    let mut out = stdout.lock();
    if json {
        match serde_json::to_string_pretty(&summaries) {
            Ok(text) => {
                let _ = writeln!(out, "{text}");
                return ExitCode::SUCCESS;
            }
            Err(error) => return fail(&format!("failed to serialize runs: {error}")),
        }
    }
    if summaries.is_empty() {
        let _ = writeln!(out, "No runs found in {}", root.display());
        return ExitCode::SUCCESS;
    }
    let _ = writeln!(
        out,
        "{:<36}  {:<20}  {:<10}  {:>4}  {:>4}  {:>4}  COMMAND",
        "RUN ID", "STARTED", "STATUS", "APPR", "DENY", "MCP"
    );
    for run in &summaries {
        let started = run.start_ts.as_deref().unwrap_or("-");
        let command = match &run.command {
            Some(cmd) if run.args.is_empty() => cmd.clone(),
            Some(cmd) => format!("{cmd} {}", run.args.join(" ")),
            None => "-".to_owned(),
        };
        let cwd = run.cwd.as_deref().unwrap_or("-");
        let _ = writeln!(
            out,
            "{:<36}  {:<20}  {:<10}  {:>4}  {:>4}  {:>4}  {}  ({})",
            run.run_id,
            started,
            run.status,
            run.approvals,
            run.denials,
            run.mcp_calls,
            command,
            cwd
        );
    }
    ExitCode::SUCCESS
}

fn run_show(selector: &str, json: bool) -> ExitCode {
    let root = match cli::runs_root() {
        Ok(root) => root,
        Err(error) => return fail(&format!("cannot determine runs directory: {error:#}")),
    };
    let detail = match runs::show_run(&root, selector) {
        Ok(detail) => detail,
        Err(error) => return fail(&format!("failed to show run: {error:#}")),
    };
    let stdout = std::io::stdout();
    let mut out = stdout.lock();
    if json {
        match serde_json::to_string_pretty(&detail) {
            Ok(text) => {
                let _ = writeln!(out, "{text}");
                return ExitCode::SUCCESS;
            }
            Err(error) => return fail(&format!("failed to serialize run: {error}")),
        }
    }
    let _ = writeln!(out, "Run:      {}", detail.run_id);
    let _ = writeln!(out, "Status:   {}", detail.status);
    if let Some(meta) = &detail.metadata {
        let cmd = meta
            .get("command")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("-");
        let cwd = meta
            .get("cwd")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("-");
        let started = meta
            .get("start_ts")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("-");
        let _ = writeln!(out, "Started:  {started}");
        let _ = writeln!(out, "Command:  {cmd}");
        let _ = writeln!(out, "CWD:      {cwd}");
        if let Some(manifest) = meta
            .get("enforcement")
            .and_then(serde_json::Value::as_object)
        {
            let _ = writeln!(out, "\nEnforcement manifest:");
            for (capability, info) in manifest {
                let level = info
                    .get("level")
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or("unknown");
                let mech = info
                    .get("mechanism")
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or("-");
                let _ = writeln!(out, "  {capability:<22}  {level:<11}  {mech}");
            }
        }
    }
    let _ = writeln!(
        out,
        "\nCounts:   approvals={} denials={} mcp_calls={}",
        detail.approvals, detail.denials, detail.mcp_calls
    );
    let _ = writeln!(out, "\nEvents ({}):", detail.events.len());
    for event in &detail.events {
        if writeln!(out, "  {}", runs::format_event_line(event)).is_err() {
            return ExitCode::SUCCESS;
        }
    }
    if detail.corrupt_lines > 0 {
        eprintln!(
            "legiron: skipped {} partial or corrupt line(s) in events.jsonl",
            detail.corrupt_lines
        );
    }
    ExitCode::SUCCESS
}

fn run_tail(selector: &str, follow: bool, json: bool) -> ExitCode {
    let root = match cli::runs_root() {
        Ok(root) => root,
        Err(error) => return fail(&format!("cannot determine runs directory: {error:#}")),
    };
    let stdout = std::io::stdout();
    let mut out = stdout.lock();
    let mut pipe_closed = false;
    let report = match runs::tail_run(
        &root,
        selector,
        follow,
        std::time::Duration::from_millis(200),
        None,
        |event| {
            let line = if json {
                serde_json::to_string(event).unwrap_or_default()
            } else {
                runs::format_event_line(event)
            };
            if writeln!(out, "{line}").is_err() {
                pipe_closed = true;
                return Err(anyhow::anyhow!("stdout closed"));
            }
            let _ = out.flush();
            Ok(())
        },
    ) {
        Ok(report) => report,
        Err(_) if pipe_closed => return ExitCode::SUCCESS,
        Err(error) => return fail(&format!("failed to tail run: {error:#}")),
    };
    if report.corrupt_lines > 0 {
        eprintln!(
            "legiron: skipped {} partial or corrupt line(s) in events.jsonl",
            report.corrupt_lines
        );
    }
    ExitCode::SUCCESS
}

fn run_prune(older_than: Option<&str>, keep: Option<usize>, dry_run: bool) -> ExitCode {
    let options = match runs::PruneOptions::from_cli(older_than, keep, dry_run) {
        Ok(options) => options,
        Err(error) => return fail(&format!("invalid prune options: {error:#}")),
    };
    let root = match cli::runs_root() {
        Ok(root) => root,
        Err(error) => return fail(&format!("cannot determine runs directory: {error:#}")),
    };
    let report = match runs::prune_runs(&root, &options, std::time::SystemTime::now()) {
        Ok(report) => report,
        Err(error) => return fail(&format!("failed to prune runs: {error:#}")),
    };
    for path in &report.would_remove {
        println!("would remove {}", path.display());
    }
    for path in &report.removed {
        println!("removed {}", path.display());
    }
    for skipped in &report.skipped {
        eprintln!(
            "legiron: skipped {}: {}",
            skipped.path.display(),
            skipped.reason
        );
    }
    if dry_run {
        println!(
            "dry-run complete: {} would be removed, {} kept, {} skipped",
            report.would_remove.len(),
            report.kept.len(),
            report.skipped.len()
        );
    } else {
        println!(
            "prune complete: {} removed, {} kept, {} skipped",
            report.removed.len(),
            report.kept.len(),
            report.skipped.len()
        );
    }
    ExitCode::SUCCESS
}

fn fail(message: &str) -> ExitCode {
    eprintln!("legiron: {message}");
    ExitCode::from(1)
}
