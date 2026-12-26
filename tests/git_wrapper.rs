#![cfg(unix)]

use legiron::events::{Event, EventWriter};
use legiron::ipc::{connect_and_request, IpcServer};
use legiron::policy::{git_operation, Action, Decision, PolicyEngine};
use legiron::wrappers;
use serde_json::Value;
use std::collections::HashSet;
use std::ffi::OsString;
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{Shutdown, SocketAddrV4, TcpStream};
use std::os::unix::fs::{symlink, MetadataExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::thread;
use std::time::{Duration, Instant};
use tempfile::TempDir;

fn legiron_binary() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_legiron"))
}

fn real_git() -> PathBuf {
    wrappers::discover_real_binary("git").expect("git must be installed for integration tests")
}

fn run_git(repo: &Path, args: &[&str]) {
    let status = Command::new(real_git())
        .current_dir(repo)
        .args(args)
        .status()
        .expect("run setup git");
    assert!(status.success(), "setup git {:?} failed: {status}", args);
}

fn run_legiron(home: &Path, cwd: &Path, args: &[&str]) -> Output {
    Command::new(legiron_binary())
        .env("HOME", home)
        .env_remove("XDG_STATE_HOME")
        .current_dir(cwd)
        .args(args)
        .output()
        .expect("run legiron")
}

fn run_legiron_and_deny_web_approval(home: &Path, cwd: &Path, args: &[&str]) -> Output {
    let mut child = Command::new(legiron_binary())
        .env("HOME", home)
        .env_remove("XDG_STATE_HOME")
        .current_dir(cwd)
        .args(args)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn legiron");
    let mut stderr = BufReader::new(child.stderr.take().unwrap());
    let mut first_line = String::new();
    stderr.read_line(&mut first_line).unwrap();
    let url = first_line
        .strip_prefix("legiron: operator console: ")
        .expect("operator console URL")
        .trim();
    let (origin, token) = url.split_once("/#token=").unwrap();
    let host = origin.strip_prefix("http://").unwrap();
    let address: SocketAddrV4 = host.parse().unwrap();

    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let response = http_console_request(
            address,
            &format!(
                "GET /api/v1/state HTTP/1.1\r\nHost: {host}\r\nAuthorization: Bearer {token}\r\nContent-Type: application/json\r\nConnection: close\r\n\r\n"
            ),
        );
        let split = response
            .windows(4)
            .position(|window| window == b"\r\n\r\n")
            .unwrap();
        let state: Value = serde_json::from_slice(&response[split + 4..]).unwrap();
        if let Some(approval_id) = state["pending_approval"]["approval_id"].as_str() {
            let response = http_console_request(
                address,
                &format!(
                    "POST /api/v1/approvals/{approval_id}/deny HTTP/1.1\r\nHost: {host}\r\nAuthorization: Bearer {token}\r\nOrigin: {origin}\r\nContent-Type: application/json\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{{}}"
                ),
            );
            assert!(
                response.starts_with(b"HTTP/1.1 202"),
                "{}",
                String::from_utf8_lossy(&response)
            );
            break;
        }
        assert!(Instant::now() < deadline, "approval did not activate");
        thread::sleep(Duration::from_millis(5));
    }

    let stderr_reader = thread::spawn(move || {
        let mut bytes = first_line.into_bytes();
        stderr.read_to_end(&mut bytes).unwrap();
        bytes
    });
    let mut output = child.wait_with_output().expect("wait for legiron");
    output.stderr = stderr_reader.join().unwrap();
    output
}

fn http_console_request(address: SocketAddrV4, request: &str) -> Vec<u8> {
    let mut stream = TcpStream::connect(address).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    stream
        .set_write_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    stream.write_all(request.as_bytes()).unwrap();
    stream.shutdown(Shutdown::Write).unwrap();
    let mut response = Vec::new();
    stream.read_to_end(&mut response).unwrap();
    response
}

fn run_directories(home: &Path) -> HashSet<PathBuf> {
    let root = home.join(".local/state/legiron/runs");
    fs::read_dir(root)
        .map(|entries| {
            entries
                .map(|entry| entry.expect("read run entry").path())
                .collect()
        })
        .unwrap_or_default()
}

fn only_new_run(before: &HashSet<PathBuf>, home: &Path) -> PathBuf {
    let after = run_directories(home);
    let new: Vec<_> = after.difference(before).cloned().collect();
    assert_eq!(new.len(), 1, "expected exactly one new run, got {new:?}");
    new[0].clone()
}

fn read_events(run_dir: &Path) -> (String, Vec<Value>) {
    let text = fs::read_to_string(run_dir.join("events.jsonl")).expect("read events.jsonl");
    let events = text
        .lines()
        .map(|line| serde_json::from_str(line).expect("valid event JSON"))
        .collect();
    (text, events)
}

fn write_executable(path: &Path, body: &str) {
    fs::write(path, body).expect("write executable");
    let mut permissions = fs::metadata(path).expect("stat executable").permissions();
    permissions.set_mode(0o755);
    fs::set_permissions(path, permissions).expect("chmod executable");
}

fn prepend_path(directory: &Path) -> OsString {
    let mut paths = vec![directory.to_path_buf()];
    paths.extend(std::env::split_paths(
        &std::env::var_os("PATH").unwrap_or_default(),
    ));
    std::env::join_paths(paths).expect("construct PATH")
}

#[test]
fn policy_status_push_and_unknown_defaults() {
    let policy = PolicyEngine::new();
    let action = |operation: &str| Action {
        tool: "git".to_owned(),
        operation: operation.to_owned(),
        argv: vec!["git".to_owned(), operation.to_owned()],
        cwd: PathBuf::from("/tmp"),
    };

    assert_eq!(policy.evaluate(&action("status")), Decision::Allow);
    assert!(matches!(
        policy.evaluate(&action("push")),
        Decision::RequireApproval { ref rule_id, .. } if rule_id == "git.push"
    ));
    assert_eq!(
        policy.evaluate(&action("future-command")),
        Decision::AllowAndLog
    );
}

#[test]
fn git_global_options_are_normalized_before_policy() {
    let argv = |values: &[&str]| {
        values
            .iter()
            .map(|value| (*value).to_owned())
            .collect::<Vec<_>>()
    };
    assert_eq!(
        git_operation(&argv(&["git", "--attr-source=HEAD", "push"])),
        "push"
    );
    assert_eq!(
        git_operation(&argv(&["git", "--attr-source", "HEAD", "push"])),
        "push"
    );
    assert_eq!(git_operation(&argv(&["git", "--no-pager", "push"])), "push");
    assert_eq!(
        git_operation(&argv(&["git", "--paginate", "status"])),
        "status"
    );
    assert_eq!(git_operation(&argv(&["git", "-p", "status"])), "status");
    assert_eq!(git_operation(&argv(&["git", "-P", "push"])), "push");
    assert_eq!(
        git_operation(&argv(&["git", "--no-replace-objects", "push"])),
        "push"
    );
    assert_eq!(git_operation(&argv(&["git", "--bare", "status"])), "status");
    assert_eq!(git_operation(&argv(&["git", "-C", "repo", "push"])), "push");
    assert_eq!(
        git_operation(&argv(&["git", "-c", "color.ui=false", "status"])),
        "status"
    );
    assert_eq!(
        git_operation(&argv(&["git", "-c", "alias.p=push", "p"])),
        "p"
    );
}

#[test]
fn git_unknown_global_options_fail_closed() {
    let argv: Vec<String> = ["git", "--attr-source=HEAD", "push"]
        .into_iter()
        .map(str::to_owned)
        .collect();
    let action = Action {
        tool: "git".into(),
        operation: git_operation(&argv),
        argv,
        cwd: PathBuf::from("/tmp"),
    };
    assert!(
        matches!(PolicyEngine::new().evaluate(&action), Decision::RequireApproval { ref rule_id, .. } if rule_id == "git.push")
    );
    for args in [
        vec!["git", "--future-option", "push"],
        vec!["git", "--future-option=value", "push"],
    ] {
        let argv: Vec<String> = args.into_iter().map(str::to_owned).collect();
        let action = Action {
            tool: "git".into(),
            operation: git_operation(&argv),
            argv,
            cwd: PathBuf::from("/tmp"),
        };
        assert!(
            matches!(PolicyEngine::new().evaluate(&action), Decision::Deny { .. }),
            "{action:?}"
        );
    }
}

#[test]
fn discovery_requires_regular_executable_and_skips_current_binary() {
    let temp = TempDir::new().unwrap();
    let first = temp.path().join("first");
    let second = temp.path().join("second");
    fs::create_dir(&first).unwrap();
    fs::create_dir(&second).unwrap();
    fs::write(first.join("git"), "not executable").unwrap();
    write_executable(&second.join("git"), "#!/bin/sh\nexit 0\n");
    let path = std::env::join_paths([first, second.clone()]).unwrap();

    let found = wrappers::discover_real_binary_in_path("git", &path, None).unwrap();
    assert_eq!(found, fs::canonicalize(second.join("git")).unwrap());
    assert!(wrappers::discover_real_binary_in_path("git", &path, Some(&found)).is_none());

    let hardlink_dir = temp.path().join("hardlink");
    fs::create_dir(&hardlink_dir).unwrap();
    fs::hard_link(&found, hardlink_dir.join("git")).unwrap();
    let hardlink_path = std::env::join_paths([hardlink_dir]).unwrap();
    assert!(
        wrappers::discover_real_binary_in_path("git", &hardlink_path, Some(&found)).is_none(),
        "a hard link to legiron must not be selected as real git"
    );
}

#[test]
fn wrapper_executes_canonical_git_without_recursion_and_preserves_status() {
    let temp = TempDir::new().unwrap();
    let home = temp.path().join("home");
    let bin = temp.path().join("bin");
    let marker = temp.path().join("invocation");
    fs::create_dir(&home).unwrap();
    fs::create_dir(&bin).unwrap();
    write_executable(
        &bin.join("git"),
        &format!(
            "#!/bin/sh\nprintf '%s\\n' \"$0\" \"$@\" > '{}'\nexit 37\n",
            marker.display()
        ),
    );

    let output = Command::new(legiron_binary())
        .env("HOME", &home)
        .env_remove("XDG_STATE_HOME")
        .env("PATH", prepend_path(&bin))
        .current_dir(temp.path())
        .args(["run", "git", "status"])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(37));

    let invocation = fs::read_to_string(marker).expect("fake git was executed");
    let lines: Vec<_> = invocation.lines().collect();
    assert_eq!(
        Path::new(lines[0]),
        fs::canonicalize(bin.join("git")).unwrap()
    );
    assert_eq!(&lines[1..], ["status"]);
    let run = run_directories(&home).into_iter().next().unwrap();
    assert!(!run.join("control.sock").exists());
    assert!(!run.join("wrappers").exists());
}

#[test]
fn wrapper_fails_closed_when_supervisor_is_unavailable() {
    let temp = TempDir::new().unwrap();
    let wrapper = temp.path().join("git");
    symlink(legiron_binary(), &wrapper).unwrap();
    let output = Command::new(wrapper)
        .env("LEGIRON_CONTROL_SOCKET", temp.path().join("missing.sock"))
        .env("LEGIRON_RUN_TOKEN", "unused")
        .arg("status")
        .output()
        .unwrap();

    assert!(!output.status.success());
    assert_eq!(
        String::from_utf8(output.stderr).unwrap().trim(),
        "legiron: control plane unavailable; refusing intercepted action"
    );
}

#[test]
fn expected_wrapper_failures_are_explicit_and_fail_closed() {
    let temp = TempDir::new().unwrap();
    let wrapper = temp.path().join("git");
    symlink(legiron_binary(), &wrapper).unwrap();

    let missing_environment = Command::new(&wrapper).arg("status").output().unwrap();
    let stderr = String::from_utf8(missing_environment.stderr).unwrap();
    assert!(!missing_environment.status.success());
    assert!(stderr.contains("LEGIRON_CONTROL_SOCKET is not set"));
    assert!(!stderr.contains("Error:"));

    let socket = temp.path().join("malformed.sock");
    let listener = UnixListener::bind(&socket).unwrap();
    let responder = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let mut byte = [0_u8; 1];
        while stream.read(&mut byte).unwrap() == 1 && byte[0] != b'\n' {}
        stream.write_all(b"not-json\n").unwrap();
    });
    let malformed = Command::new(&wrapper)
        .env("LEGIRON_CONTROL_SOCKET", &socket)
        .env("LEGIRON_RUN_TOKEN", "token")
        .arg("status")
        .output()
        .unwrap();
    responder.join().unwrap();
    assert!(!malformed.status.success());
    assert_eq!(
        String::from_utf8(malformed.stderr).unwrap().trim(),
        "legiron: invalid control plane response; refusing intercepted action"
    );
}

#[test]
fn missing_real_git_aborts_before_the_child_runs() {
    let temp = TempDir::new().unwrap();
    let home = temp.path().join("home");
    let empty_path = temp.path().join("empty-path");
    let marker = temp.path().join("child-ran");
    fs::create_dir(&home).unwrap();
    fs::create_dir(&empty_path).unwrap();
    let output = Command::new(legiron_binary())
        .env("HOME", &home)
        .env_remove("XDG_STATE_HOME")
        .env("PATH", &empty_path)
        .args(["run", "sh", "-c", &format!("touch '{}'", marker.display())])
        .output()
        .unwrap();
    let stderr = String::from_utf8(output.stderr).unwrap();
    assert!(!output.status.success());
    assert!(
        stderr.contains("cannot locate an executable git on PATH"),
        "{stderr}"
    );
    assert!(!stderr.contains("Error:"));
    assert!(!marker.exists());
}

#[test]
fn unknown_git_subcommand_is_allowed_through_the_real_executable() {
    let temp = TempDir::new().unwrap();
    let home = temp.path().join("home");
    let bin = temp.path().join("bin");
    fs::create_dir(&home).unwrap();
    fs::create_dir(&bin).unwrap();
    write_executable(&bin.join("git"), "#!/bin/sh\nexit 0\n");
    let output = Command::new(legiron_binary())
        .env("HOME", &home)
        .env_remove("XDG_STATE_HOME")
        .env("PATH", prepend_path(&bin))
        .current_dir(temp.path())
        .args(["run", "git", "future-command"])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let run = run_directories(&home).into_iter().next().unwrap();
    let (_, events) = read_events(&run);
    assert_eq!(events[1]["operation"], "future-command");
    assert_eq!(events[2]["type"], "tool.allow");
}

#[test]
fn spawn_failure_leaves_no_socket_or_wrapper() {
    let temp = TempDir::new().unwrap();
    let home = temp.path().join("home");
    fs::create_dir(&home).unwrap();
    let output = run_legiron(
        &home,
        temp.path(),
        &["run", "legiron-command-that-does-not-exist"],
    );
    assert!(!output.status.success());
    let run = run_directories(&home).into_iter().next().unwrap();
    assert!(!run.join("control.sock").exists());
    assert!(!run.join("wrappers").exists());
}

#[test]
fn concurrent_event_writer_clones_produce_complete_json_records() {
    let temp = TempDir::new().unwrap();
    let writer = EventWriter::new(temp.path().to_path_buf(), "concurrent-run".to_owned()).unwrap();
    let mut threads = Vec::new();
    for worker in 0..8 {
        let writer = writer.clone();
        threads.push(std::thread::spawn(move || {
            for sequence in 0..100 {
                writer
                    .emit(Event::ProcessSignal {
                        signal: format!("{worker}-{sequence}"),
                    })
                    .unwrap();
            }
        }));
    }
    for thread in threads {
        thread.join().unwrap();
    }

    let text = fs::read_to_string(temp.path().join("events.jsonl")).unwrap();
    let lines: Vec<_> = text.lines().collect();
    assert_eq!(lines.len(), 800);
    for line in lines {
        let event: Value = serde_json::from_str(line).expect("complete JSONL record");
        assert_eq!(event["type"], "process.signal");
        assert_eq!(event["run_id"], "concurrent-run");
    }
}

#[test]
fn run_wrapper_and_socket_modes_are_private_even_with_permissive_umask() {
    let temp = TempDir::new().unwrap();
    let home = temp.path().join("home");
    fs::create_dir(&home).unwrap();
    let mut command = Command::new(legiron_binary());
    command
        .env("HOME", &home)
        .env_remove("XDG_STATE_HOME")
        .current_dir(temp.path())
        .args(["run", "/bin/true"]);
    unsafe {
        command.pre_exec(|| {
            libc::umask(0);
            Ok(())
        });
    }
    assert!(command.status().unwrap().success());
    let run = run_directories(&home).into_iter().next().unwrap();
    assert_eq!(fs::metadata(&run).unwrap().mode() & 0o777, 0o700);

    let wrapper_root = temp.path().join("wrapper-run");
    fs::create_dir(&wrapper_root).unwrap();
    let wrapper_dir = wrappers::create_wrapper_dir(&wrapper_root).unwrap();
    assert_eq!(fs::metadata(&wrapper_dir).unwrap().mode() & 0o777, 0o700);
    wrappers::remove_wrapper_dir(&wrapper_dir).unwrap();

    let socket_root = temp.path().join("socket-run");
    fs::create_dir(&socket_root).unwrap();
    let socket = socket_root.join("control.sock");
    let mut server = IpcServer::bind(
        socket.clone(),
        "token".to_owned(),
        EventWriter::new(socket_root, "mode-run".to_owned()).unwrap(),
        fs::canonicalize("/bin/true").unwrap(),
    )
    .unwrap();
    assert_eq!(fs::metadata(&socket).unwrap().mode() & 0o777, 0o600);
    server.shutdown().unwrap();
}

#[test]
fn invalid_token_is_rejected_without_tool_events_and_shutdown_unlinks_socket() {
    let temp = TempDir::new().unwrap();
    let run_dir = temp.path().join("run");
    fs::create_dir(&run_dir).unwrap();
    let socket = run_dir.join("control.sock");
    let events = EventWriter::new(run_dir.clone(), "run-id".to_owned()).unwrap();
    let mut server = IpcServer::bind(
        socket.clone(),
        "correct-token".to_owned(),
        events.clone(),
        fs::canonicalize("/bin/true").unwrap(),
    )
    .unwrap();
    assert!(socket.exists(), "bind must complete synchronously");
    assert!(IpcServer::bind(
        socket.clone(),
        "other-token".to_owned(),
        events,
        fs::canonicalize("/bin/true").unwrap(),
    )
    .is_err());
    server.start().unwrap();

    let response = connect_and_request(
        &socket,
        "wrong-token",
        "git",
        &["git".to_owned(), "status".to_owned()],
        temp.path(),
    )
    .unwrap();
    assert_eq!(response.decision, "deny");
    assert_eq!(response.rule_id.as_deref(), Some("auth.invalid"));
    assert_eq!(fs::metadata(run_dir.join("events.jsonl")).unwrap().len(), 0);

    server.shutdown().unwrap();
    assert!(!socket.exists());
}

#[test]
fn shutdown_invalidates_an_inflight_request_before_joining() {
    let temp = TempDir::new().unwrap();
    let run_dir = temp.path().join("run");
    fs::create_dir(&run_dir).unwrap();
    let socket = run_dir.join("control.sock");
    let mut server = IpcServer::bind(
        socket.clone(),
        "token".to_owned(),
        EventWriter::new(run_dir.clone(), "shutdown-run".to_owned()).unwrap(),
        fs::canonicalize("/bin/true").unwrap(),
    )
    .unwrap();
    server.start().unwrap();

    let mut stream = UnixStream::connect(&socket).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(3)))
        .unwrap();
    let mut request = serde_json::to_vec(&serde_json::json!({
        "tool": "git",
        "argv": ["git", "status"],
        "cwd": temp.path(),
        "token": "token"
    }))
    .unwrap();
    request.push(b'\n');
    let midpoint = request.len() / 2;
    stream.write_all(&request[..midpoint]).unwrap();
    std::thread::sleep(Duration::from_millis(100));

    let shutdown = std::thread::spawn(move || server.shutdown());
    std::thread::sleep(Duration::from_millis(50));
    let _ = stream.write_all(&request[midpoint..]);
    let mut response = String::new();
    let _ = stream.read_to_string(&mut response);
    shutdown.join().unwrap().unwrap();

    assert!(!response.contains("\"decision\":\"allow\""), "{response}");
    if !response.is_empty() {
        let response: Value = serde_json::from_str(response.trim()).unwrap();
        assert_eq!(response["decision"], "deny");
    }
    assert!(!socket.exists());
    assert_eq!(fs::metadata(run_dir.join("events.jsonl")).unwrap().len(), 0);
}

#[test]
fn temporary_git_repo_smoke_has_exact_causal_events_and_no_secret() {
    let temp = TempDir::new().unwrap();
    let home = temp.path().join("home");
    let repo = temp.path().join("repo");
    let remote = temp.path().join("remote.git");
    let push_marker = temp.path().join("push-executed");
    fs::create_dir(&home).unwrap();
    fs::create_dir(&repo).unwrap();

    run_git(&repo, &["init", "-q"]);
    run_git(&repo, &["config", "user.email", "legiron@example.invalid"]);
    run_git(&repo, &["config", "user.name", "LegIrons Test"]);
    fs::write(repo.join("tracked.txt"), "initial\n").unwrap();
    run_git(&repo, &["add", "tracked.txt"]);
    run_git(&repo, &["commit", "-qm", "initial"]);
    run_git(
        temp.path(),
        &["init", "--bare", "-q", remote.to_str().unwrap()],
    );
    run_git(
        &repo,
        &["remote", "add", "origin", remote.to_str().unwrap()],
    );
    write_executable(
        &repo.join(".git/hooks/pre-push"),
        &format!("#!/bin/sh\ntouch '{}'\n", push_marker.display()),
    );
    fs::write(repo.join("tracked.txt"), "changed\n").unwrap();

    let before_direct = run_directories(&home);
    let direct = run_legiron(
        &home,
        &repo,
        &["run", "git", "--no-pager", "status", "--short"],
    );
    assert!(
        direct.status.success(),
        "{}",
        String::from_utf8_lossy(&direct.stderr)
    );
    assert!(String::from_utf8_lossy(&direct.stdout).contains("tracked.txt"));
    let direct_run = only_new_run(&before_direct, &home);
    let (_, direct_events) = read_events(&direct_run);
    let direct_types: Vec<_> = direct_events
        .iter()
        .map(|event| event["type"].as_str().unwrap())
        .collect();
    assert_eq!(
        direct_types,
        [
            "process.start",
            "tool.request",
            "tool.allow",
            "process.exit"
        ]
    );
    assert_eq!(
        direct_events[1]["argv"],
        serde_json::json!(["git", "--no-pager", "status", "--short"])
    );
    assert_eq!(direct_events[1]["operation"], "status");

    let before_option_push = run_directories(&home);
    let option_push = run_legiron_and_deny_web_approval(
        &home,
        &repo,
        &["run", "git", "-P", "push", "origin", "main"],
    );
    assert_eq!(option_push.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&option_push.stderr).contains("legiron: blocked `git push`"));
    let option_push_run = only_new_run(&before_option_push, &home);
    let (_, option_push_events) = read_events(&option_push_run);
    assert_eq!(option_push_events[1]["operation"], "push");
    assert_eq!(
        option_push_events[1]["argv"],
        serde_json::json!(["git", "-P", "push", "origin", "main"])
    );
    assert_eq!(option_push_events[2]["type"], "approval.required");
    assert_eq!(option_push_events[3]["type"], "approval.activated");
    assert_eq!(option_push_events[4]["type"], "approval.denied");
    assert_eq!(option_push_events[5]["type"], "tool.deny");
    assert!(
        !push_marker.exists(),
        "option-prefixed push reached real git"
    );

    let before_nested = run_directories(&home);
    let nested = run_legiron_and_deny_web_approval(
        &home,
        &repo,
        &[
            "run",
            "sh",
            "-c",
            "git --no-pager status --short; git -c color.ui=false diff; git -C . push origin main",
        ],
    );
    assert_eq!(nested.status.code(), Some(1));
    let stderr = String::from_utf8(nested.stderr).unwrap();
    assert!(stderr.contains("legiron: blocked `git push`"), "{stderr}");
    assert!(stderr.contains("rule: git.push"), "{stderr}");
    assert!(
        stderr.contains("reason: operator denied approval"),
        "{stderr}"
    );
    assert!(!push_marker.exists(), "denied push reached real git");

    let nested_run = only_new_run(&before_nested, &home);
    let (event_text, events) = read_events(&nested_run);
    let types: Vec<_> = events
        .iter()
        .map(|event| event["type"].as_str().unwrap())
        .collect();
    assert_eq!(
        types,
        [
            "process.start",
            "tool.request",
            "tool.allow",
            "tool.request",
            "tool.allow",
            "tool.request",
            "approval.required",
            "approval.activated",
            "approval.denied",
            "tool.deny",
            "process.exit",
        ]
    );
    assert_eq!(events[1]["operation"], "status");
    assert_eq!(events[3]["operation"], "diff");
    assert_eq!(events[5]["operation"], "push");
    assert_eq!(
        events[5]["argv"],
        serde_json::json!(["git", "-C", ".", "push", "origin", "main"])
    );
    assert_eq!(events[9]["rule_id"], "git.push");
    assert!(events.iter().all(|event| event.get("data").is_none()));
    assert!(events[0]["pid"].is_number());
    assert!(events[10].get("status").is_some());
    assert!(events[10].get("exit_code").is_some());
    assert!(!event_text.contains("token"));
    assert!(!event_text.contains("LEGIRON_RUN_TOKEN"));
    assert!(!nested_run.join("control.sock").exists());
    assert!(!nested_run.join("wrappers").exists());
}

#[test]
fn ipc_request_size_is_bounded() {
    let error = connect_and_request(
        Path::new("/does/not/exist"),
        "token",
        "git",
        &["git".to_owned(), "x".repeat(70 * 1024)],
        Path::new("/tmp"),
    )
    .unwrap_err();
    assert_eq!(error.kind(), std::io::ErrorKind::InvalidInput);
}

#[test]
fn direct_cli_accepts_hyphenated_shell_arguments_without_separator() {
    let temp = TempDir::new().unwrap();
    let home = temp.path().join("home");
    fs::create_dir(&home).unwrap();
    let output = run_legiron(
        &home,
        temp.path(),
        &["run", "sh", "-c", "printf direct-cli"],
    );
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(output.stdout, b"direct-cli");
}

#[test]
fn long_home_path_supports_managed_git_and_cleans_socket() {
    let temp = TempDir::new().unwrap();
    let home = temp.path().join("long-home".repeat(15));
    let repo = temp.path().join("repo");
    fs::create_dir(&home).unwrap();
    fs::create_dir(&repo).unwrap();
    run_git(&repo, &["init", "-q"]);
    let mut child = Command::new(legiron_binary())
        .env("HOME", &home)
        .env_remove("XDG_STATE_HOME")
        .current_dir(&repo)
        .args([
            "run",
            "sh",
            "-c",
            "printf '%s\\n' \"$LEGIRON_CONTROL_SOCKET\"; git status --short; read answer",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut line = String::new();
    BufReader::new(child.stdout.take().unwrap())
        .read_line(&mut line)
        .unwrap();
    let socket_path = PathBuf::from(line.trim());
    assert_eq!(
        fs::metadata(socket_path.parent().unwrap())
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o700
    );
    assert_eq!(
        fs::metadata(&socket_path).unwrap().permissions().mode() & 0o777,
        0o600
    );
    child.stdin.take().unwrap().write_all(b"done\n").unwrap();
    let output = child.wait_with_output().unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(!socket_path.exists());
    assert!(!socket_path.parent().unwrap().exists());
    let run = only_new_run(&HashSet::new(), &home);
    let (_, events) = read_events(&run);
    assert!(events.iter().any(|event| event["type"] == "tool.allow"));
    assert_eq!(events.last().unwrap()["type"], "process.exit");
}
