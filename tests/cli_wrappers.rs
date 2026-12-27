#![cfg(unix)]

use serde_json::Value;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use tempfile::TempDir;

fn legiron_binary() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_legiron"))
}

fn write_fake_tool(dir: &Path, name: &str, log_file: &Path) -> PathBuf {
    let path = dir.join(name);
    let body = format!(
        "#!/bin/sh\nprintf '{name}:%s\\n' \"$*\" >> '{}'\n",
        log_file.display()
    );
    fs::write(&path, body).unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
    path
}

fn find_only_run_dir(state_home: &Path) -> PathBuf {
    let runs_dir = state_home.join("legiron").join("runs");
    let mut entries: Vec<_> = fs::read_dir(&runs_dir)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .collect();
    assert_eq!(entries.len(), 1, "expected one run dir in {runs_dir:?}");
    entries.pop().unwrap()
}

#[test]
fn generalized_cli_wrappers_enforce_policy_manifest_and_command_secret_redaction() {
    let temp = TempDir::new().unwrap();
    let bin_dir = temp.path().join("bin");
    let state_home = temp.path().join("state");
    let log_file = temp.path().join("invocations.log");
    fs::create_dir(&bin_dir).unwrap();
    fs::create_dir(&state_home).unwrap();

    for tool in ["gh", "npm", "cargo", "mytool"] {
        write_fake_tool(&bin_dir, tool, &log_file);
    }

    let policy_path = temp.path().join("policy.toml");
    fs::write(
        &policy_path,
        r#"
version = 1

[cli.gh]
allow = ["pr list"]
deny = ["pr merge"]
default_decision = "allow_and_log"

[cli.npm]
allow = ["view"]
deny = ["publish"]
default_decision = "allow_and_log"

[cli.cargo]
allow = ["test"]
deny = ["publish"]
default_decision = "allow_and_log"

[cli.mytool]
allow = ["status"]
deny = ["deploy"]
default_decision = "deny"

[secrets.cmd_tok]
source = "command"
command = "printf"
args = ["super-cmd-secret-999\n"]
timeout_secs = 5
"#,
    )
    .unwrap();

    // Policy check with --check-secrets validates command source end-to-end.
    let check = Command::new(legiron_binary())
        .args([
            "policy",
            "check",
            policy_path.to_str().unwrap(),
            "--check-secrets",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        check.status.success(),
        "policy check failed: {}",
        String::from_utf8_lossy(&check.stderr)
    );
    let check_json: Value = serde_json::from_slice(&check.stdout).unwrap();
    assert_eq!(check_json["valid"], true);
    assert_eq!(check_json["secrets_checked"], true);

    // Policy explain supports both configured tools and built-in profiles.
    let explain_gh = Command::new(legiron_binary())
        .args([
            "policy",
            "explain",
            policy_path.to_str().unwrap(),
            "--json",
            "gh",
            "-R",
            "org/repo",
            "pr",
            "merge",
            "42",
        ])
        .output()
        .unwrap();
    assert!(explain_gh.status.success());
    let explain_gh_json: Value = serde_json::from_slice(&explain_gh.stdout).unwrap();
    assert_eq!(explain_gh_json["decision"], "deny");
    assert_eq!(explain_gh_json["rule_id"], "gh.pr.merge");

    let explain_kubectl = Command::new(legiron_binary())
        .args([
            "policy",
            "explain",
            policy_path.to_str().unwrap(),
            "--json",
            "kubectl",
            "-n",
            "prod",
            "delete",
            "pod",
            "api",
        ])
        .output()
        .unwrap();
    assert!(explain_kubectl.status.success());
    let explain_kubectl_json: Value = serde_json::from_slice(&explain_kubectl.stdout).unwrap();
    assert_eq!(explain_kubectl_json["decision"], "require_approval");
    assert_eq!(explain_kubectl_json["rule_id"], "kubectl.delete");

    let path_env = format!(
        "{}:{}",
        bin_dir.display(),
        std::env::var("PATH").unwrap_or_default()
    );
    let output = Command::new(legiron_binary())
        .env("XDG_STATE_HOME", &state_home)
        .env("PATH", &path_env)
        .args([
            "run",
            "--policy",
            policy_path.to_str().unwrap(),
            "sh",
            "-c",
            "gh pr list && ! gh pr merge 42 && ! npm publish && cargo test --locked && ! cargo publish && mytool status super-cmd-secret-999 && ! mytool deploy",
        ])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "supervised run failed: stdout={} stderr={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );

    let invoked = fs::read_to_string(&log_file).unwrap();
    assert!(invoked.contains("gh:pr list\n"), "got:\n{invoked}");
    assert!(invoked.contains("cargo:test --locked\n"), "got:\n{invoked}");
    assert!(
        invoked.contains("mytool:status super-cmd-secret-999\n"),
        "got:\n{invoked}"
    );
    assert!(!invoked.contains("pr merge"), "got:\n{invoked}");
    assert!(!invoked.contains("npm:publish"), "got:\n{invoked}");
    assert!(!invoked.contains("cargo:publish"), "got:\n{invoked}");
    assert!(!invoked.contains("mytool:deploy"), "got:\n{invoked}");

    let run_dir = find_only_run_dir(&state_home);
    let metadata: Value =
        serde_json::from_str(&fs::read_to_string(run_dir.join("metadata.json")).unwrap()).unwrap();
    for tool in ["gh", "npm", "cargo", "mytool"] {
        assert_eq!(
            metadata["enforcement"]["cli_tools"][tool]["level"],
            "cooperative"
        );
        assert_eq!(
            metadata["enforcement"]["cli_tools"][tool]["mechanism"],
            "managed_path_wrapper"
        );
    }

    let events_raw = fs::read_to_string(run_dir.join("events.jsonl")).unwrap();
    assert!(
        !events_raw.contains("super-cmd-secret-999"),
        "command secret leaked into events.jsonl:\n{events_raw}"
    );
    assert!(events_raw.contains("[REDACTED_SECRET]"));
    assert!(events_raw.contains("\"tool\":\"gh\""));
    assert!(events_raw.contains("\"tool\":\"npm\""));
    assert!(events_raw.contains("\"tool\":\"cargo\""));
    assert!(events_raw.contains("\"tool\":\"mytool\""));
}

#[test]
fn command_secret_failure_fails_run_closed_before_spawning_child() {
    let temp = TempDir::new().unwrap();
    let state_home = temp.path().join("state");
    let marker = temp.path().join("should-not-exist");
    fs::create_dir(&state_home).unwrap();

    let policy_path = temp.path().join("policy.toml");
    fs::write(
        &policy_path,
        r#"
version = 1

[secrets.broken]
source = "command"
command = "sh"
args = ["-c", "exit 9"]
timeout_secs = 5
"#,
    )
    .unwrap();

    let output = Command::new(legiron_binary())
        .env("XDG_STATE_HOME", &state_home)
        .args([
            "run",
            "--policy",
            policy_path.to_str().unwrap(),
            "touch",
            marker.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(!output.status.success());
    assert!(!marker.exists(), "child command ran despite secret failure");
}
