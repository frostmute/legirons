use serde_json::Value;
use std::fs;
use std::process::Command;
use tempfile::TempDir;

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_legiron")
}

#[test]
fn init_generates_valid_profiles_and_respects_force() {
    let dir = TempDir::new().unwrap();
    for profile in ["generic", "claude-code", "codex"] {
        let path = dir.path().join(format!("{profile}.toml"));
        let output = Command::new(bin())
            .args(["init", "--profile", profile, "--output"])
            .arg(&path)
            .output()
            .unwrap();
        assert!(output.status.success(), "{output:?}");

        let check = Command::new(bin())
            .args(["policy", "check", "--json"])
            .arg(&path)
            .output()
            .unwrap();
        assert!(check.status.success(), "{check:?}");
        let parsed: Value = serde_json::from_slice(&check.stdout).unwrap();
        assert_eq!(parsed["valid"], true);
        assert_eq!(parsed["warnings"].as_array().unwrap().len(), 0);
    }

    let path = dir.path().join("generic.toml");
    let refused = Command::new(bin())
        .args(["init", "--output"])
        .arg(&path)
        .output()
        .unwrap();
    assert!(!refused.status.success());

    let forced = Command::new(bin())
        .args(["init", "--force", "--output"])
        .arg(&path)
        .output()
        .unwrap();
    assert!(forced.status.success());
}

#[test]
fn policy_check_reports_errors_warnings_and_secrets() {
    let dir = TempDir::new().unwrap();

    let invalid = dir.path().join("invalid.toml");
    fs::write(
        &invalid,
        r#"
version = 1
[mcp.servers.bad]
url = "http://example.com/mcp"
default_decision = "deny"
"#,
    )
    .unwrap();
    let output = Command::new(bin())
        .args(["policy", "check"])
        .arg(&invalid)
        .output()
        .unwrap();
    assert!(!output.status.success());

    let warned = dir.path().join("warned.toml");
    let secret_file = dir.path().join("secret");
    fs::write(&secret_file, "super-secret-value\n").unwrap();
    fs::write(
        &warned,
        format!(
            r#"
version = 1
[cli.git]
deny = ["push"]
allow = ["push", "--weird"]
default_decision = "allow_and_log"
[secrets.tok]
source = "file"
path = "{}"
[mcp.servers.local]
url = "http://127.0.0.1:9999/mcp"
default_decision = "deny"
[mcp.servers.local.auth]
type = "bearer"
secret = "tok"
"#,
            secret_file.display()
        ),
    )
    .unwrap();
    let output = Command::new(bin())
        .args(["policy", "check", "--check-secrets", "--json"])
        .arg(&warned)
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
    let parsed: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(parsed["valid"], true);
    assert_eq!(parsed["secrets_checked"], true);
    assert!(parsed["warnings"].as_array().unwrap().len() >= 2);
}

#[test]
fn policy_explain_handles_git_and_mcp_precedence() {
    let dir = TempDir::new().unwrap();
    let policy = dir.path().join("policy.toml");
    fs::write(
        &policy,
        r#"
version = 1
[cli.git]
deny = ["push"]
require_approval = ["push"]
allow = ["status"]
default_decision = "allow_and_log"
[mcp.servers.github]
url = "https://example.com/mcp"
default_decision = "require_approval"
[mcp.servers.github.rules]
allow = ["get_issue"]
deny = ["delete_repository"]
"#,
    )
    .unwrap();

    let git_push = Command::new(bin())
        .args(["policy", "explain"])
        .arg(&policy)
        .args(["--json", "git", "--no-pager", "push", "origin", "main"])
        .output()
        .unwrap();
    assert!(git_push.status.success(), "{git_push:?}");
    let parsed: Value = serde_json::from_slice(&git_push.stdout).unwrap();
    assert_eq!(parsed["decision"], "deny");
    assert_eq!(parsed["matched_by"], "deny");
    assert_eq!(parsed["rule_id"], "git.push");
    assert_eq!(parsed["shadowed_rules"][0], "cli.git.require_approval");

    let mcp_call = Command::new(bin())
        .args(["policy", "explain"])
        .arg(&policy)
        .args(["--json", "mcp", "github", "create_pull_request"])
        .output()
        .unwrap();
    assert!(mcp_call.status.success(), "{mcp_call:?}");
    let parsed: Value = serde_json::from_slice(&mcp_call.stdout).unwrap();
    assert_eq!(parsed["decision"], "require_approval");
    assert_eq!(parsed["matched_by"], "default_decision");
}
