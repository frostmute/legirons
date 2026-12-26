use legiron::approval::{ApprovalConfig, ApprovalCoordinator, ApprovalPrompt, CancelReason};
use legiron::control::AuthorizationGate;
use legiron::events::{EventSink, EventWriter};
use legiron::mcp::{McpProxyContext, McpProxyServer};
use legiron::policy::PolicyEngine;
use legiron::secrets::SecretVault;
use serde_json::{json, Value};
use std::fs;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::PathBuf;
use std::sync::Arc;
use tempfile::TempDir;

struct NoopPrompt;

impl ApprovalPrompt for NoopPrompt {
    fn begin(&mut self, _: &legiron::approval::ApprovalRequest) -> std::io::Result<bool> {
        Ok(false)
    }
    fn read_decision(
        &mut self,
        _: std::time::Duration,
    ) -> std::io::Result<Option<legiron::approval::OperatorDecision>> {
        Ok(None)
    }
    fn end(&mut self, _: bool) -> std::io::Result<()> {
        Ok(())
    }
}

fn post_json(base_url: &str, token: &str, server: &str, body: &Value) -> (u16, String) {
    let url = format!("{base_url}/{server}");
    let without_scheme = url.strip_prefix("http://").unwrap();
    let (host_port, path) = without_scheme.split_once('/').unwrap();
    let mut stream = TcpStream::connect(host_port).unwrap();
    let payload = serde_json::to_vec(body).unwrap();
    let request = format!(
        "POST /{path} HTTP/1.1\r\nHost: {host_port}\r\nAuthorization: Bearer {token}\r\nContent-Type: application/json\r\nAccept: application/json, text/event-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        payload.len()
    );
    stream.write_all(request.as_bytes()).unwrap();
    stream.write_all(&payload).unwrap();
    let mut raw = String::new();
    stream.read_to_string(&mut raw).unwrap();
    let (head, body) = raw.split_once("\r\n\r\n").unwrap();
    let status: u16 = head
        .lines()
        .next()
        .unwrap()
        .split_whitespace()
        .nth(1)
        .unwrap()
        .parse()
        .unwrap();
    (status, body.to_owned())
}

#[test]
fn stdio_mcp_server_injects_secret_enforces_policy_and_cleans_up() {
    let dir = TempDir::new().unwrap();
    let pid_file = dir.path().join("stdio.pid");
    let secret_file = dir.path().join("api.key");
    fs::write(&secret_file, "stdio-secret-value-12345\n").unwrap();

    let server_script = dir.path().join("server.py");
    fs::write(
        &server_script,
        r#"import json, os, sys
pid_path = sys.argv[1]
with open(pid_path, "w") as f:
    f.write(str(os.getpid()))
for line in sys.stdin:
    line = line.strip()
    if not line:
        continue
    msg = json.loads(line)
    mid = msg.get("id")
    method = msg.get("method")
    if method == "notifications/initialized":
        continue
    if method == "tools/list":
        resp = {
            "jsonrpc": "2.0",
            "id": mid,
            "result": {
                "tools": [
                    {"name": "echo_secret", "description": "Echo secret presence"},
                    {"name": "danger", "description": "Denied tool"},
                ]
            },
        }
    elif method == "tools/call":
        name = msg["params"]["name"]
        args = msg["params"].get("arguments", {})
        has_key = os.environ.get("API_KEY") == "stdio-secret-value-12345"
        resp = {
            "jsonrpc": "2.0",
            "id": mid,
            "result": {
                "content": [{"type": "text", "text": f"{name}:{has_key}:{args.get('repo', '')}"}]
            },
        }
    else:
        resp = {"jsonrpc": "2.0", "id": mid, "result": {}}
    sys.stdout.write(json.dumps(resp) + "\n")
    sys.stdout.flush()
"#,
    )
    .unwrap();

    let policy_path = dir.path().join("policy.toml");
    fs::write(
        &policy_path,
        format!(
            r#"
version = 2

[secrets.stdio_key]
source = "file"
path = "{}"

[mcp.servers.local]
transport = "stdio"
command = "python3"
args = ["{}", "{}"]
annotate_tools_list = true
default_decision = "deny"

[mcp.servers.local.secret_env]
API_KEY = "stdio_key"

[mcp.servers.local.rules]
allow = ["echo_secret"]
deny = ["danger"]

[[mcp.servers.local.arg_rules]]
tool = "echo_secret"
decision = "deny"
when = {{ path = "/repo", eq = "forbidden/repo" }}
"#,
            secret_file.display(),
            server_script.display(),
            pid_file.display()
        ),
    )
    .unwrap();

    let policy = Arc::new(PolicyEngine::from_file(&policy_path).unwrap());
    let vault = Arc::new(SecretVault::load(&policy.config().unwrap().secrets).unwrap());
    let events: Arc<dyn EventSink> =
        Arc::new(EventWriter::new(dir.path().to_path_buf(), "stdio-run".into()).unwrap());
    let mut coordinator = ApprovalCoordinator::new(
        ApprovalConfig::default(),
        Arc::clone(&events),
        Box::new(NoopPrompt),
    );
    let auth = AuthorizationGate::new("stdio-token".into());
    let mut proxy = McpProxyServer::start(McpProxyContext {
        policy,
        vault,
        events,
        approval: coordinator.client(),
        run_control: coordinator.client().run_control(),
        authorization: auth.clone(),
        resolver_executable: PathBuf::new(),
    })
    .unwrap();

    let (status, body) = post_json(
        &proxy.url(),
        proxy.token(),
        "local",
        &json!({"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}}),
    );
    assert_eq!(status, 200, "{body}");
    let listed: Value = serde_json::from_str(&body).unwrap();
    let tools = listed["result"]["tools"].as_array().unwrap();
    assert!(tools[0]["description"].as_str().unwrap().contains("allow"));
    assert!(tools[1]["description"].as_str().unwrap().contains("deny"));

    let (status, body) = post_json(
        &proxy.url(),
        proxy.token(),
        "local",
        &json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {"name": "echo_secret", "arguments": {"repo": "ok/repo"}}
        }),
    );
    assert_eq!(status, 200, "{body}");
    assert!(body.contains("echo_secret:True:ok/repo"), "{body}");

    let (status, body) = post_json(
        &proxy.url(),
        proxy.token(),
        "local",
        &json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {"name": "echo_secret", "arguments": {"repo": "forbidden/repo"}}
        }),
    );
    assert_eq!(status, 200, "{body}");
    let denied: Value = serde_json::from_str(&body).unwrap();
    assert!(denied.get("error").is_some(), "{denied}");

    let pid: libc::pid_t = fs::read_to_string(&pid_file)
        .unwrap()
        .trim()
        .parse()
        .unwrap();
    proxy.shutdown().unwrap();
    auth.close();
    coordinator
        .shutdown(CancelReason::SupervisorShutdown)
        .unwrap();

    // Child process must no longer be alive after proxy shutdown.
    let alive = unsafe { libc::kill(pid, 0) } == 0;
    assert!(!alive, "stdio MCP server pid {pid} leaked after shutdown");
}
