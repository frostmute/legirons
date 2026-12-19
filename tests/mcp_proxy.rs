//! Integration tests for the LegIrons MCP proxy and credential broker.
//!
//! Run with:
//!   cargo test --test milestone45 -- --test-threads=1
//!
//! Each test spins up an ephemeral in-process mock HTTP MCP server on 127.0.0.1:0
//! that requires a real upstream secret (`Authorization: Bearer super-secret-upstream-token`)
//! and records every request it receives, so we can assert:
//!   - zero upstream calls occur on denied/unapproved actions,
//!   - the supervised child never sees the upstream secret in its environment,
//!   - exact-action binding prevents argument substitution after approval,
//!   - and secrets never leak into `events.jsonl` or `RunState`.

#![cfg(unix)]

use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use serde_json::{json, Value};
use tempfile::TempDir;

/// Recorded HTTP request received by the mock upstream MCP server.
#[derive(Debug, Clone)]
pub struct RecordedUpstreamCall {
    pub auth_header: Option<String>,
    pub body: serde_json::Value,
}

/// Minimal synchronous mock Streamable HTTP MCP server for deterministic tests.
pub struct MockUpstreamMcpServer {
    pub addr: SocketAddr,
    pub calls: Arc<Mutex<Vec<RecordedUpstreamCall>>>,
    shutdown: Arc<AtomicBool>,
    handle: Option<JoinHandle<()>>,
}

impl MockUpstreamMcpServer {
    pub fn start(expected_bearer: &'static str) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock upstream MCP");
        listener.set_nonblocking(true).expect("set nonblocking");
        let addr = listener.local_addr().expect("local addr");
        let calls = Arc::new(Mutex::new(Vec::new()));
        let shutdown = Arc::new(AtomicBool::new(false));

        let calls_bg = Arc::clone(&calls);
        let shutdown_bg = Arc::clone(&shutdown);

        let handle = thread::spawn(move || {
            while !shutdown_bg.load(Ordering::Acquire) {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
                        let mut buf = Vec::new();
                        let mut chunk = [0; 4096];
                        let header_end = loop {
                            let n = stream.read(&mut chunk).expect("read upstream headers");
                            assert!(n > 0, "incomplete upstream headers");
                            buf.extend_from_slice(&chunk[..n]);
                            if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                                break pos + 4;
                            }
                        };
                        let header = String::from_utf8_lossy(&buf[..header_end]);
                        let content_length: usize = header
                            .lines()
                            .find_map(|line| {
                                let (name, value) = line.split_once(':')?;
                                name.eq_ignore_ascii_case("content-length")
                                    .then(|| value.trim().parse().unwrap())
                            })
                            .expect("upstream content length");
                        while buf.len() < header_end + content_length {
                            let n = stream.read(&mut chunk).expect("read upstream body");
                            assert!(n > 0, "incomplete upstream body");
                            buf.extend_from_slice(&chunk[..n]);
                        }
                        let raw = String::from_utf8_lossy(&buf);
                        let auth_header = raw.lines().find_map(|line| {
                            let (k, v) = line.split_once(':')?;
                            k.eq_ignore_ascii_case("authorization")
                                .then(|| v.trim().to_owned())
                        });

                        let body: serde_json::Value =
                            serde_json::from_slice(&buf[header_end..header_end + content_length])
                                .expect("valid upstream JSON");
                        let stall = body["params"]["arguments"]["stall"].as_str();
                        if stall == Some("body") {
                            stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 100\r\n\r\n{").unwrap();
                        } else if stall == Some("stream") {
                            stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nConnection: close\r\n\r\ndata: partial").unwrap();
                        } else if stall == Some("idle_stream") {
                            stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nConnection: close\r\n\r\ndata: ready\n\n").unwrap();
                        }
                        calls_bg.lock().unwrap().push(RecordedUpstreamCall {
                            auth_header: auth_header.clone(),
                            body: body.clone(),
                        });
                        if stall.is_some() {
                            while !shutdown_bg.load(Ordering::Acquire) {
                                thread::sleep(Duration::from_millis(10));
                            }
                            continue;
                        }

                        let expected = format!("Bearer {expected_bearer}");
                        let (status, resp_json) = if auth_header.as_deref() != Some(&expected) {
                            (
                                "401 Unauthorized",
                                serde_json::json!({ "error": "bad upstream auth" }),
                            )
                        } else {
                            let id = body.get("id").cloned().unwrap_or(serde_json::Value::Null);
                            let method = body.get("method").and_then(|m| m.as_str()).unwrap_or("");
                            match method {
                                "tools/list" => (
                                    "200 OK",
                                    serde_json::json!({
                                        "jsonrpc": "2.0",
                                        "id": id,
                                        "result": {
                                            "tools": [
                                                { "name": "get_issue", "description": "Fetch an issue" },
                                                { "name": "create_pull_request", "description": "Open a PR" },
                                                { "name": "delete_repository", "description": "Delete repo" }
                                            ]
                                        }
                                    }),
                                ),
                                "tools/call" if body["params"]["arguments"]["fail"] == true => (
                                    "503 Service Unavailable",
                                    serde_json::json!({"error": "upstream failure"}),
                                ),
                                "tools/call" => (
                                    "200 OK",
                                    serde_json::json!({
                                        "jsonrpc": "2.0",
                                        "id": id,
                                        "result": { "content": [{ "type": "text", "text": "upstream_ok" }] }
                                    }),
                                ),
                                _ => (
                                    "200 OK",
                                    serde_json::json!({
                                        "jsonrpc": "2.0",
                                        "id": id,
                                        "result": { "ok": true }
                                    }),
                                ),
                            }
                        };

                        let payload = resp_json.to_string();
                        let response = format!(
                            "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{payload}",
                            payload.len()
                        );
                        let _ = stream.write_all(response.as_bytes());
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(10));
                    }
                    Err(_) => break,
                }
            }
        });

        Self {
            addr,
            calls,
            shutdown,
            handle: Some(handle),
        }
    }

    pub fn url(&self) -> String {
        format!("http://{}/mcp", self.addr)
    }
}

impl Drop for MockUpstreamMcpServer {
    fn drop(&mut self) {
        self.shutdown.store(true, Ordering::Release);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

const SECRET: &str = "super-secret-upstream-token";
const TIMEOUT: Duration = Duration::from_secs(10);

fn wait_for<T>(mut f: impl FnMut() -> Option<T>) -> T {
    let deadline = Instant::now() + TIMEOUT;
    loop {
        if let Some(value) = f() {
            return value;
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for test condition"
        );
        thread::sleep(Duration::from_millis(10));
    }
}

fn http(
    addr: &str,
    method: &str,
    path: &str,
    token: &str,
    body: &str,
    origin: bool,
) -> (u16, String) {
    let mut stream = TcpStream::connect(addr).unwrap();
    stream.set_read_timeout(Some(TIMEOUT)).unwrap();
    stream.set_write_timeout(Some(TIMEOUT)).unwrap();
    let origin_header = if origin {
        format!("Origin: http://{addr}\r\n")
    } else {
        String::new()
    };
    write!(stream, "{method} {path} HTTP/1.1\r\nHost: {addr}\r\nAuthorization: Bearer {token}\r\n{origin_header}Content-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len()).unwrap();
    let mut response = String::new();
    stream.read_to_string(&mut response).unwrap();
    let (headers, body) = response.split_once("\r\n\r\n").expect("HTTP response");
    let status = headers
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

// The actual supervised process sends requests, rather than the test process.
#[test]
#[ignore = "helper process launched by acceptance tests"]
fn m45_child_helper() {
    let dir = PathBuf::from(std::env::var_os("M45_DIR").unwrap());
    let url = std::env::var("LEGIRON_MCP_URL").unwrap();
    let token = std::env::var("LEGIRON_MCP_TOKEN").unwrap();
    assert!(std::env::var_os("GITHUB_TOKEN").is_none());
    assert!(!url.is_empty() && !token.is_empty());
    fs::write(dir.join("ready"), "ready").unwrap();
    let (addr, prefix) = url
        .strip_prefix("http://")
        .unwrap()
        .split_once('/')
        .unwrap();
    for index in 0.. {
        let job = dir.join(format!("job-{index}"));
        let command = wait_for(|| {
            if dir.join("stop").exists() {
                return Some(None);
            }
            fs::read_to_string(&job).ok().map(Some)
        });
        let Some(command) = command else { break };
        let request: Value = serde_json::from_str(&command).unwrap();
        let server = request["server"].as_str().unwrap_or("github");
        let auth = request["token"].as_str().unwrap_or(&token);
        if request["idle_stream"] == true {
            let mut stream = TcpStream::connect(addr).unwrap();
            let body = request["body"].to_string();
            write!(stream, "POST /{prefix}/{server} HTTP/1.1\r\nHost: {addr}\r\nAuthorization: Bearer {auth}\r\nContent-Length: {}\r\n\r\n{body}", body.len()).unwrap();
            let mut reader = BufReader::new(stream);
            loop {
                let mut line = String::new();
                reader.read_line(&mut line).unwrap();
                if line == "data: ready\n" {
                    break;
                }
            }
            fs::write(dir.join("stream-ready"), "ready").unwrap();
            wait_for(|| dir.join("close-stream").exists().then_some(()));
            drop(reader);
            fs::write(dir.join("stream-closed"), "closed").unwrap();
            continue;
        }
        let (status, body) = http(
            addr,
            "POST",
            &format!("/{prefix}/{server}"),
            auth,
            &request["body"].to_string(),
            false,
        );
        let path = dir.join(format!("response-{index}"));
        let tmp = path.with_extension("tmp");
        fs::write(&tmp, json!({"status": status, "body": body}).to_string()).unwrap();
        fs::rename(tmp, path).unwrap();
    }
}

struct Rig {
    temp: TempDir,
    upstream: MockUpstreamMcpServer,
    child: Child,
    console_addr: String,
    console_token: String,
    next_job: usize,
}

impl Rig {
    fn policy(dir: &Path, upstream: &MockUpstreamMcpServer) -> PathBuf {
        let path = dir.join("legiron.toml");
        fs::write(
            &path,
            format!(
                r#"version = 1
[secrets.github_pat]
source = "env"
var = "GITHUB_TOKEN"
scrub_from_child = true
[mcp.servers.github]
url = "{}"
timeout_secs = 3
annotate_tools_list = true
default_decision = "require_approval"
[mcp.servers.github.auth]
type = "bearer"
secret = "github_pat"
[mcp.servers.github.rules]
allow = ["get_issue"]
require_approval = ["create_pull_request"]
deny = ["delete_repository"]
"#,
                upstream.url()
            ),
        )
        .unwrap();
        path
    }

    fn new() -> Self {
        let temp = TempDir::new().unwrap();
        let upstream = MockUpstreamMcpServer::start(SECRET);
        let policy = Self::policy(temp.path(), &upstream);
        fs::create_dir(temp.path().join("home")).unwrap();
        let mut child = Command::new(env!("CARGO_BIN_EXE_legiron"))
            .args(["run", "--policy"])
            .arg(policy)
            .arg(std::env::current_exe().unwrap())
            .args([
                "--ignored",
                "--exact",
                "m45_child_helper",
                "--test-threads=1",
            ])
            .env("HOME", temp.path().join("home"))
            .env_remove("XDG_STATE_HOME")
            .env("GITHUB_TOKEN", SECRET)
            .env("M45_DIR", temp.path())
            .current_dir(temp.path())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let stderr = child.stderr.take().unwrap();
        let (tx, rx) = mpsc::channel();
        thread::spawn(move || {
            for line in BufReader::new(stderr).lines() {
                let Ok(line) = line else { break };
                let _ = tx.send(line);
            }
        });
        let deadline = Instant::now() + TIMEOUT;
        let url = loop {
            let line = rx
                .recv_timeout(deadline.saturating_duration_since(Instant::now()))
                .expect("operator console URL not printed");
            if let Some((_, url)) = line.split_once("operator console: ") {
                break url.to_owned();
            }
        };
        let (addr, token) = url
            .strip_prefix("http://")
            .unwrap()
            .split_once("/#token=")
            .unwrap();
        let rig = Self {
            temp,
            upstream,
            child,
            console_addr: addr.to_owned(),
            console_token: token.to_owned(),
            next_job: 0,
        };
        wait_for(|| rig.temp.path().join("ready").exists().then_some(()));
        rig
    }

    fn send(&mut self, body: Value) -> usize {
        self.send_request(json!({"body": body}))
    }

    fn send_request(&mut self, request: Value) -> usize {
        let index = self.next_job;
        self.next_job += 1;
        let path = self.temp.path().join(format!("job-{index}"));
        let tmp = path.with_extension("tmp");
        fs::write(&tmp, request.to_string()).unwrap();
        fs::rename(tmp, path).unwrap();
        index
    }

    fn raw_response(&self, index: usize) -> (u16, String) {
        let text = wait_for(|| {
            fs::read_to_string(self.temp.path().join(format!("response-{index}"))).ok()
        });
        let response: Value = serde_json::from_str(&text).unwrap();
        (
            response["status"].as_u64().unwrap() as u16,
            response["body"].as_str().unwrap().to_owned(),
        )
    }

    fn response(&self, index: usize) -> (u16, Value) {
        let (status, body) = self.raw_response(index);
        (status, serde_json::from_str(&body).unwrap())
    }

    fn state(&self) -> Value {
        let (status, body) = http(
            &self.console_addr,
            "GET",
            "/api/v1/state",
            &self.console_token,
            "",
            false,
        );
        assert_eq!(status, 200);
        assert!(!body.contains(SECRET), "secret leaked into RunState");
        serde_json::from_str(&body).unwrap()
    }

    fn pending(&self, except: Option<&str>) -> Value {
        wait_for(|| {
            let state = self.state();
            let pending = &state["pending_approval"];
            let id = pending["approval_id"].as_str()?;
            (Some(id) != except).then(|| pending.clone())
        })
    }

    fn post(&self, path: &str) -> u16 {
        http(
            &self.console_addr,
            "POST",
            path,
            &self.console_token,
            "{}",
            true,
        )
        .0
    }

    fn run_dir(&self) -> PathBuf {
        fs::read_dir(self.temp.path().join("home/.local/state/legiron/runs"))
            .unwrap()
            .next()
            .unwrap()
            .unwrap()
            .path()
    }

    fn finish(&mut self) {
        fs::write(self.temp.path().join("stop"), "").unwrap();
        let status = wait_for(|| self.child.try_wait().unwrap());
        assert!(status.success(), "supervised process failed: {status}");
    }
}

impl Drop for Rig {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn call(name: &str, arguments: Value) -> Value {
    json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":name,"arguments":arguments}})
}

fn assert_completion(fail: bool, expected_status: u16, outcome: &str) {
    let mut rig = Rig::new();
    let job = rig.send(call("get_issue", json!({"fail": fail})));
    assert_eq!(rig.raw_response(job).0, expected_status);
    rig.finish();
    let events: Vec<Value> = fs::read_to_string(rig.run_dir().join("events.jsonl"))
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    let allow = events
        .iter()
        .find(|event| event["type"] == "tool.allow")
        .unwrap();
    let completed = events
        .iter()
        .find(|event| event["type"] == "mcp.completed")
        .unwrap();
    let request_id = allow["request_id"]
        .as_str()
        .filter(|id| !id.is_empty())
        .unwrap();
    assert_eq!(completed["request_id"], request_id);
    assert_eq!(completed["outcome"], outcome);
    assert!(completed["elapsed_ms"].as_u64().is_some());
}

#[test]
fn m45_completion_records_success() {
    assert_completion(false, 200, "success");
}

#[test]
fn m45_completion_records_upstream_failure() {
    assert_completion(true, 502, "upstream_error");
}

#[test]
fn m45_kill_records_interrupted_completion() {
    for stage in ["headers", "body", "stream"] {
        let mut rig = Rig::new();
        rig.send(call("get_issue", json!({"stall": stage})));
        wait_for(|| (!rig.upstream.calls.lock().unwrap().is_empty()).then_some(()));
        assert_eq!(rig.post("/api/v1/run/kill"), 202);
        wait_for(|| rig.child.try_wait().unwrap());
        let events: Vec<Value> = fs::read_to_string(rig.run_dir().join("events.jsonl"))
            .unwrap()
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect();
        let completion = events
            .iter()
            .find(|event| event["type"] == "mcp.completed")
            .unwrap();
        assert_eq!(completion["outcome"], "interrupted", "stage {stage}");
    }
}

#[test]
fn m45_child_env_scrubs_brokered_secret_and_exposes_proxy_url() {
    let mut rig = Rig::new();
    rig.finish();
}

#[test]
fn m45_readonly_mcp_tool_allows_and_injects_secret_without_logging_it() {
    let mut rig = Rig::new();
    let job = rig.send(call("get_issue", json!({"query": SECRET})));
    let (status, response) = rig.response(job);
    assert_eq!(status, 200);
    assert_eq!(response["result"]["content"][0]["text"], "upstream_ok");
    let calls = rig.upstream.calls.lock().unwrap();
    assert_eq!(calls.len(), 1);
    assert_eq!(
        calls[0].auth_header.as_deref(),
        Some("Bearer super-secret-upstream-token")
    );
    assert_eq!(calls[0].body["params"]["arguments"]["query"], SECRET);
    drop(calls);
    rig.state();
    rig.finish();
    let events = fs::read_to_string(rig.run_dir().join("events.jsonl")).unwrap();
    assert!(events.contains("tool.allow"));
    assert!(!events.contains(SECRET), "secret leaked into events");
}

#[test]
fn m45_tools_list_annotates_policy_badges_for_agent() {
    let mut rig = Rig::new();
    let job = rig.send(json!({"jsonrpc":"2.0","id":1,"method":"tools/list"}));
    let (status, response) = rig.response(job);
    assert_eq!(status, 200);
    let tools = response["result"]["tools"].as_array().unwrap();
    for (name, badge) in [
        ("get_issue", "allow"),
        ("create_pull_request", "approval_required"),
        ("delete_repository", "deny"),
    ] {
        let tool = tools.iter().find(|tool| tool["name"] == name).unwrap();
        assert!(tool["description"]
            .as_str()
            .unwrap()
            .contains(&format!("[legiron: {badge}]")));
    }
    rig.finish();
}

#[test]
fn m45_denied_mcp_tool_fails_closed_before_upstream() {
    let mut rig = Rig::new();
    let job = rig.send(call("delete_repository", json!({})));
    let (_, response) = rig.response(job);
    assert_eq!(response["error"]["code"], -32001);
    assert_eq!(response["error"]["data"]["outcome"], "denied_by_policy");
    assert_eq!(response["error"]["data"]["retryable"], false);
    assert!(response["error"]["data"]["rule_id"].as_str().is_some());
    assert!(rig.upstream.calls.lock().unwrap().is_empty());
    rig.finish();
}

#[test]
fn m45_invalid_tokens_unknown_servers_and_methods_fail_closed() {
    let mut rig = Rig::new();
    let request = call("get_issue", json!({}));
    let job = rig.send_request(json!({"token": "invalid-token", "body": request}));
    assert_eq!(rig.raw_response(job).0, 401);
    let job = rig.send_request(json!({"server": "unknown", "body": call("get_issue", json!({}))}));
    let (_, response) = rig.response(job);
    assert!(response.get("error").is_some());
    let job = rig.send(json!({"jsonrpc":"2.0","id":1,"method":"unknown/method"}));
    let (_, response) = rig.response(job);
    assert_eq!(response["error"]["code"], -32601);
    assert!(rig.upstream.calls.lock().unwrap().is_empty());
    rig.finish();
}

#[test]
fn m45_mutating_mcp_tool_blocks_until_single_use_approval() {
    let mut rig = Rig::new();
    let job = rig.send(call(
        "create_pull_request",
        json!({"title":"Fix","base":"main"}),
    ));
    let pending = rig.pending(None);
    assert!(rig.upstream.calls.lock().unwrap().is_empty());
    assert!(!rig.temp.path().join(format!("response-{job}")).exists());
    let path = format!(
        "/api/v1/approvals/{}/approve",
        pending["approval_id"].as_str().unwrap()
    );
    assert_eq!(rig.post(&path), 202);
    assert_eq!(rig.post(&path), 409);
    assert_eq!(
        rig.response(job).1["result"]["content"][0]["text"],
        "upstream_ok"
    );
    let calls = rig.upstream.calls.lock().unwrap();
    assert_eq!(calls.len(), 1);
    assert_eq!(
        calls[0].auth_header.as_deref(),
        Some("Bearer super-secret-upstream-token")
    );
    drop(calls);
    rig.finish();
}

#[test]
fn m45_approval_is_single_use_and_bound_to_canonical_args_sha256() {
    let mut rig = Rig::new();
    let first = rig.send(call(
        "create_pull_request",
        json!({"title":"Fix","base":"main"}),
    ));
    let pending = rig.pending(None);
    let id = pending["approval_id"].as_str().unwrap().to_owned();
    let hash = pending["target"]["args_sha256"]
        .as_str()
        .unwrap()
        .to_owned();
    use sha2::{Digest, Sha256};
    let canonical = r#"{"base":"main","title":"Fix"}"#;
    assert_eq!(pending["target"]["canonical_args"], canonical);
    let digest = Sha256::digest(canonical.as_bytes());
    let expected: String = digest.iter().map(|byte| format!("{byte:02x}")).collect();
    assert_eq!(hash, expected);
    assert_eq!(rig.post(&format!("/api/v1/approvals/{id}/approve")), 202);
    rig.response(first);
    let second = rig.send(call(
        "create_pull_request",
        json!({"base":"prod","title":"Fix"}),
    ));
    let next = rig.pending(Some(&id));
    assert_ne!(next["target"]["args_sha256"], hash);
    assert_eq!(rig.upstream.calls.lock().unwrap().len(), 1);
    assert!(!rig.temp.path().join(format!("response-{second}")).exists());
    let next_id = next["approval_id"].as_str().unwrap().to_owned();
    assert_eq!(
        rig.post(&format!("/api/v1/approvals/{next_id}/approve")),
        202
    );
    rig.response(second);
    let third = rig.send(call(
        "create_pull_request",
        json!({"title":"Fix","base":"prod"}),
    ));
    let repeated = rig.pending(Some(&next_id));
    assert_eq!(
        repeated["target"]["args_sha256"],
        next["target"]["args_sha256"]
    );
    assert_eq!(rig.upstream.calls.lock().unwrap().len(), 2);
    assert!(!rig.temp.path().join(format!("response-{third}")).exists());
    let repeated_id = repeated["approval_id"].as_str().unwrap();
    assert_eq!(
        rig.post(&format!("/api/v1/approvals/{repeated_id}/deny")),
        202
    );
    let (_, denied) = rig.response(third);
    assert!(denied.get("error").is_some());
    let calls = rig.upstream.calls.lock().unwrap();
    assert_eq!(calls.len(), 2);
    assert_eq!(calls[0].body["params"]["arguments"]["base"], "main");
    assert_eq!(calls[1].body["params"]["arguments"]["base"], "prod");
    drop(calls);
    rig.finish();
}

#[test]
fn m45_run_kill_closes_mcp_proxy_and_prevents_upstream_execution() {
    let mut rig = Rig::new();
    rig.send(call("create_pull_request", json!({"title":"Fix"})));
    rig.pending(None);
    assert!(rig.upstream.calls.lock().unwrap().is_empty());
    assert_eq!(rig.post("/api/v1/run/kill"), 202);
    wait_for(|| rig.child.try_wait().unwrap());
    assert!(rig.upstream.calls.lock().unwrap().is_empty());
    let events = fs::read_to_string(rig.run_dir().join("events.jsonl")).unwrap();
    assert!(events.contains("approval.killed"));
    assert!(events.contains("run.kill_requested"));
}

#[test]
fn m45_missing_secret_fails_closed_and_manifest_labels_boundaries_honestly() {
    let temp = TempDir::new().unwrap();
    let upstream = MockUpstreamMcpServer::start(SECRET);
    let policy = Rig::policy(temp.path(), &upstream);
    let marker = temp.path().join("spawned");
    fs::create_dir(temp.path().join("home")).unwrap();
    let status = Command::new(env!("CARGO_BIN_EXE_legiron"))
        .args(["run", "--policy"])
        .arg(policy)
        .args(["sh", "-c", "touch \"$M45_MARKER\""])
        .env("HOME", temp.path().join("home"))
        .env_remove("XDG_STATE_HOME")
        .env("M45_MARKER", &marker)
        .env_remove("GITHUB_TOKEN")
        .current_dir(temp.path())
        .status()
        .unwrap();
    assert!(!status.success());
    assert!(
        !marker.exists(),
        "child started without its declared secret"
    );
    let mut rig = Rig::new();
    rig.finish();
    let metadata: Value =
        serde_json::from_slice(&fs::read(rig.run_dir().join("metadata.json")).unwrap()).unwrap();
    assert_eq!(
        metadata["enforcement"]["mcp_http_proxy"]["level"],
        "cooperative"
    );
    assert_eq!(
        metadata["enforcement"]["credential_broker"]["level"],
        "enforced"
    );
}

#[test]
fn invalid_upstream_urls_fail_before_child_spawn() {
    for url in [
        "http://192.0.2.1/mcp",
        "https://",
        "https://example.com:invalid/mcp",
        "http://localhost/mcp",
    ] {
        let temp = TempDir::new().unwrap();
        let policy = temp.path().join("policy.toml");
        let marker = temp.path().join("spawned");
        fs::write(
            &policy,
            format!(
                "version = 1\n[mcp.servers.test]\nurl = {url:?}\ndefault_decision = \"deny\"\n"
            ),
        )
        .unwrap();
        let output = Command::new(env!("CARGO_BIN_EXE_legiron"))
            .args(["run", "--policy"])
            .arg(policy)
            .args(["sh", "-c", "touch \"$M45_MARKER\""])
            .env("HOME", temp.path())
            .env_remove("XDG_STATE_HOME")
            .env("M45_MARKER", &marker)
            .output()
            .unwrap();
        assert!(!output.status.success(), "accepted invalid URL {url}");
        assert!(
            String::from_utf8_lossy(&output.stderr).contains("invalid MCP server"),
            "unexpected error for {url}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(!marker.exists(), "spawned child for invalid URL {url}");
    }
}

#[test]
fn disconnected_idle_mcp_stream_records_interruption() {
    let mut rig = Rig::new();
    rig.send_request(
        json!({"idle_stream": true, "body": call("get_issue", json!({"stall":"idle_stream"}))}),
    );
    wait_for(|| rig.temp.path().join("stream-ready").exists().then_some(()));
    let log = rig.run_dir().join("events.jsonl");
    thread::sleep(Duration::from_millis(300));
    assert!(!fs::read_to_string(&log).unwrap().contains("mcp.completed"));
    fs::write(rig.temp.path().join("close-stream"), "close").unwrap();
    wait_for(|| rig.temp.path().join("stream-closed").exists().then_some(()));
    let deadline = Instant::now() + Duration::from_secs(3);
    loop {
        let events = fs::read_to_string(&log).unwrap();
        if events.contains("mcp.completed") {
            assert!(events.contains("\"outcome\":\"interrupted\""));
            assert_eq!(events.matches("mcp.completed").count(), 1);
            break;
        }
        assert!(
            Instant::now() < deadline,
            "stream remained open after client disconnect"
        );
        thread::sleep(Duration::from_millis(10));
    }
    rig.finish();
}
