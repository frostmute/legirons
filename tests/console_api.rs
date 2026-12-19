#![cfg(unix)]

use legiron::approval::{
    ApprovalConfig, ApprovalCoordinator, ApprovalPrompt, ApprovalRequest, ApprovalState,
    CancelReason, OperatorDecision, UnavailableApprovalPrompt,
};
use legiron::console::OperatorServer;
use legiron::events::{
    EnforcementManifest, Event, EventRecorder, EventSink, EventWriter, RunMetadata,
};
use legiron::policy::Action;
use legiron::run_state::RunState;
use legiron::supervisor::Supervisor;
use serde_json::Value;
use std::collections::{BTreeSet, HashMap};
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{Ipv4Addr, Shutdown, SocketAddrV4, TcpListener, TcpStream};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};
use tempfile::TempDir;

const TIMEOUT: Duration = Duration::from_secs(2);

struct HttpResponse {
    status: u16,
    headers: HashMap<String, String>,
    body: Vec<u8>,
}

struct Rig {
    _temp: TempDir,
    run_dir: PathBuf,
    recorder: EventRecorder,
    client: legiron::approval::ApprovalClient,
    resolver: legiron::approval::ApprovalResolver,
    coordinator: ApprovalCoordinator,
    server: OperatorServer,
    host: String,
    origin: String,
    token: String,
}

impl Rig {
    fn new() -> Self {
        Self::with_prompt(Box::new(UnavailableApprovalPrompt))
    }

    fn with_prompt(prompt: Box<dyn ApprovalPrompt>) -> Self {
        let temp = TempDir::new().unwrap();
        let run_dir = temp.path().join("run");
        fs::create_dir(&run_dir).unwrap();
        let metadata = RunMetadata {
            run_id: "http-test-run".to_owned(),
            command: "/bin/sh".to_owned(),
            args: vec!["-c".to_owned(), "sleep 10".to_owned()],
            cwd: "/tmp".to_owned(),
            start_ts: "2026-09-03T12:00:00Z".to_owned(),
            enforcement: EnforcementManifest::default(),
        };
        let writer = EventWriter::new(run_dir.clone(), metadata.run_id.clone()).unwrap();
        writer.write_metadata(&metadata).unwrap();
        let state = Arc::new(Mutex::new(RunState::new(&metadata)));
        let recorder = EventRecorder::new(writer, state);
        let audit: Arc<dyn EventSink> = Arc::new(recorder.clone());
        let mut coordinator = ApprovalCoordinator::pending(
            ApprovalConfig {
                timeout: Duration::from_secs(5),
            },
            audit,
        );
        let resolver = coordinator.register_resolver();
        let client = coordinator.client();
        let mut server = OperatorServer::bind(recorder.run_state(), resolver.clone()).unwrap();
        recorder
            .emit(Event::ProcessStart {
                pid: 4242,
                command: metadata.command.clone(),
                cwd: metadata.cwd.clone(),
            })
            .unwrap();
        coordinator.start(prompt);
        server.start().unwrap();
        let operator_url = server.operator_url();
        let (origin, fragment) = operator_url.split_once("/#token=").unwrap();
        let token = fragment.to_owned();
        let host = server.local_addr().to_string();
        assert_eq!(origin, format!("http://{host}"));
        Self {
            _temp: temp,
            run_dir,
            recorder,
            client,
            resolver,
            coordinator,
            server,
            host: host.clone(),
            origin: format!("http://{host}"),
            token,
        }
    }

    fn get(&self, path: &str, token: Option<&str>) -> HttpResponse {
        let mut headers = vec![format!("Host: {}", self.host)];
        if let Some(token) = token {
            headers.push(format!("Authorization: Bearer {token}"));
            headers.push("Content-Type: application/json".to_owned());
        }
        self.request("GET", path, &headers, b"")
    }

    fn post(&self, path: &str) -> HttpResponse {
        self.request(
            "POST",
            path,
            &[
                format!("Host: {}", self.host),
                format!("Authorization: Bearer {}", self.token),
                format!("Origin: {}", self.origin),
                "Content-Type: application/json".to_owned(),
                "Content-Length: 2".to_owned(),
            ],
            b"{}",
        )
    }

    fn request(&self, method: &str, path: &str, headers: &[String], body: &[u8]) -> HttpResponse {
        raw_request(self.server.local_addr(), method, path, headers, body)
    }
}

impl Drop for Rig {
    fn drop(&mut self) {
        let _ = self.server.shutdown();
        let _ = self.coordinator.shutdown(CancelReason::SupervisorShutdown);
    }
}

fn raw_request(
    address: SocketAddrV4,
    method: &str,
    path: &str,
    headers: &[String],
    body: &[u8],
) -> HttpResponse {
    let mut stream = TcpStream::connect(address).unwrap();
    stream.set_read_timeout(Some(TIMEOUT)).unwrap();
    stream.set_write_timeout(Some(TIMEOUT)).unwrap();
    write!(stream, "{method} {path} HTTP/1.1\r\n").unwrap();
    for header in headers {
        write!(stream, "{header}\r\n").unwrap();
    }
    write!(stream, "Connection: close\r\n\r\n").unwrap();
    stream.write_all(body).unwrap();
    stream.shutdown(Shutdown::Write).unwrap();
    let mut bytes = Vec::new();
    stream.read_to_end(&mut bytes).unwrap();
    parse_response(bytes)
}

fn parse_response(bytes: Vec<u8>) -> HttpResponse {
    let split = bytes
        .windows(4)
        .position(|window| window == b"\r\n\r\n")
        .expect("HTTP response headers");
    let head = std::str::from_utf8(&bytes[..split]).unwrap();
    let mut lines = head.split("\r\n");
    let status = lines
        .next()
        .unwrap()
        .split_whitespace()
        .nth(1)
        .unwrap()
        .parse()
        .unwrap();
    let headers = lines
        .map(|line| {
            let (name, value) = line.split_once(':').unwrap();
            (name.to_ascii_lowercase(), value.trim().to_owned())
        })
        .collect();
    HttpResponse {
        status,
        headers,
        body: bytes[split + 4..].to_vec(),
    }
}

fn assert_hardened(response: &HttpResponse) {
    assert_eq!(response.headers["cache-control"], "no-store");
    assert_eq!(response.headers["x-content-type-options"], "nosniff");
    assert_eq!(response.headers["referrer-policy"], "no-referrer");
    assert_eq!(response.headers["x-frame-options"], "DENY");
    assert_eq!(
        response.headers["cross-origin-opener-policy"],
        "same-origin"
    );
    assert_eq!(
        response.headers["cross-origin-resource-policy"],
        "same-origin"
    );
    assert_eq!(
        response.headers["permissions-policy"],
        "camera=(), microphone=(), geolocation=()"
    );
    let csp = &response.headers["content-security-policy"];
    assert!(csp.contains("default-src 'none'"));
    assert!(csp.contains("script-src 'self'"));
    assert!(csp.contains("connect-src 'self'"));
    assert!(csp.contains("frame-ancestors 'none'"));
    assert!(!response.headers.contains_key("access-control-allow-origin"));
}

fn action(label: &str) -> Action {
    Action {
        tool: "git".to_owned(),
        operation: "push".to_owned(),
        argv: vec!["git".to_owned(), "push".to_owned(), label.to_owned()],
        cwd: PathBuf::from("/tmp"),
    }
}

fn submit(rig: &Rig, label: &str) -> legiron::approval::ApprovalHandle {
    rig.client
        .submit(
            action(label),
            PathBuf::from("/bin/true"),
            "git.push".to_owned(),
            "push requires approval".to_owned(),
        )
        .unwrap()
}

fn wait_active(rig: &Rig) -> ApprovalRequest {
    let deadline = Instant::now() + TIMEOUT;
    loop {
        if let Some(request) = rig.resolver.active_request() {
            return request;
        }
        assert!(Instant::now() < deadline, "approval did not become active");
        thread::sleep(Duration::from_millis(2));
    }
}

fn event_values(path: &Path) -> Vec<Value> {
    fs::read_to_string(path.join("events.jsonl"))
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect()
}

#[test]
fn static_assets_are_exact_hardened_and_never_contain_token() {
    let rig = Rig::new();
    for (path, expected_type, expected) in [
        (
            "/",
            "text/html; charset=utf-8",
            include_bytes!("../src/console/index.html").as_slice(),
        ),
        (
            "/app.css",
            "text/css; charset=utf-8",
            include_bytes!("../src/console/app.css").as_slice(),
        ),
        (
            "/app.js",
            "text/javascript; charset=utf-8",
            include_bytes!("../src/console/app.js").as_slice(),
        ),
    ] {
        let response = rig.get(path, None);
        assert_eq!(response.status, 200);
        assert_eq!(response.headers["content-type"], expected_type);
        assert_eq!(response.body, expected);
        assert_hardened(&response);
        assert!(!String::from_utf8_lossy(&response.body).contains(&rig.token));
    }
    let url = rig.server.operator_url();
    assert_eq!(url.matches("#token=").count(), 1);
    assert!(!url.contains("?token="));
    assert!(!fs::read_to_string(rig.run_dir.join("metadata.json"))
        .unwrap()
        .contains(&rig.token));
    let parsed_token = uuid::Uuid::parse_str(&rig.token).expect("console token is UUID");
    assert_eq!(parsed_token.get_version_num(), 4);
    assert!(!fs::read_to_string(rig.run_dir.join("events.jsonl"))
        .unwrap()
        .contains(&rig.token));
}

#[test]
fn request_security_and_error_semantics_are_strict() {
    let rig = Rig::new();
    assert_eq!(rig.get("/api/v1/state", None).status, 401);
    assert_eq!(
        rig.request(
            "GET",
            "/api/v1/state",
            &[
                format!("Host: {}", rig.host),
                "Authorization: Bearer wrong".to_owned(),
            ],
            b"",
        )
        .status,
        401
    );
    assert_eq!(
        rig.request("GET", "/", &["Host: localhost".to_owned()], b"")
            .status,
        403
    );
    assert_eq!(
        rig.request(
            "GET",
            "/",
            &[format!("Host: {}", rig.host), format!("Host: {}", rig.host)],
            b"",
        )
        .status,
        403
    );
    assert_eq!(rig.get("/missing", None).status, 404);
    let wrong_method = rig.request(
        "GET",
        "/api/v1/run/kill",
        &[format!("Host: {}", rig.host)],
        b"",
    );
    assert_eq!(wrong_method.status, 405);
    assert_eq!(wrong_method.headers["allow"], "POST");
    let options = rig.request(
        "OPTIONS",
        "/api/v1/run/kill",
        &[format!("Host: {}", rig.host)],
        b"",
    );
    assert_eq!(options.status, 405);
    assert!(!options.headers.contains_key("access-control-allow-origin"));

    let missing_origin = rig.request(
        "POST",
        "/api/v1/run/kill",
        &[
            format!("Host: {}", rig.host),
            format!("Authorization: Bearer {}", rig.token),
            "Content-Type: application/json".to_owned(),
            "Content-Length: 2".to_owned(),
        ],
        b"{}",
    );
    assert_eq!(missing_origin.status, 403);
    let wrong_origin = rig.request(
        "POST",
        "/api/v1/run/kill",
        &[
            format!("Host: {}", rig.host),
            format!("Authorization: Bearer {}", rig.token),
            "Origin: http://127.0.0.1:1".to_owned(),
            "Content-Type: application/json".to_owned(),
            "Content-Length: 2".to_owned(),
        ],
        b"{}",
    );
    assert_eq!(wrong_origin.status, 403);
    let wrong_body = rig.request(
        "POST",
        "/api/v1/run/kill",
        &[
            format!("Host: {}", rig.host),
            format!("Authorization: Bearer {}", rig.token),
            format!("Origin: {}", rig.origin),
            "Content-Type: application/json".to_owned(),
            "Content-Length: 3".to_owned(),
        ],
        b"{ }",
    );
    assert_eq!(wrong_body.status, 400);
    let wrong_type = rig.request(
        "POST",
        "/api/v1/run/kill",
        &[
            format!("Host: {}", rig.host),
            format!("Authorization: Bearer {}", rig.token),
            format!("Origin: {}", rig.origin),
            "Content-Type: text/plain".to_owned(),
            "Content-Length: 2".to_owned(),
        ],
        b"{}",
    );
    assert_eq!(wrong_type.status, 400);

    let mut many = vec![format!("Host: {}", rig.host)];
    for index in 0..32 {
        many.push(format!("X-Test-{index}: value"));
    }
    assert_eq!(rig.request("GET", "/", &many, b"").status, 431);
    let huge = rig.request(
        "GET",
        "/",
        &[
            format!("Host: {}", rig.host),
            format!("X-Huge: {}", "x".repeat(9 * 1024)),
        ],
        b"",
    );
    assert_eq!(huge.status, 431);
}

#[test]
fn idle_incomplete_client_times_out_without_blocking_other_requests() {
    let rig = Rig::new();
    let mut stalled = TcpStream::connect(rig.server.local_addr()).unwrap();
    stalled
        .set_read_timeout(Some(Duration::from_secs(3)))
        .unwrap();
    write!(stalled, "GET / HTTP/1.1\r\n").unwrap();

    assert_eq!(rig.get("/", None).status, 200);
    thread::sleep(Duration::from_millis(2_200));
    let mut byte = [0_u8; 1];
    assert_eq!(stalled.read(&mut byte).unwrap(), 0);
}

#[test]
fn state_schema_manifest_activity_and_pending_approval_match_console_contract() {
    let rig = Rig::new();
    rig.recorder
        .emit(Event::ToolRequest {
            tool: "git".to_owned(),
            operation: "status".to_owned(),
            argv: vec!["git".to_owned(), "status".to_owned()],
            cwd: "/tmp".to_owned(),
        })
        .unwrap();
    let handle = submit(&rig, "origin");
    let active = wait_active(&rig);
    let response = rig.get("/api/v1/state", Some(&rig.token));
    assert_eq!(response.status, 200);
    assert_eq!(
        response.headers["content-type"],
        "application/json; charset=utf-8"
    );
    assert_hardened(&response);
    let state: Value = serde_json::from_slice(&response.body).unwrap();
    let keys: BTreeSet<_> = state
        .as_object()
        .unwrap()
        .keys()
        .map(String::as_str)
        .collect();
    assert_eq!(
        keys,
        BTreeSet::from([
            "run_id",
            "command",
            "args",
            "pid",
            "cwd",
            "started_at",
            "status",
            "audit_health",
            "pending_approval",
            "enforcement_manifest",
            "activity",
        ])
    );
    assert_eq!(state["status"]["kind"], "running");
    assert_eq!(state["audit_health"], "healthy");
    assert_eq!(state["pid"], 4242);
    assert_eq!(
        state["pending_approval"]["approval_id"],
        active.approval_id()
    );
    assert_eq!(state["pending_approval"]["operation"], "push");
    assert_eq!(state["enforcement_manifest"]["git"]["level"], "cooperative");
    assert!(state["activity"]
        .as_array()
        .unwrap()
        .iter()
        .all(|row| row.get("ts").is_some()
            && row.get("type").is_some()
            && row.get("seq").is_some()
            && row.get("summary").is_some()));
    assert!(!String::from_utf8(response.body)
        .unwrap()
        .contains(&rig.token));
    rig.post(&format!(
        "/api/v1/approvals/{}/deny",
        handle.request().approval_id()
    ));
}

#[test]
fn web_approval_routes_enforce_active_exactly_once_fifo_semantics() {
    let rig = Rig::new();
    let first = submit(&rig, "first");
    let second = submit(&rig, "second");
    let active = wait_active(&rig);
    assert_eq!(active.approval_id(), first.request().approval_id());
    assert_eq!(
        rig.post(&format!(
            "/api/v1/approvals/{}/approve",
            second.request().approval_id()
        ))
        .status,
        409
    );
    assert_eq!(
        rig.post("/api/v1/approvals/approval_stale/approve").status,
        409
    );
    let approve_path = format!(
        "/api/v1/approvals/{}/approve",
        first.request().approval_id()
    );
    assert_eq!(rig.post(&approve_path).status, 202);
    assert_eq!(rig.post(&approve_path).status, 409);
    assert_eq!(first.wait_timeout(TIMEOUT), ApprovalState::Approved);

    let active = wait_active(&rig);
    assert_eq!(active.approval_id(), second.request().approval_id());
    let deny_path = format!("/api/v1/approvals/{}/deny", second.request().approval_id());
    assert_eq!(rig.post(&deny_path).status, 202);
    assert!(matches!(
        second.wait_timeout(TIMEOUT),
        ApprovalState::Denied { .. }
    ));
    let events = event_values(&rig.run_dir);
    assert_eq!(
        events
            .iter()
            .filter(|event| event["type"] == "approval.approved")
            .count(),
        1
    );
    assert_eq!(
        events
            .iter()
            .find(|event| event["type"] == "approval.approved")
            .unwrap()["source"],
        "web"
    );
    assert_eq!(
        events
            .iter()
            .find(|event| event["type"] == "approval.denied")
            .unwrap()["source"],
        "web"
    );
}

#[test]
fn web_kill_uses_run_control_cancels_queue_and_closes_mutations() {
    let rig = Rig::new();
    let first = submit(&rig, "first");
    let second = submit(&rig, "second");
    wait_active(&rig);
    assert_eq!(rig.post("/api/v1/run/kill").status, 202);
    assert_eq!(first.wait_timeout(TIMEOUT), ApprovalState::Killed);
    let deadline = Instant::now() + TIMEOUT;
    while !rig.client.kill_requested() {
        assert!(Instant::now() < deadline, "Kill did not reach RunControl");
        thread::sleep(Duration::from_millis(2));
    }
    assert!(matches!(
        second.wait_timeout(TIMEOUT),
        ApprovalState::Cancelled(CancelReason::RunKilled)
    ));
    assert_eq!(rig.post("/api/v1/run/kill").status, 410);
    assert_eq!(rig.get("/api/v1/state", Some(&rig.token)).status, 200);

    let events = event_values(&rig.run_dir);
    let types: Vec<_> = events
        .iter()
        .map(|event| event["type"].as_str().unwrap())
        .collect();
    let killed = types
        .iter()
        .position(|kind| *kind == "approval.killed")
        .unwrap();
    let denied = types.iter().position(|kind| *kind == "tool.deny").unwrap();
    let requested = types
        .iter()
        .position(|kind| *kind == "run.kill_requested")
        .unwrap();
    assert!(killed < denied && denied < requested);
    assert_eq!(events[requested]["source"], "web");
    assert_eq!(
        events
            .iter()
            .filter(|event| event["type"] == "run.kill_requested")
            .count(),
        1
    );
    assert!(!events.iter().any(|event| event["type"] == "tool.allow"));
}

struct GatedTerminalPrompt {
    active: Sender<ApprovalRequest>,
    reading: Sender<()>,
    release: Receiver<()>,
}

impl ApprovalPrompt for GatedTerminalPrompt {
    fn begin(&mut self, request: &ApprovalRequest) -> std::io::Result<bool> {
        self.active.send(request.clone()).unwrap();
        Ok(true)
    }

    fn read_decision(&mut self, _wait: Duration) -> std::io::Result<Option<OperatorDecision>> {
        self.reading.send(()).unwrap();
        self.release.recv().unwrap();
        Ok(Some(OperatorDecision::KillRun))
    }

    fn end(&mut self, _resume_child: bool) -> std::io::Result<()> {
        Ok(())
    }
}

#[test]
fn web_decision_wins_race_against_terminal_reader_and_headless_prompt_works() {
    let (active_tx, active_rx) = mpsc::channel();
    let (reading_tx, reading_rx) = mpsc::channel();
    let (release_tx, release_rx) = mpsc::channel();
    let rig = Rig::with_prompt(Box::new(GatedTerminalPrompt {
        active: active_tx,
        reading: reading_tx,
        release: release_rx,
    }));
    let handle = submit(&rig, "race");
    let active = active_rx.recv_timeout(TIMEOUT).unwrap();
    reading_rx.recv_timeout(TIMEOUT).unwrap();
    assert_eq!(
        rig.post(&format!(
            "/api/v1/approvals/{}/approve",
            active.approval_id()
        ))
        .status,
        202
    );
    release_tx.send(()).unwrap();
    assert_eq!(handle.wait_timeout(TIMEOUT), ApprovalState::Approved);
    assert!(!rig.client.kill_requested());

    let headless = Rig::new();
    let handle = submit(&headless, "headless");
    let active = wait_active(&headless);
    assert_eq!(
        headless
            .post(&format!(
                "/api/v1/approvals/{}/approve",
                active.approval_id()
            ))
            .status,
        202
    );
    assert_eq!(handle.wait_timeout(TIMEOUT), ApprovalState::Approved);
}

#[test]
fn shutdown_joins_server_and_bind_failure_happens_before_child_spawn() {
    let mut rig = Rig::new();
    let address = rig.server.local_addr();
    rig.server.close_mutations();
    assert_eq!(rig.post("/api/v1/run/kill").status, 410);
    assert_eq!(rig.get("/api/v1/state", Some(&rig.token)).status, 200);
    rig.server.shutdown().unwrap();
    assert!(TcpStream::connect_timeout(&address.into(), Duration::from_millis(200)).is_err());

    let temp = TempDir::new().unwrap();
    let run_dir = temp.path().join("run");
    fs::create_dir(&run_dir).unwrap();
    let marker = temp.path().join("spawned");
    let occupied = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let address = match occupied.local_addr().unwrap() {
        std::net::SocketAddr::V4(address) => address,
        _ => unreachable!(),
    };
    let mut supervisor = Supervisor::new("bind-failure".to_owned(), run_dir);
    supervisor.set_console_addr_for_test(address);
    let error = supervisor
        .run_with_approval(
            "/bin/sh",
            &["-c".to_owned(), format!("touch {}", marker.display())],
            "/tmp",
            ApprovalConfig::default(),
            |_| Box::new(UnavailableApprovalPrompt),
        )
        .unwrap_err();
    assert!(format!("{error:#}").contains("failed to bind operator console"));
    assert!(!marker.exists());
}

fn extract_operator_url(line: &str) -> &str {
    line.strip_prefix("legiron: operator console: ")
        .unwrap()
        .trim()
}

#[test]
fn production_server_kills_real_run_records_final_exit_and_tears_down() {
    let home = TempDir::new().unwrap();
    let mut child = Command::new(env!("CARGO_BIN_EXE_legiron"))
        .args(["run", "/bin/sh", "-c", "sleep 10"])
        .env("HOME", home.path())
        .env_remove("XDG_STATE_HOME")
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stderr = BufReader::new(child.stderr.take().unwrap());
    let mut first_line = String::new();
    stderr.read_line(&mut first_line).unwrap();
    let url = extract_operator_url(&first_line);
    let (origin, token) = url.split_once("/#token=").unwrap();
    let host = origin.strip_prefix("http://").unwrap();
    let address: SocketAddrV4 = host.parse().unwrap();
    let state = raw_request(
        address,
        "GET",
        "/api/v1/state",
        &[
            format!("Host: {host}"),
            format!("Authorization: Bearer {token}"),
            "Content-Type: application/json".to_owned(),
        ],
        b"",
    );
    assert_eq!(state.status, 200);
    let kill = raw_request(
        address,
        "POST",
        "/api/v1/run/kill",
        &[
            format!("Host: {host}"),
            format!("Authorization: Bearer {token}"),
            format!("Origin: {origin}"),
            "Content-Type: application/json".to_owned(),
            "Content-Length: 2".to_owned(),
        ],
        b"{}",
    );
    assert_eq!(kill.status, 202);
    let status = child.wait().unwrap();
    assert_eq!(status.code(), Some(143));
    let mut rest = String::new();
    stderr.read_to_string(&mut rest).unwrap();
    assert_eq!(
        first_line.matches("#token=").count() + rest.matches("#token=").count(),
        1
    );
    assert!(TcpStream::connect_timeout(&address.into(), Duration::from_millis(200)).is_err());

    let runs = home.path().join(".local/state/legiron/runs");
    let run_dir = fs::read_dir(runs).unwrap().next().unwrap().unwrap().path();
    let events = event_values(&run_dir);
    assert_eq!(events.last().unwrap()["type"], "process.exit");
    assert!(events
        .iter()
        .any(|event| { event["type"] == "run.kill_requested" && event["source"] == "web" }));
    assert!(!fs::read_to_string(run_dir.join("metadata.json"))
        .unwrap()
        .contains(token));
    assert!(!fs::read_to_string(run_dir.join("events.jsonl"))
        .unwrap()
        .contains(token));
}

#[test]
fn connection_flood_stays_within_fixed_workers_and_bounded_admission() {
    let rig = Rig::new();
    let mut connections = Vec::new();
    for _ in 0..64 {
        if let Ok(mut stream) = TcpStream::connect(rig.server.local_addr()) {
            let _ = stream.write_all(b"GET / HTTP/1.1\r\n");
            connections.push(stream);
        }
    }
    let deadline = Instant::now() + Duration::from_secs(1);
    let snapshot = loop {
        let snapshot = rig.server.resource_snapshot_for_test();
        if snapshot.rejected_connections > 0 && snapshot.max_active_workers > 0 {
            break snapshot;
        }
        assert!(
            Instant::now() < deadline,
            "flood never reached admission bound"
        );
        thread::sleep(Duration::from_millis(2));
    };
    assert_eq!(snapshot.owned_threads, 5);
    assert!(snapshot.active_workers <= 4);
    assert!(snapshot.max_active_workers <= 4);
    assert!(snapshot.rejected_connections > 0);
    drop(connections);
}

#[test]
fn oversized_unterminated_header_is_rejected_at_fixed_cap() {
    let rig = Rig::new();
    let mut stream = TcpStream::connect(rig.server.local_addr()).unwrap();
    stream.set_read_timeout(Some(TIMEOUT)).unwrap();
    stream.write_all(&[b'A'; 8 * 1024]).unwrap();
    let mut bytes = Vec::new();
    stream.read_to_end(&mut bytes).unwrap();
    let response = parse_response(bytes);
    assert_eq!(response.status, 431);
    assert_hardened(&response);
}

#[test]
fn slow_drip_is_cut_off_by_absolute_deadline_despite_progress() {
    let rig = Rig::new();
    let mut stream = TcpStream::connect(rig.server.local_addr()).unwrap();
    let started = Instant::now();
    loop {
        if stream.write_all(b"A").is_err() {
            break;
        }
        assert!(
            started.elapsed() < Duration::from_secs(3),
            "slow drip outlived absolute request deadline"
        );
        thread::sleep(Duration::from_millis(100));
    }
    assert!(started.elapsed() >= Duration::from_millis(1_500));
    assert!(started.elapsed() < Duration::from_secs(3));
}

#[test]
fn shutdown_closes_active_clients_and_joins_every_owned_thread() {
    let mut rig = Rig::new();
    let address = rig.server.local_addr();
    let mut clients = Vec::new();
    for _ in 0..4 {
        let mut stream = TcpStream::connect(address).unwrap();
        stream.write_all(b"GET / HTTP/1.1\r\n").unwrap();
        clients.push(stream);
    }
    let deadline = Instant::now() + Duration::from_secs(1);
    while rig.server.resource_snapshot_for_test().active_workers == 0 {
        assert!(
            Instant::now() < deadline,
            "workers never accepted active clients"
        );
        thread::sleep(Duration::from_millis(2));
    }
    let started = Instant::now();
    rig.server.shutdown().unwrap();
    assert!(started.elapsed() < Duration::from_secs(1));
    let snapshot = rig.server.resource_snapshot_for_test();
    assert_eq!(snapshot.owned_threads, 0);
    assert_eq!(snapshot.active_workers, 0);
    assert!(TcpStream::connect_timeout(&address.into(), Duration::from_millis(100)).is_err());
    for mut client in clients {
        let mut byte = [0_u8; 1];
        match client.read(&mut byte) {
            Ok(0) => {}
            Err(error) if error.kind() == std::io::ErrorKind::ConnectionReset => {}
            result => panic!("expected closed connection, got {result:?}"),
        }
    }
}

fn assert_injected_start_failure_is_fully_finalized(console_failure: bool) {
    let temp = TempDir::new().unwrap();
    let run_dir = temp.path().join("run");
    fs::create_dir(&run_dir).unwrap();
    let mut supervisor = Supervisor::new("injected-start-failure".to_owned(), run_dir.clone());
    if console_failure {
        supervisor.fail_console_start_for_test();
    } else {
        supervisor.fail_ipc_start_for_test();
    }
    let started = Instant::now();
    let error = supervisor
        .run_with_approval(
            "/bin/sh",
            &["-c".to_owned(), "sleep 10".to_owned()],
            "/tmp",
            ApprovalConfig::default(),
            |_| Box::new(UnavailableApprovalPrompt),
        )
        .unwrap_err();
    assert!(started.elapsed() < Duration::from_secs(3));
    let message = format!("{error:#}");
    if console_failure {
        assert!(
            message.contains("failed to start operator console"),
            "{message}"
        );
    } else {
        assert!(
            message.contains("failed to start run control socket"),
            "{message}"
        );
    }
    let events = event_values(&run_dir);
    assert_eq!(events.first().unwrap()["type"], "process.start");
    assert_eq!(events.last().unwrap()["type"], "process.exit");
    assert_eq!(
        events
            .iter()
            .filter(|event| event["type"] == "process.exit")
            .count(),
        1
    );
    let pid = events.first().unwrap()["pid"].as_i64().unwrap() as libc::pid_t;
    assert_eq!(unsafe { libc::kill(pid, 0) }, -1);
    assert_eq!(
        std::io::Error::last_os_error().raw_os_error(),
        Some(libc::ESRCH)
    );
    let state = supervisor.run_state().unwrap();
    assert!(matches!(
        state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .status,
        legiron::run_state::RunStatus::Exited { .. }
    ));
    assert!(!run_dir.join("control.sock").exists());
    assert!(!run_dir.join("wrappers").exists());
}

#[test]
fn console_start_failure_after_process_start_uses_shared_finalization() {
    assert_injected_start_failure_is_fully_finalized(true);
}

#[test]
fn ipc_start_failure_after_process_start_uses_shared_finalization() {
    assert_injected_start_failure_is_fully_finalized(false);
}

#[test]
fn production_web_approve_executes_bound_wrapper_action_exactly_once() {
    let temp = TempDir::new().unwrap();
    let home = temp.path().join("home");
    let cwd = temp.path().join("work");
    let bin = temp.path().join("bin");
    let marker = temp.path().join("executions");
    fs::create_dir(&home).unwrap();
    fs::create_dir(&cwd).unwrap();
    fs::create_dir(&bin).unwrap();
    let fake_git = bin.join("git");
    fs::write(
        &fake_git,
        format!(
            "#!/bin/sh\nprintf '%s|%s|%s\\n' \"$0\" \"$PWD\" \"$*\" >> '{}'\nsleep 1\n",
            marker.display()
        ),
    )
    .unwrap();
    fs::set_permissions(&fake_git, fs::Permissions::from_mode(0o755)).unwrap();
    let mut paths = vec![bin.clone()];
    paths.extend(std::env::split_paths(
        &std::env::var_os("PATH").unwrap_or_default(),
    ));
    let path = std::env::join_paths(paths).unwrap();

    let mut child = Command::new(env!("CARGO_BIN_EXE_legiron"))
        .args(["run", "git", "push", "origin", "main"])
        .env("HOME", &home)
        .env_remove("XDG_STATE_HOME")
        .env("PATH", path)
        .current_dir(&cwd)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stderr = BufReader::new(child.stderr.take().unwrap());
    let mut first_line = String::new();
    stderr.read_line(&mut first_line).unwrap();
    let url = extract_operator_url(&first_line);
    let (origin, token) = url.split_once("/#token=").unwrap();
    let host = origin.strip_prefix("http://").unwrap();
    let address: SocketAddrV4 = host.parse().unwrap();

    let deadline = Instant::now() + Duration::from_secs(2);
    let approval_id = loop {
        let response = raw_request(
            address,
            "GET",
            "/api/v1/state",
            &[
                format!("Host: {host}"),
                format!("Authorization: Bearer {token}"),
                "Content-Type: application/json".to_owned(),
            ],
            b"",
        );
        assert_eq!(response.status, 200);
        let state: Value = serde_json::from_slice(&response.body).unwrap();
        if let Some(approval_id) = state["pending_approval"]["approval_id"].as_str() {
            break approval_id.to_owned();
        }
        assert!(
            Instant::now() < deadline,
            "production approval did not activate"
        );
        thread::sleep(Duration::from_millis(5));
    };
    let approval_path = format!("/api/v1/approvals/{approval_id}/approve");
    let request_headers = [
        format!("Host: {host}"),
        format!("Authorization: Bearer {token}"),
        format!("Origin: {origin}"),
        "Content-Type: application/json".to_owned(),
        "Content-Length: 2".to_owned(),
    ];
    assert_eq!(
        raw_request(address, "POST", &approval_path, &request_headers, b"{}").status,
        202
    );
    assert_eq!(
        raw_request(address, "POST", &approval_path, &request_headers, b"{}").status,
        409
    );

    let stderr_reader = thread::spawn(move || {
        let mut bytes = first_line.into_bytes();
        stderr.read_to_end(&mut bytes).unwrap();
        bytes
    });
    let mut output = child.wait_with_output().unwrap();
    output.stderr = stderr_reader.join().unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let lines: Vec<_> = fs::read_to_string(&marker)
        .unwrap()
        .lines()
        .map(str::to_owned)
        .collect();
    assert_eq!(lines.len(), 1);
    let canonical_git = fs::canonicalize(&fake_git).unwrap();
    assert_eq!(
        lines[0],
        format!(
            "{}|{}|push origin main",
            canonical_git.display(),
            fs::canonicalize(&cwd).unwrap().display()
        )
    );

    let run_dir = fs::read_dir(home.join(".local/state/legiron/runs"))
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path();
    let events = event_values(&run_dir);
    assert_eq!(events.last().unwrap()["type"], "process.exit");
    let required = events
        .iter()
        .find(|event| event["type"] == "approval.required")
        .unwrap();
    assert_eq!(required["approval_id"], approval_id);
    assert_eq!(
        required["executable"],
        canonical_git.to_string_lossy().as_ref()
    );
    assert_eq!(
        required["argv"],
        serde_json::json!(["git", "push", "origin", "main"])
    );
    assert_eq!(
        required["cwd"],
        fs::canonicalize(&cwd).unwrap().to_string_lossy().as_ref()
    );
    assert_eq!(
        events
            .iter()
            .filter(|event| event["type"] == "tool.allow")
            .count(),
        1
    );
    let allowed = events
        .iter()
        .find(|event| event["type"] == "tool.allow")
        .unwrap();
    assert_eq!(allowed["approval_id"], approval_id);
}
