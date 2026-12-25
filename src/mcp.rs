use crate::approval::{ApprovalClient, ApprovalState, CancelReason};
use crate::control::{AuthorizationGate, RunControl};
use crate::events::{Event, EventSink};
use crate::policy::{canonicalize_json_and_hash, Action, ActionTarget, Decision, PolicyEngine};
use crate::secrets::SecretVault;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{Ipv4Addr, SocketAddrV4, TcpListener, TcpStream};
use std::os::fd::AsRawFd;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};
use subtle::ConstantTimeEq;

mod stdio;
mod transport;

const MAX_BODY: usize = 1024 * 1024;
const MAX_HEADERS: usize = 16 * 1024;
const MAX_WORKERS: usize = 16;
const IO_TIMEOUT: Duration = Duration::from_secs(2);

struct McpCompletion<'a> {
    events: &'a dyn EventSink,
    request_id: String,
    started: Instant,
    outcome: &'static str,
}

impl Drop for McpCompletion<'_> {
    fn drop(&mut self) {
        let elapsed_ms = self.started.elapsed().as_millis().min(u64::MAX as u128) as u64;
        if let Err(error) = self.events.emit(Event::McpCompleted {
            request_id: self.request_id.clone(),
            elapsed_ms,
            outcome: self.outcome.to_owned(),
        }) {
            eprintln!("legiron: failed to record MCP completion: {error}");
        }
    }
}

pub struct McpProxyContext {
    pub policy: Arc<PolicyEngine>,
    pub vault: Arc<SecretVault>,
    pub events: Arc<dyn EventSink>,
    pub approval: ApprovalClient,
    pub run_control: RunControl,
    pub authorization: AuthorizationGate,
    pub resolver_executable: PathBuf,
}

type ActiveAgents = Arc<Mutex<HashMap<u64, (ureq::Agent, Arc<transport::Cancellation>)>>>;

fn stop_agents(agents: &ActiveAgents) {
    let mut agents = agents
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    for (_, (agent, cancelled)) in agents.drain() {
        cancelled.stop();
        agent.shutdown();
    }
}

struct ActiveAgent {
    agents: ActiveAgents,
    id: u64,
}

struct DisconnectMonitor {
    done: Arc<AtomicBool>,
    disconnected: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

impl DisconnectMonitor {
    fn start(
        stream: &TcpStream,
        agent: ureq::Agent,
        cancelled: Arc<transport::Cancellation>,
    ) -> io::Result<Self> {
        let stream = stream.try_clone()?;
        let done = Arc::new(AtomicBool::new(false));
        let disconnected = Arc::new(AtomicBool::new(false));
        let worker_done = Arc::clone(&done);
        let worker_disconnected = Arc::clone(&disconnected);
        let thread = thread::Builder::new()
            .name("legiron-mcp-disconnect".into())
            .spawn(move || {
                while !worker_done.load(Ordering::Acquire) {
                    if peer_disconnected(&stream) {
                        worker_disconnected.store(true, Ordering::Release);
                        cancelled.stop();
                        agent.shutdown();
                        break;
                    }
                    thread::sleep(Duration::from_millis(20));
                }
            })?;
        Ok(Self {
            done,
            disconnected,
            thread: Some(thread),
        })
    }
}

impl Drop for DisconnectMonitor {
    fn drop(&mut self) {
        self.done.store(true, Ordering::Release);
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

impl Drop for ActiveAgent {
    fn drop(&mut self) {
        self.agents
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .remove(&self.id);
    }
}

pub struct McpProxyServer {
    address: SocketAddrV4,
    token: String,
    running: Arc<AtomicBool>,
    authorization: AuthorizationGate,
    agents: ActiveAgents,
    stdio_servers: Arc<HashMap<String, Arc<stdio::StdioServer>>>,
    thread: Option<JoinHandle<()>>,
}

fn stop_stdio_servers(servers: &HashMap<String, Arc<stdio::StdioServer>>) {
    for server in servers.values() {
        server.shutdown();
    }
}

impl McpProxyServer {
    pub fn start(context: McpProxyContext) -> io::Result<Self> {
        let mut spawned_stdio = HashMap::new();
        if let Some(config) = context.policy.config() {
            for (name, server) in &config.mcp.servers {
                if server.transport == crate::policy::McpTransport::Stdio {
                    match stdio::StdioServer::spawn(name, server, &context.vault) {
                        Ok(child) => {
                            spawned_stdio.insert(name.clone(), Arc::new(child));
                        }
                        Err(error) => {
                            stop_stdio_servers(&spawned_stdio);
                            return Err(error);
                        }
                    }
                }
            }
        }
        let stdio_servers = Arc::new(spawned_stdio);
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
        listener.set_nonblocking(true)?;
        let address = match listener.local_addr()? {
            std::net::SocketAddr::V4(address) => address,
            _ => return Err(io::Error::other("MCP proxy did not bind IPv4 loopback")),
        };
        let token = format!(
            "{}{}",
            uuid::Uuid::new_v4().simple(),
            uuid::Uuid::new_v4().simple()
        );
        let running = Arc::new(AtomicBool::new(true));
        let worker_running = Arc::clone(&running);
        let worker_token = token.clone();
        let authorization = context.authorization.clone();
        let agents: ActiveAgents = Arc::new(Mutex::new(HashMap::new()));
        let close_agents = Arc::clone(&agents);
        let close_stdio = Arc::clone(&stdio_servers);
        if !authorization.on_close(Box::new(move || {
            stop_agents(&close_agents);
            stop_stdio_servers(&close_stdio);
        })) {
            stop_stdio_servers(&stdio_servers);
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "run authorization is closed",
            ));
        }
        let worker_agents = Arc::clone(&agents);
        let worker_stdio = Arc::clone(&stdio_servers);
        let next_id = Arc::new(AtomicU64::new(0));
        let context = Arc::new(context);
        let thread = thread::Builder::new()
            .name("legiron-mcp-accept".into())
            .spawn(move || {
                let mut workers: Vec<JoinHandle<()>> = Vec::new();
                while worker_running.load(Ordering::Acquire) {
                    let mut index = 0;
                    while index < workers.len() {
                        if workers[index].is_finished() {
                            let _ = workers.swap_remove(index).join();
                        } else {
                            index += 1;
                        }
                    }
                    match listener.accept() {
                        Ok((mut stream, peer)) => {
                            if !peer.ip().is_loopback() || workers.len() >= MAX_WORKERS {
                                let _ = response(&mut stream, 503, b"", None);
                                continue;
                            }
                            let context = Arc::clone(&context);
                            let running = Arc::clone(&worker_running);
                            let token = worker_token.clone();
                            let agents = Arc::clone(&worker_agents);
                            let stdio = Arc::clone(&worker_stdio);
                            let id = next_id.fetch_add(1, Ordering::Relaxed);
                            if let Ok(worker) = thread::Builder::new()
                                .name("legiron-mcp-worker".into())
                                .spawn(move || {
                                    let _ = stream.set_read_timeout(Some(IO_TIMEOUT));
                                    let _ = stream.set_write_timeout(Some(IO_TIMEOUT));
                                    handle(
                                        &mut stream,
                                        &token,
                                        &context,
                                        &running,
                                        &agents,
                                        &stdio,
                                        id,
                                    );
                                })
                            {
                                workers.push(worker);
                            }
                        }
                        Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                            thread::sleep(Duration::from_millis(10))
                        }
                        Err(_) => break,
                    }
                }
                worker_running.store(false, Ordering::Release);
                for worker in workers {
                    let _ = worker.join();
                }
            })?;
        Ok(Self {
            address,
            token,
            running,
            authorization,
            agents,
            stdio_servers,
            thread: Some(thread),
        })
    }

    pub fn addr(&self) -> SocketAddrV4 {
        self.address
    }
    pub fn url(&self) -> String {
        format!("http://{}/mcp", self.address)
    }
    pub fn token(&self) -> &str {
        &self.token
    }
    pub fn shutdown(&mut self) -> io::Result<()> {
        {
            let _gate = self.authorization.lock();
            self.running.store(false, Ordering::Release);
            stop_agents(&self.agents);
            stop_stdio_servers(&self.stdio_servers);
        }
        if let Some(thread) = self.thread.take() {
            thread
                .join()
                .map_err(|_| io::Error::other("MCP proxy thread panicked"))?;
        }
        Ok(())
    }
}
impl Drop for McpProxyServer {
    fn drop(&mut self) {
        let _ = self.shutdown();
    }
}

struct Request {
    method: String,
    path: String,
    authorization: String,
    session: Option<String>,
    protocol: Option<String>,
    last_event_id: Option<String>,
    body: Vec<u8>,
}

fn read_request(stream: &mut TcpStream) -> io::Result<Request> {
    let deadline = Instant::now() + IO_TIMEOUT;
    let mut data = Vec::new();
    let end = loop {
        if Instant::now() >= deadline || data.len() >= MAX_HEADERS {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "request headers too large or slow",
            ));
        }
        let mut byte = [0; 1];
        stream.read_exact(&mut byte)?;
        data.push(byte[0]);
        if data.ends_with(b"\r\n\r\n") {
            break data.len();
        }
    };
    let header =
        std::str::from_utf8(&data[..end]).map_err(|_| io::Error::other("invalid headers"))?;
    let mut lines = header.split("\r\n");
    let first = lines.next().unwrap_or("");
    let mut parts = first.split(' ');
    let method = parts
        .next()
        .filter(|value| matches!(*value, "POST" | "GET" | "DELETE"))
        .ok_or_else(|| io::Error::other("unsupported HTTP method"))?
        .to_owned();
    let path = parts
        .next()
        .ok_or_else(|| io::Error::other("missing path"))?
        .to_owned();
    if parts.next() != Some("HTTP/1.1") || parts.next().is_some() {
        return Err(io::Error::other("invalid HTTP version"));
    }
    let mut length = None;
    let mut authorization = None;
    let mut session = None;
    let mut protocol = None;
    let mut last_event_id = None;
    for line in lines.filter(|line| !line.is_empty()) {
        let (name, value) = line
            .split_once(':')
            .ok_or_else(|| io::Error::other("invalid header"))?;
        let value = value.trim();
        if name.eq_ignore_ascii_case("transfer-encoding") {
            return Err(io::Error::other("transfer encoding unsupported"));
        }
        if name.eq_ignore_ascii_case("content-length") {
            if length.is_some() {
                return Err(io::Error::other("duplicate content length"));
            }
            length = Some(
                value
                    .parse::<usize>()
                    .map_err(|_| io::Error::other("invalid content length"))?,
            );
        } else if name.eq_ignore_ascii_case("authorization") {
            if authorization.replace(value.to_owned()).is_some() {
                return Err(io::Error::other("duplicate authorization"));
            }
        } else if name.eq_ignore_ascii_case("mcp-session-id") {
            if session.replace(value.to_owned()).is_some() {
                return Err(io::Error::other("duplicate session"));
            }
        } else if name.eq_ignore_ascii_case("mcp-protocol-version") {
            if protocol.replace(value.to_owned()).is_some() {
                return Err(io::Error::other("duplicate protocol"));
            }
        } else if name.eq_ignore_ascii_case("last-event-id")
            && last_event_id.replace(value.to_owned()).is_some()
        {
            return Err(io::Error::other("duplicate event id"));
        }
    }
    let length = if method == "POST" {
        length.ok_or_else(|| io::Error::other("content length required"))?
    } else {
        length.unwrap_or(0)
    };
    if length > MAX_BODY || (method != "POST" && length != 0) {
        return Err(io::Error::other("invalid body length"));
    }
    let mut body = vec![0; length];
    let mut offset = 0;
    while offset < length {
        if Instant::now() >= deadline {
            return Err(io::Error::other("request deadline exceeded"));
        }
        let count = stream.read(&mut body[offset..])?;
        if count == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "incomplete body",
            ));
        }
        offset += count;
    }
    Ok(Request {
        method,
        path,
        authorization: authorization.unwrap_or_default(),
        session,
        protocol,
        last_event_id,
        body,
    })
}

fn response(
    stream: &mut TcpStream,
    status: u16,
    body: &[u8],
    session: Option<&str>,
) -> io::Result<()> {
    let reason = match status {
        200 => "OK",
        202 => "Accepted",
        204 => "No Content",
        400 => "Bad Request",
        401 => "Unauthorized",
        404 => "Not Found",
        405 => "Method Not Allowed",
        410 => "Gone",
        502 => "Bad Gateway",
        503 => "Service Unavailable",
        _ => "Error",
    };
    write!(stream, "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\nX-Content-Type-Options: nosniff\r\n", body.len())?;
    if let Some(session) = session {
        write!(stream, "Mcp-Session-Id: {session}\r\n")?;
    }
    stream.write_all(b"\r\n")?;
    stream.write_all(body)
}

fn rpc_error(
    stream: &mut TcpStream,
    id: &Value,
    code: i32,
    message: &str,
    rule: &str,
    outcome: &str,
) {
    let body = json!({"jsonrpc":"2.0", "id":id, "error":{"code":code,"message":message,"data":{"rule_id":rule,"outcome":outcome,"retryable":false}}});
    let _ = response(stream, 200, body.to_string().as_bytes(), None);
}

fn redact_json(value: &mut Value, vault: &SecretVault) {
    match value {
        Value::String(s) => *s = vault.redact(s),
        Value::Array(values) => {
            for value in values {
                redact_json(value, vault);
            }
        }
        Value::Object(values) => {
            let original = std::mem::take(values);
            for (key, mut value) in original {
                redact_json(&mut value, vault);
                values.insert(vault.redact(&key), value);
            }
        }
        _ => {}
    }
}

fn peer_disconnected(stream: &TcpStream) -> bool {
    let mut byte = 0_u8;
    let result = unsafe {
        libc::recv(
            stream.as_raw_fd(),
            &mut byte as *mut u8 as *mut libc::c_void,
            1,
            libc::MSG_PEEK | libc::MSG_DONTWAIT,
        )
    };
    result == 0
        || (result < 0
            && !matches!(
                io::Error::last_os_error().kind(),
                io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
            ))
}

fn handle(
    stream: &mut TcpStream,
    token: &str,
    context: &McpProxyContext,
    running: &AtomicBool,
    agents: &ActiveAgents,
    stdio_servers: &HashMap<String, Arc<stdio::StdioServer>>,
    agent_id: u64,
) {
    let request = match read_request(stream) {
        Ok(request) => request,
        Err(_) => {
            let _ = response(stream, 400, b"", None);
            return;
        }
    };
    let supplied = request.authorization.strip_prefix("Bearer ").unwrap_or("");
    if supplied.as_bytes().ct_eq(token.as_bytes()).unwrap_u8() != 1 {
        let _ = response(stream, 401, b"", None);
        return;
    }
    if context.run_control.kill_requested()
        || !context.authorization.is_active()
        || !running.load(Ordering::Acquire)
    {
        let _ = response(stream, 410, b"", None);
        return;
    }
    let Some(server_id) = request
        .path
        .strip_prefix("/mcp/")
        .filter(|s| !s.is_empty() && !s.contains('/'))
    else {
        let _ = response(stream, 404, b"", None);
        return;
    };
    let Some(server) = context
        .policy
        .config()
        .and_then(|config| config.mcp.servers.get(server_id))
    else {
        let rule = "mcp.unknown_server";
        if context
            .events
            .emit(Event::ToolDeny {
                tool: format!("mcp:{}", context.vault.redact(server_id)),
                operation: "unknown_server".into(),
                rule_id: rule.into(),
                reason: "Unknown MCP server".into(),
                approval_id: None,
            })
            .is_err()
        {
            rpc_error(
                stream,
                &Value::Null,
                -32001,
                "Audit unavailable",
                "events.write",
                "denied_by_policy",
            );
        } else {
            rpc_error(
                stream,
                &Value::Null,
                -32001,
                "Unknown MCP server",
                rule,
                "denied_by_policy",
            );
        }
        return;
    };
    let message: Value = if request.method != "POST" {
        Value::Null
    } else {
        match serde_json::from_slice(&request.body) {
            Ok(Value::Object(object)) => Value::Object(object),
            _ => {
                rpc_error(
                    stream,
                    &Value::Null,
                    -32600,
                    "Invalid request",
                    "request.invalid",
                    "invalid_request",
                );
                return;
            }
        }
    };
    let id = message.get("id").cloned().unwrap_or(Value::Null);
    if request.method == "POST" && message.get("jsonrpc").and_then(Value::as_str) != Some("2.0") {
        rpc_error(
            stream,
            &id,
            -32600,
            "Invalid request",
            "request.invalid",
            "invalid_request",
        );
        return;
    }
    let method = message
        .get("method")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_owned();
    let safe_server_tool = format!("mcp:{}", context.vault.redact(server_id));
    let mut pending_allow = None;
    match method.as_str() {
        "" if request.method != "POST" => {}
        "" if message.get("id").is_some()
            && (message.get("result").is_some() ^ message.get("error").is_some())
            && message.get("method").is_none() => {}
        "initialize"
        | "notifications/initialized"
        | "notifications/cancelled"
        | "notifications/progress"
        | "ping"
        | "tools/list"
        | "server/discover" => {}
        "tools/call" => {
            let Some(params) = message.get("params").and_then(Value::as_object) else {
                rpc_error(
                    stream,
                    &id,
                    -32602,
                    "Invalid params",
                    "request.invalid",
                    "invalid_request",
                );
                return;
            };
            let Some(tool) = params
                .get("name")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
            else {
                rpc_error(
                    stream,
                    &id,
                    -32602,
                    "Invalid tool name",
                    "request.invalid",
                    "invalid_request",
                );
                return;
            };
            let args = params
                .get("arguments")
                .cloned()
                .unwrap_or_else(|| json!({}));
            if !args.is_object() {
                rpc_error(
                    stream,
                    &id,
                    -32602,
                    "Invalid arguments",
                    "request.invalid",
                    "invalid_request",
                );
                return;
            }
            let (canonical_args, args_sha256) = canonicalize_json_and_hash(&args);
            let target = ActionTarget::McpToolCall {
                server: server_id.to_owned(),
                tool_name: tool.to_owned(),
                canonical_args,
                args_sha256: args_sha256.clone(),
            };
            let safe_tool = context.vault.redact(tool);
            let action = Action {
                tool: safe_server_tool.clone(),
                operation: safe_tool.clone(),
                argv: Vec::new(),
                cwd: PathBuf::new(),
            };
            if context
                .events
                .emit(Event::ToolRequest {
                    tool: safe_server_tool.clone(),
                    operation: safe_tool.clone(),
                    argv: Vec::new(),
                    cwd: String::new(),
                })
                .is_err()
            {
                rpc_error(
                    stream,
                    &id,
                    -32001,
                    "Audit unavailable",
                    "events.write",
                    "denied_by_policy",
                );
                return;
            }
            let decision = context
                .policy
                .evaluate_mcp_with_args(server_id, tool, Some(&args));
            let mut approval_id = None;
            match decision {
                Decision::Deny { rule_id, reason } => {
                    let rule_id = context.vault.redact(&rule_id);
                    let reason = context.vault.redact(&reason);
                    if context
                        .events
                        .emit(Event::ToolDeny {
                            tool: safe_server_tool.clone(),
                            operation: safe_tool.clone(),
                            rule_id: rule_id.clone(),
                            reason,
                            approval_id: None,
                        })
                        .is_err()
                    {
                        rpc_error(
                            stream,
                            &id,
                            -32001,
                            "Audit unavailable",
                            "events.write",
                            "denied_by_policy",
                        );
                    } else {
                        rpc_error(
                            stream,
                            &id,
                            -32001,
                            "Denied by policy",
                            &rule_id,
                            "denied_by_policy",
                        );
                    }
                    return;
                }
                Decision::RequireApproval { rule_id, reason } => {
                    let mut display = args.clone();
                    redact_json(&mut display, &context.vault);
                    let display_target = ActionTarget::McpToolCall {
                        server: context.vault.redact(server_id),
                        tool_name: context.vault.redact(tool),
                        canonical_args: display.to_string(),
                        args_sha256,
                    };
                    let handle = match context.approval.submit_action(
                        action,
                        target.clone(),
                        context.vault.redact(&rule_id),
                        context.vault.redact(&reason),
                        display_target,
                    ) {
                        Ok(handle) => handle,
                        Err(_) => {
                            rpc_error(
                                stream,
                                &id,
                                -32001,
                                "Approval unavailable",
                                "approval.unavailable",
                                "denied_by_policy",
                            );
                            return;
                        }
                    };
                    let state = loop {
                        if context.run_control.kill_requested()
                            || !context.authorization.is_active()
                            || !running.load(Ordering::Acquire)
                        {
                            context
                                .approval
                                .cancel(&handle, CancelReason::SupervisorShutdown);
                        } else if peer_disconnected(stream) {
                            context
                                .approval
                                .cancel(&handle, CancelReason::WrapperDisconnected);
                        }
                        let state = handle.wait_timeout(Duration::from_millis(50));
                        if state != ApprovalState::Pending {
                            break state;
                        }
                    };
                    if state != ApprovalState::Approved || handle.request().target() != &target {
                        rpc_error(
                            stream,
                            &id,
                            -32001,
                            "Approval denied or cancelled",
                            "approval.denied",
                            "denied_by_policy",
                        );
                        return;
                    }
                    approval_id = Some(handle.request().approval_id().to_owned());
                }
                Decision::Allow | Decision::AllowAndLog => {}
            }
            pending_allow = Some((safe_tool, approval_id));
        }
        _ => {
            rpc_error(
                stream,
                &id,
                -32601,
                "Method not found",
                "method.unknown",
                "denied_by_policy",
            );
            return;
        }
    }
    if context.run_control.kill_requested()
        || !context.authorization.is_active()
        || !running.load(Ordering::Acquire)
        || peer_disconnected(stream)
    {
        let _ = response(stream, 410, b"", None);
        return;
    }
    if server.transport == crate::policy::McpTransport::Stdio {
        if request.method != "POST" {
            let _ = response(stream, 405, b"", None);
            return;
        }
        let Some(stdio_server) = stdio_servers.get(server_id) else {
            let _ = response(stream, 502, b"", None);
            return;
        };
        let gate = context.authorization.lock();
        if !gate.active
            || !running.load(Ordering::Acquire)
            || context.run_control.kill_requested()
            || peer_disconnected(stream)
        {
            drop(gate);
            let _ = response(stream, 410, b"", None);
            return;
        }
        let mut completion = None;
        if let Some((operation, approval_id)) = pending_allow {
            let request_id = uuid::Uuid::new_v4().to_string();
            if context
                .events
                .emit(Event::ToolAllow {
                    tool: safe_server_tool,
                    operation,
                    approval_id,
                    request_id: Some(request_id.clone()),
                })
                .is_err()
            {
                drop(gate);
                rpc_error(
                    stream,
                    &id,
                    -32001,
                    "Audit unavailable",
                    "events.write",
                    "denied_by_policy",
                );
                return;
            }
            completion = Some(McpCompletion {
                events: &*context.events,
                request_id,
                started: Instant::now(),
                outcome: "interrupted",
            });
        }
        drop(gate);
        match stdio_server.roundtrip(&message, Duration::from_secs(server.timeout_secs)) {
            Ok(None) => {
                if let Some(c) = &mut completion {
                    c.outcome = "success";
                }
                let _ = response(stream, 202, b"", None);
            }
            Ok(Some(mut value)) => {
                if method == "tools/list" && server.annotate_tools_list {
                    annotate_tools(&mut value, &context.policy, server_id);
                }
                match serde_json::to_vec(&value) {
                    Ok(body) => {
                        if let Some(c) = &mut completion {
                            c.outcome = "success";
                        }
                        let _ = response(stream, 200, &body, Some("application/json"));
                    }
                    Err(_) => {
                        if let Some(c) = &mut completion {
                            c.outcome = "upstream_error";
                        }
                        let _ = response(stream, 502, b"", None);
                    }
                }
            }
            Err(_) => {
                if let Some(c) = &mut completion {
                    c.outcome = "upstream_error";
                }
                let _ = response(stream, 502, b"", None);
            }
        }
        return;
    }
    // HTTP is limited to literal loopback endpoints for local MCP servers; all other upstreams require TLS.
    let url = &server.url;
    if !crate::policy::valid_mcp_upstream(url) {
        let _ = response(stream, 502, b"", None);
        return;
    }
    let timeout = Duration::from_secs(server.timeout_secs);
    let cancelled = Arc::new(transport::Cancellation::default());
    let body_deadline = Arc::new(transport::BodyDeadline::default());
    let agent = transport::agent(
        context.resolver_executable.clone(),
        Arc::clone(&cancelled),
        timeout,
        context.authorization.clone(),
        Arc::clone(&body_deadline),
    );
    let mut outbound = ureq::http::Request::builder()
        .method(request.method.as_str())
        .uri(url)
        .header("Content-Type", "application/json")
        .header("Accept", "application/json, text/event-stream");
    if let Some(session) = &request.session {
        outbound = outbound.header("Mcp-Session-Id", session);
    }
    if let Some(protocol) = &request.protocol {
        outbound = outbound.header("Mcp-Protocol-Version", protocol);
    }
    if let Some(last_event_id) = &request.last_event_id {
        outbound = outbound.header("Last-Event-ID", last_event_id);
    }
    if let Some(auth) = &server.auth {
        let Some(secret) = context.vault.get(&auth.secret) else {
            let _ = response(stream, 502, b"", None);
            return;
        };
        if auth.kind != "bearer" {
            let _ = response(stream, 502, b"", None);
            return;
        }
        outbound = outbound.header("Authorization", format!("Bearer {secret}"));
    }
    // Re-serialize the parsed request so duplicate JSON keys cannot change the approved action upstream.
    let body = if request.method == "POST" {
        match serde_json::to_vec(&message) {
            Ok(body) => body,
            Err(_) => {
                let _ = response(stream, 400, b"", None);
                return;
            }
        }
    } else {
        Vec::new()
    };
    let outbound = match outbound.body(body) {
        Ok(outbound) => outbound,
        Err(_) => {
            let _ = response(stream, 400, b"", None);
            return;
        }
    };
    // Register under the same lock that closes the run gate. A close shuts down
    // registered agents, including one that has not entered `run` yet.
    let gate = context.authorization.lock();
    if !gate.active
        || !running.load(Ordering::Acquire)
        || context.run_control.kill_requested()
        || peer_disconnected(stream)
    {
        drop(gate);
        let _ = response(stream, 410, b"", None);
        return;
    }
    let mut completion = None;
    if let Some((operation, approval_id)) = pending_allow {
        let request_id = uuid::Uuid::new_v4().to_string();
        if context
            .events
            .emit(Event::ToolAllow {
                tool: safe_server_tool,
                operation,
                approval_id,
                request_id: Some(request_id.clone()),
            })
            .is_err()
        {
            drop(gate);
            rpc_error(
                stream,
                &id,
                -32001,
                "Audit unavailable",
                "events.write",
                "denied_by_policy",
            );
            return;
        }
        completion = Some(McpCompletion {
            events: &*context.events,
            request_id,
            started: Instant::now(),
            outcome: "interrupted",
        });
    }
    agents
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .insert(agent_id, (agent.clone(), Arc::clone(&cancelled)));
    let _active_agent = ActiveAgent {
        agents: Arc::clone(agents),
        id: agent_id,
    };
    drop(gate);
    let mut upstream = match agent.run(outbound) {
        Ok(result) => result,
        Err(_) => {
            if let Some(completion) = &mut completion {
                if running.load(Ordering::Acquire)
                    && context.authorization.is_active()
                    && !context.run_control.kill_requested()
                {
                    completion.outcome = "upstream_error";
                }
            }
            let _ = response(stream, 502, b"", None);
            return;
        }
    };
    let status = upstream.status().as_u16();
    if !(200..=299).contains(&status) {
        if let Some(completion) = &mut completion {
            completion.outcome = "upstream_error";
        }
        let status = if matches!(status, 400 | 401 | 404 | 405 | 410) {
            status
        } else {
            502
        };
        let _ = response(stream, status, b"", None);
        return;
    }
    let session = upstream
        .headers()
        .get("mcp-session-id")
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);
    let content_type = upstream
        .headers()
        .get("content-type")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_owned();
    let annotate =
        server.annotate_tools_list && (method == "tools/list" || method == "server/discover");
    if content_type
        .split(';')
        .next()
        .is_some_and(|value| value.trim().eq_ignore_ascii_case("text/event-stream"))
    {
        let monitor = match DisconnectMonitor::start(stream, agent.clone(), cancelled) {
            Ok(monitor) => monitor,
            Err(_) => return,
        };
        if write!(stream, "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nConnection: close\r\nX-Content-Type-Options: nosniff\r\n").is_err() { return; }
        if let Some(session) = &session {
            if write!(stream, "Mcp-Session-Id: {session}\r\n").is_err() {
                return;
            }
        }
        if stream.write_all(b"\r\n").is_err() || stream.flush().is_err() {
            return;
        }
        let mut reader = BufReader::new(upstream.body_mut().as_reader());
        let mut line = Vec::new();
        let mut event = Vec::new();
        // Bound each event, rather than the lifetime byte count of a live stream.
        loop {
            if !running.load(Ordering::Acquire)
                || context.run_control.kill_requested()
                || !context.authorization.is_active()
            {
                return;
            }
            line.clear();
            let remaining = MAX_BODY.saturating_add(1).saturating_sub(event.len());
            let count = match reader
                .by_ref()
                .take(remaining as u64)
                .read_until(b'\n', &mut line)
            {
                Ok(count) => count,
                Err(_) => {
                    if let Some(completion) = &mut completion {
                        if running.load(Ordering::Acquire)
                            && context.authorization.is_active()
                            && !context.run_control.kill_requested()
                            && !monitor.disconnected.load(Ordering::Acquire)
                        {
                            completion.outcome = "upstream_error";
                        }
                    }
                    return;
                }
            };
            if event.len().saturating_add(count) > MAX_BODY {
                if let Some(completion) = &mut completion {
                    completion.outcome = "upstream_error";
                }
                return;
            }
            if count == 0 {
                if !event.is_empty()
                    && write_sse_event(stream, &event, annotate, &context.policy, server_id)
                        .is_err()
                {
                    return;
                }
                if let Some(completion) = &mut completion {
                    if running.load(Ordering::Acquire)
                        && context.authorization.is_active()
                        && !context.run_control.kill_requested()
                        && !monitor.disconnected.load(Ordering::Acquire)
                    {
                        completion.outcome = "success";
                    }
                }
                return;
            }
            event.extend_from_slice(&line);
            if line == b"\n" || line == b"\r\n" {
                if write_sse_event(stream, &event, annotate, &context.policy, server_id).is_err() {
                    return;
                }
                event.clear();
            }
        }
    }
    body_deadline.start(timeout);
    let mut bytes = Vec::new();
    if upstream
        .body_mut()
        .as_reader()
        .take((MAX_BODY + 1) as u64)
        .read_to_end(&mut bytes)
        .is_err()
        || bytes.len() > MAX_BODY
    {
        if let Some(completion) = &mut completion {
            if running.load(Ordering::Acquire)
                && context.authorization.is_active()
                && !context.run_control.kill_requested()
            {
                completion.outcome = "upstream_error";
            }
        }
        let _ = response(stream, 502, b"", None);
        return;
    }
    if annotate {
        if let Ok(mut value) = serde_json::from_slice::<Value>(&bytes) {
            annotate_tools(&mut value, &context.policy, server_id);
            if let Ok(serialized) = serde_json::to_vec(&value) {
                bytes = serialized;
            }
        }
    }
    if response(stream, status, &bytes, session.as_deref()).is_ok() {
        if let Some(completion) = &mut completion {
            completion.outcome = "success";
        }
    }
}

fn annotate_tools(value: &mut Value, policy: &PolicyEngine, server_id: &str) {
    if let Some(tools) = value
        .pointer_mut("/result/tools")
        .and_then(Value::as_array_mut)
    {
        for tool in tools {
            if let Some(name) = tool.get("name").and_then(Value::as_str) {
                let badge = policy.mcp_policy_badge(server_id, name);
                let description = tool
                    .get("description")
                    .and_then(Value::as_str)
                    .unwrap_or("");
                let description = format!("{description} [legiron: {badge}]");
                if let Some(object) = tool.as_object_mut() {
                    object.insert("description".into(), Value::String(description));
                }
            }
        }
    }
}

fn write_sse_event(
    stream: &mut TcpStream,
    event: &[u8],
    annotate: bool,
    policy: &PolicyEngine,
    server_id: &str,
) -> io::Result<()> {
    if annotate {
        if let Ok(text) = std::str::from_utf8(event) {
            let mut data = Vec::new();
            let mut other = String::new();
            for line in text.lines() {
                let line = line.trim_end_matches('\r');
                if let Some(value) = line.strip_prefix("data:") {
                    data.push(value.strip_prefix(' ').unwrap_or(value));
                } else if !line.is_empty() {
                    other.push_str(line);
                    other.push('\n');
                }
            }
            if let Ok(mut value) = serde_json::from_str::<Value>(&data.join("\n")) {
                annotate_tools(&mut value, policy, server_id);
                write!(stream, "{}data: {}\n\n", other, value)?;
                return stream.flush();
            }
        }
    }
    stream.write_all(event)?;
    stream.flush()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::mpsc;

    fn test_agent(
        executable: PathBuf,
        cancelled: Arc<transport::Cancellation>,
        timeout: Duration,
        gate: AuthorizationGate,
    ) -> ureq::Agent {
        transport::agent(
            executable,
            cancelled,
            timeout,
            gate,
            Arc::new(transport::BodyDeadline::default()),
        )
    }

    #[test]
    fn gate_close_prevents_registered_agent_from_starting() {
        let gate = AuthorizationGate::new("test".into());
        let agents: ActiveAgents = Arc::new(Mutex::new(HashMap::new()));
        let on_close = Arc::clone(&agents);
        assert!(gate.on_close(Box::new(move || stop_agents(&on_close))));
        let cancelled = Arc::new(transport::Cancellation::default());
        let agent = test_agent(
            PathBuf::new(),
            Arc::clone(&cancelled),
            Duration::from_secs(5),
            gate.clone(),
        );
        {
            let guard = gate.lock();
            assert!(guard.active);
            agents.lock().unwrap().insert(1, (agent.clone(), cancelled));
        }
        gate.close();
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        listener.set_nonblocking(true).unwrap();
        assert!(agent
            .get(format!("http://{}/", listener.local_addr().unwrap()))
            .call()
            .is_err());
        assert_eq!(
            listener.accept().unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
    }

    #[test]
    fn gate_close_interrupts_stalled_upstream() {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        listener.set_nonblocking(true).unwrap();
        let url = format!("http://{}/", listener.local_addr().unwrap());
        let gate = AuthorizationGate::new("test".into());
        let agents: ActiveAgents = Arc::new(Mutex::new(HashMap::new()));
        let on_close = Arc::clone(&agents);
        assert!(gate.on_close(Box::new(move || stop_agents(&on_close))));
        let cancelled = Arc::new(transport::Cancellation::default());
        let agent = test_agent(
            PathBuf::new(),
            Arc::clone(&cancelled),
            Duration::from_secs(5),
            gate.clone(),
        );
        {
            let guard = gate.lock();
            assert!(guard.active);
            agents.lock().unwrap().insert(1, (agent.clone(), cancelled));
        }
        let (done, result) = mpsc::channel();
        let worker = thread::spawn(move || {
            let _ = done.send(agent.get(url).call().is_err());
        });
        let deadline = Instant::now() + Duration::from_secs(2);
        let mut connection = loop {
            match listener.accept() {
                Ok((connection, _)) => break connection,
                Err(error)
                    if error.kind() == io::ErrorKind::WouldBlock && Instant::now() < deadline =>
                {
                    thread::sleep(Duration::from_millis(5))
                }
                Err(error) => panic!("upstream was not reached: {error}"),
            }
        };
        connection
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let mut request = [0; 1024];
        let received = connection.read(&mut request).unwrap();
        assert!(request[..received].starts_with(b"GET / HTTP/1.1"));
        let (release, proceed) = mpsc::channel();
        let (finished, completion) = mpsc::channel();
        let effects = Arc::new(AtomicU64::new(0));
        let remote_effects = Arc::clone(&effects);
        let remote = thread::spawn(move || {
            proceed.recv().unwrap();
            remote_effects.fetch_add(1, Ordering::SeqCst);
            let _ = connection.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n");
            finished.send(()).unwrap();
        });
        gate.close();
        assert_eq!(result.recv_timeout(Duration::from_secs(2)), Ok(true));
        release.send(()).unwrap();
        assert_eq!(completion.recv_timeout(Duration::from_secs(1)), Ok(()));
        remote.join().unwrap();
        assert_eq!(effects.load(Ordering::SeqCst), 1);
        worker.join().unwrap();
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn gate_close_interrupts_stalled_connect() {
        use std::os::fd::AsRawFd;
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        assert_eq!(unsafe { libc::listen(listener.as_raw_fd(), 0) }, 0);
        let address = listener.local_addr().unwrap();
        let first = TcpStream::connect(address).unwrap();
        let gate = AuthorizationGate::new("test".into());
        let agents: ActiveAgents = Arc::new(Mutex::new(HashMap::new()));
        let on_close = Arc::clone(&agents);
        assert!(gate.on_close(Box::new(move || stop_agents(&on_close))));
        let cancelled = Arc::new(transport::Cancellation::default());
        let agent = test_agent(
            PathBuf::new(),
            Arc::clone(&cancelled),
            Duration::from_secs(3),
            gate.clone(),
        );
        agents.lock().unwrap().insert(1, (agent.clone(), cancelled));
        let (done, result) = mpsc::channel();
        let worker = thread::spawn(move || {
            let _ = done.send(agent.get(format!("http://{address}/")).call().is_err());
        });
        let deadline = Instant::now() + Duration::from_secs(2);
        let remote_port = format!(":{:04X}", address.port());
        loop {
            let entries = std::fs::read_to_string("/proc/net/tcp").unwrap();
            if entries.lines().skip(1).any(|line| {
                let fields: Vec<_> = line.split_whitespace().collect();
                fields.len() > 3 && fields[2].ends_with(&remote_port) && fields[3] == "02"
            }) {
                break;
            }
            assert!(Instant::now() < deadline, "upstream connect never stalled");
            thread::sleep(Duration::from_millis(5));
        }
        gate.close();
        let interrupted = result.recv_timeout(Duration::from_millis(500));
        worker.join().unwrap();
        assert_eq!(interrupted, Ok(true), "connect did not stop promptly");
        listener.set_nonblocking(true).unwrap();
        let (_queued_connection, _) = listener.accept().unwrap();
        drop(first);
        thread::sleep(Duration::from_millis(100));
        assert_eq!(
            listener.accept().unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
    }

    #[test]
    fn gate_close_kills_stalled_resolver_before_upstream_dispatch() {
        use std::os::unix::fs::PermissionsExt;
        let temp = tempfile::tempdir().unwrap();
        let helper = temp.path().join("resolver");
        let marker = temp.path().join("started");
        std::fs::write(
            &helper,
            format!("#!/bin/sh\nprintf '%s' \"$$\" > '{}'\nkill -STOP \"$$\"\nprintf '127.0.0.1:%s\\n' \"$3\"\n", marker.display()),
        ).unwrap();
        std::fs::set_permissions(&helper, std::fs::Permissions::from_mode(0o700)).unwrap();
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        listener.set_nonblocking(true).unwrap();
        let port = listener.local_addr().unwrap().port();
        let gate = AuthorizationGate::new("test".into());
        let agents: ActiveAgents = Arc::new(Mutex::new(HashMap::new()));
        let on_close = Arc::clone(&agents);
        assert!(gate.on_close(Box::new(move || stop_agents(&on_close))));
        let cancelled = Arc::new(transport::Cancellation::default());
        let agent = test_agent(
            helper,
            Arc::clone(&cancelled),
            Duration::from_secs(5),
            gate.clone(),
        );
        agents.lock().unwrap().insert(1, (agent.clone(), cancelled));
        let (done, result) = mpsc::channel();
        let worker = thread::spawn(move || {
            let _ = done.send(
                agent
                    .get(format!("http://example.invalid:{port}/"))
                    .call()
                    .is_err(),
            );
        });
        let deadline = Instant::now() + Duration::from_secs(2);
        let pid = loop {
            if let Ok(text) = std::fs::read_to_string(&marker) {
                if let Ok(pid) = text.parse::<libc::pid_t>() {
                    break pid;
                }
            }
            assert!(Instant::now() < deadline, "resolver helper did not start");
            thread::sleep(Duration::from_millis(5));
        };
        assert!(matches!(result.try_recv(), Err(mpsc::TryRecvError::Empty)));
        gate.close();
        let interrupted = result.recv_timeout(Duration::from_millis(500));
        worker.join().unwrap();
        assert_eq!(interrupted, Ok(true));
        assert_eq!(unsafe { libc::kill(pid, 0) }, -1, "resolver was not reaped");
        assert_eq!(io::Error::last_os_error().raw_os_error(), Some(libc::ESRCH));
        assert_eq!(
            listener.accept().unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
    }

    #[test]
    #[cfg(target_os = "linux")]
    #[ignore = "requires an isolated network and mount namespace with localhost DNS"]
    fn gate_close_interrupts_real_dns_lookup() {
        use std::net::UdpSocket;
        assert_eq!(
            std::env::var("LEGIRON_TEST_ISOLATED_DNS").as_deref(),
            Ok("1")
        );
        let helper = PathBuf::from(std::env::var_os("LEGIRON_TEST_RESOLVER").unwrap());
        let dns = UdpSocket::bind((Ipv4Addr::LOCALHOST, 53)).unwrap();
        dns.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        let upstream = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        upstream.set_nonblocking(true).unwrap();
        let port = upstream.local_addr().unwrap().port();
        let gate = AuthorizationGate::new("test".into());
        let agents: ActiveAgents = Arc::new(Mutex::new(HashMap::new()));
        let on_close = Arc::clone(&agents);
        assert!(gate.on_close(Box::new(move || stop_agents(&on_close))));
        let cancelled = Arc::new(transport::Cancellation::default());
        let agent = test_agent(
            helper,
            Arc::clone(&cancelled),
            Duration::from_secs(5),
            gate.clone(),
        );
        agents.lock().unwrap().insert(1, (agent.clone(), cancelled));
        let (done, result) = mpsc::channel();
        let worker = thread::spawn(move || {
            let _ = done.send(
                agent
                    .get(format!("http://stalled.example:{port}/"))
                    .call()
                    .is_err(),
            );
        });
        let mut query = [0; 2048];
        let (size, client) = dns
            .recv_from(&mut query)
            .expect("actual DNS query was not sent");
        assert!(size >= 12);
        let mut end = 12;
        while end < size && query[end] != 0 {
            end += usize::from(query[end]) + 1;
        }
        assert!(end + 5 <= size && query[end] == 0);
        let question_end = end + 5;
        assert_eq!(&query[end + 1..end + 3], &[0, 1], "expected an A query");
        assert!(matches!(result.try_recv(), Err(mpsc::TryRecvError::Empty)));
        gate.close();
        let interrupted = result.recv_timeout(Duration::from_millis(500));
        worker.join().unwrap();
        assert_eq!(interrupted, Ok(true));
        let mut reply = query[..question_end].to_vec();
        reply[2..4].copy_from_slice(&[0x81, 0x80]);
        reply[6..8].copy_from_slice(&[0, 1]);
        reply[8..12].fill(0);
        reply.extend_from_slice(&[0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 127, 0, 0, 1]);
        dns.send_to(&reply, client).unwrap();
        thread::sleep(Duration::from_millis(100));
        assert_eq!(
            upstream.accept().unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
    }

    #[test]
    fn normal_upstream_response_respects_configured_timeout() {
        for (timeout, delay, should_succeed) in [
            (
                Duration::from_millis(120),
                Duration::from_millis(250),
                false,
            ),
            (Duration::from_millis(800), Duration::from_millis(250), true),
        ] {
            let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
            let address = listener.local_addr().unwrap();
            let server = thread::spawn(move || {
                let (mut stream, _) = listener.accept().unwrap();
                let mut request = [0; 1024];
                assert!(stream.read(&mut request).unwrap() > 0);
                thread::sleep(delay);
                let _ = stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok");
            });
            let agent = test_agent(
                PathBuf::new(),
                Arc::new(transport::Cancellation::default()),
                timeout,
                AuthorizationGate::new("test".into()),
            );
            let result = agent.get(format!("http://{address}/")).call();
            assert_eq!(result.is_ok(), should_succeed);
            server.join().unwrap();
        }
    }

    #[test]
    fn gate_close_wins_before_dns_and_connect_initiation() {
        use std::os::unix::fs::PermissionsExt;
        let temp = tempfile::tempdir().unwrap();
        let helper = temp.path().join("resolver");
        let marker = temp.path().join("started");
        std::fs::write(
            &helper,
            format!(
                "#!/bin/sh\n: > '{}'\nprintf '127.0.0.1:%s\\n' \"$3\"\n",
                marker.display()
            ),
        )
        .unwrap();
        std::fs::set_permissions(&helper, std::fs::Permissions::from_mode(0o700)).unwrap();
        for hostname in [false, true] {
            let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
            listener.set_nonblocking(true).unwrap();
            let port = listener.local_addr().unwrap().port();
            let gate = AuthorizationGate::new("test".into());
            let agents: ActiveAgents = Arc::new(Mutex::new(HashMap::new()));
            let cancelled = Arc::new(transport::Cancellation::default());
            let agent = test_agent(
                helper.clone(),
                Arc::clone(&cancelled),
                Duration::from_secs(3),
                gate.clone(),
            );
            agents.lock().unwrap().insert(1, (agent.clone(), cancelled));
            let mut guard = gate.lock();
            let (started, ready) = mpsc::channel();
            let worker = thread::spawn(move || {
                started.send(()).unwrap();
                let host = if hostname {
                    "test.example"
                } else {
                    "127.0.0.1"
                };
                agent.get(format!("http://{host}:{port}/")).call().is_err()
            });
            ready.recv().unwrap();
            thread::sleep(Duration::from_millis(100));
            let started_helper = marker.exists();
            let started_connection = listener.accept().is_ok();
            guard.active = false;
            stop_agents(&agents);
            drop(guard);
            worker.join().unwrap();
            assert!(!started_helper, "DNS helper started while gate was closing");
            assert!(
                !started_connection,
                "TCP connection started while gate was closing"
            );
            assert_eq!(
                listener.accept().unwrap_err().kind(),
                io::ErrorKind::WouldBlock
            );
        }
    }

    #[test]
    fn stalled_json_body_obeys_configured_timeout() {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let address = listener.local_addr().unwrap();
        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut request = [0; 1024];
            assert!(stream.read(&mut request).unwrap() > 0);
            stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nContent-Type: application/json\r\n\r\n").unwrap();
            thread::sleep(Duration::from_millis(900));
            let _ = stream.write_all(b"{}");
        });
        let timeout = Duration::from_millis(150);
        let body_deadline = Arc::new(transport::BodyDeadline::default());
        let agent = transport::agent(
            PathBuf::new(),
            Arc::new(transport::Cancellation::default()),
            timeout,
            AuthorizationGate::new("test".into()),
            Arc::clone(&body_deadline),
        );
        let (done, result) = mpsc::channel();
        let worker = thread::spawn(move || {
            let mut response = agent.get(format!("http://{address}/")).call().unwrap();
            body_deadline.start(timeout);
            let mut body = Vec::new();
            let _ = done.send(
                response
                    .body_mut()
                    .as_reader()
                    .read_to_end(&mut body)
                    .is_err(),
            );
        });
        let interrupted = result.recv_timeout(Duration::from_millis(500));
        server.join().unwrap();
        worker.join().unwrap();
        assert_eq!(
            interrupted,
            Ok(true),
            "stalled JSON body exceeded configured timeout"
        );
    }

    #[test]
    fn streaming_response_can_outlive_response_timeout() {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let address = listener.local_addr().unwrap();
        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut request = [0; 1024];
            assert!(stream.read(&mut request).unwrap() > 0);
            stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nConnection: close\r\n\r\n").unwrap();
            thread::sleep(Duration::from_millis(300));
            stream.write_all(b"data: ready\n\n").unwrap();
        });
        let timeout = Duration::from_millis(100);
        let agent = test_agent(
            PathBuf::new(),
            Arc::new(transport::Cancellation::default()),
            timeout,
            AuthorizationGate::new("test".into()),
        );
        let mut response = agent.get(format!("http://{address}/")).call().unwrap();
        let mut text = String::new();
        response
            .body_mut()
            .as_reader()
            .read_to_string(&mut text)
            .unwrap();
        assert_eq!(text, "data: ready\n\n");
        server.join().unwrap();
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn immediate_address_failure_preserves_remaining_connect_budget() {
        use std::os::unix::fs::PermissionsExt;
        let temp = tempfile::tempdir().unwrap();
        let helper = temp.path().join("resolver");
        std::fs::write(
            &helper,
            "#!/bin/sh\nprintf '127.0.0.2:%s\\n127.0.0.1:%s\\n' \"$3\" \"$3\"\n",
        )
        .unwrap();
        std::fs::set_permissions(&helper, std::fs::Permissions::from_mode(0o700)).unwrap();
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        assert_eq!(unsafe { libc::listen(listener.as_raw_fd(), 0) }, 0);
        let address = listener.local_addr().unwrap();
        let first = TcpStream::connect(address).unwrap();
        let server = thread::spawn(move || {
            thread::sleep(Duration::from_millis(1600));
            let (queued, _) = listener.accept().unwrap();
            drop(queued);
            drop(first);
            listener.set_nonblocking(true).unwrap();
            let deadline = Instant::now() + Duration::from_secs(6);
            loop {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        let mut request = [0; 1024];
                        assert!(stream.read(&mut request).unwrap() > 0);
                        stream
                            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
                            .unwrap();
                        return true;
                    }
                    Err(error)
                        if error.kind() == io::ErrorKind::WouldBlock
                            && Instant::now() < deadline =>
                    {
                        thread::sleep(Duration::from_millis(10))
                    }
                    Err(_) => return false,
                }
            }
        });
        let agent = test_agent(
            helper,
            Arc::new(transport::Cancellation::default()),
            Duration::from_millis(4500),
            AuthorizationGate::new("test".into()),
        );
        let response = agent
            .get(format!("http://test.example:{}/", address.port()))
            .call();
        let reached_upstream = server.join().unwrap();
        assert!(
            response.is_ok(),
            "later address did not receive the remaining budget"
        );
        assert!(reached_upstream);
    }

    #[test]
    fn https_does_not_send_authorization_before_tls() {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let address = listener.local_addr().unwrap();
        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(2)))
                .unwrap();
            let mut bytes = [0; 4096];
            let count = stream.read(&mut bytes).unwrap();
            assert!(count >= 3 && bytes[0] == 0x16 && bytes[1] == 0x03);
            assert!(!bytes[..count]
                .windows(b"must-not-leak".len())
                .any(|window| window == b"must-not-leak"));
        });
        let agent = test_agent(
            PathBuf::new(),
            Arc::new(transport::Cancellation::default()),
            Duration::from_secs(2),
            AuthorizationGate::new("test".into()),
        );
        assert!(agent
            .get(format!("https://{address}/"))
            .header("Authorization", "Bearer must-not-leak")
            .call()
            .is_err());
        server.join().unwrap();
    }
}
