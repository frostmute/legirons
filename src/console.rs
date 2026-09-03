use crate::approval::{ApprovalResolver, OperatorDecision, ResolveError};
use crate::run_state::RunState;
use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{Ipv4Addr, Shutdown, SocketAddr, SocketAddrV4, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::mpsc::{self, Receiver, SyncSender, TrySendError};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

const INDEX_HTML: &[u8] = include_bytes!("console/index.html");
const APP_CSS: &[u8] = include_bytes!("console/app.css");
const APP_JS: &[u8] = include_bytes!("console/app.js");
const WORKER_COUNT: usize = 4;
const ADMISSION_CAPACITY: usize = 16;
const ACCEPT_POLL_INTERVAL: Duration = Duration::from_millis(10);
const IDLE_IO_TIMEOUT: Duration = Duration::from_millis(200);
const REQUEST_DEADLINE: Duration = Duration::from_secs(2);
const MAX_HEADER_BYTES: usize = 8 * 1024;
const MAX_HEADERS: usize = 32;
const MAX_APPROVAL_ID_BYTES: usize = 200;
const POST_BODY: &[u8] = b"{}";
const CSP: &str = "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'none'; font-src 'none'; object-src 'none'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'";

#[derive(Clone, Debug, PartialEq, Eq)]
enum Route {
    Index,
    Css,
    Js,
    State,
    Approve(String),
    Deny(String),
    Kill,
    Missing,
}

struct ConnectionJob {
    id: u64,
    stream: TcpStream,
    peer: SocketAddr,
    deadline: Instant,
}

#[derive(Default)]
struct ResourceStats {
    active_workers: AtomicUsize,
    max_active_workers: AtomicUsize,
    rejected_connections: AtomicUsize,
}

#[doc(hidden)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ConsoleResourceSnapshot {
    pub active_workers: usize,
    pub max_active_workers: usize,
    pub rejected_connections: usize,
    pub owned_threads: usize,
}

pub struct OperatorServer {
    listener: Option<TcpListener>,
    local_addr: SocketAddrV4,
    token: String,
    resolver: ApprovalResolver,
    run_state: Arc<Mutex<RunState>>,
    running: Arc<AtomicBool>,
    mutations_open: Arc<Mutex<bool>>,
    active_streams: Arc<Mutex<HashMap<u64, TcpStream>>>,
    next_connection_id: Arc<AtomicU64>,
    stats: Arc<ResourceStats>,
    accept_thread: Option<JoinHandle<()>>,
    worker_threads: Vec<JoinHandle<()>>,
    fail_start_for_test: bool,
}

impl OperatorServer {
    pub fn bind(
        run_state: Arc<Mutex<RunState>>,
        resolver: ApprovalResolver,
    ) -> std::io::Result<Self> {
        Self::bind_at(
            SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0),
            run_state,
            resolver,
        )
    }

    pub fn bind_at(
        address: SocketAddrV4,
        run_state: Arc<Mutex<RunState>>,
        resolver: ApprovalResolver,
    ) -> std::io::Result<Self> {
        if *address.ip() != Ipv4Addr::LOCALHOST {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "operator console must bind exactly 127.0.0.1",
            ));
        }
        let listener = TcpListener::bind(address)?;
        listener.set_nonblocking(true)?;
        let local_addr = match listener.local_addr()? {
            SocketAddr::V4(address) if *address.ip() == Ipv4Addr::LOCALHOST => address,
            _ => {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::AddrNotAvailable,
                    "operator console did not bind numeric IPv4 loopback",
                ));
            }
        };
        Ok(Self {
            listener: Some(listener),
            local_addr,
            token: uuid::Uuid::new_v4().to_string(),
            resolver,
            run_state,
            running: Arc::new(AtomicBool::new(false)),
            mutations_open: Arc::new(Mutex::new(true)),
            active_streams: Arc::new(Mutex::new(HashMap::new())),
            next_connection_id: Arc::new(AtomicU64::new(0)),
            stats: Arc::new(ResourceStats::default()),
            accept_thread: None,
            worker_threads: Vec::new(),
            fail_start_for_test: false,
        })
    }

    pub fn local_addr(&self) -> SocketAddrV4 {
        self.local_addr
    }

    pub fn operator_url(&self) -> String {
        format!("http://{}/#token={}", self.local_addr, self.token)
    }

    pub fn start(&mut self) -> std::io::Result<()> {
        if self.fail_start_for_test {
            return Err(std::io::Error::other(
                "injected operator console start failure",
            ));
        }
        if self.accept_thread.is_some() || self.running.swap(true, Ordering::AcqRel) {
            return Err(std::io::Error::new(
                std::io::ErrorKind::AlreadyExists,
                "operator console already started",
            ));
        }
        let listener = match self.listener.take() {
            Some(listener) => listener,
            None => {
                self.running.store(false, Ordering::Release);
                return Err(std::io::Error::new(
                    std::io::ErrorKind::NotConnected,
                    "operator console is shut down",
                ));
            }
        };
        let (sender, receiver) = mpsc::sync_channel(ADMISSION_CAPACITY);
        let receiver = Arc::new(Mutex::new(receiver));
        for index in 0..WORKER_COUNT {
            match self.spawn_worker(index, Arc::clone(&receiver)) {
                Ok(worker) => self.worker_threads.push(worker),
                Err(error) => {
                    self.running.store(false, Ordering::Release);
                    drop(sender);
                    for worker in self.worker_threads.drain(..) {
                        let _ = worker.join();
                    }
                    return Err(error);
                }
            }
        }

        let running = Arc::clone(&self.running);
        let active_streams = Arc::clone(&self.active_streams);
        let next_connection_id = Arc::clone(&self.next_connection_id);
        let stats = Arc::clone(&self.stats);
        match thread::Builder::new()
            .name("legirons-console-accept".to_owned())
            .spawn(move || {
                accept_loop(
                    listener,
                    sender,
                    running,
                    active_streams,
                    next_connection_id,
                    stats,
                )
            }) {
            Ok(thread) => {
                self.accept_thread = Some(thread);
                Ok(())
            }
            Err(error) => {
                self.running.store(false, Ordering::Release);
                for worker in self.worker_threads.drain(..) {
                    let _ = worker.join();
                }
                Err(error)
            }
        }
    }

    fn spawn_worker(
        &self,
        index: usize,
        receiver: Arc<Mutex<Receiver<ConnectionJob>>>,
    ) -> std::io::Result<JoinHandle<()>> {
        let expected_host = self.local_addr.to_string();
        let expected_origin = format!("http://{expected_host}");
        let token = self.token.clone();
        let resolver = self.resolver.clone();
        let run_state = Arc::clone(&self.run_state);
        let mutations_open = Arc::clone(&self.mutations_open);
        let active_streams = Arc::clone(&self.active_streams);
        let stats = Arc::clone(&self.stats);
        thread::Builder::new()
            .name(format!("legirons-console-worker-{index}"))
            .spawn(move || {
                worker_loop(
                    receiver,
                    &expected_host,
                    &expected_origin,
                    &token,
                    &resolver,
                    &run_state,
                    &mutations_open,
                    &active_streams,
                    &stats,
                )
            })
    }

    pub fn close_mutations(&self) {
        *self
            .mutations_open
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = false;
    }

    pub fn shutdown(&mut self) -> std::io::Result<()> {
        self.close_mutations();
        self.running.store(false, Ordering::Release);
        self.listener.take();
        for stream in self
            .active_streams
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .values()
        {
            let _ = stream.shutdown(Shutdown::Both);
        }

        let mut first_error = None;
        if let Some(thread) = self.accept_thread.take() {
            if thread.join().is_err() {
                first_error = Some(std::io::Error::other(
                    "operator console accept thread panicked",
                ));
            }
        }
        for worker in self.worker_threads.drain(..) {
            if worker.join().is_err() && first_error.is_none() {
                first_error = Some(std::io::Error::other(
                    "operator console worker thread panicked",
                ));
            }
        }
        self.active_streams
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clear();
        if let Some(error) = first_error {
            Err(error)
        } else {
            Ok(())
        }
    }

    #[doc(hidden)]
    pub fn resource_snapshot_for_test(&self) -> ConsoleResourceSnapshot {
        ConsoleResourceSnapshot {
            active_workers: self.stats.active_workers.load(Ordering::Acquire),
            max_active_workers: self.stats.max_active_workers.load(Ordering::Acquire),
            rejected_connections: self.stats.rejected_connections.load(Ordering::Acquire),
            owned_threads: self.worker_threads.len() + usize::from(self.accept_thread.is_some()),
        }
    }

    #[doc(hidden)]
    pub fn fail_start_for_test(&mut self) {
        self.fail_start_for_test = true;
    }
}

impl Drop for OperatorServer {
    fn drop(&mut self) {
        let _ = self.shutdown();
    }
}

fn accept_loop(
    listener: TcpListener,
    sender: SyncSender<ConnectionJob>,
    running: Arc<AtomicBool>,
    active_streams: Arc<Mutex<HashMap<u64, TcpStream>>>,
    next_connection_id: Arc<AtomicU64>,
    stats: Arc<ResourceStats>,
) {
    while running.load(Ordering::Acquire) {
        match listener.accept() {
            Ok((stream, peer)) => {
                if !running.load(Ordering::Acquire) {
                    let _ = stream.shutdown(Shutdown::Both);
                    break;
                }
                let id = next_connection_id.fetch_add(1, Ordering::Relaxed);
                let tracked = match stream.try_clone() {
                    Ok(tracked) => tracked,
                    Err(_) => {
                        let _ = stream.shutdown(Shutdown::Both);
                        continue;
                    }
                };
                active_streams
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner())
                    .insert(id, tracked);
                let job = ConnectionJob {
                    id,
                    stream,
                    peer,
                    deadline: Instant::now() + REQUEST_DEADLINE,
                };
                match sender.try_send(job) {
                    Ok(()) => {}
                    Err(TrySendError::Full(job)) => {
                        stats.rejected_connections.fetch_add(1, Ordering::Relaxed);
                        active_streams
                            .lock()
                            .unwrap_or_else(|poisoned| poisoned.into_inner())
                            .remove(&job.id);
                        let _ = job.stream.shutdown(Shutdown::Both);
                    }
                    Err(TrySendError::Disconnected(job)) => {
                        active_streams
                            .lock()
                            .unwrap_or_else(|poisoned| poisoned.into_inner())
                            .remove(&job.id);
                        let _ = job.stream.shutdown(Shutdown::Both);
                        break;
                    }
                }
            }
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                thread::sleep(ACCEPT_POLL_INTERVAL)
            }
            Err(_) if !running.load(Ordering::Acquire) => break,
            Err(_) => thread::sleep(ACCEPT_POLL_INTERVAL),
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn worker_loop(
    receiver: Arc<Mutex<Receiver<ConnectionJob>>>,
    expected_host: &str,
    expected_origin: &str,
    token: &str,
    resolver: &ApprovalResolver,
    run_state: &Arc<Mutex<RunState>>,
    mutations_open: &Mutex<bool>,
    active_streams: &Mutex<HashMap<u64, TcpStream>>,
    stats: &ResourceStats,
) {
    loop {
        let job = receiver
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .recv();
        let Ok(mut job) = job else {
            return;
        };
        let active = stats.active_workers.fetch_add(1, Ordering::AcqRel) + 1;
        stats.max_active_workers.fetch_max(active, Ordering::AcqRel);
        handle_connection(
            &mut job.stream,
            job.peer,
            job.deadline,
            expected_host,
            expected_origin,
            token,
            resolver,
            run_state,
            mutations_open,
        );
        stats.active_workers.fetch_sub(1, Ordering::AcqRel);
        active_streams
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .remove(&job.id);
        let _ = job.stream.shutdown(Shutdown::Both);
    }
}

#[allow(clippy::too_many_arguments)]
fn handle_connection(
    stream: &mut TcpStream,
    peer: SocketAddr,
    deadline: Instant,
    expected_host: &str,
    expected_origin: &str,
    token: &str,
    resolver: &ApprovalResolver,
    run_state: &Arc<Mutex<RunState>>,
    mutations_open: &Mutex<bool>,
) {
    if !peer.ip().is_loopback() {
        return;
    }
    let request = match read_request(stream, deadline) {
        Ok(request) => request,
        Err(ReadFailure::Respond(status, message)) => {
            let response = json_error(status, message, None);
            let _ = write_response(stream, deadline, &response);
            return;
        }
        Err(ReadFailure::Close) => return,
    };
    let response = route_request(
        &request,
        expected_host,
        expected_origin,
        token,
        resolver,
        run_state,
        mutations_open,
    );
    let _ = write_response(stream, deadline, &response);
}

struct ParsedRequest {
    method: String,
    target: String,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

enum ReadFailure {
    Respond(u16, &'static str),
    Close,
}

fn read_request(stream: &mut TcpStream, deadline: Instant) -> Result<ParsedRequest, ReadFailure> {
    let mut header_bytes = [0_u8; MAX_HEADER_BYTES];
    let mut used = 0;
    let header_end = loop {
        if let Some(index) = find_header_end(&header_bytes[..used]) {
            break index + 4;
        }
        if used == header_bytes.len() {
            return Err(ReadFailure::Respond(431, "request headers too large"));
        }
        let count = read_with_deadline(stream, &mut header_bytes[used..], deadline)?;
        if count == 0 {
            return Err(ReadFailure::Close);
        }
        used += count;
    };

    let header_text = std::str::from_utf8(&header_bytes[..header_end - 2])
        .map_err(|_| ReadFailure::Respond(400, "invalid HTTP request"))?;
    if !header_text.is_ascii() {
        return Err(ReadFailure::Respond(400, "invalid HTTP request"));
    }
    let mut lines = header_text.split("\r\n");
    let request_line = lines
        .next()
        .ok_or(ReadFailure::Respond(400, "invalid HTTP request"))?;
    let mut parts = request_line.split(' ');
    let method = parts.next().unwrap_or_default();
    let target = parts.next().unwrap_or_default();
    let version = parts.next().unwrap_or_default();
    if method.is_empty()
        || target.is_empty()
        || version != "HTTP/1.1"
        || parts.next().is_some()
        || !method.bytes().all(is_token_byte)
    {
        return Err(ReadFailure::Respond(400, "invalid HTTP request"));
    }

    let mut headers = Vec::new();
    for line in lines {
        if line.is_empty() {
            continue;
        }
        if headers.len() == MAX_HEADERS {
            return Err(ReadFailure::Respond(431, "request headers too large"));
        }
        let (name, value) = line
            .split_once(':')
            .ok_or(ReadFailure::Respond(400, "invalid HTTP request"))?;
        if name.is_empty()
            || !name.bytes().all(is_token_byte)
            || value
                .bytes()
                .any(|byte| (byte < 0x20 && byte != b'\t') || byte == 0x7f)
        {
            return Err(ReadFailure::Respond(400, "invalid HTTP request"));
        }
        headers.push((name.to_owned(), value.trim().to_owned()));
    }

    let content_length = match unique_header_from(&headers, "Content-Length") {
        Ok(Some(value)) => value
            .parse::<usize>()
            .map_err(|_| ReadFailure::Respond(400, "invalid Content-Length"))?,
        Ok(None) => 0,
        Err(()) => return Err(ReadFailure::Respond(400, "duplicate Content-Length")),
    };
    if content_length > POST_BODY.len() {
        return Err(ReadFailure::Respond(400, "request body too large"));
    }
    let already_read = used - header_end;
    if already_read > content_length {
        return Err(ReadFailure::Respond(
            400,
            "unexpected bytes after request body",
        ));
    }
    let mut body = header_bytes[header_end..used].to_vec();
    while body.len() < content_length {
        let mut buffer = [0_u8; POST_BODY.len()];
        let needed = content_length - body.len();
        let count = read_with_deadline(stream, &mut buffer[..needed], deadline)?;
        if count == 0 {
            return Err(ReadFailure::Respond(400, "incomplete request body"));
        }
        body.extend_from_slice(&buffer[..count]);
    }
    Ok(ParsedRequest {
        method: method.to_owned(),
        target: target.to_owned(),
        headers,
        body,
    })
}

fn read_with_deadline(
    stream: &mut TcpStream,
    buffer: &mut [u8],
    deadline: Instant,
) -> Result<usize, ReadFailure> {
    let remaining = deadline
        .checked_duration_since(Instant::now())
        .ok_or(ReadFailure::Close)?;
    let timeout = remaining.min(IDLE_IO_TIMEOUT);
    stream
        .set_read_timeout(Some(timeout))
        .map_err(|_| ReadFailure::Close)?;
    stream.read(buffer).map_err(|_| ReadFailure::Close)
}

fn find_header_end(bytes: &[u8]) -> Option<usize> {
    bytes.windows(4).position(|window| window == b"\r\n\r\n")
}

fn is_token_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&byte)
}

fn route_request(
    request: &ParsedRequest,
    expected_host: &str,
    expected_origin: &str,
    token: &str,
    resolver: &ApprovalResolver,
    run_state: &Arc<Mutex<RunState>>,
    mutations_open: &Mutex<bool>,
) -> HttpResponse {
    match unique_header_from(&request.headers, "Host") {
        Ok(Some(host)) if host == expected_host => {}
        Ok(_) | Err(()) => return json_error(403, "invalid Host", None),
    }

    let route = parse_route(&request.target);
    let expected_method = match &route {
        Route::Index | Route::Css | Route::Js | Route::State => Some("GET"),
        Route::Approve(_) | Route::Deny(_) | Route::Kill => Some("POST"),
        Route::Missing => None,
    };
    let Some(expected_method) = expected_method else {
        return json_error(404, "route not found", None);
    };
    if request.method != expected_method {
        return json_error(405, "method not allowed", Some(("Allow", expected_method)));
    }

    let is_api = matches!(
        &route,
        Route::State | Route::Approve(_) | Route::Deny(_) | Route::Kill
    );
    if is_api {
        let authorization = match unique_header_from(&request.headers, "Authorization") {
            Ok(Some(value)) => value,
            Ok(None) | Err(()) => return json_error(401, "invalid bearer token", None),
        };
        let Some(provided) = authorization.strip_prefix("Bearer ") else {
            return json_error(401, "invalid bearer token", None);
        };
        if !constant_time_equal(provided.as_bytes(), token.as_bytes()) {
            return json_error(401, "invalid bearer token", None);
        }
    }

    let mut mutation_guard = None;
    if matches!(&route, Route::Approve(_) | Route::Deny(_) | Route::Kill) {
        match unique_header_from(&request.headers, "Origin") {
            Ok(Some(origin)) if origin == expected_origin => {}
            Ok(_) | Err(()) => return json_error(403, "invalid Origin", None),
        }
        let guard = mutations_open
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if !*guard {
            return json_error(410, "run controls are closed", None);
        }
        if !matches!(
            unique_header_from(&request.headers, "Transfer-Encoding"),
            Ok(None)
        ) || unique_header_from(&request.headers, "Content-Length") != Ok(Some("2"))
            || !matches!(
                unique_header_from(&request.headers, "Content-Type"),
                Ok(Some(value)) if value.eq_ignore_ascii_case("application/json")
            )
            || request.body != POST_BODY
        {
            return json_error(400, "expected application/json {} body", None);
        }
        mutation_guard = Some(guard);
    }

    match route {
        Route::Index => asset_response(INDEX_HTML, "text/html; charset=utf-8"),
        Route::Css => asset_response(APP_CSS, "text/css; charset=utf-8"),
        Route::Js => asset_response(APP_JS, "text/javascript; charset=utf-8"),
        Route::State => {
            let snapshot = run_state
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .snapshot();
            match serde_json::to_vec(&snapshot) {
                Ok(body) => response(200, "OK", "application/json; charset=utf-8", body, None),
                Err(_) => json_error(500, "state serialization failed", None),
            }
        }
        Route::Approve(approval_id) => {
            resolution_response(resolver.resolve(&approval_id, OperatorDecision::ApproveOnce))
        }
        Route::Deny(approval_id) => {
            resolution_response(resolver.resolve(&approval_id, OperatorDecision::Deny))
        }
        Route::Kill => match resolver.kill_run() {
            Ok(true) => {
                **mutation_guard.as_mut().expect("Kill is a mutating route") = false;
                json_ok(202)
            }
            Ok(false) => json_error(409, "Kill already requested", None),
            Err(_) if resolver.kill_requested() => {
                **mutation_guard.as_mut().expect("Kill is a mutating route") = false;
                json_ok(202)
            }
            Err(_) => json_error(500, "Kill request failed", None),
        },
        Route::Missing => unreachable!(),
    }
}

fn parse_route(path: &str) -> Route {
    match path {
        "/" => Route::Index,
        "/app.css" => Route::Css,
        "/app.js" => Route::Js,
        "/api/v1/state" => Route::State,
        "/api/v1/run/kill" => Route::Kill,
        _ => {
            let Some(rest) = path.strip_prefix("/api/v1/approvals/") else {
                return Route::Missing;
            };
            let mut parts = rest.split('/');
            let Some(approval_id) = parts.next() else {
                return Route::Missing;
            };
            let Some(action) = parts.next() else {
                return Route::Missing;
            };
            if parts.next().is_some() || !valid_approval_id(approval_id) {
                return Route::Missing;
            }
            match action {
                "approve" => Route::Approve(approval_id.to_owned()),
                "deny" => Route::Deny(approval_id.to_owned()),
                _ => Route::Missing,
            }
        }
    }
}

fn valid_approval_id(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= MAX_APPROVAL_ID_BYTES
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b':' | b'-'))
}

fn unique_header_from<'a>(
    headers: &'a [(String, String)],
    name: &str,
) -> Result<Option<&'a str>, ()> {
    let mut values = headers
        .iter()
        .filter(|(field, _)| field.eq_ignore_ascii_case(name))
        .map(|(_, value)| value.as_str());
    let first = values.next();
    if values.next().is_some() {
        Err(())
    } else {
        Ok(first)
    }
}

fn constant_time_equal(left: &[u8], right: &[u8]) -> bool {
    let mut different = left.len() ^ right.len();
    let length = left.len().max(right.len());
    for index in 0..length {
        let left_byte = left.get(index).copied().unwrap_or(0);
        let right_byte = right.get(index).copied().unwrap_or(0);
        different |= usize::from(left_byte ^ right_byte);
    }
    different == 0
}

struct HttpResponse {
    status: u16,
    reason: &'static str,
    content_type: &'static str,
    body: Vec<u8>,
    extra_header: Option<(&'static str, &'static str)>,
}

fn resolution_response(result: Result<(), ResolveError>) -> HttpResponse {
    match result {
        Ok(()) => json_ok(202),
        Err(ResolveError::NotActive | ResolveError::NotPending | ResolveError::Expired) => {
            json_error(409, "approval is stale or no longer pending", None)
        }
    }
}

fn json_ok(status: u16) -> HttpResponse {
    response(
        status,
        reason_phrase(status),
        "application/json; charset=utf-8",
        b"{}".to_vec(),
        None,
    )
}

fn json_error(
    status: u16,
    message: &'static str,
    extra_header: Option<(&'static str, &'static str)>,
) -> HttpResponse {
    let body = serde_json::to_vec(&serde_json::json!({ "error": message }))
        .unwrap_or_else(|_| b"{}".to_vec());
    response(
        status,
        reason_phrase(status),
        "application/json; charset=utf-8",
        body,
        extra_header,
    )
}

fn asset_response(body: &[u8], content_type: &'static str) -> HttpResponse {
    response(200, "OK", content_type, body.to_vec(), None)
}

fn response(
    status: u16,
    reason: &'static str,
    content_type: &'static str,
    body: Vec<u8>,
    extra_header: Option<(&'static str, &'static str)>,
) -> HttpResponse {
    HttpResponse {
        status,
        reason,
        content_type,
        body,
        extra_header,
    }
}

fn reason_phrase(status: u16) -> &'static str {
    match status {
        202 => "Accepted",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        409 => "Conflict",
        410 => "Gone",
        431 => "Request Header Fields Too Large",
        500 => "Internal Server Error",
        _ => "Error",
    }
}

fn write_response(
    stream: &mut TcpStream,
    deadline: Instant,
    response: &HttpResponse,
) -> std::io::Result<()> {
    let mut head = format!(
        "HTTP/1.1 {} {}\r\nContent-Type: {}\r\nContent-Length: {}\r\nConnection: close\r\nCache-Control: no-store\r\nContent-Security-Policy: {}\r\nX-Content-Type-Options: nosniff\r\nReferrer-Policy: no-referrer\r\nX-Frame-Options: DENY\r\nCross-Origin-Opener-Policy: same-origin\r\nCross-Origin-Resource-Policy: same-origin\r\nPermissions-Policy: camera=(), microphone=(), geolocation=()\r\n",
        response.status,
        response.reason,
        response.content_type,
        response.body.len(),
        CSP,
    );
    if let Some((name, value)) = response.extra_header {
        head.push_str(name);
        head.push_str(": ");
        head.push_str(value);
        head.push_str("\r\n");
    }
    head.push_str("\r\n");
    write_all_with_deadline(stream, head.as_bytes(), deadline)?;
    write_all_with_deadline(stream, &response.body, deadline)
}

fn write_all_with_deadline(
    stream: &mut TcpStream,
    mut bytes: &[u8],
    deadline: Instant,
) -> std::io::Result<()> {
    while !bytes.is_empty() {
        let remaining = deadline
            .checked_duration_since(Instant::now())
            .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::TimedOut, "request deadline"))?;
        stream.set_write_timeout(Some(remaining.min(IDLE_IO_TIMEOUT)))?;
        let written = stream.write(bytes)?;
        if written == 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::WriteZero,
                "failed to write HTTP response",
            ));
        }
        bytes = &bytes[written..];
    }
    Ok(())
}
