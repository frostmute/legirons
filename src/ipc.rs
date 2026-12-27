use crate::approval::{
    ApprovalClient, ApprovalConfig, ApprovalCoordinator, ApprovalHandle, ApprovalState,
    CancelReason, UnavailableApprovalPrompt,
};
use crate::control::AuthorizationGate;
use crate::events::{Event, EventSink, EventWriter};
use crate::policy::{cli_operation, Action, Decision, PolicyEngine};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::Shutdown;
use std::os::fd::AsRawFd;
use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::Duration;

const MAX_REQUEST_BYTES: usize = 64 * 1024;
const MAX_RESPONSE_BYTES: usize = 64 * 1024;
const IO_TIMEOUT: Duration = Duration::from_secs(2);
const APPROVAL_WAIT_SLICE: Duration = Duration::from_millis(50);

#[derive(Debug, Deserialize, Serialize)]
pub struct IpcRequest {
    pub tool: String,
    pub argv: Vec<String>,
    pub cwd: String,
    pub token: String,
}

#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
pub struct AuthorizedAction {
    pub executable: PathBuf,
    pub argv: Vec<String>,
    pub cwd: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub approval_id: Option<String>,
}

#[derive(Debug, Deserialize, Serialize)]
pub struct IpcResponse {
    pub decision: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rule_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub authorization: Option<AuthorizedAction>,
}

impl IpcResponse {
    fn allow(
        decision: &Decision,
        action: &Action,
        executable: &Path,
        approval_id: Option<String>,
    ) -> Self {
        Self {
            decision: match decision {
                Decision::Allow => "allow",
                Decision::AllowAndLog => "allow_and_log",
                Decision::RequireApproval { .. } | Decision::Deny { .. } => unreachable!(),
            }
            .to_owned(),
            rule_id: None,
            reason: None,
            authorization: Some(AuthorizedAction {
                executable: executable.to_path_buf(),
                argv: action.argv.clone(),
                cwd: action.cwd.to_string_lossy().into_owned(),
                approval_id,
            }),
        }
    }

    fn approved(handle: &ApprovalHandle) -> Self {
        let request = handle.request();
        Self {
            decision: "allow".to_owned(),
            rule_id: None,
            reason: None,
            authorization: Some(AuthorizedAction {
                executable: request.real_git().to_path_buf(),
                argv: request.action().argv.clone(),
                cwd: request.action().cwd.to_string_lossy().into_owned(),
                approval_id: Some(request.approval_id().to_owned()),
            }),
        }
    }

    fn deny(rule_id: impl Into<String>, reason: impl Into<String>) -> Self {
        Self {
            decision: "deny".to_owned(),
            rule_id: Some(rule_id.into()),
            reason: Some(reason.into()),
            authorization: None,
        }
    }
}

#[derive(Clone, Copy)]
struct SocketIdentity {
    device: u64,
    inode: u64,
}

pub struct IpcServer {
    socket_path: PathBuf,
    socket_identity: SocketIdentity,
    listener: Option<UnixListener>,
    running: Arc<AtomicBool>,
    authorization: AuthorizationGate,
    thread: Option<JoinHandle<()>>,
    handlers: Arc<Mutex<Vec<JoinHandle<()>>>>,
    events: Arc<dyn EventSink>,
    approval: ApprovalClient,
    owned_approval: Option<ApprovalCoordinator>,
    real_git: PathBuf,
    real_tools: Arc<HashMap<String, PathBuf>>,
    policy: Arc<PolicyEngine>,
    expected_uid: libc::uid_t,
}

impl IpcServer {
    pub fn bind(
        socket_path: PathBuf,
        token: String,
        events: EventWriter,
        real_git: PathBuf,
    ) -> std::io::Result<Self> {
        let audit: Arc<dyn EventSink> = Arc::new(events);
        let coordinator = ApprovalCoordinator::new(
            ApprovalConfig::default(),
            Arc::clone(&audit),
            Box::new(UnavailableApprovalPrompt),
        );
        let mut server =
            Self::bind_with_approval(socket_path, token, audit, coordinator.client(), real_git)?;
        server.owned_approval = Some(coordinator);
        Ok(server)
    }

    pub fn bind_with_approval(
        socket_path: PathBuf,
        token: String,
        events: Arc<dyn EventSink>,
        approval: ApprovalClient,
        real_git: PathBuf,
    ) -> std::io::Result<Self> {
        let listener = UnixListener::bind(&socket_path)?;
        let socket_identity = match std::fs::symlink_metadata(&socket_path) {
            Ok(metadata) => SocketIdentity {
                device: metadata.dev(),
                inode: metadata.ino(),
            },
            Err(error) => {
                drop(listener);
                return Err(error);
            }
        };
        let setup_result =
            std::fs::set_permissions(&socket_path, std::fs::Permissions::from_mode(0o600))
                .and_then(|()| listener.set_nonblocking(true));
        if let Err(error) = setup_result {
            drop(listener);
            let _ = unlink_socket_if_same(&socket_path, socket_identity);
            return Err(error);
        }
        let authorization = AuthorizationGate::new(token);
        if let Err(error) = approval
            .run_control()
            .attach_authorization(authorization.clone())
        {
            drop(listener);
            let _ = unlink_socket_if_same(&socket_path, socket_identity);
            return Err(error);
        }
        let mut real_tools = HashMap::new();
        real_tools.insert("git".to_owned(), real_git.clone());
        Ok(Self {
            socket_path,
            socket_identity,
            listener: Some(listener),
            running: Arc::new(AtomicBool::new(false)),
            authorization,
            thread: None,
            handlers: Arc::new(Mutex::new(Vec::new())),
            events,
            approval,
            owned_approval: None,
            real_git,
            real_tools: Arc::new(real_tools),
            policy: Arc::new(PolicyEngine::new()),
            expected_uid: unsafe { libc::geteuid() },
        })
    }

    pub fn start(&mut self) -> std::io::Result<()> {
        let listener = self.listener.take().ok_or_else(|| {
            std::io::Error::new(
                std::io::ErrorKind::AlreadyExists,
                "IPC server already started",
            )
        })?;
        self.running.store(true, Ordering::Release);
        let running = Arc::clone(&self.running);
        let authorization = self.authorization.clone();
        let handlers = Arc::clone(&self.handlers);
        let events = Arc::clone(&self.events);
        let approval = self.approval.clone();
        let real_tools = Arc::clone(&self.real_tools);
        let policy = Arc::clone(&self.policy);
        let expected_uid = self.expected_uid;
        match thread::Builder::new()
            .name("legiron-ipc".to_owned())
            .spawn(move || {
                while running.load(Ordering::Acquire) {
                    match listener.accept() {
                        Ok((stream, _)) => {
                            let peer_allowed = match peer_credentials::peer_uid(&stream) {
                                Ok(Some(uid)) => uid == expected_uid,
                                Ok(None) => true,
                                Err(_) => false,
                            };
                            if !peer_allowed {
                                let _ = stream.shutdown(Shutdown::Both);
                                continue;
                            }
                            let running = Arc::clone(&running);
                            let authorization = authorization.clone();
                            let events = Arc::clone(&events);
                            let approval = approval.clone();
                            let real_tools = Arc::clone(&real_tools);
                            let policy = Arc::clone(&policy);
                            let handle = thread::spawn(move || {
                                handle_connection(
                                    stream,
                                    running,
                                    authorization,
                                    events,
                                    approval,
                                    real_tools,
                                    policy,
                                )
                            });
                            handlers
                                .lock()
                                .unwrap_or_else(|p| p.into_inner())
                                .push(handle);
                        }
                        Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                            thread::sleep(Duration::from_millis(10))
                        }
                        Err(_) if !running.load(Ordering::Acquire) => break,
                        Err(_) => thread::sleep(Duration::from_millis(10)),
                    }
                }
            }) {
            Ok(thread) => {
                self.thread = Some(thread);
                Ok(())
            }
            Err(error) => {
                self.running.store(false, Ordering::Release);
                Err(error)
            }
        }
    }

    pub fn set_policy(&mut self, policy: Arc<PolicyEngine>) {
        self.policy = policy;
    }

    pub fn set_real_tools(&mut self, mut tools: HashMap<String, PathBuf>) {
        tools
            .entry("git".to_owned())
            .or_insert_with(|| self.real_git.clone());
        self.real_tools = Arc::new(tools);
    }

    pub fn authorization_gate(&self) -> AuthorizationGate {
        self.authorization.clone()
    }

    pub fn cancel_pending(&self, reason: CancelReason) {
        self.approval.cancel_all(reason);
    }
    pub fn kill_requested(&self) -> bool {
        self.approval.kill_requested()
    }
    pub fn close_authorization(&self) {
        self.authorization.close();
    }

    pub fn shutdown(&mut self) -> std::io::Result<()> {
        self.running.store(false, Ordering::Release);
        self.close_authorization();
        self.approval.cancel_all(CancelReason::SupervisorShutdown);
        self.listener.take();
        let listener_result = if let Some(thread) = self.thread.take() {
            thread
                .join()
                .map_err(|_| std::io::Error::other("IPC server thread panicked"))
        } else {
            Ok(())
        };
        let handler_result = {
            let mut first_error = None;
            let handles =
                std::mem::take(&mut *self.handlers.lock().unwrap_or_else(|p| p.into_inner()));
            for handle in handles {
                if handle.join().is_err() && first_error.is_none() {
                    first_error = Some(std::io::Error::other("IPC handler thread panicked"));
                }
            }
            first_error.map_or(Ok(()), Err)
        };
        let approval_result = if let Some(coordinator) = self.owned_approval.as_mut() {
            coordinator.shutdown(CancelReason::SupervisorShutdown)
        } else {
            Ok(())
        };
        let unlink_result = unlink_socket_if_same(&self.socket_path, self.socket_identity);
        listener_result
            .and(handler_result)
            .and(approval_result)
            .and(unlink_result)
    }
}

impl Drop for IpcServer {
    fn drop(&mut self) {
        let _ = self.shutdown();
    }
}

fn unlink_socket_if_same(path: &Path, identity: SocketIdentity) -> std::io::Result<()> {
    match std::fs::symlink_metadata(path) {
        Ok(metadata)
            if metadata.file_type().is_socket()
                && metadata.dev() == identity.device
                && metadata.ino() == identity.inode =>
        {
            std::fs::remove_file(path)
        }
        Ok(_) => Err(std::io::Error::other(
            "control socket entry changed; refusing to unlink it",
        )),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error),
    }
}

fn handle_connection(
    mut stream: UnixStream,
    running: Arc<AtomicBool>,
    authorization: AuthorizationGate,
    events: Arc<dyn EventSink>,
    approval: ApprovalClient,
    real_tools: Arc<HashMap<String, PathBuf>>,
    policy: Arc<PolicyEngine>,
) {
    if stream.set_read_timeout(Some(IO_TIMEOUT)).is_err()
        || stream.set_write_timeout(Some(IO_TIMEOUT)).is_err()
    {
        return;
    }
    let request = match read_json_line::<IpcRequest>(&mut stream, MAX_REQUEST_BYTES) {
        Ok(request) => request,
        Err(_) => {
            let _ = write_response(
                &mut stream,
                &IpcResponse::deny("request.invalid", "invalid request"),
            );
            return;
        }
    };
    let authenticated = {
        let authorization = authorization.lock();
        running.load(Ordering::Acquire)
            && authorization.active
            && authorization
                .token
                .as_deref()
                .is_some_and(|expected| expected == request.token)
    };
    if !authenticated {
        let _ = write_response(
            &mut stream,
            &IpcResponse::deny("auth.invalid", "invalid or expired run token"),
        );
        return;
    }
    let Some(real_executable) = real_tools.get(&request.tool).cloned() else {
        let _ = write_response(
            &mut stream,
            &IpcResponse::deny("request.invalid", "invalid intercepted action"),
        );
        return;
    };
    if request.argv.first().map(String::as_str) != Some(request.tool.as_str()) {
        let _ = write_response(
            &mut stream,
            &IpcResponse::deny("request.invalid", "invalid intercepted action"),
        );
        return;
    }
    let operation = cli_operation(&request.tool, &request.argv);
    let action = Action {
        tool: request.tool.clone(),
        operation: operation.clone(),
        argv: request.argv.clone(),
        cwd: PathBuf::from(&request.cwd),
    };
    if events
        .emit(Event::ToolRequest {
            tool: request.tool,
            operation,
            argv: request.argv,
            cwd: request.cwd,
        })
        .is_err()
    {
        let _ = write_response(
            &mut stream,
            &IpcResponse::deny("events.write", "control plane event write failed"),
        );
        return;
    }
    let decision = policy.evaluate(&action);
    let response = match &decision {
        Decision::Allow | Decision::AllowAndLog => {
            let gate = authorization.lock();
            if !running.load(Ordering::Acquire) || !gate.active || peer_disconnected(&stream) {
                Some(IpcResponse::deny(
                    "approval.cancelled",
                    "supervisor authorization is closed",
                ))
            } else if events
                .emit(Event::ToolAllow {
                    tool: action.tool.clone(),
                    operation: action.operation.clone(),
                    approval_id: None,
                    request_id: None,
                })
                .is_err()
            {
                Some(IpcResponse::deny(
                    "events.write",
                    "control plane event write failed",
                ))
            } else {
                let response = IpcResponse::allow(&decision, &action, &real_executable, None);
                let _ = write_response(&mut stream, &response);
                drop(gate);
                None
            }
        }
        Decision::Deny { rule_id, reason } => Some(
            if events
                .emit(Event::ToolDeny {
                    tool: action.tool.clone(),
                    operation: action.operation.clone(),
                    rule_id: rule_id.clone(),
                    reason: reason.clone(),
                    approval_id: None,
                })
                .is_err()
            {
                IpcResponse::deny("events.write", "control plane event write failed")
            } else {
                IpcResponse::deny(rule_id.clone(), reason.clone())
            },
        ),
        Decision::RequireApproval { rule_id, reason } => match approval.submit(
            action.clone(),
            real_executable,
            rule_id.clone(),
            reason.clone(),
        ) {
            Ok(handle) => wait_for_approval(
                &mut stream,
                &running,
                &authorization,
                &events,
                &approval,
                handle,
            ),
            Err(_) => Some(IpcResponse::deny(
                "events.write",
                "control plane event write failed",
            )),
        },
    };
    if let Some(response) = response {
        let _ = write_response(&mut stream, &response);
    }
    let _ = stream.shutdown(Shutdown::Both);
}

fn wait_for_approval(
    stream: &mut UnixStream,
    running: &AtomicBool,
    authorization: &AuthorizationGate,
    events: &Arc<dyn EventSink>,
    approval: &ApprovalClient,
    handle: ApprovalHandle,
) -> Option<IpcResponse> {
    let state = loop {
        if !running.load(Ordering::Acquire) {
            approval.cancel(&handle, CancelReason::SupervisorShutdown);
        } else if peer_disconnected(stream) {
            approval.cancel(&handle, CancelReason::WrapperDisconnected);
        }
        let state = handle.wait_timeout(APPROVAL_WAIT_SLICE);
        if !matches!(state, ApprovalState::Pending) {
            break state;
        }
    };
    let request = handle.request();
    let approval_id = Some(request.approval_id().to_owned());
    match state {
        ApprovalState::Approved => {
            let gate = authorization.lock();
            if !running.load(Ordering::Acquire) || !gate.active || peer_disconnected(stream) {
                return Some(IpcResponse::deny(
                    "approval.cancelled",
                    "supervisor authorization is closed",
                ));
            }
            if events
                .emit(Event::ToolAllow {
                    tool: request.action().tool.clone(),
                    operation: request.action().operation.clone(),
                    approval_id,
                    request_id: None,
                })
                .is_err()
            {
                return Some(IpcResponse::deny(
                    "events.write",
                    "control plane event write failed",
                ));
            }
            let response = IpcResponse::approved(&handle);
            let _ = write_response(stream, &response);
            drop(gate);
            None
        }
        ApprovalState::Denied { reason } => Some(IpcResponse::deny(request.rule_id(), reason)),
        ApprovalState::Expired => Some(IpcResponse::deny(
            request.rule_id(),
            "approval request expired",
        )),
        ApprovalState::Killed => Some(IpcResponse::deny(request.rule_id(), "operator killed run")),
        ApprovalState::Cancelled(reason) => {
            Some(IpcResponse::deny(request.rule_id(), reason.as_str()))
        }
        ApprovalState::Pending => unreachable!(),
    }
}

fn peer_disconnected(stream: &UnixStream) -> bool {
    let mut byte = 0_u8;
    let result = unsafe {
        libc::recv(
            stream.as_raw_fd(),
            &mut byte as *mut u8 as *mut libc::c_void,
            1,
            libc::MSG_PEEK | libc::MSG_DONTWAIT,
        )
    };
    if result == 0 {
        return true;
    }
    if result > 0 {
        return false;
    }
    !matches!(
        std::io::Error::last_os_error().kind(),
        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::Interrupted
    )
}

fn write_response(stream: &mut UnixStream, response: &IpcResponse) -> std::io::Result<()> {
    let mut bytes = serde_json::to_vec(response)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
    bytes.push(b'\n');
    if bytes.len() > MAX_RESPONSE_BYTES {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "IPC response exceeds size limit",
        ));
    }
    stream.write_all(&bytes)
}

fn read_json_line<T: for<'de> Deserialize<'de>>(
    stream: &mut UnixStream,
    limit: usize,
) -> std::io::Result<T> {
    let mut bytes = Vec::new();
    let mut byte = [0_u8; 1];
    while bytes.len() <= limit {
        match stream.read(&mut byte) {
            Ok(0) => break,
            Ok(_) if byte[0] == b'\n' => break,
            Ok(_) => bytes.push(byte[0]),
            Err(error) => return Err(error),
        }
    }
    if bytes.is_empty() || bytes.len() > limit {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "IPC message is empty or exceeds size limit",
        ));
    }
    serde_json::from_slice(&bytes)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))
}

pub fn connect_and_request(
    socket_path: &Path,
    token: &str,
    tool: &str,
    argv: &[String],
    cwd: &Path,
) -> std::io::Result<IpcResponse> {
    let cwd = cwd.to_str().ok_or_else(|| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "managed Git cwd is not UTF-8",
        )
    })?;
    let request = IpcRequest {
        tool: tool.to_owned(),
        argv: argv.to_vec(),
        cwd: cwd.to_owned(),
        token: token.to_owned(),
    };
    let mut bytes = serde_json::to_vec(&request)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
    bytes.push(b'\n');
    if bytes.len() > MAX_REQUEST_BYTES {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "IPC request exceeds size limit",
        ));
    }
    let mut stream = UnixStream::connect(socket_path)?;
    stream.set_write_timeout(Some(IO_TIMEOUT))?;
    stream.write_all(&bytes)?;
    read_json_line(&mut stream, MAX_RESPONSE_BYTES)
}

#[cfg(target_os = "linux")]
mod peer_credentials {
    use std::os::fd::AsRawFd;
    use std::os::unix::net::UnixStream;
    pub fn peer_uid(stream: &UnixStream) -> std::io::Result<Option<libc::uid_t>> {
        let mut credentials: libc::ucred = unsafe { std::mem::zeroed() };
        let mut length = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
        let result = unsafe {
            libc::getsockopt(
                stream.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_PEERCRED,
                &mut credentials as *mut _ as *mut libc::c_void,
                &mut length,
            )
        };
        if result != 0 {
            return Err(std::io::Error::last_os_error());
        }
        if length as usize != std::mem::size_of::<libc::ucred>() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "unexpected peer credential size",
            ));
        }
        Ok(Some(credentials.uid))
    }
}

#[cfg(any(
    target_os = "macos",
    target_os = "freebsd",
    target_os = "openbsd",
    target_os = "netbsd",
    target_os = "dragonfly"
))]
mod peer_credentials {
    use std::os::fd::AsRawFd;
    use std::os::unix::net::UnixStream;
    pub fn peer_uid(stream: &UnixStream) -> std::io::Result<Option<libc::uid_t>> {
        let mut uid: libc::uid_t = 0;
        let mut gid: libc::gid_t = 0;
        let result = unsafe { libc::getpeereid(stream.as_raw_fd(), &mut uid, &mut gid) };
        if result != 0 {
            return Err(std::io::Error::last_os_error());
        }
        Ok(Some(uid))
    }
}

#[cfg(not(any(
    target_os = "linux",
    target_os = "macos",
    target_os = "freebsd",
    target_os = "openbsd",
    target_os = "netbsd",
    target_os = "dragonfly"
)))]
mod peer_credentials {
    use std::os::unix::net::UnixStream;
    pub fn peer_uid(_stream: &UnixStream) -> std::io::Result<Option<libc::uid_t>> {
        Ok(None)
    }
}

#[cfg(test)]
mod tests {
    use super::peer_credentials;
    use std::os::unix::net::UnixStream;
    #[test]
    #[cfg(any(
        target_os = "linux",
        target_os = "macos",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly"
    ))]
    fn local_peer_uid_matches_effective_uid() {
        let (left, _right) = UnixStream::pair().unwrap();
        assert_eq!(
            peer_credentials::peer_uid(&left).unwrap(),
            Some(unsafe { libc::geteuid() })
        );
    }
}
