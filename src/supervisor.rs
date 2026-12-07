use crate::approval::{
    ApprovalConfig, ApprovalCoordinator, ApprovalPrompt, CancelReason, TtyApprovalPrompt,
};
use crate::console::OperatorServer;
use crate::events::{
    EnforcementCapability, EnforcementLevel, EnforcementManifest, Event, EventRecorder, EventSink,
    EventWriter, RunMetadata,
};
use crate::ipc::IpcServer;
use crate::mcp::{McpProxyContext, McpProxyServer};
use crate::policy::PolicyEngine;
use crate::run_state::RunState;
use crate::secrets::SecretVault;
use crate::wrappers;
use anyhow::{anyhow, Context, Result};
use std::net::{Ipv4Addr, SocketAddrV4};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::atomic::{AtomicI32, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

const CLEANUP_GRACE: Duration = Duration::from_secs(1);
static RECEIVED_SIGNAL: AtomicI32 = AtomicI32::new(0);

struct SocketDirectory {
    path: PathBuf,
    device: u64,
    inode: u64,
}

impl SocketDirectory {
    fn create() -> std::io::Result<Self> {
        let path = Path::new("/tmp").join(format!("legirons-{}", uuid::Uuid::new_v4()));
        let mut builder = std::fs::DirBuilder::new();
        builder.mode(0o700).create(&path)?;
        let metadata = match std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700))
            .and_then(|()| std::fs::symlink_metadata(&path))
        {
            Ok(metadata) => metadata,
            Err(error) => {
                let _ = std::fs::remove_dir(&path);
                return Err(error);
            }
        };
        Ok(Self {
            path,
            device: metadata.dev(),
            inode: metadata.ino(),
        })
    }

    fn cleanup(&self) -> std::io::Result<()> {
        match std::fs::symlink_metadata(&self.path) {
            Ok(metadata)
                if metadata.is_dir()
                    && metadata.dev() == self.device
                    && metadata.ino() == self.inode =>
            {
                std::fs::remove_dir(&self.path)
            }
            Ok(_) => Err(std::io::Error::other(
                "socket directory changed; refusing to remove it",
            )),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(error) => Err(error),
        }
    }
}

impl Drop for SocketDirectory {
    fn drop(&mut self) {
        if let Err(error) = self.cleanup() {
            eprintln!("legirons: failed to remove socket directory: {error}");
        }
    }
}

extern "C" fn signal_handler(signal: libc::c_int) {
    RECEIVED_SIGNAL.store(signal, Ordering::Relaxed);
}

pub struct Supervisor {
    run_id: String,
    run_dir: PathBuf,
    process_group: Option<libc::pid_t>,
    run_state: Option<Arc<Mutex<RunState>>>,
    console_addr: SocketAddrV4,
    fail_console_start_for_test: bool,
    fail_ipc_start_for_test: bool,
    policy_path: Option<PathBuf>,
    resolver_executable: PathBuf,
}

impl Supervisor {
    pub fn new(run_id: String, run_dir: PathBuf) -> Self {
        Self {
            run_id,
            run_dir,
            process_group: None,
            run_state: None,
            console_addr: SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0),
            fail_console_start_for_test: false,
            fail_ipc_start_for_test: false,
            policy_path: None,
            resolver_executable: PathBuf::new(),
        }
    }

    pub fn run_state(&self) -> Option<Arc<Mutex<RunState>>> {
        self.run_state.clone()
    }

    pub fn set_policy_path(&mut self, path: Option<PathBuf>) {
        self.policy_path = path;
    }

    pub fn set_resolver_executable(&mut self, executable: PathBuf) {
        self.resolver_executable = executable;
    }

    #[doc(hidden)]
    pub fn set_console_addr_for_test(&mut self, address: SocketAddrV4) {
        self.console_addr = address;
    }

    #[doc(hidden)]
    pub fn fail_console_start_for_test(&mut self) {
        self.fail_console_start_for_test = true;
    }

    #[doc(hidden)]
    pub fn fail_ipc_start_for_test(&mut self) {
        self.fail_ipc_start_for_test = true;
    }

    pub fn run(&mut self, command: &str, args: &[String], cwd: &str) -> Result<ExitStatus> {
        self.run_with_approval(command, args, cwd, ApprovalConfig::default(), |pgid| {
            Box::new(TtyApprovalPrompt::new(pgid))
        })
    }

    pub fn run_with_approval<F>(
        &mut self,
        command: &str,
        args: &[String],
        cwd: &str,
        approval_config: ApprovalConfig,
        prompt_factory: F,
    ) -> Result<ExitStatus>
    where
        F: FnOnce(libc::pid_t) -> Box<dyn ApprovalPrompt>,
    {
        self.run_with_approval_and_audit(
            command,
            args,
            cwd,
            approval_config,
            prompt_factory,
            |recorder| Arc::new(recorder.clone()),
        )
    }

    pub fn run_with_approval_and_audit<F, G>(
        &mut self,
        command: &str,
        args: &[String],
        cwd: &str,
        approval_config: ApprovalConfig,
        prompt_factory: F,
        audit_factory: G,
    ) -> Result<ExitStatus>
    where
        F: FnOnce(libc::pid_t) -> Box<dyn ApprovalPrompt>,
        G: FnOnce(&EventRecorder) -> Arc<dyn EventSink>,
    {
        self.run_with_approval_audit_and_lifecycle(
            command,
            args,
            cwd,
            approval_config,
            prompt_factory,
            audit_factory,
            |_| {},
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn run_with_approval_audit_and_lifecycle<F, G, H>(
        &mut self,
        command: &str,
        args: &[String],
        cwd: &str,
        approval_config: ApprovalConfig,
        prompt_factory: F,
        audit_factory: G,
        authorization_closed: H,
    ) -> Result<ExitStatus>
    where
        F: FnOnce(libc::pid_t) -> Box<dyn ApprovalPrompt>,
        G: FnOnce(&EventRecorder) -> Arc<dyn EventSink>,
        H: Fn(CancelReason),
    {
        RECEIVED_SIGNAL.store(0, Ordering::Relaxed);
        let policy = Arc::new(match &self.policy_path {
            Some(path) => PolicyEngine::from_file(path).context("failed to load policy")?,
            None => PolicyEngine::new(),
        });
        validate_resolver_setup(&policy, &self.resolver_executable)?;
        if policy.config().is_some_and(|config| {
            config.secrets.values().any(|spec| {
                spec.source == "env" && spec.scrub_from_child && spec.var.as_deref() == Some("PATH")
            })
        }) {
            return Err(anyhow!(
                "PATH cannot be scrubbed as a secret because the git wrapper requires it"
            ));
        }
        let vault = match policy.config() {
            Some(config) => Some(Arc::new(
                SecretVault::load(&config.secrets).context("failed to load secrets")?,
            )),
            None => None,
        };
        let events =
            EventWriter::new_with_vault(self.run_dir.clone(), self.run_id.clone(), vault.clone())
                .context("failed to create private event log")?;
        let mut enforcement = EnforcementManifest::default();
        if let Some(config) = policy.config() {
            enforcement.audit.scope =
                "events emitted by Legirons; loaded secret values of at least 8 bytes are redacted";
            enforcement.mcp_http_proxy = Some(EnforcementCapability {
                level: EnforcementLevel::Cooperative,
                mechanism: "loopback_http_proxy",
                scope: "MCP traffic routed through MA_MCP_URL",
            });
            if !config.secrets.is_empty() {
                enforcement.credential_broker = Some(EnforcementCapability {
                    level: EnforcementLevel::Enforced,
                    mechanism: "supervisor_env_scrub_inject",
                    scope: "configured environment variables marked for scrubbing; no filesystem or same-UID process isolation",
                });
            }
        }
        let redact = |value: &str| match &vault {
            Some(vault) => vault.redact(value),
            None => value.to_owned(),
        };
        let metadata = RunMetadata {
            run_id: self.run_id.clone(),
            command: redact(command),
            args: args.iter().map(|arg| redact(arg)).collect(),
            cwd: redact(cwd),
            start_ts: chrono::Utc::now().to_rfc3339(),
            enforcement,
        };
        events
            .write_metadata(&metadata)
            .context("failed to create run metadata")?;
        let run_state = Arc::new(Mutex::new(RunState::new(&metadata)));
        self.run_state = Some(Arc::clone(&run_state));
        let recorder = EventRecorder::new(events, run_state);

        install_signal_handlers().context("failed to install signal handlers")?;
        let original_path = std::env::var_os("PATH").unwrap_or_default();
        let real_git = wrappers::discover_real_binary("git")
            .ok_or_else(|| anyhow!("cannot locate an executable git on PATH"))?;
        let audit = audit_factory(&recorder);
        let mut approvals = ApprovalCoordinator::pending(approval_config, Arc::clone(&audit));
        let resolver = approvals.register_resolver();
        let mut console =
            OperatorServer::bind_at(self.console_addr, recorder.run_state(), resolver)
                .context("failed to bind operator console")?;
        if self.fail_console_start_for_test {
            console.fail_start_for_test();
        }
        let default_socket_path = self.run_dir.join("control.sock");
        let address: libc::sockaddr_un = unsafe { std::mem::zeroed() };
        let socket_dir =
            if default_socket_path.as_os_str().as_bytes().len() >= address.sun_path.len() {
                Some(SocketDirectory::create().context("failed to create short socket directory")?)
            } else {
                None
            };
        let socket_path = socket_dir
            .as_ref()
            .map_or(default_socket_path, |dir| dir.path.join("control.sock"));
        let token = uuid::Uuid::new_v4().to_string();
        let mut ipc = IpcServer::bind_with_approval(
            socket_path.clone(),
            token.clone(),
            Arc::clone(&audit),
            approvals.client(),
            real_git,
        )
        .context("failed to bind run control socket")?;
        ipc.set_policy(Arc::clone(&policy));
        let mut mcp = match &vault {
            Some(vault) => Some(
                McpProxyServer::start(McpProxyContext {
                    policy: Arc::clone(&policy),
                    vault: Arc::clone(vault),
                    events: Arc::clone(&audit),
                    approval: approvals.client(),
                    run_control: approvals.client().run_control(),
                    authorization: ipc.authorization_gate(),
                    resolver_executable: self.resolver_executable.clone(),
                })
                .context("failed to start MCP proxy")?,
            ),
            None => None,
        };
        let wrapper_dir = match wrappers::create_wrapper_dir(&self.run_dir) {
            Ok(path) => path,
            Err(error) => {
                let _ = ipc.shutdown();
                return Err(error).context("failed to create per-run wrappers");
            }
        };
        let mut wrapper_guard = WrapperGuard::new(wrapper_dir);
        let child_path = wrappers::wrapper_path(wrapper_guard.path(), &original_path)
            .context("failed to construct child PATH")?;

        let mut child_command = Command::new(command);
        child_command
            .args(args)
            .current_dir(cwd)
            .stdin(Stdio::inherit())
            .stdout(Stdio::inherit())
            .stderr(Stdio::inherit())
            .env("PATH", child_path);
        for (key, _) in std::env::vars_os() {
            if key.to_string_lossy().starts_with("LEGIRONS_") {
                child_command.env_remove(key);
            }
        }
        if let Some(vault) = &vault {
            child_command
                .env_remove("MA_MCP_URL")
                .env_remove("MA_MCP_TOKEN");
            vault.scrub_child_command(&mut child_command);
        }
        if let Some(proxy) = &mcp {
            child_command
                .env("MA_MCP_URL", proxy.url())
                .env("MA_MCP_TOKEN", proxy.token());
        }
        child_command
            .env("LEGIRONS_CONTROL_SOCKET", &socket_path)
            .env("LEGIRONS_RUN_TOKEN", &token);
        use std::os::unix::process::CommandExt;
        child_command.process_group(0);

        eprintln!("legirons: operator console: {}", console.operator_url());

        let mut child = match child_command.spawn() {
            Ok(child) => child,
            Err(error) => {
                let shutdown = ipc.shutdown();
                let wrapper_cleanup = wrapper_guard.cleanup();
                drop(child_command);
                drop(token);
                let _ = shutdown;
                let _ = wrapper_cleanup;
                return Err(error).with_context(|| format!("failed to spawn '{command}'"));
            }
        };
        drop(child_command);
        drop(token);

        let pid = child.id();
        let pgid = match libc::pid_t::try_from(pid).ok().filter(|value| *value > 0) {
            Some(pgid) => pgid,
            None => {
                let _ = child.kill();
                let _ = wait_child_bounded(&mut child, CLEANUP_GRACE);
                let _ = ipc.shutdown();
                let _ = wrapper_guard.cleanup();
                return Err(anyhow!(
                    "spawned child PID cannot be represented as a process group"
                ));
            }
        };
        self.process_group = Some(pgid);
        let mut prompt = prompt_factory(pgid);
        prompt.set_vault(vault.clone());
        approvals.start(prompt);
        if let Err(error) = audit.emit(Event::ProcessStart {
            pid,
            command: command.to_owned(),
            cwd: cwd.to_owned(),
        }) {
            console.close_mutations();
            ipc.close_authorization();
            let _ = approvals.shutdown(CancelReason::SupervisorShutdown);
            self.cleanup_failed_child(&mut child, &*audit);
            let _ = console.shutdown();
            let _ = ipc.shutdown();
            let _ = wrapper_guard.cleanup();
            return Err(error).context("failed to record process.start");
        }
        if let Err(error) = console.start() {
            authorization_closed(CancelReason::SupervisorShutdown);
            return self.finalize_started_failure(
                &mut child,
                pid,
                &*audit,
                &mut approvals,
                &mut ipc,
                &mut console,
                &mut mcp,
                &mut wrapper_guard,
                anyhow::Error::from(error).context("failed to start operator console"),
            );
        }
        let ipc_start = if self.fail_ipc_start_for_test {
            Err(std::io::Error::other("injected IPC start failure"))
        } else {
            ipc.start()
        };
        if let Err(error) = ipc_start {
            authorization_closed(CancelReason::SupervisorShutdown);
            return self.finalize_started_failure(
                &mut child,
                pid,
                &*audit,
                &mut approvals,
                &mut ipc,
                &mut console,
                &mut mcp,
                &mut wrapper_guard,
                anyhow::Error::from(error).context("failed to start run control socket"),
            );
        }

        let mut group_already_drained = false;
        let root_status = loop {
            if ipc.kill_requested() {
                console.close_mutations();
                ipc.close_authorization();
                authorization_closed(CancelReason::RunKilled);
                ipc.cancel_pending(CancelReason::RunKilled);
                let _ = ipc.shutdown();
                let _ = approvals.shutdown(CancelReason::RunKilled);
                group_already_drained = true;
                break self.terminate_child(&mut child, &*audit);
            }
            let signal = RECEIVED_SIGNAL.swap(0, Ordering::Relaxed);
            if signal != 0 {
                console.close_mutations();
                ipc.close_authorization();
                authorization_closed(CancelReason::SupervisorShutdown);
                ipc.cancel_pending(CancelReason::SupervisorShutdown);
                let _ = audit.emit(Event::ProcessSignal {
                    signal: signal_name(signal).to_owned(),
                });
                let _ = signal_group(pgid, signal);
                let _ = signal_group(pgid, libc::SIGCONT);
            }
            match child.try_wait() {
                Ok(Some(status)) => {
                    console.close_mutations();
                    ipc.close_authorization();
                    authorization_closed(CancelReason::RootExited);
                    ipc.cancel_pending(CancelReason::RootExited);
                    let _ = approvals.shutdown(CancelReason::RootExited);
                    break Ok(status);
                }
                Ok(None) => std::thread::sleep(Duration::from_millis(20)),
                Err(error) => {
                    console.close_mutations();
                    ipc.close_authorization();
                    authorization_closed(CancelReason::SupervisorShutdown);
                    let _ = approvals.shutdown(CancelReason::SupervisorShutdown);
                    self.cleanup_failed_child(&mut child, &*audit);
                    break Err(error);
                }
            }
        };

        let mut cleanup_error = None;
        let status = match root_status {
            Ok(status) => {
                if !group_already_drained {
                    capture_error(
                        &mut cleanup_error,
                        drain_process_group(pgid, &*audit),
                        "failed to clean original process group",
                    );
                }
                status
            }
            Err(error) => {
                cleanup_error = Some(
                    anyhow::Error::from(error)
                        .context("failed while waiting for supervised process"),
                );
                synthetic_failure_status()
            }
        };
        self.process_group = None;
        capture_error(
            &mut cleanup_error,
            ipc.shutdown(),
            "failed to shut down run control socket",
        );
        if let Some(dir) = &socket_dir {
            capture_error(
                &mut cleanup_error,
                dir.cleanup(),
                "failed to remove socket directory",
            );
        }
        if let Some(proxy) = mcp.as_mut() {
            capture_error(
                &mut cleanup_error,
                proxy.shutdown(),
                "failed to shut down MCP proxy",
            );
        }
        capture_error(
            &mut cleanup_error,
            wrapper_guard.cleanup(),
            "failed to remove per-run wrappers",
        );
        capture_error(
            &mut cleanup_error,
            audit.emit(Event::ProcessExit {
                pid,
                status: if status.code().is_some() {
                    "exited".to_owned()
                } else {
                    "signaled".to_owned()
                },
                exit_code: status.code(),
            }),
            "failed to record process.exit",
        );
        capture_error(
            &mut cleanup_error,
            console.shutdown(),
            "failed to shut down operator console",
        );

        if let Some(error) = cleanup_error {
            Err(error)
        } else {
            Ok(status)
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn finalize_started_failure(
        &mut self,
        child: &mut Child,
        pid: u32,
        audit: &dyn EventSink,
        approvals: &mut ApprovalCoordinator,
        ipc: &mut IpcServer,
        console: &mut OperatorServer,
        mcp: &mut Option<McpProxyServer>,
        wrapper_guard: &mut WrapperGuard,
        mut primary: anyhow::Error,
    ) -> Result<ExitStatus> {
        console.close_mutations();
        ipc.close_authorization();
        ipc.cancel_pending(CancelReason::SupervisorShutdown);
        if let Err(error) = approvals.shutdown(CancelReason::SupervisorShutdown) {
            primary = primary.context(format!("failed to shut down approvals: {error}"));
        }
        let status = match self.terminate_child(child, audit) {
            Ok(status) => status,
            Err(error) => {
                primary = primary.context(format!("failed to clean supervised process: {error}"));
                synthetic_failure_status()
            }
        };
        self.process_group = None;
        if let Err(error) = ipc.shutdown() {
            primary = primary.context(format!("failed to shut down run control socket: {error}"));
        }
        if let Some(proxy) = mcp.as_mut() {
            if let Err(error) = proxy.shutdown() {
                primary = primary.context(format!("failed to shut down MCP proxy: {error}"));
            }
        }
        if let Err(error) = wrapper_guard.cleanup() {
            primary = primary.context(format!("failed to remove per-run wrappers: {error}"));
        }
        if let Err(error) = console.shutdown() {
            primary = primary.context(format!("failed to shut down operator console: {error}"));
        }
        if let Err(error) = audit.emit(Event::ProcessExit {
            pid,
            status: if status.code().is_some() {
                "exited".to_owned()
            } else {
                "signaled".to_owned()
            },
            exit_code: status.code(),
        }) {
            primary = primary.context(format!("failed to record process.exit: {error}"));
        }
        Err(primary)
    }

    fn cleanup_failed_child(&mut self, child: &mut Child, events: &dyn EventSink) {
        if self.process_group.is_some() {
            let _ = self.terminate_child(child, events);
        }
    }

    fn terminate_child(
        &mut self,
        child: &mut Child,
        events: &dyn EventSink,
    ) -> std::io::Result<ExitStatus> {
        let pgid = self.process_group.ok_or_else(|| {
            std::io::Error::new(std::io::ErrorKind::NotFound, "process group is unavailable")
        })?;
        let mut first_error = None;
        capture_io_error(&mut first_error, signal_group(pgid, libc::SIGCONT));
        capture_io_error(&mut first_error, signal_group(pgid, libc::SIGTERM));
        let mut status = match wait_child_bounded(child, CLEANUP_GRACE) {
            Ok(status) => status,
            Err(error) => {
                first_error.get_or_insert(error);
                None
            }
        };
        capture_io_error(
            &mut first_error,
            events.emit(Event::SupervisorCleanup {
                process_group: pgid,
                signal: "SIGTERM".to_owned(),
                result: if status.is_some() {
                    "complete".to_owned()
                } else {
                    "escalated".to_owned()
                },
            }),
        );
        if status.is_none() {
            capture_io_error(&mut first_error, signal_group(pgid, libc::SIGKILL));
            match wait_child_bounded(child, CLEANUP_GRACE) {
                Ok(result) => status = result,
                Err(error) => {
                    first_error.get_or_insert(error);
                }
            }
            capture_io_error(
                &mut first_error,
                events.emit(Event::SupervisorCleanup {
                    process_group: pgid,
                    signal: "SIGKILL".to_owned(),
                    result: if status.is_some() {
                        "complete".to_owned()
                    } else {
                        "timed_out".to_owned()
                    },
                }),
            );
        }
        capture_io_error(&mut first_error, drain_process_group(pgid, events));
        self.process_group = None;
        if let Some(error) = first_error {
            Err(error)
        } else {
            status.ok_or_else(|| {
                std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    "root child did not exit after bounded termination",
                )
            })
        }
    }
}

fn validate_resolver_setup(policy: &PolicyEngine, executable: &Path) -> Result<()> {
    if !executable.as_os_str().is_empty() {
        return Ok(());
    }
    if let Some(config) = policy.config() {
        for (name, server) in &config.mcp.servers {
            let numeric_host = server
                .url
                .parse::<ureq::http::Uri>()
                .ok()
                .and_then(|uri| uri.host().map(str::to_owned))
                .is_some_and(|host| {
                    host.trim_matches(['[', ']'])
                        .parse::<std::net::IpAddr>()
                        .is_ok()
                });
            if !numeric_host {
                return Err(anyhow!(
                    "MCP server {name} requires a configured resolver executable"
                ));
            }
        }
    }
    Ok(())
}

fn drain_process_group(pgid: libc::pid_t, events: &dyn EventSink) -> std::io::Result<()> {
    if !process_group_exists(pgid)? {
        return Ok(());
    }

    let mut first_error = None;
    if let Err(error) = events.emit(Event::SupervisorDescendantDetected {
        process_group: pgid,
    }) {
        first_error = Some(error);
    }
    if let Err(error) = signal_group(pgid, libc::SIGTERM) {
        first_error.get_or_insert(error);
    }
    if let Err(error) = signal_group(pgid, libc::SIGCONT) {
        first_error.get_or_insert(error);
    }
    let remains_after_term = match wait_group_absent(pgid, CLEANUP_GRACE) {
        Ok(absent) => !absent,
        Err(error) => {
            first_error.get_or_insert(error);
            true
        }
    };
    if let Err(error) = events.emit(Event::SupervisorCleanup {
        process_group: pgid,
        signal: "SIGTERM".to_owned(),
        result: if remains_after_term {
            "escalated".to_owned()
        } else {
            "complete".to_owned()
        },
    }) {
        first_error.get_or_insert(error);
    }

    if remains_after_term {
        if let Err(error) = signal_group(pgid, libc::SIGKILL) {
            first_error.get_or_insert(error);
        }
        let remains_after_kill = match wait_group_absent(pgid, CLEANUP_GRACE) {
            Ok(absent) => !absent,
            Err(error) => {
                first_error.get_or_insert(error);
                true
            }
        };
        if let Err(error) = events.emit(Event::SupervisorCleanup {
            process_group: pgid,
            signal: "SIGKILL".to_owned(),
            result: if remains_after_kill {
                "timed_out".to_owned()
            } else {
                "complete".to_owned()
            },
        }) {
            first_error.get_or_insert(error);
        }
        if remains_after_kill && first_error.is_none() {
            first_error = Some(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "original process group remained after SIGKILL",
            ));
        }
    }

    first_error.map_or(Ok(()), Err)
}

fn process_group_exists(pgid: libc::pid_t) -> std::io::Result<bool> {
    if pgid <= 0 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "process group must be positive",
        ));
    }
    if unsafe { libc::kill(-pgid, 0) } == 0 {
        return Ok(true);
    }
    match std::io::Error::last_os_error().raw_os_error() {
        Some(libc::ESRCH) => Ok(false),
        Some(libc::EPERM) => Ok(true),
        _ => Err(std::io::Error::last_os_error()),
    }
}

fn signal_group(pgid: libc::pid_t, signal: libc::c_int) -> std::io::Result<()> {
    if pgid <= 0 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "process group must be positive",
        ));
    }
    if unsafe { libc::kill(-pgid, signal) } == 0 {
        return Ok(());
    }
    let error = std::io::Error::last_os_error();
    if error.raw_os_error() == Some(libc::ESRCH) {
        Ok(())
    } else {
        Err(error)
    }
}

fn wait_group_absent(pgid: libc::pid_t, timeout: Duration) -> std::io::Result<bool> {
    let deadline = Instant::now() + timeout;
    loop {
        if !process_group_exists(pgid)? {
            return Ok(true);
        }
        if Instant::now() >= deadline {
            return Ok(false);
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

fn wait_child_bounded(child: &mut Child, timeout: Duration) -> std::io::Result<Option<ExitStatus>> {
    let deadline = Instant::now() + timeout;
    loop {
        if let Some(status) = child.try_wait()? {
            return Ok(Some(status));
        }
        if Instant::now() >= deadline {
            return Ok(None);
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}
fn capture_io_error(slot: &mut Option<std::io::Error>, result: std::io::Result<()>) {
    if let Err(error) = result {
        if slot.is_none() {
            *slot = Some(error);
        }
    }
}

fn capture_error<T, E>(
    slot: &mut Option<anyhow::Error>,
    result: std::result::Result<T, E>,
    context: &'static str,
) where
    E: Into<anyhow::Error>,
{
    if let Err(error) = result {
        if slot.is_none() {
            *slot = Some(error.into().context(context));
        }
    }
}

fn synthetic_failure_status() -> ExitStatus {
    use std::os::unix::process::ExitStatusExt;
    ExitStatus::from_raw(1 << 8)
}

struct WrapperGuard {
    path: Option<PathBuf>,
}

impl WrapperGuard {
    fn new(path: PathBuf) -> Self {
        Self { path: Some(path) }
    }

    fn path(&self) -> &Path {
        self.path.as_deref().expect("wrapper guard is live")
    }

    fn cleanup(&mut self) -> std::io::Result<()> {
        if let Some(path) = self.path.as_deref() {
            wrappers::remove_wrapper_dir(path)?;
            self.path = None;
        }
        Ok(())
    }
}

impl Drop for WrapperGuard {
    fn drop(&mut self) {
        if let Some(path) = self.path.as_deref() {
            let _ = wrappers::remove_wrapper_dir(path);
        }
    }
}

fn signal_name(signal: i32) -> &'static str {
    match signal {
        libc::SIGINT => "SIGINT",
        libc::SIGTERM => "SIGTERM",
        _ => "UNKNOWN",
    }
}

fn install_signal_handlers() -> Result<()> {
    unsafe {
        let mut action: libc::sigaction = std::mem::zeroed();
        action.sa_sigaction = signal_handler as *const () as usize;
        action.sa_flags = libc::SA_RESTART;
        libc::sigemptyset(&mut action.sa_mask);
        if libc::sigaction(libc::SIGINT, &action, std::ptr::null_mut()) != 0
            || libc::sigaction(libc::SIGTERM, &action, std::ptr::null_mut()) != 0
        {
            return Err(std::io::Error::last_os_error().into());
        }
    }
    Ok(())
}

#[cfg(test)]
mod resolver_setup_tests {
    use super::*;

    fn policy_file(url: &str) -> (tempfile::TempDir, PathBuf) {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("policy.toml");
        std::fs::write(
            &path,
            format!(
                "version = 1\n[mcp.servers.test]\nurl = \"{url}\"\ndefault_decision = \"deny\"\n"
            ),
        )
        .unwrap();
        (dir, path)
    }

    #[test]
    fn hostname_policy_without_resolver_fails_before_starting_child() {
        let (dir, policy) = policy_file("https://example.org/mcp");
        let mut supervisor = Supervisor::new("test".into(), dir.path().join("run"));
        supervisor.set_policy_path(Some(policy));
        let error = supervisor.run("/bin/true", &[], "/").unwrap_err();
        assert!(error
            .to_string()
            .contains("requires a configured resolver executable"));
        assert!(!dir.path().join("run").exists());
    }

    #[test]
    fn numeric_upstreams_do_not_require_a_resolver() {
        for url in ["http://127.0.0.1:8000/mcp", "https://[::1]/mcp"] {
            let (_dir, path) = policy_file(url);
            let policy = PolicyEngine::from_file(path).unwrap();
            assert!(validate_resolver_setup(&policy, Path::new("")).is_ok());
        }
    }
}
