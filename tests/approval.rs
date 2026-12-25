#![cfg(unix)]

use legiron::approval::{
    ApprovalConfig, ApprovalCoordinator, ApprovalPrompt, ApprovalRequest, ApprovalState,
    CancelReason, OperatorDecision,
};
use legiron::events::{Event, EventSink, EventWriter};
use legiron::ipc::{connect_and_request, IpcServer};
use legiron::policy::{Action, Decision, PolicyEngine};
use serde_json::Value;
use std::collections::HashSet;
use std::fs::{self, File};
use std::io::{Read, Write};
use std::os::fd::{FromRawFd, RawFd};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, Sender};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};
use tempfile::TempDir;

fn legiron_binary() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_legiron"))
}

fn action(operation: &str, suffix: &str) -> Action {
    Action {
        tool: "git".to_owned(),
        operation: operation.to_owned(),
        argv: vec!["git".to_owned(), operation.to_owned(), suffix.to_owned()],
        cwd: PathBuf::from("/tmp"),
    }
}

struct ChannelPrompt {
    active: Sender<ApprovalRequest>,
    decisions: Receiver<OperatorDecision>,
    endings: Sender<bool>,
}

impl ApprovalPrompt for ChannelPrompt {
    fn begin(&mut self, request: &ApprovalRequest) -> std::io::Result<bool> {
        self.active.send(request.clone()).unwrap();
        Ok(true)
    }

    fn read_decision(&mut self, wait: Duration) -> std::io::Result<Option<OperatorDecision>> {
        match self.decisions.recv_timeout(wait) {
            Ok(decision) => Ok(Some(decision)),
            Err(RecvTimeoutError::Timeout) => Ok(None),
            Err(RecvTimeoutError::Disconnected) => Err(std::io::Error::new(
                std::io::ErrorKind::BrokenPipe,
                "decision channel closed",
            )),
        }
    }

    fn end(&mut self, resume_child: bool) -> std::io::Result<()> {
        self.endings.send(resume_child).unwrap();
        Ok(())
    }
}

struct PromptControl {
    active: Receiver<ApprovalRequest>,
    decisions: Sender<OperatorDecision>,
    endings: Receiver<bool>,
}

fn channel_prompt() -> (Box<dyn ApprovalPrompt>, PromptControl) {
    let (active_tx, active_rx) = mpsc::channel();
    let (decision_tx, decision_rx) = mpsc::channel();
    let (ending_tx, ending_rx) = mpsc::channel();
    (
        Box::new(ChannelPrompt {
            active: active_tx,
            decisions: decision_rx,
            endings: ending_tx,
        }),
        PromptControl {
            active: active_rx,
            decisions: decision_tx,
            endings: ending_rx,
        },
    )
}
struct StoppingPrompt {
    pgid: libc::pid_t,
    active: Sender<ApprovalRequest>,
    decisions: Receiver<OperatorDecision>,
}

impl ApprovalPrompt for StoppingPrompt {
    fn begin(&mut self, request: &ApprovalRequest) -> std::io::Result<bool> {
        if unsafe { libc::kill(-self.pgid, libc::SIGSTOP) } != 0 {
            return Err(std::io::Error::last_os_error());
        }
        self.active.send(request.clone()).unwrap();
        Ok(true)
    }

    fn read_decision(&mut self, wait: Duration) -> std::io::Result<Option<OperatorDecision>> {
        match self.decisions.recv_timeout(wait) {
            Ok(decision) => Ok(Some(decision)),
            Err(RecvTimeoutError::Timeout) => Ok(None),
            Err(RecvTimeoutError::Disconnected) => Err(std::io::Error::new(
                std::io::ErrorKind::BrokenPipe,
                "injected terminal read failure",
            )),
        }
    }

    fn end(&mut self, resume_child: bool) -> std::io::Result<()> {
        if resume_child && unsafe { libc::kill(-self.pgid, libc::SIGCONT) } != 0 {
            return Err(std::io::Error::last_os_error());
        }
        Ok(())
    }
}

#[derive(Clone)]
struct RecordingSink {
    writer: Arc<dyn EventSink>,
    fail_type: Arc<Mutex<Option<String>>>,
}

impl RecordingSink {
    fn new(writer: impl EventSink + 'static) -> Self {
        Self {
            writer: Arc::new(writer),
            fail_type: Arc::new(Mutex::new(None)),
        }
    }
    fn fail_on(&self, event_type: &str) {
        *self
            .fail_type
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(event_type.to_owned());
    }
}

impl EventSink for RecordingSink {
    fn emit(&self, event: Event) -> std::io::Result<()> {
        let value = serde_json::to_value(&event).unwrap();
        if self
            .fail_type
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .as_deref()
            == value["type"].as_str()
        {
            return Err(std::io::Error::other("injected audit failure"));
        }
        self.writer.emit(event)
    }
}
struct BlockingSink {
    writer: Arc<dyn EventSink>,
    block_type: &'static str,
    blocked: AtomicBool,
    reached: Sender<()>,
    release: Mutex<Receiver<()>>,
}

impl EventSink for BlockingSink {
    fn emit(&self, event: Event) -> std::io::Result<()> {
        let value = serde_json::to_value(&event).unwrap();
        self.writer.emit(event)?;
        if value["type"] == self.block_type && !self.blocked.swap(true, Ordering::AcqRel) {
            self.reached.send(()).unwrap();
            self.release
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .recv()
                .unwrap();
        }
        Ok(())
    }
}

fn blocking_sink(
    writer: EventWriter,
    block_type: &'static str,
) -> (Arc<dyn EventSink>, Receiver<()>, Sender<()>) {
    let (reached_tx, reached_rx) = mpsc::channel();
    let (release_tx, release_rx) = mpsc::channel();
    (
        Arc::new(BlockingSink {
            writer: Arc::new(writer),
            block_type,
            blocked: AtomicBool::new(false),
            reached: reached_tx,
            release: Mutex::new(release_rx),
        }),
        reached_rx,
        release_tx,
    )
}

struct LateApprovePrompt;

impl ApprovalPrompt for LateApprovePrompt {
    fn begin(&mut self, _request: &ApprovalRequest) -> std::io::Result<bool> {
        Ok(true)
    }

    fn read_decision(&mut self, wait: Duration) -> std::io::Result<Option<OperatorDecision>> {
        thread::sleep(wait + Duration::from_millis(20));
        Ok(Some(OperatorDecision::ApproveOnce))
    }

    fn end(&mut self, _resume_child: bool) -> std::io::Result<()> {
        Ok(())
    }
}

fn read_events(run: &Path) -> Vec<Value> {
    fs::read_to_string(run.join("events.jsonl"))
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect()
}

fn setup_server(
    timeout: Duration,
    prompt: Box<dyn ApprovalPrompt>,
    sink: Arc<dyn EventSink>,
    socket: PathBuf,
    real_git: PathBuf,
) -> (ApprovalCoordinator, IpcServer) {
    let coordinator =
        ApprovalCoordinator::new(ApprovalConfig { timeout }, Arc::clone(&sink), prompt);
    let mut server = IpcServer::bind_with_approval(
        socket,
        "token".to_owned(),
        sink,
        coordinator.client(),
        real_git,
    )
    .unwrap();
    server.start().unwrap();
    (coordinator, server)
}

#[test]
fn push_requires_approval_without_broadening_git_parsing() {
    let policy = PolicyEngine::new();
    for argv in [
        vec!["git", "push"],
        vec!["git", "--no-pager", "push"],
        vec!["git", "--no-advice", "push"],
        vec!["git", "--no-lazy-fetch", "push"],
        vec!["git", "-P", "push"],
        vec!["git", "-C", "repo", "push"],
        vec!["git", "-c", "color.ui=false", "push"],
    ] {
        let strings: Vec<_> = argv.into_iter().map(str::to_owned).collect();
        let operation = legiron::policy::git_operation(&strings);
        let decision = policy.evaluate(&Action {
            tool: "git".to_owned(),
            operation,
            argv: strings,
            cwd: PathBuf::from("/tmp"),
        });
        assert!(
            matches!(decision, Decision::RequireApproval { ref rule_id, .. } if rule_id == "git.push")
        );
    }
    assert_eq!(
        policy.evaluate(&action("status", "--short")),
        Decision::Allow
    );
    assert_eq!(
        policy.evaluate(&action("commit", "-m")),
        Decision::AllowAndLog
    );
}

#[test]
fn approval_state_is_unique_exactly_once_and_not_reusable() {
    let temp = TempDir::new().unwrap();
    let writer = EventWriter::new(temp.path().to_path_buf(), "state-run".to_owned()).unwrap();
    let sink: Arc<dyn EventSink> = Arc::new(writer);
    let (prompt, control) = channel_prompt();
    let mut coordinator = ApprovalCoordinator::new(
        ApprovalConfig {
            timeout: Duration::from_secs(2),
        },
        sink,
        prompt,
    );
    let client = coordinator.client();
    let first = client
        .submit(
            action("push", "one"),
            PathBuf::from("/bin/true"),
            "git.push".to_owned(),
            "approval".to_owned(),
        )
        .unwrap();
    let active = control.active.recv_timeout(Duration::from_secs(1)).unwrap();
    assert!(active.approval_id().starts_with("approval_"));
    assert_eq!(active.action().argv, first.request().action().argv);
    assert!(client.cancel(&first, CancelReason::WrapperDisconnected));
    assert!(!client.cancel(&first, CancelReason::SupervisorShutdown));
    assert_eq!(
        first.state(),
        ApprovalState::Cancelled(CancelReason::WrapperDisconnected)
    );
    assert!(control
        .endings
        .recv_timeout(Duration::from_secs(1))
        .unwrap());

    let second = client
        .submit(
            action("push", "two"),
            PathBuf::from("/bin/true"),
            "git.push".to_owned(),
            "approval".to_owned(),
        )
        .unwrap();
    assert_ne!(
        first.request().approval_id(),
        second.request().approval_id()
    );
    control.active.recv_timeout(Duration::from_secs(1)).unwrap();
    control.decisions.send(OperatorDecision::Deny).unwrap();
    assert!(matches!(
        second.wait_timeout(Duration::from_secs(1)),
        ApprovalState::Denied { .. }
    ));
    coordinator
        .shutdown(CancelReason::SupervisorShutdown)
        .unwrap();
}
#[test]
fn terminal_read_failure_cancels_and_requests_supervisor_kill() {
    let temp = TempDir::new().unwrap();
    let writer =
        EventWriter::new(temp.path().to_path_buf(), "terminal-failure".to_owned()).unwrap();
    let sink: Arc<dyn EventSink> = Arc::new(writer);
    let (prompt, control) = channel_prompt();
    let mut coordinator = ApprovalCoordinator::new(
        ApprovalConfig {
            timeout: Duration::from_secs(2),
        },
        sink,
        prompt,
    );
    let client = coordinator.client();
    let handle = client
        .submit(
            action("push", "terminal-error"),
            PathBuf::from("/bin/true"),
            "git.push".to_owned(),
            "approval".to_owned(),
        )
        .unwrap();
    control.active.recv_timeout(Duration::from_secs(1)).unwrap();
    drop(control.decisions);
    assert_eq!(
        handle.wait_timeout(Duration::from_secs(1)),
        ApprovalState::Cancelled(CancelReason::TerminalFailure)
    );
    assert!(!control
        .endings
        .recv_timeout(Duration::from_secs(1))
        .unwrap());
    let deadline = Instant::now() + Duration::from_secs(1);
    while !client.kill_requested() {
        assert!(
            Instant::now() < deadline,
            "terminal failure did not request supervisor kill"
        );
        thread::sleep(Duration::from_millis(10));
    }
    coordinator
        .shutdown(CancelReason::SupervisorShutdown)
        .unwrap();
}

#[test]
fn root_exit_cancels_pending_once_and_queued_timeout_is_bounded_from_request() {
    let temp = TempDir::new().unwrap();
    let writer = EventWriter::new(temp.path().to_path_buf(), "root-cancel-run".to_owned()).unwrap();
    let sink: Arc<dyn EventSink> = Arc::new(writer);
    let (prompt, control) = channel_prompt();
    let mut coordinator = ApprovalCoordinator::new(
        ApprovalConfig {
            timeout: Duration::from_secs(2),
        },
        sink,
        prompt,
    );
    let client = coordinator.client();
    let pending = client
        .submit(
            action("push", "root"),
            PathBuf::from("/bin/true"),
            "git.push".to_owned(),
            "approval".to_owned(),
        )
        .unwrap();
    control.active.recv_timeout(Duration::from_secs(1)).unwrap();
    client.cancel_all(CancelReason::RootExited);
    assert_eq!(
        pending.wait_timeout(Duration::from_secs(1)),
        ApprovalState::Cancelled(CancelReason::RootExited)
    );
    assert!(!control
        .endings
        .recv_timeout(Duration::from_secs(1))
        .unwrap());
    assert!(!client.cancel(&pending, CancelReason::SupervisorShutdown));
    coordinator
        .shutdown(CancelReason::SupervisorShutdown)
        .unwrap();
    let events = read_events(temp.path());
    assert_eq!(
        events
            .iter()
            .filter(|event| event["type"] == "approval.cancelled")
            .count(),
        1
    );
    assert_eq!(
        events
            .iter()
            .find(|event| event["type"] == "approval.cancelled")
            .unwrap()["reason"],
        "root child exited"
    );

    let queued_run = temp.path().join("queued");
    fs::create_dir(&queued_run).unwrap();
    let writer = EventWriter::new(queued_run, "queued-timeout".to_owned()).unwrap();
    let sink: Arc<dyn EventSink> = Arc::new(writer);
    let (prompt, control) = channel_prompt();
    let timeout = Duration::from_millis(1500);
    let mut coordinator = ApprovalCoordinator::new(ApprovalConfig { timeout }, sink, prompt);
    let client = coordinator.client();
    let first = client
        .submit(
            action("push", "first"),
            PathBuf::from("/bin/true"),
            "git.push".to_owned(),
            "approval".to_owned(),
        )
        .unwrap();
    control.active.recv_timeout(Duration::from_secs(2)).unwrap();
    let second_started = Instant::now();
    let second = client
        .submit(
            action("push", "second"),
            PathBuf::from("/bin/true"),
            "git.push".to_owned(),
            "approval".to_owned(),
        )
        .unwrap();
    assert_eq!(
        first.wait_timeout(Duration::from_secs(5)),
        ApprovalState::Expired
    );
    let first_expired_at = Instant::now();
    assert_eq!(
        second.wait_timeout(Duration::from_secs(5)),
        ApprovalState::Expired
    );
    let second_expired_at = Instant::now();
    assert!(
        second_expired_at.saturating_duration_since(first_expired_at) < timeout / 2,
        "queueing extended the request beyond its own bounded deadline"
    );
    assert!(
        second_started.elapsed() < timeout + Duration::from_secs(1),
        "queueing extended the request beyond its own bounded deadline"
    );
    coordinator
        .shutdown(CancelReason::SupervisorShutdown)
        .unwrap();
}
#[test]
fn supervisor_root_exit_cancels_pending_approval_before_cleanup() {
    let temp = TempDir::new().unwrap();
    let run = temp.path().join("supervisor-root-exit");
    fs::create_dir(&run).unwrap();
    let (prompt, control) = channel_prompt();
    let cwd = temp.path().to_string_lossy().into_owned();
    let exit_flag = temp.path().join("allow-exit");
    let exit_flag_arg = exit_flag.to_string_lossy().into_owned();
    let run_for_thread = run.clone();
    let supervisor = thread::spawn(move || {
        let mut supervisor =
            legiron::supervisor::Supervisor::new("root-exit-run".to_owned(), run_for_thread);
        supervisor.run_with_approval(
            "sh",
            &[
                "-c".to_owned(),
                concat!(
                    "python3 -c 'import json,os,socket; ",
                    "s=socket.socket(socket.AF_UNIX); ",
                    "s.connect(os.environ[\"LEGIRON_CONTROL_SOCKET\"]); ",
                    "r={\"tool\":\"git\",\"argv\":[\"git\",\"push\"],\"cwd\":\"/tmp\",",
                    "\"token\":os.environ[\"LEGIRON_RUN_TOKEN\"]}; ",
                    "s.sendall((json.dumps(r)+\"\\n\").encode()); s.recv(4096)' ",
                    "& while [ ! -e \"$1\" ]; do sleep 0.02; done"
                )
                .to_owned(),
                "sh".to_owned(),
                exit_flag_arg,
            ],
            &cwd,
            ApprovalConfig {
                timeout: Duration::from_secs(5),
            },
            move |_| prompt,
        )
    });
    control
        .active
        .recv_timeout(Duration::from_secs(5))
        .expect("approval did not become pending before root exit");
    fs::write(&exit_flag, b"go").unwrap();
    let status = supervisor.join().unwrap().unwrap();
    assert!(status.success());
    let events = read_events(&run);
    let cancelled = events
        .iter()
        .position(|event| event["type"] == "approval.cancelled")
        .expect("root exit did not cancel approval");
    let exited = events
        .iter()
        .position(|event| event["type"] == "process.exit")
        .unwrap();
    assert!(cancelled < exited);
    assert_eq!(events[cancelled]["reason"], "root child exited");
    assert!(events.iter().all(|event| event["type"] != "tool.allow"));
}
#[test]
fn root_exit_closes_authorization_gate_before_approved_handler_can_allow() {
    let temp = TempDir::new().unwrap();
    let run = temp.path().join("root-gate");
    fs::create_dir(&run).unwrap();
    let (prompt, control) = channel_prompt();
    let (approved_tx, approved_rx) = mpsc::channel();
    let (release_tx, release_rx) = mpsc::channel();
    let (closed_tx, closed_rx) = mpsc::channel();
    let cwd = temp.path().to_string_lossy().into_owned();
    let exit_flag = temp.path().join("allow-exit");
    let exit_flag_arg = exit_flag.to_string_lossy().into_owned();
    let run_for_thread = run.clone();
    let supervisor = thread::spawn(move || {
        let mut supervisor =
            legiron::supervisor::Supervisor::new("root-gate-run".to_owned(), run_for_thread);
        supervisor.run_with_approval_audit_and_lifecycle(
            "sh",
            &[
                "-c".to_owned(),
                concat!(
                    "python3 -c 'import json,os,socket; ",
                    "s=socket.socket(socket.AF_UNIX); ",
                    "s.connect(os.environ[\"LEGIRON_CONTROL_SOCKET\"]); ",
                    "r={\"tool\":\"git\",\"argv\":[\"git\",\"push\"],\"cwd\":\"/tmp\",",
                    "\"token\":os.environ[\"LEGIRON_RUN_TOKEN\"]}; ",
                    "s.sendall((json.dumps(r)+\"\\n\").encode()); s.recv(4096)' ",
                    "& while [ ! -e \"$1\" ]; do sleep 0.02; done"
                )
                .to_owned(),
                "sh".to_owned(),
                exit_flag_arg,
            ],
            &cwd,
            ApprovalConfig {
                timeout: Duration::from_secs(5),
            },
            move |_| prompt,
            move |events| {
                Arc::new(BlockingSink {
                    writer: Arc::new(events.clone()),
                    block_type: "approval.approved",
                    blocked: AtomicBool::new(false),
                    reached: approved_tx,
                    release: Mutex::new(release_rx),
                })
            },
            move |reason| {
                if reason == CancelReason::RootExited {
                    let _ = closed_tx.send(());
                }
            },
        )
    });
    control.active.recv_timeout(Duration::from_secs(5)).unwrap();
    control
        .decisions
        .send(OperatorDecision::ApproveOnce)
        .unwrap();
    approved_rx
        .recv_timeout(Duration::from_secs(5))
        .expect("approval.approved barrier was not reached");
    fs::write(&exit_flag, b"go").unwrap();
    closed_rx
        .recv_timeout(Duration::from_secs(5))
        .expect("root exit did not close authorization gate");
    release_tx.send(()).unwrap();
    let status = supervisor.join().unwrap().unwrap();
    assert!(status.success());
    let events = read_events(&run);
    assert!(events
        .iter()
        .any(|event| event["type"] == "approval.approved"));
    assert!(events.iter().all(|event| event["type"] != "tool.allow"));
}

#[test]
fn concurrent_requests_are_fifo_and_cannot_cross_authorize() {
    let temp = TempDir::new().unwrap();
    let run = temp.path().join("run");
    fs::create_dir(&run).unwrap();
    let socket = run.join("control.sock");
    let writer = EventWriter::new(run.clone(), "concurrent-run".to_owned()).unwrap();
    let sink: Arc<dyn EventSink> = Arc::new(writer);
    let (prompt, control) = channel_prompt();
    let (mut coordinator, mut server) = setup_server(
        Duration::from_secs(2),
        prompt,
        sink,
        socket.clone(),
        fs::canonicalize("/bin/true").unwrap(),
    );

    let spawn_request = |suffix: &'static str| {
        let socket = socket.clone();
        thread::spawn(move || {
            connect_and_request(
                &socket,
                "token",
                "git",
                &["git".to_owned(), "push".to_owned(), suffix.to_owned()],
                Path::new("/tmp"),
            )
            .unwrap()
        })
    };
    let left = spawn_request("left");
    thread::sleep(Duration::from_millis(20));
    let right = spawn_request("right");
    let first = control.active.recv_timeout(Duration::from_secs(1)).unwrap();
    assert_eq!(first.action().argv[2], "left");
    assert!(
        control
            .active
            .recv_timeout(Duration::from_millis(100))
            .is_err(),
        "second prompt became active before first resolved"
    );
    control
        .decisions
        .send(OperatorDecision::ApproveOnce)
        .unwrap();
    let second = control.active.recv_timeout(Duration::from_secs(1)).unwrap();
    assert_eq!(second.action().argv[2], "right");
    assert_ne!(first.approval_id(), second.approval_id());
    control.decisions.send(OperatorDecision::Deny).unwrap();
    let left = left.join().unwrap();
    let right = right.join().unwrap();
    assert_eq!(left.decision, "allow");
    assert_eq!(left.authorization.unwrap().argv[2], "left");
    assert_eq!(right.decision, "deny");
    server.shutdown().unwrap();
    coordinator
        .shutdown(CancelReason::SupervisorShutdown)
        .unwrap();
}
#[test]
fn approved_capability_is_not_reused_for_an_identical_second_request() {
    let temp = TempDir::new().unwrap();
    let run = temp.path().join("single-use");
    fs::create_dir(&run).unwrap();
    let socket = run.join("control.sock");
    let writer = EventWriter::new(run, "single-use-run".to_owned()).unwrap();
    let sink: Arc<dyn EventSink> = Arc::new(writer);
    let (prompt, control) = channel_prompt();
    let (mut coordinator, mut server) = setup_server(
        Duration::from_secs(2),
        prompt,
        sink,
        socket.clone(),
        fs::canonicalize("/bin/true").unwrap(),
    );
    let request = |socket: PathBuf| {
        thread::spawn(move || {
            connect_and_request(
                &socket,
                "token",
                "git",
                &["git".to_owned(), "push".to_owned(), "same".to_owned()],
                Path::new("/tmp"),
            )
            .unwrap()
        })
    };
    let first_response = request(socket.clone());
    let first = control.active.recv_timeout(Duration::from_secs(1)).unwrap();
    control
        .decisions
        .send(OperatorDecision::ApproveOnce)
        .unwrap();
    assert_eq!(first_response.join().unwrap().decision, "allow");

    let second_response = request(socket.clone());
    let second = control.active.recv_timeout(Duration::from_secs(1)).unwrap();
    assert_ne!(first.approval_id(), second.approval_id());
    control.decisions.send(OperatorDecision::Deny).unwrap();
    assert_eq!(second_response.join().unwrap().decision, "deny");
    server.shutdown().unwrap();
    coordinator
        .shutdown(CancelReason::SupervisorShutdown)
        .unwrap();
}

#[test]
fn kill_cancels_queued_request_without_activating_next_prompt() {
    let temp = TempDir::new().unwrap();
    let run = temp.path().join("kill-queue");
    fs::create_dir(&run).unwrap();
    let socket = run.join("control.sock");
    let writer = EventWriter::new(run.clone(), "kill-queue-run".to_owned()).unwrap();
    let sink: Arc<dyn EventSink> = Arc::new(writer);
    let (prompt, control) = channel_prompt();
    let (mut coordinator, mut server) = setup_server(
        Duration::from_secs(2),
        prompt,
        sink,
        socket.clone(),
        fs::canonicalize("/bin/true").unwrap(),
    );
    let spawn = |suffix: &'static str| {
        let socket = socket.clone();
        thread::spawn(move || {
            connect_and_request(
                &socket,
                "token",
                "git",
                &["git".to_owned(), "push".to_owned(), suffix.to_owned()],
                Path::new("/tmp"),
            )
            .unwrap()
        })
    };
    let first = spawn("first");
    control.active.recv_timeout(Duration::from_secs(2)).unwrap();
    let second = spawn("second");
    let wait_deadline = Instant::now() + Duration::from_secs(2);
    loop {
        let required = read_events(&run)
            .into_iter()
            .filter(|event| event["type"] == "approval.required")
            .count();
        if required >= 2 {
            break;
        }
        assert!(
            Instant::now() < wait_deadline,
            "second approval was not queued before kill"
        );
        thread::sleep(Duration::from_millis(10));
    }
    control.decisions.send(OperatorDecision::KillRun).unwrap();
    assert_eq!(first.join().unwrap().decision, "deny");
    assert_eq!(second.join().unwrap().decision, "deny");
    assert!(
        control
            .active
            .recv_timeout(Duration::from_millis(150))
            .is_err(),
        "queued request became an active prompt after Kill"
    );
    assert!(server.kill_requested());
    server.shutdown().unwrap();
    coordinator
        .shutdown(CancelReason::SupervisorShutdown)
        .unwrap();
    let events = read_events(&run);
    assert_eq!(
        events
            .iter()
            .filter(|event| event["type"] == "approval.cancelled")
            .count(),
        1
    );
    assert_eq!(
        events
            .iter()
            .filter(|event| event["type"] == "approval.killed")
            .count(),
        1
    );
    assert_eq!(
        events
            .iter()
            .find(|event| event["type"] == "approval.killed")
            .unwrap()["source"],
        "terminal"
    );
    assert!(events.iter().all(|event| event["type"] != "tool.allow"));
}

#[test]
fn approval_returned_after_deadline_expires_without_tool_allow() {
    let temp = TempDir::new().unwrap();
    let run = temp.path().join("late");
    fs::create_dir(&run).unwrap();
    let socket = run.join("control.sock");
    let writer = EventWriter::new(run.clone(), "late-run".to_owned()).unwrap();
    let sink: Arc<dyn EventSink> = Arc::new(writer);
    let (mut coordinator, mut server) = setup_server(
        Duration::from_millis(40),
        Box::new(LateApprovePrompt),
        sink,
        socket.clone(),
        fs::canonicalize("/bin/true").unwrap(),
    );
    let response = connect_and_request(
        &socket,
        "token",
        "git",
        &["git".to_owned(), "push".to_owned()],
        Path::new("/tmp"),
    )
    .unwrap();
    assert_eq!(response.decision, "deny");
    assert!(response.authorization.is_none());
    server.shutdown().unwrap();
    coordinator
        .shutdown(CancelReason::SupervisorShutdown)
        .unwrap();
    let events = read_events(&run);
    assert!(events
        .iter()
        .any(|event| event["type"] == "approval.expired"));
    assert!(events.iter().all(|event| event["type"] != "tool.allow"));
}

#[test]
fn timeout_and_no_tty_fail_closed_with_causal_events() {
    let temp = TempDir::new().unwrap();
    let run = temp.path().join("timeout");
    fs::create_dir(&run).unwrap();
    let socket = run.join("control.sock");
    let writer = EventWriter::new(run.clone(), "timeout-run".to_owned()).unwrap();
    let sink: Arc<dyn EventSink> = Arc::new(writer);
    let (prompt, _control) = channel_prompt();
    let (mut coordinator, mut server) = setup_server(
        Duration::from_millis(500),
        prompt,
        sink,
        socket.clone(),
        fs::canonicalize("/bin/true").unwrap(),
    );
    let response = connect_and_request(
        &socket,
        "token",
        "git",
        &["git".to_owned(), "push".to_owned()],
        Path::new("/tmp"),
    )
    .unwrap();
    assert_eq!(response.decision, "deny");
    assert_eq!(response.rule_id.as_deref(), Some("git.push"));
    server.shutdown().unwrap();
    coordinator
        .shutdown(CancelReason::SupervisorShutdown)
        .unwrap();
    let types: Vec<_> = read_events(&run)
        .into_iter()
        .map(|event| event["type"].as_str().unwrap().to_owned())
        .collect();
    assert_eq!(
        types,
        [
            "tool.request",
            "approval.required",
            "approval.activated",
            "approval.expired",
            "tool.deny"
        ]
    );

    let no_tty_run = temp.path().join("no-tty");
    fs::create_dir(&no_tty_run).unwrap();
    let no_tty_socket = no_tty_run.join("control.sock");
    let mut no_tty = IpcServer::bind(
        no_tty_socket.clone(),
        "token".to_owned(),
        EventWriter::new(no_tty_run.clone(), "no-tty".to_owned()).unwrap(),
        fs::canonicalize("/bin/true").unwrap(),
    )
    .unwrap();
    no_tty.start().unwrap();
    let response = connect_and_request(
        &no_tty_socket,
        "token",
        "git",
        &["git".to_owned(), "push".to_owned()],
        Path::new("/tmp"),
    )
    .unwrap();
    assert_eq!(response.rule_id.as_deref(), Some("git.push"));
    assert!(response.reason.unwrap().contains("no operator terminal"));
    no_tty.shutdown().unwrap();
}

#[test]
fn wrapper_disconnect_and_shutdown_cancel_pending_requests() {
    for shutdown in [false, true] {
        let temp = TempDir::new().unwrap();
        let run = temp.path().join("run");
        fs::create_dir(&run).unwrap();
        let socket = run.join("control.sock");
        let writer = EventWriter::new(run.clone(), "cancel-run".to_owned()).unwrap();
        let sink: Arc<dyn EventSink> = Arc::new(writer);
        let (prompt, control) = channel_prompt();
        let (mut coordinator, mut server) = setup_server(
            Duration::from_secs(2),
            prompt,
            sink,
            socket.clone(),
            fs::canonicalize("/bin/true").unwrap(),
        );
        let mut stream = UnixStream::connect(&socket).unwrap();
        let request =
            serde_json::json!({"tool":"git","argv":["git","push"],"cwd":"/tmp","token":"token"});
        writeln!(stream, "{}", request).unwrap();
        control.active.recv_timeout(Duration::from_secs(1)).unwrap();
        if shutdown {
            server.shutdown().unwrap();
        } else {
            drop(stream);
        }
        let deadline = Instant::now() + Duration::from_secs(2);
        loop {
            if read_events(&run)
                .iter()
                .any(|event| event["type"] == "approval.cancelled")
            {
                break;
            }
            assert!(Instant::now() < deadline, "approval was not cancelled");
            thread::sleep(Duration::from_millis(20));
        }
        if !shutdown {
            server.shutdown().unwrap();
        }
        coordinator
            .shutdown(CancelReason::SupervisorShutdown)
            .unwrap();
        assert!(read_events(&run)
            .iter()
            .all(|event| event["type"] != "tool.allow"));
    }
}
#[test]
fn explicit_shutdown_gate_blocks_approved_to_allow_race() {
    let temp = TempDir::new().unwrap();
    let run = temp.path().join("shutdown-gate");
    fs::create_dir(&run).unwrap();
    let socket = run.join("control.sock");
    let writer = EventWriter::new(run.clone(), "shutdown-gate-run".to_owned()).unwrap();
    let (sink, approved, release) = blocking_sink(writer, "approval.approved");
    let (prompt, control) = channel_prompt();
    let (mut coordinator, mut server) = setup_server(
        Duration::from_secs(2),
        prompt,
        sink,
        socket.clone(),
        fs::canonicalize("/bin/true").unwrap(),
    );
    let request = thread::spawn(move || {
        connect_and_request(
            &socket,
            "token",
            "git",
            &["git".to_owned(), "push".to_owned()],
            Path::new("/tmp"),
        )
        .unwrap()
    });
    control.active.recv_timeout(Duration::from_secs(1)).unwrap();
    control
        .decisions
        .send(OperatorDecision::ApproveOnce)
        .unwrap();
    approved.recv_timeout(Duration::from_secs(1)).unwrap();
    server.close_authorization();
    release.send(()).unwrap();
    let response = request.join().unwrap();
    assert_eq!(response.decision, "deny");
    assert!(response.authorization.is_none());
    server.shutdown().unwrap();
    coordinator
        .shutdown(CancelReason::SupervisorShutdown)
        .unwrap();
    let events = read_events(&run);
    assert!(events
        .iter()
        .any(|event| event["type"] == "approval.approved"));
    assert!(events.iter().all(|event| event["type"] != "tool.allow"));
}

#[test]
fn audit_failures_before_and_after_human_approval_never_allow() {
    for fail_type in [
        "tool.request",
        "approval.required",
        "approval.approved",
        "tool.allow",
    ] {
        let temp = TempDir::new().unwrap();
        let run = temp.path().join("run");
        fs::create_dir(&run).unwrap();
        let socket = run.join("control.sock");
        let recording = RecordingSink::new(EventWriter::new(run, "audit-run".to_owned()).unwrap());
        recording.fail_on(fail_type);
        let sink: Arc<dyn EventSink> = Arc::new(recording);
        let (prompt, control) = channel_prompt();
        let (mut coordinator, mut server) = setup_server(
            Duration::from_secs(2),
            prompt,
            sink,
            socket.clone(),
            fs::canonicalize("/bin/true").unwrap(),
        );
        let request = thread::spawn(move || {
            connect_and_request(
                &socket,
                "token",
                "git",
                &["git".to_owned(), "push".to_owned()],
                Path::new("/tmp"),
            )
            .unwrap()
        });
        if matches!(fail_type, "approval.approved" | "tool.allow") {
            control.active.recv_timeout(Duration::from_secs(1)).unwrap();
            control
                .decisions
                .send(OperatorDecision::ApproveOnce)
                .unwrap();
        }
        let response = request.join().unwrap();
        assert_eq!(
            response.decision, "deny",
            "audit failure at {fail_type} allowed execution"
        );
        assert!(response.authorization.is_none());
        server.shutdown().unwrap();
        coordinator
            .shutdown(CancelReason::SupervisorShutdown)
            .unwrap();
    }
}

fn write_executable(path: &Path, body: &str) {
    fs::write(path, body).unwrap();
    let mut permissions = fs::metadata(path).unwrap().permissions();
    permissions.set_mode(0o755);
    fs::set_permissions(path, permissions).unwrap();
}

#[test]
fn cancelled_audit_failure_on_kill_or_terminal_error_still_cleans_stopped_group() {
    for terminal_error in [false, true] {
        let temp = TempDir::new().unwrap();
        let run = temp.path().join("run");
        fs::create_dir(&run).unwrap();
        let (active_tx, active_rx) = mpsc::channel();
        let (decision_tx, decision_rx) = mpsc::channel();
        let cwd = temp.path().to_string_lossy().into_owned();
        let run_for_thread = run.clone();
        let (result_tx, result_rx) = mpsc::channel();
        let started = Instant::now();
        let supervisor = thread::spawn(move || {
            let mut supervisor =
                legiron::supervisor::Supervisor::new("cancel-failure".to_owned(), run_for_thread);
            let result = supervisor.run_with_approval_and_audit(
                "sh",
                &[
                    "-c".to_owned(),
                    concat!(
                        "python3 -c 'import json,os,socket; ",
                        "s=socket.socket(socket.AF_UNIX); ",
                        "s.connect(os.environ[\"LEGIRON_CONTROL_SOCKET\"]); ",
                        "r={\"tool\":\"git\",\"argv\":[\"git\",\"push\"],\"cwd\":\"/tmp\",",
                        "\"token\":os.environ[\"LEGIRON_RUN_TOKEN\"]}; ",
                        "s.sendall((json.dumps(r)+\"\\n\").encode()); s.recv(4096)'; ",
                        "sleep 30"
                    )
                    .to_owned(),
                ],
                &cwd,
                ApprovalConfig {
                    timeout: Duration::from_secs(5),
                },
                move |pgid| {
                    Box::new(StoppingPrompt {
                        pgid,
                        active: active_tx,
                        decisions: decision_rx,
                    })
                },
                move |writer| {
                    let recording = RecordingSink::new(writer.clone());
                    recording.fail_on("approval.cancelled");
                    Arc::new(recording)
                },
            );
            let _ = result_tx.send(result);
        });
        if let Err(error) = active_rx.recv_timeout(Duration::from_secs(2)) {
            let result = result_rx.recv_timeout(Duration::from_secs(1));
            panic!("approval did not reach stopped prompt ({error:?}); supervisor: {result:?}");
        }
        if terminal_error {
            drop(decision_tx);
        } else {
            decision_tx.send(OperatorDecision::KillRun).unwrap();
        }
        let result = result_rx
            .recv_timeout(Duration::from_secs(5))
            .expect("stopped run was not terminated after approval audit failure");
        let _ = result;
        supervisor.join().unwrap();
        assert!(started.elapsed() < Duration::from_secs(5));
        let events = read_events(&run);
        assert!(events
            .iter()
            .any(|event| event["type"] == "supervisor.cleanup"));
        assert_eq!(events.last().unwrap()["type"], "process.exit");
        assert!(events.iter().all(|event| event["type"] != "tool.allow"));
    }
}
#[test]
fn approved_wrapper_executes_bound_executable_argv_and_cwd() {
    let temp = TempDir::new().unwrap();
    let run = temp.path().join("run");
    let cwd = temp.path().join("cwd");
    let bin = temp.path().join("bin");
    fs::create_dir(&run).unwrap();

    fs::create_dir(&cwd).unwrap();
    fs::create_dir(&bin).unwrap();
    let marker = temp.path().join("executed");
    let git = bin.join("git");
    write_executable(
        &git,
        &format!(
            "#!/bin/sh\nprintf '%s\\n' \"$PWD\" \"$@\" > '{}'\n",
            marker.display()
        ),
    );
    let socket = run.join("control.sock");
    let writer = EventWriter::new(run.clone(), "exec-run".to_owned()).unwrap();
    let sink: Arc<dyn EventSink> = Arc::new(writer);
    let (prompt, control) = channel_prompt();
    let (mut coordinator, mut server) = setup_server(
        Duration::from_secs(2),
        prompt,
        sink,
        socket.clone(),
        fs::canonicalize(&git).unwrap(),
    );
    let mut command = Command::new(legiron_binary());
    command
        .arg0("git")
        .args(["push", "origin", "main"])
        .current_dir(&cwd)
        .env("LEGIRON_CONTROL_SOCKET", &socket)
        .env("LEGIRON_RUN_TOKEN", "token")
        .env("PATH", prepend_path(&bin));
    let child = thread::spawn(move || command.output().unwrap());
    let requested = control.active.recv_timeout(Duration::from_secs(1)).unwrap();
    assert_eq!(requested.action().argv, ["git", "push", "origin", "main"]);
    assert_eq!(requested.action().cwd, cwd);
    control
        .decisions
        .send(OperatorDecision::ApproveOnce)
        .unwrap();
    let output = child.join().unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let lines: Vec<_> = fs::read_to_string(marker)
        .unwrap()
        .lines()
        .map(str::to_owned)
        .collect();
    assert_eq!(
        lines,
        [
            cwd.display().to_string(),
            "push".to_owned(),
            "origin".to_owned(),
            "main".to_owned(),
        ]
    );
    server.shutdown().unwrap();
    coordinator
        .shutdown(CancelReason::SupervisorShutdown)
        .unwrap();
    let events = read_events(&run);
    let types: Vec<_> = events
        .iter()
        .map(|event| event["type"].as_str().unwrap())
        .collect();
    assert_eq!(
        types,
        [
            "tool.request",
            "approval.required",
            "approval.activated",
            "approval.approved",
            "tool.allow",
        ]
    );
    let approval_id = events[1]["approval_id"].as_str().unwrap();
    assert!(approval_id.starts_with("approval_"));
    assert_eq!(events[2]["approval_id"], approval_id);
    assert_eq!(events[3]["approval_id"], approval_id);
}

#[test]
fn wrapper_rejects_mismatched_authorized_executable_argv_or_cwd() {
    let temp = TempDir::new().unwrap();
    let cwd = temp.path().join("cwd");
    let bin = temp.path().join("bin");
    fs::create_dir(&cwd).unwrap();
    fs::create_dir(&bin).unwrap();
    let marker = temp.path().join("executed");
    let git = bin.join("git");
    write_executable(&git, &format!("#!/bin/sh\ntouch '{}'\n", marker.display()));
    let expected_executable = fs::canonicalize(&git).unwrap();
    let expected_argv = vec!["git", "push", "origin", "main"];
    let expected_cwd = fs::canonicalize(&cwd).unwrap();
    let cases = [
        (
            "executable",
            PathBuf::from("/bin/true"),
            expected_argv.clone(),
            expected_cwd.display().to_string(),
        ),
        (
            "argv",
            expected_executable.clone(),
            vec!["git", "push", "origin", "other"],
            expected_cwd.display().to_string(),
        ),
        (
            "cwd",
            expected_executable.clone(),
            expected_argv.clone(),
            temp.path().display().to_string(),
        ),
    ];

    for (name, executable, argv, authorized_cwd) in cases {
        let socket = temp.path().join(format!("{name}.sock"));
        let listener = UnixListener::bind(&socket).unwrap();
        let response = serde_json::json!({
            "decision": "allow",
            "authorization": {
                "executable": executable,
                "argv": argv,
                "cwd": authorized_cwd,
                "approval_id": "approval_forged"
            }
        })
        .to_string();
        let responder = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut byte = [0_u8; 1];
            loop {
                stream.read_exact(&mut byte).unwrap();
                if byte[0] == b'\n' {
                    break;
                }
            }
            stream.write_all(response.as_bytes()).unwrap();
            stream.write_all(b"\n").unwrap();
        });
        let output = Command::new(legiron_binary())
            .arg0("git")
            .args(["push", "origin", "main"])
            .current_dir(&cwd)
            .env("PATH", prepend_path(&bin))
            .env("LEGIRON_CONTROL_SOCKET", &socket)
            .env("LEGIRON_RUN_TOKEN", "token")
            .output()
            .unwrap();
        responder.join().unwrap();
        assert!(
            !output.status.success(),
            "{name} mismatch unexpectedly executed"
        );
        assert!(
            !marker.exists(),
            "{name} mismatch reached the authorized executable"
        );
    }
}
fn real_git() -> PathBuf {
    legiron::wrappers::discover_real_binary("git").expect("git is required")
}

fn run_git(cwd: &Path, args: &[&str]) -> String {
    let output = Command::new(real_git())
        .current_dir(cwd)
        .args(args)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "git {args:?} failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8_lossy(&output.stdout).trim().to_owned()
}

#[test]
fn approved_wrapper_pushes_to_a_local_real_git_remote() {
    let temp = TempDir::new().unwrap();
    let run = temp.path().join("run");
    let repo = temp.path().join("repo");
    let remote = temp.path().join("remote.git");
    fs::create_dir(&run).unwrap();
    fs::create_dir(&repo).unwrap();
    run_git(&repo, &["init", "-q", "-b", "main"]);
    run_git(&repo, &["config", "user.email", "legiron@example.invalid"]);
    run_git(&repo, &["config", "user.name", "LegIrons Test"]);
    fs::write(repo.join("tracked.txt"), "approved\n").unwrap();
    run_git(&repo, &["add", "tracked.txt"]);
    run_git(&repo, &["commit", "-qm", "approved"]);
    run_git(
        temp.path(),
        &["init", "--bare", "-q", remote.to_str().unwrap()],
    );
    run_git(
        &repo,
        &["remote", "add", "origin", remote.to_str().unwrap()],
    );
    let expected = run_git(&repo, &["rev-parse", "HEAD"]);

    let socket = run.join("control.sock");
    let writer = EventWriter::new(run, "real-git-run".to_owned()).unwrap();
    let sink: Arc<dyn EventSink> = Arc::new(writer);
    let (prompt, control) = channel_prompt();
    let (mut coordinator, mut server) = setup_server(
        Duration::from_secs(2),
        prompt,
        sink,
        socket.clone(),
        real_git(),
    );
    let mut command = Command::new(legiron_binary());
    command
        .arg0("git")
        .args(["push", "origin", "main"])
        .current_dir(&repo)
        .env("LEGIRON_CONTROL_SOCKET", &socket)
        .env("LEGIRON_RUN_TOKEN", "token");
    let child = thread::spawn(move || command.output().unwrap());
    control.active.recv_timeout(Duration::from_secs(1)).unwrap();
    control
        .decisions
        .send(OperatorDecision::ApproveOnce)
        .unwrap();
    let output = child.join().unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(
        run_git(
            temp.path(),
            &[
                "--git-dir",
                remote.to_str().unwrap(),
                "rev-parse",
                "refs/heads/main",
            ],
        ),
        expected
    );
    server.shutdown().unwrap();
    coordinator
        .shutdown(CancelReason::SupervisorShutdown)
        .unwrap();
}

struct PtyChild {
    child: Child,
    master: File,
}

fn spawn_pty_legiron(home: &Path, cwd: &Path, path: &std::ffi::OsStr, script: &str) -> PtyChild {
    let mut master = -1;
    let mut slave = -1;
    assert_eq!(
        unsafe {
            libc::openpty(
                &mut master,
                &mut slave,
                std::ptr::null_mut(),
                std::ptr::null(),
                std::ptr::null(),
            )
        },
        0
    );
    let stdin_fd = unsafe { libc::dup(slave) };
    let stdout_fd = unsafe { libc::dup(slave) };
    let stderr_fd = unsafe { libc::dup(slave) };
    assert!(stdin_fd >= 0 && stdout_fd >= 0 && stderr_fd >= 0);
    let mut command = Command::new(legiron_binary());
    command
        .env("HOME", home)
        .env_remove("XDG_STATE_HOME")
        .env("PATH", path)
        .current_dir(cwd)
        .args(["run", "sh", "-c", script])
        .stdin(unsafe { Stdio::from_raw_fd(stdin_fd) })
        .stdout(unsafe { Stdio::from_raw_fd(stdout_fd) })
        .stderr(unsafe { Stdio::from_raw_fd(stderr_fd) });
    unsafe {
        command.pre_exec(move || {
            if libc::setsid() < 0 {
                return Err(std::io::Error::last_os_error());
            }
            if libc::ioctl(0, libc::TIOCSCTTY as _, 0) < 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let child = command.spawn().unwrap();
    unsafe {
        libc::close(slave);
    }
    let master = unsafe { File::from_raw_fd(master as RawFd) };
    let flags = unsafe { libc::fcntl(master.as_raw_fd(), libc::F_GETFL) };
    unsafe {
        libc::fcntl(master.as_raw_fd(), libc::F_SETFL, flags | libc::O_NONBLOCK);
    }
    PtyChild { child, master }
}

use std::os::fd::AsRawFd;

fn wait_for_pty(master: &mut File, needle: &str) -> String {
    let deadline = Instant::now() + Duration::from_secs(5);
    let mut text = String::new();
    let mut bytes = [0_u8; 1024];
    while Instant::now() < deadline {
        match master.read(&mut bytes) {
            Ok(count) if count > 0 => {
                text.push_str(&String::from_utf8_lossy(&bytes[..count]));
                if text.contains(needle) {
                    return text;
                }
            }
            Ok(_) => {}
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {}
            Err(error) if error.raw_os_error() == Some(libc::EIO) => break,
            Err(error) => panic!("pty read failed: {error}"),
        }
        thread::sleep(Duration::from_millis(10));
    }
    panic!("PTY output never contained {needle:?}: {text}")
}

fn prepend_path(dir: &Path) -> std::ffi::OsString {
    let mut paths = vec![dir.to_path_buf()];
    paths.extend(std::env::split_paths(
        &std::env::var_os("PATH").unwrap_or_default(),
    ));
    std::env::join_paths(paths).unwrap()
}

fn run_directories(home: &Path) -> HashSet<PathBuf> {
    fs::read_dir(home.join(".local/state/legiron/runs"))
        .into_iter()
        .flatten()
        .map(|entry| entry.unwrap().path())
        .collect()
}

fn only_new_run(home: &Path, before: &HashSet<PathBuf>) -> PathBuf {
    let after = run_directories(home);
    let mut added = after.difference(before);
    let run = added.next().expect("run directory was not created").clone();
    assert!(
        added.next().is_none(),
        "more than one run directory was created"
    );
    run
}

#[test]
fn pty_prompt_reads_direct_tty_and_kill_uses_supervisor_termination() {
    let temp = TempDir::new().unwrap();
    let home = temp.path().join("home");
    let bin = temp.path().join("bin");
    fs::create_dir(&home).unwrap();
    fs::create_dir(&bin).unwrap();
    let real_git_marker = temp.path().join("real-git");
    write_executable(
        &bin.join("git"),
        &format!("#!/bin/sh\ntouch '{}'\n", real_git_marker.display()),
    );
    let path = prepend_path(&bin);
    let mut denied = spawn_pty_legiron(&home, temp.path(), &path, "git push origin main");
    wait_for_pty(&mut denied.master, "LEGIRON APPROVAL");
    denied.master.write_all(b"d\n").unwrap();
    let status = wait_child(&mut denied.child, Duration::from_secs(5));
    assert_eq!(status.code(), Some(1));
    assert!(!real_git_marker.exists(), "denied push reached real Git");
    let mut approved = spawn_pty_legiron(&home, temp.path(), &path, "git push origin main");
    wait_for_pty(&mut approved.master, "LEGIRON APPROVAL");
    approved.master.write_all(b"a\n").unwrap();
    let status = wait_child(&mut approved.child, Duration::from_secs(5));
    assert!(status.success());
    assert!(
        real_git_marker.exists(),
        "approved push did not reach real Git"
    );
    fs::remove_file(&real_git_marker).unwrap();
    let before_kill = run_directories(&home);

    let mut killed = spawn_pty_legiron(&home, temp.path(), &path, "git push origin main; sleep 30");
    wait_for_pty(&mut killed.master, "LEGIRON APPROVAL");
    killed.master.write_all(b"k\n").unwrap();
    let status = wait_child(&mut killed.child, Duration::from_secs(5));
    assert!(
        matches!(status.code(), Some(137 | 143)) || status.signal().is_some(),
        "unexpected kill status: {status}"
    );
    assert!(!real_git_marker.exists());
    let killed_run = only_new_run(&home, &before_kill);
    let events = read_events(&killed_run);
    let event_position = |kind: &str| {
        events
            .iter()
            .position(|event| event["type"] == kind)
            .unwrap_or_else(|| panic!("missing {kind} event: {events:?}"))
    };
    let ordered = [
        event_position("tool.request"),
        event_position("approval.required"),
        event_position("approval.activated"),
        event_position("approval.killed"),
        event_position("tool.deny"),
        event_position("run.kill_requested"),
        event_position("supervisor.cleanup"),
        event_position("process.exit"),
    ];
    assert!(
        ordered.windows(2).all(|pair| pair[0] < pair[1]),
        "unexpected kill event order: {events:?}"
    );
    assert_eq!(
        events
            .iter()
            .find(|event| event["type"] == "approval.killed")
            .unwrap()["source"],
        "terminal"
    );
    assert_eq!(events.last().unwrap()["type"], "process.exit");
}

#[test]
fn pty_prebuffer_and_non_exact_lines_cannot_approve() {
    let temp = TempDir::new().unwrap();
    let home = temp.path().join("home");
    let bin = temp.path().join("bin");
    fs::create_dir(&home).unwrap();
    fs::create_dir(&bin).unwrap();
    let marker = temp.path().join("real-git");
    write_executable(
        &bin.join("git"),
        &format!("#!/bin/sh\ntouch '{}'\n", marker.display()),
    );
    let path = prepend_path(&bin);
    let mut child = spawn_pty_legiron(&home, temp.path(), &path, "git push origin main");
    child.master.write_all(b"a\n").unwrap();
    wait_for_pty(&mut child.master, "LEGIRON APPROVAL");
    thread::sleep(Duration::from_millis(150));
    assert!(!marker.exists(), "prebuffered approval reached real Git");
    assert!(child.child.try_wait().unwrap().is_none());

    child.master.write_all(b"please a now\n").unwrap();
    thread::sleep(Duration::from_millis(150));
    assert!(!marker.exists(), "non-exact approval reached real Git");
    assert!(child.child.try_wait().unwrap().is_none());

    child.master.write_all(b"d\n").unwrap();
    let status = wait_child(&mut child.child, Duration::from_secs(5));
    assert_eq!(status.code(), Some(1));
    assert!(!marker.exists());
}

#[test]
fn pty_oversized_decision_and_control_characters_are_safe() {
    let temp = TempDir::new().unwrap();
    let home = temp.path().join("home");
    let bin = temp.path().join("bin");
    fs::create_dir(&home).unwrap();
    fs::create_dir(&bin).unwrap();
    let marker = temp.path().join("real-git");
    write_executable(
        &bin.join("git"),
        &format!("#!/bin/sh\ntouch '{}'\n", marker.display()),
    );
    let path = prepend_path(&bin);
    let mut child = spawn_pty_legiron(&home, temp.path(), &path, "git push $(printf '\\033[2J')");
    let prompt = wait_for_pty(&mut child.master, "[a] approve once");
    assert!(
        !prompt.contains("\x1b[2J"),
        "terminal escape appeared in prompt: {prompt:?}"
    );
    child
        .master
        .write_all(format!("a{}x\n", " ".repeat(63)).as_bytes())
        .unwrap();
    thread::sleep(Duration::from_millis(150));
    assert!(!marker.exists(), "oversized malformed decision approved");
    assert!(child.child.try_wait().unwrap().is_none());
    child.master.write_all(b"d\n").unwrap();
    assert_eq!(
        wait_child(&mut child.child, Duration::from_secs(5)).code(),
        Some(1)
    );
}

#[test]
fn pty_competing_reader_cannot_consume_operator_decision() {
    let temp = TempDir::new().unwrap();
    let home = temp.path().join("home");
    let bin = temp.path().join("bin");
    fs::create_dir(&home).unwrap();
    fs::create_dir(&bin).unwrap();
    let marker = temp.path().join("real-git");
    let stolen = temp.path().join("stolen-input");
    write_executable(
        &bin.join("git"),
        &format!("#!/bin/sh\ntouch '{}'\n", marker.display()),
    );
    let path = prepend_path(&bin);
    let script = format!(
        "(if IFS= read -r line; then printf '%s' \"$line\" > '{}'; fi) & git push origin main",
        stolen.display()
    );
    let mut child = spawn_pty_legiron(&home, temp.path(), &path, &script);
    wait_for_pty(&mut child.master, "LEGIRON APPROVAL");
    child.master.write_all(b"d\n").unwrap();
    let status = wait_child(&mut child.child, Duration::from_secs(5));
    assert_eq!(status.code(), Some(1));
    assert!(!marker.exists());
    assert!(
        !stolen.exists(),
        "child-side reader consumed the operator decision"
    );
}

use std::os::unix::process::ExitStatusExt;

fn wait_child(child: &mut Child, timeout: Duration) -> ExitStatus {
    let deadline = Instant::now() + timeout;
    loop {
        if let Some(status) = child.try_wait().unwrap() {
            return status;
        }
        assert!(Instant::now() < deadline, "child did not exit");
        thread::sleep(Duration::from_millis(20));
    }
}
