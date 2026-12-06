#![cfg(unix)]

use legirons::approval::{
    ApprovalConfig, ApprovalCoordinator, ApprovalPrompt, ApprovalRequest, ApprovalState,
    CancelReason, OperatorDecision, ResolveError, UnavailableApprovalPrompt,
};
use legirons::control::{AuthorizationGate, RunControl};
use legirons::events::{
    EnforcementManifest, Event, EventRecorder, EventSink, EventWriter, OperatorSource,
    RunKillSource, RunMetadata,
};
use legirons::ipc::{connect_and_request, IpcServer};
use legirons::policy::Action;
use legirons::run_state::{RunState, MAX_LIVE_ACTIVITY};
use serde_json::Value;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, Sender};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};
use tempfile::TempDir;

#[derive(Clone, Default)]
struct RecordingSink {
    values: Arc<Mutex<Vec<Value>>>,
    fail_type: Arc<Mutex<Option<String>>>,
}

impl RecordingSink {
    fn fail_on(&self, event_type: &str) {
        *self
            .fail_type
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(event_type.to_owned());
    }

    fn values(&self) -> Vec<Value> {
        self.values
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone()
    }
}

impl EventSink for RecordingSink {
    fn emit(&self, event: Event) -> std::io::Result<()> {
        let value = serde_json::to_value(event).unwrap();
        if self
            .fail_type
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .as_deref()
            == value["type"].as_str()
        {
            return Err(std::io::Error::other("injected audit failure"));
        }
        self.values
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .push(value);
        Ok(())
    }
}

struct ChannelPrompt {
    active: Sender<ApprovalRequest>,
    decisions: Receiver<OperatorDecision>,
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
                "prompt disconnected",
            )),
        }
    }

    fn end(&mut self, _resume_child: bool) -> std::io::Result<()> {
        Ok(())
    }
}

struct PromptControl {
    active: Receiver<ApprovalRequest>,
    decisions: Sender<OperatorDecision>,
}

fn channel_prompt() -> (Box<dyn ApprovalPrompt>, PromptControl) {
    let (active_tx, active_rx) = mpsc::channel();
    let (decision_tx, decision_rx) = mpsc::channel();
    (
        Box::new(ChannelPrompt {
            active: active_tx,
            decisions: decision_rx,
        }),
        PromptControl {
            active: active_rx,
            decisions: decision_tx,
        },
    )
}

struct GatedKillPrompt {
    active: Sender<ApprovalRequest>,
    reading: Sender<()>,
    release: Receiver<()>,
    endings: Sender<bool>,
}

impl ApprovalPrompt for GatedKillPrompt {
    fn begin(&mut self, request: &ApprovalRequest) -> std::io::Result<bool> {
        self.active.send(request.clone()).unwrap();
        Ok(true)
    }

    fn read_decision(&mut self, _wait: Duration) -> std::io::Result<Option<OperatorDecision>> {
        self.reading.send(()).unwrap();
        self.release.recv().unwrap();
        Ok(Some(OperatorDecision::KillRun))
    }

    fn end(&mut self, resume_child: bool) -> std::io::Result<()> {
        self.endings.send(resume_child).unwrap();
        Ok(())
    }
}

fn action(label: &str) -> Action {
    Action {
        tool: "git".to_owned(),
        operation: "push".to_owned(),
        argv: vec!["git".to_owned(), "push".to_owned(), label.to_owned()],
        cwd: PathBuf::from("/tmp"),
    }
}

fn submit(
    client: &legirons::approval::ApprovalClient,
    label: &str,
) -> legirons::approval::ApprovalHandle {
    client
        .submit(
            action(label),
            PathBuf::from("/bin/true"),
            "git.push".to_owned(),
            "approval".to_owned(),
        )
        .unwrap()
}

fn wait_active(
    resolver: &legirons::approval::ApprovalResolver,
    timeout: Duration,
) -> ApprovalRequest {
    let deadline = Instant::now() + timeout;
    loop {
        if let Some(request) = resolver.active_request() {
            return request;
        }
        assert!(Instant::now() < deadline, "approval did not become active");
        thread::sleep(Duration::from_millis(2));
    }
}

fn count(values: &[Value], event_type: &str) -> usize {
    values
        .iter()
        .filter(|value| value["type"] == event_type)
        .count()
}

#[test]
fn web_winner_controls_effects_when_terminal_k_loses() {
    let sink = RecordingSink::default();
    let audit: Arc<dyn EventSink> = Arc::new(sink.clone());
    let (active_tx, active_rx) = mpsc::channel();
    let (reading_tx, reading_rx) = mpsc::channel();
    let (release_tx, release_rx) = mpsc::channel();
    let (ending_tx, ending_rx) = mpsc::channel();
    let mut coordinator = ApprovalCoordinator::new(
        ApprovalConfig {
            timeout: Duration::from_secs(2),
        },
        audit,
        Box::new(GatedKillPrompt {
            active: active_tx,
            reading: reading_tx,
            release: release_rx,
            endings: ending_tx,
        }),
    );
    let resolver = coordinator.register_resolver();
    let handle = submit(&coordinator.client(), "web-wins");
    active_rx.recv_timeout(Duration::from_secs(1)).unwrap();
    let active = wait_active(&resolver, Duration::from_secs(1));
    reading_rx.recv_timeout(Duration::from_secs(1)).unwrap();

    resolver
        .resolve(active.approval_id(), OperatorDecision::ApproveOnce)
        .unwrap();
    release_tx.send(()).unwrap();

    assert_eq!(
        handle.wait_timeout(Duration::from_secs(1)),
        ApprovalState::Approved
    );
    assert!(ending_rx.recv_timeout(Duration::from_secs(1)).unwrap());
    assert!(!coordinator.client().kill_requested());
    let values = sink.values();
    assert_eq!(count(&values, "approval.approved"), 1);
    assert_eq!(count(&values, "approval.killed"), 0);
    assert_eq!(count(&values, "run.kill_requested"), 0);
    let approved = values
        .iter()
        .find(|value| value["type"] == "approval.approved")
        .unwrap();
    assert_eq!(approved["source"], "web");
    coordinator
        .shutdown(CancelReason::SupervisorShutdown)
        .unwrap();
}

#[test]
fn terminal_winner_rejects_late_web_and_records_terminal_source() {
    let sink = RecordingSink::default();
    let audit: Arc<dyn EventSink> = Arc::new(sink.clone());
    let (prompt, control) = channel_prompt();
    let mut coordinator = ApprovalCoordinator::new(
        ApprovalConfig {
            timeout: Duration::from_secs(2),
        },
        audit,
        prompt,
    );
    let resolver = coordinator.register_resolver();
    let handle = submit(&coordinator.client(), "terminal-wins");
    let request = control.active.recv_timeout(Duration::from_secs(1)).unwrap();
    wait_active(&resolver, Duration::from_secs(1));
    control.decisions.send(OperatorDecision::Deny).unwrap();
    assert!(matches!(
        handle.wait_timeout(Duration::from_secs(1)),
        ApprovalState::Denied { .. }
    ));
    assert!(matches!(
        resolver.resolve(request.approval_id(), OperatorDecision::ApproveOnce),
        Err(ResolveError::NotActive | ResolveError::NotPending)
    ));
    let values = sink.values();
    let denied = values
        .iter()
        .find(|value| value["type"] == "approval.denied")
        .unwrap();
    assert_eq!(denied["source"], "terminal");
    assert_eq!(count(&values, "approval.approved"), 0);
    coordinator
        .shutdown(CancelReason::SupervisorShutdown)
        .unwrap();
}

#[test]
fn resolver_rejects_stale_queued_duplicate_and_late_ids() {
    let sink = RecordingSink::default();
    let audit: Arc<dyn EventSink> = Arc::new(sink);
    let mut coordinator = ApprovalCoordinator::new(
        ApprovalConfig {
            timeout: Duration::from_secs(2),
        },
        audit,
        Box::new(UnavailableApprovalPrompt),
    );
    let resolver = coordinator.register_resolver();
    let first = submit(&coordinator.client(), "first");
    let second = submit(&coordinator.client(), "second");
    let active = wait_active(&resolver, Duration::from_secs(1));
    assert_eq!(active.approval_id(), first.request().approval_id());
    assert_eq!(
        resolver.resolve("approval_stale", OperatorDecision::Deny),
        Err(ResolveError::NotActive)
    );
    assert_eq!(
        resolver.resolve(second.request().approval_id(), OperatorDecision::Deny),
        Err(ResolveError::NotActive)
    );
    resolver
        .resolve(first.request().approval_id(), OperatorDecision::Deny)
        .unwrap();
    assert_eq!(
        resolver.resolve(first.request().approval_id(), OperatorDecision::ApproveOnce),
        Err(ResolveError::NotPending)
    );
    assert!(matches!(
        first.wait_timeout(Duration::from_secs(1)),
        ApprovalState::Denied { .. }
    ));
    let active = wait_active(&resolver, Duration::from_secs(1));
    assert_eq!(active.approval_id(), second.request().approval_id());
    resolver
        .resolve(second.request().approval_id(), OperatorDecision::Deny)
        .unwrap();
    coordinator
        .shutdown(CancelReason::SupervisorShutdown)
        .unwrap();

    let sink = RecordingSink::default();
    let audit: Arc<dyn EventSink> = Arc::new(sink);
    let mut late = ApprovalCoordinator::new(
        ApprovalConfig {
            timeout: Duration::from_millis(40),
        },
        audit,
        Box::new(UnavailableApprovalPrompt),
    );
    let resolver = late.register_resolver();
    let handle = submit(&late.client(), "late");
    wait_active(&resolver, Duration::from_secs(1));
    thread::sleep(Duration::from_millis(60));
    assert_eq!(
        resolver.resolve(
            handle.request().approval_id(),
            OperatorDecision::ApproveOnce
        ),
        Err(ResolveError::Expired)
    );
    assert_eq!(
        handle.wait_timeout(Duration::from_secs(1)),
        ApprovalState::Expired
    );
    late.shutdown(CancelReason::SupervisorShutdown).unwrap();
}

#[test]
fn no_tty_with_registered_web_resolver_can_approve() {
    let sink = RecordingSink::default();
    let audit: Arc<dyn EventSink> = Arc::new(sink.clone());
    let mut coordinator = ApprovalCoordinator::new(
        ApprovalConfig {
            timeout: Duration::from_secs(1),
        },
        audit,
        Box::new(UnavailableApprovalPrompt),
    );
    let resolver = coordinator.register_resolver();
    let handle = submit(&coordinator.client(), "headless");
    let active = wait_active(&resolver, Duration::from_secs(1));
    assert_eq!(handle.state(), ApprovalState::Pending);
    resolver
        .resolve(active.approval_id(), OperatorDecision::ApproveOnce)
        .unwrap();
    assert_eq!(
        handle.wait_timeout(Duration::from_secs(1)),
        ApprovalState::Approved
    );
    assert_eq!(count(&sink.values(), "approval.denied"), 0);
    coordinator
        .shutdown(CancelReason::SupervisorShutdown)
        .unwrap();
}

#[test]
fn active_and_no_active_web_kill_are_one_shot_and_typed() {
    let sink = RecordingSink::default();
    let audit: Arc<dyn EventSink> = Arc::new(sink.clone());
    let mut coordinator = ApprovalCoordinator::new(
        ApprovalConfig {
            timeout: Duration::from_secs(1),
        },
        audit,
        Box::new(UnavailableApprovalPrompt),
    );
    let resolver = coordinator.register_resolver();
    let active_handle = submit(&coordinator.client(), "active");
    let queued_handle = submit(&coordinator.client(), "queued");
    wait_active(&resolver, Duration::from_secs(1));
    assert!(resolver.kill_run().unwrap());
    assert_eq!(
        active_handle.wait_timeout(Duration::from_secs(1)),
        ApprovalState::Killed
    );
    assert_eq!(
        queued_handle.wait_timeout(Duration::from_secs(1)),
        ApprovalState::Cancelled(CancelReason::RunKilled)
    );
    let deadline = Instant::now() + Duration::from_secs(1);
    while !coordinator.client().kill_requested() {
        assert!(
            Instant::now() < deadline,
            "active Kill did not reach run control"
        );
        thread::sleep(Duration::from_millis(2));
    }
    assert!(!resolver.kill_run().unwrap());
    let values = sink.values();
    assert_eq!(count(&values, "approval.killed"), 1);
    assert_eq!(count(&values, "approval.cancelled"), 1);
    assert_eq!(count(&values, "run.kill_requested"), 1);
    assert_eq!(
        values
            .iter()
            .find(|value| value["type"] == "approval.killed")
            .unwrap()["source"],
        "web"
    );
    coordinator
        .shutdown(CancelReason::SupervisorShutdown)
        .unwrap();

    let sink = RecordingSink::default();
    let audit: Arc<dyn EventSink> = Arc::new(sink.clone());
    let mut coordinator = ApprovalCoordinator::new(
        ApprovalConfig::default(),
        audit,
        Box::new(UnavailableApprovalPrompt),
    );
    let resolver = coordinator.register_resolver();
    assert!(resolver.kill_run().unwrap());
    assert!(!resolver.kill_run().unwrap());
    let values = sink.values();
    assert_eq!(count(&values, "run.kill_requested"), 1);
    assert_eq!(count(&values, "approval.killed"), 0);
    coordinator
        .shutdown(CancelReason::SupervisorShutdown)
        .unwrap();
}

#[test]
fn kill_audit_failures_still_close_authorization_and_request_cleanup() {
    for failed in ["approval.killed", "tool.deny", "run.kill_requested"] {
        let sink = RecordingSink::default();
        sink.fail_on(failed);
        let audit: Arc<dyn EventSink> = Arc::new(sink);
        let run_control = RunControl::new(Arc::clone(&audit));
        let gate = AuthorizationGate::new("token".to_owned());
        run_control.attach_authorization(gate.clone()).unwrap();
        let mut coordinator = ApprovalCoordinator::new_with_control(
            ApprovalConfig {
                timeout: Duration::from_secs(1),
            },
            audit,
            run_control.clone(),
            Box::new(UnavailableApprovalPrompt),
        );
        let resolver = coordinator.register_resolver();
        let handle = submit(&coordinator.client(), failed);
        wait_active(&resolver, Duration::from_secs(1));
        assert!(resolver.kill_run().unwrap());
        let state = handle.wait_timeout(Duration::from_secs(1));
        assert!(matches!(
            state,
            ApprovalState::Killed | ApprovalState::Cancelled(CancelReason::AuditFailure)
        ));
        let deadline = Instant::now() + Duration::from_secs(1);
        while !run_control.kill_requested() {
            assert!(
                Instant::now() < deadline,
                "Kill did not reach run control after {failed}"
            );
            thread::sleep(Duration::from_millis(2));
        }
        assert!(
            !gate.is_active(),
            "authorization remained open after {failed}"
        );
        coordinator
            .shutdown(CancelReason::SupervisorShutdown)
            .unwrap();
    }
}

#[test]
fn live_state_is_ordered_bounded_and_jsonl_remains_complete() {
    let temp = TempDir::new().unwrap();
    let metadata = RunMetadata {
        run_id: "live-run".to_owned(),
        command: "sh".to_owned(),
        args: vec![],
        cwd: "/tmp".to_owned(),
        start_ts: "2026-09-03T00:00:00Z".to_owned(),
        enforcement: EnforcementManifest::default(),
    };
    let writer = EventWriter::new(temp.path().to_path_buf(), metadata.run_id.clone()).unwrap();
    writer.write_metadata(&metadata).unwrap();
    let state = Arc::new(Mutex::new(RunState::new(&metadata)));
    let recorder = EventRecorder::new(writer, Arc::clone(&state));
    for index in 0..205 {
        recorder
            .emit(Event::ProcessSignal {
                signal: format!("signal-{index}"),
            })
            .unwrap();
    }
    let snapshot = state
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .snapshot();
    assert_eq!(snapshot.activity.len(), MAX_LIVE_ACTIVITY);
    assert_eq!(snapshot.activity.front().unwrap().seq, 5);
    assert_eq!(snapshot.activity.back().unwrap().seq, 204);
    assert_eq!(snapshot.activity.front().unwrap().summary, "signal-5");
    assert_eq!(snapshot.activity.back().unwrap().summary, "signal-204");
    assert_eq!(
        fs::read_to_string(temp.path().join("events.jsonl"))
            .unwrap()
            .lines()
            .count(),
        205
    );
}

#[test]
fn live_state_exposes_only_the_active_approval_and_clears_it_from_events() {
    let temp = TempDir::new().unwrap();
    let metadata = RunMetadata {
        run_id: "pending-run".to_owned(),
        command: "sh".to_owned(),
        args: vec![],
        cwd: "/tmp".to_owned(),
        start_ts: "2026-09-03T00:00:00Z".to_owned(),
        enforcement: EnforcementManifest::default(),
    };
    let writer = EventWriter::new(temp.path().to_path_buf(), metadata.run_id.clone()).unwrap();
    let state = Arc::new(Mutex::new(RunState::new(&metadata)));
    let recorder = EventRecorder::new(writer, Arc::clone(&state));
    recorder
        .emit(Event::ApprovalRequired {
            approval_id: "approval_queued".to_owned(),
            tool: "git".to_owned(),
            operation: "push".to_owned(),
            argv: vec!["git".to_owned(), "push".to_owned(), "queued".to_owned()],
            cwd: "/tmp".to_owned(),
            executable: PathBuf::from("/bin/true"),
            target: None,
            rule_id: "git.push".to_owned(),
            reason: "approval".to_owned(),
            requested_at: "2026-09-03T00:00:00Z".to_owned(),
            expires_at: "2026-09-03T00:05:00Z".to_owned(),
        })
        .unwrap();
    assert!(state
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .pending_approval
        .is_none());
    recorder
        .emit(Event::ApprovalActivated {
            approval_id: "approval_active".to_owned(),
            tool: "git".to_owned(),
            operation: "push".to_owned(),
            argv: vec!["git".to_owned(), "push".to_owned(), "active".to_owned()],
            cwd: "/tmp".to_owned(),
            target: None,
            rule_id: "git.push".to_owned(),
            reason: "approval".to_owned(),
            requested_at: "2026-09-03T00:00:01Z".to_owned(),
            expires_at: "2026-09-03T00:05:01Z".to_owned(),
        })
        .unwrap();
    assert_eq!(
        state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .pending_approval
            .as_ref()
            .unwrap()
            .approval_id,
        "approval_active"
    );
    recorder
        .emit(Event::ApprovalApproved {
            approval_id: "approval_active".to_owned(),
            source: OperatorSource::Web,
        })
        .unwrap();
    let snapshot = state
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .snapshot();
    assert!(snapshot.pending_approval.is_none());
    let lines: Vec<Value> = fs::read_to_string(temp.path().join("events.jsonl"))
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    assert_eq!(lines.len(), 3);
    assert_eq!(
        snapshot.activity.back().unwrap().ts,
        lines.last().unwrap()["ts"].as_str().unwrap()
    );
}

#[test]
fn live_state_tracks_running_kill_requested_and_exit() {
    let temp = TempDir::new().unwrap();
    let metadata = RunMetadata {
        run_id: "lifecycle-run".to_owned(),
        command: "sleep".to_owned(),
        args: vec!["30".to_owned()],
        cwd: "/tmp".to_owned(),
        start_ts: "2026-09-03T00:00:00Z".to_owned(),
        enforcement: EnforcementManifest::default(),
    };
    let writer = EventWriter::new(temp.path().to_path_buf(), metadata.run_id.clone()).unwrap();
    let state = Arc::new(Mutex::new(RunState::new(&metadata)));
    let recorder = EventRecorder::new(writer, Arc::clone(&state));
    recorder
        .emit(Event::ProcessStart {
            pid: 42,
            command: "sleep".to_owned(),
            cwd: "/tmp".to_owned(),
        })
        .unwrap();
    {
        let snapshot = state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .snapshot();
        assert_eq!(snapshot.pid, Some(42));
        assert!(matches!(
            snapshot.status,
            legirons::run_state::RunStatus::Running
        ));
    }
    recorder
        .emit(Event::RunKillRequested {
            source: legirons::events::RunKillSource::Web,
            approval_id: None,
        })
        .unwrap();
    assert!(matches!(
        state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .status,
        legirons::run_state::RunStatus::KillRequested
    ));
    recorder
        .emit(Event::ProcessExit {
            pid: 42,
            status: "signaled".to_owned(),
            exit_code: None,
        })
        .unwrap();
    assert!(matches!(
        state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .status,
        legirons::run_state::RunStatus::Exited {
            ref status,
            exit_code: None
        } if status == "signaled"
    ));
}

struct FailingEndPrompt {
    active: Sender<ApprovalRequest>,
    terminal_decision: Option<OperatorDecision>,
}

impl ApprovalPrompt for FailingEndPrompt {
    fn begin(&mut self, request: &ApprovalRequest) -> std::io::Result<bool> {
        self.active.send(request.clone()).unwrap();
        Ok(true)
    }

    fn read_decision(&mut self, wait: Duration) -> std::io::Result<Option<OperatorDecision>> {
        if self.terminal_decision.is_some() {
            Ok(self.terminal_decision.take())
        } else {
            thread::sleep(wait);
            Ok(None)
        }
    }

    fn end(&mut self, _resume_child: bool) -> std::io::Result<()> {
        Err(std::io::Error::other("injected prompt teardown failure"))
    }
}

fn assert_kill_survives_failing_prompt_end(source: OperatorSource, web: bool) {
    let sink = RecordingSink::default();
    let audit: Arc<dyn EventSink> = Arc::new(sink.clone());
    let (active_tx, active_rx) = mpsc::channel();
    let mut coordinator = ApprovalCoordinator::new(
        ApprovalConfig {
            timeout: Duration::from_secs(2),
        },
        audit,
        Box::new(FailingEndPrompt {
            active: active_tx,
            terminal_decision: (!web).then_some(OperatorDecision::KillRun),
        }),
    );
    let resolver = coordinator.register_resolver();
    let handle = submit(&coordinator.client(), "failing-end");
    active_rx.recv_timeout(Duration::from_secs(1)).unwrap();
    if web {
        wait_active(&resolver, Duration::from_secs(1));
        assert!(resolver.kill_run().unwrap());
    }
    assert_eq!(
        handle.wait_timeout(Duration::from_secs(1)),
        ApprovalState::Killed
    );
    let deadline = Instant::now() + Duration::from_secs(1);
    while !coordinator.client().kill_requested() {
        assert!(Instant::now() < deadline, "Kill did not reach RunControl");
        thread::sleep(Duration::from_millis(2));
    }
    let values = sink.values();
    let kinds: Vec<_> = values
        .iter()
        .map(|value| value["type"].as_str().unwrap())
        .collect();
    let killed = kinds
        .iter()
        .position(|kind| *kind == "approval.killed")
        .unwrap();
    let denied = kinds.iter().position(|kind| *kind == "tool.deny").unwrap();
    let run_kill = kinds
        .iter()
        .position(|kind| *kind == "run.kill_requested")
        .unwrap();
    assert!(killed < denied && denied < run_kill);
    assert_eq!(
        values[killed]["source"],
        serde_json::to_value(source).unwrap()
    );
    assert_eq!(
        values[run_kill]["source"],
        serde_json::to_value(match source {
            OperatorSource::Terminal => legirons::events::RunKillSource::Terminal,
            OperatorSource::Web => legirons::events::RunKillSource::Web,
        })
        .unwrap()
    );
    assert_eq!(count(&values, "approval.cancelled"), 0);
    coordinator
        .shutdown(CancelReason::SupervisorShutdown)
        .unwrap();
}

#[test]
fn web_kill_outcome_survives_failing_prompt_end() {
    assert_kill_survives_failing_prompt_end(OperatorSource::Web, true);
}

#[test]
fn terminal_kill_outcome_survives_failing_prompt_end() {
    assert_kill_survives_failing_prompt_end(OperatorSource::Terminal, false);
}

#[derive(Clone)]
struct GateOrderingSink {
    values: Arc<Mutex<Vec<Value>>>,
    blocked_type: &'static str,
    entered: Sender<()>,
    release: Arc<Mutex<Receiver<()>>>,
    kill_emitted: Sender<()>,
}

impl EventSink for GateOrderingSink {
    fn emit(&self, event: Event) -> std::io::Result<()> {
        let value = serde_json::to_value(event).unwrap();
        if value["type"] == self.blocked_type {
            self.entered.send(()).unwrap();
            self.release
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .recv()
                .unwrap();
        }
        let is_kill = value["type"] == "run.kill_requested";
        self.values
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .push(value);
        if is_kill {
            self.kill_emitted.send(()).unwrap();
        }
        Ok(())
    }
}

fn run_gate_ordering_case(allow_reaches_gate_first: bool) {
    let temp = TempDir::new().unwrap();
    let socket = temp.path().join("control.sock");
    let values = Arc::new(Mutex::new(Vec::new()));
    let (entered_tx, entered_rx) = mpsc::channel();
    let (release_tx, release_rx) = mpsc::channel();
    let (kill_tx, kill_rx) = mpsc::channel();
    let sink = GateOrderingSink {
        values: Arc::clone(&values),
        blocked_type: if allow_reaches_gate_first {
            "tool.allow"
        } else {
            "tool.request"
        },
        entered: entered_tx,
        release: Arc::new(Mutex::new(release_rx)),
        kill_emitted: kill_tx,
    };
    let audit: Arc<dyn EventSink> = Arc::new(sink);
    let mut coordinator = ApprovalCoordinator::new(
        ApprovalConfig {
            timeout: Duration::from_secs(2),
        },
        Arc::clone(&audit),
        Box::new(UnavailableApprovalPrompt),
    );
    let run_control = coordinator.client().run_control();
    let mut server = IpcServer::bind_with_approval(
        socket.clone(),
        "token".to_owned(),
        audit,
        coordinator.client(),
        PathBuf::from("/bin/true"),
    )
    .unwrap();
    server.start().unwrap();

    let request = thread::spawn(move || {
        connect_and_request(
            &socket,
            "token",
            "git",
            &["git".to_owned(), "status".to_owned()],
            Path::new("/tmp"),
        )
        .unwrap()
    });
    entered_rx.recv_timeout(Duration::from_secs(1)).unwrap();
    let kill = thread::spawn(move || run_control.request_kill(RunKillSource::Web, None).unwrap());

    if allow_reaches_gate_first {
        release_tx.send(()).unwrap();
        assert!(kill.join().unwrap());
        assert_eq!(request.join().unwrap().decision, "allow");
    } else {
        kill_rx.recv_timeout(Duration::from_secs(1)).unwrap();
        release_tx.send(()).unwrap();
        assert!(kill.join().unwrap());
        assert_eq!(request.join().unwrap().decision, "deny");
    }

    let values = values
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .clone();
    let kinds: Vec<_> = values
        .iter()
        .map(|value| value["type"].as_str().unwrap())
        .collect();
    let kill_index = kinds
        .iter()
        .position(|kind| *kind == "run.kill_requested")
        .unwrap();
    if allow_reaches_gate_first {
        let allow_index = kinds.iter().position(|kind| *kind == "tool.allow").unwrap();
        assert!(allow_index < kill_index);
    } else {
        assert!(!kinds.contains(&"tool.allow"));
    }
    server.shutdown().unwrap();
    coordinator
        .shutdown(CancelReason::SupervisorShutdown)
        .unwrap();
}

#[test]
fn kill_gate_linearizes_allow_response_before_kill_event() {
    run_gate_ordering_case(true);
}

#[test]
fn kill_gate_linearizes_kill_event_before_any_allow() {
    run_gate_ordering_case(false);
}
