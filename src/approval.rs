use crate::control::RunControl;
use crate::events::{Event, EventSink, OperatorSource, RunKillSource};
use crate::notify::Notifier;
use crate::policy::{Action, ActionTarget};
use crate::secrets::SecretVault;
use std::collections::{HashMap, VecDeque};
use std::fs::{File, OpenOptions};
use std::io::{Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

pub const DEFAULT_APPROVAL_TIMEOUT: Duration = Duration::from_secs(5 * 60);
const PROMPT_POLL_INTERVAL: Duration = Duration::from_millis(50);

#[derive(Clone, Copy, Debug)]
pub struct ApprovalConfig {
    pub timeout: Duration,
}

impl Default for ApprovalConfig {
    fn default() -> Self {
        Self {
            timeout: DEFAULT_APPROVAL_TIMEOUT,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ApprovalRequest {
    approval_id: String,
    action: Action,
    target: ActionTarget,
    display_target: Option<ActionTarget>,
    rule_id: String,
    reason: String,
    requested_at: String,
    expires_at: String,
    deadline: Instant,
}

impl ApprovalRequest {
    pub fn approval_id(&self) -> &str {
        &self.approval_id
    }
    pub fn action(&self) -> &Action {
        &self.action
    }
    pub fn target(&self) -> &ActionTarget {
        &self.target
    }
    pub fn real_git(&self) -> &Path {
        match &self.target {
            ActionTarget::Cli { executable, .. } => executable,
            ActionTarget::McpToolCall { .. } => Path::new(""),
        }
    }
    fn event_details(&self) -> (Vec<String>, String, PathBuf, Option<ActionTarget>) {
        match &self.target {
            ActionTarget::Cli {
                executable,
                argv,
                cwd,
            } => (
                argv.clone(),
                cwd.to_string_lossy().into_owned(),
                executable.clone(),
                None,
            ),
            ActionTarget::McpToolCall { .. } => (
                Vec::new(),
                String::new(),
                PathBuf::new(),
                self.display_target.clone(),
            ),
        }
    }
    pub fn rule_id(&self) -> &str {
        &self.rule_id
    }
    pub fn reason(&self) -> &str {
        &self.reason
    }
    pub fn requested_at(&self) -> &str {
        &self.requested_at
    }
    pub fn expires_at(&self) -> &str {
        &self.expires_at
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CancelReason {
    WrapperDisconnected,
    RootExited,
    SupervisorShutdown,
    RunKilled,
    TerminalFailure,
    AuditFailure,
}

impl CancelReason {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::WrapperDisconnected => "wrapper disconnected",
            Self::RootExited => "root child exited",
            Self::SupervisorShutdown => "supervisor shutdown",
            Self::RunKilled => "operator killed run",
            Self::TerminalFailure => "operator terminal failed",
            Self::AuditFailure => "control plane event write failed",
        }
    }

    fn resumes_child(&self) -> bool {
        matches!(self, Self::WrapperDisconnected | Self::SupervisorShutdown)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ApprovalState {
    Pending,
    Approved,
    Denied { reason: String },
    Killed,
    Cancelled(CancelReason),
    Expired,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OperatorDecision {
    ApproveOnce,
    Deny,
    KillRun,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ResolveError {
    NotActive,
    NotPending,
    Expired,
}

pub trait ApprovalPrompt: Send + 'static {
    fn set_vault(&mut self, _vault: Option<Arc<SecretVault>>) {}
    fn begin(&mut self, request: &ApprovalRequest) -> std::io::Result<bool>;
    fn read_decision(&mut self, wait: Duration) -> std::io::Result<Option<OperatorDecision>>;
    fn end(&mut self, resume_child: bool) -> std::io::Result<()>;
}

pub struct UnavailableApprovalPrompt;

impl ApprovalPrompt for UnavailableApprovalPrompt {
    fn begin(&mut self, _request: &ApprovalRequest) -> std::io::Result<bool> {
        Ok(false)
    }

    fn read_decision(&mut self, _wait: Duration) -> std::io::Result<Option<OperatorDecision>> {
        Ok(None)
    }

    fn end(&mut self, _resume_child: bool) -> std::io::Result<()> {
        Ok(())
    }
}

#[derive(Clone)]
struct ClaimedResolution {
    target: ApprovalState,
    source: Option<OperatorSource>,
}

struct ApprovalLifecycle {
    state: ApprovalState,
    claimed: Option<ClaimedResolution>,
}

struct ApprovalEntry {
    request: Arc<ApprovalRequest>,
    lifecycle: Mutex<ApprovalLifecycle>,
    changed: Condvar,
}

impl ApprovalEntry {
    fn state(&self) -> ApprovalState {
        self.lifecycle
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .state
            .clone()
    }

    fn claim(&self) -> Option<ClaimedResolution> {
        self.lifecycle
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .claimed
            .clone()
    }
}

#[derive(Clone)]
pub struct ApprovalHandle {
    entry: Arc<ApprovalEntry>,
}

impl ApprovalHandle {
    pub fn request(&self) -> &ApprovalRequest {
        &self.entry.request
    }
    pub fn state(&self) -> ApprovalState {
        self.entry.state()
    }
    pub fn wait_timeout(&self, timeout: Duration) -> ApprovalState {
        let deadline = Instant::now() + timeout;
        let mut lifecycle = self
            .entry
            .lifecycle
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        while matches!(lifecycle.state, ApprovalState::Pending) {
            let now = Instant::now();
            if now >= deadline {
                break;
            }
            let (next, result) = self
                .entry
                .changed
                .wait_timeout(lifecycle, deadline - now)
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            lifecycle = next;
            if result.timed_out() {
                break;
            }
        }
        lifecycle.state.clone()
    }
}

struct QueueState {
    queue: VecDeque<Arc<ApprovalEntry>>,
    entries: HashMap<String, Arc<ApprovalEntry>>,
    processing: Option<Arc<ApprovalEntry>>,
    active: Option<Arc<ApprovalEntry>>,
    shutdown: bool,
}

struct ApprovalInner {
    audit: Arc<dyn EventSink>,
    config: ApprovalConfig,
    queue: Mutex<QueueState>,
    available: Condvar,
    external_resolvers: AtomicUsize,
    run_control: RunControl,
    notifier: Mutex<Option<Arc<Notifier>>>,
}

#[derive(Clone)]
pub struct ApprovalClient {
    inner: Arc<ApprovalInner>,
}

struct ResolverRegistration {
    inner: Arc<ApprovalInner>,
}

impl Drop for ResolverRegistration {
    fn drop(&mut self) {
        self.inner.external_resolvers.fetch_sub(1, Ordering::AcqRel);
        self.inner.available.notify_all();
    }
}

#[derive(Clone)]
pub struct ApprovalResolver {
    client: ApprovalClient,
    _registration: Arc<ResolverRegistration>,
}

impl ApprovalResolver {
    pub fn resolve(
        &self,
        approval_id: &str,
        decision: OperatorDecision,
    ) -> Result<(), ResolveError> {
        self.client
            .try_resolve_active(approval_id, decision, OperatorSource::Web)
    }

    pub fn active_request(&self) -> Option<ApprovalRequest> {
        self.client.active_request()
    }

    pub fn kill_run(&self) -> std::io::Result<bool> {
        self.client.kill_run(OperatorSource::Web)
    }

    pub fn kill_requested(&self) -> bool {
        self.client.kill_requested()
    }
}

pub struct ApprovalCoordinator {
    client: ApprovalClient,
    worker: Option<JoinHandle<()>>,
}

impl ApprovalCoordinator {
    pub fn pending(config: ApprovalConfig, audit: Arc<dyn EventSink>) -> Self {
        let run_control = RunControl::new(Arc::clone(&audit));
        Self::pending_with_control(config, audit, run_control)
    }

    pub fn pending_with_control(
        config: ApprovalConfig,
        audit: Arc<dyn EventSink>,
        run_control: RunControl,
    ) -> Self {
        let inner = Arc::new(ApprovalInner {
            audit,
            config,
            queue: Mutex::new(QueueState {
                queue: VecDeque::new(),
                entries: HashMap::new(),
                processing: None,
                active: None,
                shutdown: false,
            }),
            available: Condvar::new(),
            external_resolvers: AtomicUsize::new(0),
            run_control,
            notifier: Mutex::new(None),
        });
        Self {
            client: ApprovalClient { inner },
            worker: None,
        }
    }

    pub fn new(
        config: ApprovalConfig,
        audit: Arc<dyn EventSink>,
        prompt: Box<dyn ApprovalPrompt>,
    ) -> Self {
        let mut coordinator = Self::pending(config, audit);
        coordinator.start(prompt);
        coordinator
    }

    pub fn new_with_control(
        config: ApprovalConfig,
        audit: Arc<dyn EventSink>,
        run_control: RunControl,
        prompt: Box<dyn ApprovalPrompt>,
    ) -> Self {
        let mut coordinator = Self::pending_with_control(config, audit, run_control);
        coordinator.start(prompt);
        coordinator
    }

    pub fn start(&mut self, mut prompt: Box<dyn ApprovalPrompt>) {
        assert!(
            self.worker.is_none(),
            "approval coordinator already started"
        );
        let inner = Arc::clone(&self.client.inner);
        self.worker = Some(thread::spawn(move || approval_worker(inner, &mut *prompt)));
    }

    pub fn client(&self) -> ApprovalClient {
        self.client.clone()
    }

    pub fn register_resolver(&self) -> ApprovalResolver {
        self.client.register_resolver()
    }

    pub fn set_notifier(&self, notifier: Arc<Notifier>) {
        *self
            .client
            .inner
            .notifier
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(notifier);
    }

    pub fn shutdown(&mut self, reason: CancelReason) -> std::io::Result<()> {
        self.client.cancel_all(reason);
        {
            let mut queue = self
                .client
                .inner
                .queue
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            queue.shutdown = true;
            self.client.inner.available.notify_all();
        }
        if let Some(worker) = self.worker.take() {
            worker
                .join()
                .map_err(|_| std::io::Error::other("approval coordinator thread panicked"))?;
        }
        Ok(())
    }
}

impl Drop for ApprovalCoordinator {
    fn drop(&mut self) {
        let _ = self.shutdown(CancelReason::SupervisorShutdown);
    }
}

impl ApprovalClient {
    pub fn submit(
        &self,
        action: Action,
        real_git: PathBuf,
        rule_id: String,
        reason: String,
    ) -> std::io::Result<ApprovalHandle> {
        let target = ActionTarget::Cli {
            executable: real_git,
            argv: action.argv.clone(),
            cwd: action.cwd.clone(),
        };
        self.submit_inner(action, target, rule_id, reason, None)
    }

    pub fn submit_action(
        &self,
        action: Action,
        target: ActionTarget,
        rule_id: String,
        reason: String,
        display_target: ActionTarget,
    ) -> std::io::Result<ApprovalHandle> {
        self.submit_inner(action, target, rule_id, reason, Some(display_target))
    }

    fn submit_inner(
        &self,
        action: Action,
        target: ActionTarget,
        rule_id: String,
        reason: String,
        display_target: Option<ActionTarget>,
    ) -> std::io::Result<ApprovalHandle> {
        let requested = jiff::Timestamp::now();
        let expires = requested
            .checked_add(self.inner.config.timeout)
            .unwrap_or(jiff::Timestamp::MAX);
        let request = Arc::new(ApprovalRequest {
            approval_id: format!("approval_{}", uuid::Uuid::new_v4()),
            action,
            target,
            display_target,
            rule_id,
            reason,
            requested_at: requested.to_string(),
            expires_at: expires.to_string(),
            deadline: Instant::now() + self.inner.config.timeout,
        });
        let entry = Arc::new(ApprovalEntry {
            request,
            lifecycle: Mutex::new(ApprovalLifecycle {
                state: ApprovalState::Pending,
                claimed: None,
            }),
            changed: Condvar::new(),
        });
        {
            let mut queue = self
                .inner
                .queue
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if queue.shutdown {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::BrokenPipe,
                    "approval coordinator is shut down",
                ));
            }
            if queue.entries.contains_key(entry.request.approval_id()) {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::AlreadyExists,
                    "approval ID collision",
                ));
            }
            let (argv, cwd, executable, target) = entry.request.event_details();
            self.inner.audit.emit(Event::ApprovalRequired {
                approval_id: entry.request.approval_id.clone(),
                tool: entry.request.action.tool.clone(),
                operation: entry.request.action.operation.clone(),
                argv,
                cwd,
                executable,
                target,
                rule_id: entry.request.rule_id.clone(),
                reason: entry.request.reason.clone(),
                requested_at: entry.request.requested_at.clone(),
                expires_at: entry.request.expires_at.clone(),
            })?;
            queue
                .entries
                .insert(entry.request.approval_id.clone(), Arc::clone(&entry));
            queue.queue.push_back(Arc::clone(&entry));
            self.inner.available.notify_one();
        }
        Ok(ApprovalHandle { entry })
    }

    pub fn register_resolver(&self) -> ApprovalResolver {
        self.inner.external_resolvers.fetch_add(1, Ordering::AcqRel);
        ApprovalResolver {
            client: self.clone(),
            _registration: Arc::new(ResolverRegistration {
                inner: Arc::clone(&self.inner),
            }),
        }
    }

    pub fn run_control(&self) -> RunControl {
        self.inner.run_control.clone()
    }

    pub fn active_request(&self) -> Option<ApprovalRequest> {
        self.inner
            .queue
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .active
            .as_ref()
            .filter(|entry| matches!(entry.state(), ApprovalState::Pending))
            .map(|entry| (*entry.request).clone())
    }

    pub fn cancel(&self, handle: &ApprovalHandle, reason: CancelReason) -> bool {
        let processing = {
            let queue = self
                .inner
                .queue
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            queue
                .active
                .as_ref()
                .or(queue.processing.as_ref())
                .is_some_and(|active| Arc::ptr_eq(active, &handle.entry))
        };
        if processing {
            if claim_entry(&handle.entry, ApprovalState::Cancelled(reason), None).is_err() {
                return false;
            }
            let mut lifecycle = handle
                .entry
                .lifecycle
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            while matches!(lifecycle.state, ApprovalState::Pending) {
                lifecycle = handle
                    .entry
                    .changed
                    .wait(lifecycle)
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
            }
            return true;
        }
        transition(
            &self.inner,
            &handle.entry,
            ApprovalState::Cancelled(reason),
            None,
        )
        .unwrap_or(false)
    }

    pub fn cancel_all(&self, reason: CancelReason) {
        let entries: Vec<_> = self
            .inner
            .queue
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .entries
            .values()
            .cloned()
            .collect();
        for entry in entries {
            let handle = ApprovalHandle { entry };
            let _ = self.cancel(&handle, reason.clone());
        }
        self.inner.available.notify_all();
    }

    pub fn try_resolve_active(
        &self,
        approval_id: &str,
        decision: OperatorDecision,
        source: OperatorSource,
    ) -> Result<(), ResolveError> {
        let entry = {
            let queue = self
                .inner
                .queue
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if let Some(active) = queue
                .active
                .as_ref()
                .filter(|entry| entry.request.approval_id() == approval_id)
            {
                Arc::clone(active)
            } else if let Some(known) = queue.entries.get(approval_id) {
                return match known.state() {
                    ApprovalState::Expired => Err(ResolveError::Expired),
                    ApprovalState::Pending => Err(ResolveError::NotActive),
                    _ => Err(ResolveError::NotPending),
                };
            } else {
                return Err(ResolveError::NotActive);
            }
        };
        let target = match decision {
            OperatorDecision::ApproveOnce => ApprovalState::Approved,
            OperatorDecision::Deny => ApprovalState::Denied {
                reason: "operator denied approval".to_owned(),
            },
            OperatorDecision::KillRun => ApprovalState::Killed,
        };
        claim_entry(&entry, target, Some(source))
    }

    pub fn kill_run(&self, source: OperatorSource) -> std::io::Result<bool> {
        let active = self
            .inner
            .queue
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .active
            .clone();
        if let Some(active) = active {
            return match claim_entry(&active, ApprovalState::Killed, Some(source)) {
                Ok(()) => Ok(true),
                Err(ResolveError::NotPending | ResolveError::Expired) => Ok(false),
                Err(ResolveError::NotActive) => unreachable!(),
            };
        }

        {
            let mut queue = self
                .inner
                .queue
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if queue.shutdown || self.inner.run_control.kill_requested() {
                return Ok(false);
            }
            queue.shutdown = true;
            queue.queue.clear();
        }
        self.cancel_all(CancelReason::RunKilled);
        self.inner.run_control.request_kill(source.into(), None)
    }

    pub fn kill_requested(&self) -> bool {
        self.inner.run_control.kill_requested()
    }
}

fn claim_entry(
    entry: &ApprovalEntry,
    target: ApprovalState,
    source: Option<OperatorSource>,
) -> Result<(), ResolveError> {
    let mut lifecycle = entry
        .lifecycle
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    if !matches!(lifecycle.state, ApprovalState::Pending) || lifecycle.claimed.is_some() {
        return Err(ResolveError::NotPending);
    }
    if source.is_some() && Instant::now() >= entry.request.deadline {
        lifecycle.claimed = Some(ClaimedResolution {
            target: ApprovalState::Expired,
            source: None,
        });
        entry.changed.notify_all();
        return Err(ResolveError::Expired);
    }
    lifecycle.claimed = Some(ClaimedResolution { target, source });
    entry.changed.notify_all();
    Ok(())
}

fn approval_worker(inner: Arc<ApprovalInner>, prompt: &mut dyn ApprovalPrompt) {
    loop {
        let entry = {
            let mut queue = inner
                .queue
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            while queue.queue.is_empty() && !queue.shutdown {
                queue = inner
                    .available
                    .wait(queue)
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
            }
            if queue.shutdown {
                return;
            }
            let entry = queue.queue.pop_front().expect("approval queue is nonempty");
            queue.processing = Some(Arc::clone(&entry));
            entry
        };
        if !matches!(entry.state(), ApprovalState::Pending) {
            clear_processing(&inner, &entry);
            continue;
        }
        if Instant::now() >= entry.request.deadline {
            let _ = transition(&inner, &entry, ApprovalState::Expired, None);
            clear_processing(&inner, &entry);
            continue;
        }

        let terminal_available = match prompt.begin(&entry.request) {
            Ok(available) => available,
            Err(_) => {
                let _ = transition(
                    &inner,
                    &entry,
                    ApprovalState::Cancelled(CancelReason::TerminalFailure),
                    None,
                );
                terminate_approval_queue(&inner, &entry);
                let _ = inner.run_control.request_kill(
                    RunKillSource::TerminalFailure,
                    Some(entry.request.approval_id.clone()),
                );
                return;
            }
        };

        let (argv, cwd, _, target) = entry.request.event_details();
        if inner
            .audit
            .emit(Event::ApprovalActivated {
                approval_id: entry.request.approval_id.clone(),
                tool: entry.request.action.tool.clone(),
                operation: entry.request.action.operation.clone(),
                argv,
                cwd,
                target,
                rule_id: entry.request.rule_id.clone(),
                reason: entry.request.reason.clone(),
                requested_at: entry.request.requested_at.clone(),
                expires_at: entry.request.expires_at.clone(),
            })
            .is_err()
        {
            let _ = prompt.end(false);
            let _ = transition(
                &inner,
                &entry,
                ApprovalState::Cancelled(CancelReason::AuditFailure),
                None,
            );
            terminate_approval_queue(&inner, &entry);
            let _ = inner.run_control.request_kill(
                RunKillSource::AuditFailure,
                Some(entry.request.approval_id.clone()),
            );
            return;
        }
        {
            let mut queue = inner
                .queue
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            queue.processing = None;
            queue.active = Some(Arc::clone(&entry));
            inner.available.notify_all();
        }
        if let Some(notifier) = inner
            .notifier
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone()
        {
            let summary = match &entry.request.target {
                ActionTarget::Cli { argv, .. } => argv.join(" "),
                ActionTarget::McpToolCall {
                    server, tool_name, ..
                } => format!("mcp:{server}::{tool_name}"),
            };
            notifier.notify_approval_activated(&summary, &entry.request.rule_id);
        }
        if !terminal_available && inner.external_resolvers.load(Ordering::Acquire) == 0 {
            let _ = claim_entry(
                &entry,
                ApprovalState::Denied {
                    reason: "approval required but no operator terminal is available".to_owned(),
                },
                None,
            );
        }

        let mut accepted = loop {
            if let Some(claimed) = entry.claim() {
                break claimed;
            }
            let now = Instant::now();
            if now >= entry.request.deadline {
                let _ = claim_entry(&entry, ApprovalState::Expired, None);
                continue;
            }
            if !terminal_available && inner.external_resolvers.load(Ordering::Acquire) == 0 {
                let _ = claim_entry(
                    &entry,
                    ApprovalState::Denied {
                        reason: "approval required but no operator terminal is available"
                            .to_owned(),
                    },
                    None,
                );
                continue;
            }
            let wait = PROMPT_POLL_INTERVAL.min(entry.request.deadline - now);
            if terminal_available {
                match prompt.read_decision(wait) {
                    Ok(Some(decision)) => {
                        let target = match decision {
                            OperatorDecision::ApproveOnce => ApprovalState::Approved,
                            OperatorDecision::Deny => ApprovalState::Denied {
                                reason: "operator denied approval".to_owned(),
                            },
                            OperatorDecision::KillRun => ApprovalState::Killed,
                        };
                        let _ = claim_entry(&entry, target, Some(OperatorSource::Terminal));
                    }
                    Ok(None) => {}
                    Err(_) => {
                        let _ = claim_entry(
                            &entry,
                            ApprovalState::Cancelled(CancelReason::TerminalFailure),
                            None,
                        );
                    }
                }
            } else {
                let lifecycle = entry
                    .lifecycle
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                if lifecycle.claimed.is_none() {
                    let _ = entry
                        .changed
                        .wait_timeout(lifecycle, wait)
                        .unwrap_or_else(|poisoned| poisoned.into_inner());
                }
            }
        };

        let resume_child = match &accepted.target {
            ApprovalState::Killed => false,
            ApprovalState::Cancelled(reason) => reason.resumes_child(),
            _ => true,
        };
        if prompt.end(resume_child).is_err() && !matches!(accepted.target, ApprovalState::Killed) {
            accepted = ClaimedResolution {
                target: ApprovalState::Cancelled(CancelReason::TerminalFailure),
                source: None,
            };
            let mut lifecycle = entry
                .lifecycle
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            lifecycle.claimed = Some(accepted.clone());
        }

        let kill_run = matches!(
            accepted.target,
            ApprovalState::Killed
                | ApprovalState::Cancelled(CancelReason::TerminalFailure)
                | ApprovalState::Cancelled(CancelReason::AuditFailure)
        );
        let _ = transition(&inner, &entry, accepted.target.clone(), accepted.source);
        {
            let mut queue = inner
                .queue
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if queue
                .active
                .as_ref()
                .is_some_and(|active| Arc::ptr_eq(active, &entry))
            {
                queue.active = None;
            }
            if queue
                .processing
                .as_ref()
                .is_some_and(|processing| Arc::ptr_eq(processing, &entry))
            {
                queue.processing = None;
            }
        }
        if kill_run {
            terminate_approval_queue(&inner, &entry);
            let source = match accepted.target {
                ApprovalState::Killed => accepted
                    .source
                    .expect("operator Kill has a resolution source")
                    .into(),
                ApprovalState::Cancelled(CancelReason::TerminalFailure) => {
                    RunKillSource::TerminalFailure
                }
                ApprovalState::Cancelled(CancelReason::AuditFailure) => RunKillSource::AuditFailure,
                _ => unreachable!(),
            };
            let _ = inner
                .run_control
                .request_kill(source, Some(entry.request.approval_id.clone()));
            return;
        }
    }
}

fn clear_processing(inner: &ApprovalInner, entry: &ApprovalEntry) {
    let mut queue = inner
        .queue
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    if queue
        .processing
        .as_ref()
        .is_some_and(|processing| std::ptr::eq(Arc::as_ref(processing), entry))
    {
        queue.processing = None;
    }
}

fn terminate_approval_queue(inner: &ApprovalInner, current: &ApprovalEntry) {
    let queued = {
        let mut queue = inner
            .queue
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        queue.shutdown = true;
        queue.queue.clear();
        let current_id = current.request.approval_id();
        queue
            .entries
            .values()
            .filter(|entry| entry.request.approval_id() != current_id)
            .cloned()
            .collect::<Vec<_>>()
    };
    for entry in queued {
        let _ = transition(
            inner,
            &entry,
            ApprovalState::Cancelled(CancelReason::RunKilled),
            None,
        );
    }
    inner.available.notify_all();
}

fn transition(
    inner: &ApprovalInner,
    entry: &ApprovalEntry,
    target: ApprovalState,
    source: Option<OperatorSource>,
) -> std::io::Result<bool> {
    let mut lifecycle = entry
        .lifecycle
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    if !matches!(lifecycle.state, ApprovalState::Pending) {
        return Ok(false);
    }
    let event = match &target {
        ApprovalState::Pending => return Ok(false),
        ApprovalState::Approved => Event::ApprovalApproved {
            approval_id: entry.request.approval_id.clone(),
            source: source.expect("operator approval has a resolution source"),
        },
        ApprovalState::Denied { reason } => Event::ApprovalDenied {
            approval_id: entry.request.approval_id.clone(),
            reason: reason.clone(),
            source,
        },
        ApprovalState::Killed => Event::ApprovalKilled {
            approval_id: entry.request.approval_id.clone(),
            source: source.expect("operator Kill has a resolution source"),
        },
        ApprovalState::Cancelled(reason) => Event::ApprovalCancelled {
            approval_id: entry.request.approval_id.clone(),
            reason: reason.as_str().to_owned(),
        },
        ApprovalState::Expired => Event::ApprovalExpired {
            approval_id: entry.request.approval_id.clone(),
        },
    };
    if let Err(error) = inner.audit.emit(event) {
        lifecycle.state = ApprovalState::Cancelled(CancelReason::AuditFailure);
        entry.changed.notify_all();
        return Err(error);
    }
    if !matches!(target, ApprovalState::Approved) {
        if let Err(error) = inner.audit.emit(Event::ToolDeny {
            tool: entry.request.action.tool.clone(),
            operation: entry.request.action.operation.clone(),
            rule_id: entry.request.rule_id.clone(),
            reason: match &target {
                ApprovalState::Denied { reason } => reason.clone(),
                ApprovalState::Expired => "approval request expired".to_owned(),
                ApprovalState::Killed => "operator killed run".to_owned(),
                ApprovalState::Cancelled(reason) => reason.as_str().to_owned(),
                ApprovalState::Pending | ApprovalState::Approved => unreachable!(),
            },
            approval_id: Some(entry.request.approval_id.clone()),
        }) {
            lifecycle.state = ApprovalState::Cancelled(CancelReason::AuditFailure);
            entry.changed.notify_all();
            return Err(error);
        }
    }
    lifecycle.state = target;
    entry.changed.notify_all();
    Ok(true)
}
pub struct TtyApprovalPrompt {
    tty: Option<File>,
    supervisor_pgid: libc::pid_t,
    child_pgid: libc::pid_t,
    response: Vec<u8>,
    response_overflow: bool,
    active: bool,
    vault: Option<Arc<SecretVault>>,
}

impl TtyApprovalPrompt {
    pub fn new(child_pgid: libc::pid_t) -> Self {
        let supervisor_pgid = unsafe { libc::getpgrp() };
        let tty = OpenOptions::new()
            .read(true)
            .write(true)
            .custom_flags(libc::O_CLOEXEC | libc::O_NOCTTY | libc::O_NONBLOCK)
            .open("/dev/tty")
            .ok()
            .filter(|file| unsafe { libc::isatty(file.as_raw_fd()) } == 1)
            .filter(|file| unsafe { libc::tcgetpgrp(file.as_raw_fd()) } == supervisor_pgid)
            .and_then(|file| {
                if set_foreground(file.as_raw_fd(), child_pgid).is_ok()
                    && signal_group(child_pgid, libc::SIGCONT).is_ok()
                {
                    Some(file)
                } else {
                    let _ = set_foreground(file.as_raw_fd(), supervisor_pgid);
                    None
                }
            });
        Self {
            tty,
            supervisor_pgid,
            child_pgid,
            response: Vec::with_capacity(16),
            response_overflow: false,
            active: false,
            vault: None,
        }
    }

    fn write_prompt(&mut self, request: &ApprovalRequest) -> std::io::Result<()> {
        let tty = self.tty.as_mut().expect("terminal availability checked");
        let redact = |text: &str| {
            let text = match &self.vault {
                Some(vault) => vault.redact(text),
                None => text.to_owned(),
            };
            text.chars().flat_map(|ch| {
                if ch.is_control() || matches!(ch, '\u{061c}' | '\u{200e}' | '\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}') {
                    ch.escape_unicode().collect::<String>()
                } else {
                    ch.to_string()
                }.chars().collect::<Vec<_>>()
            }).collect::<String>()
        };
        writeln!(tty, "\nLEGIRON APPROVAL")?;
        match request.display_target.as_ref().unwrap_or(&request.target) {
            ActionTarget::Cli { argv, cwd, .. } => {
                writeln!(tty, "  {}", redact(&argv.join(" ")))?;
                writeln!(tty, "  cwd:  {}", redact(&cwd.to_string_lossy()))?;
            }
            ActionTarget::McpToolCall {
                server,
                tool_name,
                canonical_args,
                args_sha256,
            } if request.display_target.is_some() => {
                let safe_args = redact(canonical_args);
                let preview: String = safe_args.chars().take(512).collect();
                writeln!(tty, "  mcp:{}::{}", redact(server), redact(tool_name))?;
                writeln!(
                    tty,
                    "  args: {preview}{}",
                    if safe_args.chars().count() > 512 {
                        "…"
                    } else {
                        ""
                    }
                )?;
                writeln!(
                    tty,
                    "  sha256: {}",
                    redact(args_sha256.get(..12).unwrap_or(args_sha256))
                )?;
            }
            ActionTarget::McpToolCall { .. } => {}
        }
        writeln!(tty, "  rule: {}", redact(&request.rule_id))?;
        writeln!(tty, "  [a] approve once  [d] deny  [k] kill run")?;
        tty.flush()
    }
}

impl ApprovalPrompt for TtyApprovalPrompt {
    fn set_vault(&mut self, vault: Option<Arc<SecretVault>>) {
        self.vault = vault;
    }

    fn begin(&mut self, request: &ApprovalRequest) -> std::io::Result<bool> {
        signal_group(self.child_pgid, libc::SIGSTOP)?;
        self.active = true;
        let Some(tty) = self.tty.as_ref() else {
            return Ok(false);
        };
        if let Err(error) = set_foreground(tty.as_raw_fd(), self.supervisor_pgid) {
            let _ = signal_group(self.child_pgid, libc::SIGCONT);
            return Err(error);
        }
        // A read issued while the child was foreground can remain queued after
        // tcsetpgrp. Briefly resume it in the background so the kernel applies
        // SIGTTIN, then stop the managed group before accepting operator input.
        signal_group(self.child_pgid, libc::SIGCONT)?;
        thread::sleep(Duration::from_millis(20));
        signal_group(self.child_pgid, libc::SIGSTOP)?;
        if unsafe { libc::tcflush(tty.as_raw_fd(), libc::TCIFLUSH) } != 0 {
            let error = std::io::Error::last_os_error();
            let _ = set_foreground(tty.as_raw_fd(), self.child_pgid);
            let _ = signal_group(self.child_pgid, libc::SIGCONT);
            return Err(error);
        }
        self.response.clear();
        self.response_overflow = false;
        self.write_prompt(request)?;
        Ok(true)
    }

    fn read_decision(&mut self, wait: Duration) -> std::io::Result<Option<OperatorDecision>> {
        let tty = self.tty.as_mut().expect("active prompt has a terminal");
        let timeout = i32::try_from(wait.as_millis()).unwrap_or(i32::MAX);
        let mut descriptor = libc::pollfd {
            fd: tty.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        let ready = unsafe { libc::poll(&mut descriptor, 1, timeout) };
        if ready < 0 {
            return Err(std::io::Error::last_os_error());
        }
        if ready == 0 {
            return Ok(None);
        }
        let mut bytes = [0_u8; 64];
        match tty.read(&mut bytes) {
            Ok(0) => Err(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "operator terminal closed",
            )),
            Ok(count) => {
                for byte in &bytes[..count] {
                    if matches!(*byte, b'\n' | b'\r') {
                        let decision = if self.response_overflow {
                            None
                        } else {
                            normalized_decision(&self.response)
                        };
                        self.response.clear();
                        self.response_overflow = false;
                        return Ok(decision);
                    }
                    if self.response.len() < 64 {
                        self.response.push(*byte);
                    } else {
                        self.response_overflow = true;
                    }
                }
                Ok(None)
            }
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => Ok(None),
            Err(error) => Err(error),
        }
    }

    fn end(&mut self, resume_child: bool) -> std::io::Result<()> {
        if !self.active {
            return Ok(());
        }
        let result = if let Some(tty) = self.tty.as_ref() {
            if resume_child {
                set_foreground(tty.as_raw_fd(), self.child_pgid)
                    .and_then(|()| signal_group(self.child_pgid, libc::SIGCONT))
            } else {
                set_foreground(tty.as_raw_fd(), self.supervisor_pgid)
            }
        } else if resume_child {
            signal_group(self.child_pgid, libc::SIGCONT)
        } else {
            Ok(())
        };
        if result.is_ok() {
            self.active = false;
        }
        result
    }
}
fn normalized_decision(response: &[u8]) -> Option<OperatorDecision> {
    let start = response
        .iter()
        .position(|byte| !byte.is_ascii_whitespace())?;
    let end = response
        .iter()
        .rposition(|byte| !byte.is_ascii_whitespace())?
        + 1;
    match &response[start..end] {
        [b'a'] | [b'A'] => Some(OperatorDecision::ApproveOnce),
        [b'd'] | [b'D'] => Some(OperatorDecision::Deny),
        [b'k'] | [b'K'] => Some(OperatorDecision::KillRun),
        _ => None,
    }
}

impl Drop for TtyApprovalPrompt {
    fn drop(&mut self) {
        if self.active {
            if let Some(tty) = &self.tty {
                let _ = set_foreground(tty.as_raw_fd(), self.supervisor_pgid);
            }
            let _ = signal_group(self.child_pgid, libc::SIGCONT);
        }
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

fn set_foreground(fd: libc::c_int, pgid: libc::pid_t) -> std::io::Result<()> {
    unsafe {
        let mut blocked: libc::sigset_t = std::mem::zeroed();
        let mut previous: libc::sigset_t = std::mem::zeroed();
        let mask_error = libc::sigemptyset(&mut blocked);
        if mask_error != 0 || libc::sigaddset(&mut blocked, libc::SIGTTOU) != 0 {
            return Err(std::io::Error::last_os_error());
        }
        let block_error = libc::pthread_sigmask(libc::SIG_BLOCK, &blocked, &mut previous);
        if block_error != 0 {
            return Err(std::io::Error::from_raw_os_error(block_error));
        }
        let result = if libc::tcsetpgrp(fd, pgid) == 0 {
            Ok(())
        } else {
            Err(std::io::Error::last_os_error())
        };
        let restore = libc::pthread_sigmask(libc::SIG_SETMASK, &previous, std::ptr::null_mut());
        if result.is_ok() && restore != 0 {
            return Err(std::io::Error::from_raw_os_error(restore));
        }
        result
    }
}

#[cfg(test)]
mod prompt_redaction_tests {
    use super::*;
    use std::io::Read;

    #[test]
    fn git_prompt_redacts_vault_secrets_without_changing_authorized_action() {
        let file = tempfile::tempfile().unwrap();
        let mut output = file.try_clone().unwrap();
        let raw = ActionTarget::Cli {
            executable: "/usr/bin/git".into(),
            argv: vec!["git".into(), "push".into(), "secret-value".into()],
            cwd: "/tmp/secret-value".into(),
        };
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("secret");
        std::fs::write(&path, "secret-value").unwrap();
        let vault = Arc::new(
            SecretVault::load(&HashMap::from([(
                "token".into(),
                crate::policy::SecretSpec {
                    source: "file".into(),
                    var: None,
                    path: Some(path),
                    command: None,
                    args: Vec::new(),
                    service: None,
                    account: None,
                    timeout_secs: 10,
                    scrub_from_child: true,
                },
            )]))
            .unwrap(),
        );
        let request = ApprovalRequest {
            approval_id: "approval".into(),
            action: Action {
                tool: "git".into(),
                operation: "push".into(),
                argv: vec!["git".into(), "push".into(), "secret-value".into()],
                cwd: "/tmp/secret-value".into(),
            },
            target: raw.clone(),
            display_target: None,
            rule_id: "git.push".into(),
            reason: String::new(),
            requested_at: String::new(),
            expires_at: String::new(),
            deadline: Instant::now(),
        };
        let mut prompt = TtyApprovalPrompt {
            tty: Some(file),
            supervisor_pgid: 0,
            child_pgid: 0,
            response: Vec::new(),
            response_overflow: false,
            active: false,
            vault: Some(vault),
        };
        prompt.write_prompt(&request).unwrap();
        use std::io::Seek;
        output.rewind().unwrap();
        let mut text = String::new();
        output.read_to_string(&mut text).unwrap();
        assert!(!text.contains("secret-value"));
        assert!(text.contains("[REDACTED_SECRET]"));
        assert_eq!(request.target(), &raw);
    }
}
