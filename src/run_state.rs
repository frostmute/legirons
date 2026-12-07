use crate::events::{EnforcementManifest, Event, EventRecord, RunMetadata};
use crate::policy::ActionTarget;
use serde::Serialize;
use std::collections::VecDeque;

pub const MAX_LIVE_ACTIVITY: usize = 200;
const MAX_ACTIVITY_SUMMARY_BYTES: usize = 512;

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case", tag = "kind")]
pub enum RunStatus {
    Starting,
    Running,
    KillRequested,
    Exited {
        status: String,
        exit_code: Option<i32>,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum AuditHealth {
    Healthy,
    Failed,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct PendingApprovalView {
    pub approval_id: String,
    pub tool: String,
    pub operation: String,
    pub argv: Vec<String>,
    pub cwd: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub target: Option<ActionTarget>,
    pub rule_id: String,
    pub reason: String,
    pub requested_at: String,
    pub expires_at: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct ActivityItem {
    pub seq: u64,
    pub ts: String,
    #[serde(rename = "type")]
    pub event_type: String,
    pub summary: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub outcome: Option<String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct RunState {
    pub run_id: String,
    pub command: String,
    pub args: Vec<String>,
    pub pid: Option<u32>,
    pub cwd: String,
    pub started_at: String,
    pub status: RunStatus,
    pub audit_health: AuditHealth,
    pub pending_approval: Option<PendingApprovalView>,
    pub enforcement_manifest: EnforcementManifest,
    pub activity: VecDeque<ActivityItem>,
    #[serde(skip)]
    pub next_activity_seq: u64,
}

pub type RunStateSnapshot = RunState;

impl RunState {
    pub fn new(metadata: &RunMetadata) -> Self {
        Self {
            run_id: metadata.run_id.clone(),
            command: metadata.command.clone(),
            args: metadata.args.clone(),
            pid: None,
            cwd: metadata.cwd.clone(),
            started_at: metadata.start_ts.clone(),
            status: RunStatus::Starting,
            audit_health: AuditHealth::Healthy,
            pending_approval: None,
            enforcement_manifest: metadata.enforcement.clone(),
            activity: VecDeque::with_capacity(MAX_LIVE_ACTIVITY),
            next_activity_seq: 0,
        }
    }

    pub fn snapshot(&self) -> RunStateSnapshot {
        self.clone()
    }

    pub fn apply(&mut self, record: &EventRecord) {
        match &record.event {
            Event::ProcessStart { pid, .. } => {
                self.pid = Some(*pid);
                self.status = RunStatus::Running;
            }
            Event::ApprovalActivated {
                approval_id,
                tool,
                operation,
                argv,
                cwd,
                target,
                rule_id,
                reason,
                requested_at,
                expires_at,
            } => {
                self.pending_approval = Some(PendingApprovalView {
                    approval_id: approval_id.clone(),
                    tool: tool.clone(),
                    operation: operation.clone(),
                    argv: argv.clone(),
                    cwd: cwd.clone(),
                    target: target.clone(),
                    rule_id: rule_id.clone(),
                    reason: reason.clone(),
                    requested_at: requested_at.clone(),
                    expires_at: expires_at.clone(),
                });
            }
            Event::ApprovalApproved { approval_id, .. }
            | Event::ApprovalDenied { approval_id, .. }
            | Event::ApprovalKilled { approval_id, .. }
            | Event::ApprovalExpired { approval_id }
            | Event::ApprovalCancelled { approval_id, .. } => {
                if self
                    .pending_approval
                    .as_ref()
                    .is_some_and(|pending| pending.approval_id == *approval_id)
                {
                    self.pending_approval = None;
                }
            }
            Event::RunKillRequested { .. } => self.status = RunStatus::KillRequested,
            Event::ProcessExit {
                status, exit_code, ..
            } => {
                self.status = RunStatus::Exited {
                    status: status.clone(),
                    exit_code: *exit_code,
                };
            }
            _ => {}
        }

        let (event_type, summary, outcome) = activity_fields(&record.event);
        let summary = truncate_utf8(summary, MAX_ACTIVITY_SUMMARY_BYTES);
        let item = ActivityItem {
            seq: self.next_activity_seq,
            ts: record.ts.clone(),
            event_type: event_type.to_owned(),
            summary,
            outcome: outcome.map(str::to_owned),
        };
        self.next_activity_seq = self.next_activity_seq.saturating_add(1);
        if self.activity.len() == MAX_LIVE_ACTIVITY {
            self.activity.pop_front();
        }
        self.activity.push_back(item);
    }
}

fn activity_fields(event: &Event) -> (&'static str, String, Option<&'static str>) {
    match event {
        Event::ProcessStart { command, .. } => ("process.start", command.clone(), None),
        Event::ProcessExit { status, .. } => ("process.exit", status.clone(), None),
        Event::ProcessSignal { signal } => ("process.signal", signal.clone(), None),
        Event::ToolRequest { argv, .. } => ("tool.request", argv.join(" "), None),
        Event::ToolAllow {
            tool, operation, ..
        } => ("tool.allow", format!("{tool} {operation}"), Some("allow")),
        Event::McpCompleted { outcome, .. } => ("mcp.completed", outcome.clone(), None),
        Event::ToolDeny {
            tool, operation, ..
        } => ("tool.deny", format!("{tool} {operation}"), Some("deny")),
        Event::ApprovalRequired { argv, target, .. } => (
            "approval.required",
            approval_summary(argv, target.as_ref()),
            Some("queued"),
        ),
        Event::ApprovalActivated { argv, target, .. } => (
            "approval.activated",
            approval_summary(argv, target.as_ref()),
            Some("approval"),
        ),
        Event::ApprovalApproved { approval_id, .. } => {
            ("approval.approved", approval_id.clone(), Some("approved"))
        }
        Event::ApprovalDenied { approval_id, .. } => {
            ("approval.denied", approval_id.clone(), Some("denied"))
        }
        Event::ApprovalKilled { approval_id, .. } => {
            ("approval.killed", approval_id.clone(), Some("killed"))
        }
        Event::ApprovalExpired { approval_id } => {
            ("approval.expired", approval_id.clone(), Some("expired"))
        }
        Event::ApprovalCancelled { approval_id, .. } => {
            ("approval.cancelled", approval_id.clone(), Some("cancelled"))
        }
        Event::RunKillRequested { .. } => (
            "run.kill_requested",
            "run termination requested".to_owned(),
            Some("kill"),
        ),
        Event::SupervisorDescendantDetected { process_group } => (
            "supervisor.descendant_detected",
            format!("process group {process_group}"),
            None,
        ),
        Event::SupervisorCleanup {
            process_group,
            signal,
            result,
        } => (
            "supervisor.cleanup",
            format!("process group {process_group}: {signal} {result}"),
            None,
        ),
    }
}

fn approval_summary(argv: &[String], target: Option<&ActionTarget>) -> String {
    match target {
        Some(ActionTarget::McpToolCall {
            server, tool_name, ..
        }) => {
            format!("mcp:{server}::{tool_name}")
        }
        _ => argv.join(" "),
    }
}

fn truncate_utf8(mut value: String, limit: usize) -> String {
    if value.len() <= limit {
        return value;
    }
    let mut end = limit.saturating_sub(3);
    while !value.is_char_boundary(end) {
        end -= 1;
    }
    value.truncate(end);
    value.push_str("...");
    value
}
