use crate::policy::ActionTarget;
use crate::run_state::RunState;
use crate::secrets::SecretVault;
use serde::{Deserialize, Serialize};
use std::fs::{File, OpenOptions};
use std::io::Write;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

#[derive(Debug, Clone, Copy, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum EnforcementLevel {
    Observe,
    Cooperative,
    Enforced,
}

#[derive(Debug, Clone, Serialize)]
pub struct EnforcementCapability {
    pub level: EnforcementLevel,
    pub mechanism: &'static str,
    pub scope: &'static str,
}

#[derive(Debug, Clone, Serialize)]
pub struct EnforcementManifest {
    pub audit: EnforcementCapability,
    pub git: EnforcementCapability,
    #[serde(default, skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    pub cli_tools: std::collections::BTreeMap<String, EnforcementCapability>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mcp_http_proxy: Option<EnforcementCapability>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub credential_broker: Option<EnforcementCapability>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub isolation: Option<EnforcementCapability>,
    pub process_lifecycle: EnforcementCapability,
    pub process_group_cleanup: EnforcementCapability,
}

impl Default for EnforcementManifest {
    fn default() -> Self {
        Self {
            audit: EnforcementCapability {
                level: EnforcementLevel::Observe,
                mechanism: "local_jsonl",
                scope: "events emitted by LegIrons",
            },
            git: EnforcementCapability {
                level: EnforcementLevel::Cooperative,
                mechanism: "managed_path_wrapper",
                scope: "git resolved through the supplied child PATH",
            },
            cli_tools: std::collections::BTreeMap::new(),
            mcp_http_proxy: None,
            credential_broker: None,
            isolation: None,
            process_lifecycle: EnforcementCapability {
                level: EnforcementLevel::Enforced,
                mechanism: "direct_child_launch_wait",
                scope: "root child",
            },
            process_group_cleanup: EnforcementCapability {
                level: EnforcementLevel::Enforced,
                mechanism: "unix_process_group_signaling",
                scope: "members remaining in the original process group",
            },
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum OperatorSource {
    Terminal,
    Web,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RunKillSource {
    Terminal,
    Web,
    TerminalFailure,
    AuditFailure,
}

impl From<OperatorSource> for RunKillSource {
    fn from(source: OperatorSource) -> Self {
        match source {
            OperatorSource::Terminal => Self::Terminal,
            OperatorSource::Web => Self::Web,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type")]
pub enum Event {
    #[serde(rename = "process.start")]
    ProcessStart {
        pid: u32,
        command: String,
        cwd: String,
    },
    #[serde(rename = "process.exit")]
    ProcessExit {
        pid: u32,
        status: String,
        exit_code: Option<i32>,
    },
    #[serde(rename = "process.signal")]
    ProcessSignal { signal: String },
    #[serde(rename = "tool.request")]
    ToolRequest {
        tool: String,
        operation: String,
        argv: Vec<String>,
        cwd: String,
    },
    #[serde(rename = "tool.allow")]
    ToolAllow {
        tool: String,
        operation: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        approval_id: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        request_id: Option<String>,
    },
    #[serde(rename = "mcp.completed")]
    McpCompleted {
        request_id: String,
        elapsed_ms: u64,
        outcome: String,
    },
    #[serde(rename = "tool.deny")]
    ToolDeny {
        tool: String,
        operation: String,
        rule_id: String,
        reason: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        approval_id: Option<String>,
    },
    #[serde(rename = "approval.required")]
    ApprovalRequired {
        approval_id: String,
        tool: String,
        operation: String,
        argv: Vec<String>,
        cwd: String,
        executable: PathBuf,
        #[serde(skip_serializing_if = "Option::is_none", default)]
        target: Option<ActionTarget>,
        rule_id: String,
        reason: String,
        requested_at: String,
        expires_at: String,
    },
    #[serde(rename = "approval.activated")]
    ApprovalActivated {
        approval_id: String,
        tool: String,
        operation: String,
        argv: Vec<String>,
        cwd: String,
        #[serde(skip_serializing_if = "Option::is_none", default)]
        target: Option<ActionTarget>,
        rule_id: String,
        reason: String,
        requested_at: String,
        expires_at: String,
    },
    #[serde(rename = "approval.approved")]
    ApprovalApproved {
        approval_id: String,
        source: OperatorSource,
    },
    #[serde(rename = "approval.denied")]
    ApprovalDenied {
        approval_id: String,
        reason: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        source: Option<OperatorSource>,
    },
    #[serde(rename = "approval.killed")]
    ApprovalKilled {
        approval_id: String,
        source: OperatorSource,
    },
    #[serde(rename = "approval.expired")]
    ApprovalExpired { approval_id: String },
    #[serde(rename = "approval.cancelled")]
    ApprovalCancelled { approval_id: String, reason: String },
    #[serde(rename = "run.kill_requested")]
    RunKillRequested {
        source: RunKillSource,
        #[serde(skip_serializing_if = "Option::is_none")]
        approval_id: Option<String>,
    },
    #[serde(rename = "supervisor.descendant_detected")]
    SupervisorDescendantDetected { process_group: i32 },
    #[serde(rename = "supervisor.cleanup")]
    SupervisorCleanup {
        process_group: i32,
        signal: String,
        result: String,
    },
}

#[derive(Clone, Serialize)]
pub struct RunMetadata {
    pub run_id: String,
    pub command: String,
    pub args: Vec<String>,
    pub cwd: String,
    pub start_ts: String,
    pub enforcement: EnforcementManifest,
}

#[derive(Clone, Debug, Serialize)]
pub struct EventRecord {
    pub ts: String,
    pub run_id: String,
    #[serde(flatten)]
    pub event: Event,
}

struct EventWriterState {
    file: File,
    poisoned: bool,
}

struct EventWriterInner {
    run_dir: PathBuf,
    run_id: String,
    vault: Option<Arc<SecretVault>>,
    state: Mutex<EventWriterState>,
}

#[derive(Clone)]
pub struct EventWriter {
    inner: Arc<EventWriterInner>,
}

impl EventWriter {
    pub fn new(run_dir: PathBuf, run_id: String) -> std::io::Result<Self> {
        Self::new_with_vault(run_dir, run_id, None)
    }

    pub fn new_with_vault(
        run_dir: PathBuf,
        run_id: String,
        vault: Option<Arc<SecretVault>>,
    ) -> std::io::Result<Self> {
        let file = create_private_file(run_dir.join("events.jsonl"))?;
        File::open(&run_dir)?.sync_all()?;
        Ok(Self {
            inner: Arc::new(EventWriterInner {
                run_dir,
                run_id,
                vault,
                state: Mutex::new(EventWriterState {
                    file,
                    poisoned: false,
                }),
            }),
        })
    }

    pub fn write_metadata(&self, metadata: &RunMetadata) -> std::io::Result<()> {
        let bytes = serde_json::to_vec_pretty(metadata)
            .map_err(|error| std::io::Error::new(std::io::ErrorKind::InvalidData, error))?;
        let mut file = create_private_file(self.inner.run_dir.join("metadata.json"))?;
        file.write_all(&bytes)
    }

    pub fn record(&self, event: Event) -> std::io::Result<EventRecord> {
        let mut state = self
            .inner
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if state.poisoned {
            return Err(std::io::Error::other(
                "event writer is permanently unavailable after an earlier failure",
            ));
        }

        let event = if let Some(vault) = &self.inner.vault {
            let mut value = serde_json::to_value(event)
                .map_err(|error| std::io::Error::new(std::io::ErrorKind::InvalidData, error))?;
            redact_json(&mut value, vault);
            serde_json::from_value(value)
                .map_err(|error| std::io::Error::new(std::io::ErrorKind::InvalidData, error))?
        } else {
            event
        };
        let record = EventRecord {
            ts: jiff::Timestamp::now().to_string(),
            run_id: self.inner.run_id.clone(),
            event,
        };
        let result = (|| {
            let mut bytes = serde_json::to_vec(&record)
                .map_err(|error| std::io::Error::new(std::io::ErrorKind::InvalidData, error))?;
            bytes.push(b'\n');
            state.file.write_all(&bytes)?;
            state.file.sync_data()
        })();
        if let Err(error) = result {
            state.poisoned = true;
            return Err(error);
        }
        Ok(record)
    }

    pub fn emit(&self, event: Event) -> std::io::Result<()> {
        self.record(event).map(|_| ())
    }
}

pub trait EventSink: Send + Sync {
    fn emit(&self, event: Event) -> std::io::Result<()>;
}

impl EventSink for EventWriter {
    fn emit(&self, event: Event) -> std::io::Result<()> {
        EventWriter::emit(self, event)
    }
}

struct EventRecorderInner {
    writer: EventWriter,
    run_state: Arc<Mutex<RunState>>,
    serial: Mutex<()>,
}

#[derive(Clone)]
pub struct EventRecorder {
    inner: Arc<EventRecorderInner>,
}

impl EventRecorder {
    pub fn new(writer: EventWriter, run_state: Arc<Mutex<RunState>>) -> Self {
        Self {
            inner: Arc::new(EventRecorderInner {
                writer,
                run_state,
                serial: Mutex::new(()),
            }),
        }
    }

    pub fn run_state(&self) -> Arc<Mutex<RunState>> {
        Arc::clone(&self.inner.run_state)
    }
}

impl EventSink for EventRecorder {
    fn emit(&self, event: Event) -> std::io::Result<()> {
        let _serial = self
            .inner
            .serial
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let record = match self.inner.writer.record(event) {
            Ok(record) => record,
            Err(error) => {
                self.inner
                    .run_state
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner())
                    .audit_health = crate::run_state::AuditHealth::Failed;
                return Err(error);
            }
        };
        self.inner
            .run_state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .apply(&record);
        Ok(())
    }
}

fn redact_json(value: &mut serde_json::Value, vault: &SecretVault) {
    match value {
        serde_json::Value::String(text) => *text = vault.redact(text),
        serde_json::Value::Array(values) => {
            for value in values {
                redact_json(value, vault);
            }
        }
        serde_json::Value::Object(values) => {
            for (key, value) in values.iter_mut() {
                // These are serde enum tags, not user-provided payload strings.
                if key != "type" && key != "source" {
                    redact_json(value, vault);
                }
            }
        }
        _ => {}
    }
}

fn create_private_file(path: PathBuf) -> std::io::Result<File> {
    let file = OpenOptions::new()
        .append(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)?;
    file.set_permissions(std::fs::Permissions::from_mode(0o600))?;
    Ok(file)
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::{EnforcementManifest, Event, EventRecorder, EventSink, EventWriter, RunMetadata};
    use crate::run_state::RunState;
    use std::fs::{File, OpenOptions};
    use std::sync::{Arc, Mutex};
    use tempfile::TempDir;

    #[test]
    fn redaction_preserves_event_discriminators_and_redacts_payloads() {
        use crate::policy::SecretSpec;
        use crate::secrets::SecretVault;
        use std::collections::HashMap;

        let temp = TempDir::new().unwrap();
        let event_secret = temp.path().join("event-secret");
        let source_secret = temp.path().join("source-secret");
        std::fs::write(&event_secret, "process.start").unwrap();
        std::fs::write(&source_secret, "terminal").unwrap();
        let spec = |path| SecretSpec {
            source: "file".into(),
            var: None,
            path: Some(path),
            command: None,
            args: Vec::new(),
            service: None,
            account: None,
            timeout_secs: 10,
            scrub_from_child: true,
        };
        let vault = Arc::new(
            SecretVault::load(&HashMap::from([
                ("event".into(), spec(event_secret)),
                ("source".into(), spec(source_secret)),
            ]))
            .unwrap(),
        );
        let writer =
            EventWriter::new_with_vault(temp.path().to_path_buf(), "run".into(), Some(vault))
                .unwrap();
        let record = writer
            .record(Event::ProcessStart {
                pid: 1,
                command: "process.start terminal".into(),
                cwd: "/tmp".into(),
            })
            .unwrap();
        assert!(
            matches!(record.event, Event::ProcessStart { ref command, .. }
            if command == "[REDACTED_SECRET] [REDACTED_SECRET]")
        );
        writer
            .record(Event::ApprovalApproved {
                approval_id: "approval".into(),
                source: super::OperatorSource::Terminal,
            })
            .unwrap();
        let lines = std::fs::read_to_string(temp.path().join("events.jsonl")).unwrap();
        assert!(lines.contains("\"type\":\"process.start\""));
        assert!(lines.contains("\"source\":\"terminal\""));
    }

    #[test]
    fn a_durable_write_failure_permanently_poisons_the_writer() {
        let temp = TempDir::new().unwrap();
        let writer = EventWriter::new(temp.path().to_path_buf(), "poison-run".to_owned()).unwrap();
        {
            let mut state = writer
                .inner
                .state
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            state.file = OpenOptions::new().write(true).open("/dev/full").unwrap();
        }
        assert!(writer
            .emit(Event::ProcessSignal {
                signal: "first".to_owned(),
            })
            .is_err());

        let recovery = temp.path().join("recovery");
        {
            let mut state = writer
                .inner
                .state
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            state.file = File::create(&recovery).unwrap();
        }
        assert!(writer
            .emit(Event::ProcessSignal {
                signal: "second".to_owned(),
            })
            .is_err());
        assert_eq!(std::fs::metadata(recovery).unwrap().len(), 0);
    }

    #[test]
    fn failed_durable_record_never_reaches_live_state() {
        use crate::approval::{ApprovalConfig, ApprovalCoordinator};
        use crate::console::OperatorServer;
        use std::io::{Read, Write};
        use std::net::TcpStream;

        let temp = TempDir::new().unwrap();
        let metadata = RunMetadata {
            run_id: "live-poison".to_owned(),
            command: "true".to_owned(),
            args: Vec::new(),
            cwd: "/tmp".to_owned(),
            start_ts: "2026-09-03T00:00:00Z".to_owned(),
            enforcement: EnforcementManifest::default(),
        };
        let writer = EventWriter::new(temp.path().to_path_buf(), metadata.run_id.clone()).unwrap();
        let run_state = Arc::new(Mutex::new(RunState::new(&metadata)));
        let recorder = EventRecorder::new(writer.clone(), Arc::clone(&run_state));
        let audit: Arc<dyn EventSink> = Arc::new(recorder.clone());
        let coordinator = ApprovalCoordinator::pending(ApprovalConfig::default(), audit);
        let mut server =
            OperatorServer::bind(Arc::clone(&run_state), coordinator.register_resolver()).unwrap();
        server.start().unwrap();
        let url = server.operator_url();
        let token = url.split_once("#token=").unwrap().1;
        let fetch_health = || {
            let mut stream = TcpStream::connect(server.local_addr()).unwrap();
            write!(stream, "GET /api/v1/state HTTP/1.1\r\nHost: {}\r\nAuthorization: Bearer {token}\r\nConnection: close\r\n\r\n", server.local_addr()).unwrap();
            let mut response = String::new();
            stream.read_to_string(&mut response).unwrap();
            let (headers, body) = response.split_once("\r\n\r\n").unwrap();
            assert!(headers.starts_with("HTTP/1.1 200"));
            serde_json::from_str::<serde_json::Value>(body).unwrap()["audit_health"].clone()
        };
        assert_eq!(fetch_health(), "healthy");
        {
            let mut state = writer
                .inner
                .state
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            state.file = OpenOptions::new().write(true).open("/dev/full").unwrap();
        }
        assert!(recorder
            .emit(Event::ProcessSignal {
                signal: "not-durable".to_owned(),
            })
            .is_err());
        assert!(run_state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .activity
            .is_empty());
        assert_eq!(
            serde_json::to_value(run_state.lock().unwrap().snapshot()).unwrap()["audit_health"],
            "failed"
        );
        assert_eq!(fetch_health(), "failed");
        assert!(recorder
            .emit(Event::ProcessSignal {
                signal: "again".into()
            })
            .is_err());
        assert_eq!(
            serde_json::to_value(run_state.lock().unwrap().snapshot()).unwrap()["audit_health"],
            "failed"
        );
        assert_eq!(fetch_health(), "failed");
        server.shutdown().unwrap();
    }
}
