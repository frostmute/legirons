use crate::policy::McpServerPolicy;
use crate::secrets::SecretVault;
use serde_json::Value;
use std::io::{self, Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::process::CommandExt;
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use std::sync::Mutex;
use std::time::{Duration, Instant};

const MAX_LINE_BYTES: usize = 1024 * 1024;
const SHUTDOWN_GRACE: Duration = Duration::from_millis(250);

struct StdioInner {
    child: Child,
    stdin: Option<ChildStdin>,
    stdout: Option<ChildStdout>,
    buf: Vec<u8>,
    pgid: libc::pid_t,
    stopped: bool,
}

pub(super) struct StdioServer {
    inner: Mutex<StdioInner>,
}

impl StdioServer {
    pub(super) fn spawn(
        name: &str,
        policy: &McpServerPolicy,
        vault: &SecretVault,
    ) -> io::Result<Self> {
        let program = policy
            .command
            .as_deref()
            .filter(|cmd| !cmd.is_empty())
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("stdio MCP server {name} missing command"),
                )
            })?;
        let mut command = Command::new(program);
        command
            .args(&policy.args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .process_group(0);
        for (key, _) in std::env::vars_os() {
            if key.to_string_lossy().starts_with("LEGIRON_") {
                command.env_remove(key);
            }
        }
        vault.scrub_child_command(&mut command);
        for (key, value) in &policy.env {
            command.env(key, value);
        }
        for (key, secret_name) in &policy.secret_env {
            let secret = vault.get(secret_name).ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::NotFound,
                    format!("stdio MCP server {name} references unknown secret {secret_name}"),
                )
            })?;
            command.env(key, secret);
        }
        let mut child = command.spawn().map_err(|error| {
            io::Error::new(
                error.kind(),
                format!("failed to spawn stdio MCP server {name}: {error}"),
            )
        })?;
        let pgid = child.id() as libc::pid_t;
        let stdin = child.stdin.take();
        let stdout = child.stdout.take();
        Ok(Self {
            inner: Mutex::new(StdioInner {
                child,
                stdin,
                stdout,
                buf: Vec::new(),
                pgid,
                stopped: false,
            }),
        })
    }

    pub(super) fn roundtrip(
        &self,
        message: &Value,
        timeout: Duration,
    ) -> io::Result<Option<Value>> {
        let mut encoded = serde_json::to_vec(message)
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
        if encoded.len() >= MAX_LINE_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "MCP stdio request exceeds maximum frame size",
            ));
        }
        encoded.push(b'\n');

        let expects_response = message.get("id").is_some() && !message["id"].is_null();
        let deadline = Instant::now() + timeout;
        let mut inner = self
            .inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if inner.stopped {
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "stdio MCP server is stopped",
            ));
        }
        if let Ok(Some(_)) = inner.child.try_wait() {
            inner.stopped = true;
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "stdio MCP server exited",
            ));
        }
        let Some(stdin) = inner.stdin.as_mut() else {
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "stdio MCP server stdin closed",
            ));
        };
        if let Err(error) = stdin.write_all(&encoded).and_then(|()| stdin.flush()) {
            inner.stopped = true;
            return Err(error);
        }
        if !expects_response {
            return Ok(None);
        }

        loop {
            if let Some(newline) = inner.buf.iter().position(|b| *b == b'\n') {
                let line: Vec<u8> = inner.buf.drain(..=newline).collect();
                let trimmed = line.strip_suffix(b"\n").unwrap_or(&line);
                let trimmed = trimmed.strip_suffix(b"\r").unwrap_or(trimmed);
                if trimmed.is_empty() {
                    continue;
                }
                let parsed: Value = serde_json::from_slice(trimmed).map_err(|error| {
                    io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("invalid JSON from stdio MCP server: {error}"),
                    )
                })?;
                return Ok(Some(parsed));
            }
            if inner.buf.len() >= MAX_LINE_BYTES {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "stdio MCP server response exceeded maximum frame size",
                ));
            }
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "stdio MCP server timed out",
                ));
            }
            let Some(stdout) = inner.stdout.as_mut() else {
                return Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "stdio MCP server stdout closed",
                ));
            };
            let mut pfd = libc::pollfd {
                fd: stdout.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            };
            let wait_ms = remaining.as_millis().clamp(1, i32::MAX as u128) as i32;
            let ready = unsafe { libc::poll(&mut pfd, 1, wait_ms) };
            if ready < 0 {
                let error = io::Error::last_os_error();
                if error.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(error);
            }
            if ready == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "stdio MCP server timed out",
                ));
            }
            let mut chunk = [0_u8; 8192];
            let read = stdout.read(&mut chunk)?;
            if read == 0 {
                inner.stopped = true;
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "stdio MCP server closed stdout",
                ));
            }
            inner.buf.extend_from_slice(&chunk[..read]);
        }
    }

    pub(super) fn shutdown(&self) {
        let mut inner = self
            .inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if inner.stopped && inner.stdin.is_none() && inner.stdout.is_none() {
            return;
        }
        inner.stopped = true;
        drop(inner.stdin.take());
        drop(inner.stdout.take());
        if inner.pgid > 0 {
            unsafe {
                libc::kill(-inner.pgid, libc::SIGTERM);
            }
        }
        let deadline = Instant::now() + SHUTDOWN_GRACE;
        while Instant::now() < deadline {
            if let Ok(Some(_)) = inner.child.try_wait() {
                return;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        if inner.pgid > 0 {
            unsafe {
                libc::kill(-inner.pgid, libc::SIGKILL);
            }
        }
        let _ = inner.child.kill();
        let _ = inner.child.wait();
    }
}

impl Drop for StdioServer {
    fn drop(&mut self) {
        self.shutdown();
    }
}
