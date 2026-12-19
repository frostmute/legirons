#![cfg(target_os = "linux")]

use serde_json::Value;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::thread;
use std::time::{Duration, Instant};
use tempfile::TempDir;

const TIMEOUT: Duration = Duration::from_secs(10);
const DROP_GRACE: Duration = Duration::from_secs(2);

fn legiron_binary() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_legiron"))
}

fn read_pid_with_timeout(path: &Path) -> u32 {
    let deadline = Instant::now() + TIMEOUT;
    loop {
        if let Ok(contents) = fs::read_to_string(path) {
            if let Ok(pid) = contents.trim().parse() {
                return pid;
            }
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for {}",
            path.display()
        );
        thread::sleep(Duration::from_millis(20));
    }
}

fn try_read_pid(path: &Path) -> Option<u32> {
    fs::read_to_string(path).ok()?.trim().parse().ok()
}

fn terminated_or_zombie(pid: u32) -> bool {
    let result = unsafe { libc::kill(pid as libc::pid_t, 0) };
    if result == -1 && std::io::Error::last_os_error().raw_os_error() == Some(libc::ESRCH) {
        return true;
    }
    let Ok(stat) = fs::read_to_string(format!("/proc/{pid}/stat")) else {
        return false;
    };
    stat.rsplit_once(") ")
        .and_then(|(_, fields)| fields.chars().next())
        == Some('Z')
}

fn wait_for_termination_bounded(pid: u32, timeout: Duration) -> bool {
    let deadline = Instant::now() + timeout;
    while !terminated_or_zombie(pid) {
        if Instant::now() >= deadline {
            return false;
        }
        thread::sleep(Duration::from_millis(20));
    }
    true
}

fn wait_for_termination(pid: u32) {
    assert!(
        wait_for_termination_bounded(pid, TIMEOUT),
        "PID {pid} remained alive"
    );
}

fn wait_child_bounded(child: &mut Child, timeout: Duration) -> Option<ExitStatus> {
    let deadline = Instant::now() + timeout;
    loop {
        match child.try_wait() {
            Ok(Some(status)) => return Some(status),
            Ok(None) => {}
            Err(_) => return None,
        }
        if Instant::now() >= deadline {
            return None;
        }
        thread::sleep(Duration::from_millis(20));
    }
}

fn wait_for_legiron(child: &mut Child) -> ExitStatus {
    wait_child_bounded(child, TIMEOUT).expect("legiron did not exit within bound")
}

fn terminate_and_reap_legiron(child: &mut Child) {
    if matches!(child.try_wait(), Ok(Some(_))) {
        return;
    }
    unsafe {
        libc::kill(child.id() as libc::pid_t, libc::SIGTERM);
    }
    if wait_child_bounded(child, DROP_GRACE).is_some() {
        return;
    }
    unsafe {
        libc::kill(child.id() as libc::pid_t, libc::SIGKILL);
    }
    let _ = wait_child_bounded(child, DROP_GRACE);
}

fn terminate_exact_pid(pid: u32) {
    if wait_for_termination_bounded(pid, DROP_GRACE) {
        return;
    }
    unsafe {
        libc::kill(pid as libc::pid_t, libc::SIGKILL);
    }
    let _ = wait_for_termination_bounded(pid, DROP_GRACE);
}

fn only_run(home: &Path) -> PathBuf {
    let runs: Vec<_> = fs::read_dir(home.join(".local/state/legiron/runs"))
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .collect();
    assert_eq!(runs.len(), 1);
    runs[0].clone()
}

fn read_events(run: &Path) -> Vec<Value> {
    fs::read_to_string(run.join("events.jsonl"))
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect()
}

fn event_types(run: &Path) -> Vec<String> {
    read_events(run)
        .iter()
        .map(|event| event["type"].as_str().unwrap().to_owned())
        .collect()
}

struct Cleanup {
    legiron: Option<Child>,
    recorded: Vec<u32>,
}

impl Drop for Cleanup {
    fn drop(&mut self) {
        if let Some(child) = self.legiron.as_mut() {
            terminate_and_reap_legiron(child);
        }
        for pid in self.recorded.drain(..) {
            terminate_exact_pid(pid);
        }
    }
}

fn run_signal_case(signal: libc::c_int, expected_status: i32) {
    let temp = TempDir::new().unwrap();
    let home = temp.path().join("home");
    let child_pid_file = temp.path().join("child.pid");
    let grandchild_pid_file = temp.path().join("grandchild.pid");
    fs::create_dir(&home).unwrap();

    let legiron = Command::new(legiron_binary())
        .env("HOME", &home)
        .env_remove("XDG_STATE_HOME")
        .env("CHILD_PID_FILE", &child_pid_file)
        .env("GRANDCHILD_PID_FILE", &grandchild_pid_file)
        .args([
            "run",
            "sh",
            "-c",
            "echo $$ > \"$CHILD_PID_FILE\"; sleep 60 & echo $! > \"$GRANDCHILD_PID_FILE\"; wait",
        ])
        .spawn()
        .expect("spawn supervised shell");
    let legiron_pid = legiron.id();
    let mut cleanup = Cleanup {
        legiron: Some(legiron),
        recorded: Vec::new(),
    };

    let child_pid = read_pid_with_timeout(&child_pid_file);
    cleanup.recorded.push(child_pid);
    let grandchild_pid = read_pid_with_timeout(&grandchild_pid_file);
    cleanup.recorded.push(grandchild_pid);
    assert_ne!(legiron_pid, child_pid);
    assert_ne!(child_pid, grandchild_pid);

    assert_eq!(unsafe { libc::kill(legiron_pid as libc::pid_t, signal) }, 0);
    let status = wait_for_legiron(cleanup.legiron.as_mut().unwrap());
    cleanup.legiron.take();
    assert_eq!(status.code(), Some(expected_status));

    wait_for_termination(child_pid);
    cleanup.recorded.retain(|pid| *pid != child_pid);
    wait_for_termination(grandchild_pid);
    cleanup.recorded.retain(|pid| *pid != grandchild_pid);
}

#[test]
fn sigterm_to_legiron_terminates_child_and_grandchild_with_conventional_status() {
    run_signal_case(libc::SIGTERM, 143);
}

#[test]
fn sigint_to_legiron_is_forwarded_as_sigint_with_conventional_status() {
    let temp = TempDir::new().unwrap();
    let home = temp.path().join("home");
    let child_pid_file = temp.path().join("child.pid");
    fs::create_dir(&home).unwrap();
    let legiron = Command::new(legiron_binary())
        .env("HOME", &home)
        .env_remove("XDG_STATE_HOME")
        .env("CHILD_PID_FILE", &child_pid_file)
        .args([
            "run",
            "sh",
            "-c",
            "echo $$ > \"$CHILD_PID_FILE\"; exec sleep 60",
        ])
        .spawn()
        .unwrap();
    let legiron_pid = legiron.id();
    let mut cleanup = Cleanup {
        legiron: Some(legiron),
        recorded: Vec::new(),
    };
    let child_pid = read_pid_with_timeout(&child_pid_file);
    cleanup.recorded.push(child_pid);

    assert_eq!(
        unsafe { libc::kill(legiron_pid as libc::pid_t, libc::SIGINT) },
        0
    );
    let status = wait_for_legiron(cleanup.legiron.as_mut().unwrap());
    cleanup.legiron.take();
    assert_eq!(status.code(), Some(130));
    wait_for_termination(child_pid);
    cleanup.recorded.clear();
}

#[test]
fn normal_root_exit_cleans_ordinary_background_descendant() {
    let temp = TempDir::new().unwrap();
    let home = temp.path().join("home");
    let sleep_pid_file = temp.path().join("sleep.pid");
    fs::create_dir(&home).unwrap();
    let legiron = Command::new(legiron_binary())
        .env("HOME", &home)
        .env_remove("XDG_STATE_HOME")
        .env("SLEEP_PID_FILE", &sleep_pid_file)
        .args([
            "run",
            "sh",
            "-c",
            "sleep 60 & echo $! > \"$SLEEP_PID_FILE\"; exit 0",
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::inherit())
        .spawn()
        .unwrap();
    let mut cleanup = Cleanup {
        legiron: Some(legiron),
        recorded: Vec::new(),
    };
    let sleep_pid = read_pid_with_timeout(&sleep_pid_file);
    cleanup.recorded.push(sleep_pid);
    let status = wait_for_legiron(cleanup.legiron.as_mut().unwrap());
    cleanup.legiron.take();
    assert_eq!(status.code(), Some(0));
    wait_for_termination(sleep_pid);
    cleanup.recorded.clear();

    let events = read_events(&only_run(&home));
    let types: Vec<_> = events
        .iter()
        .map(|event| event["type"].as_str().unwrap())
        .collect();
    assert_eq!(
        types,
        [
            "process.start",
            "supervisor.descendant_detected",
            "supervisor.cleanup",
            "process.exit",
        ]
    );
    assert_eq!(events[1]["process_group"], events[2]["process_group"]);
    assert_eq!(events[2]["signal"], "SIGTERM");
    assert_eq!(events[2]["result"], "complete");
}

#[test]
fn stubborn_background_descendant_forces_sigkill_escalation() {
    let temp = TempDir::new().unwrap();
    let home = temp.path().join("home");
    let stubborn_pid_file = temp.path().join("stubborn.pid");
    fs::create_dir(&home).unwrap();
    let script = "sh -c 'trap \"\" TERM; echo $$ > \"$STUBBORN_PID_FILE\"; while :; do sleep 1; done' & i=0; while [ ! -s \"$STUBBORN_PID_FILE\" ] && [ \"$i\" -lt 250 ]; do i=$((i+1)); sleep 0.02; done; test -s \"$STUBBORN_PID_FILE\"";
    let legiron = Command::new(legiron_binary())
        .env("HOME", &home)
        .env_remove("XDG_STATE_HOME")
        .env("STUBBORN_PID_FILE", &stubborn_pid_file)
        .args(["run", "sh", "-c", script])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::inherit())
        .spawn()
        .unwrap();
    let mut cleanup = Cleanup {
        legiron: Some(legiron),
        recorded: Vec::new(),
    };
    let stubborn_pid = read_pid_with_timeout(&stubborn_pid_file);
    cleanup.recorded.push(stubborn_pid);
    let status = wait_for_legiron(cleanup.legiron.as_mut().unwrap());
    cleanup.legiron.take();
    assert_eq!(status.code(), Some(0));
    wait_for_termination(stubborn_pid);
    cleanup.recorded.clear();

    let events = read_events(&only_run(&home));
    let types: Vec<_> = events
        .iter()
        .map(|event| event["type"].as_str().unwrap())
        .collect();
    assert_eq!(
        types,
        [
            "process.start",
            "supervisor.descendant_detected",
            "supervisor.cleanup",
            "supervisor.cleanup",
            "process.exit",
        ]
    );
    assert_eq!(events[2]["signal"], "SIGTERM");
    assert_eq!(events[2]["result"], "escalated");
    assert_eq!(events[3]["signal"], "SIGKILL");
    assert_eq!(events[3]["result"], "complete");
    assert_eq!(events[1]["process_group"], events[2]["process_group"]);
    assert_eq!(events[2]["process_group"], events[3]["process_group"]);
}

struct EscapeGuard {
    legiron: Option<Child>,
    lease: PathBuf,
    launch_pid_file: PathBuf,
    helper_pid: Option<u32>,
}

impl EscapeGuard {
    fn set_helper_pid(&mut self, pid: u32) {
        self.helper_pid = Some(pid);
    }

    fn wait_ma(&mut self) -> ExitStatus {
        wait_for_legiron(self.legiron.as_mut().expect("guard owns legiron"))
    }

    fn clear_ma_after_reap(&mut self) {
        self.legiron.take();
    }
}

impl Drop for EscapeGuard {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.lease);
        let helper_pid = self
            .helper_pid
            .or_else(|| try_read_pid(&self.launch_pid_file));
        if let Some(pid) = helper_pid {
            terminate_exact_pid(pid);
        }
        if let Some(child) = self.legiron.as_mut() {
            terminate_and_reap_legiron(child);
        }
    }
}

fn escape_shell_script() -> &'static str {
    "\"$ESCAPE_TEST_EXE\" --ignored --exact setsid_escape_helper --test-threads=1 </dev/null >/dev/null 2>&1 & helper=$!; echo $helper > \"$ESCAPE_LAUNCH_PID_FILE\"; i=0; while [ \"$i\" -lt 250 ]; do if [ -s \"$ESCAPE_SUCCESS_PID_FILE\" ]; then exit 0; fi; if ! kill -0 $helper 2>/dev/null; then exit 1; fi; i=$((i+1)); sleep 0.02; done; exit 1"
}

fn spawn_escape_run(temp: &TempDir, mode: &str) -> (PathBuf, PathBuf, EscapeGuard) {
    let home = temp.path().join("home");
    let launch_pid_file = temp.path().join("escape-launch.pid");
    let success_pid_file = temp.path().join("escape-success.pid");
    let lease = temp.path().join("lease");
    fs::create_dir(&home).unwrap();
    fs::write(&lease, b"live").unwrap();
    let legiron = Command::new(legiron_binary())
        .env("HOME", &home)
        .env_remove("XDG_STATE_HOME")
        .env("M25_ESCAPE_HELPER", mode)
        .env("ESCAPE_TEST_EXE", std::env::current_exe().unwrap())
        .env("ESCAPE_LAUNCH_PID_FILE", &launch_pid_file)
        .env("ESCAPE_SUCCESS_PID_FILE", &success_pid_file)
        .env("ESCAPE_LEASE_FILE", &lease)
        .args(["run", "sh", "-c", escape_shell_script()])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::inherit())
        .spawn()
        .unwrap();
    let guard = EscapeGuard {
        legiron: Some(legiron),
        lease,
        launch_pid_file,
        helper_pid: None,
    };
    (home, success_pid_file, guard)
}

#[test]
fn deliberate_setsid_escape_survives_boundary_and_is_guarded() {
    let temp = TempDir::new().unwrap();
    let (home, success_pid_file, mut guard) = spawn_escape_run(&temp, "success");
    let launch_pid = read_pid_with_timeout(&guard.launch_pid_file);
    guard.set_helper_pid(launch_pid);
    let success_pid = read_pid_with_timeout(&success_pid_file);
    assert_eq!(
        success_pid, launch_pid,
        "setsid must preserve the helper PID"
    );
    let status = guard.wait_ma();
    guard.clear_ma_after_reap();
    assert_eq!(status.code(), Some(0));
    assert!(
        !terminated_or_zombie(launch_pid),
        "setsid helper did not escape"
    );
    assert_eq!(
        event_types(&only_run(&home)),
        ["process.start", "process.exit"]
    );

    fs::remove_file(&guard.lease).unwrap();
    wait_for_termination(launch_pid);
    guard.helper_pid = None;
}

#[test]
fn setsid_helper_failure_before_success_publication_is_bounded_and_leak_free() {
    let temp = TempDir::new().unwrap();
    let (_home, success_pid_file, mut guard) = spawn_escape_run(&temp, "fail-before-success");
    let launch_pid = read_pid_with_timeout(&guard.launch_pid_file);
    guard.set_helper_pid(launch_pid);
    let status = guard.wait_ma();
    guard.clear_ma_after_reap();
    assert!(!status.success());
    assert!(!success_pid_file.exists());
    wait_for_termination(launch_pid);
    guard.helper_pid = None;
}

#[test]
#[ignore = "invoked as the short-lived deliberate setsid fixture"]
fn setsid_escape_helper() {
    let Some(mode) = std::env::var_os("M25_ESCAPE_HELPER") else {
        return;
    };
    assert_ne!(unsafe { libc::setsid() }, -1);
    if mode == "fail-before-success" {
        return;
    }
    let success_pid_file = PathBuf::from(std::env::var_os("ESCAPE_SUCCESS_PID_FILE").unwrap());
    let lease = PathBuf::from(std::env::var_os("ESCAPE_LEASE_FILE").unwrap());
    fs::write(success_pid_file, std::process::id().to_string()).unwrap();
    let deadline = Instant::now() + Duration::from_secs(5);
    while lease.exists() && Instant::now() < deadline {
        thread::sleep(Duration::from_millis(20));
    }
}
