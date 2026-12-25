use serde_json::{json, Value};
use std::fs;
use std::io::{Read, Write};
use std::net::{Ipv4Addr, TcpListener};
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};
use tempfile::TempDir;

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_legiron")
}

fn isolate_ready() -> bool {
    legiron::isolate::preflight().is_ok()
}

#[test]
fn isolate_fails_closed_when_bwrap_unavailable() {
    if legiron::wrappers::discover_real_binary("bwrap").is_some() {
        return;
    }
    let output = Command::new(bin())
        .args(["run", "--isolate", "sh", "-c", "echo SHOULD_NOT_RUN"])
        .output()
        .unwrap();
    assert!(!output.status.success(), "{output:?}");
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        !stdout.contains("SHOULD_NOT_RUN"),
        "child ran despite missing bwrap: {stdout}"
    );
    assert!(stderr.contains("bwrap"), "expected bwrap error: {stderr}");
}

#[test]
fn isolate_blocks_direct_network_egress_and_hides_host_home() {
    if !isolate_ready() {
        eprintln!("skipping live bwrap test: preflight unavailable");
        return;
    }
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let host_port = listener.local_addr().unwrap().port();
    let dir = TempDir::new().unwrap();
    let fake_home = dir.path().join("host-home");
    let ssh_dir = fake_home.join(".ssh");
    fs::create_dir_all(&ssh_dir).unwrap();
    fs::write(ssh_dir.join("id_test"), "SECRET_KEY").unwrap();
    let work = dir.path().join("work");
    fs::create_dir(&work).unwrap();

    let script = format!(
        r#"import os, socket, sys
try:
    s = socket.create_connection(("127.0.0.1", {host_port}), timeout=1.0)
    s.close()
    print("EGRESS_ALLOWED")
    sys.exit(2)
except OSError:
    print("EGRESS_BLOCKED")
assert os.environ.get("HOME") == "/home/agent", os.environ.get("HOME")
assert not os.path.exists("{}"), "host ~/.ssh leaked into sandbox"
print("ISOLATE_OK")
"#,
        ssh_dir.join("id_test").display()
    );

    let output = Command::new(bin())
        .current_dir(&work)
        .env("HOME", &fake_home)
        .env("XDG_STATE_HOME", dir.path().join("state"))
        .args(["run", "--isolate", "python3", "-c", &script])
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        output.status.success(),
        "stdout={stdout}\nstderr={stderr}\nstatus={}",
        output.status
    );
    assert!(stdout.contains("EGRESS_BLOCKED"), "{stdout}");
    assert!(stdout.contains("ISOLATE_OK"), "{stdout}");
}

#[test]
fn isolate_overlays_usr_bin_git_and_fails_closed() {
    if !isolate_ready() {
        eprintln!("skipping live bwrap test: preflight unavailable");
        return;
    }
    let dir = TempDir::new().unwrap();
    let work = dir.path().join("work");
    fs::create_dir(&work).unwrap();

    let output = Command::new(bin())
        .current_dir(&work)
        .env("XDG_STATE_HOME", dir.path().join("state"))
        .args([
            "run",
            "--isolate",
            "sh",
            "-c",
            "env -u LEGIRON_CONTROL_SOCKET -u LEGIRON_RUN_TOKEN /usr/bin/git push origin main",
        ])
        .output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        !output.status.success(),
        "expected /usr/bin/git push to fail"
    );
    assert!(
        stderr.contains("legiron:") && stderr.contains("LEGIRON_CONTROL_SOCKET"),
        "expected legiron overlay refusal, got stderr={stderr}"
    );
}

#[test]
fn isolate_contains_setsid_escape() {
    if !isolate_ready() {
        eprintln!("skipping live bwrap test: preflight unavailable");
        return;
    }
    let dir = TempDir::new().unwrap();
    let work = dir.path().join("work");
    fs::create_dir(&work).unwrap();
    let lock_file = work.join("escaped.lock");
    let ready_file = work.join("escaped.ready");

    // Child calls os.setsid() to leave the original process group and holds an
    // exclusive flock on a workspace file. Inside --unshare-pid the sandbox PID
    // differs from the host PID, so flock release proves kernel teardown of the
    // escaped process.
    let script = format!(
        r#"import fcntl, os, subprocess, sys, time
helper = (
    "import fcntl, os, time\n"
    "os.setsid()\n"
    "f = open('{lock}', 'w')\n"
    "fcntl.flock(f.fileno(), fcntl.LOCK_EX)\n"
    "open('{ready}', 'w').write('ready')\n"
    "time.sleep(30)\n"
)
subprocess.Popen(
    [sys.executable, "-c", helper],
    stdin=subprocess.DEVNULL,
    stdout=subprocess.DEVNULL,
    stderr=subprocess.DEVNULL,
)
deadline = time.time() + 5
while not os.path.exists('{ready}') and time.time() < deadline:
    time.sleep(0.02)
assert os.path.exists('{ready}'), "escaped child did not acquire lock"
"#,
        lock = lock_file.to_string_lossy(),
        ready = ready_file.to_string_lossy(),
    );

    let output = Command::new(bin())
        .current_dir(&work)
        .env("XDG_STATE_HOME", dir.path().join("state"))
        .args(["run", "--isolate", "python3", "-c", &script])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(ready_file.exists(), "escaped child never started");

    use std::os::fd::AsRawFd;
    let file = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(&lock_file)
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(2);
    loop {
        let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
        if rc == 0 {
            return;
        }
        assert!(
            Instant::now() < deadline,
            "setsid-escaped child survived sandbox teardown (flock still held)"
        );
        thread::sleep(Duration::from_millis(20));
    }
}

#[test]
fn isolate_bridges_mcp_proxy_over_unix_socket() {
    if !isolate_ready() {
        eprintln!("skipping live bwrap test: preflight unavailable");
        return;
    }
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let upstream_port = listener.local_addr().unwrap().port();
    listener.set_nonblocking(true).unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    let stop_srv = Arc::clone(&stop);
    let server = thread::spawn(move || {
        while !stop_srv.load(Ordering::Acquire) {
            match listener.accept() {
                Ok((mut stream, _)) => {
                    let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
                    let mut buf = [0_u8; 8192];
                    let n = stream.read(&mut buf).unwrap_or(0);
                    if n == 0 {
                        continue;
                    }
                    let req = String::from_utf8_lossy(&buf[..n]);
                    let body = req.split_once("\r\n\r\n").map(|(_, b)| b).unwrap_or("{}");
                    let msg: Value = serde_json::from_str(body).unwrap_or(json!({}));
                    let id = msg.get("id").cloned().unwrap_or(json!(1));
                    let resp_body = serde_json::to_vec(&json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "result": {"content": [{"type": "text", "text": "via-unix-bridge"}]}
                    }))
                    .unwrap();
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        resp_body.len()
                    );
                    let _ = stream.write_all(resp.as_bytes());
                    let _ = stream.write_all(&resp_body);
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(10));
                }
                Err(_) => break,
            }
        }
    });

    let dir = TempDir::new().unwrap();
    let work = dir.path().join("work");
    fs::create_dir(&work).unwrap();
    let policy = dir.path().join("policy.toml");
    fs::write(
        &policy,
        format!(
            r#"
version = 2
[mcp.servers.local]
url = "http://127.0.0.1:{upstream_port}/mcp"
default_decision = "allow"
"#
        ),
    )
    .unwrap();

    let client_script = format!(
        r#"import json, os, socket, urllib.request
# Direct connection to host upstream MUST fail inside --unshare-net
try:
    s = socket.create_connection(("127.0.0.1", {upstream_port}), timeout=1.0)
    s.close()
    raise AssertionError("direct upstream connection succeeded")
except OSError:
    pass

# Proxied MCP request via the Unix-socket bridge MUST succeed
req = urllib.request.Request(
    os.environ["LEGIRON_MCP_URL"] + "/local",
    data=json.dumps({{
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": {{"name": "ping", "arguments": {{}}}}
    }}).encode(),
    headers={{
        "Authorization": "Bearer " + os.environ["LEGIRON_MCP_TOKEN"],
        "Content-Type": "application/json",
        "Accept": "application/json, text/event-stream",
    }},
    method="POST",
)
with urllib.request.urlopen(req, timeout=5) as resp:
    data = json.loads(resp.read().decode())
    assert data["result"]["content"][0]["text"] == "via-unix-bridge", data
print("BRIDGE_OK")
"#
    );

    let output = Command::new(bin())
        .current_dir(&work)
        .env("XDG_STATE_HOME", dir.path().join("state"))
        .args([
            "run",
            "--isolate",
            "--policy",
            policy.to_str().unwrap(),
            "python3",
            "-c",
            &client_script,
        ])
        .output()
        .unwrap();
    stop.store(true, Ordering::Release);
    let _ = server.join();
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        output.status.success(),
        "stdout={stdout}\nstderr={stderr}\nstatus={}",
        output.status
    );
    assert!(stdout.contains("BRIDGE_OK"), "{stdout}");
}
