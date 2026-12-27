use anyhow::{bail, Context, Result};
use std::io::{self, Read, Write};
use std::net::{Ipv4Addr, SocketAddrV4, TcpListener, TcpStream};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread::{self, JoinHandle};
use std::time::Duration;

pub const SANDBOX_HOME: &str = "/home/agent";
pub const SANDBOX_CONTROL_SOCKET: &str = "/run/legiron/control.sock";
pub const SANDBOX_MCP_SOCKET: &str = "/run/legiron/mcp.sock";
pub const SANDBOX_LEGIRON_BIN: &str = "/run/legiron/legiron";
pub const INTERNAL_MCP_BRIDGE_FLAG: &str = "--legiron-internal-mcp-bridge";

#[derive(Debug, Clone)]
pub struct IsolateSpec {
    pub bwrap_path: PathBuf,
    pub legiron_exe: Option<PathBuf>,
    pub real_git: Option<PathBuf>,
    pub extra_tool_binaries: Vec<(String, PathBuf)>,
    pub wrapped_tools: Vec<String>,
    pub cwd: PathBuf,
    pub wrapper_dir: PathBuf,
    pub control_socket: PathBuf,
    pub mcp_socket: Option<PathBuf>,
    pub mcp_token: Option<String>,
    pub child_path: String,
    pub command: String,
    pub args: Vec<String>,
}

/// Host-side bridge accepting Unix socket connections from the isolated sandbox
/// and forwarding them bidirectionally to the loopback MCP proxy listener.
pub struct McpUnixBridge {
    socket_path: PathBuf,
    running: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

impl McpUnixBridge {
    pub fn start(socket_path: PathBuf, target: SocketAddrV4) -> io::Result<Self> {
        let listener = UnixListener::bind(&socket_path)?;
        std::fs::set_permissions(&socket_path, std::fs::Permissions::from_mode(0o600))?;
        listener.set_nonblocking(true)?;
        let running = Arc::new(AtomicBool::new(true));
        let worker_running = Arc::clone(&running);
        let thread = thread::Builder::new()
            .name("legiron-mcp-unix-bridge".into())
            .spawn(move || {
                while worker_running.load(Ordering::Acquire) {
                    match listener.accept() {
                        Ok((unix, _)) => {
                            let _ = thread::Builder::new()
                                .name("legiron-mcp-bridge-conn".into())
                                .spawn(move || {
                                    let _ = unix.set_nonblocking(false);
                                    let Ok(tcp) = TcpStream::connect(target) else {
                                        return;
                                    };
                                    let _ = relay_unix_tcp(unix, tcp);
                                });
                        }
                        Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
                            thread::sleep(Duration::from_millis(10));
                        }
                        Err(_) => break,
                    }
                }
            })?;
        Ok(Self {
            socket_path,
            running,
            thread: Some(thread),
        })
    }

    pub fn socket_path(&self) -> &Path {
        &self.socket_path
    }

    pub fn shutdown(&mut self) {
        self.running.store(false, Ordering::Release);
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
        let _ = std::fs::remove_file(&self.socket_path);
    }
}

impl Drop for McpUnixBridge {
    fn drop(&mut self) {
        self.shutdown();
    }
}

fn relay_unix_tcp(unix: UnixStream, tcp: TcpStream) -> io::Result<()> {
    let mut unix_r = unix.try_clone()?;
    let mut tcp_w = tcp.try_clone()?;
    let t1 = thread::spawn(move || {
        let mut buf = [0_u8; 8192];
        loop {
            match unix_r.read(&mut buf) {
                Ok(0) | Err(_) => {
                    let _ = tcp_w.shutdown(std::net::Shutdown::Write);
                    break;
                }
                Ok(n) => {
                    if tcp_w.write_all(&buf[..n]).is_err() {
                        break;
                    }
                }
            }
        }
    });
    let mut tcp_r = tcp;
    let mut unix_w = unix;
    let mut buf = [0_u8; 8192];
    loop {
        match tcp_r.read(&mut buf) {
            Ok(0) | Err(_) => {
                let _ = unix_w.shutdown(std::net::Shutdown::Write);
                break;
            }
            Ok(n) => {
                if unix_w.write_all(&buf[..n]).is_err() {
                    break;
                }
            }
        }
    }
    let _ = t1.join();
    Ok(())
}

/// Run inside `--unshare-net`: bind a local loopback listener, bridge every
/// connection to the bind-mounted host MCP Unix socket, export `LEGIRON_MCP_URL`,
/// and run the supervised command.
pub fn run_internal_mcp_bridge(unix_sock: &Path, command: &str, args: &[String]) -> Result<i32> {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .context("failed to bind sandbox loopback MCP listener")?;
    let port = listener.local_addr()?.port();
    listener.set_nonblocking(true)?;
    let running = Arc::new(AtomicBool::new(true));
    let worker_running = Arc::clone(&running);
    let sock_path = unix_sock.to_path_buf();
    let bridge = thread::Builder::new()
        .name("legiron-sandbox-mcp-bridge".into())
        .spawn(move || {
            while worker_running.load(Ordering::Acquire) {
                match listener.accept() {
                    Ok((tcp, _)) => {
                        let sock = sock_path.clone();
                        let _ = thread::Builder::new()
                            .name("legiron-sandbox-mcp-conn".into())
                            .spawn(move || {
                                let _ = tcp.set_nonblocking(false);
                                let Ok(unix) = UnixStream::connect(&sock) else {
                                    return;
                                };
                                let _ = relay_unix_tcp(unix, tcp);
                            });
                    }
                    Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(10));
                    }
                    Err(_) => break,
                }
            }
        })?;

    let status = Command::new(command)
        .args(args)
        .env("LEGIRON_MCP_URL", format!("http://127.0.0.1:{port}/mcp"))
        .stdin(Stdio::inherit())
        .stdout(Stdio::inherit())
        .stderr(Stdio::inherit())
        .status()
        .with_context(|| format!("failed to spawn '{command}' inside sandbox"))?;

    running.store(false, Ordering::Release);
    let _ = bridge.join();
    if let Some(code) = status.code() {
        return Ok(code);
    }
    use std::os::unix::process::ExitStatusExt;
    Ok(128 + status.signal().unwrap_or(1))
}

fn push_host_entry(args: &mut Vec<String>, path: &str) {
    match std::fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_symlink() => {
            if let Ok(target) = std::fs::read_link(path) {
                args.extend([
                    "--symlink".to_owned(),
                    target.to_string_lossy().into_owned(),
                    path.to_owned(),
                ]);
            }
        }
        Ok(_) => {
            args.extend(["--ro-bind-try".to_owned(), path.to_owned(), path.to_owned()]);
        }
        Err(_) => {}
    }
}

/// Verify bubblewrap is installed and unprivileged namespaces are usable.
/// Fails closed with an error; callers must never fall back to unsandboxed execution.
pub fn preflight() -> Result<PathBuf> {
    if !cfg!(target_os = "linux") {
        bail!("--isolate requires Linux bubblewrap namespaces");
    }
    let Some(bwrap) = crate::wrappers::discover_real_binary("bwrap") else {
        bail!("--isolate requires `bwrap` (bubblewrap) on PATH; refusing to fall back");
    };
    let mut probe = vec![
        "--unshare-user".to_owned(),
        "--unshare-pid".to_owned(),
        "--unshare-net".to_owned(),
        "--unshare-ipc".to_owned(),
        "--unshare-uts".to_owned(),
        "--ro-bind".to_owned(),
        "/usr".to_owned(),
        "/usr".to_owned(),
    ];
    for entry in ["/bin", "/lib", "/lib64"] {
        push_host_entry(&mut probe, entry);
    }
    probe.extend([
        "--dev".to_owned(),
        "/dev".to_owned(),
        "--proc".to_owned(),
        "/proc".to_owned(),
        "--".to_owned(),
        "/bin/true".to_owned(),
    ]);
    let status = Command::new(&bwrap)
        .args(&probe)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .with_context(|| format!("failed to probe bubblewrap at {}", bwrap.display()))?;
    if !status.success() {
        bail!(
            "--isolate bubblewrap namespace probe failed ({status}); check unprivileged user namespace support"
        );
    }
    Ok(bwrap)
}

/// Build the argv passed to `bwrap`. Separated from spawning so tests can assert
/// exact mount/namespace flags without requiring host namespace privileges.
pub fn build_bwrap_args(spec: &IsolateSpec) -> Vec<String> {
    let mut args = vec![
        "--die-with-parent".to_owned(),
        "--unshare-user".to_owned(),
        "--unshare-pid".to_owned(),
        "--unshare-ipc".to_owned(),
        "--unshare-uts".to_owned(),
        "--unshare-net".to_owned(),
        "--clearenv".to_owned(),
        "--setenv".to_owned(),
        "HOME".to_owned(),
        SANDBOX_HOME.to_owned(),
        "--setenv".to_owned(),
        "PATH".to_owned(),
        spec.child_path.clone(),
        "--setenv".to_owned(),
        "LEGIRON_CONTROL_SOCKET".to_owned(),
        SANDBOX_CONTROL_SOCKET.to_owned(),
        "--dev".to_owned(),
        "/dev".to_owned(),
        "--proc".to_owned(),
        "/proc".to_owned(),
        "--tmpfs".to_owned(),
        "/tmp".to_owned(),
        "--tmpfs".to_owned(),
        SANDBOX_HOME.to_owned(),
        "--ro-bind".to_owned(),
        "/usr".to_owned(),
        "/usr".to_owned(),
    ];
    for entry in [
        "/bin",
        "/lib",
        "/lib64",
        "/etc/ld.so.cache",
        "/etc/ssl",
        "/etc/alternatives",
        "/etc/gitconfig",
    ] {
        push_host_entry(&mut args, entry);
    }
    args.extend([
        "--bind".to_owned(),
        spec.cwd.to_string_lossy().into_owned(),
        spec.cwd.to_string_lossy().into_owned(),
        "--ro-bind".to_owned(),
        spec.wrapper_dir.to_string_lossy().into_owned(),
        spec.wrapper_dir.to_string_lossy().into_owned(),
        "--dir".to_owned(),
        "/run/legiron".to_owned(),
        "--bind".to_owned(),
        spec.control_socket.to_string_lossy().into_owned(),
        SANDBOX_CONTROL_SOCKET.to_owned(),
    ]);
    if let Some(legiron_exe) = &spec.legiron_exe {
        let legiron_str = legiron_exe.to_string_lossy().into_owned();
        args.extend([
            "--ro-bind".to_owned(),
            legiron_str.clone(),
            SANDBOX_LEGIRON_BIN.to_owned(),
        ]);
        // Overlay /usr/bin/git (and resolved real_git if distinct) read-only with the
        // legiron wrapper so direct `/usr/bin/git push` cannot bypass mediation.
        if Path::new("/usr/bin/git").exists() {
            args.extend([
                "--ro-bind".to_owned(),
                legiron_str.clone(),
                "/usr/bin/git".to_owned(),
            ]);
        }
        if let Some(real_git) = &spec.real_git {
            if real_git != Path::new("/usr/bin/git") && real_git.exists() {
                args.extend([
                    "--ro-bind".to_owned(),
                    legiron_str.clone(),
                    real_git.to_string_lossy().into_owned(),
                ]);
            }
        }
        // Overlay dedicated non-symlink /usr/bin/<tool> (or matching-basename canonical
        // binaries under mounted system dirs) so direct path calls cannot bypass mediation;
        // skip symlinks (bwrap rejects symlink destinations) and shared multicall binaries.
        for (tool, real_path) in &spec.extra_tool_binaries {
            let usr_bin = Path::new("/usr/bin").join(tool);
            if std::fs::symlink_metadata(&usr_bin).is_ok_and(|m| m.is_file()) {
                args.extend([
                    "--ro-bind".to_owned(),
                    legiron_str.clone(),
                    usr_bin.to_string_lossy().into_owned(),
                ]);
            }
            let in_system_tree = ["/usr/", "/bin/", "/lib/", "/lib64/"]
                .iter()
                .any(|prefix| real_path.starts_with(prefix));
            if real_path != &usr_bin
                && in_system_tree
                && std::fs::symlink_metadata(real_path).is_ok_and(|m| m.is_file())
                && real_path
                    .file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|n| n == tool)
            {
                args.extend([
                    "--ro-bind".to_owned(),
                    legiron_str.clone(),
                    real_path.to_string_lossy().into_owned(),
                ]);
            }
        }
    }
    if !spec.wrapped_tools.is_empty() {
        args.extend([
            "--setenv".to_owned(),
            "LEGIRON_WRAPPED_TOOLS".to_owned(),
            spec.wrapped_tools.join(","),
        ]);
    }
    if let (Some(mcp_socket), Some(mcp_token)) = (&spec.mcp_socket, &spec.mcp_token) {
        args.extend([
            "--bind".to_owned(),
            mcp_socket.to_string_lossy().into_owned(),
            SANDBOX_MCP_SOCKET.to_owned(),
            "--setenv".to_owned(),
            "LEGIRON_MCP_TOKEN".to_owned(),
            mcp_token.clone(),
        ]);
    }
    args.extend([
        "--chdir".to_owned(),
        spec.cwd.to_string_lossy().into_owned(),
        "--".to_owned(),
    ]);
    if spec.mcp_socket.is_some() && spec.legiron_exe.is_some() {
        args.extend([
            SANDBOX_LEGIRON_BIN.to_owned(),
            INTERNAL_MCP_BRIDGE_FLAG.to_owned(),
            SANDBOX_MCP_SOCKET.to_owned(),
            "--".to_owned(),
        ]);
    }
    args.push(spec.command.clone());
    args.extend(spec.args.iter().cloned());
    args
}

pub fn wrap_command(command: &mut Command, spec: &IsolateSpec, run_token: &str) {
    let mut wrapped = Command::new(&spec.bwrap_path);
    let mut args = build_bwrap_args(spec);
    let sep = args.iter().position(|a| a == "--").expect("separator");
    args.splice(
        sep..sep,
        [
            "--setenv".to_owned(),
            "LEGIRON_RUN_TOKEN".to_owned(),
            run_token.to_owned(),
        ],
    );
    wrapped.args(args);
    wrapped
        .current_dir(Path::new("/"))
        .stdin(Stdio::inherit())
        .stdout(Stdio::inherit())
        .stderr(Stdio::inherit());
    use std::os::unix::process::CommandExt;
    wrapped.process_group(0);
    *command = wrapped;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bwrap_args_enforce_namespaces_private_home_and_explicit_mounts() {
        let spec = IsolateSpec {
            bwrap_path: PathBuf::from("/usr/bin/bwrap"),
            legiron_exe: Some(PathBuf::from("/opt/legiron")),
            real_git: Some(PathBuf::from("/usr/bin/git")),
            extra_tool_binaries: vec![("cargo".to_owned(), PathBuf::from("/usr/bin/mise"))],
            wrapped_tools: vec!["cargo".to_owned(), "git".to_owned()],
            cwd: PathBuf::from("/work/project"),
            wrapper_dir: PathBuf::from("/tmp/run/wrappers"),
            control_socket: PathBuf::from("/tmp/run/control.sock"),
            mcp_socket: Some(PathBuf::from("/tmp/run/mcp.sock")),
            mcp_token: Some("mcp-tok".to_owned()),
            child_path: "/tmp/run/wrappers:/usr/bin".to_owned(),
            command: "sh".to_owned(),
            args: vec!["-c".to_owned(), "echo ok".to_owned()],
        };
        let args = build_bwrap_args(&spec);
        for flag in [
            "--die-with-parent",
            "--unshare-user",
            "--unshare-pid",
            "--unshare-ipc",
            "--unshare-uts",
            "--unshare-net",
            "--clearenv",
        ] {
            assert!(args.iter().any(|a| a == flag), "missing {flag} in {args:?}");
        }
        assert!(!args.iter().any(|a| a == "--unshare-mount"));
        assert!(args.windows(2).any(|w| w == ["--tmpfs", "/home/agent"]));
        assert!(args.windows(2).any(|w| w == ["--tmpfs", "/tmp"]));
        assert!(args
            .windows(3)
            .any(|w| w == ["--bind", "/work/project", "/work/project"]));
        assert!(args
            .windows(3)
            .any(|w| w == ["--ro-bind", "/tmp/run/wrappers", "/tmp/run/wrappers"]));
        assert!(args
            .windows(3)
            .any(|w| w == ["--bind", "/tmp/run/control.sock", SANDBOX_CONTROL_SOCKET]));
        assert!(args
            .windows(3)
            .any(|w| w == ["--bind", "/tmp/run/mcp.sock", SANDBOX_MCP_SOCKET]));
        assert!(args
            .windows(3)
            .any(|w| w == ["--ro-bind", "/opt/legiron", "/usr/bin/git"]));
        assert!(!args
            .windows(3)
            .any(|w| w == ["--ro-bind", "/opt/legiron", "/usr/bin/mise"]));
        assert!(args
            .windows(3)
            .any(|w| w == ["--setenv", "LEGIRON_WRAPPED_TOOLS", "cargo,git"]));
        assert!(args.iter().any(|a| a == INTERNAL_MCP_BRIDGE_FLAG));
        assert!(!args.iter().any(|a| a.contains(".ssh")));
    }
}
