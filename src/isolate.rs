use anyhow::{bail, Context, Result};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

pub const SANDBOX_HOME: &str = "/home/agent";
pub const SANDBOX_CONTROL_SOCKET: &str = "/run/legiron/control.sock";

#[derive(Debug, Clone)]
pub struct IsolateSpec {
    pub bwrap_path: PathBuf,
    pub cwd: PathBuf,
    pub wrapper_dir: PathBuf,
    pub control_socket: PathBuf,
    pub child_path: String,
    pub command: String,
    pub args: Vec<String>,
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
    let status = Command::new(&bwrap)
        .args([
            "--unshare-user",
            "--unshare-pid",
            "--unshare-net",
            "--unshare-ipc",
            "--unshare-uts",
            "--ro-bind",
            "/usr",
            "/usr",
            "--ro-bind-try",
            "/bin",
            "/bin",
            "--ro-bind-try",
            "/lib",
            "/lib",
            "--ro-bind-try",
            "/lib64",
            "/lib64",
            "--dev",
            "/dev",
            "--proc",
            "/proc",
            "--",
            "/bin/true",
        ])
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
        "--unshare-mount".to_owned(),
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
    for ro in [
        "/bin",
        "/lib",
        "/lib64",
        "/etc/ld.so.cache",
        "/etc/ssl",
        "/etc/alternatives",
        "/etc/gitconfig",
    ] {
        args.extend(["--ro-bind-try".to_owned(), ro.to_owned(), ro.to_owned()]);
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
        "--chdir".to_owned(),
        spec.cwd.to_string_lossy().into_owned(),
        "--".to_owned(),
        spec.command.clone(),
    ]);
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
            cwd: PathBuf::from("/work/project"),
            wrapper_dir: PathBuf::from("/tmp/run/wrappers"),
            control_socket: PathBuf::from("/tmp/run/control.sock"),
            child_path: "/tmp/run/wrappers:/usr/bin".to_owned(),
            command: "sh".to_owned(),
            args: vec!["-c".to_owned(), "echo ok".to_owned()],
        };
        let args = build_bwrap_args(&spec);
        for flag in [
            "--die-with-parent",
            "--unshare-user",
            "--unshare-mount",
            "--unshare-pid",
            "--unshare-ipc",
            "--unshare-uts",
            "--unshare-net",
            "--clearenv",
        ] {
            assert!(args.iter().any(|a| a == flag), "missing {flag} in {args:?}");
        }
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
        assert!(!args.iter().any(|a| a.contains(".ssh")));
    }
}
