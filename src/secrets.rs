use crate::policy::SecretSpec;
use anyhow::{bail, Context, Result};
use std::collections::HashMap;
use std::io::Read;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};
use zeroize::Zeroizing;

const MAX_SECRET_BYTES: usize = 16 * 1024;
const HELPER_POLL_SLICE: Duration = Duration::from_millis(10);

/// Secrets held by the supervisor for upstream authentication and log redaction.
pub struct SecretVault {
    values: HashMap<String, Zeroizing<String>>,
    scrubbed_vars: Vec<String>,
}

fn strip_one_line_ending(value: &mut Zeroizing<String>) {
    if value.ends_with('\n') {
        value.pop();
        if value.ends_with('\r') {
            value.pop();
        }
    }
}

fn run_secret_command(
    name: &str,
    program: &str,
    args: &[String],
    timeout: Duration,
) -> Result<Zeroizing<String>> {
    if timeout.is_zero() {
        bail!("secret helper timeout for {name} must be positive");
    }
    let mut child = Command::new(program)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|_| anyhow::anyhow!("failed to start secret helper for {name}"))?;

    let mut stdout = child
        .stdout
        .take()
        .context("failed to capture secret helper stdout")?;
    let reader = std::thread::spawn(move || -> std::io::Result<Zeroizing<Vec<u8>>> {
        let mut buf = Zeroizing::new(Vec::new());
        let mut chunk = Zeroizing::new([0_u8; 1024]);
        loop {
            let n = stdout.read(&mut chunk[..])?;
            if n == 0 {
                break;
            }
            if buf.len() + n > MAX_SECRET_BYTES + 1 {
                let remaining = MAX_SECRET_BYTES + 1 - buf.len();
                buf.extend_from_slice(&chunk[..remaining]);
                break;
            }
            buf.extend_from_slice(&chunk[..n]);
        }
        Ok(buf)
    });

    let deadline = Instant::now() + timeout;
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    let _ = reader.join();
                    bail!(
                        "secret helper for {name} timed out after {}s",
                        timeout.as_secs()
                    );
                }
                std::thread::sleep(HELPER_POLL_SLICE);
            }
            Err(_) => {
                let _ = child.kill();
                let _ = child.wait();
                let _ = reader.join();
                bail!("failed waiting for secret helper for {name}");
            }
        }
    };

    let raw = reader
        .join()
        .map_err(|_| anyhow::anyhow!("secret helper reader failed for {name}"))?
        .map_err(|_| anyhow::anyhow!("failed reading secret helper output for {name}"))?;
    if !status.success() {
        bail!("secret helper for {name} exited with {status}");
    }
    if raw.len() > MAX_SECRET_BYTES {
        bail!("secret helper output for {name} exceeded maximum size");
    }
    let mut raw = raw;
    let bytes = std::mem::take(&mut *raw);
    let mut value = match String::from_utf8(bytes) {
        Ok(text) => Zeroizing::new(text),
        Err(error) => {
            let _scrub = Zeroizing::new(error.into_bytes());
            bail!("secret helper output for {name} is not valid UTF-8");
        }
    };
    strip_one_line_ending(&mut value);
    Ok(value)
}

fn keychain_lookup_command(service: &str, account: &str) -> (&'static str, Vec<String>) {
    if cfg!(target_os = "macos") {
        (
            "security",
            vec![
                "find-generic-password".to_owned(),
                "-s".to_owned(),
                service.to_owned(),
                "-a".to_owned(),
                account.to_owned(),
                "-w".to_owned(),
            ],
        )
    } else {
        (
            "secret-tool",
            vec![
                "lookup".to_owned(),
                "service".to_owned(),
                service.to_owned(),
                "account".to_owned(),
                account.to_owned(),
            ],
        )
    }
}

impl SecretVault {
    pub fn load(specs: &HashMap<String, SecretSpec>) -> Result<Self> {
        let mut values = HashMap::with_capacity(specs.len());
        let mut scrubbed_vars = Vec::new();

        for (name, spec) in specs {
            let value = match spec.source.as_str() {
                "env"
                    if spec.path.is_none()
                        && spec.command.is_none()
                        && spec.args.is_empty()
                        && spec.service.is_none()
                        && spec.account.is_none() =>
                {
                    let var = spec.var.as_ref().context("env secret requires var")?;
                    let value = Zeroizing::new(std::env::var(var).map_err(|_| {
                        anyhow::anyhow!("failed to load secret {name} from environment")
                    })?);
                    if spec.scrub_from_child {
                        scrubbed_vars.push(var.clone());
                    }
                    value
                }
                "file"
                    if spec.var.is_none()
                        && spec.command.is_none()
                        && spec.args.is_empty()
                        && spec.service.is_none()
                        && spec.account.is_none() =>
                {
                    let path = spec.path.as_ref().context("file secret requires path")?;
                    let mut value = Zeroizing::new(
                        std::fs::read_to_string(path)
                            .with_context(|| format!("failed to load secret {name} from file"))?,
                    );
                    strip_one_line_ending(&mut value);
                    value
                }
                "command"
                    if spec.var.is_none()
                        && spec.path.is_none()
                        && spec.service.is_none()
                        && spec.account.is_none() =>
                {
                    let program = spec
                        .command
                        .as_deref()
                        .filter(|cmd| !cmd.is_empty())
                        .context("command secret requires command")?;
                    run_secret_command(
                        name,
                        program,
                        &spec.args,
                        Duration::from_secs(spec.timeout_secs),
                    )?
                }
                "keychain"
                    if spec.var.is_none()
                        && spec.path.is_none()
                        && spec.command.is_none()
                        && spec.args.is_empty() =>
                {
                    let service = spec
                        .service
                        .as_deref()
                        .filter(|s| !s.is_empty())
                        .context("keychain secret requires service")?;
                    let account = spec
                        .account
                        .as_deref()
                        .filter(|a| !a.is_empty())
                        .context("keychain secret requires account")?;
                    let (program, args) = keychain_lookup_command(service, account);
                    run_secret_command(
                        name,
                        program,
                        &args,
                        Duration::from_secs(spec.timeout_secs),
                    )?
                }
                _ => bail!("invalid source or fields for secret {name}"),
            };
            if value.is_empty() {
                bail!("secret {name} is empty");
            }
            if !value.bytes().all(|byte| byte.is_ascii_graphic()) {
                bail!("secret {name} contains invalid bearer token characters");
            }
            values.insert(name.clone(), value);
        }

        Ok(Self {
            values,
            scrubbed_vars,
        })
    }

    /// Borrow a named secret without making another copy.
    pub fn get(&self, name: &str) -> Option<&str> {
        self.values.get(name).map(|value| value.as_str())
    }

    /// Remove configured environment sources, including explicit command overrides.
    pub fn scrub_child_command(&self, command: &mut Command) {
        for var in &self.scrubbed_vars {
            command.env_remove(var);
        }
    }

    /// Redact literal occurrences of secrets at least eight bytes long.
    pub fn redact(&self, text: &str) -> String {
        let mut output = String::with_capacity(text.len());
        let mut copied_until = 0;
        let mut redacted_until = 0;
        for (start, _) in text.char_indices() {
            for value in self.values.values().filter(|value| value.len() >= 8) {
                if text[start..].starts_with(value.as_str()) {
                    if start >= redacted_until {
                        output.push_str(&text[copied_until..start]);
                        output.push_str("[REDACTED_SECRET]");
                    }
                    redacted_until = redacted_until.max(start + value.len());
                    copied_until = redacted_until;
                }
            }
        }
        output.push_str(&text[copied_until..]);
        output
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    fn env_spec(var: &str, scrub_from_child: bool) -> SecretSpec {
        SecretSpec {
            source: "env".into(),
            var: Some(var.into()),
            path: None,
            command: None,
            args: Vec::new(),
            service: None,
            account: None,
            timeout_secs: 10,
            scrub_from_child,
        }
    }

    fn file_spec(path: PathBuf) -> SecretSpec {
        SecretSpec {
            source: "file".into(),
            var: None,
            path: Some(path),
            command: None,
            args: Vec::new(),
            service: None,
            account: None,
            timeout_secs: 10,
            scrub_from_child: true,
        }
    }

    fn command_spec(command: &str, args: &[&str], timeout_secs: u64) -> SecretSpec {
        SecretSpec {
            source: "command".into(),
            var: None,
            path: None,
            command: Some(command.to_owned()),
            args: args.iter().map(|arg| (*arg).to_owned()).collect(),
            service: None,
            account: None,
            timeout_secs,
            scrub_from_child: true,
        }
    }

    #[test]
    fn missing_or_empty_sources_fail_closed() {
        let var = format!("LEGIRON_MISSING_{}", uuid::Uuid::new_v4().simple());
        assert!(
            SecretVault::load(&HashMap::from([("missing".into(), env_spec(&var, true))])).is_err()
        );
        std::env::set_var(&var, "");
        let empty_env = SecretVault::load(&HashMap::from([("empty".into(), env_spec(&var, true))]));
        std::env::remove_var(&var);
        assert!(empty_env.is_err());

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("token");
        assert!(SecretVault::load(&HashMap::from([(
            "missing".into(),
            file_spec(path.clone())
        )]))
        .is_err());
        std::fs::write(&path, "").unwrap();
        assert!(SecretVault::load(&HashMap::from([("empty".into(), file_spec(path))])).is_err());
    }

    #[test]
    fn scrubs_only_requested_environment_sources() {
        let suffix = uuid::Uuid::new_v4().simple().to_string();
        let scrubbed = format!("LEGIRON_SCRUB_{suffix}");
        let retained = format!("LEGIRON_RETAIN_{suffix}");
        std::env::set_var(&scrubbed, "secret-one");
        std::env::set_var(&retained, "secret-two");
        let vault = SecretVault::load(&HashMap::from([
            ("one".into(), env_spec(&scrubbed, true)),
            ("two".into(), env_spec(&retained, false)),
        ]))
        .unwrap();
        std::env::remove_var(&scrubbed);
        std::env::remove_var(&retained);

        assert_eq!(vault.get("one"), Some("secret-one"));
        assert_eq!(vault.get("unknown"), None);
        let mut command = Command::new("unused");
        command.env(&scrubbed, "override").env(&retained, "kept");
        vault.scrub_child_command(&mut command);
        let env = command.get_envs().collect::<HashMap<_, _>>();
        assert_eq!(env.get(std::ffi::OsStr::new(&scrubbed)), Some(&None));
        assert_eq!(
            env.get(std::ffi::OsStr::new(&retained)).and_then(|v| *v),
            Some(std::ffi::OsStr::new("kept"))
        );
    }

    #[test]
    fn file_tokens_strip_one_line_ending_and_reject_invalid_header_characters() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("token");
        let specs = HashMap::from([("token".into(), file_spec(path.clone()))]);

        for content in ["token-value", "token-value\n", "token-value\r\n"] {
            std::fs::write(&path, content).unwrap();
            let vault = SecretVault::load(&specs).unwrap();
            assert_eq!(vault.get("token"), Some("token-value"));
        }
        for content in [
            "\n",
            "\r\n",
            "token\nvalue",
            "token\rvalue",
            "token value",
            "token\tvalue",
            "token\n\n",
            "秘密",
        ] {
            std::fs::write(&path, content).unwrap();
            assert!(SecretVault::load(&specs).is_err());
        }
    }

    #[test]
    fn environment_tokens_reject_invalid_header_characters_without_trimming() {
        let var = format!("LEGIRON_INVALID_{}", uuid::Uuid::new_v4().simple());
        let specs = HashMap::from([("token".into(), env_spec(&var, true))]);
        std::env::set_var(&var, "token\n");
        let result = SecretVault::load(&specs);
        std::env::remove_var(&var);
        assert!(result.is_err());
    }

    #[test]
    fn redacts_overlapping_long_secrets_without_exposing_suffixes() {
        let dir = tempfile::tempdir().unwrap();
        let specs = [("a", "abcdefgh"), ("b", "defghijk"), ("short", "1234567")]
            .into_iter()
            .map(|(name, value)| {
                let path = dir.path().join(name);
                std::fs::write(&path, value).unwrap();
                (name.to_owned(), file_spec(path))
            })
            .collect();
        let vault = SecretVault::load(&specs).unwrap();
        assert_eq!(
            vault.redact("abcdefghijk 1234567 秘密 abcdefgh"),
            "[REDACTED_SECRET] 1234567 秘密 [REDACTED_SECRET]"
        );
    }

    #[test]
    fn command_secret_loads_trimmed_value_and_fails_closed_on_error_or_timeout() {
        let ok_specs = HashMap::from([(
            "tok".to_owned(),
            command_spec("printf", &["helper-secret-value\\n"], 5),
        )]);
        let vault = SecretVault::load(&ok_specs).unwrap();
        assert_eq!(vault.get("tok"), Some("helper-secret-value"));
        assert_eq!(
            vault.redact("header=helper-secret-value"),
            "header=[REDACTED_SECRET]"
        );

        let crlf_specs = HashMap::from([(
            "tok".to_owned(),
            command_spec("printf", &["helper-crlf-token\\r\\n"], 5),
        )]);
        assert_eq!(
            SecretVault::load(&crlf_specs).unwrap().get("tok"),
            Some("helper-crlf-token")
        );

        // Non-zero exit fails closed without echoing helper args or stderr.
        let fail_specs = HashMap::from([(
            "tok".to_owned(),
            command_spec(
                "sh",
                &[
                    "-c",
                    "echo leaked-stderr >&2; echo leaked-stdout; exit 7",
                    "sensitive-arg",
                ],
                5,
            ),
        )]);
        let err = SecretVault::load(&fail_specs).err().unwrap().to_string();
        assert!(!err.contains("leaked-stderr"));
        assert!(!err.contains("leaked-stdout"));
        assert!(!err.contains("sensitive-arg"));

        // Timeout kills the helper and fails closed.
        let slow_specs = HashMap::from([("tok".to_owned(), command_spec("sleep", &["10"], 1))]);
        let start = Instant::now();
        let err = SecretVault::load(&slow_specs).err().unwrap().to_string();
        assert!(err.contains("timed out"));
        assert!(start.elapsed() < Duration::from_secs(5));

        // Invalid whitespace / bearer chars rejected just like file source.
        let bad_specs = HashMap::from([(
            "tok".to_owned(),
            command_spec("printf", &["bad token\\n"], 5),
        )]);
        assert!(SecretVault::load(&bad_specs).is_err());

        // Never invokes a shell.
        let no_shell = HashMap::from([(
            "tok".to_owned(),
            command_spec("printf", &["literal$(echo_no_shell)"], 5),
        )]);
        assert_eq!(
            SecretVault::load(&no_shell).unwrap().get("tok"),
            Some("literal$(echo_no_shell)")
        );
    }

    #[test]
    fn keychain_lookup_command_uses_argv_only_without_secret_material() {
        let (program, args) = keychain_lookup_command("legiron-github", "frost");
        if cfg!(target_os = "macos") {
            assert_eq!(program, "security");
            assert_eq!(
                args,
                vec![
                    "find-generic-password",
                    "-s",
                    "legiron-github",
                    "-a",
                    "frost",
                    "-w"
                ]
            );
        } else {
            assert_eq!(program, "secret-tool");
            assert_eq!(
                args,
                vec!["lookup", "service", "legiron-github", "account", "frost"]
            );
        }
    }
}
