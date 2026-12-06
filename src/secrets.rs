use crate::policy::SecretSpec;
use anyhow::{bail, Context, Result};
use std::collections::HashMap;
use std::process::Command;
use zeroize::Zeroizing;

/// Secrets held by the supervisor for upstream authentication and log redaction.
pub struct SecretVault {
    values: HashMap<String, Zeroizing<String>>,
    scrubbed_vars: Vec<String>,
}

impl SecretVault {
    pub fn load(specs: &HashMap<String, SecretSpec>) -> Result<Self> {
        let mut values = HashMap::with_capacity(specs.len());
        let mut scrubbed_vars = Vec::new();

        for (name, spec) in specs {
            let value = match spec.source.as_str() {
                "env" if spec.path.is_none() => {
                    let var = spec.var.as_ref().context("env secret requires var")?;
                    let value = Zeroizing::new(std::env::var(var).map_err(|_| {
                        anyhow::anyhow!("failed to load secret {name} from environment")
                    })?);
                    if spec.scrub_from_child {
                        scrubbed_vars.push(var.clone());
                    }
                    value
                }
                "file" if spec.var.is_none() => {
                    let path = spec.path.as_ref().context("file secret requires path")?;
                    let mut value = Zeroizing::new(
                        std::fs::read_to_string(path)
                            .with_context(|| format!("failed to load secret {name} from file"))?,
                    );
                    if value.ends_with('\n') {
                        value.pop();
                        if value.ends_with('\r') {
                            value.pop();
                        }
                    }
                    value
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
            scrub_from_child,
        }
    }

    fn file_spec(path: PathBuf) -> SecretSpec {
        SecretSpec {
            source: "file".into(),
            var: None,
            path: Some(path),
            scrub_from_child: true,
        }
    }

    #[test]
    fn missing_or_empty_sources_fail_closed() {
        let var = format!("LEGIRONS_MISSING_{}", uuid::Uuid::new_v4().simple());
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
        let scrubbed = format!("LEGIRONS_SCRUB_{suffix}");
        let retained = format!("LEGIRONS_RETAIN_{suffix}");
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
        let var = format!("LEGIRONS_INVALID_{}", uuid::Uuid::new_v4().simple());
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
}
