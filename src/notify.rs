use crate::secrets::SecretVault;
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::process::{Command, Stdio};
use std::sync::Arc;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct NotifyConfig {
    pub desktop: bool,
    pub bell: bool,
}

impl NotifyConfig {
    pub fn is_enabled(self) -> bool {
        self.desktop || self.bell
    }
}

pub trait NotifyBackend: Send + Sync {
    fn send_desktop(&self, title: &str, body: &str) -> std::io::Result<()>;
    fn send_bell(&self) -> std::io::Result<()>;
}

struct SystemNotifyBackend;

impl NotifyBackend for SystemNotifyBackend {
    fn send_desktop(&self, title: &str, body: &str) -> std::io::Result<()> {
        #[cfg(target_os = "macos")]
        {
            let status = Command::new("osascript")
                .args([
                    "-e",
                    "on run argv",
                    "-e",
                    "display notification (item 2 of argv) with title (item 1 of argv)",
                    "-e",
                    "end run",
                    "--",
                    title,
                    body,
                ])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status()?;
            return if status.success() {
                Ok(())
            } else {
                Err(std::io::Error::other(format!(
                    "osascript exited with {status}"
                )))
            };
        }
        #[cfg(not(target_os = "macos"))]
        {
            let status = Command::new("notify-send")
                .args(["--app-name=LegIrons", "--", title, body])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status()?;
            if status.success() {
                Ok(())
            } else {
                Err(std::io::Error::other(format!(
                    "notify-send exited with {status}"
                )))
            }
        }
    }

    fn send_bell(&self) -> std::io::Result<()> {
        let mut tty = std::fs::OpenOptions::new()
            .write(true)
            .custom_flags(libc::O_CLOEXEC | libc::O_NOCTTY | libc::O_NONBLOCK)
            .open("/dev/tty")?;
        tty.write_all(b"\x07")?;
        tty.flush()
    }
}

pub struct Notifier {
    config: NotifyConfig,
    vault: Option<Arc<SecretVault>>,
    console_url: Option<String>,
    backend: Box<dyn NotifyBackend>,
}

impl Notifier {
    pub fn new(
        config: NotifyConfig,
        vault: Option<Arc<SecretVault>>,
        console_url: Option<String>,
    ) -> Self {
        Self::with_backend(config, vault, console_url, Box::new(SystemNotifyBackend))
    }

    pub fn with_backend(
        config: NotifyConfig,
        vault: Option<Arc<SecretVault>>,
        console_url: Option<String>,
        backend: Box<dyn NotifyBackend>,
    ) -> Self {
        Self {
            config,
            vault,
            console_url: console_url.map(|url| strip_url_fragment(&url)),
            backend,
        }
    }

    pub fn notify_approval_activated(&self, summary: &str, rule_id: &str) {
        if !self.config.is_enabled() {
            return;
        }
        if self.config.desktop {
            let (title, body) = format_notification(
                summary,
                rule_id,
                self.console_url.as_deref(),
                self.vault.as_deref(),
            );
            if let Err(error) = self.backend.send_desktop(&title, &body) {
                eprintln!("legiron: desktop notification failed: {error}");
            }
        }
        if self.config.bell {
            if let Err(error) = self.backend.send_bell() {
                eprintln!("legiron: terminal bell notification failed: {error}");
            }
        }
    }
}

pub fn strip_url_fragment(url: &str) -> String {
    url.split('#').next().unwrap_or(url).to_owned()
}

pub fn format_notification(
    summary: &str,
    rule_id: &str,
    console_url: Option<&str>,
    vault: Option<&SecretVault>,
) -> (String, String) {
    let sanitize = |text: &str| {
        let redacted = match vault {
            Some(vault) => vault.redact(text),
            None => text.to_owned(),
        };
        redacted
            .chars()
            .filter(|ch| !ch.is_control())
            .collect::<String>()
    };
    let title = "LegIrons approval required".to_owned();
    let mut body = format!("{} (rule: {})", sanitize(summary), sanitize(rule_id));
    if let Some(url) = console_url {
        let safe_url = sanitize(&strip_url_fragment(url));
        if !safe_url.is_empty() {
            body.push('\n');
            body.push_str(&safe_url);
        }
    }
    (title, body)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::policy::SecretSpec;
    use std::collections::HashMap;
    use std::sync::Mutex;

    #[derive(Default)]
    struct RecordingBackend {
        sent: Mutex<Vec<(String, String)>>,
        bells: Mutex<usize>,
        fail: bool,
    }

    impl NotifyBackend for Arc<RecordingBackend> {
        fn send_desktop(&self, title: &str, body: &str) -> std::io::Result<()> {
            if self.fail {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::NotFound,
                    "notify-send missing",
                ));
            }
            self.sent
                .lock()
                .unwrap()
                .push((title.to_owned(), body.to_owned()));
            Ok(())
        }

        fn send_bell(&self) -> std::io::Result<()> {
            if self.fail {
                return Err(std::io::Error::other("no tty"));
            }
            *self.bells.lock().unwrap() += 1;
            Ok(())
        }
    }

    #[test]
    fn notification_redacts_secrets_and_strips_token_fragment() {
        let dir = tempfile::tempdir().unwrap();
        let secret_file = dir.path().join("secret");
        std::fs::write(&secret_file, "super-secret-token\n").unwrap();
        let vault = Arc::new(
            SecretVault::load(&HashMap::from([(
                "tok".to_owned(),
                SecretSpec {
                    source: "file".to_owned(),
                    var: None,
                    path: Some(secret_file),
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
        let backend = Arc::new(RecordingBackend::default());
        let notifier = Notifier::with_backend(
            NotifyConfig {
                desktop: true,
                bell: true,
            },
            Some(vault),
            Some("http://127.0.0.1:41234/#token=must-not-appear".to_owned()),
            Box::new(Arc::clone(&backend)),
        );
        notifier.notify_approval_activated("git push origin super-secret-token\x07", "git.push");
        let sent = backend.sent.lock().unwrap();
        assert_eq!(sent.len(), 1);
        let (title, body) = &sent[0];
        assert_eq!(title, "LegIrons approval required");
        assert!(body.contains("[REDACTED_SECRET]"));
        assert!(!body.contains("super-secret-token"));
        assert!(!body.contains("must-not-appear"));
        assert!(!body.contains("#token="));
        assert!(body.contains("http://127.0.0.1:41234/"));
        assert!(!body.contains('\x07'));
        assert_eq!(*backend.bells.lock().unwrap(), 1);
    }

    #[test]
    fn notification_failures_do_not_panic_and_disabled_is_noop() {
        let failing = Arc::new(RecordingBackend {
            fail: true,
            ..Default::default()
        });
        let notifier = Notifier::with_backend(
            NotifyConfig {
                desktop: true,
                bell: true,
            },
            None,
            None,
            Box::new(Arc::clone(&failing)),
        );
        notifier.notify_approval_activated("git push", "git.push");

        let quiet = Arc::new(RecordingBackend::default());
        let disabled = Notifier::with_backend(
            NotifyConfig::default(),
            None,
            None,
            Box::new(Arc::clone(&quiet)),
        );
        disabled.notify_approval_activated("git push", "git.push");
        assert!(quiet.sent.lock().unwrap().is_empty());
        assert_eq!(*quiet.bells.lock().unwrap(), 0);
    }
}
