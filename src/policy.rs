use std::collections::HashMap;
use std::path::{Path, PathBuf};

use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ActionTarget {
    Cli {
        executable: PathBuf,
        argv: Vec<String>,
        cwd: PathBuf,
    },
    McpToolCall {
        server: String,
        tool_name: String,
        canonical_args: String,
        args_sha256: String,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PolicyDecision {
    Allow,
    AllowAndLog,
    RequireApproval,
    Deny,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct PolicyRules {
    pub allow: Vec<String>,
    pub allow_and_log: Vec<String>,
    pub require_approval: Vec<String>,
    pub deny: Vec<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GitPolicy {
    #[serde(default)]
    pub allow: Vec<String>,
    #[serde(default)]
    pub allow_and_log: Vec<String>,
    #[serde(default)]
    pub require_approval: Vec<String>,
    #[serde(default)]
    pub deny: Vec<String>,
    pub default_decision: PolicyDecision,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct CliPolicy {
    pub git: Option<GitPolicy>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SecretSpec {
    pub source: String,
    pub var: Option<String>,
    pub path: Option<PathBuf>,
    #[serde(default = "default_true")]
    pub scrub_from_child: bool,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct McpAuth {
    #[serde(rename = "type")]
    pub kind: String,
    pub secret: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct McpServerPolicy {
    pub url: String,
    #[serde(default = "default_timeout")]
    pub timeout_secs: u64,
    #[serde(default)]
    pub annotate_tools_list: bool,
    pub default_decision: PolicyDecision,
    pub auth: Option<McpAuth>,
    #[serde(default)]
    pub rules: PolicyRules,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct McpPolicy {
    pub servers: HashMap<String, McpServerPolicy>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyConfig {
    pub version: u32,
    #[serde(default)]
    pub cli: CliPolicy,
    #[serde(default)]
    pub secrets: HashMap<String, SecretSpec>,
    #[serde(default)]
    pub mcp: McpPolicy,
}

fn default_true() -> bool {
    true
}

fn default_timeout() -> u64 {
    30
}

pub(crate) fn valid_mcp_upstream(url: &str) -> bool {
    let Ok(uri) = url.parse::<ureq::http::Uri>() else {
        return false;
    };
    let Some(authority) = uri.authority() else {
        return false;
    };
    if uri.host().is_none_or(str::is_empty)
        || authority.as_str().contains('@')
        || url.contains('#')
        || (authority.as_str().contains(':')
            && !authority.as_str().ends_with(']')
            && authority.port_u16().is_none())
    {
        return false;
    }
    match uri.scheme_str() {
        Some("https") => true,
        Some("http") => uri.host() == Some("127.0.0.1"),
        _ => false,
    }
}

impl PolicyConfig {
    pub fn from_file(path: impl AsRef<Path>) -> Result<Self> {
        let path = path.as_ref();
        let contents = std::fs::read_to_string(path)
            .with_context(|| format!("failed to read policy {}", path.display()))?;
        let config: Self = toml::from_str(&contents)
            .with_context(|| format!("invalid policy {}", path.display()))?;
        config.validate()?;
        Ok(config)
    }

    pub fn validate(&self) -> Result<()> {
        if self.version != 1 {
            bail!("unsupported policy version {}", self.version);
        }
        for (name, spec) in &self.secrets {
            match spec.source.as_str() {
                "env"
                    if spec.var.as_deref().is_some_and(|v| !v.is_empty())
                        && spec.path.is_none() => {}
                "file"
                    if spec
                        .path
                        .as_ref()
                        .is_some_and(|p| !p.as_os_str().is_empty())
                        && spec.var.is_none() => {}
                _ => bail!("invalid source for secret {name}"),
            }
        }
        for (name, server) in &self.mcp.servers {
            if name.is_empty()
                || name.contains('/')
                || !valid_mcp_upstream(&server.url)
                || server.timeout_secs == 0
            {
                bail!("invalid MCP server {name}");
            }
            if let Some(auth) = &server.auth {
                if auth.kind != "bearer" || !self.secrets.contains_key(&auth.secret) {
                    bail!("invalid auth or unknown secret for MCP server {name}");
                }
            }
        }
        Ok(())
    }
}

/// Serialize JSON with object keys sorted recursively, then hash those exact bytes.
pub fn canonicalize_json_and_hash(value: &serde_json::Value) -> (String, String) {
    fn append(value: &serde_json::Value, out: &mut String) {
        match value {
            serde_json::Value::Object(object) => {
                out.push('{');
                let mut keys: Vec<_> = object.keys().collect();
                keys.sort_unstable();
                for (index, key) in keys.into_iter().enumerate() {
                    if index > 0 {
                        out.push(',');
                    }
                    out.push_str(&serde_json::to_string(key).expect("JSON string serialization"));
                    out.push(':');
                    append(&object[key], out);
                }
                out.push('}');
            }
            serde_json::Value::Array(values) => {
                out.push('[');
                for (index, value) in values.iter().enumerate() {
                    if index > 0 {
                        out.push(',');
                    }
                    append(value, out);
                }
                out.push(']');
            }
            _ => out.push_str(&value.to_string()),
        }
    }
    let mut canonical = String::new();
    append(value, &mut canonical);
    let digest = Sha256::digest(canonical.as_bytes());
    let mut hash = String::with_capacity(digest.len() * 2);
    for byte in digest {
        use std::fmt::Write as _;
        let _ = write!(&mut hash, "{byte:02x}");
    }
    (canonical, hash)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Action {
    pub tool: String,
    pub operation: String,
    pub argv: Vec<String>,
    pub cwd: PathBuf,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Decision {
    Allow,
    AllowAndLog,
    RequireApproval { rule_id: String, reason: String },
    Deny { rule_id: String, reason: String },
}

#[derive(Debug, Clone, Default)]
pub struct PolicyEngine {
    config: Option<PolicyConfig>,
}
pub fn git_operation(argv: &[String]) -> String {
    let mut index = usize::from(argv.first().is_some_and(|argument| argument == "git"));
    while let Some(argument) = argv.get(index).map(String::as_str) {
        match argument {
            "--" => {
                return argv
                    .get(index + 1)
                    .map_or_else(String::new, |value| value.to_ascii_lowercase());
            }
            "--no-lazy-fetch"
            | "--no-advice"
            | "--no-pager"
            | "--paginate"
            | "-p"
            | "-P"
            | "--no-replace-objects"
            | "--bare"
            | "--literal-pathspecs"
            | "--no-literal-pathspecs"
            | "--glob-pathspecs"
            | "--noglob-pathspecs"
            | "--icase-pathspecs"
            | "--no-optional-locks" => index += 1,
            "-C" | "-c" | "--git-dir" | "--work-tree" | "--namespace" | "--exec-path"
            | "--config-env" | "--super-prefix" | "--attr-source" => {
                if argv.get(index + 1).is_none() {
                    return String::new();
                }
                index += 2;
            }
            value if (value.starts_with("-C") || value.starts_with("-c")) && value.len() > 2 => {
                index += 1;
            }
            value
                if [
                    "--git-dir=",
                    "--work-tree=",
                    "--namespace=",
                    "--exec-path=",
                    "--config-env=",
                    "--super-prefix=",
                    "--attr-source=",
                ]
                .iter()
                .any(|prefix| value.starts_with(prefix)) =>
            {
                index += 1;
            }
            value => return value.to_ascii_lowercase(),
        }
    }
    String::new()
}

impl PolicyEngine {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn from_file(path: impl AsRef<Path>) -> Result<Self> {
        Ok(Self {
            config: Some(PolicyConfig::from_file(path)?),
        })
    }

    pub fn config(&self) -> Option<&PolicyConfig> {
        self.config.as_ref()
    }

    pub fn evaluate_mcp(&self, server: &str, tool_name: &str) -> Decision {
        let Some(policy) = self.config.as_ref().and_then(|c| c.mcp.servers.get(server)) else {
            return Decision::Deny {
                rule_id: "mcp.unknown_server".to_owned(),
                reason: "MCP server is not configured".to_owned(),
            };
        };
        let decision = policy.rules.decision(tool_name, policy.default_decision);
        decision.to_decision(format!("mcp.{server}.{tool_name}"))
    }

    pub fn mcp_policy_badge(&self, server: &str, tool_name: &str) -> &'static str {
        match self.evaluate_mcp(server, tool_name) {
            Decision::Allow | Decision::AllowAndLog => "allow",
            Decision::RequireApproval { .. } => "approval_required",
            Decision::Deny { .. } => "deny",
        }
    }

    pub fn evaluate(&self, action: &Action) -> Decision {
        if !action.tool.eq_ignore_ascii_case("git") {
            return Decision::Deny {
                rule_id: "tool.unsupported".to_owned(),
                reason: "only git interception is supported".to_owned(),
            };
        }
        if action.operation.starts_with('-') {
            return Decision::Deny {
                rule_id: "git.unknown_global_option".to_owned(),
                reason: "unrecognized Git global option".to_owned(),
            };
        }
        if let Some(policy) = self.config.as_ref().and_then(|c| c.cli.git.as_ref()) {
            let operation = action.operation.to_ascii_lowercase();
            return decide_rules(
                &operation,
                &policy.deny,
                &policy.require_approval,
                &policy.allow_and_log,
                &policy.allow,
                policy.default_decision,
            )
            .to_decision(format!("git.{operation}"));
        }

        match action.operation.to_ascii_lowercase().as_str() {
            "status" | "diff" | "log" | "show" | "branch" | "rev-parse" => Decision::Allow,
            "add" | "commit" | "checkout" | "switch" | "restore" => Decision::AllowAndLog,
            "push" => Decision::RequireApproval {
                rule_id: "git.push".to_owned(),
                reason: "remote repository modification requires explicit operator approval"
                    .to_owned(),
            },
            _ => Decision::AllowAndLog,
        }
    }
}

impl PolicyRules {
    fn decision(&self, name: &str, default: PolicyDecision) -> PolicyDecision {
        decide_rules(
            name,
            &self.deny,
            &self.require_approval,
            &self.allow_and_log,
            &self.allow,
            default,
        )
    }
}

fn decide_rules(
    name: &str,
    deny: &[String],
    require_approval: &[String],
    allow_and_log: &[String],
    allow: &[String],
    default: PolicyDecision,
) -> PolicyDecision {
    if deny.iter().any(|rule| rule == name) {
        PolicyDecision::Deny
    } else if require_approval.iter().any(|rule| rule == name) {
        PolicyDecision::RequireApproval
    } else if allow_and_log.iter().any(|rule| rule == name) {
        PolicyDecision::AllowAndLog
    } else if allow.iter().any(|rule| rule == name) {
        PolicyDecision::Allow
    } else {
        default
    }
}

impl PolicyDecision {
    fn to_decision(self, rule_id: String) -> Decision {
        match self {
            Self::Allow => Decision::Allow,
            Self::AllowAndLog => Decision::AllowAndLog,
            Self::RequireApproval => Decision::RequireApproval {
                rule_id,
                reason: "policy requires explicit operator approval".to_owned(),
            },
            Self::Deny => Decision::Deny {
                rule_id,
                reason: "action denied by policy".to_owned(),
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn policy_rules_prioritize_denial_and_reject_unknown_secrets() {
        let source = r#"
version = 1
[cli.git]
allow = ["push"]
deny = ["push"]
default_decision = "allow_and_log"
[mcp.servers.github]
url = "https://example.com/mcp"
default_decision = "require_approval"
[mcp.servers.github.auth]
type = "bearer"
secret = "token"
[mcp.servers.github.rules]
allow = ["remove"]
deny = ["remove"]
"#;
        let mut config: PolicyConfig = toml::from_str(source).unwrap();
        assert!(config.validate().is_err());
        config.secrets.insert(
            "token".into(),
            SecretSpec {
                source: "env".into(),
                var: Some("TOKEN".into()),
                path: None,
                scrub_from_child: true,
            },
        );
        config.validate().unwrap();
        let engine = PolicyEngine {
            config: Some(config),
        };
        assert!(matches!(
            engine.evaluate_mcp("github", "remove"),
            Decision::Deny { .. }
        ));
        assert!(
            matches!(engine.evaluate_mcp("missing", "remove"), Decision::Deny { rule_id, .. } if rule_id == "mcp.unknown_server")
        );
        assert!(matches!(
            engine.evaluate_mcp("github", "other"),
            Decision::RequireApproval { .. }
        ));
        let action = Action {
            tool: "git".into(),
            operation: "push".into(),
            argv: vec![],
            cwd: PathBuf::new(),
        };
        assert!(matches!(engine.evaluate(&action), Decision::Deny { .. }));
    }

    #[test]
    fn canonical_json_sorts_nested_keys_and_preserves_array_order() {
        let value: serde_json::Value =
            serde_json::from_str(r#"{"b":[{"z":0,"a":1},2],"a":true}"#).unwrap();
        let (canonical, hash) = canonicalize_json_and_hash(&value);
        assert_eq!(canonical, r#"{"a":true,"b":[{"a":1,"z":0},2]}"#);
        let (_, simple_hash) = canonicalize_json_and_hash(&serde_json::json!({"b":2,"a":1}));
        assert_eq!(
            simple_hash,
            "43258cff783fe7036d8a43033f830adfc60ec037382473548ac742b888292777"
        );
        assert_eq!(hash.len(), 64);
    }
}
