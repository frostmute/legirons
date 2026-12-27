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

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ToolPolicy {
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
#[serde(default)]
pub struct CliPolicy {
    pub git: Option<GitPolicy>,
    #[serde(flatten)]
    pub tools: HashMap<String, ToolPolicy>,
}

pub const BUILTIN_CLI_TOOLS: &[&str] = &["git", "gh", "npm", "cargo", "kubectl", "terraform"];

pub fn valid_cli_tool_name(name: &str) -> bool {
    !name.is_empty()
        && name != "."
        && name != ".."
        && name.len() <= 64
        && name.bytes().all(|byte| {
            byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_' || byte == b'.'
        })
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SecretSpec {
    pub source: String,
    pub var: Option<String>,
    pub path: Option<PathBuf>,
    pub command: Option<String>,
    #[serde(default)]
    pub args: Vec<String>,
    pub service: Option<String>,
    pub account: Option<String>,
    #[serde(default = "default_secret_timeout")]
    pub timeout_secs: u64,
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
pub struct ArgCondition {
    pub path: String,
    pub eq: Option<serde_json::Value>,
    #[serde(rename = "in")]
    pub in_values: Option<Vec<serde_json::Value>>,
    pub glob: Option<String>,
    pub lt: Option<f64>,
    pub gt: Option<f64>,
}

impl ArgCondition {
    fn operator_count(&self) -> usize {
        usize::from(self.eq.is_some())
            + usize::from(self.in_values.is_some())
            + usize::from(self.glob.is_some())
            + usize::from(self.lt.is_some())
            + usize::from(self.gt.is_some())
    }

    fn describe(&self) -> String {
        if let Some(value) = &self.eq {
            format!("{} eq {value}", self.path)
        } else if let Some(values) = &self.in_values {
            format!(
                "{} in {}",
                self.path,
                serde_json::Value::Array(values.clone())
            )
        } else if let Some(pattern) = &self.glob {
            format!("{} glob \"{pattern}\"", self.path)
        } else if let Some(bound) = self.lt {
            format!("{} lt {bound}", self.path)
        } else if let Some(bound) = self.gt {
            format!("{} gt {bound}", self.path)
        } else {
            format!("{} (invalid)", self.path)
        }
    }

    fn validate(&self) -> Result<()> {
        if !self.path.starts_with('/') {
            bail!(
                "arg rule path `{}` must be a JSON pointer starting with '/'",
                self.path
            );
        }
        if self.operator_count() != 1 {
            bail!(
                "arg rule for path `{}` must specify exactly one operator (eq, in, glob, lt, gt)",
                self.path
            );
        }
        if self.lt.is_some_and(|v| !v.is_finite()) || self.gt.is_some_and(|v| !v.is_finite()) {
            bail!(
                "arg rule numeric bound for path `{}` must be finite",
                self.path
            );
        }
        if self.in_values.as_ref().is_some_and(Vec::is_empty) {
            bail!(
                "arg rule `in` list for path `{}` cannot be empty",
                self.path
            );
        }
        Ok(())
    }

    /// Returns Ok(true) if matched, Ok(false) if not matched, Err if target type mismatches operator.
    fn evaluate(&self, args: &serde_json::Value) -> std::result::Result<bool, String> {
        let Some(actual) = args.pointer(&self.path) else {
            return Ok(false);
        };
        if let Some(expected) = &self.eq {
            return Ok(actual == expected);
        }
        if let Some(allowed) = &self.in_values {
            return Ok(allowed.iter().any(|candidate| candidate == actual));
        }
        if let Some(pattern) = &self.glob {
            let Some(text) = actual.as_str() else {
                return Err(format!(
                    "expected string at `{}` for glob condition",
                    self.path
                ));
            };
            return Ok(glob_match(pattern, text));
        }
        if let Some(bound) = self.lt {
            let Some(num) = actual.as_f64() else {
                return Err(format!(
                    "expected number at `{}` for lt condition",
                    self.path
                ));
            };
            return Ok(num < bound);
        }
        if let Some(bound) = self.gt {
            let Some(num) = actual.as_f64() else {
                return Err(format!(
                    "expected number at `{}` for gt condition",
                    self.path
                ));
            };
            return Ok(num > bound);
        }
        Err(format!("invalid condition for `{}`", self.path))
    }
}

fn glob_match(pattern: &str, text: &str) -> bool {
    let p: Vec<char> = pattern.chars().collect();
    let t: Vec<char> = text.chars().collect();
    let (mut pi, mut ti) = (0usize, 0usize);
    let mut star_pi: Option<usize> = None;
    let mut star_ti = 0usize;
    while ti < t.len() {
        if pi < p.len() && (p[pi] == '?' || p[pi] == t[ti]) {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star_pi = Some(pi);
            pi += 1;
            star_ti = ti;
        } else if let Some(sp) = star_pi {
            pi = sp + 1;
            star_ti += 1;
            ti = star_ti;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }
    pi == p.len()
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct McpArgRule {
    pub tool: String,
    pub decision: PolicyDecision,
    pub when: ArgCondition,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum McpTransport {
    #[default]
    Http,
    Stdio,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct McpServerPolicy {
    #[serde(default)]
    pub transport: McpTransport,
    #[serde(default)]
    pub url: String,
    pub command: Option<String>,
    #[serde(default)]
    pub args: Vec<String>,
    #[serde(default)]
    pub env: HashMap<String, String>,
    #[serde(default)]
    pub secret_env: HashMap<String, String>,
    #[serde(default = "default_timeout")]
    pub timeout_secs: u64,
    #[serde(default)]
    pub annotate_tools_list: bool,
    pub default_decision: PolicyDecision,
    pub auth: Option<McpAuth>,
    #[serde(default)]
    pub rules: PolicyRules,
    #[serde(default)]
    pub arg_rules: Vec<McpArgRule>,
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

fn default_secret_timeout() -> u64 {
    10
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
        if self.version != 1 && self.version != 2 {
            bail!("unsupported policy version {}", self.version);
        }
        for (name, spec) in &self.secrets {
            match spec.source.as_str() {
                "env"
                    if spec.var.as_deref().is_some_and(|v| !v.is_empty())
                        && spec.path.is_none()
                        && spec.command.is_none()
                        && spec.args.is_empty()
                        && spec.service.is_none()
                        && spec.account.is_none() => {}
                "file"
                    if spec
                        .path
                        .as_ref()
                        .is_some_and(|p| !p.as_os_str().is_empty())
                        && spec.var.is_none()
                        && spec.command.is_none()
                        && spec.args.is_empty()
                        && spec.service.is_none()
                        && spec.account.is_none() => {}
                "command"
                    if spec.command.as_deref().is_some_and(|c| !c.is_empty())
                        && spec.timeout_secs > 0
                        && spec.var.is_none()
                        && spec.path.is_none()
                        && spec.service.is_none()
                        && spec.account.is_none() => {}
                "keychain"
                    if spec.service.as_deref().is_some_and(|s| !s.is_empty())
                        && spec.account.as_deref().is_some_and(|a| !a.is_empty())
                        && spec.timeout_secs > 0
                        && spec.var.is_none()
                        && spec.path.is_none()
                        && spec.command.is_none()
                        && spec.args.is_empty() => {}
                _ => bail!("invalid source for secret {name}"),
            }
        }
        for tool in self.cli.tools.keys() {
            if !valid_cli_tool_name(tool) || tool.eq_ignore_ascii_case("git") {
                bail!("invalid CLI policy tool name `{tool}`");
            }
        }
        for (name, server) in &self.mcp.servers {
            if name.is_empty() || name.contains('/') || server.timeout_secs == 0 {
                bail!("invalid MCP server {name}");
            }
            match server.transport {
                McpTransport::Http => {
                    if !valid_mcp_upstream(&server.url) {
                        bail!("invalid MCP server {name}");
                    }
                    if server.command.is_some()
                        || !server.args.is_empty()
                        || !server.env.is_empty()
                        || !server.secret_env.is_empty()
                    {
                        bail!("HTTP MCP server {name} cannot specify stdio fields");
                    }
                    if let Some(auth) = &server.auth {
                        if auth.kind != "bearer" || !self.secrets.contains_key(&auth.secret) {
                            bail!("invalid auth or unknown secret for MCP server {name}");
                        }
                    }
                }
                McpTransport::Stdio => {
                    if !server.url.is_empty() || server.auth.is_some() {
                        bail!("stdio MCP server {name} cannot specify url or bearer auth");
                    }
                    if server.command.as_deref().is_none_or(str::is_empty) {
                        bail!("stdio MCP server {name} requires a non-empty command");
                    }
                    for (env_var, secret_name) in &server.secret_env {
                        if env_var.is_empty() || !self.secrets.contains_key(secret_name) {
                            bail!("stdio MCP server {name} references invalid or unknown secret {secret_name}");
                        }
                    }
                }
            }
            for rule in &server.arg_rules {
                if rule.tool.is_empty() {
                    bail!("empty tool name in arg_rules for MCP server {name}");
                }
                rule.when
                    .validate()
                    .with_context(|| format!("invalid arg rule for MCP server {name}"))?;
            }
        }
        Ok(())
    }

    pub fn warnings(&self) -> Vec<PolicyWarning> {
        let mut warnings = Vec::new();
        if let Some(git) = &self.cli.git {
            collect_rule_warnings(
                "cli.git",
                &git.deny,
                &git.require_approval,
                &git.allow_and_log,
                &git.allow,
                &mut warnings,
            );
            for (tier, list) in [
                ("deny", &git.deny),
                ("require_approval", &git.require_approval),
                ("allow_and_log", &git.allow_and_log),
                ("allow", &git.allow),
            ] {
                for entry in list {
                    if entry.starts_with('-') {
                        warnings.push(PolicyWarning {
                            scope: "cli.git".to_owned(),
                            rule: entry.clone(),
                            message: format!(
                                "entry `{entry}` in `cli.git.{tier}` can never match because leading-dash Git global options are denied as `git.unknown_global_option`"
                            ),
                        });
                    }
                }
            }
        }
        let mut cli_tools: Vec<_> = self.cli.tools.iter().collect();
        cli_tools.sort_by_key(|(name, _)| *name);
        for (tool, policy) in cli_tools {
            let scope = format!("cli.{tool}");
            collect_rule_warnings(
                &scope,
                &policy.deny,
                &policy.require_approval,
                &policy.allow_and_log,
                &policy.allow,
                &mut warnings,
            );
        }
        let mut servers: Vec<_> = self.mcp.servers.iter().collect();
        servers.sort_by_key(|(name, _)| *name);
        let mut used_secrets = std::collections::HashSet::new();
        for (name, server) in servers {
            if let Some(auth) = &server.auth {
                used_secrets.insert(auth.secret.as_str());
            }
            for secret_name in server.secret_env.values() {
                used_secrets.insert(secret_name.as_str());
            }
            let scope = format!("mcp.servers.{name}.rules");
            collect_rule_warnings(
                &scope,
                &server.rules.deny,
                &server.rules.require_approval,
                &server.rules.allow_and_log,
                &server.rules.allow,
                &mut warnings,
            );
        }
        let mut secret_names: Vec<_> = self.secrets.keys().collect();
        secret_names.sort();
        for name in secret_names {
            if !used_secrets.contains(name.as_str()) {
                warnings.push(PolicyWarning {
                    scope: format!("secrets.{name}"),
                    rule: name.clone(),
                    message: format!(
                        "secret `{name}` is declared but not referenced by any MCP server auth"
                    ),
                });
            }
        }
        warnings
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PolicyWarning {
    pub scope: String,
    pub rule: String,
    pub message: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PolicyExplanation {
    pub target: String,
    pub decision: &'static str,
    pub rule_id: String,
    pub reason: String,
    pub matched_by: String,
    pub shadowed_rules: Vec<String>,
}

fn collect_rule_warnings(
    scope: &str,
    deny: &[String],
    require_approval: &[String],
    allow_and_log: &[String],
    allow: &[String],
    warnings: &mut Vec<PolicyWarning>,
) {
    let tiers = [
        ("deny", deny),
        ("require_approval", require_approval),
        ("allow_and_log", allow_and_log),
        ("allow", allow),
    ];
    let mut winner: HashMap<&str, &str> = HashMap::new();
    for (tier, list) in tiers {
        let mut seen_in_tier = std::collections::HashSet::new();
        for entry in list {
            if !seen_in_tier.insert(entry.as_str()) {
                warnings.push(PolicyWarning {
                    scope: scope.to_owned(),
                    rule: entry.clone(),
                    message: format!("duplicate entry `{entry}` in `{scope}.{tier}`"),
                });
                continue;
            }
            if let Some(higher) = winner.get(entry.as_str()) {
                warnings.push(PolicyWarning {
                    scope: scope.to_owned(),
                    rule: entry.clone(),
                    message: format!(
                        "rule `{entry}` in `{scope}.{tier}` can never match because `{scope}.{higher}` takes precedence"
                    ),
                });
            } else {
                winner.insert(entry.as_str(), tier);
            }
        }
    }
}

pub fn render_policy_template(profile: &str) -> Result<&'static str> {
    match profile {
        "generic" => Ok(POLICY_TEMPLATE_GENERIC),
        "claude-code" => Ok(POLICY_TEMPLATE_CLAUDE_CODE),
        "codex" => Ok(POLICY_TEMPLATE_CODEX),
        other => bail!("unknown init profile `{other}` (expected generic, claude-code, or codex)"),
    }
}

const POLICY_TEMPLATE_GENERIC: &str = r#"# LegIrons Policy & MCP Broker Configuration (profile: generic)
# Precedence: deny > require_approval > allow_and_log > allow > default_decision
# Fail-closed: unknown MCP servers are denied, and unrecognized Git global options are denied.

version = 1

[cli.git]
allow = ["status", "diff", "log", "show", "branch", "rev-parse"]
allow_and_log = ["add", "commit", "checkout", "switch", "restore"]
require_approval = ["push"]
default_decision = "allow_and_log"

# Uncomment to load secrets before spawning the child (scrubbed from child env by default):
# [secrets.github_pat]
# source = "env"
# var = "GITHUB_TOKEN"
# scrub_from_child = true
#
# Uncomment to proxy a Streamable HTTP MCP server at $LEGIRON_MCP_URL/github:
# [mcp.servers.github]
# url = "https://api.githubcopilot.com/mcp/"
# timeout_secs = 30
# annotate_tools_list = true
# default_decision = "require_approval"
#
# [mcp.servers.github.auth]
# type = "bearer"
# secret = "github_pat"
#
# [mcp.servers.github.rules]
# allow = ["get_issue", "list_pull_requests", "get_file_contents", "search_code"]
# allow_and_log = ["create_branch", "add_issue_comment"]
# require_approval = ["create_pull_request", "merge_pull_request", "push_files"]
# deny = ["delete_repository"]
"#;

const POLICY_TEMPLATE_CLAUDE_CODE: &str = r#"# LegIrons Policy & MCP Broker Configuration (profile: claude-code)
# Run with: legiron run --policy ./legiron.toml claude
# Precedence: deny > require_approval > allow_and_log > allow > default_decision

version = 1

[cli.git]
allow = ["status", "diff", "log", "show", "branch", "rev-parse"]
allow_and_log = ["add", "commit", "checkout", "switch", "restore", "stash", "fetch"]
require_approval = ["push", "rebase", "reset", "clean"]
default_decision = "allow_and_log"

[secrets.github_pat]
source = "env"
var = "GITHUB_TOKEN"
scrub_from_child = true

[mcp.servers.github]
url = "https://api.githubcopilot.com/mcp/"
timeout_secs = 30
annotate_tools_list = true
default_decision = "require_approval"

[mcp.servers.github.auth]
type = "bearer"
secret = "github_pat"

[mcp.servers.github.rules]
allow = ["get_issue", "list_pull_requests", "get_file_contents", "search_code"]
allow_and_log = ["create_branch", "add_issue_comment"]
require_approval = ["create_pull_request", "merge_pull_request", "push_files"]
deny = ["delete_repository"]
"#;

const POLICY_TEMPLATE_CODEX: &str = r#"# LegIrons Policy & MCP Broker Configuration (profile: codex)
# Run with: legiron run --policy ./legiron.toml codex
# Precedence: deny > require_approval > allow_and_log > allow > default_decision

version = 1

[cli.git]
allow = ["status", "diff", "log", "show", "branch", "rev-parse"]
allow_and_log = ["add", "commit", "checkout", "switch", "restore", "fetch"]
require_approval = ["push", "rebase", "reset", "clean"]
default_decision = "require_approval"

[secrets.github_pat]
source = "env"
var = "GITHUB_TOKEN"
scrub_from_child = true

[mcp.servers.github]
url = "https://api.githubcopilot.com/mcp/"
timeout_secs = 30
annotate_tools_list = true
default_decision = "require_approval"

[mcp.servers.github.auth]
type = "bearer"
secret = "github_pat"

[mcp.servers.github.rules]
allow = ["get_issue", "list_pull_requests", "get_file_contents", "search_code"]
allow_and_log = ["create_branch", "add_issue_comment"]
require_approval = ["create_pull_request", "merge_pull_request", "push_files"]
deny = ["delete_repository"]
"#;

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
    git_subcommand_and_args(argv).0
}

/// Parse global options and return the lowercased subcommand plus remaining args.
pub fn git_subcommand_and_args(argv: &[String]) -> (String, &[String]) {
    let mut index = usize::from(argv.first().is_some_and(|argument| argument == "git"));
    while let Some(argument) = argv.get(index).map(String::as_str) {
        match argument {
            "--" => {
                let op = argv
                    .get(index + 1)
                    .map_or_else(String::new, |value| value.to_ascii_lowercase());
                let rest = argv.get(index + 2..).unwrap_or(&[]);
                return (op, rest);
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
                    return (String::new(), &[]);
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
            value => {
                let rest = argv.get(index + 1..).unwrap_or(&[]);
                return (value.to_ascii_lowercase(), rest);
            }
        }
    }
    (String::new(), &[])
}

fn has_short_flag(arg: &str, flag: char) -> bool {
    arg.starts_with('-') && !arg.starts_with("--") && arg.len() > 1 && arg[1..].contains(flag)
}

fn inline_git_aliases(argv: &[String]) -> HashMap<String, String> {
    let mut aliases = HashMap::new();
    let mut index = usize::from(argv.first().is_some_and(|a| a == "git"));
    while let Some(arg) = argv.get(index).map(String::as_str) {
        if arg == "--" {
            break;
        }
        if arg == "-c" {
            if let Some(kv) = argv.get(index + 1) {
                if let Some((key, val)) = kv.split_once('=') {
                    if let Some(name) = key
                        .strip_prefix("alias.")
                        .or_else(|| key.strip_prefix("ALIAS."))
                    {
                        aliases.insert(name.to_ascii_lowercase(), val.to_owned());
                    }
                }
            }
            index += 2;
            continue;
        }
        if let Some(kv) = arg.strip_prefix("-c") {
            if let Some((key, val)) = kv.split_once('=') {
                if let Some(name) = key.strip_prefix("alias.") {
                    aliases.insert(name.to_ascii_lowercase(), val.to_owned());
                }
            }
            index += 1;
            continue;
        }
        if [
            "--no-lazy-fetch",
            "--no-advice",
            "--no-pager",
            "--paginate",
            "-p",
            "-P",
            "--no-replace-objects",
            "--bare",
            "--literal-pathspecs",
            "--no-literal-pathspecs",
            "--glob-pathspecs",
            "--noglob-pathspecs",
            "--icase-pathspecs",
            "--no-optional-locks",
        ]
        .contains(&arg)
        {
            index += 1;
        } else if [
            "-C",
            "--git-dir",
            "--work-tree",
            "--namespace",
            "--exec-path",
            "--config-env",
            "--super-prefix",
            "--attr-source",
        ]
        .contains(&arg)
        {
            index += 2;
        } else if arg.starts_with("-C")
            || [
                "--git-dir=",
                "--work-tree=",
                "--namespace=",
                "--exec-path=",
                "--config-env=",
                "--super-prefix=",
                "--attr-source=",
            ]
            .iter()
            .any(|p| arg.starts_with(p))
        {
            index += 1;
        } else {
            break;
        }
    }
    aliases
}

/// Classify a Git invocation into a deterministic operation key.
/// Distinguishes force pushes, destructive local ops, and inline `-c alias.*` expansions.
pub fn git_classified_operation(argv: &[String]) -> String {
    let aliases = inline_git_aliases(argv);
    let (mut op, mut rest_owned): (String, Vec<String>) = {
        let (op, rest) = git_subcommand_and_args(argv);
        (op, rest.to_vec())
    };
    for _ in 0..4 {
        let Some(expansion) = aliases.get(&op) else {
            break;
        };
        if expansion.trim_start().starts_with('!') {
            return "alias.shell".to_owned();
        }
        let mut expanded = vec!["git".to_owned()];
        expanded.extend(expansion.split_whitespace().map(str::to_owned));
        expanded.extend(rest_owned.iter().cloned());
        let (next_op, next_rest) = git_subcommand_and_args(&expanded);
        op = next_op;
        rest_owned = next_rest.to_vec();
    }
    classify_git_subcommand(&op, &rest_owned)
}

fn classify_git_subcommand(op: &str, args: &[String]) -> String {
    let mut after_double_dash = false;
    match op {
        "push" => {
            let mut positionals = 0usize;
            for arg in args {
                if !after_double_dash && arg == "--" {
                    after_double_dash = true;
                    continue;
                }
                if !after_double_dash {
                    if arg == "--force"
                        || arg == "--force-with-lease"
                        || arg.starts_with("--force-with-lease=")
                        || arg == "--force-if-includes"
                        || has_short_flag(arg, 'f')
                    {
                        return "push.force".to_owned();
                    }
                    if arg.starts_with('-') {
                        continue;
                    }
                }
                positionals += 1;
                if positionals >= 2 && arg.starts_with('+') {
                    return "push.force".to_owned();
                }
            }
            "push".to_owned()
        }
        "reset" => {
            for arg in args {
                if arg == "--" {
                    break;
                }
                if arg == "--hard" || arg == "--merge" {
                    return "reset.hard".to_owned();
                }
            }
            "reset".to_owned()
        }
        "clean" => {
            for arg in args {
                if arg == "--" {
                    break;
                }
                if arg == "--force" || has_short_flag(arg, 'f') {
                    return "clean.force".to_owned();
                }
            }
            "clean".to_owned()
        }
        "branch" => {
            for arg in args {
                if arg == "--" {
                    break;
                }
                if has_short_flag(arg, 'D') {
                    return "branch.delete_force".to_owned();
                }
            }
            "branch".to_owned()
        }
        "stash" => match args.first().map(String::as_str) {
            Some("drop") => "stash.drop".to_owned(),
            Some("clear") => "stash.clear".to_owned(),
            _ => "stash".to_owned(),
        },
        "reflog" => match args.first().map(String::as_str) {
            Some("expire") => "reflog.expire".to_owned(),
            _ => "reflog".to_owned(),
        },
        "gc" => {
            for arg in args {
                if arg == "--" {
                    break;
                }
                if arg == "--prune=now" {
                    return "gc.prune_now".to_owned();
                }
            }
            "gc".to_owned()
        }
        "checkout" => {
            if let Some(pos) = args.iter().position(|arg| arg == "--") {
                if args[pos + 1..].iter().any(|arg| arg == ".") {
                    return "checkout.discard".to_owned();
                }
            }
            "checkout".to_owned()
        }
        "restore" => {
            let mut staged_only = false;
            let mut discards_dot = false;
            for arg in args {
                if !after_double_dash && arg == "--" {
                    after_double_dash = true;
                    continue;
                }
                if !after_double_dash && (arg == "--staged" || arg == "-S") {
                    staged_only = true;
                    continue;
                }
                if !after_double_dash && arg == "--worktree" {
                    staged_only = false;
                    continue;
                }
                if arg == "." {
                    discards_dot = true;
                }
            }
            if discards_dot && !staged_only {
                "restore.discard".to_owned()
            } else {
                "restore".to_owned()
            }
        }
        "filter-branch" => "filter-branch".to_owned(),
        "filter-repo" => "filter-repo".to_owned(),
        other => other.to_owned(),
    }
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
        self.evaluate_mcp_with_args(server, tool_name, None)
    }

    pub fn evaluate_mcp_with_args(
        &self,
        server: &str,
        tool_name: &str,
        args: Option<&serde_json::Value>,
    ) -> Decision {
        let Some(policy) = self.config.as_ref().and_then(|c| c.mcp.servers.get(server)) else {
            return Decision::Deny {
                rule_id: "mcp.unknown_server".to_owned(),
                reason: "MCP server is not configured".to_owned(),
            };
        };
        let (decision, _, _) = evaluate_mcp_policy(server, tool_name, policy, args);
        decision
    }

    pub fn explain_mcp(&self, server: &str, tool_name: &str) -> PolicyExplanation {
        self.explain_mcp_with_args(server, tool_name, None)
    }

    pub fn explain_mcp_with_args(
        &self,
        server: &str,
        tool_name: &str,
        args: Option<&serde_json::Value>,
    ) -> PolicyExplanation {
        let target = format!("mcp {server} {tool_name}");
        let Some(policy) = self.config.as_ref().and_then(|c| c.mcp.servers.get(server)) else {
            return PolicyExplanation {
                target,
                decision: "deny",
                rule_id: "mcp.unknown_server".to_owned(),
                reason: "MCP server is not configured".to_owned(),
                matched_by: "unknown_server".to_owned(),
                shadowed_rules: Vec::new(),
            };
        };
        let (decision, matched_by, shadowed) = evaluate_mcp_policy(server, tool_name, policy, args);
        let rule_id = match &decision {
            Decision::RequireApproval { rule_id, .. } | Decision::Deny { rule_id, .. } => {
                rule_id.clone()
            }
            Decision::Allow | Decision::AllowAndLog => format!("mcp.{server}.{tool_name}"),
        };
        let (decision_name, reason) = decision_label_and_reason(&decision);
        PolicyExplanation {
            target,
            decision: decision_name,
            rule_id,
            reason,
            matched_by,
            shadowed_rules: shadowed,
        }
    }

    pub fn mcp_policy_badge(&self, server: &str, tool_name: &str) -> &'static str {
        match self.evaluate_mcp(server, tool_name) {
            Decision::Allow | Decision::AllowAndLog => "allow",
            Decision::RequireApproval { .. } => "approval_required",
            Decision::Deny { .. } => "deny",
        }
    }

    pub fn evaluate(&self, action: &Action) -> Decision {
        self.evaluate_with_match(action).0
    }

    pub fn is_supported_cli_tool(&self, tool: &str) -> bool {
        BUILTIN_CLI_TOOLS.contains(&tool)
            || self
                .config
                .as_ref()
                .is_some_and(|config| config.cli.tools.contains_key(tool))
    }

    pub fn configured_cli_tools(&self) -> Vec<String> {
        let mut tools: std::collections::BTreeSet<String> = BUILTIN_CLI_TOOLS
            .iter()
            .filter(|name| **name != "git")
            .map(|name| (*name).to_owned())
            .collect();
        if let Some(config) = &self.config {
            for tool in config.cli.tools.keys() {
                tools.insert(tool.clone());
            }
        }
        tools.into_iter().collect()
    }

    pub fn explain(&self, action: &Action) -> PolicyExplanation {
        let (decision, matched_by, shadowed) = self.evaluate_with_match(action);
        let (decision_name, reason) = decision_label_and_reason(&decision);
        let rule_id = match &decision {
            Decision::RequireApproval { rule_id, .. } | Decision::Deny { rule_id, .. } => {
                rule_id.clone()
            }
            Decision::Allow | Decision::AllowAndLog => {
                if action.operation.is_empty() {
                    action.tool.to_ascii_lowercase()
                } else {
                    format!("{}.{}", action.tool.to_ascii_lowercase(), action.operation)
                }
            }
        };
        let scope = format!("cli.{}", action.tool.to_ascii_lowercase());
        PolicyExplanation {
            target: if action.argv.is_empty() {
                format!("{} {}", action.tool, action.operation)
            } else {
                action.argv.join(" ")
            },
            decision: decision_name,
            rule_id,
            reason,
            matched_by: matched_by.to_owned(),
            shadowed_rules: shadowed
                .into_iter()
                .map(|tier| format!("{scope}.{tier}"))
                .collect(),
        }
    }

    fn evaluate_with_match(&self, action: &Action) -> (Decision, &'static str, Vec<&'static str>) {
        if !action.tool.eq_ignore_ascii_case("git") {
            let tool = action.tool.as_str();
            let candidates = cli_operation_candidates(tool, &action.argv, &action.operation);
            if let Some(policy) = self.config.as_ref().and_then(|c| c.cli.tools.get(tool)) {
                return evaluate_tool_policy(tool, &candidates, policy);
            }
            if let Some(profile) = builtin_tool_profile(tool) {
                return evaluate_builtin_tool_profile(tool, &candidates, profile);
            }
            return (
                Decision::Deny {
                    rule_id: "tool.unsupported".to_owned(),
                    reason: format!("no interception policy is configured for `{tool}`"),
                },
                "unsupported_tool",
                Vec::new(),
            );
        }
        if action.operation.starts_with('-') {
            return (
                Decision::Deny {
                    rule_id: "git.unknown_global_option".to_owned(),
                    reason: "unrecognized Git global option".to_owned(),
                },
                "unknown_global_option",
                Vec::new(),
            );
        }
        let base_op = action.operation.to_ascii_lowercase();
        let classified = if action.argv.is_empty() {
            base_op.clone()
        } else {
            git_classified_operation(&action.argv)
        };
        if let Some(policy) = self.config.as_ref().and_then(|c| c.cli.git.as_ref()) {
            let matched = if classified != base_op {
                let specific = decide_rules(
                    &classified,
                    &policy.deny,
                    &policy.require_approval,
                    &policy.allow_and_log,
                    &policy.allow,
                    policy.default_decision,
                );
                if specific.matched_by != "default_decision" {
                    (specific, classified.clone())
                } else {
                    let fallback = decide_rules(
                        &base_op,
                        &policy.deny,
                        &policy.require_approval,
                        &policy.allow_and_log,
                        &policy.allow,
                        policy.default_decision,
                    );
                    if fallback.matched_by != "default_decision" {
                        (fallback, base_op)
                    } else {
                        (specific, classified)
                    }
                }
            } else {
                (
                    decide_rules(
                        &classified,
                        &policy.deny,
                        &policy.require_approval,
                        &policy.allow_and_log,
                        &policy.allow,
                        policy.default_decision,
                    ),
                    classified,
                )
            };
            return (
                matched.0.decision.to_decision(format!("git.{}", matched.1)),
                matched.0.matched_by,
                matched.0.shadowed,
            );
        }

        let decision = match classified.as_str() {
            "status" | "diff" | "log" | "show" | "branch" | "rev-parse" => Decision::Allow,
            "add" | "commit" | "checkout" | "switch" | "restore" => Decision::AllowAndLog,
            "push" => Decision::RequireApproval {
                rule_id: "git.push".to_owned(),
                reason: "remote repository modification requires explicit operator approval"
                    .to_owned(),
            },
            "push.force" => Decision::RequireApproval {
                rule_id: "git.push.force".to_owned(),
                reason:
                    "force-push rewrites remote history and requires explicit operator approval"
                        .to_owned(),
            },
            "reset.hard"
            | "clean.force"
            | "branch.delete_force"
            | "stash.drop"
            | "stash.clear"
            | "reflog.expire"
            | "gc.prune_now"
            | "filter-branch"
            | "filter-repo"
            | "checkout.discard"
            | "restore.discard" => Decision::RequireApproval {
                rule_id: format!("git.{classified}"),
                reason: "destructive Git operation requires explicit operator approval".to_owned(),
            },
            "alias.shell" => Decision::RequireApproval {
                rule_id: "git.alias.shell".to_owned(),
                reason: "shell Git alias requires explicit operator approval".to_owned(),
            },
            _ => Decision::AllowAndLog,
        };
        (decision, "builtin_default", Vec::new())
    }
}

struct BuiltinToolProfile {
    allow: &'static [&'static str],
    require_approval: &'static [&'static str],
}

fn builtin_tool_profile(tool: &str) -> Option<BuiltinToolProfile> {
    match tool {
        "gh" => Some(BuiltinToolProfile {
            allow: &[
                "auth status",
                "issue list",
                "issue view",
                "issue status",
                "pr list",
                "pr view",
                "pr status",
                "pr checks",
                "pr diff",
                "repo view",
                "repo list",
                "run list",
                "run view",
                "release list",
                "release view",
                "status",
                "version",
            ],
            require_approval: &[
                "pr merge",
                "pr close",
                "repo delete",
                "repo archive",
                "release create",
                "release delete",
                "release edit",
                "secret set",
                "secret delete",
                "variable set",
                "variable delete",
                "workflow run",
                "api",
            ],
        }),
        "npm" => Some(BuiltinToolProfile {
            allow: &[
                "ls", "list", "view", "info", "search", "outdated", "audit", "whoami", "help",
                "version",
            ],
            require_approval: &[
                "publish",
                "unpublish",
                "deprecate",
                "dist-tag add",
                "dist-tag rm",
                "owner add",
                "owner rm",
                "access",
                "token create",
                "token revoke",
                "login",
                "logout",
            ],
        }),
        "cargo" => Some(BuiltinToolProfile {
            allow: &[
                "check", "build", "test", "clippy", "fmt", "doc", "metadata", "tree", "search",
                "version", "help",
            ],
            require_approval: &["publish", "yank", "owner", "login", "logout"],
        }),
        "kubectl" => Some(BuiltinToolProfile {
            allow: &[
                "get",
                "describe",
                "logs",
                "explain",
                "api-resources",
                "api-versions",
                "cluster-info",
                "version",
                "top",
                "config view",
                "config get-contexts",
                "config current-context",
            ],
            require_approval: &[
                "apply",
                "delete",
                "create",
                "replace",
                "patch",
                "edit",
                "scale",
                "rollout restart",
                "rollout undo",
                "drain",
                "cordon",
                "taint",
                "exec",
                "cp",
                "port-forward",
                "label",
                "annotate",
                "autoscale",
                "expose",
                "run",
                "set",
            ],
        }),
        "terraform" => Some(BuiltinToolProfile {
            allow: &[
                "version",
                "validate",
                "fmt",
                "show",
                "output",
                "state list",
                "state show",
                "providers",
                "graph",
                "plan",
            ],
            require_approval: &[
                "apply",
                "destroy",
                "import",
                "taint",
                "untaint",
                "force-unlock",
                "state rm",
                "state mv",
                "state push",
                "workspace delete",
                "workspace new",
            ],
        }),
        _ => None,
    }
}

fn tool_global_flag_takes_value(tool: &str, flag: &str) -> bool {
    match tool {
        "gh" => matches!(flag, "-R" | "--repo" | "--hostname"),
        "npm" => matches!(flag, "--prefix" | "--registry" | "--cache" | "--userconfig"),
        "cargo" => matches!(
            flag,
            "-C" | "--manifest-path" | "--target" | "--profile" | "--color" | "--config" | "-Z"
        ),
        "kubectl" => matches!(
            flag,
            "-n" | "--namespace"
                | "--context"
                | "--kubeconfig"
                | "--cluster"
                | "--user"
                | "-s"
                | "--server"
                | "-v"
        ),
        "terraform" => matches!(flag, "-chdir"),
        _ => false,
    }
}

fn is_subcommand_token(token: &str) -> bool {
    !token.is_empty()
        && !token.starts_with('-')
        && !token.bytes().all(|b| b.is_ascii_digit())
        && !token
            .bytes()
            .any(|b| matches!(b, b'/' | b'\\' | b'.' | b'=' | b':'))
}

/// Extract the primary subcommand path (up to 3 positional tokens, space-separated)
/// for a generic CLI invocation, skipping leading global flags.
pub fn cli_operation(tool: &str, argv: &[String]) -> String {
    if tool.eq_ignore_ascii_case("git") {
        return git_operation(argv);
    }
    let mut parts: Vec<String> = Vec::with_capacity(3);
    let mut iter = argv.iter().skip(1);
    while let Some(arg) = iter.next() {
        if arg == "--" {
            break;
        }
        if parts.is_empty() && arg.starts_with('-') {
            if !arg.contains('=') && tool_global_flag_takes_value(tool, arg) {
                let _ = iter.next();
            }
            continue;
        }
        if !is_subcommand_token(arg) {
            break;
        }
        parts.push(arg.to_ascii_lowercase());
        if parts.len() == 3 {
            break;
        }
    }
    parts.join(" ")
}

fn cli_operation_candidates(tool: &str, argv: &[String], fallback_op: &str) -> Vec<String> {
    let primary = if argv.is_empty() {
        fallback_op.trim().to_ascii_lowercase()
    } else {
        cli_operation(tool, argv)
    };
    if primary.is_empty() {
        return vec![String::new()];
    }
    let tokens: Vec<&str> = primary.split_whitespace().collect();
    let mut candidates = Vec::with_capacity(tokens.len());
    for len in (1..=tokens.len()).rev() {
        candidates.push(tokens[..len].join(" "));
    }
    candidates
}

fn rule_id_for_tool(tool: &str, op: &str) -> String {
    if op.is_empty() {
        tool.to_ascii_lowercase()
    } else {
        format!("{}.{}", tool.to_ascii_lowercase(), op.replace(' ', "."))
    }
}

fn evaluate_tool_policy(
    tool: &str,
    candidates: &[String],
    policy: &ToolPolicy,
) -> (Decision, &'static str, Vec<&'static str>) {
    let mut fallback_match = None;
    for candidate in candidates {
        let matched = decide_rules(
            candidate,
            &policy.deny,
            &policy.require_approval,
            &policy.allow_and_log,
            &policy.allow,
            policy.default_decision,
        );
        if matched.matched_by != "default_decision" {
            return (
                matched
                    .decision
                    .to_decision(rule_id_for_tool(tool, candidate)),
                matched.matched_by,
                matched.shadowed,
            );
        }
        if fallback_match.is_none() {
            fallback_match = Some((matched, candidate.as_str()));
        }
    }
    let (matched, op) = fallback_match.expect("candidates is non-empty");
    (
        matched.decision.to_decision(rule_id_for_tool(tool, op)),
        matched.matched_by,
        matched.shadowed,
    )
}

fn evaluate_builtin_tool_profile(
    tool: &str,
    candidates: &[String],
    profile: BuiltinToolProfile,
) -> (Decision, &'static str, Vec<&'static str>) {
    for candidate in candidates {
        if profile
            .require_approval
            .iter()
            .any(|entry| *entry == candidate)
        {
            return (
                Decision::RequireApproval {
                    rule_id: rule_id_for_tool(tool, candidate),
                    reason: format!(
                        "`{tool} {candidate}` modifies remote or shared state and requires explicit operator approval"
                    ),
                },
                "builtin_default",
                Vec::new(),
            );
        }
        if profile.allow.iter().any(|entry| *entry == candidate) {
            return (Decision::Allow, "builtin_default", Vec::new());
        }
    }
    (Decision::AllowAndLog, "builtin_default", Vec::new())
}

struct RuleMatch {
    decision: PolicyDecision,
    matched_by: &'static str,
    shadowed: Vec<&'static str>,
}

fn decision_label_and_reason(decision: &Decision) -> (&'static str, String) {
    match decision {
        Decision::Allow => ("allow", "allowed by policy".to_owned()),
        Decision::AllowAndLog => ("allow_and_log", "allowed and logged by policy".to_owned()),
        Decision::RequireApproval { reason, .. } => ("require_approval", reason.clone()),
        Decision::Deny { reason, .. } => ("deny", reason.clone()),
    }
}

fn decision_rank(decision: PolicyDecision) -> u8 {
    match decision {
        PolicyDecision::Deny => 4,
        PolicyDecision::RequireApproval => 3,
        PolicyDecision::AllowAndLog => 2,
        PolicyDecision::Allow => 1,
    }
}

fn evaluate_mcp_policy(
    server: &str,
    tool_name: &str,
    policy: &McpServerPolicy,
    args: Option<&serde_json::Value>,
) -> (Decision, String, Vec<String>) {
    let base = decide_rules(
        tool_name,
        &policy.rules.deny,
        &policy.rules.require_approval,
        &policy.rules.allow_and_log,
        &policy.rules.allow,
        policy.default_decision,
    );
    let mut best: Option<(PolicyDecision, String)> = if base.matched_by != "default_decision" {
        Some((base.decision, base.matched_by.to_owned()))
    } else {
        None
    };
    let mut shadowed: Vec<String> = base
        .shadowed
        .into_iter()
        .map(|tier| format!("mcp.servers.{server}.rules.{tier}"))
        .collect();

    if let Some(args) = args {
        for (index, rule) in policy.arg_rules.iter().enumerate() {
            if rule.tool != tool_name {
                continue;
            }
            match rule.when.evaluate(args) {
                Ok(true) => {
                    let label = format!("arg_rules[{index}] ({})", rule.when.describe());
                    match &best {
                        Some((current, _))
                            if decision_rank(rule.decision) <= decision_rank(*current) =>
                        {
                            shadowed.push(label);
                        }
                        Some((_, prev_label)) => {
                            shadowed.push(prev_label.clone());
                            best = Some((rule.decision, label));
                        }
                        None => {
                            best = Some((rule.decision, label));
                        }
                    }
                }
                Ok(false) => {}
                Err(reason) => {
                    return (
                        Decision::Deny {
                            rule_id: "mcp.arg_type_mismatch".to_owned(),
                            reason,
                        },
                        format!(
                            "arg_rules[{index}] (type mismatch: {})",
                            rule.when.describe()
                        ),
                        shadowed,
                    );
                }
            }
        }
    }

    let (chosen, matched_by) = match best {
        Some((decision, label)) => (decision, label),
        None => (policy.default_decision, "default_decision".to_owned()),
    };
    (
        chosen.to_decision(format!("mcp.{server}.{tool_name}")),
        matched_by,
        shadowed,
    )
}

fn decide_rules(
    name: &str,
    deny: &[String],
    require_approval: &[String],
    allow_and_log: &[String],
    allow: &[String],
    default: PolicyDecision,
) -> RuleMatch {
    let tiers = [
        ("deny", PolicyDecision::Deny, deny),
        (
            "require_approval",
            PolicyDecision::RequireApproval,
            require_approval,
        ),
        ("allow_and_log", PolicyDecision::AllowAndLog, allow_and_log),
        ("allow", PolicyDecision::Allow, allow),
    ];
    let mut matched: Option<(&'static str, PolicyDecision)> = None;
    let mut shadowed = Vec::new();
    for (tier, decision, rules) in tiers {
        if rules.iter().any(|rule| rule == name) {
            if matched.is_none() {
                matched = Some((tier, decision));
            } else {
                shadowed.push(tier);
            }
        }
    }
    match matched {
        Some((matched_by, decision)) => RuleMatch {
            decision,
            matched_by,
            shadowed,
        },
        None => RuleMatch {
            decision: default,
            matched_by: "default_decision",
            shadowed,
        },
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
                command: None,
                args: Vec::new(),
                service: None,
                account: None,
                timeout_secs: 10,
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

    #[test]
    fn explain_reports_precedence_and_shadowed_rules() {
        let source = r#"
version = 1
[cli.git]
deny = ["push"]
require_approval = ["push", "rebase"]
allow_and_log = ["commit", "rebase"]
allow = ["push", "status", "commit"]
default_decision = "allow_and_log"
[secrets.unused_secret]
source = "env"
var = "UNUSED_VAR"
[mcp.servers.github]
url = "https://example.com/mcp"
default_decision = "require_approval"
[mcp.servers.github.rules]
deny = ["delete_repo", "delete_repo"]
require_approval = ["delete_repo"]
allow = ["get_issue"]
"#;
        let config: PolicyConfig = toml::from_str(source).unwrap();
        config.validate().unwrap();
        let warnings = config.warnings();
        assert!(warnings
            .iter()
            .any(|w| w.scope == "cli.git" && w.rule == "push"));
        assert!(warnings
            .iter()
            .any(|w| w.scope == "secrets.unused_secret" && w.rule == "unused_secret"));
        assert!(warnings
            .iter()
            .any(|w| w.scope == "mcp.servers.github.rules" && w.message.contains("duplicate")));

        let engine = PolicyEngine {
            config: Some(config),
        };
        let push = engine.explain(&Action {
            tool: "git".into(),
            operation: "push".into(),
            argv: vec!["git".into(), "push".into(), "origin".into(), "main".into()],
            cwd: PathBuf::from("/tmp"),
        });
        assert_eq!(push.decision, "deny");
        assert_eq!(push.matched_by, "deny");
        assert_eq!(
            push.shadowed_rules,
            vec!["cli.git.require_approval", "cli.git.allow"]
        );

        let fallback = engine.explain(&Action {
            tool: "git".into(),
            operation: "fetch".into(),
            argv: vec!["git".into(), "fetch".into()],
            cwd: PathBuf::from("/tmp"),
        });
        assert_eq!(fallback.decision, "allow_and_log");
        assert_eq!(fallback.matched_by, "default_decision");

        let unknown_opt = engine.explain(&Action {
            tool: "git".into(),
            operation: "--bogus".into(),
            argv: vec!["git".into(), "--bogus".into(), "status".into()],
            cwd: PathBuf::from("/tmp"),
        });
        assert_eq!(unknown_opt.decision, "deny");
        assert_eq!(unknown_opt.matched_by, "unknown_global_option");

        let mcp_deny = engine.explain_mcp("github", "delete_repo");
        assert_eq!(mcp_deny.decision, "deny");
        assert_eq!(mcp_deny.matched_by, "deny");
        assert_eq!(
            mcp_deny.shadowed_rules,
            vec!["mcp.servers.github.rules.require_approval"]
        );

        let mcp_default = engine.explain_mcp("github", "create_pr");
        assert_eq!(mcp_default.decision, "require_approval");
        assert_eq!(mcp_default.matched_by, "default_decision");

        let mcp_unknown = engine.explain_mcp("missing", "tool");
        assert_eq!(mcp_unknown.decision, "deny");
        assert_eq!(mcp_unknown.matched_by, "unknown_server");
    }

    #[test]
    fn init_templates_validate_without_warnings() {
        for profile in ["generic", "claude-code", "codex"] {
            let text = render_policy_template(profile).unwrap();
            let config: PolicyConfig = toml::from_str(text).unwrap();
            config.validate().unwrap();
            assert!(
                config.warnings().is_empty(),
                "profile {profile} produced warnings: {:?}",
                config.warnings()
            );
        }
    }

    #[test]
    fn stricter_git_defaults_classify_force_push_destructive_ops_and_inline_aliases() {
        let engine = PolicyEngine::new();
        let cases: &[(&[&str], &str)] = &[
            (&["git", "push", "origin", "main"], "git.push"),
            (
                &["git", "push", "--force", "origin", "main"],
                "git.push.force",
            ),
            (&["git", "push", "-f", "origin", "main"], "git.push.force"),
            (&["git", "push", "-uf", "origin", "main"], "git.push.force"),
            (
                &["git", "push", "--force-with-lease", "origin", "main"],
                "git.push.force",
            ),
            (
                &["git", "push", "origin", "+refs/heads/main:refs/heads/main"],
                "git.push.force",
            ),
            (&["git", "reset", "--hard", "HEAD~1"], "git.reset.hard"),
            (&["git", "clean", "-fd"], "git.clean.force"),
            (&["git", "clean", "-fdx"], "git.clean.force"),
            (
                &["git", "branch", "-D", "old-branch"],
                "git.branch.delete_force",
            ),
            (&["git", "stash", "drop"], "git.stash.drop"),
            (&["git", "stash", "clear"], "git.stash.clear"),
            (&["git", "reflog", "expire", "--all"], "git.reflog.expire"),
            (&["git", "gc", "--prune=now"], "git.gc.prune_now"),
            (&["git", "filter-branch", "--all"], "git.filter-branch"),
            (
                &["git", "filter-repo", "--path", "secret"],
                "git.filter-repo",
            ),
            (&["git", "checkout", "--", "."], "git.checkout.discard"),
            (&["git", "restore", "."], "git.restore.discard"),
            (
                &["git", "-c", "alias.boom=!rm -rf /", "boom"],
                "git.alias.shell",
            ),
            (
                &["git", "-c", "alias.fp=push --force", "fp", "origin", "main"],
                "git.push.force",
            ),
        ];
        for (argv, expected_rule) in cases {
            let owned: Vec<String> = argv.iter().map(|s| (*s).to_owned()).collect();
            let action = Action {
                tool: "git".into(),
                operation: git_operation(&owned),
                argv: owned,
                cwd: PathBuf::from("/tmp"),
            };
            assert!(
                matches!(engine.evaluate(&action), Decision::RequireApproval { ref rule_id, .. } if rule_id == expected_rule),
                "expected {expected_rule} for {argv:?}, got {:?}",
                engine.evaluate(&action)
            );
        }

        // Non-destructive variants stay allowed/allowed-and-logged.
        for argv in [
            &["git", "restore", "--staged", "."][..],
            &["git", "branch", "-d", "merged"][..],
            &["git", "clean", "-n"][..],
            &["git", "reset", "--soft", "HEAD~1"][..],
        ] {
            let owned: Vec<String> = argv.iter().map(|s| (*s).to_owned()).collect();
            let action = Action {
                tool: "git".into(),
                operation: git_operation(&owned),
                argv: owned,
                cwd: PathBuf::from("/tmp"),
            };
            assert!(
                matches!(
                    engine.evaluate(&action),
                    Decision::Allow | Decision::AllowAndLog
                ),
                "unexpected denial/approval for {argv:?}: {:?}",
                engine.evaluate(&action)
            );
        }
    }

    #[test]
    fn mcp_arg_rules_evaluate_operators_precedence_and_fail_closed_on_type_mismatch() {
        let source = r#"
version = 2
[mcp.servers.github]
url = "https://example.com/mcp"
default_decision = "require_approval"

[[mcp.servers.github.arg_rules]]
tool = "push_files"
decision = "allow"
when = { path = "/repo", in = ["owner/repo-a", "owner/repo-b"] }

[[mcp.servers.github.arg_rules]]
tool = "push_files"
decision = "deny"
when = { path = "/branch", glob = "release/*" }

[[mcp.servers.github.arg_rules]]
tool = "create_refund"
decision = "allow"
when = { path = "/amount", lt = 50 }

[[mcp.servers.github.arg_rules]]
tool = "create_refund"
decision = "require_approval"
when = { path = "/amount", gt = 49 }

[[mcp.servers.github.arg_rules]]
tool = "set_flag"
decision = "deny"
when = { path = "/flag", eq = true }
"#;
        let config: PolicyConfig = toml::from_str(source).unwrap();
        config.validate().unwrap();
        let engine = PolicyEngine {
            config: Some(config),
        };

        let allowed = engine.explain_mcp_with_args(
            "github",
            "push_files",
            Some(&serde_json::json!({"repo": "owner/repo-a", "branch": "feat/x"})),
        );
        assert_eq!(allowed.decision, "allow");
        assert!(allowed.matched_by.starts_with("arg_rules[0]"));

        // Higher-severity deny overrides matching allow rule.
        let denied = engine.explain_mcp_with_args(
            "github",
            "push_files",
            Some(&serde_json::json!({"repo": "owner/repo-a", "branch": "release/v1"})),
        );
        assert_eq!(denied.decision, "deny");
        assert!(denied.matched_by.starts_with("arg_rules[1]"));
        assert!(!denied.shadowed_rules.is_empty());

        // Type mismatch fails closed.
        let mismatch = engine.explain_mcp_with_args(
            "github",
            "create_refund",
            Some(&serde_json::json!({"amount": "not-a-number"})),
        );
        assert_eq!(mismatch.decision, "deny");
        assert_eq!(mismatch.rule_id, "mcp.arg_type_mismatch");

        let glob_mismatch = engine.explain_mcp_with_args(
            "github",
            "push_files",
            Some(&serde_json::json!({"repo": "owner/repo-a", "branch": 123})),
        );
        assert_eq!(glob_mismatch.decision, "deny");
        assert_eq!(glob_mismatch.rule_id, "mcp.arg_type_mismatch");

        // Numeric boundaries.
        assert_eq!(
            engine.evaluate_mcp_with_args(
                "github",
                "create_refund",
                Some(&serde_json::json!({"amount": 25})),
            ),
            Decision::Allow
        );
        assert!(matches!(
            engine.evaluate_mcp_with_args(
                "github",
                "create_refund",
                Some(&serde_json::json!({"amount": 75})),
            ),
            Decision::RequireApproval { .. }
        ));

        // eq operator.
        assert!(matches!(
            engine.evaluate_mcp_with_args(
                "github",
                "set_flag",
                Some(&serde_json::json!({"flag": true})),
            ),
            Decision::Deny { .. }
        ));

        // Missing field falls back to default_decision.
        assert!(matches!(
            engine.evaluate_mcp_with_args("github", "push_files", Some(&serde_json::json!({}))),
            Decision::RequireApproval { .. }
        ));
    }

    #[test]
    fn builtin_cli_profiles_classify_subcommands_and_global_flags() {
        let engine = PolicyEngine::new();
        let eval = |tool: &str, argv: &[&str]| {
            engine.evaluate(&Action {
                tool: tool.to_owned(),
                operation: cli_operation(
                    tool,
                    &argv.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>(),
                ),
                argv: argv.iter().map(|s| (*s).to_owned()).collect(),
                cwd: PathBuf::from("/tmp"),
            })
        };

        assert_eq!(eval("gh", &["gh", "pr", "list"]), Decision::Allow);
        assert_eq!(
            eval("gh", &["gh", "-R", "org/repo", "pr", "view", "42"]),
            Decision::Allow
        );
        assert!(matches!(
            eval("gh", &["gh", "-R", "org/repo", "pr", "merge", "42"]),
            Decision::RequireApproval { rule_id, .. } if rule_id == "gh.pr.merge"
        ));
        assert!(matches!(
            eval("npm", &["npm", "--prefix", "pkg", "publish", "--access", "public"]),
            Decision::RequireApproval { rule_id, .. } if rule_id == "npm.publish"
        ));
        assert_eq!(eval("npm", &["npm", "view", "serde"]), Decision::Allow);
        assert!(matches!(
            eval("cargo", &["cargo", "publish", "--dry-run"]),
            Decision::RequireApproval { rule_id, .. } if rule_id == "cargo.publish"
        ));
        assert_eq!(
            eval("cargo", &["cargo", "test", "--locked"]),
            Decision::Allow
        );
        assert!(matches!(
            eval("kubectl", &["kubectl", "-n", "prod", "delete", "pod", "api"]),
            Decision::RequireApproval { rule_id, .. } if rule_id == "kubectl.delete"
        ));
        assert!(matches!(
            eval("kubectl", &["kubectl", "--context", "prod", "apply", "-f", "deploy.yaml"]),
            Decision::RequireApproval { rule_id, .. } if rule_id == "kubectl.apply"
        ));
        assert_eq!(
            eval("kubectl", &["kubectl", "-n", "prod", "get", "pods"]),
            Decision::Allow
        );
        assert!(matches!(
            eval("terraform", &["terraform", "-chdir=infra", "destroy"]),
            Decision::RequireApproval { rule_id, .. } if rule_id == "terraform.destroy"
        ));
        assert_eq!(eval("terraform", &["terraform", "plan"]), Decision::Allow);
    }

    #[test]
    fn custom_cli_tool_policy_validates_precedence_and_specificity() {
        let source = r#"
version = 1

[cli.gh]
allow = ["pr", "pr list"]
require_approval = ["pr merge"]
deny = ["repo delete"]
default_decision = "allow_and_log"
"#;
        let engine = PolicyEngine {
            config: Some(toml::from_str::<PolicyConfig>(source).unwrap()),
        };
        engine.config().unwrap().validate().unwrap();
        let make = |argv: &[&str]| Action {
            tool: "gh".to_owned(),
            operation: cli_operation(
                "gh",
                &argv.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>(),
            ),
            argv: argv.iter().map(|s| (*s).to_owned()).collect(),
            cwd: PathBuf::from("/tmp"),
        };
        assert_eq!(
            engine.evaluate(&make(&["gh", "pr", "list"])),
            Decision::Allow
        );
        assert_eq!(
            engine.evaluate(&make(&["gh", "pr", "view", "1"])),
            Decision::Allow
        );
        assert!(matches!(
            engine.evaluate(&make(&["gh", "pr", "merge", "1"])),
            Decision::RequireApproval { rule_id, .. } if rule_id == "gh.pr.merge"
        ));
        assert!(matches!(
            engine.evaluate(&make(&["gh", "repo", "delete", "foo"])),
            Decision::Deny { rule_id, .. } if rule_id == "gh.repo.delete"
        ));
        assert!(engine.config().unwrap().warnings().is_empty());

        let bad_name: PolicyConfig = toml::from_str(
            r#"
version = 1
[cli."../evil"]
default_decision = "deny"
"#,
        )
        .unwrap();
        assert!(bad_name.validate().is_err());
    }

    #[test]
    fn secret_spec_validates_command_and_keychain_sources() {
        let valid: PolicyConfig = toml::from_str(
            r#"
version = 1
[secrets.op_token]
source = "command"
command = "op"
args = ["read", "op://Private/GitHub/token"]
timeout_secs = 15

[secrets.keychain_token]
source = "keychain"
service = "legiron-github"
account = "frost"
"#,
        )
        .unwrap();
        valid.validate().unwrap();

        for invalid in [
            "version = 1\n[secrets.bad]\nsource = \"command\"\n",
            "version = 1\n[secrets.bad]\nsource = \"command\"\ncommand = \"op\"\ntimeout_secs = 0\n",
            "version = 1\n[secrets.bad]\nsource = \"command\"\ncommand = \"op\"\nvar = \"X\"\n",
            "version = 1\n[secrets.bad]\nsource = \"keychain\"\nservice = \"svc\"\n",
            "version = 1\n[secrets.bad]\nsource = \"keychain\"\nservice = \"svc\"\naccount = \"acct\"\nargs = [\"x\"]\n",
        ] {
            let parsed: PolicyConfig = toml::from_str(invalid).unwrap();
            assert!(parsed.validate().is_err(), "expected error for: {invalid}");
        }
    }
}
