use anyhow::{Context, Result};
use clap::Parser;
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::path::PathBuf;

#[derive(Parser, Debug)]
#[command(name = "legiron")]
#[command(version)]
pub struct CliArgs {
    #[command(subcommand)]
    pub subcommand: Subcommand,
}

#[derive(Parser, Debug)]
pub enum Subcommand {
    #[command(name = "run")]
    Run {
        #[arg(long)]
        policy: Option<PathBuf>,
        /// Send a desktop notification when an approval becomes active (off by default).
        #[arg(long)]
        notify: bool,
        /// Ring the terminal bell when an approval becomes active (off by default).
        #[arg(long)]
        bell: bool,
        /// Run the child inside a Linux bubblewrap namespace sandbox (fails closed if unavailable).
        #[arg(long)]
        isolate: bool,
        command: String,
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },
    #[command(name = "runs")]
    Runs {
        #[command(subcommand)]
        command: RunsCommand,
    },
    /// Scaffold a commented LegIrons policy file.
    #[command(name = "init")]
    Init {
        /// Agent profile template to generate.
        #[arg(long, value_enum, default_value_t = InitProfile::Generic)]
        profile: InitProfile,
        /// Destination path (defaults to `./legiron.toml`; use `-` for stdout).
        #[arg(short, long)]
        output: Option<PathBuf>,
        /// Overwrite an existing policy file.
        #[arg(long)]
        force: bool,
    },
    /// Guided setup for an agent profile and policy.
    #[command(name = "setup")]
    Setup {
        /// Agent profile to configure (generic, claude-code, codex).
        #[arg(long, value_enum)]
        profile: Option<InitProfile>,
        /// Policy destination (defaults to ./legiron.toml).
        #[arg(short, long)]
        output: Option<PathBuf>,
        /// Open the generated policy in $EDITOR after setup.
        #[arg(long)]
        edit: bool,
        /// Include --isolate in the printed launch command.
        #[arg(long)]
        isolate: bool,
    },
    /// Validate and inspect LegIrons policy files without launching a command.
    #[command(name = "policy")]
    Policy {
        #[command(subcommand)]
        command: PolicyCommand,
    },
}

#[derive(clap::ValueEnum, Clone, Copy, Debug, PartialEq, Eq)]
pub enum InitProfile {
    Generic,
    ClaudeCode,
    Codex,
}

impl InitProfile {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Generic => "generic",
            Self::ClaudeCode => "claude-code",
            Self::Codex => "codex",
        }
    }
}

#[derive(Parser, Debug)]
pub enum PolicyCommand {
    /// Validate a policy file and warn about unreachable or shadowed rules.
    #[command(name = "check")]
    Check {
        /// Path to the TOML policy file.
        file: PathBuf,
        /// Also verify that referenced secret env vars and files exist and are valid.
        #[arg(long)]
        check_secrets: bool,
        /// Emit structured JSON instead of formatted text.
        #[arg(long)]
        json: bool,
    },
    /// Explain how a policy evaluates a CLI command or MCP tool call.
    #[command(name = "explain")]
    Explain {
        /// Path to the TOML policy file.
        file: PathBuf,
        /// Emit structured JSON instead of formatted text.
        #[arg(long)]
        json: bool,
        /// Target action: `<tool> <args...>` (e.g. git, gh, npm, cargo, kubectl, terraform) or `mcp <server> <tool>`.
        #[arg(required = true, trailing_var_arg = true, allow_hyphen_values = true)]
        action: Vec<String>,
    },
}

#[derive(Parser, Debug)]
pub enum RunsCommand {
    /// List recent runs and summary counts (read-only).
    #[command(name = "list")]
    List {
        /// Maximum number of runs to show (newest first).
        #[arg(long)]
        limit: Option<usize>,
        /// Emit structured JSON instead of a table.
        #[arg(long)]
        json: bool,
    },
    /// Show metadata, enforcement manifest, and event timeline for one run (read-only).
    #[command(name = "show")]
    Show {
        /// Run UUID, unique UUID prefix, or `latest`.
        id: String,
        /// Emit structured JSON instead of formatted text.
        #[arg(long)]
        json: bool,
    },
    /// Stream events from one run's audit log (read-only).
    #[command(name = "tail")]
    Tail {
        /// Run UUID, unique UUID prefix, or `latest`.
        id: String,
        /// Follow newly appended events until the run records `process.exit`.
        #[arg(short = 'f', long)]
        follow: bool,
        /// Emit newline-delimited JSON instead of formatted lines.
        #[arg(long)]
        json: bool,
    },
    /// Remove completed run directories according to retention flags.
    #[command(name = "prune")]
    Prune {
        /// Delete runs older than this duration (e.g. 30d, 12h, 45m, 60s). Defaults to 30d when --keep is omitted.
        #[arg(long)]
        older_than: Option<String>,
        /// Keep at least the N newest non-live runs.
        #[arg(long)]
        keep: Option<usize>,
        /// Print what would be removed without deleting anything.
        #[arg(long)]
        dry_run: bool,
    },
}

pub fn runs_root() -> Result<PathBuf> {
    let state_base = match std::env::var_os("XDG_STATE_HOME") {
        Some(value) if !value.is_empty() => {
            let path = PathBuf::from(value);
            if path.is_absolute() {
                path
            } else {
                dirs::home_dir()
                    .context("cannot find home directory")?
                    .join(".local")
                    .join("state")
            }
        }
        _ => dirs::home_dir()
            .context("cannot find home directory")?
            .join(".local")
            .join("state"),
    };
    Ok(state_base.join("legiron").join("runs"))
}

impl CliArgs {
    pub fn run_id(&self) -> String {
        uuid::Uuid::new_v4().to_string()
    }

    pub fn run_dir(&self, run_id: &str) -> Result<PathBuf> {
        let runs = runs_root()?;
        std::fs::create_dir_all(&runs).context("failed to create runs directory")?;
        let run_dir = runs.join(run_id);
        let mut builder = std::fs::DirBuilder::new();
        builder.mode(0o700);
        builder
            .create(&run_dir)
            .context("failed to create private run directory")?;
        std::fs::set_permissions(&run_dir, std::fs::Permissions::from_mode(0o700))
            .context("failed to set private run directory permissions")?;
        Ok(run_dir)
    }
}
