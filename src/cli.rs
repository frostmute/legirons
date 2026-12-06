use anyhow::{Context, Result};
use clap::Parser;
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::path::PathBuf;

#[derive(Parser, Debug)]
#[command(name = "ma")]
#[command(version = "0.1.0")]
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
        command: String,
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },
}

impl CliArgs {
    pub fn run_id(&self) -> String {
        uuid::Uuid::new_v4().to_string()
    }

    pub fn run_dir(&self, run_id: &str) -> Result<PathBuf> {
        let runs = dirs::home_dir()
            .context("cannot find home directory")?
            .join(".ma")
            .join("runs");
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
