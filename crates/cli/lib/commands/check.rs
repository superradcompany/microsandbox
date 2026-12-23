//! Validate inputs without starting a sandbox.

use std::path::PathBuf;

use clap::Subcommand;

use super::common::{SandboxConfigKind, SandboxConfigSources};
use crate::sandbox_config;

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

/// Inputs supported by `msb check`.
#[derive(Debug, Subcommand)]
pub enum CheckCommands {
    /// Check a Sandboxfile offline. Silent on success.
    ///
    /// Uses built-in defaults. Skips external resource availability, host path
    /// existence, secret value resolution, and runtime capability checks.
    /// Explicit patch files are still read.
    Sandboxfile {
        /// Sandboxfile or sandbox YAML file to check.
        #[arg(value_name = "PATH")]
        path: PathBuf,
    },
}

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

/// Run the selected offline check.
pub fn run(command: CheckCommands) -> anyhow::Result<()> {
    match command {
        CheckCommands::Sandboxfile { path } => {
            let sources = SandboxConfigSources::default().source(SandboxConfigKind::Root, path);
            sandbox_config::check(&sources)
        }
    }
}
