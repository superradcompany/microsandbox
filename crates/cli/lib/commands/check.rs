//! `msb check` command — validate a Sandboxfile without creating a sandbox.

use std::path::PathBuf;

use clap::Args;

use super::common::{SandboxConfigKind, SandboxConfigSources};
use crate::sandbox_config;

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

/// Arguments for checking one Sandboxfile without creating a sandbox.
#[derive(Debug, Args)]
pub struct CheckArgs {
    /// Sandboxfile or sandbox YAML file to check.
    #[arg(value_name = "PATH")]
    pub path: PathBuf,
}

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

/// Execute the backend-independent configuration check.
pub fn run(args: CheckArgs) -> anyhow::Result<()> {
    let sources = SandboxConfigSources::default().source(SandboxConfigKind::Root, args.path);
    sandbox_config::check(&sources)
}
