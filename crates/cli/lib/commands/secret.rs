//! `msb secret` command — manage host-side secret-store values.

use std::io::Read;

use anyhow::Context;
use clap::{Args, Subcommand};
use microsandbox::HostSecretStore;
use zeroize::Zeroizing;

use crate::ui;

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

/// Manage values in the host OS credential store.
#[derive(Debug, Args)]
pub struct SecretArgs {
    /// Secret-store subcommand.
    #[command(subcommand)]
    pub command: SecretCommands,
}

/// Secret-store subcommands.
#[derive(Debug, Subcommand)]
pub enum SecretCommands {
    /// Store a value under a secret reference.
    Set(SecretSetArgs),

    /// Remove a stored secret reference.
    Remove(SecretRemoveArgs),
}

/// Arguments for `msb secret set`.
#[derive(Debug, Args)]
pub struct SecretSetArgs {
    /// Opaque reference used by `SecretSource::store`.
    pub reference: String,

    /// Read the secret value from stdin.
    #[arg(long)]
    pub value_stdin: bool,
}

/// Arguments for `msb secret remove`.
#[derive(Debug, Args)]
pub struct SecretRemoveArgs {
    /// Stored secret reference to remove.
    pub reference: String,
}

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

/// Execute the `msb secret` command.
pub async fn run(args: SecretArgs) -> anyhow::Result<()> {
    match args.command {
        SecretCommands::Set(args) => run_set(args),
        SecretCommands::Remove(args) => run_remove(args),
    }
}

fn run_set(args: SecretSetArgs) -> anyhow::Result<()> {
    let value = read_secret_value(args.value_stdin)?;
    HostSecretStore::set(&args.reference, value.as_str()).map_err(|error| {
        anyhow::anyhow!("failed to store secret `{}`: {}", args.reference, error)
    })?;
    ui::success("Stored secret", &args.reference);
    Ok(())
}

fn run_remove(args: SecretRemoveArgs) -> anyhow::Result<()> {
    HostSecretStore::remove(&args.reference)?;
    ui::success("Removed secret", &args.reference);
    Ok(())
}

fn read_secret_value(value_stdin: bool) -> anyhow::Result<Zeroizing<String>> {
    let value = if value_stdin {
        let mut value = Zeroizing::new(String::new());
        std::io::stdin()
            .read_to_string(&mut value)
            .context("failed to read secret value from stdin")?;
        let length = value.trim_end_matches(['\r', '\n']).len();
        value.truncate(length);
        value
    } else {
        Zeroizing::new(
            rpassword::prompt_password("Secret value: ")
                .context("failed to read secret value from the terminal")?,
        )
    };

    if value.is_empty() {
        anyhow::bail!("secret value cannot be empty");
    }
    Ok(value)
}
