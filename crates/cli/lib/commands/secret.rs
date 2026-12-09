//! `msb secret` command — manage host-side secret-store values and migrate legacy catalog secrets.

use std::io::Read;

use anyhow::Context;
use clap::{Args, Subcommand};
use microsandbox::{
    HostSecretStore, SecretMigrationOptions, SecretMigrationReport, SecretMigrationStatus,
};
use zeroize::Zeroizing;

use crate::{
    commands::common,
    ui::{self, OutputFormat},
};

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

/// Manage values in the host secret store.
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

    /// Migrate legacy plaintext sandbox secrets in the local catalog into the host secret store.
    Migrate(SecretMigrateArgs),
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

/// Arguments for `msb secret migrate`.
#[derive(Debug, Args)]
pub struct SecretMigrateArgs {
    /// Migrate only the named sandbox instead of the entire local catalog.
    #[arg(long, value_name = "NAME")]
    pub sandbox: Option<String>,

    /// Preview eligible sandboxes and secret entries without modifying the store or catalog.
    #[arg(long)]
    pub dry_run: bool,

    /// Checkpoint the WAL and run SQLite `VACUUM` after migrating to reclaim historical pages.
    #[arg(long)]
    pub vacuum: bool,

    /// Output a structured report (json).
    #[arg(long, value_name = "FORMAT", value_enum)]
    pub format: Option<OutputFormat>,
}

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

/// Execute the `msb secret` command.
pub async fn run(args: SecretArgs) -> anyhow::Result<()> {
    match args.command {
        SecretCommands::Set(args) => run_set(args),
        SecretCommands::Remove(args) => run_remove(args),
        SecretCommands::Migrate(args) => run_migrate(args).await,
    }
}

//--------------------------------------------------------------------------------------------------
// Functions: Helpers
//--------------------------------------------------------------------------------------------------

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

async fn run_migrate(args: SecretMigrateArgs) -> anyhow::Result<()> {
    let backend = common::resolve_local_backend()?;
    let local = common::local_backend_ref(&backend)?;
    let options = SecretMigrationOptions {
        sandbox: args.sandbox,
        dry_run: args.dry_run,
        vacuum: args.vacuum,
    };

    let report = local.migrate_secrets(&options).await?;

    if args.format == Some(OutputFormat::Json) {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        render_migration_report(&report);
    }

    if report.has_failures() {
        anyhow::bail!(
            "failed to migrate secrets for {} sandbox(es)",
            report.sandboxes_failed
        );
    }

    Ok(())
}

fn render_migration_report(report: &SecretMigrationReport) {
    let summary = format!(
        "{} sandbox(es) scanned, {} {}, {} unchanged, {} skipped, {} failed ({} secret(s), store: {})",
        report.sandboxes_scanned,
        report.sandboxes_migrated,
        if report.dry_run {
            "eligible"
        } else {
            "migrated"
        },
        report.sandboxes_unchanged,
        report.sandboxes_skipped,
        report.sandboxes_failed,
        report.secrets_migrated,
        report.store_mode,
    );

    if report.has_failures() {
        ui::warn(&summary);
    } else if report.dry_run {
        ui::notice("Dry run", &summary);
    } else {
        ui::success("Migrated secrets", &summary);
    }

    let interesting: Vec<_> = report
        .sandboxes
        .iter()
        .filter(|entry| entry.status != SecretMigrationStatus::Unchanged)
        .collect();
    if !interesting.is_empty() {
        let mut table = ui::Table::new(&["SANDBOX", "STATUS", "SECRETS", "ENV VARS", "DETAIL"]);
        for entry in interesting {
            let status = match entry.status {
                SecretMigrationStatus::Migrated if report.dry_run => "eligible",
                SecretMigrationStatus::Migrated => "migrated",
                SecretMigrationStatus::Unchanged => "unchanged",
                SecretMigrationStatus::Skipped => "skipped",
                SecretMigrationStatus::Failed => "failed",
            };
            let env_vars = if entry.env_vars.is_empty() {
                "-".to_string()
            } else {
                entry.env_vars.join(", ")
            };
            let detail = match (&entry.message, entry.cleared_stale_overrides) {
                (Some(message), _) => message.clone(),
                (None, true) => "cleared stale overrides".to_string(),
                (None, false) => "-".to_string(),
            };
            table.add_row(vec![
                entry.name.clone(),
                status.to_string(),
                entry.migrated_secrets.to_string(),
                env_vars,
                detail,
            ]);
        }
        print!("{}", table.render());
    }

    if report.vacuumed {
        ui::success(
            "Compacted catalog",
            "WAL checkpoint and SQLite VACUUM complete",
        );
    } else if report.sandboxes_migrated > 0 && !report.dry_run {
        ui::warn(
            "Rewriting rows does not erase historical SQLite pages, WAL files, or backups. Stop sandboxes and run `msb secret migrate --vacuum` to compact the local catalog.",
        );
    }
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
