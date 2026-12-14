//! Typed global settings and SDK-compatible serialization.

use anyhow::{Result, ensure};
use microsandbox::LogLevel;
use microsandbox::config::GlobalConfig;
use microsandbox::sandbox::{CpuPlacement, RootDisk, TransparentHugePagePolicy};
use serde_json::{Value, json};

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

/// Editable defaults, resolved through the SDK including managed policy.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct SettingsValues {
    /// Virtual CPUs assigned to new sandboxes.
    pub cpus: u8,
    /// Guest memory assigned to new sandboxes, in MiB.
    pub memory: u32,
    /// Metrics sampling interval in milliseconds; zero disables sampling.
    pub metrics_ms: u64,
    /// Default runtime diagnostic verbosity.
    pub logging: Logging,
    /// Host CPU placement default.
    pub cpu_placement: CpuPlacement,
    /// Guest transparent huge-page default.
    pub huge_pages: TransparentHugePagePolicy,
    /// Shell used for new guests and their console commands.
    pub shell: String,
    /// OCI root disk policy; None inherits the SDK layout and capacity.
    pub root_disk: Option<RootDisk>,
    /// Idle SSH session timeout, in seconds.
    pub ssh_timeout: u64,
    /// Maximum database pool connections.
    pub connections: u32,
    /// Database connection acquisition timeout, in seconds.
    pub acquire_timeout: u64,
    /// SQLite busy timeout, in seconds.
    pub busy_timeout: u64,
}

/// User-facing logging choices, including the SDK's silent default.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Logging {
    /// Do not record runtime diagnostics.
    Off,
    /// Record errors only.
    Error,
    /// Record warnings and errors.
    Warn,
    /// Record informational diagnostics.
    Info,
    /// Include debugging diagnostics.
    Debug,
    /// Include detailed tracing diagnostics.
    Trace,
}

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

impl SettingsValues {
    /// Extract supported settings without exposing paths, credentials, or unrelated policy.
    pub fn from_config(config: &GlobalConfig) -> Self {
        let defaults = &config.sandbox_defaults;
        Self {
            cpus: defaults.cpus,
            memory: defaults.memory_mib,
            metrics_ms: if defaults.disable_metrics_sample {
                0
            } else {
                defaults.metrics_sample_interval_ms.map_or(0, |n| n.get())
            },
            cpu_placement: defaults.cpu_placement,
            huge_pages: defaults.thp,
            shell: defaults.shell.clone(),
            root_disk: defaults.oci.root_disk.clone().or_else(|| {
                defaults.oci.upper_size_mib.map(|size| RootDisk::Managed {
                    size_mib: Some(size),
                })
            }),
            ssh_timeout: config.ssh.inactivity_timeout_secs,
            connections: config.database.max_connections,
            acquire_timeout: config.database.connect_timeout_secs,
            busy_timeout: config.database.busy_timeout_secs,
            logging: match config.log_level {
                None => Logging::Off,
                Some(LogLevel::Error) => Logging::Error,
                Some(LogLevel::Warn) => Logging::Warn,
                Some(LogLevel::Info) => Logging::Info,
                Some(LogLevel::Debug) => Logging::Debug,
                Some(LogLevel::Trace) => Logging::Trace,
            },
        }
    }

    /// Reject invalid resource defaults before touching the configuration file.
    pub fn validate(&self) -> Result<()> {
        ensure!(self.cpus > 0, "CPU count must be between 1 and 255.");
        ensure!(self.memory > 0, "Memory must be greater than zero.");
        ensure!(
            self.connections > 0,
            "Connection limit must be greater than zero."
        );
        ensure!(
            self.shell.starts_with('/') && !self.shell.chars().any(char::is_control),
            "Use an absolute guest shell path."
        );
        match &self.root_disk {
            Some(RootDisk::Managed { size_mib } | RootDisk::Flat { size_mib, .. }) => ensure!(
                *size_mib != Some(0),
                "Disk capacity must be greater than zero."
            ),
            Some(RootDisk::Tmpfs { size_mib }) => ensure!(
                size_mib.is_none_or(|size| size > 0 && size <= self.memory),
                "Memory-backed disk capacity must fit within guest memory."
            ),
            Some(RootDisk::DiskImage { .. }) => {
                anyhow::bail!("Shared disk images cannot be a global default.")
            }
            None => {}
        }
        Ok(())
    }
    /// Serialize supported settings as a sparse candidate for field-wise comparison.
    pub(super) fn document(&self) -> Value {
        json!({
            "log_level": match self.logging { Logging::Off => None, Logging::Error => Some("error"), Logging::Warn => Some("warn"), Logging::Info => Some("info"), Logging::Debug => Some("debug"), Logging::Trace => Some("trace") },
            "sandbox_defaults": { "cpus": self.cpus, "memory_mib": self.memory,
                "metrics_sample_interval_ms": self.metrics_ms, "cpu_placement": self.cpu_placement,
                "thp": self.huge_pages, "shell": self.shell, "oci": {"root_disk": self.root_disk} },
            "ssh": {"inactivity_timeout_secs": self.ssh_timeout},
            "database": {"max_connections": self.connections, "connect_timeout_secs": self.acquire_timeout, "busy_timeout_secs": self.busy_timeout}
        })
    }
}

//--------------------------------------------------------------------------------------------------
// Trait Implementations
//--------------------------------------------------------------------------------------------------

impl Default for SettingsValues {
    fn default() -> Self {
        Self::from_config(&GlobalConfig::default())
    }
}

impl std::fmt::Display for Logging {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Off => "Off",
            Self::Error => "Errors",
            Self::Warn => "Warnings",
            Self::Info => "Info",
            Self::Debug => "Debug",
            Self::Trace => "Trace",
        })
    }
}
