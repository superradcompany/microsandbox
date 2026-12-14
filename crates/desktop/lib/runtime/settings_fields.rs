//! Editable global fields and their configuration-layer ownership.

use std::collections::BTreeMap;

use serde_json::Value;

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

/// A supported settings control; paths are SDK configuration keys, never arbitrary input.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Setting {
    /// Default virtual CPUs.
    Cpus,
    /// Default guest memory.
    Memory,
    /// Runtime metrics interval.
    Metrics,
    /// Runtime diagnostic verbosity.
    Logging,
    /// Host CPU scheduling preference.
    CpuPlacement,
    /// Guest transparent huge pages.
    HugePages,
    /// Default guest command shell.
    Shell,
    /// OCI root disk layout.
    DiskMode,
    /// OCI root disk capacity.
    DiskSize,
    /// SSH inactivity timeout.
    SshTimeout,
    /// Database pool capacity.
    Connections,
    /// Database pool acquisition timeout.
    AcquireTimeout,
    /// SQLite busy timeout.
    BusyTimeout,
}

/// Winning source for a supported control.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum SettingOrigin {
    /// SDK built-in default.
    Default,
    /// An explicit value in the desktop's user config.
    User,
    /// An explicit managed override, including null, false, and equal values.
    Managed,
}

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

impl Setting {
    /// All supported controls, also used for sparse persistence and policy checks.
    pub const ALL: [Self; 13] = [
        Self::Cpus,
        Self::Memory,
        Self::Metrics,
        Self::Logging,
        Self::CpuPlacement,
        Self::HugePages,
        Self::Shell,
        Self::DiskMode,
        Self::DiskSize,
        Self::SshTimeout,
        Self::Connections,
        Self::AcquireTimeout,
        Self::BusyTimeout,
    ];

    /// JSON pointer into the public global config schema.
    pub fn path(self) -> &'static str {
        match self {
            Self::Cpus => "/sandbox_defaults/cpus",
            Self::Memory => "/sandbox_defaults/memory_mib",
            Self::Metrics => "/sandbox_defaults/metrics_sample_interval_ms",
            Self::Logging => "/log_level",
            Self::CpuPlacement => "/sandbox_defaults/cpu_placement",
            Self::HugePages => "/sandbox_defaults/thp",
            Self::Shell => "/sandbox_defaults/shell",
            Self::DiskMode | Self::DiskSize => "/sandbox_defaults/oci/root_disk",
            Self::SshTimeout => "/ssh/inactivity_timeout_secs",
            Self::Connections => "/database/max_connections",
            Self::AcquireTimeout => "/database/connect_timeout_secs",
            Self::BusyTimeout => "/database/busy_timeout_secs",
        }
    }

    /// Short control label reused by error messages and forms.
    pub fn label(self) -> &'static str {
        match self {
            Self::Cpus => "CPUs",
            Self::Memory => "Memory (MiB)",
            Self::Metrics => "Metrics interval (ms)",
            Self::Logging => "Runtime logs",
            Self::CpuPlacement => "CPU placement",
            Self::HugePages => "Huge pages",
            Self::Shell => "Command shell",
            Self::DiskMode => "Root disk",
            Self::DiskSize => "Disk capacity (MiB)",
            Self::SshTimeout => "SSH idle timeout (s)",
            Self::Connections => "Connection limit",
            Self::AcquireTimeout => "Connection timeout (s)",
            Self::BusyTimeout => "Busy timeout (s)",
        }
    }
}

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

/// Attribute ownership by sparse key presence, never by comparing effective values.
pub(super) fn origins(user: &Value, managed: &Value) -> BTreeMap<Setting, SettingOrigin> {
    Setting::ALL
        .into_iter()
        .map(|field| {
            let managed_dependency = match field {
                Setting::Metrics => {
                    managed.pointer("/sandbox_defaults/disable_metrics_sample")
                        == Some(&Value::Bool(true))
                }
                Setting::DiskMode | Setting::DiskSize => managed
                    .pointer("/sandbox_defaults/oci/upper_size_mib")
                    .is_some_and(|v| !v.is_null()),
                _ => false,
            };
            let user_dependency = match field {
                Setting::Metrics => {
                    managed
                        .pointer("/sandbox_defaults/disable_metrics_sample")
                        .is_none()
                        && user.pointer("/sandbox_defaults/disable_metrics_sample")
                            == Some(&Value::Bool(true))
                }
                Setting::DiskMode | Setting::DiskSize => {
                    managed
                        .pointer("/sandbox_defaults/oci/upper_size_mib")
                        .is_none()
                        && user
                            .pointer("/sandbox_defaults/oci/upper_size_mib")
                            .is_some_and(|v| !v.is_null())
                }
                _ => false,
            };
            let origin = if managed.pointer(field.path()).is_some() || managed_dependency {
                SettingOrigin::Managed
            } else if user.pointer(field.path()).is_some() || user_dependency {
                SettingOrigin::User
            } else {
                SettingOrigin::Default
            };
            (field, origin)
        })
        .collect()
}
