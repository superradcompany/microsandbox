//! Form conversions for the global configuration editor.

use std::collections::BTreeMap;

use microsandbox::sandbox::{CpuPlacement, FlatClone, RootDisk, TransparentHugePagePolicy};

use super::SettingsDraft;
use crate::runtime::{Setting, SettingsValues};

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

impl SettingsDraft {
    /// Read an additional control's draft, independent of its SDK representation.
    pub fn extra(&self, field: Setting) -> &str {
        self.extra.get(&field).map(String::as_str).unwrap_or("")
    }

    /// Parse the advanced controls while preserving unedited disk format and clone options.
    pub(super) fn apply_extra(&self, values: &mut SettingsValues) -> Result<(), String> {
        values.cpu_placement = match self.extra(Setting::CpuPlacement) {
            "System" => CpuPlacement::Inherit,
            "Automatic" => CpuPlacement::Auto,
            "Spread" => CpuPlacement::Spread,
            "Compact" => CpuPlacement::Compact,
            _ => return Err("Choose a CPU placement policy.".into()),
        };
        values.huge_pages = match self.extra(Setting::HugePages) {
            "When requested" => TransparentHugePagePolicy::Madvise,
            "Always" => TransparentHugePagePolicy::Always,
            "Never" => TransparentHugePagePolicy::Never,
            _ => return Err("Choose a huge-page policy.".into()),
        };
        values.shell = self.extra(Setting::Shell).trim().into();
        values.ssh_timeout = self.number(Setting::SshTimeout)?;
        values.connections = u32::try_from(self.number(Setting::Connections)?)
            .map_err(|_| "Connection limit is too large.")?;
        values.acquire_timeout = self.number(Setting::AcquireTimeout)?;
        values.busy_timeout = self.number(Setting::BusyTimeout)?;
        let size = self.extra(Setting::DiskSize).trim();
        let size_mib = if size.is_empty() {
            None
        } else {
            Some(size.parse::<u32>().map_err(
                |_| "Enter disk capacity in MiB, or leave it blank for automatic sizing.",
            )?)
        };
        values.root_disk = match self.extra(Setting::DiskMode) {
            "Default" if size_mib.is_none() => None,
            "Default" | "Layered" => Some(RootDisk::Managed { size_mib }),
            "Memory-backed" => Some(RootDisk::Tmpfs { size_mib }),
            "Flat" => Some(match &self.baseline.root_disk {
                Some(RootDisk::Flat { fstype, clone, .. }) => RootDisk::Flat {
                    size_mib,
                    fstype: fstype.clone(),
                    clone: *clone,
                },
                _ => RootDisk::Flat {
                    size_mib,
                    fstype: None,
                    clone: FlatClone::Auto,
                },
            }),
            _ => return Err("Choose a root disk layout.".into()),
        };
        Ok(())
    }

    /// Parse a nonnegative numeric field with an error that identifies the control.
    fn number(&self, field: Setting) -> Result<u64, String> {
        self.extra(field)
            .trim()
            .parse()
            .map_err(|_| format!("{} must be a nonnegative whole number.", field.label()))
    }
}

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

/// Populate additional form controls using effective SDK defaults.
pub(super) fn extra_fields(values: &SettingsValues) -> BTreeMap<Setting, String> {
    let (mode, size) = match &values.root_disk {
        None => ("Default", None),
        Some(RootDisk::Managed { size_mib }) => ("Layered", *size_mib),
        Some(RootDisk::Flat { size_mib, .. }) => ("Flat", *size_mib),
        Some(RootDisk::Tmpfs { size_mib }) => ("Memory-backed", *size_mib),
        Some(RootDisk::DiskImage { .. }) => ("Disk image", None),
    };
    BTreeMap::from([
        (
            Setting::CpuPlacement,
            match values.cpu_placement {
                CpuPlacement::Inherit => "System",
                CpuPlacement::Auto => "Automatic",
                CpuPlacement::Spread => "Spread",
                CpuPlacement::Compact => "Compact",
            }
            .into(),
        ),
        (
            Setting::HugePages,
            match values.huge_pages {
                TransparentHugePagePolicy::Always => "Always",
                TransparentHugePagePolicy::Madvise => "When requested",
                TransparentHugePagePolicy::Never => "Never",
            }
            .into(),
        ),
        (Setting::Shell, values.shell.clone()),
        (Setting::DiskMode, mode.into()),
        (
            Setting::DiskSize,
            size.map(|n| n.to_string()).unwrap_or_default(),
        ),
        (Setting::SshTimeout, values.ssh_timeout.to_string()),
        (Setting::Connections, values.connections.to_string()),
        (Setting::AcquireTimeout, values.acquire_timeout.to_string()),
        (Setting::BusyTimeout, values.busy_timeout.to_string()),
    ])
}
