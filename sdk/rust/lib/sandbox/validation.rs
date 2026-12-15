//! Configuration checks that do not select a backend or inspect external resources.

#[cfg(feature = "local")]
use microsandbox_image::Reference;
#[cfg(feature = "local")]
use microsandbox_protocol::bootstrap::{
    validate_nonempty_bootstrap_string, validate_unique_rlimit_resource,
};
#[cfg(all(feature = "local", feature = "net"))]
use microsandbox_types::{OutboundProxy, SecretSource};

#[cfg(feature = "local")]
use super::{
    SandboxConfig, SandboxConfigPatch,
    builder::SandboxBuilder,
    types::{RootfsSource, VolumeMount},
};
#[cfg(feature = "local")]
use crate::config::{GlobalConfig, GlobalConfigPatch};
#[cfg(all(feature = "local", feature = "net"))]
use crate::secret_store::backend::SecretStore;
#[cfg(feature = "local")]
use crate::snapshot::SnapshotReference;
use crate::{MicrosandboxError, MicrosandboxResult};

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

#[cfg(feature = "local")]
impl SandboxConfig {
    /// Check explicit configuration against built-in local defaults without a backend.
    ///
    /// Does not load managed settings, image or snapshot metadata, inspect host resources,
    /// resolve secret values, or check runtime capabilities. Snapshot `Auto` references
    /// denote local group names; paths must already be classified and anchored by the caller.
    /// A snapshot leaves image-dependent checks deferred until creation. This does not
    /// guarantee launch success.
    #[doc(hidden)]
    pub fn validate_offline(
        options: SandboxConfigPatch,
        snapshot: Option<SnapshotReference>,
    ) -> MicrosandboxResult<()> {
        let defaults = SandboxConfigPatch::from_defaults(&GlobalConfigPatch::from_present_fields(
            GlobalConfig::default(),
        ));
        let mut config = Self::default();
        config.apply_layers(None, options, Some(defaults))?;
        match &snapshot {
            Some(SnapshotReference::Auto(group)) => {
                crate::context::local::snapshot::validate_group_name(group)?;
            }
            Some(SnapshotReference::Id(id)) => {
                crate::snapshot::SnapshotId::new(id)?;
            }
            Some(SnapshotReference::Path(_)) | None => {}
        }
        config.snapshot_reference = snapshot;
        if config.snapshot_reference.is_none()
            && let RootfsSource::Oci(oci) = &config.spec.image
        {
            parse_image_reference(&oci.reference)?;
        }
        SandboxBuilder::validate_contents(&mut config)?;

        #[cfg(feature = "net")]
        validate_offline_secret_store_refs(&config)?;

        let mut seen_rlimits = Vec::new();
        for rlimit in &config.spec.rlimits {
            let resource = rlimit.resource.as_str();
            validate_unique_rlimit_resource(resource, &seen_rlimits)
                .map_err(MicrosandboxError::InvalidConfig)?;
            seen_rlimits.push(resource.to_string());
        }
        if let Some(user) = &config.spec.runtime.user {
            validate_nonempty_bootstrap_string("bootstrap user", user)
                .map_err(MicrosandboxError::InvalidConfig)?;
        }
        if let RootfsSource::DiskImage {
            fstype: Some(fstype),
            ..
        } = &config.spec.image
        {
            validate_nonempty_bootstrap_string("disk root fstype", fstype)
                .map_err(MicrosandboxError::InvalidConfig)?;
        }
        let mut disk_paths = Vec::new();
        for mount in &config.spec.mounts {
            if let VolumeMount::DiskImage { host, fstype, .. } = mount {
                if let Some(fstype) = fstype {
                    validate_nonempty_bootstrap_string("disk mount fstype", fstype)
                        .map_err(MicrosandboxError::InvalidConfig)?;
                }
                reject_duplicate_disk_path(&mut disk_paths, host)?;
            }
        }
        if config.snapshot_reference.is_some() {
            super::patch::validate_snapshot_patch_paths(&config.spec.patches)?;
        } else {
            super::patch::validate_patch_paths(&config.spec.image, &config.spec.patches)?;
        }
        Ok(())
    }
}

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

#[cfg(feature = "local")]
pub(crate) fn parse_image_reference(reference: &str) -> MicrosandboxResult<Reference> {
    reference.parse().map_err(|error| {
        MicrosandboxError::InvalidConfig(format!("invalid image reference: {error}"))
    })
}

/// Reject malformed or reserved caller-supplied host secret-store references offline.
#[cfg(all(feature = "local", feature = "net"))]
fn validate_offline_secret_store_refs(config: &SandboxConfig) -> MicrosandboxResult<()> {
    if let Some(secrets) = &config.spec.network.secrets {
        for entry in &secrets.secrets {
            if let Some(SecretSource::Store { reference }) = &entry.source {
                SecretStore::verify_user_reference(reference)?;
            }
        }
    }

    if let Some(proxy) = &config.spec.network.outbound_proxy {
        let password = match proxy {
            OutboundProxy::HttpConnect {
                credentials: Some(credentials),
                ..
            } => Some(&credentials.password),
            OutboundProxy::Socks5 {
                credentials: Some(credentials),
                ..
            } => Some(&credentials.password),
            _ => None,
        };
        if let Some(SecretSource::Store { reference }) = password {
            SecretStore::verify_user_reference(reference)?;
        }
    }

    Ok(())
}

/// Compare supplied paths; callers choose literal or canonical host identity.
pub(super) fn reject_duplicate_disk_path(
    seen: &mut Vec<std::path::PathBuf>,
    path: &std::path::Path,
) -> MicrosandboxResult<()> {
    if seen.iter().any(|previous| previous == path) {
        return Err(MicrosandboxError::InvalidConfig(format!(
            "disk-image volumes cannot share the same host path: {}",
            path.display()
        )));
    }
    seen.push(path.to_path_buf());
    Ok(())
}
