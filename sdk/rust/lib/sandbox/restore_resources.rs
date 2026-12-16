//! Operation-local resource authorization and captured agent state for snapshot restore.

use std::collections::BTreeSet;

#[cfg(feature = "local")]
use microsandbox_image::checkpoint::CheckpointGeometry;
use microsandbox_protocol::core::Ready;

#[cfg(feature = "local")]
use crate::MicrosandboxError;
use crate::{MicrosandboxResult, SandboxConfigPatch};

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

#[derive(Debug, Clone, Default)]
pub(crate) struct RestoreResources {
    /// The prepared patch already contains a resolved disk-boot allocation.
    pub portable_defaults_applied: bool,
    /// Destination policy before caller options. A sparse patch also distinguishes
    /// an explicit allocation ceiling from a ceiling derived from the chosen size.
    pub destination_defaults: Option<Box<microsandbox_types::SandboxSpecPatch>>,
    pub minimum_security: microsandbox_types::SecurityProfile,
    /// Descriptor admitted during archive inspection, checked again before child publication.
    #[cfg(feature = "local")]
    pub archive_manifest: Option<std::sync::Arc<crate::snapshot::Manifest>>,
    /// Full restore requires captured external filesystems and additional disks unless waived.
    /// Kept operation-local: older SDK launches and direct branches retain their contract.
    pub require_complete: bool,
    /// Explicitly waive missing backing independently of object compatibility checks.
    pub allow_missing: bool,
    /// Guest paths whose captured disk contents may be materialized privately.
    pub captured: BTreeSet<String>,
    /// Explicit destination mappings take precedence over captured disk inheritance.
    pub mapped: BTreeSet<String>,
    /// Fill unspecified choices only from validated local source records.
    pub inherit: bool,
    /// Immutable CPU and memory layout read from the checkpoint before config resolution.
    #[cfg(feature = "local")]
    pub geometry: Option<CheckpointGeometry>,
    /// Immutable nesting mode read from the checkpoint.
    pub nested_virt: Option<bool>,
    /// Captured agent advertisement; its policy remains authoritative on memory restore.
    pub agent_ready: Option<Ready>,
    /// Protocol generation spoken by the captured guest agent.
    pub agent_protocol_generation: Option<u8>,
    /// Guest restore-hostname protocol version advertised at original boot.
    pub restore_hostname_version: Option<u8>,
}

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

impl RestoreResources {
    /// Discard every piece of captured guest state so a newly selected
    /// restore source cannot inherit stale inspection results.
    pub(crate) fn clear_captured(&mut self) {
        #[cfg(feature = "local")]
        {
            self.archive_manifest = None;
            self.geometry = None;
        }
        self.portable_defaults_applied = false;
        self.agent_ready = None;
        self.agent_protocol_generation = None;
        self.restore_hostname_version = None;
        self.nested_virt = None;
    }

    /// Preserve the resumed guest's advertisement, without changing the captured
    /// guest configuration.
    #[cfg(feature = "local")]
    pub(crate) fn capture_agent_ready(
        &mut self,
        resources: &[microsandbox_image::checkpoint::ResourceDescriptor],
    ) -> MicrosandboxResult<()> {
        let agent = resources
            .iter()
            .find(|resource| resource.kind == "agent")
            .ok_or_else(|| {
                MicrosandboxError::SnapshotIntegrity("checkpoint has no captured agent".into())
            })?;

        let ready: microsandbox_protocol::restore_transport::GuestReady =
            serde_json::from_str(agent.binding.get("ready").ok_or_else(|| {
                MicrosandboxError::SnapshotIntegrity("checkpoint has no captured Ready".into())
            })?)
            .map_err(|error| {
                MicrosandboxError::SnapshotIntegrity(format!("invalid captured Ready: {error}"))
            })?;

        let protocol_generation = agent
            .binding
            .get("protocol_generation")
            .and_then(|value| value.parse::<u8>().ok());

        self.agent_ready = Some(ready.public);
        self.agent_protocol_generation = protocol_generation;
        self.restore_hostname_version = ready.restore_hostname_version;
        Ok(())
    }

    /// Recognize the saved-settings requirement only on a path that applied its plan.
    /// Generic readers and later schema versions keep their existing refusal.
    #[cfg(feature = "local")]
    pub(crate) fn unsupported_for_restore<'a>(
        &self,
        manifest: &'a crate::snapshot::Manifest,
    ) -> Vec<&'a str> {
        let mut unsupported = manifest.unsupported_requires();
        if self.portable_defaults_applied {
            unsupported.retain(|key| {
                *key != microsandbox_types::snapshot::saved_config::SAVED_CONFIG_EXTENSION
            });
        }
        unsupported
    }

    /// Validate explicit settings against the captured guest before merging defaults.
    #[cfg_attr(not(feature = "local"), allow(unused_variables))]
    pub(crate) fn validate_settings(
        &self,
        requested: &SandboxConfigPatch,
    ) -> MicrosandboxResult<()> {
        if let Some(nested) = self.nested_virt
            && requested
                .spec
                .resources
                .nested_virt
                .is_some_and(|value| value.unwrap_or(false) != nested)
        {
            return Err(crate::MicrosandboxError::InvalidConfig(
                "a full snapshot must restore with its captured nested virtualization setting"
                    .into(),
            ));
        }
        #[cfg(feature = "local")]
        if let Some(geometry) = self.geometry {
            let resources = &requested.spec.resources;
            if resources.cpus.is_some_and(|value| value != geometry.vcpus)
                || resources
                    .max_cpus
                    .is_some_and(|value| value != geometry.max_vcpus)
                || resources
                    .memory_mib
                    .is_some_and(|value| value != geometry.memory_mib)
                || resources
                    .max_memory_mib
                    .is_some_and(|value| value != geometry.max_memory_mib)
            {
                return Err(MicrosandboxError::InvalidConfig(
                    "a full snapshot must restore with its captured CPU and memory geometry".into(),
                ));
            }
        }
        if self.agent_ready.is_some()
            && requested.spec.runtime.hostname.is_some()
            && (self.agent_protocol_generation.is_none_or(|generation| {
                generation < microsandbox_protocol::message::RESTORE_HOSTNAME_PROTOCOL_VERSION
            }) || self.restore_hostname_version != Some(1))
        {
            return Err(crate::MicrosandboxError::InvalidConfig(
                "restored guest cannot replace its hostname before thaw; recreate the full snapshot with an updated agent or restore without a hostname".into(),
            ));
        }
        Ok(())
    }
}
