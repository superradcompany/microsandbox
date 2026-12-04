//! Semantic plan admission, separate from descriptor inspection and kernel confinement.

use std::os::fd::BorrowedFd;

use crate::{
    AdmissionError, CapabilityAccess, CredentialPlan, DescriptorGrant, DescriptorKind,
    MAX_DESCRIPTORS, SealedPlan, validate_descriptor_bundle,
};

//--------------------------------------------------------------------------------------------------
// Constants
//--------------------------------------------------------------------------------------------------

/// Maximum capability mounts in a plan.
pub const MAX_MOUNTS: usize = 256;
/// Maximum explicitly approved non-secret environment entries.
pub const MAX_ENVIRONMENT_GRANTS: usize = 64;
/// Maximum fixed in-jail path length, in UTF-8 bytes.
pub const MAX_PLAN_STRING_BYTES: usize = 4096;

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

/// Qualified architecture; policies and bundles are architecture-specific.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RuntimeArchitecture {
    /// Linux x86-64.
    X86_64,
    /// Linux AArch64.
    Aarch64,
}

/// Why one exact descriptor is granted. No ambient home/catalog/cache purpose exists.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CapabilityPurpose {
    /// The version-matched runtime executable.
    Runtime,
    /// A loader, library, firmware, or other immutable runtime-bundle member.
    BundleMember,
    /// Sealed private runtime configuration; not a path to global configuration.
    RuntimeConfig,
    /// Root filesystem file or directory.
    RootFilesystem,
    /// A disk/upper image.
    Disk,
    /// An explicitly granted bind or named volume.
    Bind,
    /// The private per-run guest bootstrap directory.
    BootstrapDirectory,
    /// Pre-bound guest-agent listener.
    AgentListener,
    /// Pre-bound host-control listener.
    ControlListener,
    /// Private connected activation channel.
    BootstrapChannel,
    /// Exact runtime journal file.
    Journal,
    /// Exact runtime projection A file.
    ProjectionA,
    /// Exact runtime projection B file.
    ProjectionB,
    /// Bounded write-only log spool; collection and retention are host-owned.
    Log,
    /// Dedicated per-run metrics backing, never a whole shared registry.
    Metrics,
    /// Pre-opened KVM device, with identity and device-number checks.
    Kvm,
    /// Delegated per-run cgroup directory, used by the launcher only.
    Cgroup,
    /// This sandbox's execution tree only; host-control state must live outside it.
    ExecutionStorage,
    /// Read-only host pressure page.
    Pressure,
    /// Pinned read-only RAM backing admitted for this restore/branch.
    Memory,
    /// Inert lifecycle-lock witness, not directory or catalog authority.
    LifecycleWitness,
    /// Authenticated capability-recovery listener.
    RecoveryListener,
    /// Read-only sealed log-ring recovery handle.
    RecoveryReader,
    /// Connected authenticated per-run host service endpoint.
    HostService,
    /// Bounded startup status pipe.
    Startup,
    /// Exact host null device, exposed only as fixed private /dev/null and stdio.
    NullDevice,
    /// Existing flock on an explicitly admitted disk inode, not a global sidecar lock.
    DiskWitness,
    /// One read-only host-resolved OCI extent or descriptor at its preserved logical path.
    ImageBacking,
    /// Immutable per-boot DNS/trust inputs; never a mounted certificate directory.
    NetworkConfig,
    /// Exact disk-backed RAM inode projected read-only before its inherited FD is rebound.
    MemoryBacking,
}

/// Domain intent layered over the existing exact object/flags descriptor checks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlannedDescriptor {
    /// The exact object and its admitted access mode.
    pub grant: DescriptorGrant,
    /// Purpose selected by the trusted compiler, never inferred from an FD's number.
    pub purpose: CapabilityPurpose,
    /// Whether the descriptor survives runtime exec, rather than only being projected as a mount.
    pub inherit_into_runtime: bool,
    /// SHA-256 content digest for immutable runtime/config objects, absent for mutable resources.
    pub digest: Option<[u8; 32]>,
}

/// Projection of one pinned resource at a fixed private-root destination.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CapabilityMount {
    /// Source descriptor's logical slot.
    pub slot: u16,
    /// A compiler-generated destination below `/bundle` or exactly `/cap/<slot>`.
    pub target: String,
    /// Kernel-enforced read-only mount, not merely a backend configuration promise.
    pub read_only: bool,
}

/// Reviewed environment values. Arbitrary names/values and secret material are unrepresentable.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EnvironmentGrant {
    /// `LANG=C`.
    LocaleC,
    /// `TZ=UTC`.
    TimezoneUtc,
    /// `MSB_AGENTD_PATH=/bundle/agentd`, never an ambient host override.
    AgentdBundle,
}

/// Mandatory finite resource bounds. Optional controller policies are not yet admitted by this
/// internal schema; a compiler must reject them, never discard or approximate a requested limit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LimitPlan {
    /// Exact cgroup memory.max, including admitted VMM overhead.
    pub memory_bytes: u64,
    /// Exact finite cgroup memory.swap.max; zero disables swap.
    pub swap_bytes: u64,
    /// Exact finite cgroup pids.max (counts threads too).
    pub processes: u32,
    /// Exact hard and soft RLIMIT_NOFILE.
    pub open_files: u32,
    /// Exact hard and soft RLIMIT_NPROC.
    pub user_processes: u32,
    /// Exact hard and soft RLIMIT_MEMLOCK; zero is valid.
    pub locked_memory_bytes: u64,
}

/// Internal generation-one `linux-jail-v1` plan. Namespace, no-new-privileges, zero core dumps,
/// privilege removal, and mandatory seccomp are profile invariants, not optional booleans.
///
/// Successful validation authorizes no execution by itself. The caller must also verify sealed
/// config/bundle contents, real descriptors, mount identities, delegated controllers, final
/// confinement, and activation evidence. There is intentionally no "launch validated plan" API.
#[derive(Clone, PartialEq, Eq)]
pub struct JailPlan {
    /// Target bundle/policy architecture.
    pub architecture: RuntimeArchitecture,
    /// Fresh nonzero plan identifier.
    pub plan_id: [u8; 16],
    /// Nonzero logical sandbox lineage identifier.
    pub lineage_id: [u8; 16],
    /// Fresh nonzero runtime boot identifier.
    pub runtime_boot_id: [u8; 16],
    /// Exact runtime closure manifest digest.
    pub runtime_bundle_digest: [u8; 32],
    /// Exact bootstrap seccomp artifact digest.
    pub bootstrap_policy_digest: [u8; 32],
    /// Exact final TSYNC seccomp artifact digest.
    pub runtime_policy_digest: [u8; 32],
    /// Invoking host identity, including the approved retained group list.
    pub credentials: CredentialPlan,
    /// Required finite bounds; no unlimited/default sentinel is admitted.
    pub limits: LimitPlan,
    /// Strictly slot-sorted resource manifest.
    pub descriptors: Vec<PlannedDescriptor>,
    /// Strictly destination-sorted projections with no duplicate/overlapping targets.
    pub mounts: Vec<CapabilityMount>,
    /// Strictly ordered fixed environment grants. Everything else is absent at exec.
    pub environment: Vec<EnvironmentGrant>,
}

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

impl JailPlan {
    /// Decode bounded deterministic CBOR, reject unknown schema/profile, then check semantics.
    pub fn decode(bytes: &[u8]) -> Result<Self, AdmissionError> {
        let plan = crate::plan_codec::decode(bytes)?;
        plan.validate()?;
        Ok(plan)
    }

    /// Revalidate semantics and encode within the sealed transport's byte budget.
    pub fn encode(&self) -> Result<Vec<u8>, AdmissionError> {
        self.validate()?;
        crate::plan_codec::encode(self)
    }

    /// Decode only after the transport rechecks all seals and the bounded immutable length.
    pub fn from_sealed(sealed: &SealedPlan) -> Result<Self, AdmissionError> {
        Self::decode(&sealed.read()?)
    }

    /// Check the complete plan and open objects, then verify immutable inputs against their digests.
    ///
    /// Immutable inputs require complete Linux content seals, or fs-verity for runtime/bundle
    /// files, not merely read-only open flags or mounts. This does not verify dependency-closure
    /// completeness or authorize runtime execution.
    pub fn validate_descriptors(
        &self,
        received: &[(u16, BorrowedFd<'_>)],
    ) -> Result<(), AdmissionError> {
        self.validate()?;
        let grants: Vec<_> = self.descriptors.iter().map(|entry| entry.grant).collect();
        validate_descriptor_bundle(&grants, received)?;
        crate::immutable::validate_immutable_contents(&self.descriptors, received)
    }

    /// Validate logical grants without filesystem access or kernel mutation.
    pub fn validate(&self) -> Result<(), AdmissionError> {
        use CapabilityPurpose as P;

        if self.descriptors.len() > MAX_DESCRIPTORS
            || self.mounts.len() > MAX_MOUNTS
            || self.environment.len() > MAX_ENVIRONMENT_GRANTS
        {
            return Err(AdmissionError::PlanBounds);
        }
        if [self.plan_id, self.lineage_id, self.runtime_boot_id].contains(&[0; 16])
            || [
                self.runtime_bundle_digest,
                self.bootstrap_policy_digest,
                self.runtime_policy_digest,
            ]
            .contains(&[0; 32])
        {
            return Err(AdmissionError::PlanPolicy);
        }
        let limits = &self.limits;
        if limits.memory_bytes == 0
            || limits.memory_bytes == u64::MAX
            || limits.swap_bytes == u64::MAX
            || limits.processes == 0
            || limits.processes == u32::MAX
            || limits.user_processes == 0
            || limits.user_processes == u32::MAX
            || limits.open_files < 3
            || limits.open_files == u32::MAX
            || limits.locked_memory_bytes == u64::MAX
        {
            return Err(AdmissionError::PlanPolicy);
        }

        for (index, entry) in self.descriptors.iter().enumerate() {
            if index > 0 && self.descriptors[index - 1].grant.slot >= entry.grant.slot {
                return Err(AdmissionError::DuplicateSlot);
            }
            check_purpose(entry)?;
            if !matches!(
                entry.purpose,
                P::BundleMember
                    | P::Disk
                    | P::Bind
                    | P::Log
                    | P::Memory
                    | P::DiskWitness
                    | P::ImageBacking
                    | P::MemoryBacking
            ) && self.descriptors[..index]
                .iter()
                .any(|prior| prior.purpose == entry.purpose)
            {
                return Err(AdmissionError::PlanPolicy);
            }
            for prior in &self.descriptors[..index] {
                if prior.grant.identity.device == entry.grant.identity.device
                    && prior.grant.identity.inode == entry.grant.identity.inode
                    && (!self.read_only_resource(prior) || !self.read_only_resource(entry))
                    && !matches!(
                        (prior.purpose, entry.purpose),
                        (P::Log, P::RecoveryReader)
                            | (P::RecoveryReader, P::Log)
                            | (P::Disk, P::DiskWitness)
                            | (P::DiskWitness, P::Disk)
                            | (P::RootFilesystem, P::DiskWitness)
                            | (P::DiskWitness, P::RootFilesystem)
                    )
                {
                    return Err(AdmissionError::PlanPolicy);
                }
            }
        }
        for required in [
            P::Runtime,
            P::RuntimeConfig,
            P::AgentListener,
            P::ControlListener,
            P::BootstrapChannel,
            P::Journal,
            P::ProjectionA,
            P::ProjectionB,
            P::Kvm,
            P::Cgroup,
        ] {
            if !self
                .descriptors
                .iter()
                .any(|entry| entry.purpose == required)
            {
                return Err(AdmissionError::PlanPolicy);
            }
        }
        // A complete own execution tree already contains bootstrap and managed-root resources.
        // Do not add redundant directory aliases just to satisfy a spelling-based requirement.
        if !self
            .descriptors
            .iter()
            .any(|entry| entry.purpose == P::ExecutionStorage)
        {
            for purpose in [P::RootFilesystem, P::BootstrapDirectory] {
                if !self
                    .descriptors
                    .iter()
                    .any(|entry| entry.purpose == purpose)
                {
                    return Err(AdmissionError::PlanPolicy);
                }
            }
        }
        for (index, mount) in self.mounts.iter().enumerate() {
            if mount.target.len() > MAX_PLAN_STRING_BYTES {
                return Err(AdmissionError::PlanBounds);
            }
            let entry = self
                .descriptors
                .iter()
                .find(|entry| entry.grant.slot == mount.slot)
                .ok_or(AdmissionError::DescriptorSet)?;
            if !is_mountable(entry.purpose) || !clean_absolute_path(&mount.target) {
                return Err(AdmissionError::PlanPolicy);
            }
            let target_valid = match entry.purpose {
                P::Runtime => mount.target == "/bundle/msb" && mount.read_only,
                P::BundleMember => bundle_target(&mount.target) && mount.read_only,
                P::ExecutionStorage => execution_target(&mount.target) && !mount.read_only,
                P::ImageBacking => execution_target(&mount.target) && mount.read_only,
                P::MemoryBacking => {
                    mount.read_only
                        && (execution_target(&mount.target)
                            || mount.target == format!("/cap/{}", mount.slot))
                }
                _ => mount.target == format!("/cap/{}", mount.slot),
            };
            if !target_valid
                || (matches!(entry.grant.kind, DescriptorKind::RegularFile { .. })
                    && entry.grant.access == CapabilityAccess::ReadOnly
                    && !mount.read_only)
            {
                return Err(AdmissionError::PlanPolicy);
            }
            for prior in &self.mounts[..index] {
                // Only an exact read-only RAM file may overlay its own writable execution
                // directory. Child setup verifies the pre-existing target inode independently.
                let memory_overlay = entry.purpose == P::MemoryBacking
                    && nested(&prior.target, &mount.target)
                    && self.descriptors.iter().any(|descriptor| {
                        descriptor.grant.slot == prior.slot
                            && descriptor.purpose == P::ExecutionStorage
                    });
                if prior.slot == mount.slot
                    || prior.target >= mount.target
                    || (nested(&prior.target, &mount.target) && !memory_overlay)
                    || nested(&mount.target, &prior.target)
                {
                    return Err(AdmissionError::PlanPolicy);
                }
            }
        }
        for entry in &self.descriptors {
            let mounted = self
                .mounts
                .iter()
                .any(|mount| mount.slot == entry.grant.slot);
            if is_mountable(entry.purpose) != mounted {
                return Err(AdmissionError::PlanPolicy);
            }
        }
        if self
            .environment
            .windows(2)
            .any(|pair| environment_id(pair[0]) >= environment_id(pair[1]))
        {
            return Err(AdmissionError::PlanPolicy);
        }
        Ok(())
    }

    fn read_only_resource(&self, entry: &PlannedDescriptor) -> bool {
        entry.grant.access == CapabilityAccess::ReadOnly
            && self
                .mounts
                .iter()
                .filter(|mount| mount.slot == entry.grant.slot)
                .all(|mount| mount.read_only)
    }
}

impl EnvironmentGrant {
    /// Exact reviewed variable/value pair to add to an otherwise empty environment.
    pub fn pair(self) -> (&'static str, &'static str) {
        match self {
            Self::LocaleC => ("LANG", "C"),
            Self::TimezoneUtc => ("TZ", "UTC"),
            Self::AgentdBundle => ("MSB_AGENTD_PATH", "/bundle/agentd"),
        }
    }
}

//--------------------------------------------------------------------------------------------------
// Trait Implementations
//--------------------------------------------------------------------------------------------------

impl std::fmt::Debug for JailPlan {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("JailPlan { .. }")
    }
}

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

fn is_mountable(purpose: CapabilityPurpose) -> bool {
    use CapabilityPurpose as P;
    matches!(
        purpose,
        P::Runtime
            | P::BundleMember
            | P::RootFilesystem
            | P::Disk
            | P::Bind
            | P::BootstrapDirectory
            | P::ExecutionStorage
            | P::ImageBacking
            | P::MemoryBacking
    )
}

fn check_purpose(entry: &PlannedDescriptor) -> Result<(), AdmissionError> {
    use CapabilityAccess as A;
    use CapabilityPurpose as P;
    use DescriptorKind as K;

    let file = matches!(entry.grant.kind, K::RegularFile { min_bytes, max_bytes } if min_bytes <= max_bytes && max_bytes < u64::MAX);
    let directory = entry.grant.kind == K::Directory;
    let access = entry.grant.access;
    let valid = match entry.purpose {
        P::Runtime | P::BundleMember | P::RuntimeConfig | P::NetworkConfig => {
            file && access == A::ReadOnly
        }
        P::RootFilesystem | P::Bind => {
            (file && matches!(access, A::ReadOnly | A::ReadWrite))
                || (directory && access == A::ReadOnly)
        }
        P::Disk => file && matches!(access, A::ReadOnly | A::ReadWrite),
        P::BootstrapDirectory | P::Cgroup | P::ExecutionStorage => {
            directory && access == A::ReadOnly
        }
        P::AgentListener | P::ControlListener => {
            matches!(entry.grant.kind, K::UnixListener | K::UnixBoundStream) && access == A::Accept
        }
        P::BootstrapChannel => {
            matches!(entry.grant.kind, K::UnixStream | K::UnixDatagram) && access == A::ReadWrite
        }
        P::Journal => {
            file && access == A::ReadWrite
                // MSBMAP01 prefix is outside the journal's logical 64 MiB payload bound.
                && matches!(entry.grant.kind, K::RegularFile { max_bytes, .. } if max_bytes <= 4096 + 64 * 1024 * 1024)
        }
        P::ProjectionA | P::ProjectionB => {
            file && access == A::ReadWrite
                // Fixed mapping prefix plus the existing projection frame and payload.
                && matches!(entry.grant.kind, K::RegularFile { max_bytes, .. } if max_bytes <= 4096 + 64 + 256 * 1024)
        }
        P::Metrics => file && access == A::ReadWrite,
        P::Log => file && matches!(access, A::WriteOnly | A::ReadWrite),
        P::Kvm => matches!(entry.grant.kind, K::CharacterDevice { .. }) && access == A::ReadWrite,
        P::Pressure | P::Memory | P::RecoveryReader => file && access == A::ReadOnly,
        // Production runtime consumes this descriptor into a protected PROT_NONE witness and
        // closes it before final policy/guest activation. It never remains ambient file access.
        P::LifecycleWitness => file && access == A::ReadWrite,
        P::RecoveryListener => entry.grant.kind == K::UnixSeqpacketListener && access == A::Accept,
        P::HostService => entry.grant.kind == K::UnixSeqpacket && access == A::ReadWrite,
        P::Startup => entry.grant.kind == K::Pipe && access == A::WriteOnly,
        P::DiskWitness => file && matches!(access, A::ReadOnly | A::ReadWrite),
        P::ImageBacking => file && access == A::ReadOnly,
        P::MemoryBacking => file && access == A::ReadOnly,
        P::NullDevice => {
            matches!(entry.grant.kind, K::CharacterDevice { device } if device == 259)
                && access == A::ReadWrite
        }
    };
    // Projection sources must not survive exec: a directory FD can bypass mount restrictions.
    let inherit = !is_mountable(entry.purpose) && entry.purpose != P::Cgroup;
    let immutable = matches!(
        entry.purpose,
        P::Runtime | P::BundleMember | P::RuntimeConfig | P::NetworkConfig
    );
    if !valid
        || entry.inherit_into_runtime != inherit
        || immutable != entry.digest.is_some()
        || entry.digest == Some([0; 32])
    {
        return Err(AdmissionError::PlanPolicy);
    }
    Ok(())
}

fn clean_absolute_path(path: &str) -> bool {
    path.starts_with('/')
        && !path.as_bytes().contains(&0)
        && path[1..]
            .split('/')
            .all(|part| !part.is_empty() && part != "." && part != "..")
}

fn bundle_target(path: &str) -> bool {
    // ELF interpreter and DT_NEEDED objects are individual immutable files, not system
    // directories. Recreate only their synthetic private ancestors; no loader environment.
    ["/bundle/", "/lib/", "/lib64/", "/usr/lib/", "/usr/lib64/"]
        .iter()
        .any(|prefix| path.starts_with(prefix))
}

fn execution_target(path: &str) -> bool {
    // Preserve journal paths by recreating empty ancestors, never by granting an ancestor.
    // The trusted compiler additionally proves this is its exact sandbox storage root.
    clean_absolute_path(path)
        && path.split('/').filter(|part| !part.is_empty()).count() >= 3
        && !["/bundle", "/cap", "/dev", "/proc", "/sys"]
            .iter()
            .any(|reserved| path == *reserved || nested(reserved, path))
}

fn nested(parent: &str, child: &str) -> bool {
    child
        .strip_prefix(parent)
        .is_some_and(|suffix| suffix.starts_with('/'))
}

pub(crate) fn environment_id(value: EnvironmentGrant) -> u64 {
    match value {
        EnvironmentGrant::LocaleC => 0,
        EnvironmentGrant::TimezoneUtc => 1,
        EnvironmentGrant::AgentdBundle => 2,
    }
}
