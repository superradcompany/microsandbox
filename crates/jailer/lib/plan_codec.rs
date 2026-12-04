//! Deliberately small deterministic-CBOR schema. Fixed tuples avoid duplicate/unknown map keys;
//! bounded vectors are sized only after checking their length and the remaining byte budget.

use ciborium_ll::{Decoder, Encoder, Header};

use crate::{
    AdmissionError, CapabilityAccess, CapabilityMount, CapabilityPurpose, CredentialPlan,
    DescriptorGrant, DescriptorIdentity, DescriptorKind, EnvironmentGrant, JailPlan, LimitPlan,
    MAX_DESCRIPTORS, MAX_ENVIRONMENT_GRANTS, MAX_MOUNTS, MAX_PLAN_BYTES, MAX_PLAN_STRING_BYTES,
    MAX_SUPPLEMENTARY_GROUPS, PlannedDescriptor, RuntimeArchitecture,
};

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

struct Reader<'a> {
    bytes: &'a [u8],
    offset: usize,
}

struct Writer<'a, 'b> {
    encoder: Encoder<&'a mut &'b mut [u8]>,
}

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

impl<'a> Reader<'a> {
    fn header(&mut self) -> Result<Header, AdmissionError> {
        let mut decoder = Decoder::from(&self.bytes[self.offset..]);
        let header = decoder.pull().map_err(|_| AdmissionError::PlanEncoding)?;
        let consumed = decoder.offset();
        // Reject overlong integer/length encodings without allocating or round-tripping a plan.
        // Only the field-specific readers below decide which CBOR types are legal.
        let mut canonical = [0; 9];
        let mut buffer = &mut canonical[..];
        Encoder::from(&mut buffer)
            .push(header)
            .map_err(|_| AdmissionError::PlanEncoding)?;
        let size = 9 - buffer.len();
        let original = self.take(consumed)?;
        if original != &canonical[..size] {
            return Err(AdmissionError::PlanEncoding);
        }
        Ok(header)
    }

    fn take(&mut self, count: usize) -> Result<&'a [u8], AdmissionError> {
        let end = self
            .offset
            .checked_add(count)
            .ok_or(AdmissionError::PlanBounds)?;
        let bytes = self
            .bytes
            .get(self.offset..end)
            .ok_or(AdmissionError::PlanEncoding)?;
        self.offset = end;
        Ok(bytes)
    }

    fn uint(&mut self) -> Result<u64, AdmissionError> {
        match self.header()? {
            Header::Positive(value) => Ok(value),
            _ => Err(AdmissionError::PlanEncoding),
        }
    }

    fn u32(&mut self) -> Result<u32, AdmissionError> {
        self.uint()?
            .try_into()
            .map_err(|_| AdmissionError::PlanBounds)
    }

    fn slot(&mut self) -> Result<u16, AdmissionError> {
        self.uint()?
            .try_into()
            .map_err(|_| AdmissionError::PlanBounds)
    }

    fn boolean(&mut self) -> Result<bool, AdmissionError> {
        match self.header()? {
            Header::Simple(20) => Ok(false),
            Header::Simple(21) => Ok(true),
            _ => Err(AdmissionError::PlanEncoding),
        }
    }

    fn array(&mut self, limit: usize) -> Result<usize, AdmissionError> {
        let Header::Array(Some(count)) = self.header()? else {
            return Err(AdmissionError::PlanEncoding);
        };
        if count > limit {
            return Err(AdmissionError::PlanBounds);
        }
        // Every element needs at least one byte. A tiny truncated payload cannot provoke a large
        // allocation just by declaring a long array. Nested shape is checked before descent.
        if count > self.bytes.len() - self.offset {
            return Err(AdmissionError::PlanEncoding);
        }
        Ok(count)
    }

    fn tuple(&mut self, count: usize) -> Result<(), AdmissionError> {
        if self.array(count)? != count {
            return Err(AdmissionError::PlanEncoding);
        }
        Ok(())
    }

    fn fixed<const N: usize>(&mut self) -> Result<[u8; N], AdmissionError> {
        if self.header()? != Header::Bytes(Some(N)) {
            return Err(AdmissionError::PlanEncoding);
        }
        self.take(N)?
            .try_into()
            .map_err(|_| AdmissionError::PlanEncoding)
    }

    fn text(&mut self) -> Result<String, AdmissionError> {
        let Header::Text(Some(length)) = self.header()? else {
            return Err(AdmissionError::PlanEncoding);
        };
        if length > MAX_PLAN_STRING_BYTES {
            return Err(AdmissionError::PlanBounds);
        }
        let text =
            std::str::from_utf8(self.take(length)?).map_err(|_| AdmissionError::PlanEncoding)?;
        Ok(text.to_owned())
    }

    fn descriptor(&mut self) -> Result<PlannedDescriptor, AdmissionError> {
        self.tuple(7)?;
        let slot = self.slot()?;
        let purpose = decode_purpose(self.uint()?)?;
        // The kind tuple always has three fields. Unused operands must be zero, not ignored.
        self.tuple(3)?;
        let kind = self.uint()?;
        let a = self.uint()?;
        let b = self.uint()?;
        let kind = match (kind, a, b) {
            (0, min_bytes, max_bytes) => DescriptorKind::RegularFile {
                min_bytes,
                max_bytes,
            },
            (1, 0, 0) => DescriptorKind::Directory,
            (2, 0, 0) => DescriptorKind::UnixListener,
            (3, 0, 0) => DescriptorKind::UnixStream,
            (4, device, 0) => DescriptorKind::CharacterDevice { device },
            (5, 0, 0) => DescriptorKind::UnixBoundStream,
            (6, 0, 0) => DescriptorKind::UnixDatagram,
            (7, 0, 0) => DescriptorKind::UnixSeqpacketListener,
            (8, 0, 0) => DescriptorKind::UnixSeqpacket,
            (9, 0, 0) => DescriptorKind::Pipe,
            _ => return Err(AdmissionError::PlanEncoding),
        };
        let access = match self.uint()? {
            0 => CapabilityAccess::ReadOnly,
            1 => CapabilityAccess::ReadWrite,
            2 => CapabilityAccess::AppendOnly,
            3 => CapabilityAccess::Accept,
            4 => CapabilityAccess::WriteOnly,
            _ => return Err(AdmissionError::PlanEncoding),
        };
        self.tuple(3)?;
        let identity = DescriptorIdentity {
            device: self.uint()?,
            inode: self.uint()?,
            owner: self.u32()?,
        };
        let inherit_into_runtime = self.boolean()?;
        let digest_count = self.array(1)?;
        let digest = if digest_count == 0 {
            None
        } else {
            Some(self.fixed()?)
        };
        Ok(PlannedDescriptor {
            grant: DescriptorGrant {
                slot,
                identity,
                kind,
                access,
            },
            purpose,
            inherit_into_runtime,
            digest,
        })
    }
}

impl Writer<'_, '_> {
    fn header(&mut self, value: Header) -> Result<(), AdmissionError> {
        self.encoder
            .push(value)
            .map_err(|_| AdmissionError::PlanSize)
    }
    fn uint(&mut self, value: impl Into<u64>) -> Result<(), AdmissionError> {
        self.header(Header::Positive(value.into()))
    }
    fn array(&mut self, length: usize) -> Result<(), AdmissionError> {
        self.header(Header::Array(Some(length)))
    }
    fn boolean(&mut self, value: bool) -> Result<(), AdmissionError> {
        self.header(Header::Simple(if value { 21 } else { 20 }))
    }
    fn bytes(&mut self, value: &[u8]) -> Result<(), AdmissionError> {
        self.encoder
            .bytes(value, None)
            .map_err(|_| AdmissionError::PlanSize)
    }
    fn text(&mut self, value: &str) -> Result<(), AdmissionError> {
        self.encoder
            .text(value, None)
            .map_err(|_| AdmissionError::PlanSize)
    }

    fn descriptor(&mut self, entry: &PlannedDescriptor) -> Result<(), AdmissionError> {
        self.array(7)?;
        self.uint(entry.grant.slot)?;
        self.uint(purpose_id(entry.purpose))?;
        self.array(3)?;
        let (kind, a, b): (u64, u64, u64) = match entry.grant.kind {
            DescriptorKind::RegularFile {
                min_bytes,
                max_bytes,
            } => (0, min_bytes, max_bytes),
            DescriptorKind::Directory => (1, 0, 0),
            DescriptorKind::UnixListener => (2, 0, 0),
            DescriptorKind::UnixStream => (3, 0, 0),
            DescriptorKind::CharacterDevice { device } => (4, device, 0),
            DescriptorKind::UnixBoundStream => (5, 0, 0),
            DescriptorKind::UnixDatagram => (6, 0, 0),
            DescriptorKind::UnixSeqpacketListener => (7, 0, 0),
            DescriptorKind::UnixSeqpacket => (8, 0, 0),
            DescriptorKind::Pipe => (9, 0, 0),
        };
        for value in [kind, a, b] {
            self.uint(value)?;
        }
        self.uint(match entry.grant.access {
            CapabilityAccess::ReadOnly => 0u64,
            CapabilityAccess::ReadWrite => 1,
            CapabilityAccess::AppendOnly => 2,
            CapabilityAccess::Accept => 3,
            CapabilityAccess::WriteOnly => 4,
        })?;
        self.array(3)?;
        self.uint(entry.grant.identity.device)?;
        self.uint(entry.grant.identity.inode)?;
        self.uint(entry.grant.identity.owner)?;
        self.boolean(entry.inherit_into_runtime)?;
        self.array(usize::from(entry.digest.is_some()))?;
        if let Some(digest) = entry.digest {
            self.bytes(&digest)?;
        }
        Ok(())
    }
}

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

pub(crate) fn decode(bytes: &[u8]) -> Result<JailPlan, AdmissionError> {
    if bytes.is_empty() || bytes.len() > MAX_PLAN_BYTES {
        return Err(AdmissionError::PlanSize);
    }
    let mut input = Reader { bytes, offset: 0 };
    input.tuple(14)?;
    if input.uint()? != 1 || input.uint()? != 0 {
        return Err(AdmissionError::PlanVersion);
    }
    let architecture = match input.uint()? {
        0 => RuntimeArchitecture::X86_64,
        1 => RuntimeArchitecture::Aarch64,
        _ => return Err(AdmissionError::PlanVersion),
    };
    let plan_id = input.fixed()?;
    let lineage_id = input.fixed()?;
    let runtime_boot_id = input.fixed()?;
    let runtime_bundle_digest = input.fixed()?;
    let bootstrap_policy_digest = input.fixed()?;
    let runtime_policy_digest = input.fixed()?;
    input.tuple(3)?;
    let uid = input.u32()?;
    let gid = input.u32()?;
    let count = input.array(MAX_SUPPLEMENTARY_GROUPS)?;
    let mut groups = Vec::with_capacity(count);
    for _ in 0..count {
        groups.push(input.u32()?);
    }
    if groups.windows(2).any(|pair| pair[0] > pair[1]) {
        return Err(AdmissionError::PlanEncoding);
    }
    let credentials = CredentialPlan::new(uid, gid, &groups)?;
    input.tuple(6)?;
    let limits = LimitPlan {
        memory_bytes: input.uint()?,
        swap_bytes: input.uint()?,
        processes: input.u32()?,
        open_files: input.u32()?,
        user_processes: input.u32()?,
        locked_memory_bytes: input.uint()?,
    };
    let count = input.array(MAX_DESCRIPTORS)?;
    let mut descriptors = Vec::with_capacity(count);
    for _ in 0..count {
        descriptors.push(input.descriptor()?);
    }
    let count = input.array(MAX_MOUNTS)?;
    let mut mounts = Vec::with_capacity(count);
    for _ in 0..count {
        input.tuple(3)?;
        mounts.push(CapabilityMount {
            slot: input.slot()?,
            target: input.text()?,
            read_only: input.boolean()?,
        });
    }
    let count = input.array(MAX_ENVIRONMENT_GRANTS)?;
    let mut environment = Vec::with_capacity(count);
    for _ in 0..count {
        environment.push(match input.uint()? {
            0 => EnvironmentGrant::LocaleC,
            1 => EnvironmentGrant::TimezoneUtc,
            2 => EnvironmentGrant::AgentdBundle,
            _ => return Err(AdmissionError::PlanPolicy),
        });
    }
    if input.offset != bytes.len() {
        return Err(AdmissionError::PlanEncoding);
    }
    Ok(JailPlan {
        architecture,
        plan_id,
        lineage_id,
        runtime_boot_id,
        runtime_bundle_digest,
        bootstrap_policy_digest,
        runtime_policy_digest,
        credentials,
        limits,
        descriptors,
        mounts,
        environment,
    })
}

pub(crate) fn encode(plan: &JailPlan) -> Result<Vec<u8>, AdmissionError> {
    // A fixed-size writer makes it impossible to temporarily exceed the transport byte budget.
    // It also bounds pathological (but kernel-valid) inherited group lists before publication.
    let mut storage = vec![0; MAX_PLAN_BYTES];
    let mut slice = &mut storage[..];
    {
        let mut out = Writer {
            encoder: Encoder::from(&mut slice),
        };
        write_plan(&mut out, plan)?;
    }
    let length = MAX_PLAN_BYTES - slice.len();
    storage.truncate(length);
    Ok(storage)
}

fn write_plan(out: &mut Writer<'_, '_>, plan: &JailPlan) -> Result<(), AdmissionError> {
    out.array(14)?;
    out.uint(1u64)?; // Jail-plan generation, independent of control or SDK generations.
    out.uint(0u64)?; // Concrete linux-v1 profile, never a moving default alias.
    out.uint(match plan.architecture {
        RuntimeArchitecture::X86_64 => 0u64,
        RuntimeArchitecture::Aarch64 => 1,
    })?;
    for id in [&plan.plan_id, &plan.lineage_id, &plan.runtime_boot_id] {
        out.bytes(id)?;
    }
    for digest in [
        &plan.runtime_bundle_digest,
        &plan.bootstrap_policy_digest,
        &plan.runtime_policy_digest,
    ] {
        out.bytes(digest)?;
    }
    out.array(3)?;
    out.uint(plan.credentials.uid())?;
    out.uint(plan.credentials.gid())?;
    out.array(plan.credentials.supplementary_groups().len())?;
    for group in plan.credentials.supplementary_groups() {
        out.uint(*group)?;
    }
    out.array(6)?;
    for limit in [
        plan.limits.memory_bytes,
        plan.limits.swap_bytes,
        u64::from(plan.limits.processes),
        u64::from(plan.limits.open_files),
        u64::from(plan.limits.user_processes),
        plan.limits.locked_memory_bytes,
    ] {
        out.uint(limit)?;
    }
    out.array(plan.descriptors.len())?;
    for entry in &plan.descriptors {
        out.descriptor(entry)?;
    }
    out.array(plan.mounts.len())?;
    for mount in &plan.mounts {
        out.array(3)?;
        out.uint(mount.slot)?;
        out.text(&mount.target)?;
        out.boolean(mount.read_only)?;
    }
    out.array(plan.environment.len())?;
    for grant in &plan.environment {
        out.uint(crate::plan::environment_id(*grant))?;
    }
    Ok(())
}

fn purpose_id(purpose: CapabilityPurpose) -> u64 {
    use CapabilityPurpose as P;
    match purpose {
        P::Runtime => 0,
        P::BundleMember => 1,
        P::RuntimeConfig => 2,
        P::RootFilesystem => 3,
        P::Disk => 4,
        P::Bind => 5,
        P::BootstrapDirectory => 6,
        P::AgentListener => 7,
        P::ControlListener => 8,
        P::BootstrapChannel => 9,
        P::Journal => 10,
        P::ProjectionA => 11,
        P::ProjectionB => 12,
        P::Log => 13,
        P::Metrics => 14,
        P::Kvm => 15,
        P::Cgroup => 16,
        P::ExecutionStorage => 17,
        P::Pressure => 18,
        P::Memory => 19,
        P::LifecycleWitness => 20,
        P::RecoveryListener => 21,
        P::RecoveryReader => 22,
        P::HostService => 23,
        P::Startup => 24,
        P::NullDevice => 25,
        P::DiskWitness => 26,
        P::ImageBacking => 27,
        P::NetworkConfig => 28,
        P::MemoryBacking => 29,
    }
}

fn decode_purpose(value: u64) -> Result<CapabilityPurpose, AdmissionError> {
    use CapabilityPurpose as P;
    Ok(match value {
        0 => P::Runtime,
        1 => P::BundleMember,
        2 => P::RuntimeConfig,
        3 => P::RootFilesystem,
        4 => P::Disk,
        5 => P::Bind,
        6 => P::BootstrapDirectory,
        7 => P::AgentListener,
        8 => P::ControlListener,
        9 => P::BootstrapChannel,
        10 => P::Journal,
        11 => P::ProjectionA,
        12 => P::ProjectionB,
        13 => P::Log,
        14 => P::Metrics,
        15 => P::Kvm,
        16 => P::Cgroup,
        17 => P::ExecutionStorage,
        18 => P::Pressure,
        19 => P::Memory,
        20 => P::LifecycleWitness,
        21 => P::RecoveryListener,
        22 => P::RecoveryReader,
        23 => P::HostService,
        24 => P::Startup,
        25 => P::NullDevice,
        26 => P::DiskWitness,
        27 => P::ImageBacking,
        28 => P::NetworkConfig,
        29 => P::MemoryBacking,
        _ => return Err(AdmissionError::PlanPolicy),
    })
}

//--------------------------------------------------------------------------------------------------
// Tests
//--------------------------------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    fn encoded_header(header: Header) -> Vec<u8> {
        let mut bytes = [0; 9];
        let mut remaining = &mut bytes[..];
        Encoder::from(&mut remaining).push(header).unwrap();
        let length = 9 - remaining.len();
        bytes[..length].to_vec()
    }

    #[test]
    fn domain_cardinality_is_checked_before_payload_allocation() {
        for maximum in [
            MAX_DESCRIPTORS,
            MAX_MOUNTS,
            MAX_ENVIRONMENT_GRANTS,
            MAX_SUPPLEMENTARY_GROUPS,
        ] {
            let bytes = encoded_header(Header::Array(Some(maximum + 1)));
            let mut reader = Reader {
                bytes: &bytes,
                offset: 0,
            };
            assert_eq!(reader.array(maximum), Err(AdmissionError::PlanBounds));
        }
        let bytes = encoded_header(Header::Array(Some(usize::MAX)));
        let mut reader = Reader {
            bytes: &bytes,
            offset: 0,
        };
        assert_eq!(
            reader.array(MAX_DESCRIPTORS),
            Err(AdmissionError::PlanBounds)
        );
        let bytes = encoded_header(Header::Array(Some(MAX_DESCRIPTORS)));
        let mut reader = Reader {
            bytes: &bytes,
            offset: 0,
        };
        assert_eq!(
            reader.array(MAX_DESCRIPTORS),
            Err(AdmissionError::PlanEncoding)
        );
    }

    #[test]
    fn strings_are_bounded_and_utf8_is_checked_before_copying() {
        let bytes = encoded_header(Header::Text(Some(MAX_PLAN_STRING_BYTES + 1)));
        let mut reader = Reader {
            bytes: &bytes,
            offset: 0,
        };
        assert_eq!(reader.text(), Err(AdmissionError::PlanBounds));
        for bytes in [vec![0x61, 0xff], vec![0x61], vec![0x7f, 0xff]] {
            let mut reader = Reader {
                bytes: &bytes,
                offset: 0,
            };
            assert_eq!(reader.text(), Err(AdmissionError::PlanEncoding));
        }
    }

    #[test]
    fn numbers_do_not_coerce_negative_float_boolean_or_out_of_range_values() {
        for header in [Header::Negative(0), Header::Float(1.0), Header::Simple(21)] {
            let bytes = encoded_header(header);
            let mut reader = Reader {
                bytes: &bytes,
                offset: 0,
            };
            assert_eq!(reader.uint(), Err(AdmissionError::PlanEncoding));
        }
        let bytes = encoded_header(Header::Positive(u64::MAX));
        let mut reader = Reader {
            bytes: &bytes,
            offset: 0,
        };
        assert_eq!(reader.u32(), Err(AdmissionError::PlanBounds));
        let bytes = encoded_header(Header::Positive(u16::MAX as u64 + 1));
        let mut reader = Reader {
            bytes: &bytes,
            offset: 0,
        };
        assert_eq!(reader.slot(), Err(AdmissionError::PlanBounds));
    }
}
