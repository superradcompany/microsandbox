//! Bounded private stage-one handoff. Never a command interpreter or ambient path authority.

use std::io;
use std::path::PathBuf;

use ciborium_ll::{Decoder, Encoder, Header};

use crate::{JailPlan, MAX_DESCRIPTORS, MAX_MOUNTS, MAX_PLAN_BYTES, PrivateRootLimits};

//--------------------------------------------------------------------------------------------------
// Constants
//--------------------------------------------------------------------------------------------------

pub(crate) const SPEC_FD: i32 = 70;
pub(crate) const ERROR_FD: i32 = 71;
pub(crate) const STAGE1_FD: i32 = 72;
pub(crate) const GATE_FD: i32 = 73;
pub(crate) const STAGING_FD: i32 = 74;
pub(crate) const RUNTIME_EXEC_FD: i32 = 79;
const MAX_ARGUMENTS: usize = 128;
const MAX_STRING: usize = 4096;

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

/// Host-resolved namespace-local source, matched to a retained mount inode before pivot.
#[derive(Clone, Debug)]
pub struct JailMountSource {
    /// Logical capability slot.
    pub slot: u16,
    /// Absolute source with no symlink or parent components, used only by trusted setup.
    pub path: PathBuf,
}

pub(crate) struct Stage1Spec {
    pub plan: JailPlan,
    pub descriptors: Vec<(u16, i32)>,
    pub sources: Vec<JailMountSource>,
    pub staging_path: PathBuf,
    pub root_limits: PrivateRootLimits,
    pub arguments: Vec<String>,
    pub custom_vsock: bool,
}

pub(crate) struct Reader<'a> {
    pub(crate) bytes: &'a [u8],
    pub(crate) offset: usize,
}

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

impl Stage1Spec {
    pub fn validate(&self) -> io::Result<()> {
        self.plan.validate().map_err(|_| invalid())?;
        let native = if cfg!(target_arch = "x86_64") {
            crate::RuntimeArchitecture::X86_64
        } else {
            crate::RuntimeArchitecture::Aarch64
        };
        if self.plan.architecture != native
            || self.descriptors.len() != self.plan.descriptors.len()
            || self.descriptors.len() + 5 > MAX_DESCRIPTORS
            || self.sources.len() != self.plan.mounts.len()
            || self.arguments.len() > MAX_ARGUMENTS
            || self.arguments.first().map(String::as_str) != Some("machine")
            || self
                .arguments
                .iter()
                .filter(|a| a.as_str() == "--prepared-host")
                .count()
                != 1
            || self
                .arguments
                .iter()
                .filter(|a| a.as_str() == "--jailed-host")
                .count()
                != 1
            || self
                .arguments
                .iter()
                .any(|a| a.is_empty() || a.len() > MAX_STRING || a.contains('\0'))
            || !clean_path(&self.staging_path)
        {
            return Err(invalid());
        }
        for (index, (slot, fd)) in self.descriptors.iter().enumerate() {
            if self.plan.descriptors[index].grant.slot != *slot
                || *fd < 3
                || *fd as u32 >= self.plan.limits.open_files
                || (SPEC_FD..=RUNTIME_EXEC_FD).contains(fd)
                || self.descriptors[..index]
                    .iter()
                    .any(|(_, previous)| previous == fd)
            {
                return Err(invalid());
            }
        }
        for (index, source) in self.sources.iter().enumerate() {
            if !clean_path(&source.path)
                || !self
                    .plan
                    .mounts
                    .iter()
                    .any(|mount| mount.slot == source.slot)
                || self.sources[..index]
                    .iter()
                    .any(|other| other.slot == source.slot)
            {
                return Err(invalid());
            }
        }
        let (bootstrap, final_policy) = crate::jail_policy_digests(self.custom_vsock)?;
        if self.plan.bootstrap_policy_digest != bootstrap
            || self.plan.runtime_policy_digest != final_policy
        {
            return Err(io::Error::other(
                "jail policy differs from the compiled bundle policy",
            ));
        }
        Ok(())
    }

    pub fn encode(&self) -> io::Result<Vec<u8>> {
        self.validate()?;
        let mut bytes = vec![0; MAX_PLAN_BYTES];
        let mut remaining = &mut bytes[..];
        {
            let mut out = Encoder::from(&mut remaining);
            let mut emit = || -> io::Result<()> {
                out.push(Header::Array(Some(8))).map_err(|_| invalid())?;
                out.push(Header::Positive(1)).map_err(|_| invalid())?;
                out.bytes(&self.plan.encode().map_err(|_| invalid())?, None)
                    .map_err(|_| invalid())?;
                out.push(Header::Array(Some(self.descriptors.len())))
                    .map_err(|_| invalid())?;
                for (slot, fd) in &self.descriptors {
                    out.push(Header::Array(Some(2))).map_err(|_| invalid())?;
                    out.push(Header::Positive(u64::from(*slot)))
                        .map_err(|_| invalid())?;
                    out.push(Header::Positive(*fd as u64))
                        .map_err(|_| invalid())?;
                }
                out.push(Header::Array(Some(self.sources.len())))
                    .map_err(|_| invalid())?;
                for source in &self.sources {
                    out.push(Header::Array(Some(2))).map_err(|_| invalid())?;
                    out.push(Header::Positive(u64::from(source.slot)))
                        .map_err(|_| invalid())?;
                    out.text(source.path.to_str().ok_or_else(invalid)?, None)
                        .map_err(|_| invalid())?;
                }
                out.text(self.staging_path.to_str().ok_or_else(invalid)?, None)
                    .map_err(|_| invalid())?;
                out.push(Header::Array(Some(4))).map_err(|_| invalid())?;
                for limit in [
                    self.root_limits.root_bytes,
                    self.root_limits.temporary_bytes,
                    self.root_limits.run_bytes,
                    u64::from(self.root_limits.inodes),
                ] {
                    out.push(Header::Positive(limit)).map_err(|_| invalid())?;
                }
                out.push(Header::Array(Some(self.arguments.len())))
                    .map_err(|_| invalid())?;
                for argument in &self.arguments {
                    out.text(argument, None).map_err(|_| invalid())?;
                }
                out.push(Header::Simple(if self.custom_vsock { 21 } else { 20 }))
                    .map_err(|_| invalid())?;
                Ok(())
            };
            emit()?;
        }
        let length = MAX_PLAN_BYTES - remaining.len();
        bytes.truncate(length);
        Ok(bytes)
    }

    pub fn decode(bytes: &[u8]) -> io::Result<Self> {
        if bytes.is_empty() || bytes.len() > MAX_PLAN_BYTES {
            return Err(invalid());
        }
        let mut input = Reader { bytes, offset: 0 };
        input.tuple(8)?;
        if input.uint()? != 1 {
            return Err(invalid());
        }
        let plan = JailPlan::decode(input.blob(MAX_PLAN_BYTES)?).map_err(|_| invalid())?;
        let count = input.array(MAX_DESCRIPTORS)?;
        let mut descriptors = Vec::with_capacity(count);
        for _ in 0..count {
            input.tuple(2)?;
            descriptors.push((
                input.uint()?.try_into().map_err(|_| invalid())?,
                input.uint()?.try_into().map_err(|_| invalid())?,
            ));
        }
        let count = input.array(MAX_MOUNTS)?;
        let mut sources = Vec::with_capacity(count);
        for _ in 0..count {
            input.tuple(2)?;
            sources.push(JailMountSource {
                slot: input.uint()?.try_into().map_err(|_| invalid())?,
                path: input.text()?.into(),
            });
        }
        let staging_path = input.text()?.into();
        input.tuple(4)?;
        let root_limits = PrivateRootLimits {
            root_bytes: input.uint()?,
            temporary_bytes: input.uint()?,
            run_bytes: input.uint()?,
            inodes: input.uint()?.try_into().map_err(|_| invalid())?,
        };
        let count = input.array(MAX_ARGUMENTS)?;
        let mut arguments = Vec::with_capacity(count);
        for _ in 0..count {
            arguments.push(input.text()?.to_owned());
        }
        let custom_vsock = match input.header()? {
            Header::Simple(20) => false,
            Header::Simple(21) => true,
            _ => return Err(invalid()),
        };
        if input.offset != bytes.len() {
            return Err(invalid());
        }
        let value = Self {
            plan,
            descriptors,
            sources,
            staging_path,
            root_limits,
            arguments,
            custom_vsock,
        };
        value.validate()?;
        Ok(value)
    }
}

impl<'a> Reader<'a> {
    fn header(&mut self) -> io::Result<Header> {
        let mut decoder = Decoder::from(&self.bytes[self.offset..]);
        let value = decoder.pull().map_err(|_| invalid())?;
        let length = decoder.offset();
        // Canonical headers rule out alternate numeric/length representations.
        let mut canonical = [0; 9];
        let mut remaining = &mut canonical[..];
        Encoder::from(&mut remaining)
            .push(value)
            .map_err(|_| invalid())?;
        let used = 9 - remaining.len();
        if self.take(length)? != &canonical[..used] {
            return Err(invalid());
        }
        Ok(value)
    }
    fn take(&mut self, length: usize) -> io::Result<&'a [u8]> {
        let end = self.offset.checked_add(length).ok_or_else(invalid)?;
        let bytes = self.bytes.get(self.offset..end).ok_or_else(invalid)?;
        self.offset = end;
        Ok(bytes)
    }
    pub(crate) fn uint(&mut self) -> io::Result<u64> {
        match self.header()? {
            Header::Positive(value) => Ok(value),
            _ => Err(invalid()),
        }
    }
    fn array(&mut self, limit: usize) -> io::Result<usize> {
        match self.header()? {
            Header::Array(Some(length))
                if length <= limit && length <= self.bytes.len() - self.offset =>
            {
                Ok(length)
            }
            _ => Err(invalid()),
        }
    }
    pub(crate) fn tuple(&mut self, count: usize) -> io::Result<()> {
        if self.array(count)? == count {
            Ok(())
        } else {
            Err(invalid())
        }
    }
    pub(crate) fn blob(&mut self, limit: usize) -> io::Result<&'a [u8]> {
        match self.header()? {
            Header::Bytes(Some(length)) if length <= limit => self.take(length),
            _ => Err(invalid()),
        }
    }
    pub(crate) fn text(&mut self) -> io::Result<&'a str> {
        match self.header()? {
            Header::Text(Some(length)) if length <= MAX_STRING => {
                std::str::from_utf8(self.take(length)?).map_err(|_| invalid())
            }
            _ => Err(invalid()),
        }
    }
}

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

fn clean_path(path: &std::path::Path) -> bool {
    path.to_str().is_some_and(|path| {
        path.len() <= MAX_STRING
            && path.starts_with('/')
            && !path.contains('\0')
            && path[1..]
                .split('/')
                .all(|part| !part.is_empty() && part != "." && part != "..")
    })
}

fn invalid() -> io::Error {
    io::Error::other("invalid sealed jail bootstrap handoff")
}

//--------------------------------------------------------------------------------------------------
// Tests
//--------------------------------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture() -> Stage1Spec {
        let mut plan = crate::plan_tests::fixture();
        plan.architecture = if cfg!(target_arch = "x86_64") {
            crate::RuntimeArchitecture::X86_64
        } else {
            crate::RuntimeArchitecture::Aarch64
        };
        (plan.bootstrap_policy_digest, plan.runtime_policy_digest) =
            crate::jail_policy_digests(false).unwrap();
        Stage1Spec {
            descriptors: plan
                .descriptors
                .iter()
                .map(|d| (d.grant.slot, 100 + i32::from(d.grant.slot)))
                .collect(),
            sources: plan
                .mounts
                .iter()
                .map(|m| JailMountSource {
                    slot: m.slot,
                    path: format!("/source/{}", m.slot).into(),
                })
                .collect(),
            plan,
            staging_path: "/private/staging".into(),
            root_limits: PrivateRootLimits {
                root_bytes: 1048576,
                temporary_bytes: 1048576,
                run_bytes: 1048576,
                inodes: 1024,
            },
            arguments: vec![
                "machine".into(),
                "--prepared-host".into(),
                "--jailed-host".into(),
            ],
            custom_vsock: false,
        }
    }

    #[test]
    fn handoff_roundtrip_is_bounded_canonical_and_exact() {
        let encoded = fixture().encode().unwrap();
        assert_eq!(
            Stage1Spec::decode(&encoded).unwrap().encode().unwrap(),
            encoded
        );
        for end in 0..encoded.len() {
            assert!(Stage1Spec::decode(&encoded[..end]).is_err());
        }
        let mut extra = encoded.clone();
        extra.push(0);
        assert!(Stage1Spec::decode(&extra).is_err());
        // Canonical eight-item array must not accept a longer spelling of the same length.
        let mut alternate = vec![0x98, 8];
        alternate.extend_from_slice(&encoded[1..]);
        assert!(Stage1Spec::decode(&alternate).is_err());
        assert!(Stage1Spec::decode(&vec![0; MAX_PLAN_BYTES + 1]).is_err());
    }

    #[test]
    fn invalid_entry_paths_policies_and_fd_aliases_reject_before_spawn() {
        let mut value = fixture();
        value.arguments[0] = "supervisor".into();
        assert!(value.encode().is_err());
        let mut value = fixture();
        value.arguments.pop();
        assert!(value.encode().is_err());
        let mut value = fixture();
        value.arguments.push("--prepared-host".into());
        assert!(value.encode().is_err());
        let mut value = fixture();
        value.descriptors[1].1 = value.descriptors[0].1;
        assert!(value.encode().is_err());
        let mut value = fixture();
        value.descriptors[0].1 = SPEC_FD;
        assert!(value.encode().is_err());
        let mut value = fixture();
        value.sources[0].path = "/source/../replacement".into();
        assert!(value.encode().is_err());
        let mut value = fixture();
        value.sources[1].slot = value.sources[0].slot;
        assert!(value.encode().is_err());
        let mut value = fixture();
        value.plan.runtime_policy_digest[0] ^= 1;
        assert!(value.encode().is_err());
    }
}
