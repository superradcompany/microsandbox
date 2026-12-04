//! Bounded read-only identity of the exact frozen helper selected for a runtime bundle.

use std::io;

use ciborium_ll::{Encoder, Header};

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

/// Private packaging identity, independent of released control/agent wire protocols.
#[derive(Debug, PartialEq, Eq)]
pub struct JailerBundleIdentity {
    /// Workspace release version of this helper.
    pub version: String,
    /// Native ELF architecture (62=x86-64, 183=AArch64).
    pub architecture: u16,
    /// Plain and scoped VMM policy pairs, followed by the separate broker policy pair.
    pub policies: [[u8; 32]; 6],
}

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

impl JailerBundleIdentity {
    /// Identity compiled into this trusted helper/library build.
    pub fn current() -> io::Result<Self> {
        let (bootstrap, final_policy) = crate::jail_policy_digests(false)?;
        let (scoped_bootstrap, scoped_final) = crate::jail_policy_digests(true)?;
        let (broker_bootstrap, broker_final) = crate::broker_policy_digests()?;
        Ok(Self {
            version: env!("CARGO_PKG_VERSION").into(),
            architecture: if cfg!(target_arch = "x86_64") {
                62
            } else {
                183
            },
            policies: [
                bootstrap,
                final_policy,
                scoped_bootstrap,
                scoped_final,
                broker_bootstrap,
                broker_final,
            ],
        })
    }

    /// Encode one deterministic tuple; no environment or host paths are reported.
    pub fn encode(&self) -> io::Result<Vec<u8>> {
        if self.version.is_empty() || self.version.len() > 128 || self.version.contains('\0') {
            return Err(io::Error::other("invalid jailer package version"));
        }
        let mut bytes = [0; 512];
        let mut remaining = &mut bytes[..];
        {
            let mut encoder = Encoder::from(&mut remaining);
            encoder
                .push(Header::Array(Some(9)))
                .map_err(|_| io::Error::other("invalid jailer bundle identity"))?;
            encoder
                // Generation 3 includes the executable broker role on both sides. Earlier
                // private binaries reported its policy digests without implementing the role.
                .push(Header::Positive(3))
                .map_err(|_| io::Error::other("invalid jailer bundle identity"))?;
            encoder
                .text(&self.version, None)
                .map_err(|_| io::Error::other("invalid jailer bundle identity"))?;
            encoder
                .push(Header::Positive(u64::from(self.architecture)))
                .map_err(|_| io::Error::other("invalid jailer bundle identity"))?;
            for policy in &self.policies {
                encoder
                    .bytes(policy, None)
                    .map_err(|_| io::Error::other("invalid jailer bundle identity"))?;
            }
        }
        let length = 512 - remaining.len();
        Ok(bytes[..length].to_vec())
    }

    /// Decode only a bounded canonical private identity, never infer defaults from old output.
    pub fn decode(bytes: &[u8]) -> io::Result<Self> {
        if bytes.is_empty() || bytes.len() > 512 {
            return Err(io::Error::other("invalid jailer identity size"));
        }
        let mut reader = crate::launch_spec::Reader { bytes, offset: 0 };
        reader.tuple(9)?;
        if reader.uint()? != 3 {
            return Err(io::Error::other("unsupported jailer identity"));
        }
        let version = reader.text()?.to_owned();
        let architecture = reader
            .uint()?
            .try_into()
            .map_err(|_| io::Error::other("invalid jailer bundle identity"))?;
        let mut policies = [[0; 32]; 6];
        for policy in &mut policies {
            *policy = reader
                .blob(32)?
                .try_into()
                .map_err(|_| io::Error::other("invalid jailer bundle identity"))?;
        }
        let identity = Self {
            version,
            architecture,
            policies,
        };
        if reader.offset != bytes.len() || identity.encode()? != bytes {
            return Err(io::Error::other("noncanonical jailer identity"));
        }
        Ok(identity)
    }
}

//--------------------------------------------------------------------------------------------------
// Tests
//--------------------------------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bounded_identity_roundtrip_and_truncation() {
        let identity = JailerBundleIdentity::current().unwrap();
        let bytes = identity.encode().unwrap();
        assert_eq!(JailerBundleIdentity::decode(&bytes).unwrap(), identity);
        for length in 0..bytes.len() {
            assert!(JailerBundleIdentity::decode(&bytes[..length]).is_err());
        }
        let mut extra = bytes;
        extra.push(0);
        assert!(JailerBundleIdentity::decode(&extra).is_err());
    }
}
