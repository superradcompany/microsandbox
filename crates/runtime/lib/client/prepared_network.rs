//! Immutable, bounded network-environment handoff for private Linux prepared launches.

use std::fs::File;
use std::io::{self, Cursor, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::FileExt;

use microsandbox_network::host_resources::{
    HostHeldInterceptCa, JailedInterceptCa, PreparedNetworkResources,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::checkpoint::tls_identity::ManagedIdentity;

use super::memory_handoff;

//--------------------------------------------------------------------------------------------------
// Constants
//--------------------------------------------------------------------------------------------------

/// Large enough for system and configured roots, but never an unbounded secret transport.
pub const MAX_NETWORK_BYTES: u64 = 4 * 1024 * 1024;

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

/// Only this non-secret identity enters the private launch recipe.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PreparedNetworkDescriptor {
    /// Exact runtime boot authorized to consume these transient inputs.
    pub boot: [u8; 16],
    /// Bounded typed CBOR payload length.
    pub length: u64,
    /// Digest of the immutable payload.
    pub sha256: [u8; 32],
}

/// Host owner of the sealed capability; no plaintext persistence occurs here.
pub struct PreparedNetwork {
    descriptor: PreparedNetworkDescriptor,
    file: File,
}

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

impl PreparedNetwork {
    /// Serialize with byte strings and seal before the descriptor can be inherited.
    pub fn create(boot: [u8; 16], resources: &PreparedNetworkResources) -> io::Result<Self> {
        Self::seal(boot, resources)
    }

    /// Only the first result may cross into the jailed VMM. Split before encoding, not
    /// after creating the memfd: sealing prevents writes, not reads by its recipient.
    pub fn create_jailed(
        boot: [u8; 16],
        capture: PreparedNetworkResources,
    ) -> io::Result<(Self, Option<HostHeldInterceptCa>)> {
        let (public, signer) = capture.split_for_jail(boot)?;
        Ok((Self::seal(boot, &public)?, signer))
    }

    /// Seal a verified per-sandbox managed CA into a read-only memfd for that sandbox's own
    /// `linux-jail-v1` runtime. Taking [`ManagedIdentity`] guarantees the CA was verified via
    /// `tls_identity::load_managed_for_sandbox` for this exact sandbox.
    pub fn create_jailed_with_managed_ca(
        boot: [u8; 16],
        mut resources: PreparedNetworkResources,
        managed_ca: ManagedIdentity,
    ) -> io::Result<Self> {
        if resources.intercept_ca.is_some() {
            return Err(invalid());
        }
        resources.intercept_ca = Some(managed_ca.into_prepared_intercept_ca());
        Self::seal(boot, &resources)
    }

    fn seal(boot: [u8; 16], resources: &impl Serialize) -> io::Result<Self> {
        if boot == [0; 16] {
            return Err(invalid());
        }
        let mut bytes = zeroize::Zeroizing::new(Vec::new());
        ciborium::into_writer(resources, LimitedWriter(&mut bytes)).map_err(|_| invalid())?;
        let mut writable = memory_handoff::create()?;
        writable.write_all(&bytes)?;
        let descriptor = PreparedNetworkDescriptor {
            boot,
            length: bytes.len() as u64,
            sha256: Sha256::digest(bytes.as_slice()).into(),
        };
        let file = memory_handoff::seal(&writable)?;
        // The memfd remains immutable even if a writer was accidentally retained; only the
        // explicit read-only handle is passed into the child.
        Ok(Self { descriptor, file })
    }

    /// Descriptor metadata contains no credentials and may be included in private launch JSON.
    pub fn descriptor(&self) -> &PreparedNetworkDescriptor {
        &self.descriptor
    }

    /// Read-only fully sealed input for the single inherited slot.
    pub fn file(&self) -> &File {
        &self.file
    }

    /// Consume only this boot's exact immutable bytes. Every failure is terminal, not a request
    /// to use the runtime environment or configured host paths instead.
    pub fn adopt(
        descriptor: PreparedNetworkDescriptor,
        boot: [u8; 16],
        file: File,
    ) -> io::Result<PreparedNetworkResources> {
        Self::read_sealed(descriptor, boot, file)
    }

    /// Never decode the unconfined schema, including on malformed data or identity mismatch.
    pub fn adopt_jailed(
        descriptor: PreparedNetworkDescriptor,
        boot: [u8; 16],
        file: File,
        expected_ca: Option<[u8; 32]>,
    ) -> io::Result<PreparedNetworkResources<JailedInterceptCa>> {
        let public: PreparedNetworkResources<JailedInterceptCa> =
            Self::read_sealed(descriptor, boot, file)?;
        match (&public.intercept_ca, expected_ca) {
            (Some(ca), Some(digest)) => ca.verify(boot, digest)?,
            (None, None) => (),
            _ => return Err(invalid()),
        }
        Ok(public)
    }

    /// Decode a jailed network capability that carries no interception CA material and project it
    /// into the runtime network resource type without ever decoding the key-bearing schema.
    pub fn adopt_jailed_without_ca(
        descriptor: PreparedNetworkDescriptor,
        boot: [u8; 16],
        file: File,
    ) -> io::Result<PreparedNetworkResources> {
        let public = Self::adopt_jailed(descriptor, boot, file, None)?;
        Ok(PreparedNetworkResources {
            routes: public.routes,
            nameservers: public.nameservers,
            native_roots: public.native_roots,
            extra_roots: public.extra_roots,
            intercept_ca: None,
        })
    }

    fn read_sealed<T: serde::de::DeserializeOwned>(
        descriptor: PreparedNetworkDescriptor,
        boot: [u8; 16],
        file: File,
    ) -> io::Result<T> {
        let flags = unsafe { libc::fcntl(file.as_raw_fd(), libc::F_GETFL) };
        let seals = unsafe { libc::fcntl(file.as_raw_fd(), libc::F_GET_SEALS) };
        let metadata = file.metadata()?;
        if boot == [0; 16]
            || descriptor.boot != boot
            || descriptor.length == 0
            || descriptor.length > MAX_NETWORK_BYTES
            || !metadata.is_file()
            || metadata.len() != descriptor.length
            || flags < 0
            || flags & libc::O_ACCMODE != libc::O_RDONLY
            || seals < 0
            || seals & memory_handoff::MEMORY_SEALS != memory_handoff::MEMORY_SEALS
        {
            return Err(invalid());
        }
        let mut bytes = zeroize::Zeroizing::new(vec![0; descriptor.length as usize]);
        file.read_exact_at(&mut bytes, 0)?;
        if <[u8; 32]>::from(Sha256::digest(bytes.as_slice())) != descriptor.sha256 {
            return Err(invalid());
        }
        let mut cursor = Cursor::new(bytes.as_slice());
        let resources = ciborium::from_reader(&mut cursor).map_err(|_| invalid())?;
        if cursor.position() != descriptor.length {
            return Err(invalid());
        }
        Ok(resources)
    }
}

struct LimitedWriter<'a>(&'a mut Vec<u8>);

impl Write for LimitedWriter<'_> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if self.0.len().saturating_add(bytes.len()) > MAX_NETWORK_BYTES as usize {
            return Err(invalid());
        }
        self.0.extend_from_slice(bytes);
        Ok(bytes.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

fn invalid() -> io::Error {
    io::Error::other("invalid prepared network capability")
}

//--------------------------------------------------------------------------------------------------
// Tests
//--------------------------------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use microsandbox_network::host_resources::CertificateBytes;
    use std::collections::BTreeMap;
    use std::io::Read;

    fn resources() -> PreparedNetworkResources {
        PreparedNetworkResources {
            routes: Default::default(),
            nameservers: vec!["1.1.1.1:53".parse().unwrap()],
            native_roots: vec![CertificateBytes(vec![1, 2, 3])],
            extra_roots: BTreeMap::new(),
            intercept_ca: None,
        }
    }

    #[test]
    fn sealed_network_roundtrip_is_boot_and_digest_bound() {
        let input = PreparedNetwork::create([1; 16], &resources()).unwrap();
        let adopted = PreparedNetwork::adopt(
            input.descriptor.clone(),
            [1; 16],
            input.file.try_clone().unwrap(),
        )
        .unwrap();
        assert_eq!(adopted.native_roots[0].0, [1, 2, 3]);
        assert!(
            PreparedNetwork::adopt(
                input.descriptor.clone(),
                [2; 16],
                input.file.try_clone().unwrap()
            )
            .is_err()
        );
        let mut descriptor = input.descriptor.clone();
        descriptor.sha256[0] ^= 1;
        assert!(
            PreparedNetwork::adopt(descriptor, [1; 16], input.file.try_clone().unwrap()).is_err()
        );
        assert!(input.file.write_all_at(b"bad", 0).is_err());
    }

    #[test]
    fn jailed_sealed_capability_never_contains_the_host_signing_key() {
        use microsandbox_network::{
            host_resources::PreparedInterceptCa, identity::generate_dedicated_ca,
        };
        let (cert, key) = generate_dedicated_ca().unwrap();
        let mut capture = resources();
        capture.intercept_ca = Some(PreparedInterceptCa {
            certificate: cert.into_bytes(),
            key: key.as_bytes().to_vec(),
        });
        let boot = [7; 16];
        let old = PreparedNetwork::create(boot, &capture).unwrap();
        let (new, signer) = PreparedNetwork::create_jailed(boot, capture).unwrap();
        let digest = signer.unwrap().fingerprint();
        let adopt = |input: &PreparedNetwork, expected| {
            PreparedNetwork::adopt_jailed(
                input.descriptor.clone(),
                boot,
                input.file.try_clone().unwrap(),
                expected,
            )
        };
        assert!(adopt(&new, Some(digest)).is_ok());
        assert!(adopt(&new, Some([3; 32])).is_err());
        assert!(adopt(&new, None).is_err());
        assert!(adopt(&old, Some(digest)).is_err());
        let mut bytes = vec![0; new.descriptor.length as usize];
        new.file.read_exact_at(&mut bytes, 0).unwrap();
        assert!(
            !bytes
                .windows(key.len())
                .any(|window| window == key.as_bytes())
        );
        // Key-free adoption rejects both legacy key-bearing payloads and CA-bearing jailed payloads.
        assert!(
            PreparedNetwork::adopt_jailed_without_ca(
                old.descriptor.clone(),
                boot,
                old.file.try_clone().unwrap(),
            )
            .is_err()
        );
        assert!(
            PreparedNetwork::adopt_jailed_without_ca(
                new.descriptor.clone(),
                boot,
                new.file.try_clone().unwrap(),
            )
            .is_err()
        );
        let (no_ca, no_signer) = PreparedNetwork::create_jailed(boot, resources()).unwrap();
        assert!(no_signer.is_none());
        let adopted = PreparedNetwork::adopt_jailed_without_ca(
            no_ca.descriptor.clone(),
            boot,
            no_ca.file.try_clone().unwrap(),
        )
        .unwrap();
        assert!(adopted.intercept_ca.is_none());
        assert_eq!(adopted.native_roots[0].0, [1, 2, 3]);
    }

    #[test]
    fn mutable_or_oversized_network_payload_fails_closed() {
        let input = PreparedNetwork::create([1; 16], &resources()).unwrap();
        let mut file = memory_handoff::create().unwrap();
        let mut bytes = Vec::new();
        input
            .file
            .try_clone()
            .unwrap()
            .read_to_end(&mut bytes)
            .unwrap();
        file.write_all(&bytes).unwrap();
        assert!(PreparedNetwork::adopt(input.descriptor.clone(), [1; 16], file).is_err());
        let mut resources = resources();
        resources.native_roots[0].0 = vec![0; MAX_NETWORK_BYTES as usize];
        assert!(PreparedNetwork::create([1; 16], &resources).is_err());
    }

    #[test]
    fn jailed_managed_ca_sealed_handoff_roundtrips_and_fails_closed() {
        use crate::checkpoint::tls_identity;
        use microsandbox_network::config::NetworkConfig;
        use microsandbox_network::host_resources::PreparedInterceptCa;

        let home = tempfile::tempdir().unwrap();
        let configured = tls_identity::provision(home.path(), 1).unwrap();
        let expected_cert = std::fs::read(configured.cert_path.as_ref().unwrap()).unwrap();
        let expected_key = std::fs::read(configured.key_path.as_ref().unwrap()).unwrap();

        let boot = [9; 16];
        // Refuses resources that already carry an arbitrary interception CA.
        let mut pre_populated = resources();
        pre_populated.intercept_ca = Some(PreparedInterceptCa {
            certificate: expected_cert.clone(),
            key: expected_key.clone(),
        });
        let identity = tls_identity::load_managed_for_sandbox(home.path(), 1, &configured).unwrap();
        assert!(
            PreparedNetwork::create_jailed_with_managed_ca(boot, pre_populated, identity).is_err()
        );

        let identity = tls_identity::load_managed_for_sandbox(home.path(), 1, &configured).unwrap();
        let sealed =
            PreparedNetwork::create_jailed_with_managed_ca(boot, resources(), identity).unwrap();
        // Read-only sealed memfd rejects writes.
        assert!(sealed.file.write_all_at(b"bad", 0).is_err());

        // Jailed adoption with TLS enabled succeeds for the exact boot and digest and validates.
        let adopted = PreparedNetwork::adopt(
            sealed.descriptor.clone(),
            boot,
            sealed.file.try_clone().unwrap(),
        )
        .unwrap();
        let mut tls_config = NetworkConfig::default();
        tls_config.tls.enabled = true;
        adopted.validate_for(&tls_config).unwrap();
        let adopted_ca = adopted.intercept_ca.as_ref().unwrap();
        assert_eq!(adopted_ca.certificate, expected_cert);
        assert_eq!(adopted_ca.key, expected_key);

        // Wrong boot or tampered digest fails closed.
        assert!(
            PreparedNetwork::adopt(
                sealed.descriptor.clone(),
                [8; 16],
                sealed.file.try_clone().unwrap(),
            )
            .is_err()
        );
        let mut bad_digest = sealed.descriptor.clone();
        bad_digest.sha256[0] ^= 0xff;
        assert!(
            PreparedNetwork::adopt(bad_digest, boot, sealed.file.try_clone().unwrap()).is_err()
        );

        // Key-free jailed adoption refuses a managed-CA sealed memfd, and validate_for rejects a
        // CA-less payload when TLS interception is enabled.
        assert!(
            PreparedNetwork::adopt_jailed_without_ca(
                sealed.descriptor.clone(),
                boot,
                sealed.file.try_clone().unwrap(),
            )
            .is_err()
        );
        let (no_ca, _) = PreparedNetwork::create_jailed(boot, resources()).unwrap();
        let adopted_no_ca = PreparedNetwork::adopt_jailed_without_ca(
            no_ca.descriptor.clone(),
            boot,
            no_ca.file.try_clone().unwrap(),
        )
        .unwrap();
        assert!(adopted_no_ca.validate_for(&tls_config).is_err());
    }
}
