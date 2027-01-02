//! Signing material owned by the host, outside the guest runtime mount.
use std::fs::OpenOptions;
use std::io::{ErrorKind, Read, Write};
use std::path::Path;

use microsandbox_image::checkpoint::ResourceDescriptor;
use microsandbox_network::host_resources::PreparedInterceptCa;
use microsandbox_types::InterceptCaConfig;
use zeroize::Zeroizing;

use super::migration::{io, namespace};
use super::tls_storage::{STORE, identity_path, key_home};

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

/// Verified per-sandbox managed interception CA loaded from host-private storage.
///
/// Fields remain private so callers outside this module can only construct an instance through
/// [`load_managed_for_sandbox`], which enforces canonical per-sandbox storage ownership,
/// owner-only regular-file permissions, single link count, and keypair validity.
pub struct ManagedIdentity {
    pub(super) certificate: Vec<u8>,
    pub(super) private_key: Zeroizing<Vec<u8>>,
}

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

impl ManagedIdentity {
    /// Convert this verified managed CA into prepared network interception bytes.
    pub fn into_prepared_intercept_ca(self) -> PreparedInterceptCa {
        PreparedInterceptCa {
            certificate: self.certificate,
            key: self.private_key.to_vec(),
        }
    }

    /// Public PEM certificate chain for this verified managed CA.
    #[cfg(test)]
    pub(crate) fn certificate(&self) -> &[u8] {
        &self.certificate
    }

    /// Secret PEM private key bytes for this verified managed CA.
    #[cfg(test)]
    pub(crate) fn private_key(&self) -> &[u8] {
        &self.private_key
    }
}

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

pub(super) fn install_for_sandbox(
    home: &Path,
    id: i32,
    certificate: &[u8],
    private_key: &[u8],
) -> Result<InterceptCaConfig, String> {
    let entry = Path::new(STORE).join(id.to_string());
    let storage = key_home(home, &entry, true)?.ok_or("cannot allocate private TLS storage")?;
    let canonical = &storage.path;
    let store = canonical.join(STORE);
    // Two first-time creators can race to publish the empty store. Accept
    // the winner only after validating its owner-only permissions.
    if let Err(error) = io::private_directory(&store) {
        if !store.is_dir() {
            return Err(error);
        }
        microsandbox_utils::private_file::verify(&io::directory(&store)?).map_err(|_| error)?;
    }
    let _store = namespace::acquire_parents(vec![store], true, true)?;
    install(&identity_path(canonical, id), certificate, private_key)
}

/// Called only while the SDK owns a fresh sandbox creation reservation. An
/// existing identity is never replaced, including after an interrupted start.
pub fn provision(home: &Path, id: i32) -> Result<InterceptCaConfig, String> {
    let (public, private) = microsandbox_network::identity::generate_dedicated_ca()
        .map_err(|e| format!("generate sandbox interception CA: {e}"))?;
    install_for_sandbox(home, id, public.as_bytes(), private.as_bytes())
}

/// Read-only counterpart to [`ensure_managed_for_sandbox`] for dry-run planning: if
/// `<home>/sandbox-tls/<id>` already exists, verifies its ownership, permissions, and keypair;
/// returns `Ok(None)` when absent without creating any directories or files.
pub fn verify_existing_managed_for_sandbox(
    home: &Path,
    id: i32,
) -> Result<Option<InterceptCaConfig>, String> {
    if id <= 0 {
        return Err("invalid sandbox ID for managed TLS identity".into());
    }
    let canonical = std::fs::canonicalize(home).map_err(|e| format!("resolve TLS storage: {e}"))?;
    let expected_dir = identity_path(&canonical, id);
    match expected_dir.symlink_metadata() {
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(None),
        Err(error) => Err(format!("inspect sandbox TLS identity: {error}")),
        Ok(_) => {
            let configured = InterceptCaConfig {
                cert_path: Some(expected_dir.join("ca.crt")),
                key_path: Some(expected_dir.join("ca.key")),
            };
            verify_managed_for_sandbox(home, id, &configured)?;
            Ok(Some(configured))
        }
    }
}

/// Ensure a sandbox has a managed per-sandbox CA without overwriting an existing one.
///
/// If `<home>/sandbox-tls/<id>` does not exist, provisions a fresh dedicated CA; if it already
/// exists, verifies its ownership, permissions, and keypair before returning its paths.
pub fn ensure_managed_for_sandbox(home: &Path, id: i32) -> Result<InterceptCaConfig, String> {
    match verify_existing_managed_for_sandbox(home, id)? {
        Some(configured) => Ok(configured),
        None => provision(home, id),
    }
}

/// Verify that `configured` points strictly to `sandbox_id`'s managed per-sandbox CA under
/// `<home>/sandbox-tls/<sandbox_id>/ca.{crt,key}` and load its verified PEM bytes.
///
/// Rejects omitted CA paths (which would fall back to the shared `$MSB_HOME/tls` CA), custom
/// user-supplied CA paths, another sandbox's CA, symlinks, bad permissions, and invalid keypairs.
pub fn load_managed_for_sandbox(
    home: &Path,
    sandbox_id: i32,
    configured: &InterceptCaConfig,
) -> Result<ManagedIdentity, String> {
    if sandbox_id <= 0 {
        return Err(
            "linux-jail-v1 TLS interception requires a valid catalog sandbox identity".into(),
        );
    }
    let (Some(cert_path), Some(key_path)) = (
        configured.cert_path.as_deref(),
        configured.key_path.as_deref(),
    ) else {
        return Err(
            "linux-jail-v1 TLS interception requires a managed per-sandbox CA; custom or shared host CAs are not supported"
                .into(),
        );
    };

    let canonical = std::fs::canonicalize(home).map_err(|e| format!("resolve TLS storage: {e}"))?;
    let expected_dir = identity_path(&canonical, sandbox_id);
    let expected_cert = expected_dir.join("ca.crt");
    let expected_key = expected_dir.join("ca.key");
    if cert_path != expected_cert || key_path != expected_key {
        return Err(
            "linux-jail-v1 TLS interception only permits this sandbox's managed per-sandbox CA; custom, shared host, or another sandbox's CAs are not supported"
                .into(),
        );
    }
    let _store = namespace::acquire_parents(vec![canonical.join(STORE)], true, true)?;
    let identity = read_managed(&expected_dir, true)?;
    microsandbox_network::identity::verify_dedicated_ca(
        &identity.certificate,
        &identity.private_key,
    )?;
    Ok(identity)
}

/// Verify that `configured` is a valid managed per-sandbox CA owned strictly by `sandbox_id`.
pub fn verify_managed_for_sandbox(
    home: &Path,
    sandbox_id: i32,
    configured: &InterceptCaConfig,
) -> Result<(), String> {
    load_managed_for_sandbox(home, sandbox_id, configured).map(|_| ())
}

/// An authorized local fork may receive its own copy of a managed CA. Custom
/// or machine-wide paths never confer authority to copy an arbitrary host file.
pub fn inherit_for_child(
    home: &Path,
    source: i32,
    child: i32,
    configured: &InterceptCaConfig,
    resources: &[ResourceDescriptor],
) -> Result<Option<InterceptCaConfig>, String> {
    let Some(identity) = captured_identity(home, source, configured, resources)? else {
        return Ok(None);
    };
    install_for_sandbox(home, child, &identity.certificate, &identity.private_key).map(Some)
}

pub(super) fn captured_identity(
    home: &Path,
    source: i32,
    configured: &InterceptCaConfig,
    resources: &[ResourceDescriptor],
) -> Result<Option<ManagedIdentity>, String> {
    let Some(cert_path) = configured.cert_path.as_deref() else {
        return Ok(None);
    };
    let Some(key_path) = configured.key_path.as_deref() else {
        return Ok(None);
    };
    let entry = Path::new(STORE).join(source.to_string());
    if !key_path.ends_with(entry.join("ca.key")) || !cert_path.ends_with(entry.join("ca.crt")) {
        return Ok(None);
    }
    let canonical = std::fs::canonicalize(home).map_err(|e| format!("resolve TLS storage: {e}"))?;
    let source_path = identity_path(&canonical, source);
    let store = home.join(STORE);
    #[cfg(windows)]
    let (source_path, store) = if key_path != source_path.join("ca.key") {
        use super::tls_storage::PROFILE_STORE;

        let Some(profile) = dirs::data_local_dir() else {
            return Ok(None);
        };
        let profile =
            std::fs::canonicalize(profile).map_err(|e| format!("resolve TLS profile: {e}"))?;
        if !key_path.starts_with(profile.join(PROFILE_STORE)) {
            return Ok(None);
        }
        let expected = profile
            .join(PROFILE_STORE)
            .join(namespace::windows_catalog_scope(
                &home.join(microsandbox_utils::DB_SUBDIR),
            )?);
        (identity_path(&expected, source), expected.join(STORE))
    } else {
        (source_path, store)
    };
    if key_path != source_path.join("ca.key") || cert_path != source_path.join("ca.crt") {
        return Ok(None);
    }
    let _source = namespace::acquire_parents(vec![store], true, true)?;
    let identity = read_managed(&source_path, false)?;

    let fingerprint = microsandbox_network::identity::verify_dedicated_ca(
        &identity.certificate,
        &identity.private_key,
    )?;
    // Older runtimes may reopen the configured key but supply no evidence
    // of the signer they actually used. Never export a key based only on a path.
    let Some(expected) = super::network::intercept_ca_requirement(resources)? else {
        return Ok(None);
    };
    super::network::validate_intercept_ca(Some(&expected), Some(&fingerprint))?;
    Ok(Some(identity))
}

fn read_managed(storage: &Path, require_unique_links: bool) -> Result<ManagedIdentity, String> {
    let directory = io::directory(storage)?;
    microsandbox_utils::private_file::verify(&directory)
        .map_err(|e| format!("validate private TLS directory: {e}"))?;
    fn read(
        directory: &std::fs::File,
        name: &str,
        require_unique_links: bool,
    ) -> Result<Zeroizing<Vec<u8>>, String> {
        const LIMIT: u64 = 64 * 1024;
        let file = io::open(directory, Path::new(name))?;
        #[cfg(unix)]
        if require_unique_links {
            use std::os::unix::fs::MetadataExt;
            let metadata = file
                .metadata()
                .map_err(|e| format!("inspect private TLS file: {e}"))?;
            if metadata.nlink() != 1 {
                return Err("managed interception CA file must not be hard-linked".into());
            }
        }
        #[cfg(not(unix))]
        let _ = require_unique_links;
        microsandbox_utils::private_file::verify(&file)
            .map_err(|e| format!("verify private TLS file: {e}"))?;
        let mut data = Zeroizing::new(Vec::new());
        file.take(LIMIT + 1)
            .read_to_end(&mut data)
            .map_err(|e| format!("read private TLS file: {e}"))?;
        if data.len() as u64 > LIMIT {
            return Err("managed interception CA file exceeds 64 KiB".into());
        }
        Ok(data)
    }
    Ok(ManagedIdentity {
        certificate: read(&directory, "ca.crt", require_unique_links)?.to_vec(),
        private_key: read(&directory, "ca.key", require_unique_links)?,
    })
}

fn install(destination: &Path, public: &[u8], private: &[u8]) -> Result<InterceptCaConfig, String> {
    let sandbox = destination.parent().ok_or("missing TLS store")?;
    let parent = io::directory(sandbox)?;
    microsandbox_db::private_storage::verify_directory_authority(&parent, true)
        .map_err(|e| format!("validate sandbox TLS storage: {e}"))?;
    match destination.symlink_metadata() {
        Err(e) if e.kind() == ErrorKind::NotFound => {}
        Err(e) => return Err(format!("inspect sandbox TLS identity: {e}")),
        Ok(_) => return Err("sandbox TLS identity already exists".into()),
    }
    let staging = tempfile::Builder::new()
        .prefix(".tls-")
        .tempdir_in(sandbox)
        .map_err(|e| format!("create sandbox TLS staging: {e}"))?;
    io::harden_created(staging.path(), true)?;
    for (name, contents) in [("ca.crt", public), ("ca.key", private)] {
        let path = staging.path().join(name);
        let mut file = OpenOptions::new()
            .create_new(true)
            .write(true)
            .open(&path)
            .map_err(|e| format!("create sandbox TLS {name}: {e}"))?;
        // Apply the owner-only descriptor while the new file is still empty.
        io::harden_created(&path, false)?;
        file.write_all(contents)
            .and_then(|()| file.sync_all())
            .map_err(|e| format!("persist sandbox TLS {name}: {e}"))?;
    }
    #[cfg(unix)]
    io::directory(staging.path())?
        .sync_all()
        .map_err(|e| format!("sync sandbox TLS staging: {e}"))?;
    io::publish(staging.path(), destination)?;
    Ok(InterceptCaConfig {
        cert_path: Some(destination.join("ca.crt")),
        key_path: Some(destination.join("ca.key")),
    })
}

//--------------------------------------------------------------------------------------------------
// Tests
//--------------------------------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fork_owns_a_separate_key_file_and_ignores_custom_paths() {
        let source = tempfile::tempdir().unwrap();

        let managed = provision(source.path(), 1).unwrap();
        let cert = std::fs::read(managed.cert_path.as_ref().unwrap()).unwrap();
        let key = Zeroizing::new(std::fs::read(managed.key_path.as_ref().unwrap()).unwrap());
        let digest = microsandbox_network::identity::verify_dedicated_ca(&cert, &key).unwrap();
        let resources = [ResourceDescriptor {
            id: "net".into(),
            kind: "network".into(),
            treatment: microsandbox_image::checkpoint::ResourceTreatment::Reconnect,
            binding: std::collections::BTreeMap::from([("intercept_ca_sha256".into(), digest)]),
        }];
        assert!(
            inherit_for_child(source.path(), 3, 2, &managed, &resources)
                .unwrap()
                .is_none()
        );
        assert!(
            captured_identity(source.path(), 1, &managed, &[])
                .unwrap()
                .is_none()
        );
        let owned = inherit_for_child(source.path(), 1, 2, &managed, &resources)
            .unwrap()
            .unwrap();
        let received = std::fs::read(owned.cert_path.unwrap()).unwrap();
        assert_eq!(std::fs::read(managed.cert_path.unwrap()).unwrap(), received);
        super::super::tls_storage::remove_sandbox_identity(source.path(), 1).unwrap();
        let key = Zeroizing::new(std::fs::read(owned.key_path.unwrap()).unwrap());
        microsandbox_network::identity::verify_dedicated_ca(&received, &key).unwrap();
    }

    #[test]
    fn fresh_sandboxes_get_distinct_private_identities_and_never_overwrite() {
        let first = tempfile::tempdir().unwrap();
        let second = tempfile::tempdir().unwrap();
        let a = provision(first.path(), 1).unwrap();
        let b = provision(second.path(), 2).unwrap();
        let public = std::fs::read(a.cert_path.as_ref().unwrap()).unwrap();
        assert_ne!(public, std::fs::read(b.cert_path.unwrap()).unwrap());
        let key_path = a.key_path.unwrap();
        let key = std::fs::read(&key_path).unwrap();
        assert!(!public.windows(11).any(|s| s == b"PRIVATE KEY"));
        microsandbox_utils::private_file::verify(&std::fs::File::open(&key_path).unwrap()).unwrap();
        assert!(provision(first.path(), 1).is_err());
        assert_eq!(key, std::fs::read(key_path).unwrap());
        assert!(!first.path().join("guest-state").exists());
    }

    #[test]
    fn managed_ca_admission_for_jail_accepts_own_identity_and_rejects_all_others() {
        let home = tempfile::tempdir().unwrap();
        let canonical = std::fs::canonicalize(home.path()).unwrap();
        let ca1 = provision(home.path(), 1).unwrap();
        let ca2 = provision(home.path(), 2).unwrap();

        // Managed per-sandbox CA for sandbox 1 is admitted and cryptographically verified.
        let loaded = load_managed_for_sandbox(home.path(), 1, &ca1).unwrap();
        assert_eq!(
            loaded.certificate(),
            std::fs::read(ca1.cert_path.as_ref().unwrap()).unwrap()
        );
        assert_eq!(
            loaded.private_key(),
            std::fs::read(ca1.key_path.as_ref().unwrap()).unwrap()
        );
        verify_managed_for_sandbox(home.path(), 1, &ca1).unwrap();

        // ensure_managed_for_sandbox reuses an existing valid identity without regenerating it,
        // and provisions a distinct identity for a sandbox that does not have one yet.
        let ensured1 = ensure_managed_for_sandbox(home.path(), 1).unwrap();
        assert_eq!(ensured1.cert_path, ca1.cert_path);
        assert_eq!(ensured1.key_path, ca1.key_path);
        assert_eq!(
            std::fs::read(ensured1.cert_path.as_ref().unwrap()).unwrap(),
            loaded.certificate()
        );
        let ensured3 = ensure_managed_for_sandbox(home.path(), 3).unwrap();
        assert_ne!(ensured3.cert_path, ca1.cert_path);
        verify_managed_for_sandbox(home.path(), 3, &ensured3).unwrap();

        // Invalid sandbox ID is rejected.
        assert!(load_managed_for_sandbox(home.path(), 0, &ca1).is_err());

        // Missing CA paths (which would fall back to the shared home CA) are rejected.
        assert!(load_managed_for_sandbox(home.path(), 1, &InterceptCaConfig::default()).is_err());
        assert!(
            load_managed_for_sandbox(
                home.path(),
                1,
                &InterceptCaConfig {
                    cert_path: ca1.cert_path.clone(),
                    key_path: None,
                },
            )
            .is_err()
        );
        assert!(
            load_managed_for_sandbox(
                home.path(),
                1,
                &InterceptCaConfig {
                    cert_path: None,
                    key_path: ca1.key_path.clone(),
                },
            )
            .is_err()
        );

        // Mismatched sandbox ID (another sandbox's managed CA) is rejected.
        let err = load_managed_for_sandbox(home.path(), 1, &ca2)
            .err()
            .expect("other sandbox's CA must be rejected");
        assert!(
            err.contains("managed per-sandbox CA"),
            "unexpected error: {err}"
        );

        // Path traversal pointing into another sandbox's directory is rejected.
        let traversal = InterceptCaConfig {
            cert_path: Some(canonical.join("sandbox-tls/1/../2/ca.crt")),
            key_path: Some(canonical.join("sandbox-tls/1/../2/ca.key")),
        };
        assert!(load_managed_for_sandbox(home.path(), 1, &traversal).is_err());

        // Shared home CA ($MSB_HOME/tls/ca.{crt,key}) is rejected even when valid files exist.
        let (shared_cert, shared_key) =
            microsandbox_network::identity::generate_dedicated_ca().unwrap();
        let shared_dir = canonical.join(microsandbox_utils::TLS_SUBDIR);
        std::fs::create_dir_all(&shared_dir).unwrap();
        let shared_cert_path = shared_dir.join("ca.crt");
        let shared_key_path = shared_dir.join("ca.key");
        std::fs::write(&shared_cert_path, shared_cert.as_bytes()).unwrap();
        std::fs::write(&shared_key_path, shared_key.as_bytes()).unwrap();
        let shared = InterceptCaConfig {
            cert_path: Some(shared_cert_path),
            key_path: Some(shared_key_path),
        };
        assert!(load_managed_for_sandbox(home.path(), 1, &shared).is_err());

        // Custom user-supplied CA path outside sandbox-tls is rejected.
        let custom_dir = canonical.join("custom-ca");
        std::fs::create_dir_all(&custom_dir).unwrap();
        let custom_cert = custom_dir.join("ca.crt");
        let custom_key = custom_dir.join("ca.key");
        std::fs::write(&custom_cert, shared_cert.as_bytes()).unwrap();
        std::fs::write(&custom_key, shared_key.as_bytes()).unwrap();
        let custom = InterceptCaConfig {
            cert_path: Some(custom_cert),
            key_path: Some(custom_key),
        };
        assert!(load_managed_for_sandbox(home.path(), 1, &custom).is_err());

        // Matching canonical path for an unprovisioned sandbox (missing on disk) is rejected.
        let missing = InterceptCaConfig {
            cert_path: Some(canonical.join("sandbox-tls/99/ca.crt")),
            key_path: Some(canonical.join("sandbox-tls/99/ca.key")),
        };
        assert!(load_managed_for_sandbox(home.path(), 99, &missing).is_err());

        // Symlinked managed CA directory, symlinked CA files, and hard-linked CA files are rejected.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;

            let link_dir = canonical.join("sandbox-tls/4");
            std::os::unix::fs::symlink(canonical.join("sandbox-tls/1"), &link_dir).unwrap();
            let linked = InterceptCaConfig {
                cert_path: Some(link_dir.join("ca.crt")),
                key_path: Some(link_dir.join("ca.key")),
            };
            assert!(load_managed_for_sandbox(home.path(), 4, &linked).is_err());

            // Symlinked individual ca.key inside a private directory is rejected.
            let sym_key_dir = canonical.join("sandbox-tls/5");
            std::fs::create_dir(&sym_key_dir).unwrap();
            std::fs::set_permissions(&sym_key_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
            std::fs::copy(ca1.cert_path.as_ref().unwrap(), sym_key_dir.join("ca.crt")).unwrap();
            std::fs::set_permissions(
                sym_key_dir.join("ca.crt"),
                std::fs::Permissions::from_mode(0o600),
            )
            .unwrap();
            std::os::unix::fs::symlink(ca1.key_path.as_ref().unwrap(), sym_key_dir.join("ca.key"))
                .unwrap();
            let sym_key = InterceptCaConfig {
                cert_path: Some(sym_key_dir.join("ca.crt")),
                key_path: Some(sym_key_dir.join("ca.key")),
            };
            assert!(load_managed_for_sandbox(home.path(), 5, &sym_key).is_err());

            // Symlinked individual ca.crt inside a private directory is rejected.
            let sym_cert_dir = canonical.join("sandbox-tls/6");
            std::fs::create_dir(&sym_cert_dir).unwrap();
            std::fs::set_permissions(&sym_cert_dir, std::fs::Permissions::from_mode(0o700))
                .unwrap();
            std::os::unix::fs::symlink(
                ca1.cert_path.as_ref().unwrap(),
                sym_cert_dir.join("ca.crt"),
            )
            .unwrap();
            std::fs::copy(ca1.key_path.as_ref().unwrap(), sym_cert_dir.join("ca.key")).unwrap();
            std::fs::set_permissions(
                sym_cert_dir.join("ca.key"),
                std::fs::Permissions::from_mode(0o600),
            )
            .unwrap();
            let sym_cert = InterceptCaConfig {
                cert_path: Some(sym_cert_dir.join("ca.crt")),
                key_path: Some(sym_cert_dir.join("ca.key")),
            };
            assert!(load_managed_for_sandbox(home.path(), 6, &sym_cert).is_err());

            // Hard-linked ca.key from another sandbox is rejected.
            let hard_key_dir = canonical.join("sandbox-tls/7");
            std::fs::create_dir(&hard_key_dir).unwrap();
            std::fs::set_permissions(&hard_key_dir, std::fs::Permissions::from_mode(0o700))
                .unwrap();
            std::fs::copy(ca2.cert_path.as_ref().unwrap(), hard_key_dir.join("ca.crt")).unwrap();
            std::fs::set_permissions(
                hard_key_dir.join("ca.crt"),
                std::fs::Permissions::from_mode(0o600),
            )
            .unwrap();
            std::fs::hard_link(ca2.key_path.as_ref().unwrap(), hard_key_dir.join("ca.key"))
                .unwrap();
            let hard_key = InterceptCaConfig {
                cert_path: Some(hard_key_dir.join("ca.crt")),
                key_path: Some(hard_key_dir.join("ca.key")),
            };
            let err = load_managed_for_sandbox(home.path(), 7, &hard_key)
                .err()
                .expect("hard-linked ca.key must be rejected");
            assert!(err.contains("hard-linked"), "unexpected error: {err}");
            std::fs::remove_file(hard_key_dir.join("ca.key")).unwrap();

            // Hard-linked ca.crt from another sandbox is rejected.
            let hard_cert_dir = canonical.join("sandbox-tls/8");
            std::fs::create_dir(&hard_cert_dir).unwrap();
            std::fs::set_permissions(&hard_cert_dir, std::fs::Permissions::from_mode(0o700))
                .unwrap();
            std::fs::hard_link(
                ca2.cert_path.as_ref().unwrap(),
                hard_cert_dir.join("ca.crt"),
            )
            .unwrap();
            std::fs::copy(ca2.key_path.as_ref().unwrap(), hard_cert_dir.join("ca.key")).unwrap();
            std::fs::set_permissions(
                hard_cert_dir.join("ca.key"),
                std::fs::Permissions::from_mode(0o600),
            )
            .unwrap();
            let hard_cert = InterceptCaConfig {
                cert_path: Some(hard_cert_dir.join("ca.crt")),
                key_path: Some(hard_cert_dir.join("ca.key")),
            };
            let err = load_managed_for_sandbox(home.path(), 8, &hard_cert)
                .err()
                .expect("hard-linked ca.crt must be rejected");
            assert!(err.contains("hard-linked"), "unexpected error: {err}");
        }
    }
}
