//! Track which guest trust entries agentd installed across updates and reboots.

use std::collections::{BTreeMap, BTreeSet};
use std::env;
use std::fs;
use std::io::{self, ErrorKind, Read};
use std::path::{Path, PathBuf};

use base64::{Engine, engine::general_purpose::STANDARD};
use microsandbox_protocol::core::TlsTrustUpdate;
use microsandbox_protocol::{GUEST_TLS_CA_PATH, GUEST_TLS_HOST_CAS_PATH};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use super::paths::{self, TrustPaths};
use super::{
    CA_BUNDLE_PATHS, CA_CERT_FILENAMES, CA_TRUST_DIRS, FALLBACK_BUNDLE_PATH, HOST_CAS_FILENAMES,
    replace_file,
};
use crate::{AgentdError, AgentdResult};

//--------------------------------------------------------------------------------------------------
// Constants
//--------------------------------------------------------------------------------------------------

const LEDGER: &str = "/var/lib/microsandbox/tls/ownership.json";
const INTENT: &str = "pending-ownership.json";
const BEGIN: &str = "-----BEGIN CERTIFICATE-----";
const END: &str = "-----END CERTIFICATE-----";
const MANAGED_BEGIN: &str = "# BEGIN microsandbox managed certificates\n";
const MANAGED_END: &str = "# END microsandbox managed certificates\n";
const MAX_TRUST_BUNDLE_BYTES: usize = 8 * 1024 * 1024;
const MAX_LEDGER_BYTES: usize = 1024 * 1024;

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

/// The ledger stores compact SHA-256 digests of previously written trust entries
/// rather than full PEM copies, so large host-CA bundles across multiple anchor
/// directories never exceed [`MAX_LEDGER_BYTES`]. Legacy full-PEM fields are
/// accepted on read for backward compatibility and omitted on write.
#[derive(Default, Serialize, Deserialize)]
struct Ownership {
    #[serde(default)]
    created_bundle: bool,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    bundle_block: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    bundle_block_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    bundle_cert_digests: BTreeSet<String>,
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    unmarked_certs: BTreeSet<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    anchors: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    anchor_digests: BTreeMap<String, String>,
}

/// Both possible owners during an interrupted per-file update. Paths in these
/// records are only compared against the fixed set of supported anchor names.
#[derive(Serialize, Deserialize)]
struct PendingOwnership {
    previous: Ownership,
    next: Ownership,
}

struct FileChange {
    path: PathBuf,
    before: Option<String>,
    after: Option<String>,
    max_bytes: usize,
}

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

impl Ownership {
    fn has_managed_bundle(&self) -> bool {
        self.bundle_block_sha256.is_some() || !self.bundle_block.is_empty()
    }

    fn owns_anchor(&self, name: &str) -> bool {
        self.anchor_digests.contains_key(name) || self.anchors.contains_key(name)
    }

    fn anchor_matches(&self, name: &str, contents: &str) -> bool {
        if let Some(expected_digest) = self.anchor_digests.get(name) {
            return expected_digest == &sha256_hex(contents.as_bytes());
        }
        self.anchors.get(name).is_some_and(|pem| pem == contents)
    }

    fn is_empty(&self) -> bool {
        self.anchor_digests.is_empty()
            && self.anchors.is_empty()
            && !self.has_managed_bundle()
            && self.bundle_cert_digests.is_empty()
            && self.unmarked_certs.is_empty()
    }
}

impl FileChange {
    fn write(&self, value: Option<&str>) -> io::Result<()> {
        match value {
            Some(contents) => replace_file(&self.path, contents),
            None => remove_synced(&self.path),
        }
    }
}

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

pub(crate) fn install_trust() -> AgentdResult<()> {
    let trust = TlsTrustUpdate {
        interception_ca: read_trust_file(Path::new(GUEST_TLS_CA_PATH), MAX_TRUST_BUNDLE_BYTES)?,
        host_cas: read_trust_file(Path::new(GUEST_TLS_HOST_CAS_PATH), MAX_TRUST_BUNDLE_BYTES)?,
    };
    match apply_at(Path::new("/"), &trust) {
        Err(AgentdError::Io(error))
            if trust.interception_ca.is_none()
                && trust.host_cas.is_none()
                && error.raw_os_error() == Some(libc::EXDEV)
                && !Path::new(LEDGER).exists()
                && !Path::new(LEDGER).with_file_name(INTENT).exists() =>
        {
            Ok(())
        }
        result => result,
    }
}

/// Apply one complete desired set. The agent dispatch loop serializes updates.
pub(crate) fn update_trust(trust: &TlsTrustUpdate) -> AgentdResult<()> {
    apply_at(Path::new("/"), trust)
}

/// Configure new commands without changing the environment of running workloads.
pub(crate) fn command_trust_env() -> impl Iterator<Item = (&'static str, &'static str)> {
    let bundle = CA_BUNDLE_PATHS
        .iter()
        .copied()
        .find(|path| Path::new(path).is_file() && Path::new(LEDGER).is_file());
    [
        "SSL_CERT_FILE",
        "REQUESTS_CA_BUNDLE",
        "CURL_CA_BUNDLE",
        "NODE_EXTRA_CA_CERTS",
    ]
    .into_iter()
    .filter_map(move |key| Some((key, bundle.filter(|_| env::var_os(key).is_none())?)))
}

fn apply_at(root: &Path, trust: &TlsTrustUpdate) -> AgentdResult<()> {
    let guest = |path: &str| root.join(path.trim_start_matches('/'));
    let mut paths = TrustPaths::new(root)?;
    let installing = trust.interception_ca.is_some() || trust.host_cas.is_some();
    let ledger = match paths.file(Path::new(LEDGER), installing) {
        Err(error) if !installing && error.kind() == ErrorKind::NotFound => return Ok(()),
        result => result?,
    };
    let previous = read_trust_file(&ledger, MAX_LEDGER_BYTES)?;
    let journal = ledger.with_file_name(INTENT);
    let pending = read_trust_file(&journal, MAX_LEDGER_BYTES)?
        .map(|text| serde_json::from_str::<PendingOwnership>(&text))
        .transpose()?;
    if previous.is_none() && pending.is_none() && !installing {
        return Ok(());
    }
    let (mut owned, intended) = match pending {
        Some(pending) => (pending.previous, Some(pending.next)),
        None => (
            previous
                .as_deref()
                .map(serde_json::from_str)
                .transpose()?
                .unwrap_or_default(),
            None,
        ),
    };
    let mut next = Ownership::default();
    let mut changes = Vec::new();
    let mut desired = BTreeMap::new();
    for pem in [&trust.interception_ca, &trust.host_cas]
        .into_iter()
        .flatten()
    {
        for cert in certificates(pem, true)? {
            desired.insert(cert_digest(cert), cert);
        }
    }
    let path = CA_BUNDLE_PATHS
        .iter()
        .map(|path| guest(path))
        .find(|path| path.exists())
        .unwrap_or_else(|| guest(FALLBACK_BUNDLE_PATH));
    let path = if path.exists() {
        paths.bundle(root, &path)?
    } else {
        paths.file(Path::new(FALLBACK_BUNDLE_PATH), true)?
    };
    let before = read_trust_file(&path, MAX_TRUST_BUNDLE_BYTES)?;
    let mut bundle = before.clone().unwrap_or_default();
    if let Some(planned) = &intended {
        if planned.has_managed_bundle() && find_managed_block(&bundle, planned).is_some() {
            owned.bundle_block.clone_from(&planned.bundle_block);
            owned
                .bundle_block_sha256
                .clone_from(&planned.bundle_block_sha256);
            owned
                .bundle_cert_digests
                .clone_from(&planned.bundle_cert_digests);
            owned.created_bundle = planned.created_bundle;
        }
        owned.unmarked_certs.extend(
            planned
                .unmarked_certs
                .iter()
                .map(|id| normalize_cert_digest(id)),
        );
    }
    let mut unmarked_candidates: BTreeSet<String> = owned
        .unmarked_certs
        .iter()
        .map(|id| normalize_cert_digest(id))
        .collect();
    if owned.has_managed_bundle() {
        if let Some((start, end)) = find_managed_block(&bundle, &owned) {
            bundle.replace_range(start..end, "");
        } else if !bundle.is_empty() {
            // A distro update may have rebuilt the store since installation. Never
            // remove a certificate from the unmarked portion of that store, and
            // preserve unresolved ownership across intervening updates.
            unmarked_candidates.extend(owned.bundle_cert_digests.iter().cloned());
            if !owned.bundle_block.is_empty() {
                unmarked_candidates.extend(
                    certificates(&owned.bundle_block, false)?
                        .into_iter()
                        .map(cert_digest),
                );
            }
        }
    }
    let present: BTreeSet<_> = certificates(&bundle, false)?
        .into_iter()
        .map(cert_digest)
        .collect();
    for id in unmarked_candidates {
        if present.contains(&id) {
            if !desired.contains_key(&id) {
                return Err(AgentdError::Config(
                    "guest CA bundle was rebuilt outside Microsandbox; ownership of the installed certificates is ambiguous".into(),
                ));
            }
            next.unmarked_certs.insert(id);
        }
    }
    let mut next_block = String::new();
    for (id, cert) in &desired {
        if !present.contains(id) {
            if next_block.is_empty() {
                next_block.push_str(MANAGED_BEGIN);
            }
            next_block.push_str(cert);
            next_block.push('\n');
            next.bundle_cert_digests.insert(id.clone());
        }
    }
    if !next_block.is_empty() {
        next_block.push_str(MANAGED_END);
        next.bundle_block_sha256 = Some(sha256_hex(next_block.as_bytes()));
        if !bundle.is_empty() && !bundle.ends_with('\n') {
            bundle.push('\n');
        }
        bundle.push_str(&next_block);
    }
    if before.is_some() || !bundle.is_empty() {
        next.created_bundle = owned.created_bundle || before.is_none();
        let after = (!(next.created_bundle && bundle.is_empty())).then_some(bundle);
        queue(&mut changes, path, before, after, MAX_TRUST_BUNDLE_BYTES)?;
    }

    for (source, filenames) in [
        (&trust.interception_ca, CA_CERT_FILENAMES),
        (&trust.host_cas, HOST_CAS_FILENAMES),
    ] {
        for dir in CA_TRUST_DIRS {
            for filename in filenames {
                let name = format!("{dir}/{filename}");
                let pending_owns = intended
                    .as_ref()
                    .is_some_and(|plan| plan.owns_anchor(&name));
                let was_owned = owned.owns_anchor(&name) || pending_owns;
                let path = match paths.file(Path::new(&name), source.is_some()) {
                    Err(error)
                        if !was_owned
                            && (error.kind() == ErrorKind::NotFound
                                || matches!(
                                    error.raw_os_error(),
                                    Some(libc::EROFS | libc::EXDEV)
                                )) =>
                    {
                        continue;
                    }
                    result => result?,
                };
                if !was_owned
                    && nix::sys::statvfs::statvfs(path.parent().unwrap())?
                        .flags()
                        .contains(nix::sys::statvfs::FsFlags::ST_RDONLY)
                {
                    continue;
                }
                if path.is_symlink() {
                    continue;
                }
                let before = read_trust_file(&path, MAX_TRUST_BUNDLE_BYTES)?;
                if let (Some(plan), Some(current)) = (&intended, before.as_deref())
                    && plan.anchor_matches(&name, current)
                {
                    owned
                        .anchor_digests
                        .insert(name.clone(), sha256_hex(current.as_bytes()));
                }
                if let Some(current) = before.as_deref()
                    && !owned.anchor_matches(&name, current)
                {
                    continue;
                }
                if let Some(pem) = source {
                    next.anchor_digests.insert(name, sha256_hex(pem.as_bytes()));
                }
                queue(
                    &mut changes,
                    path,
                    before,
                    source.clone(),
                    MAX_TRUST_BUNDLE_BYTES,
                )?;
            }
        }
    }
    let ledger_after = if next.is_empty() && desired.is_empty() {
        None
    } else {
        let encoded = serde_json::to_string(&next)?;
        if encoded.len() > MAX_LEDGER_BYTES {
            return Err(AgentdError::Config(format!(
                "guest trust ownership ledger exceeds {MAX_LEDGER_BYTES} bytes"
            )));
        }
        Some(encoded)
    };
    queue(
        &mut changes,
        ledger,
        previous,
        ledger_after,
        MAX_LEDGER_BYTES,
    )?;
    if changes.is_empty() {
        if intended.is_some() {
            remove_synced(&journal)?;
        }
        return Ok(());
    }

    let pending_json = serde_json::to_string(&PendingOwnership {
        previous: owned,
        next,
    })?;
    if pending_json.len() > MAX_LEDGER_BYTES {
        return Err(AgentdError::Config(format!(
            "guest trust pending ownership journal exceeds {MAX_LEDGER_BYTES} bytes"
        )));
    }

    // Persist ownership before touching any guest trust file. After a crash,
    // match each file against the old and proposed records independently.
    replace_file(&journal, &pending_json)?;

    for (index, change) in changes.iter().enumerate() {
        if let Err(error) = change.write(change.after.as_deref()) {
            let mut failures = Vec::new();
            // A directory sync can fail after the rename or removal took effect.
            for done in changes[..=index].iter().rev() {
                match read_trust_file(&done.path, done.max_bytes) {
                    Ok(current) if current == done.before => continue,
                    Ok(current) if current == done.after => {}
                    _ => {
                        failures.push(format!("cannot verify {}", done.path.display()));
                        continue;
                    }
                }
                if let Err(rollback) = done.write(done.before.as_deref()) {
                    failures.push(format!("{}: {rollback}", done.path.display()));
                }
            }
            if !failures.is_empty() {
                return Err(AgentdError::Init(format!(
                    "guest trust update failed ({error}); rollback incomplete: {}",
                    failures.join(", ")
                )));
            }
            // Keep the journal even after rollback: the previous ledger may
            // itself have been interrupted. Recovery checks actual contents.
            return Err(error.into());
        }
    }
    remove_synced(&journal).map_err(|error| {
        AgentdError::Init(format!(
            "guest trust was applied but finalizing ownership failed: {error}"
        ))
    })?;
    Ok(())
}

fn remove_synced(path: &Path) -> io::Result<()> {
    fs::remove_file(path)?;
    fs::File::open(path.parent().unwrap())?.sync_all()
}

fn queue(
    changes: &mut Vec<FileChange>,
    path: PathBuf,
    before: Option<String>,
    after: Option<String>,
    max_bytes: usize,
) -> Result<(), AgentdError> {
    if let Some(content) = after.as_deref()
        && content.len() > max_bytes
    {
        return Err(AgentdError::Config(format!(
            "guest trust file {} would exceed {max_bytes} bytes",
            path.display()
        )));
    }
    if before != after {
        changes.push(FileChange {
            path,
            before,
            after,
            max_bytes,
        });
    }
    Ok(())
}

fn read_trust_file(path: &Path, max_bytes: usize) -> io::Result<Option<String>> {
    let file = match paths::open_file(path) {
        Err(error) if error.kind() == ErrorKind::NotFound => return Ok(None),
        result => result?,
    };
    if !file.metadata()?.is_file() {
        return Err(io::Error::new(
            ErrorKind::InvalidData,
            "expected a regular guest trust file",
        ));
    }
    let mut bytes = Vec::new();
    file.take((max_bytes + 1) as u64).read_to_end(&mut bytes)?;
    if bytes.len() > max_bytes {
        return Err(io::Error::new(
            ErrorKind::InvalidData,
            format!("guest trust file exceeds {max_bytes} bytes"),
        ));
    }
    let text = String::from_utf8(bytes).map_err(|_| {
        io::Error::new(
            ErrorKind::InvalidData,
            "guest trust file is not valid UTF-8",
        )
    })?;
    Ok(Some(text))
}

fn identity(cert: &str) -> String {
    cert[BEGIN.len()..cert.len() - END.len()]
        .split_ascii_whitespace()
        .collect()
}

fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

fn cert_digest(cert: &str) -> String {
    sha256_hex(identity(cert).as_bytes())
}

fn normalize_cert_digest(value: &str) -> String {
    if value.len() == 64 && value.bytes().all(|b| b.is_ascii_hexdigit()) {
        value.to_ascii_lowercase()
    } else {
        sha256_hex(value.as_bytes())
    }
}

fn find_managed_block(bundle: &str, owned: &Ownership) -> Option<(usize, usize)> {
    if !owned.bundle_block.is_empty() {
        return bundle
            .find(&owned.bundle_block)
            .map(|start| (start, start + owned.bundle_block.len()));
    }
    let expected = owned.bundle_block_sha256.as_deref()?;
    let mut offset = 0;
    while let Some(rel_start) = bundle[offset..].find(MANAGED_BEGIN) {
        let start = offset + rel_start;
        let search_from = start + MANAGED_BEGIN.len();
        let Some(rel_end) = bundle[search_from..].find(MANAGED_END) else {
            break;
        };
        let end = search_from + rel_end + MANAGED_END.len();
        if sha256_hex(&bundle.as_bytes()[start..end]) == expected {
            return Some((start, end));
        }
        offset = search_from;
    }
    None
}

fn certificates(mut pem: &str, strict: bool) -> AgentdResult<Vec<&str>> {
    let mut certs = Vec::new();
    while let Some(start) = pem.find(BEGIN) {
        if strict && !pem[..start].trim().is_empty() {
            break;
        }
        pem = &pem[start..];
        let Some(end) = pem.find(END) else { break };
        let cert = &pem[..end + END.len()];
        if strict
            && STANDARD
                .decode(identity(cert))
                .map_or(true, |bytes| bytes.is_empty())
        {
            return Err(AgentdError::Config(
                "invalid guest trust certificate".into(),
            ));
        }
        certs.push(cert);
        pem = &pem[cert.len()..];
    }
    if strict && (certs.is_empty() || !pem.trim().is_empty()) {
        return Err(AgentdError::Config(
            "expected a PEM certificate bundle".into(),
        ));
    }
    Ok(certs)
}

//--------------------------------------------------------------------------------------------------
// Tests
//--------------------------------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tls::tests::bundle_test_root;

    const SYSTEM: &str = "-----BEGIN CERTIFICATE-----\nU1lT\n-----END CERTIFICATE-----\n";
    const EXTRA: &str = "-----BEGIN CERTIFICATE-----\nRVhU\n-----END CERTIFICATE-----\n";

    #[test]
    fn withdrawal_preserves_image_certificates_and_existing_anchors() {
        let root = bundle_test_root("ownership");
        let bundle = root.join(FALLBACK_BUNDLE_PATH.trim_start_matches('/'));
        fs::create_dir_all(bundle.parent().unwrap()).unwrap();
        fs::write(&bundle, SYSTEM).unwrap();
        let anchor = root.join("usr/local/share/ca-certificates/microsandbox-host-cas.crt");
        fs::create_dir_all(anchor.parent().unwrap()).unwrap();
        fs::write(&anchor, SYSTEM).unwrap();
        apply_at(
            &root,
            &TlsTrustUpdate {
                interception_ca: Some(EXTRA.into()),
                host_cas: Some(format!("{SYSTEM}{EXTRA}")),
            },
        )
        .unwrap();
        let text = fs::read_to_string(&bundle).unwrap();
        assert_eq!(text.matches(SYSTEM).count(), 1);
        assert_eq!(text.matches(EXTRA).count(), 1);

        // Host trust still needs the extra cert after interception is disabled.
        apply_at(
            &root,
            &TlsTrustUpdate {
                interception_ca: None,
                host_cas: Some(EXTRA.into()),
            },
        )
        .unwrap();
        assert!(fs::read_to_string(&bundle).unwrap().contains(EXTRA));
        apply_at(&root, &TlsTrustUpdate::default()).unwrap();
        assert_eq!(fs::read_to_string(&bundle).unwrap(), SYSTEM);
        assert_eq!(fs::read_to_string(&anchor).unwrap(), SYSTEM);
        assert!(!root.join(LEDGER.trim_start_matches('/')).exists());
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn withdrawal_removes_only_a_bundle_created_by_agentd() {
        for existing in [false, true] {
            let root = bundle_test_root(if existing {
                "existing-empty"
            } else {
                "created-bundle"
            });
            let bundle = root.join(FALLBACK_BUNDLE_PATH.trim_start_matches('/'));
            if existing {
                fs::create_dir_all(bundle.parent().unwrap()).unwrap();
                fs::write(&bundle, "").unwrap();
            }
            apply_at(
                &root,
                &TlsTrustUpdate {
                    interception_ca: Some(EXTRA.into()),
                    host_cas: None,
                },
            )
            .unwrap();
            apply_at(&root, &TlsTrustUpdate::default()).unwrap();
            assert_eq!(bundle.exists(), existing);
            fs::remove_dir_all(root).unwrap();
        }
    }

    #[test]
    fn restart_recovers_a_partially_published_trust_update() {
        let root = bundle_test_root("interrupted");
        let ledger = root.join(LEDGER.trim_start_matches('/'));
        let bundle = root.join(FALLBACK_BUNDLE_PATH.trim_start_matches('/'));
        fs::create_dir_all(bundle.parent().unwrap()).unwrap();
        fs::write(&bundle, SYSTEM).unwrap();
        apply_at(
            &root,
            &TlsTrustUpdate {
                interception_ca: Some(EXTRA.into()),
                host_cas: None,
            },
        )
        .unwrap();

        // Recreate the durable state between publishing the bundle and
        // committing ownership. One anchor was independently replaced.
        let installed = serde_json::from_str(&fs::read_to_string(&ledger).unwrap()).unwrap();
        let pending = PendingOwnership {
            previous: Ownership::default(),
            next: installed,
        };
        fs::write(
            ledger.with_file_name(INTENT),
            serde_json::to_string(&pending).unwrap(),
        )
        .unwrap();
        fs::remove_file(&ledger).unwrap();
        let anchor = root.join("usr/local/share/ca-certificates/microsandbox-ca.crt");
        fs::write(&anchor, SYSTEM).unwrap();
        apply_at(&root, &TlsTrustUpdate::default()).unwrap();
        assert_eq!(fs::read_to_string(bundle).unwrap(), SYSTEM);
        assert_eq!(fs::read_to_string(anchor).unwrap(), SYSTEM);
        assert!(!ledger.with_file_name(INTENT).exists());
        assert!(
            !root
                .join("usr/local/share/ca-certificates/microsandbox-ca.pem")
                .exists()
        );
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn rebuilt_guest_bundle_requires_explicit_reconciliation() {
        let root = bundle_test_root("ambiguous-ownership");
        apply_at(
            &root,
            &TlsTrustUpdate {
                interception_ca: Some(EXTRA.into()),
                host_cas: None,
            },
        )
        .unwrap();
        let bundle = root.join(FALLBACK_BUNDLE_PATH.trim_start_matches('/'));
        fs::write(&bundle, format!("{SYSTEM}{EXTRA}")).unwrap();
        assert!(apply_at(&root, &TlsTrustUpdate::default()).is_err());
        assert_eq!(
            fs::read_to_string(bundle).unwrap(),
            format!("{SYSTEM}{EXTRA}")
        );
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn rebuilt_guest_bundle_preserves_ownership_across_intervening_updates() {
        const EXTRA_B: &str = "-----BEGIN CERTIFICATE-----\nRVhUQg==\n-----END CERTIFICATE-----\n";

        let root = bundle_test_root("ambiguous-intervening");
        let bundle = root.join(FALLBACK_BUNDLE_PATH.trim_start_matches('/'));
        fs::create_dir_all(bundle.parent().unwrap()).unwrap();
        fs::write(&bundle, SYSTEM).unwrap();

        // 1. Install certificate A.
        apply_at(
            &root,
            &TlsTrustUpdate {
                interception_ca: Some(EXTRA.into()),
                host_cas: None,
            },
        )
        .unwrap();

        // 2. External rebuild retains A without managed markers.
        fs::write(&bundle, format!("{SYSTEM}{EXTRA}")).unwrap();

        // 3. Intervening update keeps A and adds B. Ownership of A must survive.
        apply_at(
            &root,
            &TlsTrustUpdate {
                interception_ca: Some(EXTRA.into()),
                host_cas: Some(EXTRA_B.into()),
            },
        )
        .unwrap();
        let after_add = fs::read_to_string(&bundle).unwrap();
        assert!(after_add.contains(EXTRA));
        assert!(after_add.contains(EXTRA_B));

        // 4. Subsequent update withdraws A while keeping B. Agentd must refuse to
        //    acknowledge withdrawal because A still lives outside the managed block.
        assert!(
            apply_at(
                &root,
                &TlsTrustUpdate {
                    interception_ca: None,
                    host_cas: Some(EXTRA_B.into()),
                },
            )
            .is_err()
        );
        assert_eq!(fs::read_to_string(&bundle).unwrap(), after_add);

        // 5. Once A is removed from the external bundle, removing A succeeds cleanly.
        fs::write(&bundle, SYSTEM).unwrap();
        apply_at(
            &root,
            &TlsTrustUpdate {
                interception_ca: None,
                host_cas: Some(EXTRA_B.into()),
            },
        )
        .unwrap();
        let final_bundle = fs::read_to_string(&bundle).unwrap();
        assert!(!final_bundle.contains(EXTRA));
        assert!(final_bundle.contains(EXTRA_B));

        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn trust_reads_enforce_size_bounds_and_regular_files() {
        let root = bundle_test_root("bounded-reads");
        let oversized_ledger = root.join("ledger.json");
        fs::write(&oversized_ledger, vec![b'a'; MAX_LEDGER_BYTES + 1]).unwrap();
        let err = read_trust_file(&oversized_ledger, MAX_LEDGER_BYTES).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidData);

        let oversized_bundle = root.join("bundle.pem");
        fs::write(&oversized_bundle, vec![b'b'; MAX_TRUST_BUNDLE_BYTES + 1]).unwrap();
        let err = read_trust_file(&oversized_bundle, MAX_TRUST_BUNDLE_BYTES).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidData);

        let subdir = root.join("not-a-file");
        fs::create_dir_all(&subdir).unwrap();
        let err = read_trust_file(&subdir, MAX_TRUST_BUNDLE_BYTES).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidData);

        let fifo = root.join("trust.fifo");
        let fifo_c = std::ffi::CString::new(fifo.as_os_str().as_encoded_bytes()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(fifo_c.as_ptr(), 0o600) }, 0);
        let err = read_trust_file(&fifo, MAX_TRUST_BUNDLE_BYTES).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidData);

        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn large_host_ca_bundle_produces_compact_readable_ledger_across_all_anchors() {
        let root = bundle_test_root("compact-ledger");
        let ledger = root.join(LEDGER.trim_start_matches('/'));
        // Build a ~300 KiB valid PEM bundle across 4 writable anchor files.
        // Storing compact SHA-256 digests keeps the ledger tiny even for large bundles.
        let mut large_host_cas = String::new();
        for idx in 0..160u16 {
            let mut raw = vec![0x5Au8; 1500];
            raw[..2].copy_from_slice(&idx.to_be_bytes());
            let encoded = STANDARD.encode(&raw);
            large_host_cas.push_str(BEGIN);
            large_host_cas.push('\n');
            large_host_cas.push_str(&encoded);
            large_host_cas.push('\n');
            large_host_cas.push_str(END);
            large_host_cas.push('\n');
        }
        assert!(large_host_cas.len() > 300_000);

        apply_at(
            &root,
            &TlsTrustUpdate {
                interception_ca: Some(EXTRA.into()),
                host_cas: Some(large_host_cas),
            },
        )
        .unwrap();

        let ledger_bytes = fs::read(&ledger).unwrap();
        assert!(
            ledger_bytes.len() < 32 * 1024,
            "expected compact digest-based ledger under 32 KiB, got {} bytes",
            ledger_bytes.len()
        );

        // Subsequent withdrawal must read the compact ledger cleanly and remove everything.
        apply_at(&root, &TlsTrustUpdate::default()).unwrap();
        assert!(!ledger.exists());

        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn bundle_overflowing_read_limit_is_rejected_before_journal_or_mutation() {
        let root = bundle_test_root("bundle-limit");
        let bundle_path = root.join(FALLBACK_BUNDLE_PATH.trim_start_matches('/'));
        let ledger = root.join(LEDGER.trim_start_matches('/'));
        let journal = ledger.with_file_name(INTENT);

        // Pre-populate an existing CA bundle just below MAX_TRUST_BUNDLE_BYTES so
        // appending one managed certificate pushes the combined bundle over the limit.
        let mut near_limit = String::from(SYSTEM);
        let pad_len = MAX_TRUST_BUNDLE_BYTES - near_limit.len() - 16;
        near_limit.push('#');
        near_limit.extend(std::iter::repeat_n('x', pad_len.saturating_sub(2)));
        near_limit.push('\n');
        assert!(near_limit.len() < MAX_TRUST_BUNDLE_BYTES);
        assert!(near_limit.len() + EXTRA.len() > MAX_TRUST_BUNDLE_BYTES);
        fs::create_dir_all(bundle_path.parent().unwrap()).unwrap();
        fs::write(&bundle_path, &near_limit).unwrap();

        let err = apply_at(
            &root,
            &TlsTrustUpdate {
                interception_ca: Some(EXTRA.into()),
                host_cas: None,
            },
        )
        .unwrap_err();
        assert!(
            matches!(err, AgentdError::Config(_)),
            "unexpected error: {err:?}"
        );
        assert_eq!(fs::read_to_string(&bundle_path).unwrap(), near_limit);
        assert!(!ledger.exists());
        assert!(!journal.exists());

        fs::remove_dir_all(root).unwrap();
    }
}
