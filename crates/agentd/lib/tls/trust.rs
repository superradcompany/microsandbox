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

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

/// The ledger holds previously written contents. Filesystem destinations always come
/// from the fixed guest trust paths, never from the ledger.
#[derive(Default, Serialize, Deserialize)]
struct Ownership {
    #[serde(default)]
    created_bundle: bool,
    bundle_block: String,
    anchors: BTreeMap<String, String>,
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
}

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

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
        interception_ca: read_optional(Path::new(GUEST_TLS_CA_PATH))?,
        host_cas: read_optional(Path::new(GUEST_TLS_HOST_CAS_PATH))?,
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
    let previous = read_trust_file(&ledger)?;
    let journal = ledger.with_file_name(INTENT);
    let pending = read_trust_file(&journal)?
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
            desired.insert(identity(cert), cert);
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
    let before = read_trust_file(&path)?;
    let mut bundle = before.clone().unwrap_or_default();
    if let Some(planned) = &intended
        && !planned.bundle_block.is_empty()
        && bundle.contains(&planned.bundle_block)
    {
        owned.bundle_block.clone_from(&planned.bundle_block);
        owned.created_bundle = planned.created_bundle;
    }
    if !owned.bundle_block.is_empty() {
        if let Some(offset) = bundle.find(&owned.bundle_block) {
            bundle.replace_range(offset..offset + owned.bundle_block.len(), "");
        } else if !bundle.is_empty() {
            // A distro update may have rebuilt the store since installation. Never
            // remove a certificate from the unmarked portion of that store.
            let old = certificates(&owned.bundle_block, false)?;
            let present: BTreeSet<_> = certificates(&bundle, false)?
                .into_iter()
                .map(identity)
                .collect();
            if old
                .into_iter()
                .map(identity)
                .any(|id| present.contains(&id) && !desired.contains_key(&id))
            {
                return Err(AgentdError::Config("guest CA bundle was rebuilt outside Microsandbox; ownership of the installed certificates is ambiguous".into()));
            }
        }
    }
    let present: BTreeSet<_> = certificates(&bundle, false)?
        .into_iter()
        .map(identity)
        .collect();
    for (id, cert) in &desired {
        if !present.contains(id) {
            if next.bundle_block.is_empty() {
                next.bundle_block.push_str(MANAGED_BEGIN);
            }
            next.bundle_block.push_str(cert);
            next.bundle_block.push('\n');
        }
    }
    if !next.bundle_block.is_empty() {
        next.bundle_block.push_str(MANAGED_END);
        if !bundle.is_empty() && !bundle.ends_with('\n') {
            bundle.push('\n');
        }
        bundle.push_str(&next.bundle_block);
    }
    if before.is_some() || !bundle.is_empty() {
        next.created_bundle = owned.created_bundle || before.is_none();
        let after = (!(next.created_bundle && bundle.is_empty())).then_some(bundle);
        queue(&mut changes, path, before, after);
    }

    for (source, filenames) in [
        (&trust.interception_ca, CA_CERT_FILENAMES),
        (&trust.host_cas, HOST_CAS_FILENAMES),
    ] {
        for dir in CA_TRUST_DIRS {
            for filename in filenames {
                let name = format!("{dir}/{filename}");
                let pending_anchor = intended.as_ref().and_then(|plan| plan.anchors.get(&name));
                let was_owned = owned.anchors.contains_key(&name) || pending_anchor.is_some();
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
                let before = read_trust_file(&path)?;
                if let Some(installed) = pending_anchor
                    && before.as_ref() == Some(installed)
                {
                    owned.anchors.insert(name.clone(), installed.clone());
                }
                if before.is_some() && before.as_ref() != owned.anchors.get(&name) {
                    continue;
                }
                if let Some(pem) = source {
                    next.anchors.insert(name, pem.clone());
                }
                queue(&mut changes, path, before, source.clone());
            }
        }
    }
    let ledger_after =
        if next.anchors.is_empty() && next.bundle_block.is_empty() && desired.is_empty() {
            None
        } else {
            Some(serde_json::to_string(&next)?)
        };
    queue(&mut changes, ledger, previous, ledger_after);
    if changes.is_empty() {
        if intended.is_some() {
            remove_synced(&journal)?;
        }
        return Ok(());
    }

    // Persist ownership before touching any guest trust file. After a crash,
    // match each file against the old and proposed records independently.
    replace_file(
        &journal,
        &serde_json::to_string(&PendingOwnership {
            previous: owned,
            next,
        })?,
    )?;

    for (index, change) in changes.iter().enumerate() {
        if let Err(error) = change.write(change.after.as_deref()) {
            let mut failures = Vec::new();
            // A directory sync can fail after the rename or removal took effect.
            for done in changes[..=index].iter().rev() {
                match read_trust_file(&done.path) {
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
) {
    if before != after {
        changes.push(FileChange {
            path,
            before,
            after,
        });
    }
}

fn read_trust_file(path: &Path) -> io::Result<Option<String>> {
    let mut file = match paths::open_file(path) {
        Err(error) if error.kind() == ErrorKind::NotFound => return Ok(None),
        result => result?,
    };
    if !file.metadata()?.is_file() {
        return Err(io::Error::other("expected a regular guest trust file"));
    }
    let mut text = String::new();
    file.read_to_string(&mut text)?;
    Ok(Some(text))
}

fn read_optional(path: &Path) -> io::Result<Option<String>> {
    match fs::read_to_string(path) {
        Ok(contents) => Ok(Some(contents)),
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error),
    }
}

fn identity(cert: &str) -> String {
    cert[BEGIN.len()..cert.len() - END.len()]
        .split_ascii_whitespace()
        .collect()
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
}
