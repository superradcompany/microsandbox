//! Guest trust-store updates and atomic file replacement.

use std::ffi::OsString;
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::os::unix::fs::{MetadataExt, fchown};
use std::path::Path;

mod paths;
mod trust;

pub(crate) use trust::{command_trust_env, install_trust, update_trust};

//--------------------------------------------------------------------------------------------------
// Constants
//--------------------------------------------------------------------------------------------------

/// Distro-specific CA trust directories. These are created if missing so a
/// later `ca-certificates` install/update can pick up the microsandbox CA.
const CA_TRUST_DIRS: &[&str] = &[
    "/usr/local/share/ca-certificates", // Debian, Ubuntu, Alpine
    "/etc/pki/ca-trust/source/anchors", // RHEL, Fedora, CentOS
];

/// Known CA bundle files, tried in order. The CA PEM is appended to the first
/// existing bundle.
const CA_BUNDLE_PATHS: &[&str] = &[
    "/etc/ssl/certs/ca-certificates.crt", // Debian, Ubuntu, Alpine
    "/etc/pki/tls/certs/ca-bundle.crt",   // RHEL, Fedora, CentOS
    "/etc/ssl/cert.pem",                  // Alpine fallback
];

/// Fallback path to create if no existing bundle is found.
const FALLBACK_BUNDLE_PATH: &str = "/etc/ssl/certs/ca-certificates.crt";

/// Filenames for the microsandbox MITM CA when copied to distro trust directories.
/// Both extensions for broad tool compatibility (`.crt` for `update-ca-certificates`).
const CA_CERT_FILENAMES: &[&str] = &["microsandbox-ca.pem", "microsandbox-ca.crt"];

/// Filenames for the host-CA bundle when copied to distro trust directories.
const HOST_CAS_FILENAMES: &[&str] = &["microsandbox-host-cas.pem", "microsandbox-host-cas.crt"];

/// Suffix of the temporary file a CA bundle is written to before it is
/// renamed over the bundle.
const BUNDLE_TMP_SUFFIX: &str = ".msb-tmp";

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

/// Variables TLS setup set in agentd's environment.
///
/// Managed trust injects trust environment variables per spawned command via
/// [`command_trust_env`] rather than mutating agentd's own environment, so no
/// keys are installed into agentd's process environment.
pub(crate) fn installed_env_keys() -> &'static [&'static str] {
    &[]
}

/// Replaces `path` with `contents` through a synced temporary file and a
/// rename, so a crash leaves the old or the new file, never a partial one.
fn replace_file(path: &Path, contents: &str) -> io::Result<()> {
    let (Some(dir), Some(name)) = (path.parent(), path.file_name()) else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("invalid CA bundle path {}", path.display()),
        ));
    };
    fs::create_dir_all(dir)?;

    let mut tmp_name = OsString::from(".");
    tmp_name.push(name);
    tmp_name.push(BUNDLE_TMP_SUFFIX);
    let tmp_path = dir.join(tmp_name);

    let renamed = write_temp(&tmp_path, path, contents).and_then(|()| fs::rename(&tmp_path, path));
    if let Err(error) = renamed {
        let _ = fs::remove_file(&tmp_path);
        return Err(error);
    }
    if let Some(parent) = path.parent() {
        fs::File::open(parent)?.sync_all()?;
    }
    Ok(())
}

/// Writes `contents` to a new file at `tmp_path` with `path`'s owner and mode,
/// and flushes its data blocks before rename.
///
/// `sync_data()` prevents a VMM crash/kill from committing a zero-length
/// renamed upper-layer file over the lower-layer system CA bundle when ext4's
/// `auto_da_alloc` does not trigger (`new.inode == NULL`).
fn write_temp(tmp_path: &Path, path: &Path, contents: &str) -> io::Result<()> {
    match fs::remove_file(tmp_path) {
        Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e),
        _ => {}
    }
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(tmp_path)?;
    match fs::symlink_metadata(path) {
        Ok(old) if !old.is_file() => {
            return Err(io::Error::other(
                "guest trust destination is not a regular file",
            ));
        }
        Ok(old) => {
            // Some mounts refuse any chown, so change the owner only when it differs.
            let new = file.metadata()?;
            if (new.uid(), new.gid()) != (old.uid(), old.gid()) {
                fchown(&file, Some(old.uid()), Some(old.gid()))?;
            }
            file.set_permissions(old.permissions())?;
        }
        Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e),
        Err(_) => {}
    }
    file.write_all(contents.as_bytes())?;
    file.sync_data()
}

//--------------------------------------------------------------------------------------------------
// Tests
//--------------------------------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    use std::path::PathBuf;

    pub(super) fn bundle_test_root(name: &str) -> PathBuf {
        let root = std::env::temp_dir().join(format!(
            "microsandbox-agentd-bundle-{name}-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).unwrap();
        root
    }

    #[test]
    fn replace_file_does_not_write_through_a_link_at_the_temp_path() {
        let root = bundle_test_root("stale-temp");
        let bundle = root.join("bundle.crt");
        let other = root.join("other");
        let temp = root.join(".bundle.crt.msb-tmp");
        fs::write(&bundle, "OLD CERTS\n").unwrap();
        fs::write(&other, "UNTOUCHED").unwrap();
        std::os::unix::fs::symlink(&other, &temp).unwrap();

        replace_file(&bundle, "NEW CERTS\n").unwrap();

        assert_eq!(fs::read_to_string(&bundle).unwrap(), "NEW CERTS\n");
        assert_eq!(fs::read_to_string(&other).unwrap(), "UNTOUCHED");
        assert!(fs::symlink_metadata(&temp).is_err());
        let _ = fs::remove_dir_all(&root);
    }
}
