//! Guest-side CA certificate installation for TLS interception.
//!
//! When the sandbox process places a CA certificate at `/.msb/tls/ca.pem` via the
//! runtime virtiofs mount, this module detects it during init and:
//!
//! 1. Copies the CA PEM to distro-specific trust directories.
//! 2. Appends the CA PEM to the system CA bundle.
//! 3. Sets environment variables (`SSL_CERT_FILE`, `NODE_EXTRA_CA_CERTS`, etc.)
//!    so that common runtimes trust the microsandbox CA.

use std::collections::HashSet;
use std::ffi::OsString;
use std::fs::OpenOptions;
use std::io::{self, Write};
use std::os::unix::fs::{MetadataExt, PermissionsExt, fchown};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::{env, fs};

use crate::AgentdResult;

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

/// Directory mode for trust-store paths created by agentd.
const CA_TRUST_DIR_MODE: u32 = 0o755;

/// Suffix of the temporary file a CA bundle is written to before it is
/// renamed over the bundle.
const BUNDLE_TMP_SUFFIX: &str = ".msb-tmp";

/// Variables [`install_ca_cert`] points at the guest trust store.
const TLS_ENV_KEYS: &[&str] = &[
    "SSL_CERT_FILE",
    "REQUESTS_CA_BUNDLE",
    "CURL_CA_BUNDLE",
    "NODE_EXTRA_CA_CERTS",
];

/// Whether [`install_ca_cert`] set [`TLS_ENV_KEYS`] in agentd's environment.
static TLS_ENV_INSTALLED: AtomicBool = AtomicBool::new(false);

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

/// Installs the microsandbox CA certificate into the guest trust store.
///
/// No-op if `/.msb/tls/ca.pem` does not exist (TLS interception disabled).
pub fn install_ca_cert() -> AgentdResult<()> {
    let ca_path = Path::new(microsandbox_protocol::GUEST_TLS_CA_PATH);
    if !ca_path.exists() {
        return Ok(());
    }

    let ca_pem = fs::read_to_string(ca_path)?;
    eprintln!(
        "tls: CA cert found at {}, installing into guest trust store",
        ca_path.display()
    );

    // Capture any previously installed managed CA before overwriting the trust directories
    // so cold-boot restores with a fresh per-sandbox CA revoke the source sandbox's CA.
    let previous_pems = read_existing_trust_pems(CA_TRUST_DIRS, CA_CERT_FILENAMES);

    // Replace any superseded managed CA in the system bundle first; if this fails or
    // the guest reboots mid-update, the trust directories still record the old CA so
    // the next boot's retry can still strip it.
    let bundle_path = replace_in_bundle(&ca_pem, &previous_pems)?;

    // Copy to distro-specific trust directories after the bundle is atomically updated.
    copy_to_trust_dirs(&ca_pem, CA_CERT_FILENAMES);

    // Set environment variables for common runtimes.
    // SAFETY: agentd is PID 1, single-threaded at this point in init.
    unsafe {
        env::set_var("SSL_CERT_FILE", &bundle_path);
        env::set_var("REQUESTS_CA_BUNDLE", &bundle_path);
        env::set_var("CURL_CA_BUNDLE", &bundle_path);
        // Node.js appends (does not replace), so point at the raw CA PEM.
        env::set_var(
            "NODE_EXTRA_CA_CERTS",
            microsandbox_protocol::GUEST_TLS_CA_PATH,
        );
    }
    TLS_ENV_INSTALLED.store(true, Ordering::Release);

    eprintln!("tls: CA cert installed, bundle={bundle_path}");
    Ok(())
}

/// Variables TLS setup set in agentd's environment; empty while interception is
/// off. Every exec keeps them, even when a boot default it removes held the same
/// value.
pub(crate) fn installed_env_keys() -> &'static [&'static str] {
    if TLS_ENV_INSTALLED.load(Ordering::Acquire) {
        TLS_ENV_KEYS
    } else {
        &[]
    }
}

/// Installs the host's extra trusted CAs into the guest trust store so
/// outbound TLS works behind corporate MITM proxies (Warp Zero Trust,
/// Zscaler, etc.) whose gateway CA is trusted on the host but not in the
/// guest's Mozilla root bundle.
///
/// No-op if `/.msb/tls/host-cas.pem` does not exist (host-CA shipping
/// disabled or host store empty).
pub fn install_host_cas() -> AgentdResult<()> {
    let path = Path::new(microsandbox_protocol::GUEST_TLS_HOST_CAS_PATH);
    if !path.exists() {
        return Ok(());
    }

    let pem = fs::read_to_string(path)?;
    eprintln!(
        "tls: host CA bundle found at {}, installing into guest trust store",
        path.display()
    );

    copy_to_trust_dirs(&pem, HOST_CAS_FILENAMES);
    let bundle_path = append_to_bundle(&pem)?;

    eprintln!("tls: host CA bundle installed, bundle={bundle_path}");
    Ok(())
}

/// Copies a PEM to distro-specific trust directories, under
/// each of the given filenames. Both `.pem` and `.crt` are typically
/// passed so tools that scan by extension pick one up.
///
/// Best-effort: logs warnings on failure but does not abort.
fn copy_to_trust_dirs(pem: &str, filenames: &[&str]) {
    for &dir in CA_TRUST_DIRS {
        copy_to_trust_dir(Path::new(dir), pem, filenames);
    }
}

fn copy_to_trust_dir(dir_path: &Path, pem: &str, filenames: &[&str]) {
    let missing_dirs = missing_ancestors(dir_path);

    if let Err(e) = fs::create_dir_all(dir_path) {
        eprintln!(
            "tls: failed to create CA trust directory {}: {e}",
            dir_path.display()
        );
        return;
    }

    for dir in missing_dirs {
        if let Err(e) = fs::set_permissions(&dir, fs::Permissions::from_mode(CA_TRUST_DIR_MODE)) {
            eprintln!(
                "tls: failed to set CA trust directory permissions on {}: {e}",
                dir.display()
            );
            return;
        }
    }

    for &filename in filenames {
        let dest = dir_path.join(filename);
        match fs::write(&dest, pem) {
            Ok(()) => eprintln!("tls: copied CA cert to {}", dest.display()),
            Err(e) => eprintln!("tls: failed to copy CA cert to {}: {e}", dest.display()),
        }
    }
}

fn missing_ancestors(path: &Path) -> Vec<PathBuf> {
    let mut missing = Vec::new();
    let mut current = path;

    while !current.exists() {
        missing.push(current.to_path_buf());
        match current.parent() {
            Some(parent) => current = parent,
            None => break,
        }
    }

    missing.reverse();
    missing
}

fn read_existing_trust_pems(dirs: &[&str], filenames: &[&str]) -> Vec<String> {
    let mut seen = HashSet::new();
    let mut pems = Vec::new();
    for &dir in dirs {
        for &filename in filenames {
            let path = Path::new(dir).join(filename);
            if let Ok(contents) = fs::read_to_string(path)
                && !contents.is_empty()
                && seen.insert(contents.clone())
            {
                pems.push(contents);
            }
        }
    }
    pems
}

/// Appends the CA PEM to the first found CA bundle, or creates a fallback.
/// Only the PEM blocks the bundle does not already hold are appended, so a
/// bundle that holds them all is left unchanged.
///
/// Returns the path to the bundle that was modified.
fn append_to_bundle(ca_pem: &str) -> AgentdResult<String> {
    replace_in_bundle_at(ca_pem, &[], CA_BUNDLE_PATHS, FALLBACK_BUNDLE_PATH)
}

/// Replaces any superseded PEM blocks from `previous_pems` and appends missing
/// blocks from `ca_pem` to the first found CA bundle, or creates a fallback.
fn replace_in_bundle(ca_pem: &str, previous_pems: &[String]) -> AgentdResult<String> {
    replace_in_bundle_at(ca_pem, previous_pems, CA_BUNDLE_PATHS, FALLBACK_BUNDLE_PATH)
}

#[cfg(test)]
fn append_to_bundle_at(
    ca_pem: &str,
    bundle_paths: &[&str],
    fallback_path: &str,
) -> AgentdResult<String> {
    replace_in_bundle_at(ca_pem, &[], bundle_paths, fallback_path)
}

fn replace_in_bundle_at(
    ca_pem: &str,
    previous_pems: &[String],
    bundle_paths: &[&str],
    fallback_path: &str,
) -> AgentdResult<String> {
    let current_blocks: HashSet<&str> = pem_blocks(ca_pem).into_iter().map(str::trim_end).collect();
    let stale_blocks: HashSet<&str> = previous_pems
        .iter()
        .flat_map(|pem| pem_blocks(pem))
        .map(str::trim_end)
        .filter(|block| !current_blocks.contains(block))
        .collect();

    for &path in bundle_paths {
        if Path::new(path).exists() {
            let existing = fs::read_to_string(path)?;
            let (mut contents, stripped) = if stale_blocks.is_empty() {
                (existing, false)
            } else {
                strip_pem_blocks(&existing, &stale_blocks)
            };
            let missing = missing_pem_blocks(&contents, ca_pem);
            if !stripped && missing.is_empty() {
                return Ok(path.to_string());
            }
            for block in missing {
                // Ensure a newline before each appended block.
                if !contents.is_empty() && !contents.ends_with('\n') {
                    contents.push('\n');
                }
                contents.push_str(block);
            }
            // Replace the symlink target, so a symlinked bundle stays a symlink.
            replace_file(&fs::canonicalize(path)?, &contents)?;
            return Ok(path.to_string());
        }
    }

    // No existing bundle found — create the fallback.
    replace_file(Path::new(fallback_path), ca_pem)?;
    Ok(fallback_path.to_string())
}

/// Removes every `-----BEGIN ...-----` / `-----END ...-----` block whose
/// trailing-whitespace-trimmed text appears in `remove`, preserving all other
/// certificates and comments verbatim.
fn strip_pem_blocks(bundle: &str, remove: &HashSet<&str>) -> (String, bool) {
    const BEGIN: &str = "-----BEGIN ";
    const END: &str = "-----END ";

    let mut out = String::with_capacity(bundle.len());
    let mut removed = false;
    let mut block_start: Option<usize> = None;
    let mut offset = 0;

    for line in bundle.split_inclusive('\n') {
        if line.starts_with(BEGIN) {
            if let Some(prev) = block_start.replace(offset) {
                out.push_str(&bundle[prev..offset]);
            }
        } else if line.starts_with(END)
            && let Some(start) = block_start.take()
        {
            let block = &bundle[start..offset + line.len()];
            if remove.contains(block.trim_end()) {
                removed = true;
            } else {
                out.push_str(block);
            }
        } else if block_start.is_none() {
            out.push_str(line);
        }
        offset += line.len();
    }

    if let Some(start) = block_start {
        out.push_str(&bundle[start..]);
    }

    (out, removed)
}

/// The PEM blocks of `pem` that `bundle` does not already contain, in order
/// and without repeats.
///
/// Matching is per block, not on the whole PEM: the host CA set is shipped
/// in a different order on each boot, so the whole PEM never matches the
/// copy appended on an earlier boot even though every certificate in it does.
/// A `pem` with no PEM blocks is treated as one opaque block.
fn missing_pem_blocks<'a>(bundle: &str, pem: &'a str) -> Vec<&'a str> {
    let blocks = pem_blocks(pem);
    if blocks.is_empty() {
        return if bundle.contains(pem) {
            Vec::new()
        } else {
            vec![pem]
        };
    }

    let mut seen: HashSet<&str> = pem_blocks(bundle).into_iter().map(str::trim_end).collect();

    blocks
        .into_iter()
        .filter(|block| seen.insert(block.trim_end()))
        .collect()
}

/// Splits `pem` into its `-----BEGIN ...-----` / `-----END ...-----` blocks,
/// each including the newline that ends its END line when there is one.
fn pem_blocks(pem: &str) -> Vec<&str> {
    const BEGIN: &str = "-----BEGIN ";
    const END: &str = "-----END ";

    let mut blocks = Vec::new();
    let mut block_start: Option<usize> = None;
    let mut offset = 0;

    for line in pem.split_inclusive('\n') {
        if line.starts_with(BEGIN) {
            block_start = Some(offset);
        } else if line.starts_with(END)
            && let Some(start) = block_start.take()
        {
            blocks.push(&pem[start..offset + line.len()]);
        }
        offset += line.len();
    }

    blocks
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

    let replaced = write_temp(&tmp_path, path, contents).and_then(|()| fs::rename(&tmp_path, path));
    if replaced.is_err() {
        let _ = fs::remove_file(&tmp_path);
    }
    replaced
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
    match fs::metadata(path) {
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ca_cert_filenames_cover_both_extensions() {
        assert!(CA_CERT_FILENAMES.contains(&"microsandbox-ca.pem"));
        assert!(CA_CERT_FILENAMES.contains(&"microsandbox-ca.crt"));
    }

    #[test]
    fn copy_to_trust_dir_creates_missing_dir_with_mode() {
        let root = std::env::temp_dir().join(format!(
            "microsandbox-agentd-ca-test-{}",
            std::process::id()
        ));
        let dir = root.join("usr/local/share/ca-certificates");
        let _ = fs::remove_dir_all(&root);

        copy_to_trust_dir(&dir, "test pem", &["microsandbox-ca.crt"]);

        assert_eq!(
            fs::read_to_string(dir.join("microsandbox-ca.crt")).unwrap(),
            "test pem"
        );
        assert_eq!(
            fs::metadata(&dir).unwrap().permissions().mode() & 0o777,
            CA_TRUST_DIR_MODE
        );
        let _ = fs::remove_dir_all(&root);
    }

    fn bundle_test_root(name: &str) -> PathBuf {
        let root = std::env::temp_dir().join(format!(
            "microsandbox-agentd-bundle-{name}-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).unwrap();
        root
    }

    #[test]
    fn append_to_bundle_replaces_the_bundle_instead_of_rewriting_it() {
        let root = bundle_test_root("replace");
        let bundle = root.join("ca-certificates.crt");
        let old = root.join("old");
        fs::write(&bundle, "OLD CERTS").unwrap();
        // A second link to the old file shows it was never truncated.
        fs::hard_link(&bundle, &old).unwrap();

        let fallback = root.join("fallback.crt");
        append_to_bundle_at(
            "NEW CA\n",
            &[bundle.to_str().unwrap()],
            fallback.to_str().unwrap(),
        )
        .unwrap();

        assert_eq!(fs::read_to_string(&bundle).unwrap(), "OLD CERTS\nNEW CA\n");
        assert_eq!(fs::read_to_string(&old).unwrap(), "OLD CERTS");
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn append_to_bundle_skips_a_ca_already_in_the_bundle() {
        let root = bundle_test_root("idempotent");
        let bundle = root.join("ca-certificates.crt");
        fs::write(&bundle, "OLD CERTS\n").unwrap();

        let path = bundle.to_str().unwrap();
        let fallback = root.join("fallback.crt");
        append_to_bundle_at("NEW CA\n", &[path], fallback.to_str().unwrap()).unwrap();
        append_to_bundle_at("NEW CA\n", &[path], fallback.to_str().unwrap()).unwrap();

        assert_eq!(fs::read_to_string(&bundle).unwrap(), "OLD CERTS\nNEW CA\n");
        let _ = fs::remove_dir_all(&root);
    }

    fn cert(body: &str) -> String {
        format!("-----BEGIN CERTIFICATE-----\n{body}\n-----END CERTIFICATE-----\n")
    }

    #[test]
    fn append_to_bundle_skips_host_cas_shipped_in_a_different_order() {
        // The host CA set arrives in a different order on each boot (#2113),
        // so matching the whole PEM never hit and every boot appended it again.
        let root = bundle_test_root("reordered");
        let bundle = root.join("ca-certificates.crt");
        fs::write(&bundle, cert("MOZILLA")).unwrap();

        let path = bundle.to_str().unwrap();
        let fallback = root.join("fallback.crt");
        let (a, b) = (cert("HOST-A"), cert("HOST-B"));
        append_to_bundle_at(&format!("{a}{b}"), &[path], fallback.to_str().unwrap()).unwrap();
        let inode_after_first = fs::metadata(&bundle).unwrap().ino();

        append_to_bundle_at(&format!("{b}{a}"), &[path], fallback.to_str().unwrap()).unwrap();

        assert_eq!(
            fs::read_to_string(&bundle).unwrap(),
            format!("{}{a}{b}", cert("MOZILLA"))
        );
        assert_eq!(fs::metadata(&bundle).unwrap().ino(), inode_after_first);
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn append_to_bundle_adds_only_the_host_cas_the_bundle_lacks() {
        let root = bundle_test_root("partial");
        let bundle = root.join("ca-certificates.crt");
        let (shared, extra) = (cert("IN-BOTH"), cert("HOST-ONLY"));
        fs::write(
            &bundle,
            format!("# Comment mentioning -----BEGIN CERTIFICATE-----\n{shared}"),
        )
        .unwrap();

        let fallback = root.join("fallback.crt");
        append_to_bundle_at(
            &format!("{extra}{shared}"),
            &[bundle.to_str().unwrap()],
            fallback.to_str().unwrap(),
        )
        .unwrap();

        assert_eq!(
            fs::read_to_string(&bundle).unwrap(),
            format!("# Comment mentioning -----BEGIN CERTIFICATE-----\n{shared}{extra}")
        );
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn missing_pem_blocks_drops_repeats_and_keeps_an_unterminated_last_block() {
        let a = cert("A");
        let b_unterminated = cert("B").trim_end().to_string();
        let pem = format!("{a}{a}{b_unterminated}");

        assert_eq!(
            missing_pem_blocks("", &pem),
            vec![a.as_str(), b_unterminated.as_str()]
        );
        assert!(missing_pem_blocks(&format!("{a}{}", cert("B")), &pem).is_empty());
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

    #[test]
    fn replace_in_bundle_strips_previous_managed_ca_on_restore() {
        let root = bundle_test_root("replace-managed-ca");
        let trust_dir = root.join("usr/local/share/ca-certificates");
        let bundle = root.join("ca-certificates.crt");
        let system = cert("MOZILLA");
        let old_ca = cert("SOURCE-SANDBOX-CA");
        let new_ca = cert("CHILD-SANDBOX-CA");

        copy_to_trust_dir(&trust_dir, &old_ca, CA_CERT_FILENAMES);
        fs::write(&bundle, format!("# system bundle\n{system}{old_ca}")).unwrap();

        let previous = read_existing_trust_pems(&[trust_dir.to_str().unwrap()], CA_CERT_FILENAMES);
        assert_eq!(previous, vec![old_ca.clone()]);

        let path = bundle.to_str().unwrap();
        let fallback = root.join("fallback.crt");
        replace_in_bundle_at(&new_ca, &previous, &[path], fallback.to_str().unwrap()).unwrap();

        assert_eq!(
            fs::read_to_string(&bundle).unwrap(),
            format!("# system bundle\n{system}{new_ca}")
        );

        // Re-running with the same CA after trust dirs are updated must leave the inode untouched.
        copy_to_trust_dir(&trust_dir, &new_ca, CA_CERT_FILENAMES);
        let current = read_existing_trust_pems(&[trust_dir.to_str().unwrap()], CA_CERT_FILENAMES);
        let inode_before = fs::metadata(&bundle).unwrap().ino();
        replace_in_bundle_at(&new_ca, &current, &[path], fallback.to_str().unwrap()).unwrap();
        assert_eq!(fs::metadata(&bundle).unwrap().ino(), inode_before);
        let _ = fs::remove_dir_all(&root);
    }
}
