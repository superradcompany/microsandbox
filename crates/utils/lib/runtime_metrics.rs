//! Shared layout and cleanup for per-sandbox private runtime metrics files.
//!
//! The SDK installs these files beneath `run/runtime-metrics/<name>` on Linux,
//! while runtime lifecycle maintenance and SDK removal paths delete them. Keep
//! the path derivation and idempotent removal in one place so cleanup cannot
//! drift from the writer.

use std::path::{Path, PathBuf};

//--------------------------------------------------------------------------------------------------
// Constants
//--------------------------------------------------------------------------------------------------

/// Subdirectory under the runtime run directory holding private metrics files.
pub const SUBDIR: &str = "runtime-metrics";

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

/// Directory containing private per-sandbox metrics files for `run_dir`.
pub fn directory(run_dir: &Path) -> PathBuf {
    run_dir.join(SUBDIR)
}

/// Path of a sandbox's private metrics file under `run_dir`.
pub fn path(run_dir: &Path, sandbox_name: &str) -> PathBuf {
    directory(run_dir).join(sandbox_name)
}

/// Remove a sandbox's private metrics file if present.
///
/// `remove_file` unlinks symbolic links instead of following their targets.
/// A missing file is success so cleanup remains idempotent across retries.
pub fn remove_file(run_dir: &Path, sandbox_name: &str) -> std::io::Result<()> {
    match std::fs::remove_file(path(run_dir, sandbox_name)) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error),
    }
}

//--------------------------------------------------------------------------------------------------
// Tests
//--------------------------------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn path_is_scoped_to_runtime_metrics_directory() {
        assert_eq!(
            path(Path::new("/tmp/home/run"), "demo"),
            PathBuf::from("/tmp/home/run/runtime-metrics/demo")
        );
        assert_eq!(
            directory(Path::new("/tmp/home/run")),
            PathBuf::from("/tmp/home/run/runtime-metrics")
        );
    }

    #[test]
    fn remove_file_deletes_only_the_named_sandbox_and_is_idempotent() {
        let dir = tempfile::tempdir().unwrap();
        let run_dir = dir.path().join("run");
        let first = path(&run_dir, "first");
        let second = path(&run_dir, "second");
        std::fs::create_dir_all(first.parent().unwrap()).unwrap();
        std::fs::write(&first, b"first metrics").unwrap();
        std::fs::write(&second, b"second metrics").unwrap();

        remove_file(&run_dir, "first").unwrap();
        assert!(!first.exists());
        assert_eq!(std::fs::read(&second).unwrap(), b"second metrics");
        remove_file(&run_dir, "first").unwrap();
    }

    #[test]
    #[cfg(unix)]
    fn remove_file_unlinks_a_symbolic_link_without_touching_its_target() {
        let dir = tempfile::tempdir().unwrap();
        let run_dir = dir.path().join("run");
        let target = dir.path().join("target");
        std::fs::write(&target, b"keep").unwrap();
        let link = path(&run_dir, "linked");
        std::fs::create_dir_all(link.parent().unwrap()).unwrap();
        std::os::unix::fs::symlink(&target, &link).unwrap();

        remove_file(&run_dir, "linked").unwrap();
        assert!(std::fs::symlink_metadata(&link).is_err());
        assert_eq!(std::fs::read(&target).unwrap(), b"keep");
    }
}
