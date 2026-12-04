//! Convert admitted managed disk aliases before exposing writable execution storage.
//!
//! Each replacement is an independent inode with unchanged contents and pathname. A crash
//! between replacements is retryable; admission never launches until every outside alias is gone.
//! Direct mode and explicitly shared user bind/disk resources do not enter this path.

use std::collections::BTreeSet;
use std::fs::{File, OpenOptions};
use std::io;
use std::os::fd::AsFd;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

use microsandbox_utils::inode_links::{inspect, open_beneath, same_generation};

use crate::sandbox::SandboxConfig;

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

/// The caller retains stopped lifecycle/transition and creation-storage ownership. Run this
/// before any descriptor pins or disk locks are acquired for the upcoming runtime.
pub(super) fn prepare(config: &SandboxConfig, sandbox: &Path) -> io::Result<()> {
    let root = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(sandbox)?;
    let mut admitted = BTreeSet::from([PathBuf::from("upper.ext4"), PathBuf::from("rootfs.raw")]);
    if let Some(chain) =
        microsandbox_runtime::checkpoint::load_runtime_owned_root_chain(&sandbox.join("runtime"))
            .map_err(io::Error::other)?
    {
        for layer in chain.layers {
            admitted.insert(confined(sandbox, &layer.path)?);
        }
    }
    for layer in config
        .snapshot_upper_layers
        .iter()
        .chain(&config.snapshot_root_layer_sources)
    {
        if layer.path.starts_with(sandbox) {
            admitted.insert(confined(sandbox, &layer.path)?);
        }
    }
    for mount in &config.spec.mounts {
        let microsandbox_types::VolumeMount::Owned {
            guest,
            storage: microsandbox_types::OwnedVolumeStorage::Disk { .. },
            ..
        } = mount
        else {
            continue;
        };
        let id = microsandbox_types::owned_volume_mount_id(guest);
        admitted.insert(Path::new("owned-volumes").join(&id).join("disk.raw"));
        if let Some(chain) = microsandbox_runtime::checkpoint::load_runtime_owned_disk_chain(
            &sandbox.join("runtime"),
            &id,
        )
        .map_err(io::Error::other)?
        {
            for layer in chain.layers {
                admitted.insert(confined(sandbox, &layer.path)?);
            }
        }
    }
    detach(&root, sandbox, &admitted)?;
    microsandbox_utils::inode_links::validate(root.as_fd())
}

fn confined(root: &Path, path: &Path) -> io::Result<PathBuf> {
    let relative = path.strip_prefix(root).map_err(io::Error::other)?;
    if relative
        .components()
        .any(|part| !matches!(part, std::path::Component::Normal(_)))
    {
        return Err(io::Error::other(
            "managed disk path escapes execution storage",
        ));
    }
    Ok(relative.into())
}

fn closure_member(path: &Path) -> bool {
    matches!(
        path.components()
            .next()
            .and_then(|part| part.as_os_str().to_str()),
        Some("checkpoints" | "checkpoint-store" | ".checkpoint-restore" | ".branch-restore")
    )
}

fn detach(root: &File, path: &Path, admitted: &BTreeSet<PathBuf>) -> io::Result<()> {
    let groups = inspect(root.as_fd())?;
    // Validate every group before changing any entry. Unknown aliases (especially user data)
    // are errors, not authorization to rewrite host files or alter guest hardlink semantics.
    for group in groups.values().filter(|group| !group.contained()) {
        if group
            .paths
            .iter()
            .any(|member| !admitted.contains(member) && !closure_member(member))
        {
            return Err(io::Error::other(
                "unrecognized external execution-storage alias",
            ));
        }
    }
    for group in groups.values().filter(|group| !group.contained()) {
        for member in &group.paths {
            let source = open_beneath(root.as_fd(), member, libc::O_RDONLY)?;
            let before = source.metadata()?;
            if (
                before.dev(),
                before.ino(),
                before.len(),
                before.mtime(),
                before.mtime_nsec(),
            ) != (
                group.metadata.dev(),
                group.metadata.ino(),
                group.metadata.len(),
                group.metadata.mtime(),
                group.metadata.mtime_nsec(),
            ) {
                return Err(io::Error::other(
                    "managed ancestor changed before detachment",
                ));
            }
            let parent = member
                .parent()
                .filter(|parent| !parent.as_os_str().is_empty());
            let directory = match parent {
                Some(parent) => {
                    open_beneath(root.as_fd(), parent, libc::O_RDONLY | libc::O_DIRECTORY)?
                }
                None => root.try_clone()?,
            };
            // The directory pin survives pathname substitution. No path in the source
            // journal is followed again for the replacement or its durability barrier.
            let directory_path = PathBuf::from(format!(
                "/proc/self/fd/{}",
                std::os::fd::AsRawFd::as_raw_fd(&directory)
            ));
            let temporary = tempfile::NamedTempFile::new_in(&directory_path)?;
            microsandbox_utils::copy::copy_exact_file_extent(
                &source,
                temporary.as_file(),
                before.len(),
            )?;
            if !same_generation(&before, &source.metadata()?) {
                return Err(io::Error::other(
                    "managed ancestor changed during detachment",
                ));
            }
            temporary
                .as_file()
                .set_permissions(std::fs::Permissions::from_mode(before.mode() & 0o777))?;
            temporary.as_file().sync_all()?;
            let current = open_beneath(root.as_fd(), member, libc::O_PATH)?.metadata()?;
            if !same_generation(&before, &current) {
                return Err(io::Error::other(
                    "managed ancestor pathname changed during detachment",
                ));
            }
            let destination =
                directory_path.join(member.file_name().expect("inspected regular file"));
            temporary
                .persist(&destination)
                .map_err(|error| error.error)?;
            directory.sync_all()?;
        }
    }
    // Ensure the retained root still denotes the actual launch directory. Callers already
    // hold namespace ownership; this also catches accidental use of a stale preparation root.
    let current = std::fs::symlink_metadata(path)?;
    let pinned = root.metadata()?;
    if (current.dev(), current.ino()) != (pinned.dev(), pinned.ino()) {
        return Err(io::Error::other(
            "execution directory changed during detachment",
        ));
    }
    Ok(())
}

//--------------------------------------------------------------------------------------------------
// Tests
//--------------------------------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn managed_external_ancestors_detach_without_changing_contained_links() {
        let tree = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        let disk = tree.path().join("upper.ext4");
        std::fs::write(&disk, b"saved").unwrap();
        std::fs::hard_link(&disk, outside.path().join("disk")).unwrap();
        std::fs::write(tree.path().join("guest-one"), b"guest").unwrap();
        std::fs::hard_link(tree.path().join("guest-one"), tree.path().join("guest-two")).unwrap();
        let root = File::open(tree.path()).unwrap();
        let admitted = BTreeSet::from([PathBuf::from("upper.ext4")]);
        detach(&root, tree.path(), &admitted).unwrap();
        microsandbox_utils::inode_links::validate(root.as_fd()).unwrap();
        std::fs::write(outside.path().join("disk"), b"other").unwrap();
        assert_eq!(std::fs::read(disk).unwrap(), b"saved");
        assert_eq!(
            std::fs::metadata(tree.path().join("guest-one"))
                .unwrap()
                .ino(),
            std::fs::metadata(tree.path().join("guest-two"))
                .unwrap()
                .ino()
        );
    }

    #[test]
    fn unknown_external_alias_fails_before_any_replacement() {
        let tree = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        for name in ["upper.ext4", "user-file"] {
            std::fs::write(tree.path().join(name), b"saved").unwrap();
            std::fs::hard_link(tree.path().join(name), outside.path().join(name)).unwrap();
        }
        let root = File::open(tree.path()).unwrap();
        assert!(detach(&root, tree.path(), &BTreeSet::from(["upper.ext4".into()])).is_err());
        assert_eq!(
            std::fs::metadata(tree.path().join("upper.ext4"))
                .unwrap()
                .nlink(),
            2
        );
    }
}
