use std::fs::{self, File};
use std::os::unix::fs::symlink;

use super::*;

//--------------------------------------------------------------------------------------------------
// Tests
//--------------------------------------------------------------------------------------------------

// Mutable data fixtures deliberately exercise only namespace binding. Production construction
// additionally passes complete descriptor/content admission in PrivateRootPlan::prepare.
fn data_plan(file: &File) -> PrivateRootPlan {
    let identity = stat(file.as_fd()).unwrap();
    PrivateRootPlan {
        projections: vec![Projection {
            slot: 1,
            source: file.as_fd().try_clone_to_owned().unwrap(),
            target: c"cap/1".to_owned(),
            directory: false,
            read_only: false,
            executable: false,
            device: identity.st_dev,
            inode: identity.st_ino,
            memory_overlay: false,
        }],
    }
}

#[test]
fn namespace_source_uses_exact_inode_with_path_only_access() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("source");
    fs::write(&path, b"data").unwrap();
    let file = File::open(&path).unwrap();
    let plan = data_plan(&file)
        .in_current_mount_namespace(&[NamespaceMountSource {
            slot: 1,
            path: &path,
        }])
        .unwrap();
    let source = plan.projections[0].source.as_fd();
    let flags = unsafe { libc::fcntl(source.as_raw_fd(), libc::F_GETFL) };
    assert_ne!(flags & libc::O_PATH, 0);
    assert_ne!(
        unsafe { libc::fcntl(source.as_raw_fd(), libc::F_GETFD) } & libc::FD_CLOEXEC,
        0
    );
    assert_eq!(
        stat(source).unwrap().st_ino,
        stat(file.as_fd()).unwrap().st_ino
    );
}

#[test]
fn namespace_source_rejects_substitution_even_with_identical_bytes() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("source");
    fs::write(&path, b"same").unwrap();
    let file = File::open(&path).unwrap();
    let renamed = directory.path().join("retained");
    fs::rename(&path, &renamed).unwrap();
    fs::write(&path, b"same").unwrap();
    assert!(
        data_plan(&file)
            .in_current_mount_namespace(&[NamespaceMountSource {
                slot: 1,
                path: &path
            }])
            .is_err()
    );
    data_plan(&file)
        .in_current_mount_namespace(&[NamespaceMountSource {
            slot: 1,
            path: &renamed,
        }])
        .unwrap();
}

#[test]
fn namespace_sources_reject_links_parent_components_and_wrong_slot_sets() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("source");
    fs::write(&path, b"data").unwrap();
    let file = File::open(&path).unwrap();
    let link = directory.path().join("link");
    symlink(&path, &link).unwrap();
    let parent_link = directory.path().join("parent-link");
    symlink(directory.path(), &parent_link).unwrap();
    for invalid in [
        link,
        parent_link.join("source"),
        directory.path().join("../source"),
        "/dev/null".into(),
        "relative".into(),
        "/".into(),
    ] {
        assert!(
            data_plan(&file)
                .in_current_mount_namespace(&[NamespaceMountSource {
                    slot: 1,
                    path: &invalid
                }])
                .is_err(),
            "accepted {}",
            invalid.display()
        );
    }
    assert!(data_plan(&file).in_current_mount_namespace(&[]).is_err());
    assert!(
        data_plan(&file)
            .in_current_mount_namespace(&[NamespaceMountSource {
                slot: 2,
                path: &path
            }])
            .is_err()
    );
    assert!(
        data_plan(&file)
            .in_current_mount_namespace(&[
                NamespaceMountSource {
                    slot: 1,
                    path: &path
                },
                NamespaceMountSource {
                    slot: 1,
                    path: &path
                },
            ])
            .is_err()
    );
}

#[test]
fn staging_must_be_empty_and_limits_finite() {
    let directory = tempfile::tempdir().unwrap();
    let fd = File::open(directory.path()).unwrap();
    require_empty(fd.as_fd()).unwrap();
    fs::write(directory.path().join("unrelated"), b"preserve").unwrap();
    assert!(require_empty(fd.as_fd()).is_err());
    assert_eq!(
        fs::read(directory.path().join("unrelated")).unwrap(),
        b"preserve"
    );
    let limits = PrivateRootLimits {
        root_bytes: 4096,
        temporary_bytes: 4096,
        run_bytes: 4096,
        inodes: 128,
    };
    validate_limits(limits).unwrap();
    for invalid in [
        PrivateRootLimits {
            root_bytes: 0,
            ..limits
        },
        PrivateRootLimits {
            temporary_bytes: u64::MAX,
            ..limits
        },
        PrivateRootLimits {
            inodes: u32::MAX,
            ..limits
        },
    ] {
        assert!(validate_limits(invalid).is_err());
    }
}

#[test]
fn private_target_resolution_rejects_symlinks_and_parent_escape() {
    let directory = tempfile::tempdir().unwrap();
    let fd = File::open(directory.path()).unwrap();
    symlink("/", directory.path().join("escape")).unwrap();
    assert!(open_beneath(fd.as_fd(), c"escape", true).is_err());
    assert!(open_beneath(fd.as_fd(), c"../", true).is_err());
    assert!(open_beneath(fd.as_fd(), c"/", true).is_err());
    make_target(fd.as_fd(), c"nested/file", false).unwrap();
    assert!(make_target(fd.as_fd(), c"nested/file", false).is_err());
    assert!(make_target(fd.as_fd(), c"escape/outside", false).is_err());
}

#[test]
fn ordinary_process_cannot_enter_private_root() {
    assert_ne!(
        unsafe { libc::getpid() },
        1,
        "test requires an ordinary host test process"
    );
    let directory = tempfile::tempdir().unwrap();
    let fd = File::open(directory.path()).unwrap();
    let limits = PrivateRootLimits {
        root_bytes: 4096,
        temporary_bytes: 4096,
        run_bytes: 4096,
        inodes: 128,
    };
    // Deliberate precondition rejection happens before ANY mount/chdir operation.
    let cwd = std::env::current_dir().unwrap();
    assert!(
        unsafe {
            PrivateRootPlan {
                projections: vec![],
            }
            .enter(fd.into(), limits)
        }
        .is_err()
    );
    assert_eq!(std::env::current_dir().unwrap(), cwd);
    assert_eq!(fs::read_dir(directory.path()).unwrap().count(), 0);
}
