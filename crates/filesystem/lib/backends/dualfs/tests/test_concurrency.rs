use super::*;

#[test]
fn test_concurrent_lookups_same_file() {
    let sb = DualFsTestSandbox::with_backend_b(|b| {
        memfs_create_file(b, 1, "shared.txt", b"shared");
    });

    // Do one lookup first to register the dentry, then concurrent lookups
    // should all see the same guest inode.
    let first = sb.lookup_root("shared.txt").unwrap();

    std::thread::scope(|s| {
        let sb = &sb;
        let mut handles = Vec::new();
        for _ in 0..8 {
            handles.push(s.spawn(move || sb.lookup_root("shared.txt").unwrap()));
        }
        let inodes: Vec<u64> = handles
            .into_iter()
            .map(|h| h.join().unwrap().inode)
            .collect();
        // All should get the same guest inode as the first lookup.
        assert!(
            inodes.iter().all(|&i| i == first.inode),
            "all lookups should return same guest inode"
        );
    });
}

#[test]
fn test_concurrent_materialization() {
    let sb = DualFsTestSandbox::with_backend_b(|b| {
        memfs_create_file(b, 1, "race.txt", b"concurrent data");
    });
    let entry = sb.lookup_root("race.txt").unwrap();
    let inode = entry.inode;

    std::thread::scope(|s| {
        let sb = &sb;
        let mut handles = Vec::new();
        for _ in 0..8 {
            handles.push(s.spawn(move || sb.fuse_open(inode, libc::O_RDWR as u32)));
        }
        for h in handles {
            let result = h.join().unwrap();
            if let Ok(handle) = result {
                sb.fs
                    .release(
                        DualFsTestSandbox::ctx(),
                        inode,
                        0,
                        handle,
                        false,
                        false,
                        None,
                    )
                    .unwrap();
            }
        }
    });

    // File should still be readable.
    let handle = sb.fuse_open(inode, libc::O_RDONLY as u32).unwrap();
    let data = sb.fuse_read(inode, handle, 4096, 0).unwrap();
    assert_eq!(&data[..], b"concurrent data");
    sb.fs
        .release(
            DualFsTestSandbox::ctx(),
            inode,
            0,
            handle,
            false,
            false,
            None,
        )
        .unwrap();
}

#[test]
fn test_concurrent_creates_different_files() {
    let sb = DualFsTestSandbox::new();

    std::thread::scope(|s| {
        let sb = &sb;
        let mut handles = Vec::new();
        for i in 0..8 {
            handles.push(s.spawn(move || {
                let name = format!("concurrent_{i}.txt");
                sb.fuse_create_root(&name).unwrap()
            }));
        }
        let inodes: Vec<u64> = handles
            .into_iter()
            .map(|h| {
                let (entry, handle) = h.join().unwrap();
                sb.fs
                    .release(
                        DualFsTestSandbox::ctx(),
                        entry.inode,
                        0,
                        handle,
                        false,
                        false,
                        None,
                    )
                    .unwrap();
                entry.inode
            })
            .collect();
        // All inodes should be unique.
        let mut sorted = inodes.clone();
        sorted.sort();
        sorted.dedup();
        assert_eq!(sorted.len(), inodes.len(), "all inodes should be unique");
    });

    // Verify all files exist.
    for i in 0..8 {
        let name = format!("concurrent_{i}.txt");
        let entry = sb.lookup_root(&name).unwrap();
        assert!(
            entry.inode >= 3,
            "created file {name} should be discoverable"
        );
    }
}

#[test]
fn test_concurrent_readdir_during_create() {
    let sb = DualFsTestSandbox::new();

    std::thread::scope(|s| {
        let sb = &sb;
        // Thread A: readdir loop.
        s.spawn(move || {
            for _ in 0..5 {
                if let Ok(handle) = sb.fuse_opendir(ROOT_INODE) {
                    let _ = sb
                        .fs
                        .readdir(DualFsTestSandbox::ctx(), ROOT_INODE, handle, 65536, 0);
                    let _ = sb
                        .fs
                        .releasedir(DualFsTestSandbox::ctx(), ROOT_INODE, 0, handle);
                }
            }
        });
        // Thread B: create files.
        for i in 0..5 {
            s.spawn(move || {
                let name = format!("conc_create_{i}.txt");
                let _ = sb.fuse_create_root(&name);
            });
        }
    });

    // After all creates, every file should be discoverable.
    for i in 0..5 {
        let name = format!("conc_create_{i}.txt");
        let entry = sb.lookup_root(&name).unwrap();
        assert!(
            entry.inode >= 3,
            "created file {name} should be discoverable after concurrent readdir"
        );
    }
}

#[test]
fn test_concurrent_policy_plan() {
    // Verify that calling policy.plan() concurrently doesn't crash.
    let sb = DualFsTestSandbox::new();
    // Create some files first.
    for i in 0..4 {
        sb.create_file_with_content(ROOT_INODE, &format!("pre_{i}.txt"), b"data")
            .unwrap();
    }

    std::thread::scope(|s| {
        let sb = &sb;
        for i in 0..8 {
            s.spawn(move || {
                // Each thread does lookup (which invokes policy.plan()).
                let name = format!("pre_{}.txt", i % 4);
                let _ = sb.lookup_root(&name);
            });
        }
    });

    // No crash or deadlock means success.
    let entry = sb.lookup_root("pre_0.txt").unwrap();
    assert!(
        entry.inode >= 3,
        "filesystem should be functional after concurrent plans"
    );
}

#[test]
fn test_concurrent_cross_shard_rename_exchange() {
    let sb = DualFsTestSandbox::new();
    // Create 4 pairs of directories where each pair hashes to two distinct dentry shards (mod 64).
    let mut pairs = Vec::with_capacity(4);
    let mut next_id = 0u32;
    for _ in 0..4 {
        let dir_a = sb.fuse_mkdir_root(&format!("exch_a_{next_id}")).unwrap();
        next_id += 1;
        let mut dir_b = sb.fuse_mkdir_root(&format!("exch_b_{next_id}")).unwrap();
        next_id += 1;
        while (dir_b.inode & 63) == (dir_a.inode & 63) {
            dir_b = sb.fuse_mkdir_root(&format!("exch_b_{next_id}")).unwrap();
            next_id += 1;
        }
        let (fa, _) = sb.fuse_create(dir_a.inode, "left", 0o644).unwrap();
        let (fb, _) = sb.fuse_create(dir_b.inode, "right", 0o644).unwrap();
        pairs.push((dir_a.inode, dir_b.inode, fa.inode, fb.inode));
    }

    let fs = &sb.fs;
    let left = DualFsTestSandbox::cstr("left");
    let right = DualFsTestSandbox::cstr("right");
    let left = &left;
    let right = &right;

    // 4 threads concurrently run 64 RENAME_EXCHANGE ops on disjoint cross-shard pairs.
    std::thread::scope(|s| {
        for &(dir_a, dir_b, _, _) in &pairs {
            s.spawn(move || {
                for _ in 0..64 {
                    fs.rename(
                        DualFsTestSandbox::ctx(),
                        dir_a,
                        left,
                        dir_b,
                        right,
                        2, // RENAME_EXCHANGE
                    )
                    .unwrap();
                }
            });
        }
    });

    // Even number of swaps (64) restores each inode to its original directory.
    for (dir_a, dir_b, ino_a, ino_b) in pairs {
        assert_eq!(sb.lookup(dir_a, "left").unwrap().inode, ino_a);
        assert_eq!(sb.lookup(dir_b, "right").unwrap().inode, ino_b);
    }
}

#[test]
fn test_concurrent_reads_during_copy_up_transition() {
    use super::super::types::{BackendId, FileKind, GuestNode, NodeState};
    use std::sync::atomic::{AtomicBool, Ordering};

    let node = GuestNode::new_single_backend(
        42,
        FileKind::RegularFile,
        1,
        ROOT_INODE,
        b"raced.bin".to_vec(),
        BackendId::BackendB,
        77,
    );

    let done = AtomicBool::new(false);
    std::thread::scope(|s| {
        let node = &node;
        let done = &done;
        for _ in 0..4 {
            s.spawn(move || {
                while !done.load(Ordering::Acquire) {
                    let (_, ino) = node.resolve_active_backend();
                    assert_ne!(ino, 0, "concurrent reader observed zeroed child inode");
                    match node.snapshot_state() {
                        NodeState::BackendB {
                            backend_b_inode, ..
                        } => assert_ne!(backend_b_inode, 0),
                        NodeState::BackendA {
                            backend_a_inode, ..
                        } => assert_ne!(backend_a_inode, 0),
                        other => panic!("unexpected node state during copy-up: {other:?}"),
                    }
                }
            });
        }

        let _guard = node.copy_up_lock.lock().unwrap();
        for i in 0..2_000u64 {
            node.transition_to_backend(BackendId::BackendB, 77, BackendId::BackendA, 100 + i);
            node.transition_to_backend(BackendId::BackendA, 100 + i, BackendId::BackendB, 200 + i);
        }
        done.store(true, Ordering::Release);
    });

    let (backend, ino) = node.resolve_active_backend();
    assert_eq!(backend, BackendId::BackendB);
    assert_ne!(ino, 0);
}

#[test]
fn test_concurrent_warm_readdir_for_each_shared_handle() {
    let sb = DualFsTestSandbox::new();
    for i in 0..32 {
        sb.create_file_with_content(ROOT_INODE, &format!("warm_{i:02}.txt"), b"x")
            .unwrap();
    }

    let handle = sb.fuse_opendir(ROOT_INODE).unwrap();
    // Warm snapshot once.
    let mut expected = Vec::new();
    sb.fs
        .readdir_for_each(
            DualFsTestSandbox::ctx(),
            ROOT_INODE,
            handle,
            65536,
            0,
            &mut |de| {
                expected.push((de.ino, de.offset, de.name.to_vec()));
                Ok(1)
            },
        )
        .unwrap();
    assert!(expected.len() >= 34); // ., .., init.krun + 32 files

    let fs = &sb.fs;
    std::thread::scope(|s| {
        for t in 0..4 {
            let expected = &expected;
            s.spawn(move || {
                let start_offset = (t * 8) as u64;
                for _ in 0..100 {
                    let mut got = Vec::new();
                    fs.readdir_for_each(
                        DualFsTestSandbox::ctx(),
                        ROOT_INODE,
                        handle,
                        65536,
                        start_offset,
                        &mut |de| {
                            got.push((de.ino, de.offset, de.name.to_vec()));
                            Ok(1)
                        },
                    )
                    .unwrap();
                    let skip = (start_offset as usize).min(expected.len());
                    assert_eq!(got.as_slice(), &expected[skip..]);
                }
            });
        }
    });

    sb.fs
        .releasedir(DualFsTestSandbox::ctx(), ROOT_INODE, 0, handle)
        .unwrap();
}
