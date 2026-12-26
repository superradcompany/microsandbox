use super::*;
use crate::backends::passthroughfs::StatVirtualization;
use crate::backends::shared::stat_override::OVERRIDE_XATTR_KEY;

const LINUX_XATTR_CREATE: u32 = 0x1;
const LINUX_XATTR_REPLACE: u32 = 0x2;

#[test]
fn test_setxattr_create_flag_respects_existence() {
    let sb = TestSandbox::new();
    let (entry, _handle) = sb.fuse_create_root("xattr-create.txt").unwrap();
    let key = TestSandbox::cstr("user.flags");

    sb.fs
        .setxattr(sb.ctx(), entry.inode, &key, b"first", LINUX_XATTR_CREATE)
        .unwrap();
    TestSandbox::assert_errno(
        sb.fs
            .setxattr(sb.ctx(), entry.inode, &key, b"second", LINUX_XATTR_CREATE),
        LINUX_EEXIST,
    );
    match sb.fs.getxattr(sb.ctx(), entry.inode, &key, 64).unwrap() {
        GetxattrReply::Value(value) => assert_eq!(value, b"first"),
        GetxattrReply::Count(_) => panic!("expected Value, got Count"),
    }
}

#[test]
fn test_setxattr_replace_flag_requires_existing() {
    let sb = TestSandbox::new();
    let (entry, _handle) = sb.fuse_create_root("xattr-replace.txt").unwrap();
    let key = TestSandbox::cstr("user.flags");

    TestSandbox::assert_errno(
        sb.fs
            .setxattr(sb.ctx(), entry.inode, &key, b"value", LINUX_XATTR_REPLACE),
        LINUX_ENODATA,
    );
    sb.fs
        .setxattr(sb.ctx(), entry.inode, &key, b"first", 0)
        .unwrap();
    sb.fs
        .setxattr(sb.ctx(), entry.inode, &key, b"second", LINUX_XATTR_REPLACE)
        .unwrap();
    match sb.fs.getxattr(sb.ctx(), entry.inode, &key, 64).unwrap() {
        GetxattrReply::Value(value) => assert_eq!(value, b"second"),
        GetxattrReply::Count(_) => panic!("expected Value, got Count"),
    }
}

#[test]
fn test_setxattr_rejects_unknown_flags() {
    let sb = TestSandbox::new();
    let (entry, _handle) = sb.fuse_create_root("xattr-invalid-flags.txt").unwrap();
    let key = TestSandbox::cstr("user.flags");

    TestSandbox::assert_errno(
        sb.fs.setxattr(sb.ctx(), entry.inode, &key, b"value", 0x4),
        LINUX_EINVAL,
    );
}

#[test]
fn test_setxattr_getxattr_roundtrip() {
    let sb = TestSandbox::new();
    let (entry, _handle) = sb.fuse_create_root("xattr.txt").unwrap();
    let value = b"my_value";
    sb.fs
        .setxattr(
            sb.ctx(),
            entry.inode,
            &TestSandbox::cstr("user.test"),
            value,
            0,
        )
        .unwrap();
    let reply = sb
        .fs
        .getxattr(
            sb.ctx(),
            entry.inode,
            &TestSandbox::cstr("user.test"),
            value.len() as u32 + 16,
        )
        .unwrap();
    match reply {
        GetxattrReply::Value(v) => assert_eq!(&v[..], value),
        GetxattrReply::Count(_) => panic!("expected Value, got Count"),
    }
}

#[test]
fn test_user_xattrs_work_in_every_stat_virtualization_mode() {
    for stat_virtualization in [
        StatVirtualization::Strict,
        StatVirtualization::Relaxed,
        StatVirtualization::Off,
    ] {
        let sb = TestSandbox::with_config(|mut cfg| {
            cfg.stat_virtualization = stat_virtualization;
            cfg
        });
        let (entry, _handle) = sb.fuse_create_root("xattr.txt").unwrap();
        let key = TestSandbox::cstr("user.app_metadata");

        sb.fs
            .setxattr(sb.ctx(), entry.inode, &key, b"value", 0)
            .unwrap();

        let reply = sb.fs.getxattr(sb.ctx(), entry.inode, &key, 64).unwrap();
        assert!(matches!(reply, GetxattrReply::Value(value) if value == b"value"));

        sb.fs.removexattr(sb.ctx(), entry.inode, &key).unwrap();
    }
}

#[test]
fn test_host_xattr_namespaces_are_hidden_in_every_stat_virtualization_mode() {
    let protected_names = [
        "system.posix_acl_access",
        "system.posix_acl_default",
        "security.selinux",
        "security.capability",
        "trusted.example",
        "com.apple.quarantine",
        "user.msb",
        "user.msb.future",
        "user.overlay",
        "user.overlay.redirect",
    ];

    for stat_virtualization in [
        StatVirtualization::Strict,
        StatVirtualization::Relaxed,
        StatVirtualization::Off,
    ] {
        let sb = TestSandbox::with_config(|mut cfg| {
            cfg.stat_virtualization = stat_virtualization;
            cfg
        });
        let (entry, _handle) = sb.fuse_create_root("xattr.txt").unwrap();

        for name in protected_names {
            let key = TestSandbox::cstr(name);
            TestSandbox::assert_errno(
                sb.fs.setxattr(sb.ctx(), entry.inode, &key, b"value", 0),
                LINUX_EACCES,
            );
            // Reads see no such attribute: the guest kernel's execve reads
            // security.capability and fails the exec on any other error.
            TestSandbox::assert_errno(
                sb.fs.getxattr(sb.ctx(), entry.inode, &key, 64),
                LINUX_ENODATA,
            );
            TestSandbox::assert_errno(
                sb.fs.getxattr(sb.ctx(), entry.inode, &key, 0),
                LINUX_ENODATA,
            );
            TestSandbox::assert_errno(sb.fs.removexattr(sb.ctx(), entry.inode, &key), LINUX_EACCES);
        }
    }
}

#[test]
fn test_xattr_after_releasing_one_of_multiple_handles() {
    let sb = TestSandbox::new();
    let (entry, first) = sb.fuse_create_root("xattr.txt").unwrap();
    let second = sb.fuse_open(entry.inode, libc::O_RDWR as u32).unwrap();

    sb.fs
        .release(sb.ctx(), entry.inode, 0, first, false, false, None)
        .unwrap();
    sb.fs
        .setxattr(sb.ctx(), entry.inode, c"user.test", b"remaining", 0)
        .unwrap();
    let reply = sb
        .fs
        .getxattr(sb.ctx(), entry.inode, c"user.test", 64)
        .unwrap();
    assert!(matches!(reply, GetxattrReply::Value(value) if value == b"remaining"));

    sb.fs
        .release(sb.ctx(), entry.inode, 0, second, false, false, None)
        .unwrap();
    sb.fs
        .setxattr(sb.ctx(), entry.inode, c"user.test", b"reopened", 0)
        .unwrap();
    let reply = sb
        .fs
        .getxattr(sb.ctx(), entry.inode, c"user.test", 64)
        .unwrap();
    assert!(matches!(reply, GetxattrReply::Value(value) if value == b"reopened"));
}

#[test]
fn test_getxattr_size_query() {
    let sb = TestSandbox::new();
    let (entry, _handle) = sb.fuse_create_root("xattr.txt").unwrap();
    let value = b"hello_xattr";
    sb.fs
        .setxattr(
            sb.ctx(),
            entry.inode,
            &TestSandbox::cstr("user.test"),
            value,
            0,
        )
        .unwrap();
    // size=0 should return Count(value_len).
    let reply = sb
        .fs
        .getxattr(sb.ctx(), entry.inode, &TestSandbox::cstr("user.test"), 0)
        .unwrap();
    match reply {
        GetxattrReply::Count(n) => assert_eq!(n, value.len() as u32),
        GetxattrReply::Value(_) => panic!("expected Count, got Value"),
    }
}

#[test]
fn test_getxattr_nonexistent_key() {
    let sb = TestSandbox::new();
    let (entry, _handle) = sb.fuse_create_root("xattr.txt").unwrap();
    let result = sb.fs.getxattr(
        sb.ctx(),
        entry.inode,
        &TestSandbox::cstr("user.nonexistent"),
        256,
    );
    TestSandbox::assert_errno(result, LINUX_ENODATA);
}

#[test]
fn test_listxattr_custom_present() {
    let sb = TestSandbox::new();
    let (entry, _handle) = sb.fuse_create_root("xattr.txt").unwrap();
    sb.fs
        .setxattr(
            sb.ctx(),
            entry.inode,
            &TestSandbox::cstr("user.custom"),
            b"val",
            0,
        )
        .unwrap();
    let reply = sb.fs.listxattr(sb.ctx(), entry.inode, 4096).unwrap();
    match reply {
        ListxattrReply::Names(names) => {
            // Names are nul-separated.
            let name_list: Vec<&[u8]> =
                names.split(|&b| b == 0).filter(|s| !s.is_empty()).collect();
            assert!(
                name_list.iter().any(|n| *n == b"user.custom"),
                "user.custom should be in xattr list"
            );
        }
        ListxattrReply::Count(_) => panic!("expected Names, got Count"),
    }
}

#[test]
fn test_listxattr_hides_override() {
    let sb = TestSandbox::new();
    let (entry, _handle) = sb.fuse_create_root("xattr.txt").unwrap();
    // The create operation sets the override xattr internally.
    let reply = sb.fs.listxattr(sb.ctx(), entry.inode, 4096).unwrap();
    match reply {
        ListxattrReply::Names(names) => {
            let name_list: Vec<&[u8]> =
                names.split(|&b| b == 0).filter(|s| !s.is_empty()).collect();
            let override_key = OVERRIDE_XATTR_KEY.to_bytes();
            assert!(
                !name_list.contains(&override_key),
                "override xattr should be hidden from listing"
            );
        }
        ListxattrReply::Count(_) => panic!("expected Names, got Count"),
    }
}

#[test]
fn test_listxattr_size_query_hides_override() {
    let sb = TestSandbox::new();
    let (entry, _handle) = sb.fuse_create_root("xattr.txt").unwrap();
    // Set a custom xattr so we have something to list.
    sb.fs
        .setxattr(
            sb.ctx(),
            entry.inode,
            &TestSandbox::cstr("user.custom"),
            b"v",
            0,
        )
        .unwrap();

    // Get the filtered names (full query) and the size query independently.
    let names_reply = sb.fs.listxattr(sb.ctx(), entry.inode, 4096).unwrap();
    let count_reply = sb.fs.listxattr(sb.ctx(), entry.inode, 0).unwrap();

    let names = match names_reply {
        ListxattrReply::Names(n) => n,
        ListxattrReply::Count(_) => panic!("expected Names for non-zero size query"),
    };
    let count = match count_reply {
        ListxattrReply::Count(c) => c,
        ListxattrReply::Names(_) => panic!("expected Count for size=0 query"),
    };

    // The size-query count must exactly match the filtered names byte length.
    // If the size-query path leaked the hidden override xattr, count would
    // be larger than names.len() by at least override_key_bytes.
    assert_eq!(
        count as usize,
        names.len(),
        "size-query count must match filtered names length"
    );

    let exact_size_reply = sb.fs.listxattr(sb.ctx(), entry.inode, count).unwrap();
    match exact_size_reply {
        ListxattrReply::Names(exact_names) => assert_eq!(exact_names, names),
        ListxattrReply::Count(_) => panic!("expected Names for a non-zero exact-size query"),
    }
    TestSandbox::assert_errno(
        sb.fs.listxattr(sb.ctx(), entry.inode, count - 1),
        libc::ERANGE,
    );

    // Verify the override key is absent from the names list.
    let override_key = OVERRIDE_XATTR_KEY.to_bytes();
    let name_list: Vec<&[u8]> = names.split(|&b| b == 0).filter(|s| !s.is_empty()).collect();
    assert!(
        !name_list.contains(&override_key),
        "override xattr must not appear in filtered names"
    );

    // user.custom must be present.
    assert!(
        name_list.iter().any(|n| *n == b"user.custom"),
        "user.custom should be in the filtered names"
    );
}

#[test]
fn test_removexattr_works() {
    let sb = TestSandbox::new();
    let (entry, _handle) = sb.fuse_create_root("xattr.txt").unwrap();
    sb.fs
        .setxattr(
            sb.ctx(),
            entry.inode,
            &TestSandbox::cstr("user.removeme"),
            b"val",
            0,
        )
        .unwrap();
    sb.fs
        .removexattr(sb.ctx(), entry.inode, &TestSandbox::cstr("user.removeme"))
        .unwrap();
    let result = sb.fs.getxattr(
        sb.ctx(),
        entry.inode,
        &TestSandbox::cstr("user.removeme"),
        256,
    );
    assert!(result.is_err(), "removed xattr should not be accessible");
}

#[test]
fn test_setxattr_override_rejected() {
    let sb = TestSandbox::new();
    let (entry, _handle) = sb.fuse_create_root("xattr.txt").unwrap();
    let result = sb
        .fs
        .setxattr(sb.ctx(), entry.inode, OVERRIDE_XATTR_KEY, b"fake", 0);
    TestSandbox::assert_errno(result, LINUX_EACCES);
}

#[test]
fn test_getxattr_override_hidden() {
    let sb = TestSandbox::new();
    let (entry, _handle) = sb.fuse_create_root("xattr.txt").unwrap();
    let result = sb
        .fs
        .getxattr(sb.ctx(), entry.inode, OVERRIDE_XATTR_KEY, 256);
    TestSandbox::assert_errno(result, LINUX_ENODATA);
}

#[test]
fn test_removexattr_override_rejected() {
    let sb = TestSandbox::new();
    let (entry, _handle) = sb.fuse_create_root("xattr.txt").unwrap();
    let result = sb.fs.removexattr(sb.ctx(), entry.inode, OVERRIDE_XATTR_KEY);
    TestSandbox::assert_errno(result, LINUX_EACCES);
}

#[test]
fn test_setxattr_init_rejected() {
    let sb = TestSandbox::new();
    let result = sb.fs.setxattr(
        sb.ctx(),
        INIT_INODE,
        &TestSandbox::cstr("user.test"),
        b"value",
        0,
    );
    TestSandbox::assert_errno(result, LINUX_EACCES);
}

#[test]
fn test_getxattr_init_enodata() {
    let sb = TestSandbox::new();
    let result = sb
        .fs
        .getxattr(sb.ctx(), INIT_INODE, &TestSandbox::cstr("user.test"), 256);
    TestSandbox::assert_errno(result, LINUX_ENODATA);
}

#[test]
fn test_listxattr_init_empty() {
    let sb = TestSandbox::new();

    match sb.fs.listxattr(sb.ctx(), INIT_INODE, 0).unwrap() {
        ListxattrReply::Count(count) => assert_eq!(count, 0),
        ListxattrReply::Names(_) => panic!("expected Count for size=0 query"),
    }

    match sb.fs.listxattr(sb.ctx(), INIT_INODE, 256).unwrap() {
        ListxattrReply::Names(names) => assert!(names.is_empty()),
        ListxattrReply::Count(_) => panic!("expected Names for non-zero size query"),
    }
}

#[test]
fn test_removexattr_init_rejected() {
    let sb = TestSandbox::new();
    let result = sb
        .fs
        .removexattr(sb.ctx(), INIT_INODE, &TestSandbox::cstr("user.test"));
    TestSandbox::assert_errno(result, LINUX_EACCES);
}

#[test]
#[cfg(target_os = "macos")]
fn test_symlink_xattr_roundtrip() {
    let sb = TestSandbox::new();
    let entry = sb
        .fs
        .symlink(
            sb.ctx(),
            &TestSandbox::cstr("/target/path"),
            ROOT_INODE,
            &TestSandbox::cstr("xattr-link"),
            Extensions::default(),
        )
        .unwrap();
    let key = TestSandbox::cstr("user.linkattr");
    let value = b"link-value";

    sb.fs
        .setxattr(sb.ctx(), entry.inode, &key, value, 0)
        .unwrap();

    match sb.fs.getxattr(sb.ctx(), entry.inode, &key, 256).unwrap() {
        GetxattrReply::Value(v) => assert_eq!(&v[..], value),
        GetxattrReply::Count(_) => panic!("expected Value, got Count"),
    }

    match sb.fs.listxattr(sb.ctx(), entry.inode, 4096).unwrap() {
        ListxattrReply::Names(names) => {
            let name_list: Vec<&[u8]> =
                names.split(|&b| b == 0).filter(|s| !s.is_empty()).collect();
            assert!(
                name_list.iter().any(|n| *n == b"user.linkattr"),
                "user.linkattr should be in xattr list"
            );
        }
        ListxattrReply::Count(_) => panic!("expected Names, got Count"),
    }

    sb.fs.removexattr(sb.ctx(), entry.inode, &key).unwrap();
    TestSandbox::assert_errno(
        sb.fs.getxattr(sb.ctx(), entry.inode, &key, 256),
        LINUX_ENODATA,
    );
}
