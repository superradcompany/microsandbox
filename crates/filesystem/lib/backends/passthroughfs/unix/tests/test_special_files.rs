//! Host special files must never block the filesystem worker.

use std::{os::unix::ffi::OsStrExt, sync::mpsc, time::Duration};

use super::*;
use crate::backends::passthroughfs::StatVirtualization;

const MODES: [StatVirtualization; 3] = [
    StatVirtualization::Strict,
    StatVirtualization::Relaxed,
    StatVirtualization::Off,
];

fn host_mkfifo(sb: &TestSandbox, name: &str) -> PathBuf {
    let path = sb.root.join(name);
    let cpath = CString::new(path.as_os_str().as_bytes()).unwrap();
    assert_eq!(unsafe { libc::mkfifo(cpath.as_ptr(), 0o644) }, 0);
    path
}

/// Run one request and fail instead of hanging when it waits for the FIFO's other end.
fn without_blocking<T: Send>(fifo: &Path, request: impl FnOnce() -> T + Send) -> T {
    std::thread::scope(|scope| {
        let (tx, rx) = mpsc::channel();
        scope.spawn(move || tx.send(request()));
        rx.recv_timeout(Duration::from_secs(5)).unwrap_or_else(|_| {
            // Opening both ends releases the blocked thread so the scope can finish.
            let _peer = std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .open(fifo)
                .unwrap();
            let _ = rx.recv();
            panic!("request blocked on a host FIFO");
        })
    })
}

#[test]
fn test_setattr_on_host_fifo_does_not_block() {
    for mode in MODES {
        let sb = TestSandbox::with_config(|mut cfg| {
            cfg.stat_virtualization = mode;
            cfg
        });
        let fifo = host_mkfifo(&sb, "pipe");
        let entry = sb.lookup_root("pipe").unwrap();

        let mut attr: stat64 = unsafe { std::mem::zeroed() };
        attr.st_mode = 0o600 as _;
        let chmod = without_blocking(&fifo, || {
            sb.fs
                .setattr(sb.ctx(), entry.inode, attr, None, SetattrValid::MODE)
        });
        if mode == StatVirtualization::Off {
            assert_eq!(chmod.unwrap().0.st_mode & 0o777, 0o600);
        } else {
            // Linux does not support the override's `user.*` xattr on special files.
            TestSandbox::assert_errno(chmod, libc::EPERM);
        }

        attr.st_mtime = 1_000_000;
        let (st, _) = without_blocking(&fifo, || {
            sb.fs
                .setattr(sb.ctx(), entry.inode, attr, None, SetattrValid::MTIME)
        })
        .unwrap();
        assert_eq!(st.st_mtime, 1_000_000, "{mode:?}");
    }
}

#[test]
fn test_listxattr_on_host_fifo_does_not_block() {
    let sb = TestSandbox::new();
    let fifo = host_mkfifo(&sb, "pipe");
    let entry = sb.lookup_root("pipe").unwrap();

    without_blocking(&fifo, || {
        sb.fs.listxattr(sb.ctx(), entry.inode, 0).map(|_| ())
    })
    .unwrap();
}

#[test]
fn test_create_over_host_fifo_does_not_block() {
    for mode in MODES {
        for writeback in [false, true] {
            let sb = TestSandbox::with_config(|mut cfg| {
                cfg.stat_virtualization = mode;
                cfg
            });
            sb.fs.writeback.store(writeback, Ordering::Relaxed);
            // The guest has not looked the name up, so it still believes it can create the file.
            let fifo = host_mkfifo(&sb, "pipe");

            let result = without_blocking(&fifo, || {
                sb.fuse_create_flags(ROOT_INODE, "pipe", 0o644, false, libc::O_WRONLY as u32)
                    .map(|_| ())
            });
            TestSandbox::assert_errno(result, libc::ENXIO);
        }
    }
}
