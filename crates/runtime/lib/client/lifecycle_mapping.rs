//! An inert kernel-lifetime witness for the historical lifecycle flock.
//!
//! This removes the global regular-file descriptor from a jailed process while retaining
//! the same locked open-file description until process-wide teardown. It is not confinement:
//! final seccomp must prevent replacement/unmapping of the reserved range, and the private
//! procfs/capability policy must prevent reopening its backing through map_files.

use std::fs::File;
use std::io;
use std::os::fd::AsRawFd;
use std::os::unix::fs::MetadataExt;

//--------------------------------------------------------------------------------------------------
// Constants
//--------------------------------------------------------------------------------------------------

/// Fixed witness address, outside the ordinary low-address bootstrap aperture.
pub const ADDRESS: usize = 64 * 1024 * 1024 * 1024;
/// Fixed witness extent, aligned for both 4 KiB and 64 KiB host pages.
pub const LENGTH: usize = 64 * 1024;

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

/// Consume the inherited lifecycle descriptor and retain its already-locked OFD by mapping.
///
/// The trusted launcher must pass the same exclusively locked open-file description, not a
/// reopened inode. The original descriptor is closed on success and every error path. A
/// successful mapping deliberately has no destructor: runtime code must never release the
/// legacy reaper's witness before all threads and resources exit. No fallback mapping address
/// or remaining descriptor is accepted. The zero-length file must never be faulted/accessed.
pub fn activate(file: File) -> io::Result<()> {
    let metadata = file.metadata()?;
    let flags = unsafe { libc::fcntl(file.as_raw_fd(), libc::F_GETFL) };
    if !metadata.is_file()
        || metadata.len() != 0
        || metadata.uid() != unsafe { libc::geteuid() }
        || flags < 0
        || flags & libc::O_ACCMODE == libc::O_WRONLY
        || flags & libc::O_PATH != 0
    {
        return Err(io::Error::other(
            "invalid inert lifecycle witness capability",
        ));
    }
    let address = unsafe {
        libc::mmap(
            ADDRESS as *mut libc::c_void,
            LENGTH,
            libc::PROT_NONE,
            libc::MAP_SHARED | libc::MAP_FIXED_NOREPLACE,
            file.as_raw_fd(),
            0,
        )
    };
    if address == libc::MAP_FAILED {
        return Err(io::Error::last_os_error());
    }
    if address as usize != ADDRESS {
        // Older kernels may ignore an unknown NOREPLACE bit. Never accept a movable witness
        // that the final address-bound filter would fail to protect.
        unsafe { libc::munmap(address, LENGTH) };
        return Err(io::Error::other(
            "kernel did not honor fixed lifecycle witness mapping",
        ));
    }
    // Closing the last descriptor does not release the OFD: the VMA keeps it pinned. The
    // final filter must stop munmap/mremap/MAP_FIXED from making that lifetime runtime-chosen.
    drop(file);
    Ok(())
}

//--------------------------------------------------------------------------------------------------
// Tests
//--------------------------------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use std::io::{BufRead, Read, Write};
    use std::os::fd::FromRawFd;
    use std::os::unix::process::CommandExt;
    use std::process::{Command, Stdio};
    use std::time::{Duration, Instant};

    use microsandbox_utils::process_lock::{lock_exclusive, open_lock_file, try_lock_exclusive};

    use super::*;

    struct ChildOwner(std::process::Child);

    impl Drop for ChildOwner {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    extern "C" fn exit_leader_only(_: libc::c_int) {
        unsafe { libc::syscall(libc::SYS_exit, 0) };
    }

    #[test]
    fn rejected_capability_is_closed_without_mapping() {
        // Other parallel tests may allocate the just-closed descriptor number. Check EBADF
        // in an isolated process, not against a shared process-wide descriptor table.
        if std::env::var_os("MSB_LIFECYCLE_REJECTION_CHILD").is_none() {
            assert!(Command::new(std::env::current_exe().unwrap())
                .args(["--exact", "client::lifecycle_mapping::tests::rejected_capability_is_closed_without_mapping"])
                .env("MSB_LIFECYCLE_REJECTION_CHILD", "1")
                .status().unwrap().success());
            return;
        }
        let file = tempfile::tempfile().unwrap();
        file.set_len(1).unwrap();
        let fd = file.as_raw_fd();
        assert!(activate(file).is_err());
        assert_eq!(unsafe { libc::fcntl(fd, libc::F_GETFD) }, -1);
        assert_eq!(io::Error::last_os_error().raw_os_error(), Some(libc::EBADF));
    }

    #[test]
    fn mapping_pins_lock_after_descriptor_close_and_leader_exit() {
        for mode in ["ordinary", "leader", "collision"] {
            let directory = tempfile::tempdir().unwrap();
            let path = directory.path().join("lifecycle.lock");
            let locked = open_lock_file(&path).unwrap();
            lock_exclusive(&locked).unwrap();
            let descriptor = locked.as_raw_fd();
            let mut command = Command::new(std::env::current_exe().unwrap());
            command
                .args([
                    "--exact",
                    "client::lifecycle_mapping::tests::witness_child",
                    "--ignored",
                    "--nocapture",
                ])
                .env("MSB_LIFECYCLE_MAPPING_CHILD", mode)
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::inherit());
            unsafe {
                command.pre_exec(move || {
                    if libc::dup2(descriptor, 99) < 0 {
                        return Err(io::Error::last_os_error());
                    }
                    if libc::fcntl(99, libc::F_SETFD, 0) < 0 {
                        return Err(io::Error::last_os_error());
                    }
                    Ok(())
                });
            }
            let mut child = ChildOwner(command.spawn().unwrap());
            drop(locked);
            let mut output = std::io::BufReader::new(child.0.stdout.take().unwrap());
            let mut line = String::new();
            loop {
                line.clear();
                assert_ne!(
                    output.read_line(&mut line).unwrap(),
                    0,
                    "witness child exited before readiness"
                );
                if line.trim() == "mapping-ready" {
                    break;
                }
            }
            if mode == "leader" {
                let deadline = Instant::now() + Duration::from_secs(5);
                while !microsandbox_utils::process::pid_is_zombie(child.0.id() as i32)
                    .unwrap_or(false)
                {
                    assert!(
                        Instant::now() < deadline,
                        "leader did not enter zombie state"
                    );
                    std::thread::sleep(Duration::from_millis(1));
                }
            }
            let probe = open_lock_file(&path).unwrap();
            if mode == "collision" {
                // Another parallel Command::spawn may briefly inherit the CLOEXEC witness
                // between fork and exec before `drop(locked)` takes effect process-wide.
                let deadline = Instant::now() + Duration::from_secs(5);
                while !try_lock_exclusive(&probe).unwrap() {
                    assert!(
                        Instant::now() < deadline,
                        "only a successful witness must fence legacy reaping"
                    );
                    std::thread::sleep(Duration::from_millis(1));
                }
            } else {
                assert!(
                    !try_lock_exclusive(&probe).unwrap(),
                    "only a successful witness must fence legacy reaping"
                );
            }
            child.0.stdin.take().unwrap().write_all(b"x").unwrap();
            assert!(child.0.wait().unwrap().success());
            // Another parallel Command::spawn may briefly inherit the CLOEXEC witness
            // between fork and exec. It must release it, but need not finish before wait().
            let deadline = Instant::now() + Duration::from_secs(5);
            while !try_lock_exclusive(&probe).unwrap() {
                assert!(
                    Instant::now() < deadline,
                    "process-wide exit releases the witness"
                );
                std::thread::sleep(Duration::from_millis(1));
            }
        }
    }

    #[test]
    #[ignore = "isolated child for fixed-address mapping lifetime tests"]
    fn witness_child() {
        let Ok(mode) = std::env::var("MSB_LIFECYCLE_MAPPING_CHILD") else {
            return;
        };
        let file = unsafe { File::from_raw_fd(99) };
        if mode == "collision" {
            let occupied = unsafe {
                libc::mmap(
                    ADDRESS as *mut libc::c_void,
                    LENGTH,
                    libc::PROT_NONE,
                    libc::MAP_PRIVATE | libc::MAP_ANONYMOUS | libc::MAP_FIXED_NOREPLACE,
                    -1,
                    0,
                )
            };
            assert_eq!(occupied as usize, ADDRESS);
            assert_eq!(
                activate(file).unwrap_err().raw_os_error(),
                Some(libc::EEXIST)
            );
            let mut residency = [0_u8; LENGTH / 4096];
            assert_eq!(
                unsafe { libc::mincore(occupied, LENGTH, residency.as_mut_ptr()) },
                0,
                "collision must not remove the existing mapping"
            );
        } else {
            activate(file).unwrap();
            assert_map_files_reopen_denied_after_capability_drop();
        }
        assert_eq!(unsafe { libc::fcntl(99, libc::F_GETFD) }, -1);
        assert_eq!(io::Error::last_os_error().raw_os_error(), Some(libc::EBADF));
        let wait = || {
            println!("mapping-ready");
            std::io::stdout().flush().unwrap();
            let mut byte = [0];
            std::io::stdin().read_exact(&mut byte).unwrap();
        };
        if mode == "leader" {
            // Kill only the original thread. The old numeric-PID helper sees a zombie leader
            // while its worker still owns the VMA/OFD; flock must remain unavailable.
            unsafe {
                libc::signal(
                    libc::SIGUSR2,
                    exit_leader_only as *const () as libc::sighandler_t,
                );
                libc::syscall(
                    libc::SYS_tgkill,
                    libc::getpid(),
                    libc::getpid(),
                    libc::SIGUSR2,
                );
            }
        }
        wait();
        std::process::exit(0);
    }

    fn assert_map_files_reopen_denied_after_capability_drop() {
        #[repr(C)]
        struct Header {
            version: u32,
            pid: i32,
        }
        #[repr(C)]
        #[derive(Clone, Copy)]
        struct Data {
            effective: u32,
            permitted: u32,
            inheritable: u32,
        }
        let header = Header {
            version: 0x2008_0522,
            pid: 0,
        };
        let data = [Data {
            effective: 0,
            permitted: 0,
            inheritable: 0,
        }; 2];
        assert_eq!(
            unsafe { libc::syscall(libc::SYS_capset, &header, data.as_ptr()) },
            0
        );
        assert_eq!(
            unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) },
            0
        );
        assert_eq!(unsafe { libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0) }, 0);
        let path = format!("/proc/self/map_files/{ADDRESS:x}-{:x}", ADDRESS + LENGTH);
        assert!(
            std::fs::symlink_metadata(&path)
                .unwrap()
                .file_type()
                .is_symlink()
        );
        for write in [false, true] {
            let error = File::options()
                .read(true)
                .write(write)
                .open(&path)
                .unwrap_err();
            assert_eq!(
                error.raw_os_error(),
                Some(libc::EPERM),
                "map_files must not recover global inode authority"
            );
        }
    }
}
