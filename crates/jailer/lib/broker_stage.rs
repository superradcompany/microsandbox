//! Private, fixed-action broker bootstrap. No VM devices, guest storage or host procfs.

use std::ffi::CString;
use std::fs::File;
use std::io;
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, FromRawFd, OwnedFd};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::launch_spec::{ERROR_FD, RUNTIME_EXEC_FD, SPEC_FD, STAGING_FD};
use crate::{
    CredentialPlan, LimitPlan, NamespaceMountSource, PrivateRootLimits, PrivateRootPlan, SealedPlan,
};

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

/// One immutable loader/runtime member. The source is only a locator in the new mount
/// namespace; it must still designate the inode pinned in slot 256 + member index.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BrokerMember {
    /// Absolute, no-symlink host locator.
    pub source: PathBuf,
    /// Compiler-approved private alias.
    pub target: PathBuf,
    /// Kernel fs-verity measurement, not an ordinary mutable file's content hash.
    pub verity: [u8; 32],
}

/// Separate schema, not a VMM plan with optional mandatory fields. It cannot describe
/// a command, a writable projection, an environment variable or a guest device.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BrokerStage {
    /// Private schema generation.
    pub generation: u8,
    /// Exact mapped host UID and GID.
    pub ids: [u32; 2],
    /// Same descriptor and process limits as the VMM.
    pub limits: [u32; 2],
    /// Independent namespace staging inode, also passed at STAGING_FD.
    pub staging: PathBuf,
    /// Ordered immutable loader closure.
    pub members: Vec<BrokerMember>,
    /// Metrics and pressure capabilities, respectively.
    pub auxiliary: [bool; 2],
}

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

impl BrokerStage {
    fn validate(&self) -> io::Result<()> {
        if self.generation != 1
            || self.ids[0] == 0
            || self.ids.contains(&u32::MAX)
            || self.limits[0] < 1024
            || self.limits.contains(&u32::MAX)
            || self.limits[1] == 0
            || !clean(&self.staging)
            || self.members.is_empty()
            || self.members.len() > 64
        {
            return Err(invalid());
        }
        let mut targets = std::collections::BTreeSet::new();
        for member in &self.members {
            if !clean(&member.source)
                || !clean(&member.target)
                || member.verity == [0; 32]
                || !["/bundle", "/lib", "/lib64", "/usr/lib", "/usr/lib64"]
                    .iter()
                    .any(|p| member.target.starts_with(p) && member.target != Path::new(p))
                || !targets.insert(member.target.as_path())
            {
                return Err(invalid());
            }
        }
        if !targets.contains(Path::new("/bundle/msb")) {
            return Err(invalid());
        }
        Ok(())
    }

    /// Validate before cloning either process; the child independently checks the sealed recipe.
    pub fn seal(&self) -> io::Result<SealedPlan> {
        self.validate()?;
        SealedPlan::create(&serde_json::to_vec(self).map_err(io::Error::other)?)
            .map_err(io::Error::other)
    }
}

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

/// Enter the distinct broker namespaces and replace this PID with the fixed broker core.
///
/// # Safety
/// Only valid for the static executable's single-threaded broker entry. Every error must exit.
pub unsafe fn enter_broker_stage() -> io::Result<std::convert::Infallible> {
    if unsafe { libc::getpid() } == 1
        || unsafe { libc::geteuid() } != 0
        || std::fs::read_dir("/proc/self/task")?.count() != 1
        || unsafe { libc::prctl(libc::PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0) } != 1
    {
        return Err(invalid());
    }
    for fd in [SPEC_FD, STAGING_FD, ERROR_FD] {
        cloexec(fd)?;
    }
    let sealed =
        SealedPlan::adopt(unsafe { File::from_raw_fd(SPEC_FD) }).map_err(io::Error::other)?;
    let stage: BrokerStage = serde_json::from_slice(&sealed.read().map_err(io::Error::other)?)
        .map_err(io::Error::other)?;
    stage.validate()?;
    CredentialPlan::new(stage.ids[0], stage.ids[1], &[])
        .map_err(io::Error::other)?
        .verify_namespace_maps(
            &std::fs::read("/proc/self/uid_map")?,
            &std::fs::read("/proc/self/gid_map")?,
            &std::fs::read("/proc/self/setgroups")?,
        )
        .map_err(io::Error::other)?;
    let mut files = Vec::new();
    for (i, member) in stage.members.iter().enumerate() {
        let fd = 256 + i as i32;
        cloexec(fd)?;
        files.push((member, unsafe { File::from_raw_fd(fd) }));
    }
    let sources: Vec<_> = stage
        .members
        .iter()
        .enumerate()
        .map(|(i, m)| NamespaceMountSource {
            slot: i as u16,
            path: &m.source,
        })
        .collect();
    let root = PrivateRootPlan::broker_member_root(&files)?.in_current_mount_namespace(&sources)?;
    let old_staging = unsafe { OwnedFd::from_raw_fd(STAGING_FD) };
    let staging = crate::private_root::rebind_staging(old_staging.as_fd(), &stage.staging)?;
    let expected = files
        .iter()
        .find(|(m, _)| m.target == Path::new("/bundle/msb"))
        .ok_or_else(invalid)?
        .1
        .metadata()?;
    drop((old_staging, files, sealed));
    // Supply only a checked null stream to libc at exec; never retain a host terminal.
    let null = File::options().read(true).write(true).open("/dev/null")?;
    if null.metadata()?.rdev() != 259 || null.metadata()?.mode() & libc::S_IFMT != libc::S_IFCHR {
        return Err(invalid());
    }
    for fd in 0..3 {
        if null.as_raw_fd() != fd && unsafe { libc::dup3(null.as_raw_fd(), fd, 0) } < 0 {
            return Err(io::Error::last_os_error());
        }
    }
    if null.as_raw_fd() < 3 {
        std::mem::forget(null);
    } else {
        drop(null);
    }
    let budgets = PrivateRootLimits {
        root_bytes: 4 << 20,
        temporary_bytes: 1 << 20,
        run_bytes: 1 << 20,
        inodes: 1024,
    };
    unsafe {
        root.enter_role(staging, budgets, None, true)?;
    }
    let executable = File::open("/bundle/msb")?;
    let actual = executable.metadata()?;
    if (actual.dev(), actual.ino()) != (expected.dev(), expected.ino()) {
        return Err(invalid());
    }
    if executable.as_raw_fd() == RUNTIME_EXEC_FD {
        cloexec(RUNTIME_EXEC_FD)?;
        std::mem::forget(executable);
    } else {
        if unsafe { libc::dup3(executable.as_raw_fd(), RUNTIME_EXEC_FD, libc::O_CLOEXEC) } < 0 {
            return Err(io::Error::last_os_error());
        }
        drop(executable);
    }
    let mut slots = vec![0, 1, 2, ERROR_FD, RUNTIME_EXEC_FD, 80, 81, 82, 89, 90, 96];
    for (present, fd) in stage.auxiliary.into_iter().zip([87, 88]) {
        if present {
            slots.push(fd);
        }
    }
    for fd in &slots {
        if unsafe { libc::fcntl(*fd, libc::F_GETFD) } < 0 {
            return Err(invalid());
        }
    }
    let keep: Vec<_> = slots
        .iter()
        .map(|fd| unsafe { BorrowedFd::borrow_raw(*fd) })
        .collect();
    unsafe { crate::close_unlisted_descriptors(&keep) }.map_err(io::Error::other)?;
    crate::restrictions::restrict_mapped_child(&LimitPlan {
        memory_bytes: 1,
        swap_bytes: 0,
        processes: stage.limits[1],
        open_files: stage.limits[0],
        user_processes: stage.limits[1],
        locked_memory_bytes: 0,
    })?;
    let arguments = [
        c"/bundle/msb".as_ptr(),
        c"machine".as_ptr(),
        c"--jailed-recovery-broker".as_ptr(),
        std::ptr::null(),
    ];
    let env = [std::ptr::null::<libc::c_char>()];
    crate::broker_policy::bootstrap_policy()?.install_tsync()?;
    unsafe {
        libc::syscall(
            libc::SYS_execveat,
            RUNTIME_EXEC_FD,
            c"".as_ptr(),
            arguments.as_ptr(),
            env.as_ptr(),
            libc::AT_EMPTY_PATH,
        );
    }
    Err(io::Error::last_os_error())
}

fn clean(path: &Path) -> bool {
    let Some(path) = path.to_str() else {
        return false;
    };
    path.len() <= 4096
        && path.starts_with('/')
        && CString::new(path).is_ok()
        && path[1..]
            .split('/')
            .all(|part| !matches!(part, "" | "." | ".."))
}

fn cloexec(fd: i32) -> io::Result<()> {
    if unsafe { libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn invalid() -> io::Error {
    io::Error::other("invalid fixed broker bootstrap")
}

//--------------------------------------------------------------------------------------------------
// Tests
//--------------------------------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    fn recipe() -> BrokerStage {
        BrokerStage {
            generation: 1,
            ids: [1000, 1000],
            limits: [4096, 256],
            staging: "/run/test-broker".into(),
            auxiliary: [false, false],
            members: vec![BrokerMember {
                source: "/bundle-store/abc".into(),
                target: "/bundle/msb".into(),
                verity: [1; 32],
            }],
        }
    }

    #[test]
    fn broker_recipe_cannot_be_a_vmm_or_project_host_storage() {
        assert!(recipe().validate().is_ok());
        for target in [
            "/dev/kvm",
            "/proc",
            "/lib/../proc/self",
            "/run/recovery",
            "/lib",
        ] {
            let mut stage = recipe();
            stage.members.push(BrokerMember {
                source: "/store/blob".into(),
                target: target.into(),
                verity: [1; 32],
            });
            assert!(stage.validate().is_err(), "{target}");
        }
        let mut stage = serde_json::to_value(recipe()).unwrap();
        stage["arguments"] = serde_json::json!(["machine", "--prepared-host"]);
        assert!(serde_json::from_value::<BrokerStage>(stage).is_err());
    }

    #[test]
    fn a_missing_runtime_root_or_verity_measurement_is_not_admitted() {
        for update in [0, 1, 2] {
            let mut stage = recipe();
            match update {
                0 => stage.members[0].target = "/lib/loader".into(),
                1 => stage.members[0].verity = [0; 32],
                _ => stage.ids[0] = 0,
            }
            assert!(stage.seal().is_err());
        }
    }
}
