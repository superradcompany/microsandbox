//! Required cgroup-v2 limits through a pinned, host-owned per-run directory.
//!
//! Creation/delegation and durable ownership remain the supervisor's responsibility. This code
//! neither enables ancestor controllers nor migrates a numeric PID. Use its descriptor with
//! CLONE_INTO_CGROUP so the exact child starts inside the configured group before it can execute.

use std::ffi::CStr;
use std::fs::File;
use std::io::{Read, Write};
use std::mem::MaybeUninit;
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, FromRawFd, OwnedFd};

use crate::AdmissionError;

//--------------------------------------------------------------------------------------------------
// Constants
//--------------------------------------------------------------------------------------------------

const CGROUP2_MAGIC: u64 = 0x6367_7270;
const MAX_OBSERVATION_BYTES: u64 = 4096;

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

/// Mandatory host-process bounds. Optional CPU/I/O policy must be enforced separately, not lost.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CgroupLimits {
    /// Finite maximum resident memory, page-aligned and nonzero.
    pub memory_bytes: u64,
    /// Finite maximum swap, page-aligned; zero forbids swap.
    pub swap_bytes: u64,
    /// Maximum tasks (including threads), nonzero.
    pub tasks: u32,
}

type DiskLimitRule = ((u32, u32), [Option<u64>; 4]);

/// Host-only authority to one already-created, verified per-run cgroup.
///
/// Drop closes the handle; it must not kill a VM merely because its coordinator disappeared.
/// The runtime must not inherit this descriptor or a writable cgroup filesystem projection.
pub struct RunCgroup {
    directory: OwnedFd,
    cpu: crate::JailCpuBudget,
    disk: Option<DiskLimitRule>,
}

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

impl RunCgroup {
    /// Configure a newly created empty leaf before any child is allowed to execute in it.
    ///
    /// The caller owns exclusive host-side launch coordination for this directory. The directory
    /// must be pinned/admitted to this exact run before this call; cgroupfs type alone is not run
    /// authorization. Errors may leave partial settings, but never authorize child activation.
    /// Never reuse a previous boot's cgroup, including one observed empty after cgroup.kill.
    pub fn configure_empty(
        directory: OwnedFd,
        limits: CgroupLimits,
    ) -> Result<Self, AdmissionError> {
        Self::configure_empty_with_cpu(directory, limits, crate::JailCpuBudget::default())
    }

    /// Configure an empty pinned leaf with additional CPU controls. Failure never returns
    /// an activatable group, including when the delegated parent lacks the CPU controller.
    pub fn configure_empty_with_cpu(
        directory: OwnedFd,
        limits: CgroupLimits,
        cpu: crate::JailCpuBudget,
    ) -> Result<Self, AdmissionError> {
        // Host-only cgroup authority must not leak through an unrelated concurrent exec.
        // SAFETY: F_GETFD inspects the live owned descriptor without modifying it.
        let descriptor_flags = unsafe { libc::fcntl(directory.as_raw_fd(), libc::F_GETFD) };
        if descriptor_flags < 0 {
            return Err(AdmissionError::Io);
        }
        if descriptor_flags & libc::FD_CLOEXEC == 0 {
            return Err(AdmissionError::Inheritance);
        }
        // SAFETY: sysconf has no pointer arguments; it reports the host page granularity.
        let page = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
        if page <= 0
            || limits.memory_bytes == 0
            || limits.tasks == 0
            || !limits.memory_bytes.is_multiple_of(page as u64)
            || !limits.swap_bytes.is_multiple_of(page as u64)
        {
            return Err(AdmissionError::PlanPolicy);
        }
        let mut fs = MaybeUninit::<libc::statfs>::uninit();
        let mut stat = MaybeUninit::<libc::stat>::uninit();
        // SAFETY: both output pointers refer to correctly sized writable ABI storage.
        if unsafe { libc::fstatfs(directory.as_raw_fd(), fs.as_mut_ptr()) } != 0
            || unsafe { libc::fstat(directory.as_raw_fd(), stat.as_mut_ptr()) } != 0
        {
            return Err(AdmissionError::Io);
        }
        // SAFETY: both syscalls succeeded and initialized their outputs.
        let (fs, stat) = unsafe { (fs.assume_init(), stat.assume_init()) };
        // statfs uses an unsigned word on ARM64 musl and a signed word on glibc.
        #[allow(clippy::unnecessary_cast)]
        let filesystem_type = fs.f_type as u64;
        if filesystem_type != CGROUP2_MAGIC || stat.st_mode & libc::S_IFMT != libc::S_IFDIR {
            return Err(AdmissionError::DescriptorType);
        }
        // SAFETY: geteuid has no pointer arguments or side effects.
        if stat.st_uid != unsafe { libc::geteuid() } || stat.st_mode & 0o022 != 0 {
            return Err(AdmissionError::Access);
        }
        let group = Self {
            directory,
            cpu,
            disk: None,
        };
        if group.read(c"cgroup.type")?.trim() != "domain"
            || !group.is_empty()?
            || field(&group.read(c"cgroup.stat")?, "nr_descendants")? != 0
        {
            return Err(AdmissionError::PlanPolicy);
        }
        // Missing controllers, swap support, kill support or access is fatal. Do not turn on
        // global controllers or substitute unlimited defaults to make a partial setup succeed.
        let _kill = group.open(c"cgroup.kill", libc::O_WRONLY)?;
        group.set_exact(c"memory.max", limits.memory_bytes)?;
        group.set_exact(c"memory.swap.max", limits.swap_bytes)?;
        group.set_exact(c"pids.max", u64::from(limits.tasks))?;
        group.set_exact(c"memory.oom.group", 1)?;
        if let Some((quota, period)) = cpu.quota() {
            group.write(c"cpu.max", format!("{quota} {period}").as_bytes())?;
        }
        if let Some(weight) = cpu.weight() {
            group.set_exact(c"cpu.weight", u64::from(weight))?;
        }
        group.verify_cpu()?;
        if !group.is_empty()? {
            return Err(AdmissionError::PlanPolicy);
        }
        Ok(group)
    }

    /// Pin the one verified device's rates to this empty leaf, before creating any child.
    pub fn with_disk_limits(
        mut self,
        device: (u32, u32),
        rates: [Option<u64>; 4],
    ) -> Result<Self, AdmissionError> {
        use std::fmt::Write as _;
        if !self.is_empty()? || rates.iter().all(Option::is_none) || rates.contains(&Some(0)) {
            return Err(AdmissionError::PlanPolicy);
        }
        let mut command = format!("{}:{}", device.0, device.1);
        for (key, rate) in ["rbps", "wbps", "riops", "wiops"].into_iter().zip(rates) {
            if let Some(n) = rate {
                write!(command, " {key}={n}").map_err(|_| AdmissionError::Io)?;
            }
        }
        self.write(c"io.max", command.as_bytes())?;
        self.disk = Some((device, rates));
        self.verify_disk()?;
        Ok(self)
    }

    fn verify_disk(&self) -> Result<(), AdmissionError> {
        let Some((device, rates)) = self.disk else {
            return Ok(());
        };
        let raw = self.read(c"io.max")?;
        let id = format!("{}:{}", device.0, device.1);
        let mut lines = raw.lines().filter_map(|s| {
            let mut tokens = s.split_ascii_whitespace();
            (tokens.next() == Some(id.as_str())).then_some(tokens)
        });
        let tokens: Vec<_> = lines.next().ok_or(AdmissionError::PlanPolicy)?.collect();
        if lines.next().is_some() {
            return Err(AdmissionError::PlanPolicy);
        }
        for (key, rate) in ["rbps", "wbps", "riops", "wiops"].into_iter().zip(rates) {
            let expected = rate.map(|n| n.to_string()).unwrap_or_else(|| "max".into());
            let mut values = tokens
                .iter()
                .filter_map(|s| s.split_once('='))
                .filter(|(k, _)| *k == key);
            if values.next().map(|(_, v)| v) != Some(expected.as_str()) || values.next().is_some() {
                return Err(AdmissionError::PlanPolicy);
            }
        }
        Ok(())
    }

    /// Observe emptiness recursively. This does not establish backing flush or release authority.
    pub fn is_empty(&self) -> Result<bool, AdmissionError> {
        match field(&self.read(c"cgroup.events")?, "populated")? {
            0 => Ok(true),
            1 => Ok(false),
            _ => Err(AdmissionError::PlanPolicy),
        }
    }

    /// Recheck exact policy before cloning into this retained run leaf.
    pub fn verify_limits(&self, limits: CgroupLimits) -> Result<(), AdmissionError> {
        self.verify_cpu()?;
        self.verify_disk()?;
        for (name, expected) in [
            (c"memory.max", limits.memory_bytes),
            (c"memory.swap.max", limits.swap_bytes),
            (c"pids.max", u64::from(limits.tasks)),
            (c"memory.oom.group", 1),
        ] {
            if self.read(name)?.trim().parse::<u64>().ok() != Some(expected) {
                return Err(AdmissionError::PlanPolicy);
            }
        }
        Ok(())
    }

    /// Kill the exact cgroup subtree; caller must subsequently observe emptiness and reconcile.
    pub fn kill(&self) -> Result<(), AdmissionError> {
        self.write(c"cgroup.kill", b"1")
    }

    fn open(&self, name: &CStr, flags: i32) -> Result<File, AdmissionError> {
        // SAFETY: all names are fixed, single-component cgroup control files. The directory is
        // pinned cgroupfs, and NOFOLLOW rejects symbolic-link substitution.
        let fd = unsafe {
            libc::openat(
                self.directory.as_raw_fd(),
                name.as_ptr(),
                flags | libc::O_CLOEXEC | libc::O_NOFOLLOW,
            )
        };
        if fd < 0 {
            return Err(AdmissionError::Io);
        }
        // SAFETY: successful openat returned a fresh owned descriptor.
        Ok(unsafe { File::from_raw_fd(fd) })
    }

    fn read(&self, name: &CStr) -> Result<String, AdmissionError> {
        let mut text = String::new();
        self.open(name, libc::O_RDONLY)?
            .take(MAX_OBSERVATION_BYTES + 1)
            .read_to_string(&mut text)
            .map_err(|_| AdmissionError::Io)?;
        if text.len() as u64 > MAX_OBSERVATION_BYTES {
            return Err(AdmissionError::PlanBounds);
        }
        Ok(text)
    }

    fn write(&self, name: &CStr, bytes: &[u8]) -> Result<(), AdmissionError> {
        // A controller command must be one complete write, not a sequence of partial commands.
        if self
            .open(name, libc::O_WRONLY)?
            .write(bytes)
            .map_err(|_| AdmissionError::Io)?
            != bytes.len()
        {
            return Err(AdmissionError::Io);
        }
        Ok(())
    }

    fn set_exact(&self, name: &CStr, value: u64) -> Result<(), AdmissionError> {
        self.write(name, value.to_string().as_bytes())?;
        if self.read(name)?.trim().parse::<u64>().ok() != Some(value) {
            return Err(AdmissionError::PlanPolicy);
        }
        Ok(())
    }

    fn verify_cpu(&self) -> Result<(), AdmissionError> {
        if let Some((quota, period)) = self.cpu.quota() {
            let raw = self.read(c"cpu.max")?;
            let mut words = raw.split_ascii_whitespace();
            if words.next().and_then(|n| n.parse().ok()) != Some(quota)
                || words.next().and_then(|n| n.parse().ok()) != Some(period)
                || words.next().is_some()
            {
                return Err(AdmissionError::PlanPolicy);
            }
        }
        if let Some(weight) = self.cpu.weight()
            && self.read(c"cpu.weight")?.trim().parse::<u32>().ok() != Some(weight)
        {
            return Err(AdmissionError::PlanPolicy);
        }
        Ok(())
    }
}

//--------------------------------------------------------------------------------------------------
// Trait Implementations
//--------------------------------------------------------------------------------------------------

impl AsFd for RunCgroup {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.directory.as_fd()
    }
}

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

fn field(text: &str, key: &str) -> Result<u64, AdmissionError> {
    let mut value = None;
    for line in text.lines() {
        let mut words = line.split_ascii_whitespace();
        if words.next() != Some(key) {
            continue;
        }
        if value.is_some() {
            return Err(AdmissionError::PlanEncoding);
        }
        value = Some(
            words
                .next()
                .and_then(|word| word.parse::<u64>().ok())
                .ok_or(AdmissionError::PlanEncoding)?,
        );
        if words.next().is_some() {
            return Err(AdmissionError::PlanEncoding);
        }
    }
    value.ok_or(AdmissionError::PlanEncoding)
}

//--------------------------------------------------------------------------------------------------
// Tests
//--------------------------------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn observations_require_one_exact_nonnegative_value() {
        assert_eq!(field("populated 0\nfrozen 0\n", "populated"), Ok(0));
        for input in [
            "",
            "populated max",
            "populated -1",
            "populated 0 extra",
            "populated 0\npopulated 1",
        ] {
            assert!(field(input, "populated").is_err());
        }
    }

    #[test]
    fn ordinary_directories_are_not_cgroups() {
        let directory = tempfile::tempdir().unwrap();
        let fd: OwnedFd = File::open(directory.path()).unwrap().into();
        assert!(matches!(
            RunCgroup::configure_empty(
                fd,
                CgroupLimits {
                    memory_bytes: 4096,
                    swap_bytes: 0,
                    tasks: 1
                }
            ),
            Err(AdmissionError::DescriptorType)
        ));
    }
}
