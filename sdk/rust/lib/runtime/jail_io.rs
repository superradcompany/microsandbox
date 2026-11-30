//! Single block-device accounting for capped runs. The kernel consumes a device
//! number, not a pathname: never treat a shared path prefix as a device proof.

use std::{
    fs::{self, File},
    io,
    os::{fd::AsRawFd, unix::fs::MetadataExt},
    path::{Path, PathBuf},
};

use crate::{SandboxConfig, config::GlobalConfig};
use microsandbox_types::{RootDisk, RootfsSource, VolumeMount};

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct DiskDevice(pub u32, pub u32);

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

impl DiskDevice {
    /// Derive the throttle queue using the pinned file and kernel-owned sysfs.
    /// ext4 is single-device for file data. Unknown filesystem/queue topologies
    /// (including overlay, network, and multi-device filesystems) are not proof.
    pub(super) fn for_file(file: &File) -> io::Result<Self> {
        let mut stat = std::mem::MaybeUninit::uninit();
        if unsafe { libc::fstatfs(file.as_raw_fd(), stat.as_mut_ptr()) } != 0 {
            return Err(io::Error::last_os_error());
        }
        // libc exposes f_type with different signedness on glibc and musl.
        if u64::try_from(unsafe { stat.assume_init() }.f_type).ok() != Some(0xef53) {
            return Err(invalid());
        }
        let dev = file.metadata()?.dev();
        let node = PathBuf::from(format!(
            "/sys/dev/block/{}:{}",
            libc::major(dev),
            libc::minor(dev)
        ))
        .canonicalize()?;
        let whole = if node.join("partition").try_exists()? {
            node.parent().ok_or_else(invalid)?
        } else {
            &node
        };
        // A loop leaf accepts io.max and even exposes io.stat, yet buffered
        // guest writes need not be charged there. A writable knob is not proof.
        if whole.starts_with("/sys/devices/virtual")
            || !whole.join("device").exists()
            || !whole.join("queue").is_dir()
            || fs::read_dir(whole.join("slaves"))?.next().is_some()
        {
            return Err(invalid());
        }
        let number = fs::read_to_string(whole.join("dev"))?;
        let (major, minor) = number.trim().split_once(':').ok_or_else(invalid)?;
        Ok(Self(
            major.parse().map_err(|_| invalid())?,
            minor.parse().map_err(|_| invalid())?,
        ))
    }

    pub(super) fn verify(self, file: &File) -> io::Result<()> {
        if Self::for_file(file)? != self {
            return Err(invalid());
        }
        Ok(())
    }

    /// Managed children may not exist until creation. A new child inherits its
    /// parent's storage; an existing symlink or uninspectable component never does.
    fn path(self, path: &Path, planned: bool) -> io::Result<()> {
        let mut current = path;
        loop {
            match super::jail::open_resource(current, false, false) {
                Ok(file) => return self.verify(&file),
                Err(e) if planned && e.kind() == io::ErrorKind::NotFound => {
                    current = current.parent().ok_or_else(invalid)?
                }
                Err(_) => return Err(invalid()),
            }
        }
    }

    /// Inspect mountpoints below managed storage roots too: an existing nested
    /// mount can change a future image extent or disk head without moving its root.
    fn tree(self, root: &Path, mounts: &[PathBuf]) -> io::Result<()> {
        self.path(root, true)?;
        for mount in mounts.iter().filter(|m| m.starts_with(root) && *m != root) {
            self.path(mount, false)?;
        }
        Ok(())
    }

    pub(super) fn validate_layout(
        self,
        global: &GlobalConfig,
        config: &SandboxConfig,
        name: &str,
    ) -> io::Result<()> {
        let mounts = mount_points()?;
        self.tree(&global.sandboxes_dir().join(name), &mounts)?;
        self.tree(&global.run_dir(), &mounts)?;
        let cache = config
            .image_cache_dir
            .clone()
            .unwrap_or_else(|| global.cache_dir());
        match &config.spec.image {
            RootfsSource::Bind { path, .. } => {
                self.path(path, false)?;
                self.tree(path, &mounts)?;
            }
            RootfsSource::DiskImage { path, .. } => self.path(path, false)?,
            RootfsSource::Oci(image) => {
                self.tree(&cache, &mounts)?;
                if let Some(RootDisk::DiskImage { path, .. }) = &image.root_disk {
                    self.path(path, false)?;
                }
            }
        }
        for m in &config.spec.mounts {
            match m {
                VolumeMount::Bind { host, .. } => {
                    self.path(host, false)?;
                    self.tree(host, &mounts)?;
                }
                VolumeMount::DiskImage { host, .. } => self.path(host, false)?,
                VolumeMount::Named { name, .. } => {
                    self.tree(&global.volumes_dir().join(name), &mounts)?
                }
                VolumeMount::Owned { .. } | VolumeMount::Tmpfs { .. } => {}
            }
        }
        Ok(())
    }
}

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

pub(super) fn invalid() -> io::Error {
    io::Error::other("disk I/O caps require all covered storage on one verified host block device")
}

fn mount_points() -> io::Result<Vec<PathBuf>> {
    use std::io::Read;
    use std::os::unix::ffi::OsStringExt;
    let mut data = Vec::new();
    File::open("/proc/self/mountinfo")?
        .take(4 * 1024 * 1024 + 1)
        .read_to_end(&mut data)?;
    if data.len() > 4 * 1024 * 1024 {
        return Err(invalid());
    }
    data.split(|b| *b == b'\n')
        .filter(|line| !line.is_empty())
        .map(|line| {
            let raw = line.split(|b| *b == b' ').nth(4).ok_or_else(invalid)?;
            let mut path = Vec::new();
            let mut index = 0;
            while index < raw.len() {
                if raw[index] != b'\\' {
                    path.push(raw[index]);
                    index += 1;
                    continue;
                }
                let ch = match raw.get(index + 1..index + 4) {
                    Some(b"040") => b' ',
                    Some(b"011") => b'\t',
                    Some(b"012") => b'\n',
                    Some(b"134") => b'\\',
                    _ => return Err(invalid()),
                };
                path.push(ch);
                index += 4;
            }
            Ok(std::ffi::OsString::from_vec(path).into())
        })
        .collect()
}
