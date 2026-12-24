//! Guest-side writeback boundary for external and sandbox-owned filesystem checkpoints.

#[cfg(all(feature = "wasm", target_os = "linux"))]
use std::collections::HashMap;
#[cfg(all(feature = "wasm", target_os = "linux"))]
use std::os::unix::fs::MetadataExt;
#[cfg(all(feature = "wasm", target_os = "linux"))]
use std::process;
use std::{
    collections::BTreeSet,
    ffi::{CString, OsStr},
    fs::{self, File},
    io,
    os::{fd::AsRawFd, unix::ffi::OsStrExt},
    path::Path,
    str,
    sync::atomic::{AtomicBool, Ordering},
};

#[cfg(all(feature = "wasm", target_os = "linux"))]
use microsandbox_protocol::RUNTIME_FS_TAG;
#[cfg(feature = "wasm")]
use microsandbox_protocol::{
    AGENT_P9_FS_TYPE, AGENT_P9_MOUNT_SOURCE_PREFIX, restore_transport::ActiveHostShareRefs,
};

use crate::backend::HostShareFs;

//--------------------------------------------------------------------------------------------------
// Constants
//--------------------------------------------------------------------------------------------------

/// Kernel mount table read when locating host shares and syncing mountpoints.
const PROC_MOUNTINFO_PATH: &str = "/proc/self/mountinfo";

/// Procfs root scanned for active 9P share references while frozen.
#[cfg(all(feature = "wasm", target_os = "linux"))]
const PROC_ROOT_PATH: &str = "/proc";

/// Sysctl used to release clean pagecache and unreferenced VFS dentries/inodes on 9P freeze.
#[cfg(feature = "wasm")]
const DROP_CACHES_PATH: &str = "/proc/sys/vm/drop_caches";

static SYNC_ACTIVE: AtomicBool = AtomicBool::new(false);

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

/// Pins an in-flight flush even after the async caller times out.
pub(crate) struct ExternalSyncPermit;

/// Scans procfs while frozen to detect workload references to active 9P host shares.
#[cfg(all(feature = "wasm", target_os = "linux"))]
struct P9RefObserver {
    runtime_dev: Option<u64>,
    mount_roots: HashMap<(u64, u64), Vec<String>>,
    runtime_share_referenced: bool,
    active_tags: BTreeSet<String>,
}

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

#[cfg(all(feature = "wasm", target_os = "linux"))]
impl P9RefObserver {
    fn from_mountinfo(mounts: &[u8]) -> io::Result<Self> {
        let mut runtime_dev = None;
        let mut mount_roots: HashMap<(u64, u64), Vec<String>> = HashMap::new();

        for (tag, mountpoint) in parse_p9_mounts_bytes(mounts)? {
            let meta = fs::metadata(Path::new(OsStr::from_bytes(&mountpoint)))?;
            if tag == RUNTIME_FS_TAG {
                runtime_dev = Some(meta.dev());
            } else {
                mount_roots
                    .entry((meta.dev(), meta.ino()))
                    .or_default()
                    .push(tag);
            }
        }

        if runtime_dev.is_none() && mount_roots.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "no 9p host shares found in mountinfo",
            ));
        }

        Ok(Self {
            runtime_dev,
            mount_roots,
            runtime_share_referenced: false,
            active_tags: BTreeSet::new(),
        })
    }

    fn require_runtime_share(self) -> io::Result<Self> {
        if self.runtime_dev.is_none() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("expected 9p runtime share `{RUNTIME_FS_TAG}` missing from mountinfo"),
            ));
        }
        Ok(self)
    }

    fn observe_all(self) -> io::Result<ActiveHostShareRefs> {
        self.observe_proc_root(Path::new(PROC_ROOT_PATH), process::id())
    }

    fn observe_proc_root(
        mut self,
        proc_root: &Path,
        self_pid: u32,
    ) -> io::Result<ActiveHostShareRefs> {
        for entry in fs::read_dir(proc_root)? {
            let entry = match entry {
                Ok(entry) => entry,
                Err(err) if is_disappeared_proc_error(&err) => continue,
                Err(err) => return Err(err),
            };
            let Some(pid) = entry
                .file_name()
                .to_str()
                .and_then(|name| name.parse::<u32>().ok())
            else {
                continue;
            };
            if pid == self_pid {
                continue;
            }
            self.inspect_process(&entry.path())?;
        }

        Ok(ActiveHostShareRefs {
            observation_failed: false,
            runtime_share_referenced: self.runtime_share_referenced,
            active_mount_roots: self.active_tags.into_iter().collect(),
        })
    }

    fn record(&mut self, dev: u64, ino: u64) {
        if self.runtime_dev == Some(dev) {
            self.runtime_share_referenced = true;
        }
        if let Some(tags) = self.mount_roots.get(&(dev, ino)) {
            for tag in tags {
                self.active_tags.insert(tag.clone());
            }
        }
    }

    fn inspect_process(&mut self, proc_dir: &Path) -> io::Result<()> {
        match fs::read_dir(proc_dir.join("task")) {
            Ok(tasks) => {
                for task in tasks {
                    let task = match task {
                        Ok(task) => task,
                        Err(err) if is_disappeared_proc_error(&err) => continue,
                        Err(err) => return Err(err),
                    };
                    self.inspect_task(&task.path())?;
                }
            }
            Err(err) if is_disappeared_proc_error(&err) => return Ok(()),
            Err(err) => return Err(err),
        }

        match fs::read(proc_dir.join("maps")) {
            Ok(maps) => {
                for (major, minor, ino) in parse_maps_dev_inodes(&maps)? {
                    let dev = libc::makedev(major, minor) as u64;
                    self.record(dev, ino);
                }
            }
            Err(err) if is_disappeared_proc_error(&err) => {}
            Err(err) => return Err(err),
        }

        Ok(())
    }

    fn inspect_task(&mut self, task_dir: &Path) -> io::Result<()> {
        for link in ["cwd", "root", "exe"] {
            match fs::metadata(task_dir.join(link)) {
                Ok(meta) => self.record(meta.dev(), meta.ino()),
                Err(err) if is_disappeared_proc_error(&err) => {}
                Err(err) => return Err(err),
            }
        }

        let fds = match fs::read_dir(task_dir.join("fd")) {
            Ok(fds) => fds,
            Err(err) if is_disappeared_proc_error(&err) => return Ok(()),
            Err(err) => return Err(err),
        };

        for fd in fds {
            let fd = match fd {
                Ok(entry) => entry,
                Err(err) if is_disappeared_proc_error(&err) => continue,
                Err(err) => return Err(err),
            };
            match fs::metadata(fd.path()) {
                Ok(meta) => self.record(meta.dev(), meta.ino()),
                Err(err) if is_disappeared_proc_error(&err) => {}
                Err(err) => return Err(err),
            }
        }

        Ok(())
    }
}

//--------------------------------------------------------------------------------------------------
// Trait Implementations
//--------------------------------------------------------------------------------------------------

impl Drop for ExternalSyncPermit {
    fn drop(&mut self) {
        SYNC_ACTIVE.store(false, Ordering::Release);
    }
}

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

/// Reserve before scheduling, so queued and timed-out blocking work both stay visible.
pub(crate) fn try_start_sync() -> Option<ExternalSyncPermit> {
    SYNC_ACTIVE
        .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
        .ok()
        .map(|_| ExternalSyncPermit)
}

/// Flush selected superblocks while application tasks and external input are frozen.
///
/// `syncfs` reports writeback errors, unlike `sync`. This never unmounts a filesystem or
/// discards dirty pages. The caller must exclude independently running agent write streams.
/// Existing selectors are virtiofs tags; `path:/...` selects an exact guest mountpoint
/// for root and owned disk writeback. Older guests reject those unfamiliar tags, so
/// callers cannot mistake an old guest's acknowledgement for owned-disk sync support.
pub(crate) fn sync_external_mounts(
    expected_tags: Vec<String>,
    share_fs: HostShareFs,
) -> io::Result<()> {
    if expected_tags.is_empty() {
        return Ok(());
    }

    let mounts = fs::read(PROC_MOUNTINFO_PATH)?;
    for mountpoint in resolve_mountpoints_bytes(expected_tags, &mounts, share_fs)? {
        let path =
            CString::new(mountpoint).map_err(|_| io::Error::other("NUL in guest mountpoint"))?;
        // O_PATH is not accepted by syncfs. Opening the mount root read-only does not
        // alter host data and also keeps the exact superblock pinned through the flush.
        let file = File::open(Path::new(OsStr::from_bytes(path.as_bytes())))?;
        if unsafe { libc::syncfs(file.as_raw_fd()) } < 0 {
            return Err(io::Error::last_os_error());
        }
    }

    Ok(())
}

/// Release clean pagecache plus unreferenced VFS dentries and inodes while the
/// workload is frozen so idle 9P host shares do not retain stale walked fids or
/// cached file contents across capture/remapping. Dirty pages are already
/// flushed and tmpfs (`/dev/shm`) / anonymous RAM is untouched.
#[cfg(feature = "wasm")]
pub(crate) fn drop_unreferenced_dcache() {
    let _ = fs::write(DROP_CACHES_PATH, b"3\n");
}

/// Scan every frozen workload thread (`/proc/<pid>/task/<tid>/{cwd,root,exe,fd/*}`
/// plus `/proc/<pid>/maps`) to identify active references to `/.msb` and to 9P
/// mount roots / single-file mounts. Returns an error on unexpected procfs failures
/// so callers fail closed rather than treating active mounts as idle.
#[cfg(all(feature = "wasm", target_os = "linux"))]
pub(crate) fn observe_active_p9_references() -> io::Result<ActiveHostShareRefs> {
    let mounts = fs::read(PROC_MOUNTINFO_PATH)?;
    P9RefObserver::from_mountinfo(&mounts)?
        .require_runtime_share()?
        .observe_all()
}

/// Only genuine disappearing-process/descriptor errors (`ENOENT` / `ESRCH`,
/// including kernel threads whose `/proc/<pid>/exe` returns `ENOENT`) are benign.
/// Permission errors (`EACCES`), `EIO`, and `ESTALE` must fail closed so an
/// incomplete scan never certifies active 9P shares as idle.
#[cfg(all(feature = "wasm", target_os = "linux"))]
fn is_disappeared_proc_error(err: &io::Error) -> bool {
    err.kind() == io::ErrorKind::NotFound
        || matches!(err.raw_os_error(), Some(libc::ESRCH | libc::ENOENT))
}

/// Non-Linux host test stub.
#[cfg(all(feature = "wasm", not(target_os = "linux")))]
pub(crate) fn observe_active_p9_references() -> io::Result<ActiveHostShareRefs> {
    Ok(ActiveHostShareRefs::default())
}

/// Validated fields of one `/proc/self/mountinfo` record, parsed strictly from raw bytes.
struct ParsedMountinfo<'a> {
    encoded_mountpoint: &'a [u8],
    fs_type: &'a [u8],
    source: &'a [u8],
}

fn parse_mountinfo_line(line: &[u8]) -> io::Result<ParsedMountinfo<'_>> {
    let Some(sep) = line.windows(3).position(|window| window == b" - ") else {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "malformed mountinfo line missing ' - ' separator",
        ));
    };
    let fields = &line[..sep];
    let filesystem = &line[sep + 3..];

    let mut pre = fields
        .split(|byte| byte.is_ascii_whitespace())
        .filter(|part| !part.is_empty());
    let mount_id = pre
        .next()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "mountinfo missing mount ID"))?;
    let parent_id = pre
        .next()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "mountinfo missing parent ID"))?;
    let major_minor = pre.next().ok_or_else(|| {
        io::Error::new(io::ErrorKind::InvalidData, "mountinfo missing major:minor")
    })?;
    let _root = pre
        .next()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "mountinfo missing root"))?;
    let encoded_mountpoint = pre.next().ok_or_else(|| {
        io::Error::new(io::ErrorKind::InvalidData, "mountinfo missing mountpoint")
    })?;
    let _mount_opts = pre.next().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "mountinfo missing mount options",
        )
    })?;

    if str::from_utf8(mount_id)
        .ok()
        .and_then(|s| s.parse::<u32>().ok())
        .is_none()
        || str::from_utf8(parent_id)
            .ok()
            .and_then(|s| s.parse::<u32>().ok())
            .is_none()
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "mountinfo has invalid mount/parent ID",
        ));
    }
    let valid_dev = str::from_utf8(major_minor)
        .ok()
        .and_then(|s| s.split_once(':'))
        .is_some_and(|(maj, min)| maj.parse::<u32>().is_ok() && min.parse::<u32>().is_ok());
    if !valid_dev {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "mountinfo has invalid major:minor device",
        ));
    }

    let mut post = filesystem
        .split(|byte| byte.is_ascii_whitespace())
        .filter(|part| !part.is_empty());
    let fs_type = post.next().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "mountinfo missing filesystem type",
        )
    })?;
    let source = post.next().ok_or_else(|| {
        io::Error::new(io::ErrorKind::InvalidData, "mountinfo missing mount source")
    })?;
    let super_options = post.next().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "mountinfo missing superblock options",
        )
    })?;
    if super_options.is_empty() || post.next().is_some() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "mountinfo has malformed post-separator fields",
        ));
    }

    Ok(ParsedMountinfo {
        encoded_mountpoint,
        fs_type,
        source,
    })
}

#[cfg(feature = "wasm")]
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn parse_p9_mounts_bytes(mounts: &[u8]) -> io::Result<Vec<(String, Vec<u8>)>> {
    let mut results = Vec::new();
    for line in mounts.split(|&byte| byte == b'\n') {
        if line.iter().all(u8::is_ascii_whitespace) {
            continue;
        }
        let parsed = parse_mountinfo_line(line)?;
        if parsed.fs_type != AGENT_P9_FS_TYPE.as_bytes() {
            continue;
        }
        let Some(tag_bytes) = parsed
            .source
            .strip_prefix(AGENT_P9_MOUNT_SOURCE_PREFIX.as_bytes())
        else {
            continue;
        };
        if tag_bytes.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "9p mountinfo line has empty share tag",
            ));
        }
        let tag = str::from_utf8(tag_bytes).map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "9p mountinfo tag is not valid UTF-8",
            )
        })?;
        let mountpoint = decode_mountpoint_bytes(parsed.encoded_mountpoint)?;
        results.push((tag.to_owned(), mountpoint));
    }
    Ok(results)
}

/// Extract `(major, minor, inode)` tuples from raw `/proc/<pid>/maps` bytes without
/// requiring mapped filenames (column 5+) to be valid UTF-8. Fails closed on any malformed record.
#[cfg(feature = "wasm")]
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn parse_maps_dev_inodes(maps: &[u8]) -> io::Result<Vec<(u32, u32, u64)>> {
    let mut results = Vec::new();
    for line in maps.split(|&byte| byte == b'\n') {
        if line.iter().all(u8::is_ascii_whitespace) {
            continue;
        }
        let mut cols = line
            .split(|byte| byte.is_ascii_whitespace())
            .filter(|part| !part.is_empty());
        let addr_col = cols.next().ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "malformed /proc/maps line missing address range",
            )
        })?;
        let perms_col = cols.next().ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "malformed /proc/maps line missing permissions",
            )
        })?;
        let offset_col = cols.next().ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "malformed /proc/maps line missing offset",
            )
        })?;
        let dev_col = cols.next().ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "malformed /proc/maps line missing device",
            )
        })?;
        let ino_col = cols.next().ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "malformed /proc/maps line missing inode",
            )
        })?;

        let valid_addr = str::from_utf8(addr_col)
            .ok()
            .and_then(|s| s.split_once('-'))
            .and_then(|(start, end)| {
                let s = u64::from_str_radix(start, 16).ok()?;
                let e = u64::from_str_radix(end, 16).ok()?;
                Some(s < e)
            })
            .unwrap_or(false);
        if !valid_addr {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid address range in /proc/maps",
            ));
        }
        let valid_perms = matches!(
            perms_col,
            [b'r' | b'-', b'w' | b'-', b'x' | b'-', b'p' | b's']
        );
        if !valid_perms {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid permissions in /proc/maps",
            ));
        }
        if str::from_utf8(offset_col)
            .ok()
            .and_then(|s| u64::from_str_radix(s, 16).ok())
            .is_none()
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid offset in /proc/maps",
            ));
        }

        let ino_str = str::from_utf8(ino_col).map_err(|_| {
            io::Error::new(io::ErrorKind::InvalidData, "non-UTF-8 inode in /proc/maps")
        })?;
        let ino = ino_str.parse::<u64>().map_err(|_| {
            io::Error::new(io::ErrorKind::InvalidData, "invalid inode in /proc/maps")
        })?;
        let dev_str = str::from_utf8(dev_col).map_err(|_| {
            io::Error::new(io::ErrorKind::InvalidData, "non-UTF-8 device in /proc/maps")
        })?;
        let (maj, min) = dev_str.split_once(':').ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid device format in /proc/maps",
            )
        })?;
        let major = u32::from_str_radix(maj, 16).map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid major device hex in /proc/maps",
            )
        })?;
        let minor = u32::from_str_radix(min, 16).map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid minor device hex in /proc/maps",
            )
        })?;
        if ino != 0 {
            results.push((major, minor, ino));
        }
    }
    Ok(results)
}

/// Resolve the complete request before opening anything. A path selector is never
/// an arbitrary file to sync: it must name a decoded mountpoint in this namespace.
/// Bare share tags only match the active backend's [`HostShareFs`].
#[cfg(test)]
fn resolve_mountpoints(
    expected: Vec<String>,
    mounts: &str,
    share_fs: HostShareFs,
) -> io::Result<Vec<Vec<u8>>> {
    resolve_mountpoints_bytes(expected, mounts.as_bytes(), share_fs)
}

fn resolve_mountpoints_bytes(
    expected: Vec<String>,
    mounts: &[u8],
    share_fs: HostShareFs,
) -> io::Result<Vec<Vec<u8>>> {
    let mut tags = BTreeSet::new();
    let mut paths = BTreeSet::new();
    for selector in expected {
        if let Some(path) = selector.strip_prefix("path:") {
            if !path.starts_with('/')
                || path.as_bytes().contains(&0)
                || path.split('/').any(|part| matches!(part, "." | ".."))
            {
                return Err(io::Error::other("invalid guest mountpoint selector"));
            }
            paths.insert(path.as_bytes().to_vec());
        } else {
            tags.insert(selector);
        }
    }
    let mut selected = BTreeSet::new();
    for line in mounts.split(|&byte| byte == b'\n') {
        if line.iter().all(u8::is_ascii_whitespace) {
            continue;
        }
        let parsed = parse_mountinfo_line(line)?;
        let tag = if let (Ok(kind), Ok(source)) = (
            str::from_utf8(parsed.fs_type),
            str::from_utf8(parsed.source),
        ) && kind == share_fs.fs_type()
        {
            share_fs.extract_mount_tag(kind, source)
        } else {
            None
        };
        let selected_tag = tag.filter(|tag| tags.contains(*tag));
        if selected_tag.is_none() && paths.is_empty() {
            continue;
        }
        let mountpoint = decode_mountpoint_bytes(parsed.encoded_mountpoint)?;
        let selected_path = paths.remove(&mountpoint);
        if let Some(tag) = selected_tag {
            tags.remove(tag);
        }
        if selected_tag.is_some() || selected_path {
            selected.insert(mountpoint);
        }
    }
    if tags.is_empty() && paths.is_empty() {
        Ok(selected.into_iter().collect())
    } else {
        let missing = tags
            .into_iter()
            .chain(
                paths
                    .into_iter()
                    .map(|path| format!("path:{}", String::from_utf8_lossy(&path))),
            )
            .collect::<Vec<_>>()
            .join(", ");
        Err(io::Error::other(format!(
            "checkpoint mounts are absent from the agent mount namespace: {missing}",
        )))
    }
}

#[cfg(test)]
fn decode_mountpoint(encoded: &str) -> io::Result<Vec<u8>> {
    decode_mountpoint_bytes(encoded.as_bytes())
}

fn decode_mountpoint_bytes(input: &[u8]) -> io::Result<Vec<u8>> {
    let mut output = Vec::with_capacity(input.len());
    let mut index = 0;
    while index < input.len() {
        if input[index] == b'\\' {
            let escape = input.get(index + 1..index + 4).ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidData, "truncated mountpoint escape")
            })?;
            if !escape.iter().all(|byte| (b'0'..=b'7').contains(byte)) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "invalid mountpoint escape",
                ));
            }
            let value = u16::from(escape[0] - b'0') * 64
                + u16::from(escape[1] - b'0') * 8
                + u16::from(escape[2] - b'0');
            output.push(u8::try_from(value).map_err(|_| {
                io::Error::new(io::ErrorKind::InvalidData, "invalid mountpoint octet")
            })?);
            index += 4;
        } else {
            output.push(input[index]);
            index += 1;
        }
    }
    Ok(output)
}

//--------------------------------------------------------------------------------------------------
// Tests
//--------------------------------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    #[cfg(all(feature = "wasm", target_os = "linux"))]
    use std::fs;
    #[cfg(all(feature = "wasm", target_os = "linux"))]
    use std::io;
    #[cfg(all(feature = "wasm", target_os = "linux"))]
    use std::os::unix::fs::PermissionsExt;
    #[cfg(all(feature = "wasm", target_os = "linux"))]
    use std::process;

    #[cfg(all(feature = "wasm", target_os = "linux"))]
    use super::{P9RefObserver, is_disappeared_proc_error};
    use super::{decode_mountpoint, resolve_mountpoints, try_start_sync};
    #[cfg(feature = "wasm")]
    use super::{parse_maps_dev_inodes, parse_p9_mounts_bytes};
    use crate::backend::HostShareFs;

    #[cfg(feature = "wasm")]
    #[test]
    fn parse_maps_handles_non_utf8_mapped_filenames() {
        let mut maps = Vec::new();
        maps.extend_from_slice(b"7f000000-7f001000 r--p 00000000 00:1e 4242 /tmp/file-");
        maps.push(0xff);
        maps.extend_from_slice(b"\n7f002000-7f003000 rw-p 00000000 00:00 0 [heap]\n");
        assert_eq!(parse_maps_dev_inodes(&maps).unwrap(), vec![(0, 0x1e, 4242)]);
    }

    #[cfg(feature = "wasm")]
    #[test]
    fn p9_mountinfo_and_maps_parsers_fail_closed_on_malformed_records() {
        assert!(parse_p9_mounts_bytes(b"2 1 0:2 / /share rw 9p kw9p:data rw\n").is_err());
        assert!(parse_p9_mounts_bytes(b"2 1 0:2 / /bad\\09escape rw - 9p kw9p:data rw\n").is_err());
        let mut raw_mountinfo = b"2 1 0:2 / /raw-".to_vec();
        raw_mountinfo.push(0xff);
        raw_mountinfo.extend_from_slice(b" rw - 9p kw9p:data rw\n");
        let parsed = parse_p9_mounts_bytes(&raw_mountinfo).unwrap();
        assert_eq!(parsed.len(), 1);
        assert_eq!(parsed[0].0, "data");
        assert_eq!(parsed[0].1, b"/raw-\xff");
        assert!(parse_p9_mounts_bytes(b"2 1 0:2 - 9p kw9p:data rw\n").is_err());
        assert!(parse_p9_mounts_bytes(b"2 1 0:2 / /share rw - 9p kw9p: rw\n").is_err());
        assert!(parse_maps_dev_inodes(b"corrupt-maps-line\n").is_err());
        assert!(parse_maps_dev_inodes(b"badaddr r--p 0000 00:1e 42 /file\n").is_err());
        assert!(parse_maps_dev_inodes(b"7f00-7f01 bad! 0000 00:1e 42 /file\n").is_err());
        assert!(parse_maps_dev_inodes(b"7f00-7f01 spxr 0000 00:1e 42 /file\n").is_err());
        assert!(parse_maps_dev_inodes(b"7f00-7f01 ---- 0000 00:1e 42 /file\n").is_err());
        assert!(parse_maps_dev_inodes(b"7f01-7f00 r--p 0000 00:1e 42 /file\n").is_err());
        assert!(parse_maps_dev_inodes(b"7f00-7f00 r--p 0000 00:1e 42 /file\n").is_err());
        assert!(parse_maps_dev_inodes(b"7f00-7f01 r--p bad_off 00:1e 42 /file\n").is_err());
        assert!(parse_maps_dev_inodes(b"7f00-7f01 r--p 0000 baddev 42 /file\n").is_err());
        assert!(parse_maps_dev_inodes(b"7f00-7f01 r--p 0000 00:1e notaninode /file\n").is_err());
        assert!(parse_p9_mounts_bytes(b"badid 1 0:2 / /share rw - 9p kw9p:data rw\n").is_err());
        assert!(parse_p9_mounts_bytes(b"2 1 baddev / /share rw - 9p kw9p:data rw\n").is_err());
        assert!(parse_p9_mounts_bytes(b"2 1 0:2 / /share - 9p kw9p:data rw\n").is_err());
        assert!(parse_p9_mounts_bytes(b"2 1 0:2 / /share rw - 9p kw9p:data\n").is_err());
        assert!(parse_p9_mounts_bytes(b"2 1 0:2 / /share rw - 9p kw9p:data rw extra\n").is_err());
        let mut mixed_mounts = b"1 0 0:1 / /raw-".to_vec();
        mixed_mounts.push(0xff);
        mixed_mounts
            .extend_from_slice(b" rw - overlay overlay rw\n2 1 0:2 / /data rw - 9p kw9p:data rw\n");
        assert_eq!(
            super::resolve_mountpoints_bytes(vec!["data".into()], &mixed_mounts, HostShareFs::P9)
                .unwrap(),
            vec![b"/data".to_vec()]
        );
    }

    const INVENTORY: &str = "1 0 0:1 / / rw - overlay overlay rw\n\
2 1 8:1 / /var/lib/docker rw - ext4 /dev/vdb rw\n\
3 1 0:2 / /cache\\040dir rw - virtiofs owned_cache rw\n\
4 1 0:3 / /external rw - virtiofs external_data rw\n";

    #[test]
    fn selects_root_owned_disk_and_existing_virtiofs_tags_together() {
        let mountpoints = resolve_mountpoints(
            vec![
                "path:/".into(),
                "path:/var/lib/docker".into(),
                "external_data".into(),
            ],
            INVENTORY,
            HostShareFs::VirtioFs,
        )
        .unwrap();
        assert_eq!(
            mountpoints,
            vec![
                b"/".to_vec(),
                b"/external".to_vec(),
                b"/var/lib/docker".to_vec()
            ]
        );
    }

    #[test]
    fn paths_match_decoded_mountpoints_and_deduplicate_tag_selection() {
        assert_eq!(
            resolve_mountpoints(
                vec![
                    "path:/cache dir".into(),
                    "owned_cache".into(),
                    "path:/cache dir".into()
                ],
                INVENTORY,
                HostShareFs::VirtioFs,
            )
            .unwrap(),
            vec![b"/cache dir".to_vec()]
        );
        assert!(
            resolve_mountpoints(
                vec![r"path:/cache\040dir".into()],
                INVENTORY,
                HostShareFs::VirtioFs,
            )
            .is_err()
        );
    }

    #[test]
    fn path_selection_refuses_non_mount_files_and_invalid_paths() {
        for path in [
            "/var/lib/docker/file",
            "/var/lib",
            "relative",
            "/cache/../external",
            "/external/.",
            "/bad\0",
        ] {
            assert!(
                resolve_mountpoints(
                    vec![format!("path:{path}")],
                    INVENTORY,
                    HostShareFs::VirtioFs,
                )
                .is_err(),
                "{path}"
            );
        }
        // Only virtiofs tags retain the original bare selector syntax on libkrun.
        assert!(
            resolve_mountpoints(
                vec!["/var/lib/docker".into()],
                INVENTORY,
                HostShareFs::VirtioFs,
            )
            .is_err()
        );
        assert!(
            resolve_mountpoints(vec!["/dev/vdb".into()], INVENTORY, HostShareFs::VirtioFs).is_err()
        );
        assert!(
            resolve_mountpoints(vec!["unknown_tag".into()], INVENTORY, HostShareFs::VirtioFs)
                .is_err()
        );
    }

    #[test]
    fn incomplete_inventory_cannot_certify_a_partial_request() {
        assert!(
            resolve_mountpoints(
                vec!["path:/".into(), "path:/missing".into()],
                INVENTORY,
                HostShareFs::VirtioFs,
            )
            .is_err()
        );
        assert!(
            resolve_mountpoints(vec!["path:/".into()], "malformed", HostShareFs::VirtioFs).is_err()
        );
        assert!(
            resolve_mountpoints(
                vec!["path:/".into()],
                r"1 0 0:1 / /bad\x rw - ext4 /dev/vdb rw",
                HostShareFs::VirtioFs,
            )
            .is_err()
        );
    }

    #[tokio::test]
    async fn timed_out_worker_keeps_later_capture_from_certifying_clean() {
        let permit = try_start_sync().unwrap();
        let (release, waiting) = std::sync::mpsc::channel();
        let worker = tokio::task::spawn_blocking(move || {
            let _permit = permit;
            waiting.recv().unwrap();
        });
        // Timeout drops only the wait future, not the blocking worker's permit.
        let mut worker = worker;
        assert!(
            tokio::time::timeout(std::time::Duration::from_millis(1), &mut worker)
                .await
                .is_err()
        );
        assert!(try_start_sync().is_none());
        release.send(()).unwrap();
        worker.await.unwrap();
        assert!(try_start_sync().is_some());
    }

    #[test]
    fn mount_inventory_escapes_are_decoded_without_path_substitution() {
        assert_eq!(
            decode_mountpoint(r"/work\040dir\134name").unwrap(),
            b"/work dir\\name"
        );
        assert!(decode_mountpoint(r"/bad\0").is_err());
        assert!(decode_mountpoint(r"/bad\xyz").is_err());
    }

    #[test]
    fn virtiofs_backend_ignores_p9_mounts() {
        let inventory = "\
1 0 0:1 / / rw - ext4 /dev/vda rw
2 1 0:2 / /data-dir rw - 9p kw9p:data-dir_9bc1f00e rw,aname=data-dir_9bc1f00e
";
        assert!(
            resolve_mountpoints(
                vec!["data-dir_9bc1f00e".into()],
                inventory,
                HostShareFs::VirtioFs,
            )
            .is_err()
        );
    }

    #[cfg(feature = "wasm")]
    #[test]
    fn resolves_kw9p_9p_mount_tags_alongside_block_paths() {
        let inventory = "\
1 0 0:1 / / rw - ext4 /dev/wdb rw
2 1 0:2 / /data-dir rw - 9p kw9p:data-dir_9bc1f00e rw,aname=data-dir_9bc1f00e
3 1 0:3 / /data-disk rw - ext4 /dev/wdc rw
";
        assert_eq!(
            resolve_mountpoints(
                vec![
                    "path:/".into(),
                    "data-dir_9bc1f00e".into(),
                    "path:/data-disk".into(),
                ],
                inventory,
                HostShareFs::P9,
            )
            .unwrap(),
            vec![b"/".to_vec(), b"/data-dir".to_vec(), b"/data-disk".to_vec()]
        );
        // P9 backend must not match virtiofs mounts either.
        assert!(
            resolve_mountpoints(vec!["external_data".into()], INVENTORY, HostShareFs::P9).is_err()
        );
    }

    #[cfg(all(feature = "wasm", target_os = "linux"))]
    #[test]
    fn p9_observer_fails_closed_on_inaccessible_mount_and_proc_errors() {
        // 1. Empty target set, missing msb_runtime, and inaccessible mount root all fail closed.
        assert!(P9RefObserver::from_mountinfo(b"1 0 0:1 / / rw - overlay overlay rw\n").is_err());
        let missing_mountinfo = b"2 1 0:2 / /nonexistent-p9-mount-root rw - 9p kw9p:data rw\n";
        assert!(P9RefObserver::from_mountinfo(missing_mountinfo).is_err());

        // 2. Error classification rejects EACCES / EIO / ESTALE as non-benign.
        assert!(is_disappeared_proc_error(&io::Error::from_raw_os_error(
            libc::ENOENT
        )));
        assert!(is_disappeared_proc_error(&io::Error::from_raw_os_error(
            libc::ESRCH
        )));
        assert!(!is_disappeared_proc_error(&io::Error::from_raw_os_error(
            libc::EACCES
        )));
        assert!(!is_disappeared_proc_error(&io::Error::from_raw_os_error(
            libc::EIO
        )));
        assert!(!is_disappeared_proc_error(&io::Error::from_raw_os_error(
            libc::ESTALE
        )));

        // 3. Unreadable /proc/<pid>/maps fails closed (skipping when running as root where chmod 000 is still readable).
        if unsafe { libc::geteuid() } != 0 {
            let tmp = std::env::temp_dir().join(format!(
                "msb-p9-observer-test-{}-{}",
                process::id(),
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap()
                    .as_nanos()
            ));
            let mount_dir = tmp.join("share");
            let task_dir = tmp.join("proc/4242/task/4242");
            let fd_dir = task_dir.join("fd");
            fs::create_dir_all(&mount_dir).unwrap();
            fs::create_dir_all(&fd_dir).unwrap();
            let maps_path = tmp.join("proc/4242/maps");
            fs::write(&maps_path, b"").unwrap();
            fs::set_permissions(&maps_path, fs::Permissions::from_mode(0o000)).unwrap();

            let mountinfo = format!(
                "2 1 0:2 / {} rw - 9p kw9p:data rw\n",
                mount_dir.to_str().unwrap()
            );
            let observer = P9RefObserver::from_mountinfo(mountinfo.as_bytes()).unwrap();
            let result = observer.observe_proc_root(&tmp.join("proc"), 1);

            let _ = fs::set_permissions(&maps_path, fs::Permissions::from_mode(0o600));
            let _ = fs::remove_dir_all(&tmp);
            assert!(result.is_err());
        }
    }
}
