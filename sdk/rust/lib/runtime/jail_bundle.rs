//! Supervisor-owned shared fs-verity bundle. No host directory enters a jail, and no mutable
//! executable is admitted. Missing loader dependencies or unsupported storage fail the launch.

use std::collections::{BTreeMap, VecDeque};
use std::ffi::CString;
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::fs::{DirBuilderExt, FileExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use microsandbox_jailer::{JailerBundleIdentity, enable_bundle_verity, measure_bundle_verity};
use sha2::{Digest, Sha256};

//--------------------------------------------------------------------------------------------------
// Constants
//--------------------------------------------------------------------------------------------------

const MAX_FILE_BYTES: u64 = 1024 * 1024 * 1024;
const MAX_MEMBERS: usize = 192;
const MAX_ELF_STRING_TABLE: usize = 1024 * 1024;

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

pub(super) struct PreparedBundle {
    pub digest: [u8; 32],
    pub stage1: File,
    pub stage1_digest: [u8; 32],
    pub members: Vec<BundleFile>,
    #[cfg(feature = "net")]
    pub supports_managed_tls_ca: bool,
}

pub(super) struct BundleFile {
    pub target: PathBuf,
    pub source: PathBuf,
    pub file: File,
    pub digest: [u8; 32],
}

struct Store {
    root: PathBuf,
    directory: File,
    _lock: File,
}

struct Elf {
    interpreter: Option<PathBuf>,
    needed: Vec<String>,
    search: Vec<String>,
}

struct Segment {
    kind: u32,
    offset: u64,
    virtual_address: u64,
    length: u64,
}

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

impl Store {
    fn open(root: &Path) -> io::Result<Self> {
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(root)?;
        let root = root.canonicalize()?;
        let directory = File::options()
            .read(true)
            .custom_flags(libc::O_CLOEXEC | libc::O_DIRECTORY | libc::O_NOFOLLOW)
            .open(&root)?;
        let stat = directory.metadata()?;
        if stat.uid() != unsafe { libc::geteuid() } || stat.mode() & 0o077 != 0 {
            return Err(invalid("jail bundle store must be owner-only"));
        }
        let fd = unsafe {
            libc::openat(
                directory.as_raw_fd(),
                c".prepare.lock".as_ptr(),
                libc::O_RDWR | libc::O_CREAT | libc::O_CLOEXEC | libc::O_NOFOLLOW,
                0o600,
            )
        };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        let lock = unsafe { File::from_raw_fd(fd) };
        let stat = lock.metadata()?;
        if !stat.is_file() || stat.uid() != unsafe { libc::geteuid() } || stat.mode() & 0o077 != 0 {
            return Err(invalid("invalid bundle preparation lock"));
        }
        // Host-owned coordination covers publication only, never guest execution. A killed
        // provisioner releases this automatically and cannot publish half an immutable object.
        if unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX) } != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(Self {
            root,
            directory,
            _lock: lock,
        })
    }

    fn publish_path(&self, source: &Path, target: &Path) -> io::Result<BundleFile> {
        let source = source.canonicalize()?;
        let input = File::options()
            .read(true)
            .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW)
            .open(source)?;
        let size = input.metadata()?.len();
        let digest = digest_file(&input, MAX_FILE_BYTES)?;
        self.publish(target, digest, size, |output| {
            copy_exact(&input, output, size)
        })
    }

    fn publish_bytes(&self, bytes: &[u8], target: &Path) -> io::Result<BundleFile> {
        if bytes.is_empty() || bytes.len() as u64 > MAX_FILE_BYTES {
            return Err(invalid("invalid bundle payload size"));
        }
        self.publish(
            target,
            Sha256::digest(bytes).into(),
            bytes.len() as u64,
            |output| output.write_all(bytes),
        )
    }

    fn publish(
        &self,
        target: &Path,
        digest: [u8; 32],
        size: u64,
        copy: impl FnOnce(&mut File) -> io::Result<()>,
    ) -> io::Result<BundleFile> {
        let name = hex::encode(digest);
        let source = self.root.join(&name);
        match self.open_object(&name, digest, size) {
            Ok(file) => {
                return Ok(BundleFile {
                    target: target.into(),
                    source,
                    file,
                    digest,
                });
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(error),
        }
        // Temporary publication is in the same pinned directory. We hash the copied bytes
        // after making them immutable, so source mutation cannot be mistaken for the selected
        // content. Existing immutable objects are reused without copying on later launches.
        let pinned = PathBuf::from(format!("/proc/self/fd/{}", self.directory.as_raw_fd()));
        let temporary = tempfile::Builder::new()
            .prefix(".bundle-")
            .tempfile_in(pinned)?;
        let (mut output, temporary) = temporary.into_parts();
        copy(&mut output)?;
        // FS_IOC_ENABLE_VERITY requires write permission but refuses a writable
        // open file description. Keep the unpublished inode owner-only and non-executable.
        output.set_permissions(fs::Permissions::from_mode(0o600))?;
        output.sync_all()?;
        drop(output);
        let file = File::options()
            .read(true)
            .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW)
            .open(&temporary)?;
        enable_bundle_verity(&file).map_err(|err| {
            io::Error::new(
                err.kind(),
                format!("enable fs-verity on private bundle member: {err}"),
            )
        })?;
        if file.metadata()?.len() != size || digest_file(&file, MAX_FILE_BYTES)? != digest {
            return Err(invalid(
                "bundle source changed during immutable publication",
            ));
        }
        // Only verified immutable bytes can acquire execute permission or their public name.
        file.set_permissions(fs::Permissions::from_mode(0o500))?;
        file.sync_all()?;
        let from = CString::new(temporary.file_name().unwrap().as_encoded_bytes())
            .map_err(io::Error::other)?;
        let to = CString::new(name.as_str()).unwrap();
        if unsafe {
            libc::syscall(
                libc::SYS_renameat2,
                self.directory.as_raw_fd(),
                from.as_ptr(),
                self.directory.as_raw_fd(),
                to.as_ptr(),
                libc::RENAME_NOREPLACE,
            )
        } != 0
        {
            return Err(io::Error::last_os_error());
        }
        self.directory.sync_all()?;
        // TempPath cleanup now targets a nonexistent old name, never the published object.
        drop(temporary);
        Ok(BundleFile {
            target: target.into(),
            source,
            file,
            digest,
        })
    }

    fn open_object(&self, name: &str, digest: [u8; 32], size: u64) -> io::Result<File> {
        let name = CString::new(name).unwrap();
        let fd = unsafe {
            libc::openat(
                self.directory.as_raw_fd(),
                name.as_ptr(),
                libc::O_RDONLY | libc::O_CLOEXEC | libc::O_NOFOLLOW,
            )
        };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        let file = unsafe { File::from_raw_fd(fd) };
        let stat = file.metadata()?;
        if !stat.is_file()
            || stat.uid() != unsafe { libc::geteuid() }
            || stat.mode() & 0o7077 != 0
            || stat.len() != size
        {
            return Err(invalid("invalid existing private bundle object"));
        }
        measure_bundle_verity(&file)?;
        if digest_file(&file, MAX_FILE_BYTES)? != digest {
            return Err(invalid("existing bundle content differs"));
        }
        Ok(file)
    }
}

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

/// Build the exact native closure once per content identity. The root must be on a filesystem
/// supporting fs-verity; this function does not change filesystem features or select a fallback.
pub(super) fn prepare_bundle(
    root: &Path,
    firmware: &Path,
    stage1: &Path,
    agentd: &[u8],
    runtime_version: &str,
) -> io::Result<PreparedBundle> {
    let store = Store::open(root)?;
    let helper_size = fs::metadata(stage1)?.len();
    if !(64..=64 * 1024 * 1024).contains(&helper_size) {
        return Err(invalid("static helper exceeds its admitted byte bound"));
    }
    let mut budget = helper_size;
    let helper = store.publish_path(stage1, Path::new("/bundle/msb-jailer"))?;
    microsandbox_jailer::verify_static_stage1(&helper.file, helper.digest)?;
    let identity = probe_identity(&helper.file, &["--bundle-identity"])?;
    let mut expected = JailerBundleIdentity::current()?;
    expected.version = runtime_version.into();
    if identity != expected {
        return Err(invalid(
            "jailer version or compiled policy differs from the selected runtime bundle",
        ));
    }
    let mut members = BTreeMap::<PathBuf, BundleFile>::new();
    #[cfg(feature = "net")]
    let mut supports_managed_tls_ca = false;
    let mut queue = VecDeque::from([
        // A missing jail-specific sibling is an installation error, not permission to use msb.
        (
            stage1.with_file_name("msb-jail-runtime"),
            PathBuf::from("/bundle/msb"),
        ),
        (firmware.to_owned(), PathBuf::from("/bundle/libkrunfw.so")),
    ]);
    let mut edges = 0;
    while let Some((source, target)) = queue.pop_front() {
        edges += 1;
        if edges > 2048 {
            return Err(invalid("runtime dependency graph exceeds its work bound"));
        }
        if let Some(existing) = members.get(&target) {
            let input = File::open(&source)?;
            if digest_file(&input, MAX_FILE_BYTES)? != existing.digest {
                return Err(invalid(
                    "two runtime dependencies disagree on one private alias",
                ));
            }
            continue;
        }
        if members.len() >= MAX_MEMBERS {
            return Err(invalid("runtime bundle has too many members"));
        }
        admit_bytes(&mut budget, fs::metadata(&source)?.len())?;
        let member = store.publish_path(&source, &target)?;
        if target == Path::new("/bundle/msb") {
            if probe_identity(&member.file, &["machine", "--jail-runtime-identity"])? != expected {
                return Err(invalid(
                    "selected runtime version or compiled jail policies differ from the admitted bundle",
                ));
            }
            #[cfg(feature = "net")]
            {
                supports_managed_tls_ca = probe_managed_tls_ca_file(&member.file);
            }
        }
        let elf = parse_elf(&member.file)?;
        if let Some(interpreter) = elf.interpreter {
            require_bundle_alias(&interpreter)?;
            queue.push_back((interpreter.clone(), interpreter));
        }
        let source_parent = source
            .parent()
            .ok_or_else(|| invalid("ELF source has no parent"))?;
        let target_parent = target
            .parent()
            .ok_or_else(|| invalid("ELF target has no parent"))?;
        for needed in elf.needed {
            let (source, target) =
                resolve_library(&needed, &elf.search, source_parent, target_parent)?;
            queue.push_back((source, target));
        }
        members.insert(target, member);
    }
    // glibc can dlopen these for name resolution rather than listing DT_NEEDED. Admit only the
    // fixed known implementations, when installed; never copy ld.so.cache or nsswitch from host.
    // Any implementation requiring an unaccounted dependency is refused, not presumed safe.
    for name in ["libnss_files.so.2", "libnss_dns.so.2"] {
        let (source, target) = match resolve_library(name, &[], Path::new("/"), Path::new("/")) {
            Ok(paths) => paths,
            Err(error) if error.kind() == io::ErrorKind::NotFound => continue,
            Err(error) => return Err(error),
        };
        if !members.contains_key(&target) {
            admit_bytes(&mut budget, fs::metadata(&source)?.len())?;
            let member = store.publish_path(&source, &target)?;
            let elf = parse_elf(&member.file)?;
            for needed in elf.needed {
                let (_, dependency) = resolve_library(
                    &needed,
                    &elf.search,
                    source.parent().unwrap(),
                    target.parent().unwrap(),
                )?;
                if !members.contains_key(&dependency) {
                    return Err(invalid(
                        "NSS dependency is outside the verified runtime closure",
                    ));
                }
            }
            members.insert(target, member);
        }
    }
    admit_bytes(&mut budget, agentd.len() as u64)?;
    let agent = store.publish_bytes(agentd, Path::new("/bundle/agentd"))?;
    // Agentd executes inside the guest, so its host ELF dependencies must not be imported.
    parse_elf(&agent.file)?;
    members.insert(agent.target.clone(), agent);
    let total = members
        .values()
        .try_fold(helper.file.metadata()?.len(), |sum, member| {
            sum.checked_add(member.file.metadata()?.len())
                .ok_or_else(|| invalid("bundle size overflow"))
        })?;
    if total > microsandbox_jailer::MAX_IMMUTABLE_BYTES {
        return Err(invalid("runtime bundle exceeds verification budget"));
    }
    let mut identity = Sha256::new();
    identity.update(b"MSBJAIL-BUNDLE-1\0");
    identity.update(helper.digest);
    for member in members.values() {
        let target = member.target.as_os_str().as_encoded_bytes();
        identity.update((target.len() as u64).to_le_bytes());
        identity.update(target);
        identity.update(member.digest);
    }
    Ok(PreparedBundle {
        digest: identity.finalize().into(),
        stage1: helper.file,
        stage1_digest: helper.digest,
        members: members.into_values().collect(),
        #[cfg(feature = "net")]
        supports_managed_tls_ca,
    })
}

/// Probe the configured `msb-jail-runtime` companion before launch/replace/modify so older
/// companions (such as `v0.9.0-rc.2`) fail closed before stopping a running sandbox.
#[cfg(feature = "net")]
pub(super) fn companion_supports_managed_tls_ca(
    msb_path: &Path,
    policy: &crate::config::JailerConfig,
) -> bool {
    let stage1 = policy
        .executable
        .clone()
        .unwrap_or_else(|| msb_path.with_file_name("msb-jailer"));
    let companion = stage1.with_file_name("msb-jail-runtime");
    let Ok(file) = File::open(&companion) else {
        return false;
    };
    probe_managed_tls_ca_file(&file)
}

#[cfg(feature = "net")]
fn probe_managed_tls_ca_file(file: &File) -> bool {
    let Ok(mut child) = Command::new(format!("/proc/self/fd/{}", file.as_raw_fd()))
        .args(["machine", "--supports-managed-tls-ca"])
        .env_clear()
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
    else {
        return false;
    };
    let deadline = Instant::now() + Duration::from_secs(3);
    loop {
        match child.try_wait() {
            Ok(Some(status)) => return status.success(),
            Ok(None) if Instant::now() < deadline => std::thread::sleep(Duration::from_millis(5)),
            _ => {
                let _ = child.kill();
                let _ = child.wait();
                return false;
            }
        }
    }
}

fn probe_identity(file: &File, arguments: &[&str]) -> io::Result<JailerBundleIdentity> {
    let mut child = Command::new(format!("/proc/self/fd/{}", file.as_raw_fd()))
        .args(arguments)
        .env_clear()
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()?;
    let deadline = Instant::now() + Duration::from_secs(3);
    loop {
        match child.try_wait() {
            Ok(Some(status)) if status.success() => break,
            Ok(Some(_)) => return Err(invalid("immutable bundle identity probe failed")),
            Ok(None) if Instant::now() < deadline => std::thread::sleep(Duration::from_millis(5)),
            result => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(match result {
                    Err(error) => error,
                    _ => invalid("immutable bundle identity probe timed out"),
                });
            }
        }
    }
    let mut bytes = Vec::new();
    child
        .stdout
        .take()
        .unwrap()
        .take(513)
        .read_to_end(&mut bytes)?;
    JailerBundleIdentity::decode(&bytes)
}

fn digest_file(file: &File, bound: u64) -> io::Result<[u8; 32]> {
    let stat = file.metadata()?;
    if !stat.is_file() || stat.len() == 0 || stat.len() > bound {
        return Err(invalid("invalid bundle file size"));
    }
    let mut hash = Sha256::new();
    let mut buffer = [0; 64 * 1024];
    let mut offset = 0;
    while offset < stat.len() {
        let length = (stat.len() - offset).min(buffer.len() as u64) as usize;
        file.read_exact_at(&mut buffer[..length], offset)?;
        hash.update(&buffer[..length]);
        offset += length as u64;
    }
    Ok(hash.finalize().into())
}

fn copy_exact(input: &File, output: &mut File, size: u64) -> io::Result<()> {
    let mut buffer = [0; 64 * 1024];
    let mut offset = 0;
    while offset < size {
        let length = (size - offset).min(buffer.len() as u64) as usize;
        input.read_exact_at(&mut buffer[..length], offset)?;
        output.write_all(&buffer[..length])?;
        offset += length as u64;
    }
    Ok(())
}

fn parse_elf(file: &File) -> io::Result<Elf> {
    let mut header = [0; 64];
    file.read_exact_at(&mut header, 0)?;
    let machine = if cfg!(target_arch = "x86_64") {
        62
    } else {
        183
    };
    if &header[..7] != b"\x7fELF\x02\x01\x01"
        || u16_at(&header, 18)? != machine
        || ![2, 3].contains(&u16_at(&header, 16)?)
        || u16_at(&header, 54)? != 56
    {
        return Err(invalid("bundle member must be native little-endian ELF64"));
    }
    let length = file.metadata()?.len();
    let count = u16_at(&header, 56)?;
    let offset = u64_at(&header, 32)?;
    if count == 0
        || count > 512
        || offset
            .checked_add(u64::from(count) * 56)
            .is_none_or(|end| end > length)
    {
        return Err(invalid("invalid ELF program table"));
    }
    let mut segments = Vec::new();
    for index in 0..count {
        let mut bytes = [0; 56];
        file.read_exact_at(&mut bytes, offset + u64::from(index) * 56)?;
        let segment = Segment {
            kind: u32::from_le_bytes(bytes[..4].try_into().unwrap()),
            offset: u64_at(&bytes, 8)?,
            virtual_address: u64_at(&bytes, 16)?,
            length: u64_at(&bytes, 32)?,
        };
        if segment
            .offset
            .checked_add(segment.length)
            .is_none_or(|end| end > length)
        {
            return Err(invalid("ELF segment is outside its immutable file"));
        }
        segments.push(segment);
    }
    let mut elf = Elf {
        interpreter: None,
        needed: Vec::new(),
        search: Vec::new(),
    };
    let mut dynamic = None;
    for segment in &segments {
        if segment.kind == 3 {
            if elf.interpreter.is_some() || segment.length < 2 || segment.length > 4096 {
                return Err(invalid("invalid ELF interpreter"));
            }
            let mut bytes = vec![0; segment.length as usize];
            file.read_exact_at(&mut bytes, segment.offset)?;
            let value = cstring_at(&bytes, 0)?;
            if value.len() + 1 != bytes.len() {
                return Err(invalid("invalid interpreter terminator"));
            }
            let path = PathBuf::from(value);
            require_bundle_alias(&path)?;
            elf.interpreter = Some(path);
        } else if segment.kind == 2 && dynamic.replace(segment).is_some() {
            return Err(invalid("duplicate ELF dynamic table"));
        }
    }
    let Some(dynamic) = dynamic else {
        return Ok(elf);
    };
    if dynamic.length > 65536 || dynamic.length % 16 != 0 {
        return Err(invalid("invalid ELF dynamic bound"));
    }
    let mut string_address = None;
    let mut string_size = None;
    let mut needed = Vec::new();
    let mut rpath = None;
    let mut runpath = None;
    let mut terminal = false;
    for offset in (0..dynamic.length).step_by(16) {
        let mut entry = [0; 16];
        file.read_exact_at(&mut entry, dynamic.offset + offset)?;
        let tag = u64_at(&entry, 0)?;
        let value = u64_at(&entry, 8)?;
        match tag {
            0 => {
                terminal = true;
                break;
            }
            1 => needed.push(value),
            5 => string_address = Some(value),
            10 => string_size = Some(value),
            15 => rpath = Some(value),
            29 => runpath = Some(value),
            0x6fff_fefb | 0x6fff_fefc | 0x7fff_fffd | 0x7fff_ffff => {
                return Err(invalid("ELF audit/filter dependencies are unsupported"));
            }
            _ => {}
        }
    }
    if !terminal {
        return Err(invalid("unterminated ELF dynamic table"));
    }
    if needed.is_empty() && rpath.is_none() && runpath.is_none() {
        return Ok(elf);
    }
    let address = string_address.ok_or_else(|| invalid("missing ELF string table"))?;
    let size = string_size.ok_or_else(|| invalid("missing ELF string bound"))?;
    if size == 0 || size > MAX_ELF_STRING_TABLE as u64 {
        return Err(invalid("ELF string bound exceeded"));
    }
    let source = segments
        .iter()
        .find(|segment| {
            segment.kind == 1
                && address
                    .checked_sub(segment.virtual_address)
                    .and_then(|delta| delta.checked_add(size))
                    .is_some_and(|end| end <= segment.length)
        })
        .ok_or_else(|| invalid("ELF string table is not file backed"))?;
    let mut strings = vec![0; size as usize];
    file.read_exact_at(
        &mut strings,
        source.offset + address - source.virtual_address,
    )?;
    for offset in needed {
        let value = cstring_at(&strings, offset)?;
        if !library_name(value) {
            return Err(invalid("non-basename ELF dependency refused"));
        }
        elf.needed.push(value.into());
    }
    if let Some(offset) = runpath.or(rpath) {
        elf.search = cstring_at(&strings, offset)?
            .split(':')
            .map(str::to_owned)
            .collect();
    }
    Ok(elf)
}

fn resolve_library(
    name: &str,
    search: &[String],
    source_parent: &Path,
    target_parent: &Path,
) -> io::Result<(PathBuf, PathBuf)> {
    if !library_name(name) {
        return Err(invalid("invalid ELF library name"));
    }
    let mut directories = Vec::new();
    for entry in search {
        let expand = |parent: &Path| -> io::Result<PathBuf> {
            let value = entry.replace("${ORIGIN}", "$ORIGIN");
            let path = if let Some(suffix) = value.strip_prefix("$ORIGIN") {
                if !suffix.is_empty() && !suffix.starts_with('/') {
                    return Err(invalid("invalid ELF origin"));
                }
                normalize(&parent.join(suffix.trim_start_matches('/')))?
            } else {
                if value.contains('$') {
                    return Err(invalid("unsupported ELF search token"));
                }
                normalize(Path::new(&value))?
            };
            Ok(path)
        };
        directories.push((expand(source_parent)?, expand(target_parent)?));
    }
    let multiarch = if cfg!(target_arch = "x86_64") {
        "x86_64-linux-gnu"
    } else {
        "aarch64-linux-gnu"
    };
    for directory in [
        format!("/lib/{multiarch}"),
        format!("/usr/lib/{multiarch}"),
        "/lib64".into(),
        "/usr/lib64".into(),
        "/lib".into(),
        "/usr/lib".into(),
    ] {
        directories.push((directory.clone().into(), directory.into()));
    }
    for (source, target) in directories {
        let source = source.join(name);
        let target = target.join(name);
        require_bundle_alias(&target)?;
        match fs::metadata(&source) {
            Ok(metadata) if metadata.is_file() => return Ok((source, target)),
            Ok(_) => return Err(invalid("ELF dependency is not a regular file")),
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(error),
        }
    }
    Err(io::Error::new(
        io::ErrorKind::NotFound,
        format!("unresolved native ELF dependency: {name}"),
    ))
}

fn admit_bytes(total: &mut u64, size: u64) -> io::Result<()> {
    if size == 0 || size > MAX_FILE_BYTES {
        return Err(invalid("runtime member exceeds its byte bound"));
    }
    *total = total
        .checked_add(size)
        .ok_or_else(|| invalid("runtime bundle size overflow"))?;
    if *total > microsandbox_jailer::MAX_IMMUTABLE_BYTES {
        return Err(invalid("runtime bundle exceeds its aggregate byte bound"));
    }
    Ok(())
}

fn require_bundle_alias(path: &Path) -> io::Result<()> {
    let value = path
        .to_str()
        .ok_or_else(|| invalid("non-UTF8 bundle alias"))?;
    if !["/bundle/", "/lib/", "/lib64/", "/usr/lib/", "/usr/lib64/"]
        .iter()
        .any(|prefix| value.starts_with(prefix))
        || value.len() > 4096
        || value.as_bytes().contains(&0)
        || value[1..]
            .split('/')
            .any(|part| part.is_empty() || part == "." || part == "..")
    {
        return Err(invalid(
            "ELF alias is outside the fixed immutable projection grammar",
        ));
    }
    Ok(())
}

fn normalize(path: &Path) -> io::Result<PathBuf> {
    if !path.is_absolute() {
        return Err(invalid("relative ELF library search refused"));
    }
    let mut normalized = PathBuf::from("/");
    for component in path.components() {
        match component {
            Component::Normal(value) => normalized.push(value),
            Component::ParentDir if normalized.pop() => {}
            Component::RootDir | Component::CurDir => {}
            _ => return Err(invalid("ELF library search escapes root")),
        }
    }
    Ok(normalized)
}

fn library_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 255
        && !matches!(name, "." | "..")
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"._+-".contains(&byte))
}

fn cstring_at(bytes: &[u8], offset: u64) -> io::Result<&str> {
    let offset = usize::try_from(offset).map_err(io::Error::other)?;
    let remaining = bytes
        .get(offset..)
        .ok_or_else(|| invalid("ELF string offset exceeds table"))?;
    let end = remaining
        .iter()
        .position(|byte| *byte == 0)
        .ok_or_else(|| invalid("unterminated ELF string"))?;
    if end == 0 || end > 4096 {
        return Err(invalid("invalid ELF string length"));
    }
    std::str::from_utf8(&remaining[..end]).map_err(io::Error::other)
}

fn u16_at(bytes: &[u8], offset: usize) -> io::Result<u16> {
    Ok(u16::from_le_bytes(
        bytes
            .get(offset..offset + 2)
            .ok_or_else(|| invalid("short ELF field"))?
            .try_into()
            .unwrap(),
    ))
}

fn u64_at(bytes: &[u8], offset: usize) -> io::Result<u64> {
    Ok(u64::from_le_bytes(
        bytes
            .get(offset..offset + 8)
            .ok_or_else(|| invalid("short ELF field"))?
            .try_into()
            .unwrap(),
    ))
}

fn invalid(message: &str) -> io::Error {
    io::Error::other(message)
}

//--------------------------------------------------------------------------------------------------
// Tests
//--------------------------------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn escaped_build_runpath_is_not_an_origin_grant() {
        // This is the literal string in the ELF, not shell syntax. Never turn it into
        // permission to search the working directory or a host build tree.
        let err = resolve_library(
            "libgcc_s.so.1",
            &[r"\$$ORIGIN/../../../build".into()],
            Path::new("/src/target/debug"),
            Path::new("/bundle"),
        )
        .unwrap_err();
        assert!(err.to_string().contains("unsupported ELF search token"));
    }

    #[test]
    fn aliases_never_authorize_system_directories_or_ambient_configuration() {
        for path in [
            "/bundle/msb",
            "/lib64/ld-linux-x86-64.so.2",
            "/usr/lib/aarch64-linux-gnu/libc.so.6",
        ] {
            require_bundle_alias(Path::new(path)).unwrap();
        }
        for path in [
            "/etc/ld.so.preload",
            "/proc/self/mem",
            "/lib",
            "/lib/../etc/passwd",
            "/lib//libc.so",
            "relative",
        ] {
            assert!(
                require_bundle_alias(Path::new(path)).is_err(),
                "accepted {path}"
            );
        }
        assert!(
            resolve_library(
                "libc.so.6",
                &["$UNKNOWN".into()],
                Path::new("/"),
                Path::new("/bundle")
            )
            .is_err()
        );
    }

    #[test]
    fn elf_parser_reads_current_native_process_without_executing_dependencies() {
        let current = File::open("/proc/self/exe").unwrap();
        let elf = parse_elf(&current).unwrap();
        for name in &elf.needed {
            assert!(library_name(name));
        }
        let mut invalid = tempfile::tempfile().unwrap();
        invalid.write_all(&[0; 64]).unwrap();
        assert!(parse_elf(&invalid).is_err());
    }

    #[test]
    fn mutable_cached_object_never_becomes_a_verity_fallback() {
        let root = tempfile::tempdir().unwrap();
        fs::set_permissions(root.path(), fs::Permissions::from_mode(0o700)).unwrap();
        let store = Store::open(root.path()).unwrap();
        let bytes = b"fake immutable bytes";
        let digest: [u8; 32] = Sha256::digest(bytes).into();
        let path = root.path().join(hex::encode(digest));
        fs::write(&path, bytes).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o500)).unwrap();
        assert!(
            store
                .open_object(&hex::encode(digest), digest, bytes.len() as u64)
                .is_err()
        );
    }
}
