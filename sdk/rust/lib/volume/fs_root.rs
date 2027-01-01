//! Capability-scoped access to a named volume's host directory.

use std::collections::VecDeque;
use std::ffi::OsString;
use std::path::{Component, Path, PathBuf};

use cap_std::ambient_authority;
use cap_std::fs::Dir;

use crate::{MicrosandboxError, MicrosandboxResult};

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

/// A pinned root plus its names, used only to translate existing in-root absolute symlinks.
/// All filesystem access uses `dir`, never the translated ambient host path.
pub struct RootedVolumeFs {
    /// The pinned directory; callers must use only relative capability operations.
    pub dir: Dir,
    root_name: PathBuf,
    root_link: Option<(Dir, OsString)>,
}

/// Retain the selected root's identity while releasing its delete-blocking capability.
#[cfg(windows)]
struct WindowsRootRemoval {
    parent: std::fs::File,
    name: OsString,
    // This handle shares deletion and is only used for identity checks, never access.
    identity: Dir,
}

/// Pin the nearest existing ancestor before recreating a missing volume root.
struct MissingRoot {
    parent: Dir,
    names: Vec<OsString>,
}

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

impl RootedVolumeFs {
    /// Follow a relocated root once, then keep the selected directory pinned.
    pub fn open(root: &Path) -> MicrosandboxResult<Self> {
        let dir = Dir::open_ambient_dir(root, ambient_authority())?;
        let root_name = root.canonicalize()?;
        // Canonicalization and opening are separate operations. Verify that the
        // name still identifies our capability before using it to translate links.
        if !same_directory(
            &dir,
            &Dir::open_ambient_dir(&root_name, ambient_authority())?,
        )? {
            return Err(path_escape());
        }
        let root_link = if std::fs::symlink_metadata(root)?.file_type().is_symlink() {
            let parent = root.parent().ok_or_else(path_escape)?;
            let name = root.file_name().ok_or_else(path_escape)?.to_owned();
            Some((Dir::open_ambient_dir(parent, ambient_authority())?, name))
        } else {
            None
        };
        Ok(Self {
            dir,
            root_name,
            root_link,
        })
    }

    /// Recreate missing root directories for Go's MkdirAll contract.
    pub fn open_or_create(root: &Path) -> MicrosandboxResult<Self> {
        match Self::open(root) {
            Ok(opened) => return Ok(opened),
            Err(MicrosandboxError::Io(error)) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(error),
        }
        let created = MissingRoot::prepare(root)?.create()?;
        let opened = Self::open(root)?;
        // A concurrent replacement of the ambient name cannot select a different
        // root after capability-relative creation has selected its directory.
        if !same_directory(&created, &opened.dir)? {
            return Err(path_escape());
        }
        Ok(opened)
    }

    /// Resolve the parent but preserve the final directory entry itself.
    /// Inspection, unlink and rename must also work for dangling symlinks.
    pub fn resolve_entry(&self, path: &str) -> MicrosandboxResult<PathBuf> {
        let path = Path::new(path.trim_start_matches('/'));
        match path.components().next_back() {
            Some(Component::Normal(name)) => {
                let parent = path.parent().unwrap_or_else(|| Path::new(""));
                Ok(self
                    .resolve(parent.to_str().ok_or_else(path_escape)?)?
                    .join(name))
            }
            _ => self.resolve(path.to_str().ok_or_else(path_escape)?),
        }
    }

    /// Delete the selected root and its contents, for Go's RemoveAll contract.
    pub fn remove_root(self) -> MicrosandboxResult<()> {
        self.remove_root_with_mode(true)
    }

    /// Delete only an empty root, retaining Go's nonrecursive Remove contract.
    pub fn remove_empty_root(self) -> MicrosandboxResult<()> {
        self.remove_root_with_mode(false)
    }

    fn remove_root_with_mode(mut self, recursive: bool) -> MicrosandboxResult<()> {
        // os.RemoveAll on a symlinked root unlinks the root link, leaving the
        // relocated directory intact. Never recurse through this ambient name.
        if let Some((parent, name)) = self.root_link.take() {
            #[cfg(unix)]
            parent.remove_file(name)?;
            #[cfg(windows)]
            {
                let entry = crate::sandbox::windows_open_relative_for_removal(
                    &parent.into_std_file(),
                    &name,
                )?;
                use std::os::windows::fs::MetadataExt;
                if entry.metadata()?.file_attributes() & 0x400 == 0 {
                    return Err(path_escape());
                }
                crate::sandbox::windows_remove_open_entry(entry)?;
            }
            return Ok(());
        }
        #[cfg(not(windows))]
        if recursive {
            self.dir.remove_open_dir_all()?;
        } else {
            // Let the OS check emptiness atomically; never enumerate then recurse.
            self.dir.remove_open_dir()?;
        }
        #[cfg(windows)]
        WindowsRootRemoval::prepare(self)?.remove(recursive)?;
        Ok(())
    }

    /// Translate alternate absolute spellings only after verifying the real root.
    fn relative_target(&self, target: &Path) -> MicrosandboxResult<PathBuf> {
        let mut ancestor = target.to_owned();
        let mut suffix = Vec::new();
        let canonical = loop {
            match ancestor.canonicalize() {
                Ok(path) => break path,
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                    let component = ancestor.components().next_back().ok_or_else(path_escape)?;
                    match component {
                        Component::Normal(name) => suffix.push(name.to_owned()),
                        Component::ParentDir => suffix.push(OsString::from("..")),
                        _ => return Err(path_escape()),
                    }
                    ancestor.pop();
                }
                Err(error) => return Err(error.into()),
            }
        };
        let named_root = Dir::open_ambient_dir(&self.root_name, ambient_authority())?;
        if !same_directory(&self.dir, &named_root)? {
            return Err(path_escape());
        }
        let mut relative = canonical
            .strip_prefix(&self.root_name)
            .map_err(|_| path_escape())?
            .to_owned();
        for part in suffix.into_iter().rev() {
            relative.push(part);
        }
        // The result is used only through `dir`: a later alias/name replacement
        // cannot turn this verified in-root destination into ambient access.
        Ok(relative)
    }

    /// Resolve link semantics without using the result as an ambient pathname.
    ///
    /// Existing APIs follow final symlinks and allow `..` within the volume. Resolve
    /// those components in order, including dangling links and missing suffixes. The
    /// final capability operation resolves again under the pinned root, so swapping
    /// a component after this walk cannot redirect the operation outside the volume.
    pub fn resolve(&self, path: &str) -> MicrosandboxResult<PathBuf> {
        // Public volume paths use a leading slash to denote this volume's root.
        let mut pending = components(Path::new(path.trim_start_matches('/')))?;
        let mut resolved = PathBuf::new();
        let mut followed = 0;
        while let Some(component) = pending.pop_front() {
            if component == ".." {
                if !resolved.pop() {
                    return Err(path_escape());
                }
                continue;
            }
            let candidate = resolved.join(&component);
            match self.dir.symlink_metadata(&candidate) {
                Ok(metadata) if metadata.is_symlink() => {
                    followed += 1;
                    if followed > 40 {
                        return Err(MicrosandboxError::SandboxFsOps(
                            "too many symlinks within volume root".into(),
                        ));
                    }
                    let target = self.dir.read_link_contents(&candidate)?;
                    let target = if target.is_absolute() {
                        resolved.clear();
                        self.relative_target(&target)?
                    } else {
                        target
                    };
                    let mut link_components = components(&target)?;
                    link_components.append(&mut pending);
                    pending = link_components;
                }
                Ok(metadata) => {
                    if !pending.is_empty() && !metadata.is_dir() {
                        return Err(std::io::Error::new(
                            std::io::ErrorKind::NotADirectory,
                            "volume path component is not a directory",
                        )
                        .into());
                    }
                    resolved.push(component);
                }
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                    // Do not erase `missing/..`: reads must still report the missing
                    // directory, while writes can create parents with normal OS semantics.
                    // The capability operation validates any links that appear afterward.
                    let mut depth = resolved.components().count() + 1;
                    resolved.push(component);
                    for remainder in pending {
                        if remainder == ".." {
                            depth = depth.checked_sub(1).ok_or_else(path_escape)?;
                        } else {
                            depth += 1;
                        }
                        resolved.push(remainder);
                    }
                    return Ok(resolved);
                }
                Err(error) => return Err(error.into()),
            }
        }
        if resolved.as_os_str().is_empty() {
            resolved.push(".");
        }
        Ok(resolved)
    }

    /// Remove a directory tree without reopening an ambient path on Windows.
    pub fn remove_dir_all(&self, path: &Path) -> std::io::Result<()> {
        #[cfg(windows)]
        {
            let name = path.file_name().ok_or_else(|| {
                std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "remove_dir cannot target the volume root",
                )
            })?;
            let parent_path = path.parent().unwrap_or_else(|| Path::new("."));
            let parent = if parent_path.as_os_str().is_empty() {
                self.dir.try_clone()?
            } else {
                self.dir.open_dir(parent_path)?
            }
            .into_std_file();
            let entry = crate::sandbox::windows_open_relative_for_removal(&parent, name)?;
            if !entry.metadata()?.is_dir() {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::NotADirectory,
                    "recursive directory removal requires a directory",
                ));
            }
            crate::sandbox::windows_remove_open_entry(entry)?;
        }
        #[cfg(not(windows))]
        self.dir.remove_dir_all(path)?;
        Ok(())
    }

    /// Open and validate a regular source file before mutating a copy destination.
    pub fn open_copy_source(&self, source: &Path) -> std::io::Result<cap_std::fs::File> {
        let metadata = self.dir.metadata(source)?;
        if metadata.is_dir() {
            return Err(std::io::Error::from(std::io::ErrorKind::IsADirectory));
        }
        if !metadata.is_file() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "the source path is not an existing regular file",
            ));
        }
        let file = self.dir.open(source)?;
        let opened = file.metadata()?;
        if opened.is_dir() {
            return Err(std::io::Error::from(std::io::ErrorKind::IsADirectory));
        }
        if !opened.is_file() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "the source path is not an existing regular file",
            ));
        }
        Ok(file)
    }

    /// Copy bytes from an already-opened regular source file into `destination`
    /// without truncating before handle identity is verified.
    ///
    /// Opens `destination` without `O_TRUNC`, compares the two open file
    /// handles directly, returns `Ok(())` as a no-op if they refer to the same
    /// file (including read-only files), and otherwise truncates and copies
    /// through the open handles while preserving platform metadata.
    pub fn copy_from_open(
        &self,
        source: &mut cap_std::fs::File,
        destination: &Path,
    ) -> std::io::Result<()> {
        let source_meta = source.metadata()?;
        let mut options = cap_std::fs::OpenOptions::new();
        options.write(true).create(true);
        #[cfg(unix)]
        {
            use cap_std::fs::{MetadataExt, OpenOptionsExt};
            options.mode(source_meta.mode());
        }
        let dest_file = match self.dir.open_with(destination, &options) {
            Ok(file) => file,
            Err(error) if error.kind() == std::io::ErrorKind::PermissionDenied => {
                // Copying a read-only regular file onto itself (or a hardlink/
                // symlink alias) fails write-open; check identity without write
                // access so documented same-file no-op behavior still holds.
                if self.same_file_readonly(&source_meta, source, destination)? {
                    return Ok(());
                }
                return Err(error);
            }
            Err(error) => return Err(error),
        };
        let dest_meta = dest_file.metadata()?;
        if same_open_file(&source_meta, source, &dest_meta, &dest_file)? {
            return Ok(());
        }
        if dest_meta.is_file() {
            #[cfg(unix)]
            prepare_unix_copy_destination(&dest_file, &source_meta, &dest_meta)?;
            #[cfg(not(unix))]
            dest_file.set_len(0)?;
        }
        #[cfg(target_os = "macos")]
        {
            use std::os::fd::AsRawFd;
            let flags = if dest_meta.is_file() {
                libc::COPYFILE_STAT
                    | libc::COPYFILE_ACL
                    | libc::COPYFILE_XATTR
                    | libc::COPYFILE_DATA
            } else {
                libc::COPYFILE_DATA
            };
            // Both descriptors remain valid for the duration of fcopyfile.
            let rc = unsafe {
                libc::fcopyfile(
                    source.as_raw_fd(),
                    dest_file.as_raw_fd(),
                    std::ptr::null_mut(),
                    flags,
                )
            };
            if rc < 0 {
                return Err(std::io::Error::last_os_error());
            }
        }
        #[cfg(not(target_os = "macos"))]
        {
            let mut dest_file = dest_file;
            std::io::copy(source, &mut dest_file)?;
            #[cfg(windows)]
            if dest_meta.is_file() {
                dest_file.set_permissions(source_meta.permissions())?;
            }
        }
        Ok(())
    }

    fn same_file_readonly(
        &self,
        _source_meta: &cap_std::fs::Metadata,
        _source: &cap_std::fs::File,
        destination: &Path,
    ) -> std::io::Result<bool> {
        let dest_meta = match self.dir.metadata(destination) {
            Ok(metadata) => metadata,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(false),
            Err(error) => return Err(error),
        };
        if !dest_meta.is_file() {
            return Ok(false);
        }
        #[cfg(unix)]
        {
            use cap_std::fs::MetadataExt;
            Ok(_source_meta.dev() == dest_meta.dev() && _source_meta.ino() == dest_meta.ino())
        }
        #[cfg(windows)]
        {
            use cap_std::fs::{OpenOptions, OpenOptionsExt};
            use std::os::windows::io::AsRawHandle;
            use windows_sys::Win32::Storage::FileSystem::{
                FILE_READ_ATTRIBUTES, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE,
            };
            let mut options = OpenOptions::new();
            options
                .access_mode(FILE_READ_ATTRIBUTES)
                .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE);
            let dest = match self.dir.open_with(destination, &options) {
                Ok(file) => file,
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(false),
                Err(error) => return Err(error),
            };
            Ok(windows_file_identity(_source.as_raw_handle())?
                == windows_file_identity(dest.as_raw_handle())?)
        }
    }

    /// Create parents through the pinned directory capability.
    pub fn ensure_parent(&self, path: &Path) -> MicrosandboxResult<()> {
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            self.dir.create_dir_all(parent)?;
        }
        Ok(())
    }
}

#[cfg(windows)]
impl WindowsRootRemoval {
    fn prepare(root: RootedVolumeFs) -> MicrosandboxResult<Self> {
        use std::os::windows::fs::OpenOptionsExt;
        use windows_sys::Win32::Storage::FileSystem::{
            FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, FILE_READ_ATTRIBUTES,
            FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE,
        };

        let parent = root.root_name.parent().ok_or_else(path_escape)?;
        let name = root
            .root_name
            .file_name()
            .ok_or_else(path_escape)?
            .to_owned();
        let parent = Dir::open_ambient_dir(parent, ambient_authority())?.into_std_file();
        // cap-std roots deny FILE_SHARE_DELETE, so a DELETE handle cannot coexist
        // with them. First pin the same object's identity without requesting DELETE.
        // Keeping this handle alive also prevents file-ID reuse during the handoff.
        let identity = Dir::from_std_file(
            std::fs::OpenOptions::new()
                .access_mode(FILE_READ_ATTRIBUTES)
                .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE)
                .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
                .open(&root.root_name)?,
        );
        if !same_directory(&root.dir, &identity)? {
            return Err(path_escape());
        }
        drop(root);
        Ok(Self {
            parent,
            name,
            identity,
        })
    }

    fn remove(self, recursive: bool) -> MicrosandboxResult<()> {
        // After releasing the capability, the name can change. Open without
        // following a replacement link and verify identity before any deletion.
        let entry = crate::sandbox::windows_open_relative_for_removal(&self.parent, &self.name)?;
        let selected = Dir::from_std_file(entry.try_clone()?);
        if !same_directory(&self.identity, &selected)? {
            return Err(path_escape());
        }
        drop(selected);
        drop(self.identity);
        if recursive {
            crate::sandbox::windows_remove_open_entry(entry)?;
        } else {
            // FileDispositionInfo rejects a nonempty directory without deleting
            // any descendants, using the same identity-checked deletion handle.
            crate::sandbox::windows_mark_delete(&entry)?;
        }
        Ok(())
    }
}

impl MissingRoot {
    fn prepare(root: &Path) -> MicrosandboxResult<Self> {
        let mut ancestor = root;
        let mut names = Vec::new();
        loop {
            match Dir::open_ambient_dir(ancestor, ambient_authority()) {
                Ok(parent) => return Ok(Self { parent, names }),
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                    names.push(ancestor.file_name().ok_or_else(path_escape)?.to_owned());
                    ancestor = ancestor.parent().ok_or_else(path_escape)?;
                }
                Err(error) => return Err(error.into()),
            }
        }
    }

    fn create(self) -> MicrosandboxResult<Dir> {
        let mut parent = self.parent;
        for name in self.names.into_iter().rev() {
            let mut options = cap_std::fs::DirBuilder::new();
            options.recursive(false);
            #[cfg(unix)]
            {
                use cap_std::fs::DirBuilderExt;
                options.mode(0o755);
            }
            match parent.create_dir_with(&name, &options) {
                Ok(()) => {}
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
                Err(error) => return Err(error.into()),
            }
            // Each newly appearing component must be a real directory. Following
            // a concurrent symlink here could create descendants outside our root.
            parent = Dir::from_std_file(cap_primitives::fs::open_dir_nofollow(
                &parent.into_std_file(),
                Path::new(&name),
            )?);
        }
        Ok(parent)
    }
}

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

#[cfg(unix)]
fn prepare_unix_copy_destination(
    dest_file: &cap_std::fs::File,
    source_meta: &cap_std::fs::Metadata,
    dest_meta: &cap_std::fs::Metadata,
) -> std::io::Result<()> {
    use cap_std::fs::{MetadataExt, Permissions, PermissionsExt};

    let source_bits = source_meta.mode() & 0o7777;
    let dest_bits = dest_meta.mode() & 0o7777;
    let source_special = source_bits & 0o7000;
    let adds_special = (source_special & !(dest_bits & 0o7000)) != 0;
    let mut restricted_bits = if adds_special {
        // When source adds special bits (S_ISUID/S_ISGID/S_ISVTX), include
        // them in the pre-truncation fchmod while stripping execute and
        // group/other bits so OS checks (such as XNU rejecting S_ISGID for an
        // unowned group) fail before set_len(0) without exposing old contents
        // or making the old file executable with elevated bits.
        ((source_bits & dest_bits) & 0o0600) | source_special
    } else {
        source_bits & dest_bits
    };
    // On XNU (macOS), fchmod only checks WRITE_SECURITY (inode ownership) and
    // S_ISGID group membership when the requested mode differs from the
    // inode's current mode. Whenever a post-truncation chmod or special-bit
    // update will run and restricted_bits equals dest_bits (e.g. 0666 over
    // 0660, 0644 over 0600, 02755 over 02600, or an ACL-writable 0000 file),
    // force a real mode transition before set_len(0) without granting read,
    // execute, or group/other access.
    if (source_special != 0 || restricted_bits != source_bits) && restricted_bits == dest_bits {
        if (restricted_bits & 0o0777) != 0 {
            let clear_bit = 1u32 << (restricted_bits & 0o0777).trailing_zeros();
            restricted_bits &= !clear_bit;
        } else {
            restricted_bits |= 0o0200;
        }
    }
    // Restrict before truncating: verifies fchmod ownership/special-bit rules
    // before emptying an existing destination, tightens looser modes
    // immediately, and never widens a private destination while its old
    // contents are still present.
    dest_file.set_permissions(Permissions::from_mode(restricted_bits))?;
    dest_file.set_len(0)?;
    if restricted_bits != source_bits {
        dest_file.set_permissions(source_meta.permissions())?;
    }
    Ok(())
}

fn same_open_file(
    _source_meta: &cap_std::fs::Metadata,
    _source: &cap_std::fs::File,
    _dest_meta: &cap_std::fs::Metadata,
    _dest: &cap_std::fs::File,
) -> std::io::Result<bool> {
    #[cfg(unix)]
    {
        use cap_std::fs::MetadataExt;
        Ok(_source_meta.dev() == _dest_meta.dev() && _source_meta.ino() == _dest_meta.ino())
    }
    #[cfg(windows)]
    {
        use std::os::windows::io::AsRawHandle;
        Ok(windows_file_identity(_source.as_raw_handle())?
            == windows_file_identity(_dest.as_raw_handle())?)
    }
}

fn same_directory(left: &Dir, right: &Dir) -> std::io::Result<bool> {
    #[cfg(unix)]
    {
        use cap_std::fs::MetadataExt;
        let left = left.dir_metadata()?;
        let right = right.dir_metadata()?;
        Ok(left.dev() == right.dev() && left.ino() == right.ino())
    }
    #[cfg(windows)]
    {
        use std::os::windows::io::AsRawHandle;
        Ok(windows_file_identity(left.as_raw_handle())?
            == windows_file_identity(right.as_raw_handle())?)
    }
}

#[cfg(windows)]
fn windows_file_identity(
    handle: std::os::windows::io::RawHandle,
) -> std::io::Result<(u32, u32, u32)> {
    use windows_sys::Win32::Storage::FileSystem::{
        BY_HANDLE_FILE_INFORMATION, GetFileInformationByHandle,
    };
    let mut info = std::mem::MaybeUninit::<BY_HANDLE_FILE_INFORMATION>::uninit();
    // Both handles remain owned for the duration of this identity check.
    if unsafe { GetFileInformationByHandle(handle, info.as_mut_ptr()) } == 0 {
        return Err(std::io::Error::last_os_error());
    }
    let info = unsafe { info.assume_init() };
    Ok((
        info.dwVolumeSerialNumber,
        info.nFileIndexHigh,
        info.nFileIndexLow,
    ))
}

fn components(path: &Path) -> MicrosandboxResult<VecDeque<OsString>> {
    path.components()
        .filter_map(|component| match component {
            Component::CurDir => None,
            Component::Normal(name) => Some(Ok(name.to_owned())),
            Component::ParentDir => Some(Ok(OsString::from(".."))),
            // Reject drive-relative names, UNC paths, and rooted Windows backslash paths.
            Component::Prefix(_) | Component::RootDir => Some(Err(path_escape())),
        })
        .collect()
}

fn path_escape() -> MicrosandboxError {
    MicrosandboxError::SandboxFsOps("path traversal outside volume root".into())
}

//--------------------------------------------------------------------------------------------------
// Tests
//--------------------------------------------------------------------------------------------------

#[cfg(all(test, unix))]
mod tests {
    use std::os::unix::fs::symlink;

    use super::*;

    #[test]
    fn missing_root_creation_stays_with_its_pinned_parent() {
        let temp = tempfile::tempdir().unwrap();
        let parent = temp.path().join("parent");
        let moved = temp.path().join("moved");
        let outside = temp.path().join("outside");
        std::fs::create_dir(&parent).unwrap();
        std::fs::create_dir(&outside).unwrap();
        let missing = MissingRoot::prepare(&parent.join("nested/volume")).unwrap();
        std::fs::rename(&parent, &moved).unwrap();
        std::os::unix::fs::symlink(&outside, &parent).unwrap();

        let selected = missing.create().unwrap();
        selected.write("marker", b"inside").unwrap();
        assert_eq!(
            std::fs::read(moved.join("nested/volume/marker")).unwrap(),
            b"inside"
        );
        assert_eq!(std::fs::read_dir(&outside).unwrap().count(), 0);
    }

    #[test]
    fn missing_root_creation_rejects_a_new_symlink_component() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("missing/volume");
        let outside = temp.path().join("outside");
        std::fs::create_dir(&outside).unwrap();
        let missing = MissingRoot::prepare(&root).unwrap();
        std::os::unix::fs::symlink(&outside, temp.path().join("missing")).unwrap();

        assert!(missing.create().is_err());
        assert_eq!(std::fs::read_dir(&outside).unwrap().count(), 0);
    }

    #[test]
    fn mutations_stay_confined_after_a_resolved_component_is_swapped() {
        let temp = tempfile::tempdir().unwrap();
        let volume = temp.path().join("volume");
        let outside = temp.path().join("outside");
        std::fs::create_dir_all(volume.join("nested")).unwrap();
        std::fs::create_dir_all(&outside).unwrap();
        std::fs::write(outside.join("sentinel"), b"outside").unwrap();
        std::fs::write(volume.join("source"), b"inside").unwrap();
        let root = RootedVolumeFs::open(&volume).unwrap();
        let destination = root.resolve("nested/sentinel").unwrap();
        let directory = root.resolve("nested").unwrap();

        // Deterministically swap the directory in the old check/use window.
        std::fs::remove_dir(volume.join("nested")).unwrap();
        symlink(&outside, volume.join("nested")).unwrap();

        assert!(root.dir.read(&destination).is_err());
        assert!(root.dir.write(&destination, b"overwrite").is_err());
        assert!(root.dir.create(&destination).is_err());
        assert!(root.dir.create_dir_all(directory.join("new")).is_err());
        assert!(root.dir.read_dir(&directory).is_err());
        assert!(root.dir.metadata(&destination).is_err());
        assert!(root.dir.try_exists(&destination).is_err());
        assert!(root.dir.remove_file(&destination).is_err());
        assert!(root.dir.copy("source", &root.dir, &destination).is_err());
        assert!(root.dir.rename("source", &root.dir, &destination).is_err());
        // Recursive deletion may remove the symlink itself, but cannot enter its target.
        let _ = root.remove_dir_all(&directory);
        assert_eq!(std::fs::read(outside.join("sentinel")).unwrap(), b"outside");
        assert_eq!(std::fs::read_dir(&outside).unwrap().count(), 1);
    }

    #[test]
    fn root_cleanup_cannot_delete_a_replacement_tree() {
        let temp = tempfile::tempdir().unwrap();
        let volume = temp.path().join("volume");
        let moved = temp.path().join("moved");
        let outside = temp.path().join("outside");
        std::fs::create_dir(&volume).unwrap();
        std::fs::create_dir(&outside).unwrap();
        std::fs::write(volume.join("file"), b"inside").unwrap();
        std::fs::write(outside.join("sentinel"), b"outside").unwrap();
        let root = RootedVolumeFs::open(&volume).unwrap();
        std::fs::rename(&volume, &moved).unwrap();
        symlink(&outside, &volume).unwrap();
        root.remove_root().unwrap();
        assert!(!moved.exists());
        assert_eq!(std::fs::read(outside.join("sentinel")).unwrap(), b"outside");
    }

    #[test]
    fn alternate_absolute_link_cannot_redirect_access_after_resolution() {
        let temp = tempfile::tempdir().unwrap();
        let volume = temp.path().join("volume");
        let alias = temp.path().join("alias");
        let outside = temp.path().join("outside");
        std::fs::create_dir(&volume).unwrap();
        std::fs::create_dir(&outside).unwrap();
        symlink(&volume, &alias).unwrap();
        symlink(alias.join("file"), volume.join("link")).unwrap();
        std::fs::write(volume.join("file"), b"inside").unwrap();
        std::fs::write(outside.join("file"), b"outside").unwrap();
        let root = RootedVolumeFs::open(&volume).unwrap();
        let destination = root.resolve("link").unwrap();
        std::fs::remove_file(&alias).unwrap();
        symlink(&outside, &alias).unwrap();
        root.dir.write(destination, b"updated").unwrap();
        assert_eq!(std::fs::read(volume.join("file")).unwrap(), b"updated");
        assert_eq!(std::fs::read(outside.join("file")).unwrap(), b"outside");
        assert!(root.resolve("link").is_err());
    }

    #[test]
    fn opened_root_remains_the_same_directory_after_replacement() {
        let temp = tempfile::tempdir().unwrap();
        let volume = temp.path().join("volume");
        let moved = temp.path().join("moved");
        let outside = temp.path().join("outside");
        std::fs::create_dir(&volume).unwrap();
        std::fs::create_dir(&outside).unwrap();
        std::fs::write(volume.join("sentinel"), b"inside").unwrap();
        std::fs::write(outside.join("sentinel"), b"outside").unwrap();
        let root = RootedVolumeFs::open(&volume).unwrap();
        std::fs::rename(&volume, &moved).unwrap();
        symlink(&outside, &volume).unwrap();

        assert_eq!(
            root.dir.read(root.resolve("sentinel").unwrap()).unwrap(),
            b"inside"
        );
        assert_eq!(
            RootedVolumeFs::open(&volume)
                .unwrap()
                .dir
                .read("sentinel")
                .unwrap(),
            b"outside"
        );
    }

    #[test]
    fn prepare_unix_copy_destination_never_widens_on_truncation_failure() {
        use std::os::unix::fs::PermissionsExt;

        let temp = tempfile::tempdir().unwrap();
        let public_src = temp.path().join("public.txt");
        let private_dst = temp.path().join("private.txt");
        std::fs::write(&public_src, b"public").unwrap();
        std::fs::set_permissions(&public_src, std::fs::Permissions::from_mode(0o644)).unwrap();
        std::fs::write(&private_dst, b"top-secret").unwrap();
        std::fs::set_permissions(&private_dst, std::fs::Permissions::from_mode(0o600)).unwrap();

        let root = RootedVolumeFs::open(temp.path()).unwrap();
        let source_meta = root.dir.metadata("public.txt").unwrap();
        // Opening read-only lets fchmod succeed while forcing ftruncate(0) to fail.
        let readonly_dst = root.dir.open("private.txt").unwrap();
        let dest_meta = readonly_dst.metadata().unwrap();

        let err = prepare_unix_copy_destination(&readonly_dst, &source_meta, &dest_meta)
            .expect_err("ftruncate on a read-only descriptor must fail");
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);
        // Widening forces a strictly tighter pre-truncation mode transition
        // (0600 -> 0400) so XNU checks WRITE_SECURITY before set_len(0) without
        // exposing private contents.
        assert_eq!(
            std::fs::metadata(&private_dst)
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o400
        );
        assert_eq!(std::fs::read(&private_dst).unwrap(), b"top-secret");
        std::fs::set_permissions(&private_dst, std::fs::Permissions::from_mode(0o600)).unwrap();

        // Tightening still happens before truncation fails.
        let secret_src = temp.path().join("secret.txt");
        let loose_dst = temp.path().join("loose.txt");
        std::fs::write(&secret_src, b"secret").unwrap();
        std::fs::set_permissions(&secret_src, std::fs::Permissions::from_mode(0o600)).unwrap();
        std::fs::write(&loose_dst, b"old-public").unwrap();
        std::fs::set_permissions(&loose_dst, std::fs::Permissions::from_mode(0o644)).unwrap();

        let secret_meta = root.dir.metadata("secret.txt").unwrap();
        let readonly_loose = root.dir.open("loose.txt").unwrap();
        let loose_meta = readonly_loose.metadata().unwrap();
        let err = prepare_unix_copy_destination(&readonly_loose, &secret_meta, &loose_meta)
            .expect_err("ftruncate on a read-only descriptor must fail");
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);
        assert_eq!(
            std::fs::metadata(&loose_dst).unwrap().permissions().mode() & 0o777,
            0o600
        );

        // Adding S_ISGID over an executable destination strips execute and
        // group/other bits before truncation so old contents are never exposed
        // or executable with elevated bits if truncation fails.
        let sgid_src = temp.path().join("sgid.txt");
        let exec_dst = temp.path().join("exec.txt");
        std::fs::write(&sgid_src, b"sgid").unwrap();
        std::fs::set_permissions(&sgid_src, std::fs::Permissions::from_mode(0o2755)).unwrap();
        std::fs::write(&exec_dst, b"old-bin").unwrap();
        std::fs::set_permissions(&exec_dst, std::fs::Permissions::from_mode(0o755)).unwrap();

        let sgid_meta = root.dir.metadata("sgid.txt").unwrap();
        let sgid_preserved =
            (std::fs::metadata(&sgid_src).unwrap().permissions().mode() & 0o2000) != 0;
        let readonly_exec = root.dir.open("exec.txt").unwrap();
        let exec_meta = readonly_exec.metadata().unwrap();
        let err = prepare_unix_copy_destination(&readonly_exec, &sgid_meta, &exec_meta)
            .expect_err("ftruncate on a read-only descriptor must fail");
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);
        let exec_after = std::fs::metadata(&exec_dst).unwrap().permissions().mode() & 0o7777;
        assert_eq!(exec_after & 0o0177, 0);
        if sgid_preserved {
            assert_eq!(exec_after, 0o2600);
        }
        assert_eq!(std::fs::read(&exec_dst).unwrap(), b"old-bin");

        // Copying an S_ISGID source over an existing S_ISGID destination (02600)
        // must still force a mode transition before truncation (02600 -> 02400)
        // so XNU evaluates S_ISGID group membership before set_len(0).
        let existing_sgid_dst = temp.path().join("existing-sgid.txt");
        std::fs::write(&existing_sgid_dst, b"keep-sgid").unwrap();
        std::fs::set_permissions(&existing_sgid_dst, std::fs::Permissions::from_mode(0o2600))
            .unwrap();
        let readonly_sgid = root.dir.open("existing-sgid.txt").unwrap();
        let existing_sgid_meta = readonly_sgid.metadata().unwrap();
        let err = prepare_unix_copy_destination(&readonly_sgid, &sgid_meta, &existing_sgid_meta)
            .expect_err("ftruncate on a read-only descriptor must fail");
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);
        if sgid_preserved {
            assert_eq!(
                std::fs::metadata(&existing_sgid_dst)
                    .unwrap()
                    .permissions()
                    .mode()
                    & 0o7777,
                0o2400
            );
        }
        assert_eq!(std::fs::read(&existing_sgid_dst).unwrap(), b"keep-sgid");

        // Widening a 0000 destination (e.g. ACL-writable) forces a 0000 -> 0200
        // owner-write-only transition before truncation without granting read,
        // execute, or group/other bits.
        let zero_dst = temp.path().join("zero-mode.txt");
        std::fs::write(&zero_dst, b"zero-secret").unwrap();
        let readonly_zero = root.dir.open("zero-mode.txt").unwrap();
        std::fs::set_permissions(&zero_dst, std::fs::Permissions::from_mode(0o000)).unwrap();
        let zero_meta = readonly_zero.metadata().unwrap();
        let err = prepare_unix_copy_destination(&readonly_zero, &source_meta, &zero_meta)
            .expect_err("ftruncate on a read-only descriptor must fail");
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);
        assert_eq!(
            std::fs::metadata(&zero_dst).unwrap().permissions().mode() & 0o777,
            0o200
        );
        std::fs::set_permissions(&zero_dst, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert_eq!(std::fs::read(&zero_dst).unwrap(), b"zero-secret");
    }
}

#[cfg(all(test, windows))]
mod windows_tests {
    use super::*;

    #[test]
    fn missing_root_creation_rejects_a_new_junction_component() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("missing/volume");
        let outside = temp.path().join("outside");
        std::fs::create_dir(&outside).unwrap();
        let missing = MissingRoot::prepare(&root).unwrap();
        junction(&temp.path().join("missing"), &outside);

        assert!(missing.create().is_err());
        assert_eq!(std::fs::read_dir(&outside).unwrap().count(), 0);
    }

    #[test]
    fn recursive_removal_does_not_follow_descendant_junctions() {
        let temp = tempfile::tempdir().unwrap();
        let volume = temp.path().join("volume");
        let outside = temp.path().join("outside");
        std::fs::create_dir_all(volume.join("remove/nested")).unwrap();
        std::fs::create_dir(&outside).unwrap();
        std::fs::write(volume.join("remove/nested/file"), b"inside").unwrap();
        std::fs::write(outside.join("sentinel"), b"outside").unwrap();
        junction(&volume.join("remove/link"), &outside);
        let root = RootedVolumeFs::open(&volume).unwrap();

        root.remove_dir_all(&root.resolve("remove").unwrap())
            .unwrap();

        assert!(!volume.join("remove").exists());
        assert_eq!(std::fs::read(outside.join("sentinel")).unwrap(), b"outside");
    }

    #[test]
    fn junction_swap_after_resolution_cannot_redirect_a_write() {
        let temp = tempfile::tempdir().unwrap();
        let volume = temp.path().join("volume");
        let outside = temp.path().join("outside");
        std::fs::create_dir_all(volume.join("nested")).unwrap();
        std::fs::create_dir(&outside).unwrap();
        std::fs::write(outside.join("sentinel"), b"outside").unwrap();
        let root = RootedVolumeFs::open(&volume).unwrap();
        let path = root.resolve("nested/sentinel").unwrap();
        std::fs::remove_dir(volume.join("nested")).unwrap();
        junction(&volume.join("nested"), &outside);

        assert!(root.dir.write(path, b"changed").is_err());
        assert_eq!(std::fs::read(outside.join("sentinel")).unwrap(), b"outside");
    }

    #[test]
    fn junction_root_and_alternate_spelling_are_supported() {
        let temp = tempfile::tempdir().unwrap();
        let actual = temp.path().join("actual");
        std::fs::create_dir(&actual).unwrap();
        std::fs::write(actual.join("file"), b"inside").unwrap();
        let volume = temp.path().join("volume");
        let shortcut = temp.path().join("shortcut");
        junction(&volume, &actual);
        junction(&shortcut, &actual);
        junction(&actual.join("internal-link"), &shortcut);
        let root = RootedVolumeFs::open(&volume).unwrap();
        assert_eq!(
            root.dir
                .read(root.resolve("internal-link/file").unwrap())
                .unwrap(),
            b"inside"
        );
        assert_eq!(
            root.dir.read(root.resolve("file").unwrap()).unwrap(),
            b"inside"
        );
        assert_eq!(
            root.relative_target(&shortcut.join("file")).unwrap(),
            Path::new("file")
        );
        root.remove_root().unwrap();
        assert!(!volume.exists());
        assert_eq!(std::fs::read(actual.join("file")).unwrap(), b"inside");
    }

    #[test]
    fn root_cleanup_removes_directory_without_following_junctions() {
        let temp = tempfile::tempdir().unwrap();
        let volume = temp.path().join("volume");
        let outside = temp.path().join("outside");
        std::fs::create_dir_all(volume.join("nested")).unwrap();
        std::fs::create_dir(&outside).unwrap();
        std::fs::write(outside.join("sentinel"), b"outside").unwrap();
        junction(&volume.join("nested").join("link"), &outside);
        let root = RootedVolumeFs::open(&volume).unwrap();
        root.remove_root().unwrap();
        assert!(!volume.exists());
        assert_eq!(std::fs::read(outside.join("sentinel")).unwrap(), b"outside");
    }

    #[test]
    fn root_cleanup_rejects_replacement_during_handle_handoff() {
        for replace_with_junction in [false, true] {
            let temp = tempfile::tempdir().unwrap();
            let volume = temp.path().join("volume");
            let moved = temp.path().join("moved");
            let outside = temp.path().join("outside");
            std::fs::create_dir(&volume).unwrap();
            std::fs::create_dir(&outside).unwrap();
            std::fs::write(volume.join("original"), b"original").unwrap();
            std::fs::write(outside.join("sentinel"), b"outside").unwrap();
            let removal =
                WindowsRootRemoval::prepare(RootedVolumeFs::open(&volume).unwrap()).unwrap();

            // Exercise the exact interval where deletion sharing allows replacement.
            std::fs::rename(&volume, &moved).unwrap();
            if replace_with_junction {
                junction(&volume, &outside);
            } else {
                std::fs::create_dir(&volume).unwrap();
                std::fs::write(volume.join("replacement"), b"replacement").unwrap();
            }
            assert!(removal.remove(true).is_err());
            assert_eq!(std::fs::read(moved.join("original")).unwrap(), b"original");
            assert_eq!(std::fs::read(outside.join("sentinel")).unwrap(), b"outside");
            if !replace_with_junction {
                assert_eq!(
                    std::fs::read(volume.join("replacement")).unwrap(),
                    b"replacement"
                );
            }
        }
    }

    fn junction(link: &Path, target: &Path) {
        let output = std::process::Command::new("cmd")
            .args(["/C", "mklink", "/J"])
            .arg(link.as_os_str().to_string_lossy().replace('/', "\\"))
            .arg(target.as_os_str().to_string_lossy().replace('/', "\\"))
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
    }
}
