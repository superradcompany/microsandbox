//! Move a consumed restore closure out of its sandbox, then delete it off the create path.

use std::collections::HashMap;
use std::ffi::OsStr;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::{LazyLock, Mutex};

use cap_std::ambient_authority;
use cap_std::fs::{Dir, OpenOptions};
#[cfg(any(unix, windows))]
use microsandbox_utils::private_file;
use microsandbox_utils::process_lock;

use crate::sandbox::remove_dir_if_exists;
use crate::{MicrosandboxError, MicrosandboxResult};

//--------------------------------------------------------------------------------------------------
// Constants
//--------------------------------------------------------------------------------------------------

const GARBAGE_DIRECTORY: &str = ".msb-restore-gc";
const LOCK_FILE: &str = ".lock";

static ACTIVE_SWEEPS: LazyLock<Mutex<HashMap<PathBuf, bool>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

struct SweepRegistration {
    key: Option<PathBuf>,
}

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

impl SweepRegistration {
    fn new(key: PathBuf) -> Self {
        Self { key: Some(key) }
    }

    fn disarm(&mut self) {
        self.key = None;
    }
}

//--------------------------------------------------------------------------------------------------
// Trait Implementations
//--------------------------------------------------------------------------------------------------

impl Drop for SweepRegistration {
    fn drop(&mut self) {
        if let Some(key) = self.key.take() {
            let mut active = ACTIVE_SWEEPS.lock().unwrap_or_else(|e| e.into_inner());
            active.remove(&key);
        }
    }
}

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

pub(super) async fn discard(sandboxes_dir: &Path, closure: &Path) -> MicrosandboxResult<()> {
    let sandboxes = sandboxes_dir.to_path_buf();
    let closure_path = closure.to_path_buf();
    let handle = tokio::runtime::Handle::current();
    tokio::task::spawn_blocking(move || {
        let retired = retire_or_remove(&sandboxes, &closure_path)?;
        if let Some((key, gc_dir)) = retired {
            schedule_sweep(&handle, key, sandboxes, gc_dir);
        }
        Ok::<(), MicrosandboxError>(())
    })
    .await
    .map_err(|error| {
        MicrosandboxError::Runtime(format!("consumed checkpoint closure task: {error}"))
    })?
}

fn retire_or_remove(
    sandboxes_dir: &Path,
    closure: &Path,
) -> MicrosandboxResult<Option<(PathBuf, Dir)>> {
    match std::fs::symlink_metadata(closure) {
        Ok(_) => {}
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(MicrosandboxError::Io(error)),
    }
    match retire(sandboxes_dir, closure) {
        Ok(gc_dir) => {
            let key = std::fs::canonicalize(sandboxes_dir)
                .unwrap_or_else(|_| sandboxes_dir.to_path_buf());
            Ok(Some((key, gc_dir)))
        }
        Err(error) => {
            tracing::debug!(
                error = %error,
                path = %closure.display(),
                "removing consumed checkpoint closure in place"
            );
            remove_dir_if_exists(closure).map(|()| None)
        }
    }
}

fn retire(sandboxes_dir: &Path, closure: &Path) -> io::Result<Dir> {
    let closure_parent_path = closure
        .parent()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "closure has no parent"))?;
    let closure_name = closure
        .file_name()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "closure has no name"))?;
    let gc_dir = open_garbage_dir(sandboxes_dir, true)?;
    let closure_parent = Dir::open_ambient_dir(closure_parent_path, ambient_authority())?;
    let retired_name = format!("{:032x}", rand::random::<u128>());
    closure_parent.rename(closure_name, &gc_dir, &retired_name)?;
    Ok(gc_dir)
}

fn schedule_sweep(
    handle: &tokio::runtime::Handle,
    key: PathBuf,
    sandboxes_dir: PathBuf,
    gc_dir: Dir,
) {
    let mut active = ACTIVE_SWEEPS.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(dirty) = active.get_mut(&key) {
        *dirty = true;
        return;
    }
    active.insert(key.clone(), false);
    drop(active);
    drop(handle.spawn_blocking(move || {
        run_sweep_loop(key, sandboxes_dir, gc_dir);
    }));
}

fn run_sweep_loop(key: PathBuf, sandboxes_dir: PathBuf, initial_gc_dir: Dir) {
    let mut registration = SweepRegistration::new(key.clone());
    let mut initial = Some(initial_gc_dir);
    loop {
        if let Some(gc_dir) = initial.take() {
            sweep_garbage_dir(&gc_dir, &sandboxes_dir);
        } else {
            sweep_garbage(&sandboxes_dir);
        }
        let mut active = ACTIVE_SWEEPS.lock().unwrap_or_else(|e| e.into_inner());
        if active.get(&key).copied() == Some(true) {
            active.insert(key.clone(), false);
            continue;
        }
        active.remove(&key);
        registration.disarm();
        break;
    }
}

fn sweep_garbage(sandboxes_dir: &Path) {
    let gc_dir = match open_garbage_dir(sandboxes_dir, false) {
        Ok(dir) => dir,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return,
        Err(error) => {
            tracing::warn!(
                error = %error,
                path = %sandboxes_dir.join(GARBAGE_DIRECTORY).display(),
                "restore garbage sweep skipped"
            );
            return;
        }
    };
    sweep_garbage_dir(&gc_dir, sandboxes_dir);
}

fn sweep_garbage_dir(gc_dir: &Dir, sandboxes_dir: &Path) {
    let lock_file = match open_gc_lock(gc_dir) {
        Ok(file) => file,
        Err(error) => {
            tracing::warn!(
                error = %error,
                path = %sandboxes_dir.join(GARBAGE_DIRECTORY).display(),
                "failed to open restore garbage lock"
            );
            return;
        }
    };
    if let Err(error) = process_lock::lock_exclusive(&lock_file) {
        tracing::warn!(
            error = %error,
            path = %sandboxes_dir.join(GARBAGE_DIRECTORY).display(),
            "failed to lock restore garbage directory"
        );
        return;
    }
    let entries = match gc_dir.entries() {
        Ok(entries) => entries,
        Err(error) => {
            tracing::warn!(
                error = %error,
                path = %sandboxes_dir.join(GARBAGE_DIRECTORY).display(),
                "failed to list restore garbage directory"
            );
            return;
        }
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        if name == OsStr::new(LOCK_FILE) {
            continue;
        }
        if let Err(error) = remove_gc_entry(gc_dir, &name) {
            tracing::warn!(
                error = %error,
                entry = %Path::new(&name).display(),
                "failed to remove consumed checkpoint closure"
            );
        }
    }
}

fn open_garbage_dir(sandboxes_dir: &Path, create: bool) -> io::Result<Dir> {
    let parent_dir = Dir::open_ambient_dir(sandboxes_dir, ambient_authority())?;
    let parent_file = parent_dir.try_clone()?.into_std_file();
    match open_real_child_dir(&parent_file, GARBAGE_DIRECTORY) {
        Ok(dir) => return Ok(dir),
        Err(error) if create && error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(error),
    }

    #[cfg(unix)]
    {
        use cap_std::fs::{DirBuilder, DirBuilderExt};
        let mut builder = DirBuilder::new();
        builder.mode(0o700);
        match parent_dir.create_dir_with(GARBAGE_DIRECTORY, &builder) {
            Ok(()) => {}
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
            Err(error) => return Err(error),
        }
        let file = open_real_child_file(&parent_file, GARBAGE_DIRECTORY)?;
        private_file::harden(&file, true)?;
        Ok(Dir::from_std_file(file))
    }

    #[cfg(windows)]
    {
        match private_file::create_private_directory(&sandboxes_dir.join(GARBAGE_DIRECTORY)) {
            Ok(()) => {}
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
            Err(error) => return Err(error),
        }
        open_real_child_dir(&parent_file, GARBAGE_DIRECTORY)
    }

    #[cfg(not(any(unix, windows)))]
    {
        match parent_dir.create_dir(GARBAGE_DIRECTORY) {
            Ok(()) => {}
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
            Err(error) => return Err(error),
        }
        open_real_child_dir(&parent_file, GARBAGE_DIRECTORY)
    }
}

fn open_real_child_file(parent: &std::fs::File, name: &str) -> io::Result<std::fs::File> {
    let file = cap_primitives::fs::open_dir_nofollow(parent, Path::new(name))?;
    let metadata = file.metadata()?;
    if !metadata.is_dir() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "restore garbage path is not a real directory",
        ));
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        if metadata.file_attributes() & 0x400 != 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "restore garbage path cannot be a reparse point",
            ));
        }
    }
    Ok(file)
}

fn open_real_child_dir(parent: &std::fs::File, name: &str) -> io::Result<Dir> {
    open_real_child_file(parent, name).map(Dir::from_std_file)
}

fn open_gc_lock(gc_dir: &Dir) -> io::Result<std::fs::File> {
    let mut options = OpenOptions::new();
    options.read(true).write(true).create(true);
    let file = gc_dir.open_with(LOCK_FILE, &options)?.into_std();
    #[cfg(unix)]
    private_file::harden(&file, false)?;
    Ok(file)
}

fn remove_gc_entry(gc_dir: &Dir, name: &OsStr) -> io::Result<()> {
    let metadata = match gc_dir.symlink_metadata(name) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error),
    };
    let result = if metadata.file_type().is_symlink() {
        #[cfg(windows)]
        if metadata.is_dir() {
            gc_dir.remove_dir(name)
        } else {
            gc_dir.remove_file(name)
        }
        #[cfg(not(windows))]
        gc_dir.remove_file(name)
    } else if metadata.is_dir() {
        gc_dir.remove_dir_all(name)
    } else {
        gc_dir.remove_file(name)
    };
    match result {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error),
    }
}

//--------------------------------------------------------------------------------------------------
// Tests
//--------------------------------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    fn closure_in(sandbox: &Path) -> PathBuf {
        let closure = sandbox.join(".checkpoint-restore");
        std::fs::create_dir_all(closure.join("objects/ab")).unwrap();
        std::fs::create_dir_all(closure.join("layers")).unwrap();
        std::fs::write(closure.join("objects/ab/cd"), vec![7; 4096]).unwrap();
        std::fs::write(closure.join("layers/layer_base.raw"), vec![9; 4096]).unwrap();
        std::fs::write(closure.join("checkpoint.json"), b"{}").unwrap();
        closure
    }

    fn remaining_gc_entries(garbage: &Path) -> Vec<std::ffi::OsString> {
        std::fs::read_dir(garbage)
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .filter(|name| name != OsStr::new(LOCK_FILE))
            .collect()
    }

    async fn garbage_drained(garbage: &Path) {
        for _ in 0..500 {
            if remaining_gc_entries(garbage).is_empty() {
                return;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        panic!(
            "retired closures were not deleted: {:?}",
            remaining_gc_entries(garbage)
        );
    }

    #[tokio::test]
    async fn closure_leaves_the_sandbox_before_discard_returns() {
        let root = tempfile::tempdir().unwrap();
        let sandboxes = root.path().join("sandboxes");
        let sandbox = sandboxes.join("child");
        let closure = closure_in(&sandbox);
        std::fs::write(sandbox.join("upper.ext4"), b"disk").unwrap();
        let garbage = sandboxes.join(GARBAGE_DIRECTORY);
        closure_in(&garbage.join("interrupted"));

        discard(&sandboxes, &closure).await.unwrap();

        assert!(!closure.exists());
        assert_eq!(
            std::fs::read_dir(&sandbox)
                .unwrap()
                .map(|entry| entry.unwrap().file_name())
                .collect::<Vec<_>>(),
            vec![std::ffi::OsString::from("upper.ext4")]
        );
        garbage_drained(&garbage).await;
        assert!(garbage.is_dir());
    }

    #[tokio::test]
    async fn later_discard_reclaims_orphan_left_after_earlier_sweep_and_across_homes() {
        let root = tempfile::tempdir().unwrap();
        let home_a = root.path().join("home-a/sandboxes");
        let home_b = root.path().join("home-b/sandboxes");

        let closure_a1 = closure_in(&home_a.join("child-1"));
        discard(&home_a, &closure_a1).await.unwrap();
        garbage_drained(&home_a.join(GARBAGE_DIRECTORY)).await;

        closure_in(&home_a.join(GARBAGE_DIRECTORY).join("orphan-after-sweep"));
        let closure_a2 = closure_in(&home_a.join("child-2"));
        discard(&home_a, &closure_a2).await.unwrap();
        garbage_drained(&home_a.join(GARBAGE_DIRECTORY)).await;

        closure_in(&home_b.join(GARBAGE_DIRECTORY).join("orphan-home-b"));
        let closure_b = closure_in(&home_b.join("child-b"));
        discard(&home_b, &closure_b).await.unwrap();
        garbage_drained(&home_b.join(GARBAGE_DIRECTORY)).await;
    }

    #[tokio::test]
    async fn concurrent_discards_drain_all_closures_cleanly() {
        let root = tempfile::tempdir().unwrap();
        let sandboxes = root.path().join("sandboxes");
        let mut closures = Vec::new();
        for index in 0..10 {
            closures.push(closure_in(&sandboxes.join(format!("child-{index}"))));
        }

        let mut tasks = Vec::new();
        for closure in &closures {
            let dir = sandboxes.clone();
            let closure = closure.clone();
            tasks.push(tokio::spawn(async move { discard(&dir, &closure).await }));
        }
        for task in tasks {
            task.await.unwrap().unwrap();
        }
        for closure in &closures {
            assert!(!closure.exists());
        }
        garbage_drained(&sandboxes.join(GARBAGE_DIRECTORY)).await;
    }

    #[tokio::test]
    async fn a_failed_rename_removes_the_closure_in_place() {
        let root = tempfile::tempdir().unwrap();
        let sandboxes = root.path().join("sandboxes");
        let closure = closure_in(&sandboxes.join("child"));
        std::fs::write(sandboxes.join(GARBAGE_DIRECTORY), b"").unwrap();

        discard(&sandboxes, &closure).await.unwrap();

        assert!(!closure.exists());
        assert!(sandboxes.join(GARBAGE_DIRECTORY).is_file());
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn a_symlinked_garbage_dir_removes_in_place_and_leaves_target_intact() {
        let root = tempfile::tempdir().unwrap();
        let sandboxes = root.path().join("sandboxes");
        let closure = closure_in(&sandboxes.join("child"));
        let outside = root.path().join("outside");
        std::fs::create_dir_all(&outside).unwrap();
        let sentinel = outside.join("keep.txt");
        std::fs::write(&sentinel, b"do-not-delete").unwrap();
        std::os::unix::fs::symlink(&outside, sandboxes.join(GARBAGE_DIRECTORY)).unwrap();

        discard(&sandboxes, &closure).await.unwrap();
        sweep_garbage(&sandboxes);

        assert!(!closure.exists());
        assert!(sentinel.is_file());
        assert_eq!(std::fs::read(&sentinel).unwrap(), b"do-not-delete");
    }

    #[tokio::test]
    async fn a_missing_closure_is_not_an_error_and_creates_no_garbage_dir() {
        let root = tempfile::tempdir().unwrap();
        let sandboxes = root.path().join("sandboxes");
        let sandbox = sandboxes.join("child");
        std::fs::create_dir_all(&sandbox).unwrap();

        discard(&sandboxes, &sandbox.join(".checkpoint-restore"))
            .await
            .unwrap();

        assert!(sandbox.is_dir());
        assert!(!sandboxes.join(GARBAGE_DIRECTORY).exists());
    }
}
