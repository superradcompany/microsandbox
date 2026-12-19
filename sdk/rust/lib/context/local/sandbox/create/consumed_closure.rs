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

use crate::config::GlobalConfig;
use crate::context::local::creation::CreationStorage;
use crate::runtime::{launch_contract, spawn};
use crate::sandbox::remove_dir_if_exists;
use crate::{MicrosandboxError, MicrosandboxResult};

//--------------------------------------------------------------------------------------------------
// Constants
//--------------------------------------------------------------------------------------------------

const GARBAGE_DIRECTORY: &str = ".msb-restore-gc";
const LOCK_FILE: &str = ".lock";
const QUEUED_LOCK_FILE: &str = ".queued";

static ACTIVE_SWEEPS: LazyLock<Mutex<HashMap<PathBuf, bool>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

pub(super) enum SweepOwner {
    DetachedProcess(PathBuf),
    BackgroundThread,
}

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

pub(super) async fn resolve_sweeper(config: &GlobalConfig) -> SweepOwner {
    let Ok(runtime) = crate::setup::resolve_runtime(config) else {
        return SweepOwner::BackgroundThread;
    };
    if launch_contract::supports_restore_gc_sweeper(&runtime.msb_path).await {
        SweepOwner::DetachedProcess(runtime.msb_path)
    } else {
        SweepOwner::BackgroundThread
    }
}

pub(super) async fn discard(
    sandboxes_dir: &Path,
    closure: CreationStorage,
    sweeper: SweepOwner,
) -> MicrosandboxResult<()> {
    let sandboxes = sandboxes_dir.to_path_buf();
    tokio::task::spawn_blocking(move || {
        let retired = retire_or_remove(&sandboxes, closure.path())?;
        drop(closure);
        if let Some((key, gc_dir)) = retired {
            schedule_sweep(key, sandboxes, gc_dir, sweeper);
        }
        Ok::<(), MicrosandboxError>(())
    })
    .await
    .map_err(|error| {
        MicrosandboxError::Runtime(format!("consumed checkpoint closure task: {error}"))
    })?
}

pub(crate) fn sweep_garbage_detached(sandboxes_dir: &Path) {
    sweep_garbage_detached_with(sandboxes_dir, || {});
}

fn sweep_garbage_detached_with(sandboxes_dir: &Path, on_queued: impl FnOnce()) {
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

    let queued_lock = match open_gc_lock(&gc_dir, QUEUED_LOCK_FILE) {
        Ok(file) => file,
        Err(error) => {
            tracing::warn!(
                error = %error,
                path = %sandboxes_dir.join(GARBAGE_DIRECTORY).display(),
                "failed to open restore garbage queue lock"
            );
            return;
        }
    };
    match process_lock::try_lock_exclusive(&queued_lock) {
        Ok(true) => {}
        Ok(false) => return,
        Err(error) => {
            tracing::warn!(
                error = %error,
                path = %sandboxes_dir.join(GARBAGE_DIRECTORY).display(),
                "failed to acquire restore garbage queue lock"
            );
            return;
        }
    }
    on_queued();

    let lock_file = match open_gc_lock(&gc_dir, LOCK_FILE) {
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

    drop(queued_lock);
    drain_garbage_dir(&gc_dir, sandboxes_dir);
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

fn schedule_sweep(key: PathBuf, sandboxes_dir: PathBuf, gc_dir: Dir, sweeper: SweepOwner) {
    if let SweepOwner::DetachedProcess(msb_path) = sweeper {
        match try_spawn_detached_sweep(&msb_path, &gc_dir, &sandboxes_dir) {
            Ok(()) => return,
            Err(error) => {
                tracing::debug!(
                    error = %error,
                    msb = %msb_path.display(),
                    path = %sandboxes_dir.join(GARBAGE_DIRECTORY).display(),
                    "falling back to background thread for restore garbage sweep"
                );
            }
        }
    }
    schedule_background_thread(key, sandboxes_dir, gc_dir);
}

fn try_spawn_detached_sweep(msb_path: &Path, gc_dir: &Dir, sandboxes_dir: &Path) -> io::Result<()> {
    if is_sweeper_queued(gc_dir)? {
        return Ok(());
    }
    let abs_sandboxes_dir = std::path::absolute(sandboxes_dir)?;
    let mut command = std::process::Command::new(msb_path);
    command
        .arg("__sweep-restore-gc")
        .arg("--")
        .arg(&abs_sandboxes_dir);
    spawn::spawn_detached_helper(&mut command)
}

fn is_sweeper_queued(gc_dir: &Dir) -> io::Result<bool> {
    let queued_lock = open_gc_lock(gc_dir, QUEUED_LOCK_FILE)?;
    Ok(!process_lock::try_lock_shared(&queued_lock)?)
}

fn schedule_background_thread(key: PathBuf, sandboxes_dir: PathBuf, gc_dir: Dir) {
    let mut active = ACTIVE_SWEEPS.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(dirty) = active.get_mut(&key) {
        *dirty = true;
        return;
    }
    active.insert(key.clone(), false);
    drop(active);

    let thread_key = key.clone();
    let spawned = std::thread::Builder::new()
        .name("msb-restore-gc".into())
        .spawn(move || {
            run_sweep_loop(thread_key, sandboxes_dir, gc_dir);
        });
    if let Err(error) = spawned {
        let mut active = ACTIVE_SWEEPS.lock().unwrap_or_else(|e| e.into_inner());
        active.remove(&key);
        tracing::warn!(
            error = %error,
            path = %key.join(GARBAGE_DIRECTORY).display(),
            "failed to spawn restore garbage sweep thread"
        );
    }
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
    let lock_file = match open_gc_lock(gc_dir, LOCK_FILE) {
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
    drain_garbage_dir(gc_dir, sandboxes_dir);
}

fn drain_garbage_dir(gc_dir: &Dir, sandboxes_dir: &Path) {
    loop {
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
        let mut removed_any = false;
        let mut had_error = false;
        for entry in entries.flatten() {
            let name = entry.file_name();
            if is_internal_lock_file(&name) {
                continue;
            }
            match remove_gc_entry(gc_dir, &name) {
                Ok(()) => removed_any = true,
                Err(error) => {
                    had_error = true;
                    tracing::warn!(
                        error = %error,
                        entry = %Path::new(&name).display(),
                        "failed to remove consumed checkpoint closure"
                    );
                }
            }
        }
        if !removed_any || had_error {
            return;
        }
    }
}

fn is_internal_lock_file(name: &OsStr) -> bool {
    name == OsStr::new(LOCK_FILE) || name == OsStr::new(QUEUED_LOCK_FILE)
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

#[cfg(unix)]
fn open_real_child_file(parent: &std::fs::File, name: &str) -> io::Result<std::fs::File> {
    use std::ffi::CString;
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    use std::os::unix::ffi::OsStrExt;

    let c_name = CString::new(OsStr::new(name).as_bytes()).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "restore garbage name contains an interior NUL",
        )
    })?;
    let flags = libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC;
    let fd = loop {
        // SAFETY: `parent` is a valid open directory fd and `c_name` is NUL-terminated.
        let fd = unsafe { libc::openat(parent.as_raw_fd(), c_name.as_ptr(), flags) };
        if fd >= 0 {
            break fd;
        }
        let error = io::Error::last_os_error();
        if error.kind() != io::ErrorKind::Interrupted {
            return Err(error);
        }
    };
    // SAFETY: `fd` was just returned as a new open descriptor by `openat`.
    let file = std::fs::File::from(unsafe { OwnedFd::from_raw_fd(fd) });
    if !file.metadata()?.is_dir() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "restore garbage path is not a real directory",
        ));
    }
    Ok(file)
}

#[cfg(not(unix))]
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

fn open_gc_lock(gc_dir: &Dir, name: &str) -> io::Result<std::fs::File> {
    let mut options = OpenOptions::new();
    options.read(true).write(true).create(true);
    let file = gc_dir.open_with(name, &options)?.into_std();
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
    use std::future::{Future, poll_fn};
    use std::task::Poll;
    use std::time::{Duration, Instant};

    use super::*;
    use crate::context::LocalContext;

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
            .filter(|name| !is_internal_lock_file(name))
            .collect()
    }

    async fn garbage_drained(garbage: &Path) {
        for _ in 0..500 {
            if remaining_gc_entries(garbage).is_empty() {
                return;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        panic!(
            "retired closures were not deleted: {:?}",
            remaining_gc_entries(garbage)
        );
    }

    fn wait_until_garbage_drained(garbage: &Path) {
        let deadline = Instant::now() + Duration::from_secs(5);
        while Instant::now() < deadline {
            if remaining_gc_entries(garbage).is_empty() {
                return;
            }
            std::thread::sleep(Duration::from_millis(10));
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

        discard(
            &sandboxes,
            CreationStorage::for_test(&closure),
            SweepOwner::BackgroundThread,
        )
        .await
        .unwrap();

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
        discard(
            &home_a,
            CreationStorage::for_test(&closure_a1),
            SweepOwner::BackgroundThread,
        )
        .await
        .unwrap();
        garbage_drained(&home_a.join(GARBAGE_DIRECTORY)).await;

        closure_in(&home_a.join(GARBAGE_DIRECTORY).join("orphan-after-sweep"));
        let closure_a2 = closure_in(&home_a.join("child-2"));
        discard(
            &home_a,
            CreationStorage::for_test(&closure_a2),
            SweepOwner::BackgroundThread,
        )
        .await
        .unwrap();
        garbage_drained(&home_a.join(GARBAGE_DIRECTORY)).await;

        closure_in(&home_b.join(GARBAGE_DIRECTORY).join("orphan-home-b"));
        let closure_b = closure_in(&home_b.join("child-b"));
        discard(
            &home_b,
            CreationStorage::for_test(&closure_b),
            SweepOwner::BackgroundThread,
        )
        .await
        .unwrap();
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
            let closure = CreationStorage::for_test(closure);
            tasks.push(tokio::spawn(async move {
                discard(&dir, closure, SweepOwner::BackgroundThread).await
            }));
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

        discard(
            &sandboxes,
            CreationStorage::for_test(&closure),
            SweepOwner::BackgroundThread,
        )
        .await
        .unwrap();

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

        discard(
            &sandboxes,
            CreationStorage::for_test(&closure),
            SweepOwner::BackgroundThread,
        )
        .await
        .unwrap();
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

        discard(
            &sandboxes,
            CreationStorage::for_test(sandbox.join(".checkpoint-restore")),
            SweepOwner::BackgroundThread,
        )
        .await
        .unwrap();

        assert!(sandbox.is_dir());
        assert!(!sandboxes.join(GARBAGE_DIRECTORY).exists());
    }

    #[test]
    fn retire_hardens_fresh_garbage_dir_without_inline_fallback() {
        let root = tempfile::tempdir().unwrap();
        let sandboxes = root.path().join("sandboxes");
        let closure = closure_in(&sandboxes.join("child"));
        let garbage = sandboxes.join(GARBAGE_DIRECTORY);
        assert!(!garbage.exists());

        let gc_dir = retire(&sandboxes, &closure).unwrap();
        drop(gc_dir);

        assert!(!closure.exists());
        assert!(garbage.is_dir());
        assert_eq!(remaining_gc_entries(&garbage).len(), 1);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::symlink_metadata(&garbage)
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o700);
        }
    }

    #[test]
    fn cancelled_discard_holds_creation_lock_until_closure_is_retired() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .max_blocking_threads(1)
            .build()
            .unwrap();
        runtime.block_on(async {
            let root = tempfile::tempdir().unwrap();
            let local = LocalContext::builder().home(root.path()).build().unwrap();
            let sandboxes = local.sandboxes_dir();
            let closure = closure_in(&sandboxes.join("restored"));
            let guard = CreationStorage::acquire(&local, "restored").unwrap();
            let closure_storage = guard.at(&closure);
            drop(guard);

            let (release, released) = std::sync::mpsc::channel();
            let (started, started_rx) = tokio::sync::oneshot::channel();
            let blocker = tokio::task::spawn_blocking(move || {
                started.send(()).unwrap();
                let _ = released.recv();
            });
            started_rx.await.unwrap();

            let mut discarding = Box::pin(discard(
                &sandboxes,
                closure_storage,
                SweepOwner::BackgroundThread,
            ));
            let first_poll = poll_fn(|cx| Poll::Ready(discarding.as_mut().poll(cx))).await;
            assert!(first_poll.is_pending());
            drop(discarding);

            let error = match CreationStorage::acquire(&local, "restored") {
                Ok(_) => panic!("queued discard task must keep creation lock held"),
                Err(error) => error,
            };
            assert!(
                error.to_string().contains("preparation is still finishing"),
                "{error}"
            );
            assert!(closure.exists());

            release.send(()).unwrap();
            blocker.await.unwrap();

            tokio::time::timeout(Duration::from_secs(5), async {
                loop {
                    if let Ok(guard) = CreationStorage::acquire(&local, "restored") {
                        drop(guard);
                        break;
                    }
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
            })
            .await
            .unwrap();
            assert!(!closure.exists());
            garbage_drained(&sandboxes.join(GARBAGE_DIRECTORY)).await;
        });
    }

    #[test]
    fn sweep_does_not_block_tokio_runtime_shutdown_while_lock_is_held() {
        let root = tempfile::tempdir().unwrap();
        let sandboxes = root.path().join("sandboxes");
        let closure = closure_in(&sandboxes.join("child"));
        let garbage = sandboxes.join(GARBAGE_DIRECTORY);
        let gc_dir = open_garbage_dir(&sandboxes, true).unwrap();
        let held_lock = open_gc_lock(&gc_dir, LOCK_FILE).unwrap();
        process_lock::lock_exclusive(&held_lock).unwrap();

        let runtime = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .unwrap();
        runtime
            .block_on(discard(
                &sandboxes,
                CreationStorage::for_test(&closure),
                SweepOwner::BackgroundThread,
            ))
            .unwrap();
        assert!(!closure.exists());
        assert_eq!(remaining_gc_entries(&garbage).len(), 1);

        let (done, finished) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            drop(runtime);
            let _ = done.send(());
        });
        let shut_down = finished.recv_timeout(Duration::from_secs(5));
        drop(held_lock);
        assert!(
            shut_down.is_ok(),
            "Tokio runtime shutdown waited for the locked restore garbage sweep"
        );
        wait_until_garbage_drained(&garbage);
    }

    #[test]
    fn detached_sweep_waits_for_lock_and_coalesces_queued_callers() {
        let root = tempfile::tempdir().unwrap();
        let sandboxes = root.path().join("sandboxes");
        std::fs::create_dir_all(&sandboxes).unwrap();
        let garbage = sandboxes.join(GARBAGE_DIRECTORY);
        let gc_dir = open_garbage_dir(&sandboxes, true).unwrap();
        let held_lock = open_gc_lock(&gc_dir, LOCK_FILE).unwrap();
        process_lock::lock_exclusive(&held_lock).unwrap();

        let closure_1 = closure_in(&sandboxes.join("child-1"));
        retire(&sandboxes, &closure_1).unwrap();

        let (queued_tx, queued_rx) = std::sync::mpsc::channel();
        let sweep_dir = sandboxes.clone();
        let waiter = std::thread::spawn(move || {
            sweep_garbage_detached_with(&sweep_dir, move || {
                let _ = queued_tx.send(());
            });
        });

        queued_rx
            .recv_timeout(Duration::from_secs(5))
            .expect("detached sweeper never acquired queue lock");

        let closure_2 = closure_in(&sandboxes.join("child-2"));
        retire(&sandboxes, &closure_2).unwrap();
        assert!(is_sweeper_queued(&gc_dir).unwrap());

        sweep_garbage_detached(&sandboxes);
        assert_eq!(remaining_gc_entries(&garbage).len(), 2);

        drop(held_lock);
        waiter.join().unwrap();
        assert!(remaining_gc_entries(&garbage).is_empty());
    }

    #[cfg(unix)]
    #[test]
    fn detached_process_sweeper_spawns_and_does_not_block_runtime_shutdown() {
        use std::os::unix::fs::PermissionsExt;

        let root = tempfile::tempdir().unwrap();
        let sandboxes = root.path().join("sandboxes");
        let closure = closure_in(&sandboxes.join("child"));
        let marker = root.path().join("sweeper.args");
        let marker_tmp = root.path().join("sweeper.args.tmp");
        let gate = root.path().join("release");
        let stub = root.path().join("msb-stub");
        std::fs::write(
            &stub,
            format!(
                "#!/bin/sh\nprintf '%s\\n%s\\n%s\\n' \"$1\" \"$2\" \"$3\" > '{}' && mv '{}' '{}'\nwhile [ ! -f '{}' ]; do sleep 0.02; done\n",
                marker_tmp.display(),
                marker_tmp.display(),
                marker.display(),
                gate.display()
            ),
        )
        .unwrap();
        std::fs::set_permissions(&stub, std::fs::Permissions::from_mode(0o700)).unwrap();

        let runtime = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .unwrap();
        runtime
            .block_on(discard(
                &sandboxes,
                CreationStorage::for_test(&closure),
                SweepOwner::DetachedProcess(stub),
            ))
            .unwrap();
        assert!(!closure.exists());

        let (done, finished) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            drop(runtime);
            let _ = done.send(());
        });
        let shut_down = finished.recv_timeout(Duration::from_secs(5));

        let deadline = Instant::now() + Duration::from_secs(5);
        while !marker.exists() {
            assert!(
                Instant::now() < deadline,
                "detached sweeper stub never started"
            );
            std::thread::sleep(Duration::from_millis(10));
        }
        let recorded = std::fs::read_to_string(&marker).unwrap();
        std::fs::write(&gate, b"go").unwrap();

        assert!(
            shut_down.is_ok(),
            "Tokio runtime shutdown waited for the detached sweeper process"
        );
        let lines: Vec<&str> = recorded.lines().collect();
        assert_eq!(
            lines,
            vec![
                "__sweep-restore-gc",
                "--",
                std::path::absolute(&sandboxes).unwrap().to_str().unwrap(),
            ]
        );
    }
}
