//! Linux resolver configuration notifications.

use std::collections::HashSet;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use notify::event::{AccessKind, AccessMode, ModifyKind};
use notify::{Event, EventKind, RecommendedWatcher, RecursiveMode, Watcher};
use parking_lot::RwLock;
use tokio::sync::mpsc;

use super::RESOLV_CONF_PATH;

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

pub(in crate::engine::dns) struct HostDnsWatch {
    path: PathBuf,
    relevant_paths: Arc<RwLock<HashSet<PathBuf>>>,
    directories: HashSet<PathBuf>,
    watcher: RecommendedWatcher,
    changes: mpsc::Receiver<()>,
}

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

impl HostDnsWatch {
    pub(in crate::engine::dns) fn new() -> io::Result<Self> {
        Self::watch(Path::new(RESOLV_CONF_PATH))
    }

    fn watch(path: &Path) -> io::Result<Self> {
        let (notify_change, changes) = mpsc::channel(1);
        let relevant_paths = Arc::new(RwLock::new(HashSet::<PathBuf>::new()));
        let notifier_paths = Arc::clone(&relevant_paths);
        let watcher = notify::recommended_watcher(move |result: notify::Result<Event>| {
            let changed = match result {
                Ok(event) if !event.need_rescan() => {
                    let relevant = match event.kind {
                        EventKind::Access(AccessKind::Close(AccessMode::Write)) => true,
                        EventKind::Access(_) | EventKind::Modify(ModifyKind::Data(_)) => false,
                        _ => true,
                    };
                    let paths = notifier_paths.read();
                    relevant
                        && event
                            .paths
                            .iter()
                            .any(|changed| paths.iter().any(|path| path.starts_with(changed)))
                }
                _ => true,
            };
            if changed {
                let _ = notify_change.try_send(());
            }
        })
        .map_err(io::Error::other)?;

        let mut watch = Self {
            path: path.to_owned(),
            relevant_paths,
            directories: HashSet::new(),
            watcher,
            changes,
        };
        // Register the original directory before following a link that may be replaced
        // while we are installing the watches.
        let directory = path.parent().expect("resolver configuration has a parent");
        watch.relevant_paths.write().insert(path.to_owned());
        watch
            .watcher
            .watch(directory, RecursiveMode::NonRecursive)
            .map_err(io::Error::other)?;
        watch.directories.insert(directory.to_owned());
        watch.update_paths()?;
        Ok(watch)
    }

    pub(in crate::engine::dns) async fn changed(&mut self) -> io::Result<()> {
        self.changes
            .recv()
            .await
            .ok_or_else(|| io::Error::new(io::ErrorKind::BrokenPipe, "DNS watcher closed"))?;
        self.update_paths()
    }

    fn update_paths(&mut self) -> io::Result<()> {
        let paths = resolver_paths(&self.path);
        let directories: HashSet<_> = paths
            .iter()
            .filter_map(|path| path.ancestors().skip(1).find(|dir| dir.is_dir()))
            .map(Path::to_owned)
            .collect();
        *self.relevant_paths.write() = paths;

        // Watch directories so an atomic file replacement does not leave the
        // watch attached to the old inode. Also follow the resolver symlink.
        for directory in directories.difference(&self.directories) {
            self.watcher
                .watch(directory, RecursiveMode::NonRecursive)
                .map_err(io::Error::other)?;
        }
        for directory in self.directories.difference(&directories) {
            // The kernel can remove the watch itself when a directory disappears.
            let _ = self.watcher.unwatch(directory);
        }
        self.directories = directories;
        Ok(())
    }
}

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

fn resolver_paths(path: &Path) -> HashSet<PathBuf> {
    let mut paths = HashSet::new();
    let mut path = path.to_owned();
    // Match Linux's traversal limit and terminate on symlink cycles.
    for _ in 0..40 {
        if let Some(parent) = path.parent()
            && let Some(name) = path.file_name()
            && let Ok(parent) = parent.canonicalize()
        {
            path = parent.join(name);
        }
        if !paths.insert(path.clone()) {
            break;
        }
        let Ok(target) = fs::read_link(&path) else {
            break;
        };
        path = path.with_file_name(target);
    }
    paths
}

//--------------------------------------------------------------------------------------------------
// Tests
//--------------------------------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use std::os::unix::fs::symlink;
    use std::time::Duration;

    use super::*;

    #[tokio::test]
    async fn observes_atomic_replacement_after_symlink_retarget() {
        let root = tempfile::tempdir().unwrap();
        let config = root.path().join("resolv.conf");
        let first = root.path().join("first").join("resolv.conf");
        let second = root.path().join("second").join("resolv.conf");
        for target in [&first, &second] {
            fs::create_dir(target.parent().unwrap()).unwrap();
            fs::write(target, "nameserver 127.0.0.1\n").unwrap();
        }
        symlink(first, &config).unwrap();
        let mut watch = HostDnsWatch::watch(&config).unwrap();

        let new_link = root.path().join("new-link");
        symlink(&second, &new_link).unwrap();
        fs::rename(new_link, &config).unwrap();
        tokio::time::timeout(Duration::from_secs(2), watch.changed())
            .await
            .expect("resolver symlink replacement should notify")
            .unwrap();

        // The rename can generate several notifications. Let them clear before
        // testing that the target directory itself is watched.
        while let Ok(notified) =
            tokio::time::timeout(Duration::from_millis(50), watch.changed()).await
        {
            notified.unwrap();
        }

        let new_config = second.with_extension("new");
        fs::write(&new_config, "nameserver 127.0.0.2\n").unwrap();
        fs::rename(new_config, &second).unwrap();
        tokio::time::timeout(Duration::from_secs(2), watch.changed())
            .await
            .expect("replacement in the new target directory should notify")
            .unwrap();
    }
}
