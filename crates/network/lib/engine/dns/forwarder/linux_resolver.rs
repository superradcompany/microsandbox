//! Refresh host DNS from resolv.conf on demand.

use std::fs::{self, Metadata, OpenOptions};
use std::io::{self, ErrorKind, Read};
use std::net::SocketAddr;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use tokio::sync::RwLock;
use tokio::time::Instant;

use super::super::nameserver::{RESOLV_CONF_PATH, parse_resolv_conf};
use super::{ConfiguredUpstream, DnsForwarder, Transport};

//--------------------------------------------------------------------------------------------------
// Constants
//--------------------------------------------------------------------------------------------------

const RECHECK_INTERVAL: Duration = Duration::from_secs(5);

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

pub(super) struct LinuxHostResolver {
    path: PathBuf,
    state: RwLock<ResolverState>,
}

#[derive(Default)]
struct ResolverState {
    checked_at: Option<Instant>,
    recovered_at: Option<Instant>,
    stamp: Option<ResolverFileStamp>,
    upstreams: Arc<[ConfiguredUpstream]>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct ResolverFileStamp {
    device: u64,
    inode: u64,
    size: u64,
    modified: (i64, i64),
    changed: (i64, i64),
}

enum ResolverFileChange {
    Unchanged,
    Missing,
    Updated {
        stamp: ResolverFileStamp,
        addresses: Vec<SocketAddr>,
    },
}

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

impl LinuxHostResolver {
    pub(super) fn new() -> Self {
        Self {
            path: PathBuf::from(RESOLV_CONF_PATH),
            state: RwLock::default(),
        }
    }

    pub(super) async fn upstreams(&self, query_timeout: Duration) -> Arc<[ConfiguredUpstream]> {
        let state = self.state.read().await;
        if state
            .checked_at
            .is_some_and(|last| last.elapsed() < RECHECK_INTERVAL)
        {
            return Arc::clone(&state.upstreams);
        }
        drop(state);

        // Wait for an in-progress refresh before forwarding on the old list.
        let mut state = self.state.write().await;
        if state
            .checked_at
            .is_none_or(|last| last.elapsed() >= RECHECK_INTERVAL)
        {
            state.refresh(&self.path, query_timeout).await;
        }
        Arc::clone(&state.upstreams)
    }

    pub(super) async fn after_transport_failure(
        &self,
        failed: &Arc<[ConfiguredUpstream]>,
        transport: Transport,
        query_timeout: Duration,
    ) -> Option<Arc<[ConfiguredUpstream]>> {
        let mut state = self.state.write().await;
        if !Arc::ptr_eq(failed, &state.upstreams) {
            return Some(Arc::clone(&state.upstreams));
        }
        if state
            .recovered_at
            .is_some_and(|last| last.elapsed() < RECHECK_INTERVAL)
        {
            return None;
        }

        state.recovered_at = Some(Instant::now());
        state.refresh(&self.path, query_timeout).await;
        if state.upstreams.is_empty() {
            return None;
        }
        if !Arc::ptr_eq(failed, &state.upstreams) {
            return Some(Arc::clone(&state.upstreams));
        }
        if matches!(transport, Transport::Udp) {
            return None;
        }

        // A lost TCP connection can survive in the cache when the resolver
        // address stays the same across a network change.
        let addresses = state
            .upstreams
            .iter()
            .map(|upstream| upstream.addr)
            .collect();
        state.upstreams = DnsForwarder::build_host_upstreams(addresses, query_timeout).await;
        Some(Arc::clone(&state.upstreams))
    }
}

impl ResolverState {
    async fn refresh(&mut self, path: &Path, query_timeout: Duration) {
        let path = path.to_owned();
        let stamp = self.stamp;
        let result = tokio::task::spawn_blocking(move || ResolverFileChange::read(&path, stamp))
            .await
            .map_err(io::Error::other)
            .flatten();
        self.checked_at = Some(Instant::now());

        match result {
            Ok(ResolverFileChange::Unchanged) => {}
            Ok(ResolverFileChange::Missing) => {
                if self.stamp.take().is_some() {
                    self.upstreams = Arc::default();
                }
            }
            Ok(ResolverFileChange::Updated { stamp, addresses }) => {
                self.upstreams = DnsForwarder::build_host_upstreams(addresses, query_timeout).await;
                self.stamp = Some(stamp);
            }
            Err(error) => tracing::debug!(%error, "could not refresh host DNS configuration"),
        }
    }
}

impl ResolverFileChange {
    fn read(path: &Path, previous: Option<ResolverFileStamp>) -> io::Result<Self> {
        let metadata = match fs::metadata(path) {
            Ok(metadata) => metadata,
            Err(error) if error.kind() == ErrorKind::NotFound => return Ok(Self::Missing),
            Err(error) => return Err(error),
        };
        if previous == Some(ResolverFileStamp::from(&metadata)) {
            return Ok(Self::Unchanged);
        }

        // Match the metadata to the opened file in case resolv.conf is replaced
        // between stat and open. A FIFO substituted in that gap must not block.
        let mut file = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NONBLOCK)
            .open(path)?;
        let metadata = file.metadata()?;
        if !metadata.is_file() {
            return Err(io::Error::new(
                ErrorKind::InvalidData,
                "resolver path is not a file",
            ));
        }
        let stamp = ResolverFileStamp::from(&metadata);
        let mut bytes = Vec::new();
        file.read_to_end(&mut bytes)?;
        if stamp != ResolverFileStamp::from(&file.metadata()?) {
            return Err(io::Error::new(
                ErrorKind::Interrupted,
                "resolver file changed while being read",
            ));
        }

        Ok(Self::Updated {
            stamp,
            addresses: parse_resolv_conf(&bytes)?,
        })
    }
}

//--------------------------------------------------------------------------------------------------
// Trait Implementations
//--------------------------------------------------------------------------------------------------

impl From<&Metadata> for ResolverFileStamp {
    fn from(metadata: &Metadata) -> Self {
        Self {
            device: metadata.dev(),
            inode: metadata.ino(),
            size: metadata.len(),
            modified: (metadata.mtime(), metadata.mtime_nsec()),
            changed: (metadata.ctime(), metadata.ctime_nsec()),
        }
    }
}

//--------------------------------------------------------------------------------------------------
// Tests
//--------------------------------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use tokio::fs;

    use super::*;

    #[tokio::test(start_paused = true)]
    async fn next_due_lookup_uses_replaced_resolver_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("resolv.conf");
        let replacement = dir.path().join("resolv.conf.new");
        fs::write(&path, "nameserver 192.0.2.41\n").await.unwrap();
        let resolver = LinuxHostResolver {
            path: path.clone(),
            state: RwLock::default(),
        };
        let timeout = Duration::from_secs(1);

        let old = resolver.upstreams(timeout).await;
        assert_eq!(old[0].addr, "192.0.2.41:53".parse().unwrap());

        fs::write(&replacement, "nameserver 192.0.2.42\n")
            .await
            .unwrap();
        fs::rename(&replacement, &path).await.unwrap();
        assert_eq!(resolver.upstreams(timeout).await[0].addr, old[0].addr);

        tokio::time::advance(RECHECK_INTERVAL).await;
        let new = resolver.upstreams(timeout).await;
        assert_eq!(new[0].addr, "192.0.2.42:53".parse().unwrap());
        assert_eq!(old[0].addr, "192.0.2.41:53".parse().unwrap());
    }
}
