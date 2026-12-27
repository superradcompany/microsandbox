//! Bind the host policy journal to the runtime's admitted sandbox identity.

use std::collections::BTreeMap;
use std::io;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use chrono::Utc;
use microsandbox_db::DbWriteConnection;
use microsandbox_network::POLICY_EVENTS;
use microsandbox_types::DeploymentProfile;
use microsandbox_types::network_event::{NetworkEventOutcome, NetworkEventRecord};
use microsandbox_utils::DB_SUBDIR;
use microsandbox_utils::event_retention::EventRetention;
use sea_orm::{ConnectionTrait, DbBackend, Statement};
use serde::Deserialize;
use tokio::runtime::Handle;
use tokio::sync::{mpsc, watch};

use super::vm::Config;
use crate::policy_journal::{Entry, RunMetadata, Writer};

//--------------------------------------------------------------------------------------------------
// Constants
//--------------------------------------------------------------------------------------------------

const MAX_QUEUED_EVENTS: usize = 256;
const SHUTDOWN_DRAIN_TIMEOUT: Duration = Duration::from_secs(1);

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

#[derive(Deserialize)]
struct SavedLabels {
    #[serde(default)]
    labels: BTreeMap<String, String>,
}

pub(super) struct PolicyRecording {
    queue: Mutex<RecordingQueue>,
    worker: watch::Receiver<bool>,
    warned_of_fallback: AtomicBool,
    termination_requested: AtomicBool,
}

struct RecordingQueue {
    sender: Option<mpsc::Sender<Entry>>,
    termination_slot: Option<mpsc::OwnedPermit<Entry>>,
    termination_queued: bool,
}

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

impl Config {
    pub(super) async fn install_policy_recording(
        &self,
        db: &DbWriteConnection,
        run_id: i32,
        boot_id: &str,
    ) -> io::Result<Arc<PolicyRecording>> {
        let home = self
            .sandbox_db_path
            .parent()
            .filter(|directory| directory.file_name().is_some_and(|name| name == DB_SUBDIR))
            .and_then(Path::parent)
            .filter(|home| home.is_absolute())
            .ok_or_else(|| io::Error::other("sandbox catalog has no Microsandbox home"))?;

        let saved: SavedLabels = match &self.retention_source {
            Some(source) => SavedLabels::deserialize(&source.configuration)?,
            None => {
                let row = db
                    .query_one_raw(Statement::from_sql_and_values(
                        DbBackend::Sqlite,
                        "SELECT config FROM sandbox WHERE id = ?",
                        [self.sandbox_id.into()],
                    ))
                    .await
                    .map_err(io::Error::other)?
                    .ok_or_else(|| io::Error::other("sandbox has no catalog configuration"))?;
                let saved: String = row.try_get("", "config").map_err(io::Error::other)?;
                serde_json::from_str(&saved)?
            }
        };

        let mut labels = saved.labels;
        if self.vm.deployment_profile == DeploymentProfile::MultiTenant {
            // Cloud platform labels can include private ownership tokens.
            labels.retain(|key, _| !key.starts_with("msb-cloud."));
        }
        // Labels are supplied by the sandbox configuration, so they cannot
        // establish tenant ownership. A cloud collector must use trusted metadata.
        let metadata = RunMetadata::new(
            self.sandbox_name.clone(),
            self.sandbox_id,
            run_id,
            boot_id.to_owned(),
            None,
            labels,
        );

        let writer = Writer::create(home, metadata, EventRetention::from_launch_env()?)?;
        let recording = Arc::new(PolicyRecording::start(writer)?);
        let sink = Arc::clone(&recording);
        POLICY_EVENTS.set_sink(move |event| sink.enqueue(event));
        Ok(recording)
    }
}

impl PolicyRecording {
    fn start(mut writer: Writer) -> io::Result<Self> {
        let (sender, mut receiver) = mpsc::channel(MAX_QUEUED_EVENTS + 1);
        // Reserve capacity at startup so ordinary traffic cannot crowd out the
        // event that initiates policy-driven termination.
        let termination_slot = sender
            .clone()
            .try_reserve_owned()
            .expect("an empty event queue has room for its termination slot");
        let (terminating_write, worker) = watch::channel(false);

        std::thread::Builder::new()
            .name("policy-journal".into())
            .spawn(move || {
                while let Some(entry) = receiver.blocking_recv() {
                    let journaled = match writer.append_entry(&entry) {
                        Ok(()) => true,
                        Err(error) => {
                            tracing::error!(%error, "failed to persist sandbox policy event");
                            false
                        }
                    };
                    if entry.event.outcome == NetworkEventOutcome::BlockedAndTerminated {
                        // Once append returns, the event is synced or its error
                        // has been reported. The trace copy can finish during drain.
                        terminating_write.send_replace(true);
                    }
                    POLICY_EVENTS.trace(&entry.event, journaled);
                }
                drop(writer);
                drop(terminating_write);
            })?;

        Ok(Self {
            queue: Mutex::new(RecordingQueue {
                sender: Some(sender),
                termination_slot: Some(termination_slot),
                termination_queued: false,
            }),
            worker,
            warned_of_fallback: AtomicBool::new(false),
            termination_requested: AtomicBool::new(false),
        })
    }

    fn enqueue(&self, event: &NetworkEventRecord) -> bool {
        let event = event.clone();
        let mut queue = self.queue.lock().unwrap_or_else(PoisonError::into_inner);
        let RecordingQueue {
            sender,
            termination_slot,
            termination_queued,
        } = &mut *queue;
        let Some(sender) = sender else {
            return false;
        };

        let terminating = event.outcome == NetworkEventOutcome::BlockedAndTerminated;
        let entry = Entry {
            timestamp_ms: Utc::now().timestamp_millis(),
            event,
        };
        if terminating
            && !sender.is_closed()
            && let Some(slot) = termination_slot.take()
        {
            slot.send(entry);
            *termination_queued = true;
            return true;
        }

        let result = sender.try_send(entry);
        drop(queue);
        if let Err(error) = &result
            && !self.warned_of_fallback.swap(true, Ordering::Relaxed)
        {
            tracing::warn!(%error, "policy events are falling back to the runtime log");
        }
        result.is_ok()
    }

    /// Wait for the terminating decision on a runtime task, away from the network loop.
    pub(super) fn request_termination(
        self: &Arc<Self>,
        runtime: &Handle,
        terminate: impl FnOnce() + Send + 'static,
    ) {
        if self.termination_requested.swap(true, Ordering::Relaxed) {
            return;
        }
        let recording = Arc::clone(self);
        runtime.spawn(async move {
            recording.wait_for_terminating_write().await;
            terminate();
        });
    }

    /// Give the journal time to drain once the VM has already begun exiting.
    pub(super) async fn finish(&self) {
        {
            let mut queue = self.queue.lock().unwrap_or_else(PoisonError::into_inner);
            queue.sender.take();
            queue.termination_slot.take();
        }
        // Policy-triggered termination waits for its event before requesting
        // exit. An independent shutdown can get here during that wait.
        let mut worker = self.worker.clone();
        let done = async { while worker.changed().await.is_ok() {} };
        if tokio::time::timeout(SHUTDOWN_DRAIN_TIMEOUT, done)
            .await
            .is_err()
        {
            tracing::warn!("sandbox policy journal did not drain before shutdown");
        }
    }

    async fn wait_for_terminating_write(&self) {
        let queued = self
            .queue
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .termination_queued;
        if queued {
            let mut worker = self.worker.clone();
            if worker.wait_for(|completed| *completed).await.is_err() {
                tracing::error!(
                    "policy journal worker stopped before the terminating write finished"
                );
            }
        }
    }
}

//--------------------------------------------------------------------------------------------------
// Tests
//--------------------------------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use std::fs::File;
    use std::num::NonZeroU64;

    use microsandbox_types::Direction;
    use microsandbox_types::network_event::NetworkEventKind;
    use microsandbox_utils::process_lock;
    use tokio::sync::oneshot;

    use super::*;
    use crate::policy_journal::Journal;

    #[tokio::test]
    async fn rotation_stalls_the_writer_but_terminating_event_survives_a_full_queue() {
        let home = tempfile::tempdir().unwrap();
        let metadata = RunMetadata::new(
            "web".into(),
            1,
            1,
            format!("boot_{:032x}", 1),
            None,
            BTreeMap::new(),
        );
        let retention = EventRetention {
            max_bytes: NonZeroU64::new(256 * 1024).unwrap(),
            ..EventRetention::default()
        };
        let mut writer = Writer::create(home.path(), metadata, Some(retention)).unwrap();
        let mut fills_segment = NetworkEventRecord::new(
            NetworkEventKind::Dns,
            NetworkEventOutcome::Denied,
            "a".repeat(48 * 1024),
            Direction::Egress,
            "udp",
        );
        fills_segment.run_id = Some(1);
        writer.append(&fills_segment).unwrap();

        let lock = File::open(home.path().join("events/retention.lock")).unwrap();
        process_lock::lock_exclusive(&lock).unwrap();
        let recording = Arc::new(PolicyRecording::start(writer).unwrap());
        let publisher = Arc::clone(&recording);
        let runtime = Handle::current();
        let (stop, mut stopped) = oneshot::channel();
        let publish = tokio::task::spawn_blocking(move || {
            assert!(publisher.enqueue(&fills_segment));
            runtime.block_on(async {
                tokio::time::timeout(Duration::from_secs(1), async {
                    loop {
                        let capacity = publisher
                            .queue
                            .lock()
                            .unwrap()
                            .sender
                            .as_ref()
                            .unwrap()
                            .capacity();
                        if capacity == MAX_QUEUED_EVENTS {
                            break;
                        }
                        tokio::task::yield_now().await;
                    }
                })
                .await
                .expect("writer must dequeue the event that requires rotation");
            });

            let mut ordinary = fills_segment;
            ordinary.destination = "denied.example".into();
            for _ in 0..MAX_QUEUED_EVENTS {
                assert!(publisher.enqueue(&ordinary));
            }
            assert!(!publisher.enqueue(&ordinary));

            let mut terminal = NetworkEventRecord::new(
                NetworkEventKind::Secret,
                NetworkEventOutcome::BlockedAndTerminated,
                "violation.example".into(),
                Direction::Egress,
                "http/1.1",
            );
            terminal.run_id = Some(1);
            assert!(publisher.enqueue(&terminal));
            publisher.request_termination(&runtime, move || {
                let _ = stop.send(());
            });
        });

        tokio::time::timeout(Duration::from_secs(3), publish)
            .await
            .expect("publishing must not wait for the retention lock")
            .unwrap();
        assert!(
            tokio::time::timeout(Duration::from_millis(50), &mut stopped)
                .await
                .is_err()
        );

        // An independent exit can finish its drain window while the policy
        // termination request is still waiting on the journal.
        tokio::time::timeout(
            SHUTDOWN_DRAIN_TIMEOUT + Duration::from_secs(2),
            recording.finish(),
        )
        .await
        .expect("the exit observer must not wait indefinitely for the terminating write");
        assert!(matches!(
            stopped.try_recv(),
            Err(oneshot::error::TryRecvError::Empty)
        ));

        drop(lock);
        tokio::time::timeout(Duration::from_secs(5), stopped)
            .await
            .expect("termination must proceed after the journal sync")
            .unwrap();

        let mut runs = Journal::open(home.path())
            .unwrap()
            .unwrap()
            .discover(Some("web"), None)
            .unwrap();
        let run = runs.pop().unwrap();
        let segment = *run.segments.last_key_value().unwrap().0;
        let mut offset = 0;
        let retained = loop {
            let batch = run.read(home.path(), segment, offset).unwrap();
            let Some((next_offset, _)) = batch.last() else {
                break false;
            };
            if batch
                .iter()
                .any(|(_, entry)| entry.event.outcome == NetworkEventOutcome::BlockedAndTerminated)
            {
                break true;
            }
            offset = *next_offset;
        };
        assert!(retained);
        recording.finish().await;
    }
}
