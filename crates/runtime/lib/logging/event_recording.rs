//! Bind the host event store to the runtime's admitted sandbox identity.

use std::io;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use chrono::Utc;
use microsandbox_types::network_event::{NetworkEventOutcome, NetworkEventRecord};
use tokio::runtime::Handle;
use tokio::sync::{mpsc, watch};

use super::capture::{ActiveLabels, Snapshot};
use crate::launch::NetworkRecordingConfig;
use crate::logging::event_store::{Entry, RunMetadata, Writer};

//--------------------------------------------------------------------------------------------------
// Constants
//--------------------------------------------------------------------------------------------------

const MAX_QUEUED_EVENTS: usize = 256;
const TERMINATING_WRITE_TIMEOUT: Duration = Duration::from_secs(2);
const SHUTDOWN_DRAIN_TIMEOUT: Duration = Duration::from_secs(1);

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

pub(crate) struct EventRecorder {
    queue: Mutex<RecordingQueue>,
    worker: watch::Receiver<bool>,
    runtime: Handle,
    warned_of_overflow: AtomicBool,
    termination_requested: AtomicBool,
    labels: Arc<ActiveLabels>,
}

struct RecordingQueue {
    sender: Option<mpsc::Sender<QueuedEvent>>,
    termination_slot: Option<mpsc::OwnedPermit<QueuedEvent>>,
    termination_queued: bool,
}

struct QueuedEvent {
    entry: Entry,
    labels: Option<Snapshot>,
}

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

impl EventRecorder {
    pub(crate) fn open(
        config: &NetworkRecordingConfig,
        sandbox_name: &str,
        sandbox_id: i32,
        run_id: i32,
        boot_id: &str,
        labels: Arc<ActiveLabels>,
        runtime: Handle,
    ) -> io::Result<Arc<Self>> {
        let metadata = RunMetadata::new(
            sandbox_name.to_owned(),
            sandbox_id,
            run_id,
            boot_id.to_owned(),
        );
        let writer = Writer::create_at(&config.directory, metadata, Some(config.retention))?;
        Self::start(writer, labels, runtime).map(Arc::new)
    }

    fn start(mut writer: Writer, labels: Arc<ActiveLabels>, runtime: Handle) -> io::Result<Self> {
        let (sender, mut receiver) = mpsc::channel::<QueuedEvent>(MAX_QUEUED_EVENTS + 1);
        // Reserve capacity at startup so ordinary traffic cannot crowd out the
        // event that initiates policy-driven termination.
        let termination_slot = sender
            .clone()
            .try_reserve_owned()
            .expect("an empty event queue has room for its termination slot");
        let (terminating_write, worker) = watch::channel(false);

        std::thread::Builder::new()
            .name("sandbox-event-writer".into())
            .spawn(move || {
                while let Some(QueuedEvent { entry, labels }) = receiver.blocking_recv() {
                    let result = writer.append_labeled(&entry, labels);
                    if entry.event.outcome == NetworkEventOutcome::BlockedAndTerminated {
                        // Acknowledge the completed attempt before reporting any error.
                        terminating_write.send_replace(true);
                    }
                    if let Err(error) = result {
                        tracing::error!(%error, "failed to persist sandbox policy event");
                    }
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
            runtime,
            warned_of_overflow: AtomicBool::new(false),
            termination_requested: AtomicBool::new(false),
            labels,
        })
    }

    pub(crate) fn enqueue(&self, event: &NetworkEventRecord) -> bool {
        let event = event.clone();
        let mut queue = self.queue.lock().unwrap_or_else(PoisonError::into_inner);
        let RecordingQueue {
            sender,
            termination_slot,
            termination_queued,
        } = &mut *queue;
        let terminating = event.outcome == NetworkEventOutcome::BlockedAndTerminated;
        let entry = QueuedEvent {
            entry: Entry {
                timestamp_ms: Utc::now().timestamp_millis(),
                event,
            },
            labels: self.labels.snapshot(),
        };
        let Some(sender) = sender else {
            return false;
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
            && !self.warned_of_overflow.swap(true, Ordering::Relaxed)
        {
            let error = error.to_string();
            self.runtime.spawn_blocking(move || {
                tracing::warn!(%error, "policy event recording queue is full or unavailable");
            });
        }
        result.is_ok()
    }

    /// Give the terminating decision a bounded write window away from the network loop.
    pub(crate) fn request_termination(self: &Arc<Self>, terminate: impl FnOnce() + Send + 'static) {
        if self.termination_requested.swap(true, Ordering::Relaxed) {
            return;
        }
        let recording = Arc::clone(self);
        self.runtime.spawn(async move {
            let result = recording.wait_for_terminating_write().await;
            terminate();
            if let Err(message) = result {
                tracing::error!("{message}");
            }
        });
    }

    /// Give pending events time to reach disk once the VM has already begun exiting.
    pub(crate) async fn finish(&self) {
        {
            let mut queue = self.queue.lock().unwrap_or_else(PoisonError::into_inner);
            queue.sender.take();
            queue.termination_slot.take();
        }
        // An independent shutdown can get here while a policy-triggered
        // termination is still waiting for its event.
        let mut worker = self.worker.clone();
        let done = async { while worker.changed().await.is_ok() {} };
        if tokio::time::timeout(SHUTDOWN_DRAIN_TIMEOUT, done)
            .await
            .is_err()
        {
            tracing::warn!("sandbox event store did not drain before shutdown");
        }
    }

    async fn wait_for_terminating_write(&self) -> Result<(), &'static str> {
        let queued = self
            .queue
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .termination_queued;
        if !queued {
            return Ok(());
        }

        let mut worker = self.worker.clone();
        match tokio::time::timeout(
            TERMINATING_WRITE_TIMEOUT,
            worker.wait_for(|completed| *completed),
        )
        .await
        {
            Ok(Ok(_)) => Ok(()),
            Ok(Err(_)) => Err("event store worker stopped before the terminating write finished"),
            Err(_) => Err("timed out waiting for the terminating policy event to be saved"),
        }
    }
}

//--------------------------------------------------------------------------------------------------
// Tests
//--------------------------------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, BTreeSet};
    use std::fs::File;
    use std::num::NonZeroU64;

    use microsandbox_types::events::EventRetention;
    use microsandbox_types::{DeploymentProfile, Direction};

    use crate::launch::LabelRecordingPolicy;
    use microsandbox_types::network_event::NetworkEventKind;
    use microsandbox_utils::process_lock;
    use tokio::sync::oneshot;

    use super::*;
    use crate::logging::event_store::EventStore;

    #[tokio::test]
    async fn queued_events_keep_the_labels_active_before_and_after_an_edit() {
        let home = tempfile::tempdir().unwrap();
        let active = Arc::new(ActiveLabels::new(
            DeploymentProfile::MultiTenant,
            LabelRecordingPolicy {
                exclude_label_prefixes: Some(BTreeSet::from(["platform.".into()])),
                retain_platform_label_keys: BTreeSet::from(["platform.owner".into()]),
            },
        ));
        active.initialize(BTreeMap::from([
            ("team".into(), "old".into()),
            ("remove".into(), "old".into()),
            ("platform.owner".into(), "owner".into()),
            ("platform.token".into(), "private".into()),
        ]));
        let metadata = RunMetadata::new("web".into(), 1, 1, format!("boot_{:032x}", 1));
        let retention = EventRetention {
            max_bytes: NonZeroU64::new(256 * 1024).unwrap(),
            ..EventRetention::default()
        };
        let mut writer = Writer::create(home.path(), metadata, Some(retention)).unwrap();
        let mut event = NetworkEventRecord::new(
            NetworkEventKind::Dns,
            NetworkEventOutcome::Denied,
            "a".repeat(48 * 1024),
            Direction::Egress,
            "udp",
        );
        event.run_id = Some(1);
        writer.append(&event).unwrap();

        let lock = File::open(home.path().join("events/retention.lock")).unwrap();
        process_lock::lock_exclusive(&lock).unwrap();
        let recording =
            EventRecorder::start(writer, Arc::clone(&active), Handle::current()).unwrap();
        assert!(recording.enqueue(&event));
        event.destination = "before.example".into();
        for _ in 0..2 {
            assert!(recording.enqueue(&event));
        }
        active.update(BTreeMap::from([
            ("team".into(), "new".into()),
            ("added".into(), "new".into()),
            ("platform.owner".into(), "spoofed".into()),
            ("platform.token".into(), "private".into()),
        ]));
        event.destination = "after.example".into();
        assert!(recording.enqueue(&event));
        drop(lock);
        recording.finish().await;

        let store = EventStore::open(home.path()).unwrap().unwrap();
        let run = store.discover(Some("web"), None).unwrap().pop().unwrap();
        let segment = *run.segments.last_key_value().unwrap().0;
        let mut reader = run.open_segment(home.path(), segment).unwrap();
        let rows = reader.read_labeled(0).unwrap();
        assert_eq!(rows.len(), 4);
        let before = rows[1].1.labels.as_deref().unwrap();
        assert_eq!(before["team"], "old");
        assert_eq!(before["remove"], "old");
        assert_eq!(before["platform.owner"], "owner");
        assert!(!before.contains_key("platform.token"));

        // Open a fresh reader after the first event that defines the old labels.
        // The next record carries only the offset into this segment.
        let mut resumed = run.open_segment(home.path(), segment).unwrap();
        let rows = resumed.read_labeled(rows[1].0).unwrap();
        assert_eq!(rows[0].1.labels.as_deref().unwrap(), before);
        let after = rows[1].1.labels.as_deref().unwrap();
        assert_eq!(after["team"], "new");
        assert_eq!(after["added"], "new");
        assert_eq!(after["platform.owner"], "owner");
        assert!(!after.contains_key("remove"));
        assert!(!after.contains_key("platform.token"));
        assert_eq!(run.read(home.path(), segment, 0).unwrap().len(), 4);
    }

    #[tokio::test]
    async fn rotation_stalls_the_writer_but_terminating_event_survives_a_full_queue() {
        let home = tempfile::tempdir().unwrap();
        let metadata = RunMetadata::new("web".into(), 1, 1, format!("boot_{:032x}", 1));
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
        let recording = Arc::new(
            EventRecorder::start(
                writer,
                Arc::new(ActiveLabels::new(
                    DeploymentProfile::default(),
                    LabelRecordingPolicy::default(),
                )),
                Handle::current(),
            )
            .unwrap(),
        );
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
            publisher.request_termination(move || {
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

        drop(lock);
        tokio::time::timeout(Duration::from_secs(5), stopped)
            .await
            .expect("termination must proceed after the event is synced")
            .unwrap();

        let mut runs = EventStore::open(home.path())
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

    #[tokio::test]
    async fn policy_termination_proceeds_when_the_event_store_stays_stalled() {
        let home = tempfile::tempdir().unwrap();
        let metadata = RunMetadata::new("web".into(), 1, 1, format!("boot_{:032x}", 1));
        let retention = EventRetention {
            max_bytes: NonZeroU64::new(256 * 1024).unwrap(),
            ..EventRetention::default()
        };
        let mut writer = Writer::create(home.path(), metadata, Some(retention)).unwrap();
        let mut event = NetworkEventRecord::new(
            NetworkEventKind::Secret,
            NetworkEventOutcome::Blocked,
            "a".repeat(48 * 1024),
            Direction::Egress,
            "http/1.1",
        );
        event.run_id = Some(1);
        writer.append(&event).unwrap();

        // The next write needs to rotate the segment while this lock is still held.
        let lock = File::open(home.path().join("events/retention.lock")).unwrap();
        process_lock::lock_exclusive(&lock).unwrap();
        let labels = ActiveLabels::new(
            DeploymentProfile::default(),
            LabelRecordingPolicy::default(),
        );
        let recording =
            Arc::new(EventRecorder::start(writer, Arc::new(labels), Handle::current()).unwrap());
        let (stop, stopped) = oneshot::channel();

        event.outcome = NetworkEventOutcome::BlockedAndTerminated;
        assert!(recording.enqueue(&event));
        let start = tokio::time::Instant::now();
        recording.request_termination(move || {
            let _ = stop.send(());
        });

        tokio::time::timeout(TERMINATING_WRITE_TIMEOUT + Duration::from_secs(2), stopped)
            .await
            .expect("the stalled writer must not prevent termination")
            .unwrap();
        assert!(start.elapsed() >= TERMINATING_WRITE_TIMEOUT);
        assert!(
            !*recording.worker.borrow(),
            "the terminating write is still stalled"
        );
        drop(lock);
        recording.finish().await;
    }
}
