//! Best-effort creation telemetry. The creation result, not stream EOF, determines success.

use tokio::sync::mpsc;

pub use microsandbox_types::startup_progress::{StartupPhase, StartupProgress};

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

/// Progress from image preparation through VM activation.
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
#[serde(tag = "kind", content = "progress", rename_all = "snake_case")]
pub enum CreationProgress {
    /// Existing per-layer image preparation progress.
    Pull(microsandbox_types::pull_progress::PullProgress),
    /// Runtime preparation or activation progress.
    Startup(StartupProgress),
}

/// Bounded progress stream. Dropping this handle does not cancel creation.
pub struct CreationProgressHandle {
    receiver: mpsc::Receiver<CreationProgress>,
}

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

impl CreationProgressHandle {
    /// Receive the next event. Events may coalesce or be omitted for slow consumers.
    pub async fn recv(&mut self) -> Option<CreationProgress> {
        self.receiver.recv().await
    }
}

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

pub(crate) fn channel() -> (CreationProgressHandle, mpsc::Sender<CreationProgress>) {
    let (sender, receiver) = mpsc::channel(256);
    (CreationProgressHandle { receiver }, sender)
}

/// Attach a process-local startup observer for a supervisor-owned create effect.
///
/// The sender is deliberately not serializable. Its strong handle must remain alive until the
/// direct local create future finishes; the configuration carries only a weak observer.
#[doc(hidden)]
#[cfg(feature = "local")]
pub fn attach_supervised_observer(
    config: &mut crate::SandboxConfig,
) -> (CreationProgressHandle, mpsc::Sender<CreationProgress>) {
    let (handle, sender) = channel();
    config.creation_progress = Some(sender.downgrade());
    (handle, sender)
}

pub(crate) fn report(
    observer: &Option<mpsc::WeakSender<CreationProgress>>,
    event: CreationProgress,
) {
    if let Some(sender) = observer.as_ref().and_then(mpsc::WeakSender::upgrade) {
        let _ = sender.try_send(event);
    }
}

//--------------------------------------------------------------------------------------------------
// Tests
//--------------------------------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn ignored_full_or_dropped_progress_never_blocks_the_producer() {
        let (mut events, sender) = channel();
        let weak = sender.downgrade();
        for _ in 0..10000 {
            report(
                &Some(weak.clone()),
                CreationProgress::Startup(StartupProgress::phase(StartupPhase::Activating)),
            );
        }
        assert!(events.recv().await.is_some());
        drop(events);
        report(
            &Some(weak.clone()),
            CreationProgress::Startup(StartupProgress::phase(StartupPhase::Activating)),
        );
        drop(sender);
        assert!(weak.upgrade().is_none());
    }

    #[test]
    fn startup_serialization_preserves_unknown_totals() {
        let event =
            CreationProgress::Startup(StartupProgress::phase(StartupPhase::SyncingMemoryBacking));
        let json = serde_json::to_value(event).unwrap();
        assert_eq!(json["kind"], "startup");
        assert_eq!(json["progress"]["phase"], "syncing_memory_backing");
        assert!(json["progress"]["total_bytes"].is_null());
    }
}
