//! Measured stage progress; task results remain the only indication of success.

use anyhow::Result;
use microsandbox::{CreationProgress, CreationProgressHandle, Sandbox, StartupPhase};
use microsandbox_image::PullProgress;
use tokio::{
    sync::watch,
    task::{AbortHandle, JoinHandle},
};

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

/// One displayable stage, with a fraction only when the runtime provides a nonzero total.
#[derive(Clone, Debug)]
pub(crate) struct OperationProgress {
    /// Human-readable stage or layer name.
    pub label: String,
    /// Measured completion of this stage, never an estimate of the entire operation.
    pub fraction: Option<f32>,
}

/// Latest-value delivery keeps rendering from slowing down runtime work.
pub(crate) type ProgressSender = watch::Sender<OperationProgress>;

/// Cancel a spawned SDK job when its owning desktop operation is dropped.
pub(super) struct JobGuard(pub AbortHandle);

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

impl OperationProgress {
    /// Report work for which the runtime has not supplied a measurable total.
    pub fn waiting(label: impl Into<String>) -> Self {
        Self {
            label: label.into(),
            fraction: None,
        }
    }

    /// Convert an SDK event without assigning percentages to unmeasured work.
    pub fn creation(event: CreationProgress) -> Self {
        match event {
            CreationProgress::Pull(event) => Self::pull(event),
            CreationProgress::Startup(event) => {
                let label = match event.phase {
                    StartupPhase::PreparingSnapshot => "Preparing snapshot",
                    StartupPhase::WaitingForMemoryBacking => "Waiting for memory storage",
                    StartupPhase::PreparingMemoryBacking => "Preparing memory",
                    StartupPhase::ReusingMemoryBacking => "Reusing prepared memory",
                    StartupPhase::SyncingMemoryBacking => "Saving prepared memory",
                    StartupPhase::Activating => "Starting sandbox",
                };
                Self::measured(label.into(), event.completed_bytes, event.total_bytes)
            }
        }
    }

    /// Display per-layer progress because parallel layers have different totals and phases.
    pub fn pull(event: PullProgress) -> Self {
        match event {
            PullProgress::LayerDownloadProgress {
                layer_index,
                downloaded_bytes,
                total_bytes,
                ..
            } => Self::measured(
                format!("Downloading layer {}", layer_index + 1),
                downloaded_bytes,
                total_bytes,
            ),
            PullProgress::LayerMaterializeProgress {
                layer_index,
                bytes_read,
                total_bytes,
            } => Self::measured(
                format!("Preparing layer {}", layer_index + 1),
                bytes_read,
                Some(total_bytes),
            ),
            PullProgress::Resolving { .. } => Self::waiting("Resolving image"),
            PullProgress::Resolved { .. } => Self::waiting("Preparing image layers"),
            PullProgress::LayerDownloadComplete { layer_index, .. }
            | PullProgress::LayerDownloadVerifying { layer_index, .. } => {
                Self::waiting(format!("Verifying layer {}", layer_index + 1))
            }
            PullProgress::LayerMaterializeStarted { layer_index, .. }
            | PullProgress::LayerMaterializeWriting { layer_index }
            | PullProgress::LayerMaterializeComplete { layer_index, .. } => {
                Self::waiting(format!("Preparing layer {}", layer_index + 1))
            }
            PullProgress::StitchMergingTrees { .. }
            | PullProgress::StitchWritingFsmeta
            | PullProgress::StitchWritingVmdk
            | PullProgress::StitchComplete => Self::waiting("Assembling image"),
            PullProgress::Complete { .. } => Self::waiting("Finalizing image"),
        }
    }

    /// Bound floating-point display values while retaining unknown and zero totals as unmeasured.
    fn measured(label: String, completed: u64, total: Option<u64>) -> Self {
        Self {
            label,
            fraction: total
                .filter(|total| *total > 0)
                .map(|total| (completed as f64 / total as f64).clamp(0.0, 1.0) as f32),
        }
    }
}

//--------------------------------------------------------------------------------------------------
// Trait Implementations
//--------------------------------------------------------------------------------------------------

impl Drop for JobGuard {
    fn drop(&mut self) {
        self.0.abort();
    }
}

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

/// Forward creation, restore, or fork telemetry and await the authoritative SDK task result.
pub(super) async fn creation_result(
    (mut events, task): (
        CreationProgressHandle,
        JoinHandle<microsandbox::MicrosandboxResult<Sandbox>>,
    ),
    progress: Option<&ProgressSender>,
) -> Result<Sandbox> {
    let _guard = JobGuard(task.abort_handle());
    let forward = async {
        while let Some(event) = events.recv().await {
            if let Some(progress) = progress {
                progress.send_replace(OperationProgress::creation(event));
            }
        }
    };
    let (result, ()) = tokio::join!(task, forward);
    Ok(result??)
}
