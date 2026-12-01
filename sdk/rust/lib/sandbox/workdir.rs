//! Sandbox workdir validation, shared by create, the builder and modify.

#[cfg(feature = "local")]
use crate::error::WorkdirProblem;
use crate::{MicrosandboxError, MicrosandboxResult};

#[cfg(feature = "local")]
use super::fs::FsMetadata;
#[cfg(feature = "local")]
use super::{FsEntryKind, Sandbox, SandboxFsOps};

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

/// Validate a sandbox workdir: a non-empty absolute guest path without NUL.
/// agentd refuses an empty or NUL-bearing one at boot, and an init handoff a
/// relative one. Checked textually, since `Path::is_absolute` follows host
/// rules.
pub(crate) fn validate_workdir(workdir: Option<&str>) -> MicrosandboxResult<()> {
    let Some(workdir) = workdir else {
        return Ok(());
    };
    if workdir.is_empty() {
        return Err(MicrosandboxError::InvalidConfig(
            "workdir must not be empty".into(),
        ));
    }
    if workdir.contains('\0') {
        return Err(MicrosandboxError::InvalidConfig(format!(
            "workdir must not contain NUL: {workdir:?}"
        )));
    }
    if !workdir.starts_with('/') {
        return Err(MicrosandboxError::InvalidConfig(format!(
            "workdir must be an absolute guest path, got: {workdir:?}"
        )));
    }
    Ok(())
}

/// Classify the guest's answer to a workdir stat check.
#[cfg(feature = "local")]
pub(crate) fn check_workdir(
    path: &str,
    answer: MicrosandboxResult<Result<FsMetadata, String>>,
) -> MicrosandboxResult<()> {
    match answer {
        Err(error) => {
            // A fast-exiting startup command can close the transport during stat.
            Err(MicrosandboxError::InvalidConfig(format!(
                "could not validate workdir in guest {path:?}: {error}"
            )))
        }
        Ok(Err(message)) => Err(MicrosandboxError::InvalidWorkdir {
            path: path.to_owned(),
            problem: WorkdirProblem::StatFailed { message },
        }),
        Ok(Ok(metadata)) if metadata.kind != FsEntryKind::Directory => {
            Err(MicrosandboxError::InvalidWorkdir {
                path: path.to_owned(),
                problem: WorkdirProblem::NotADirectory,
            })
        }
        Ok(Ok(_)) => Ok(()),
    }
}

/// Check that `workdir` is a directory inside the running guest.
#[cfg(feature = "local")]
pub(crate) async fn validate_guest_workdir(
    sandbox: &Sandbox,
    workdir: &str,
) -> MicrosandboxResult<()> {
    check_workdir(workdir, SandboxFsOps::stat_prepared(sandbox, workdir).await)
}
