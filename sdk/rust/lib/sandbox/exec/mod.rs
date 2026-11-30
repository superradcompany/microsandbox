//! Execution types for running commands inside sandboxes.

mod io;
mod session;

//--------------------------------------------------------------------------------------------------
// Exports
//--------------------------------------------------------------------------------------------------

pub(crate) use io::InputWindow;
#[cfg(all(test, feature = "local"))]
pub(crate) use session::replaces_default_env;
pub(crate) use session::{DefaultEnvPolicy, agent, validate_rlimits};
pub use session::{
    ExecControl, ExecEvent, ExecHandle, ExecOptions, ExecOptionsBuilder, ExecOutput, ExecSink,
    ExitStatus, Rlimit, RlimitResource, StdinMode,
};
