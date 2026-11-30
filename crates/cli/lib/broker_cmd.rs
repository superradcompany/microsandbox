//! Fixed Linux broker core, after the static launcher has entered its private root.

use std::fs::File;
use std::io;
use std::os::fd::FromRawFd;

use microsandbox_jailer::{
    SealedPlan, broker_policy_digests, broker_seccomp_policy, restrict_runtime_dumpability,
};
use microsandbox_runtime::resource_broker::BrokerRecoveryConfig;

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

/// Adopt the sealed, broker-only configuration and install the compiled final filter before
/// acknowledging readiness. This entry never initializes the CLI, catalog, network or VMM.
///
/// # Safety
/// Must run at process entry. Fixed inherited descriptors are owned exclusively by this role.
pub unsafe fn serve() -> io::Result<()> {
    const CONFIG: i32 = 96;
    restrict_runtime_dumpability()?;
    if unsafe { libc::prctl(libc::PR_GET_SECCOMP, 0, 0, 0, 0) } != 2 {
        return Err(io::Error::other(
            "broker requires the stage-one seccomp filter",
        ));
    }
    if unsafe { libc::fcntl(CONFIG, libc::F_SETFD, libc::FD_CLOEXEC) } < 0 {
        return Err(io::Error::last_os_error());
    }
    let config = {
        let sealed =
            SealedPlan::adopt(unsafe { File::from_raw_fd(CONFIG) }).map_err(io::Error::other)?;
        let (bootstrap, final_policy) = broker_policy_digests()?;
        BrokerRecoveryConfig::decode(
            &sealed.read().map_err(io::Error::other)?,
            [bootstrap, final_policy],
        )?
    };
    let server = unsafe { config.adopt()? };
    let filter = broker_seccomp_policy()?;
    let digest = filter.digest();
    filter.install_tsync()?;
    server.serve(digest)
}
