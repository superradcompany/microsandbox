//! Exact Windows process ownership for runtimes predating the lifecycle lock.

use std::io::{self, Write};
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::path::Path;
use std::time::Duration;

use microsandbox_db::entity::run;
use microsandbox_utils::elevation_share;
use serde::{Deserialize, Serialize};
use windows_sys::Win32::Foundation::{
    ERROR_ACCESS_DENIED, ERROR_INVALID_PARAMETER, FILETIME, WAIT_OBJECT_0, WAIT_TIMEOUT,
};
use windows_sys::Win32::System::Pipes::GetNamedPipeServerProcessId;
use windows_sys::Win32::System::Threading::{
    GetProcessTimes, OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SYNCHRONIZE,
    WaitForSingleObject,
};

use crate::{MicrosandboxError, MicrosandboxResult};

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

/// A kernel handle pins the process object even after Windows recycles its PID.
pub(crate) struct RuntimeProcess {
    pid: i32,
    birth: u64,
    handle: OwnedHandle,
}

/// Kept outside SQLite so old SDKs can continue to open the shared catalog.
#[derive(Serialize, Deserialize)]
struct Record {
    sandbox_id: i32,
    run_id: i32,
    pid: i32,
    birth: u64,
    lifecycle_lock: bool,
}

/// A matching record distinguishes an exited process from missing ownership evidence.
pub(crate) struct RecordedOwner {
    pub lifecycle_lock: bool,
    pub process: Option<RuntimeProcess>,
}

/// Observation of the process named by a matching SDK ownership record.
pub(crate) enum RecordedOwnerObservation {
    NoRecord,
    Verified(RecordedOwner),
    AccessDenied(io::Error),
}

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

impl RuntimeProcess {
    pub(crate) fn capture(pid: i32) -> io::Result<Option<Self>> {
        if pid <= 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid runtime PID",
            ));
        }
        let access = PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_SYNCHRONIZE;
        let Some(handle) = open_process(pid, access)? else {
            return Ok(None);
        };
        let birth = process_birth(&handle)?;
        Ok(Some(Self { pid, birth, handle }))
    }

    pub(crate) fn pid(&self) -> i32 {
        self.pid
    }

    pub(crate) fn alive(&self) -> io::Result<bool> {
        // WAIT_FAILED is an observation error, never evidence of process exit.
        match unsafe { WaitForSingleObject(self.handle.as_raw_handle(), 0) } {
            WAIT_TIMEOUT => Ok(true),
            WAIT_OBJECT_0 => Ok(false),
            _ => Err(io::Error::last_os_error()),
        }
    }

    pub(crate) fn publish(
        &self,
        directory: &Path,
        run: &run::Model,
        lifecycle_lock: bool,
    ) -> MicrosandboxResult<()> {
        if run.pid != Some(self.pid) || !self.alive()? {
            return Err(changed());
        }
        let record = Record {
            sandbox_id: run.sandbox_id,
            run_id: run.id,
            pid: self.pid,
            birth: self.birth,
            lifecycle_lock,
        };
        let mut file = tempfile::NamedTempFile::new_in(directory)?;
        serde_json::to_writer(&mut file, &record)?;
        file.flush()?;
        // The transition guard serializes publication with cooperative restart/removal.
        file.persist(directory.join("sdk-process.json"))
            .map_err(|error| error.error)?;
        Ok(())
    }

    /// Check the actual pipe server before handing the stream to the agent client.
    pub(crate) async fn connect_agent(
        &self,
        path: &Path,
        timeout: Duration,
    ) -> MicrosandboxResult<crate::agent::AgentClient> {
        self.connect_agent_as(path, timeout, elevation_share::explain_access_denied)
            .await
    }

    /// [`Self::connect_agent`] with a failed pipe open explained by `explain`.
    async fn connect_agent_as(
        &self,
        path: &Path,
        timeout: Duration,
        explain: impl FnOnce(io::Error) -> io::Error,
    ) -> MicrosandboxResult<crate::agent::AgentClient> {
        let deadline = tokio::time::Instant::now() + timeout;
        loop {
            if !self.alive()? {
                return Err(changed());
            }
            match tokio::net::windows::named_pipe::ClientOptions::new().open(path) {
                Ok(stream) => {
                    let mut pid = 0;
                    if unsafe { GetNamedPipeServerProcessId(stream.as_raw_handle(), &mut pid) } == 0
                    {
                        return Err(io::Error::last_os_error().into());
                    }
                    if pid != self.pid as u32 || !self.alive()? {
                        return Err(changed());
                    }
                    return Ok(crate::agent::AgentClient::connect_stream_with_timeout(
                        stream,
                        deadline.saturating_duration_since(tokio::time::Instant::now()),
                    )
                    .await?);
                }
                Err(error)
                    if error.raw_os_error() == Some(231)
                        && tokio::time::Instant::now() < deadline =>
                {
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
                Err(error) => return Err(explain(error).into()),
            }
        }
    }
}

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

pub(crate) fn recorded_owner(
    directory: &Path,
    run: &run::Model,
) -> MicrosandboxResult<Option<RecordedOwner>> {
    match observe_recorded_owner(directory, run)? {
        RecordedOwnerObservation::NoRecord => Ok(None),
        RecordedOwnerObservation::Verified(owner) => Ok(Some(owner)),
        RecordedOwnerObservation::AccessDenied(error) => Err(error.into()),
    }
}

/// Look up the recorded process, keeping a denied identity check distinct from exit.
pub(crate) fn observe_recorded_owner(
    directory: &Path,
    run: &run::Model,
) -> MicrosandboxResult<RecordedOwnerObservation> {
    let Some(record) = matching_record(directory, run)? else {
        return Ok(RecordedOwnerObservation::NoRecord);
    };

    let process = match RuntimeProcess::capture(record.pid) {
        Ok(process) => process.filter(|process| process.birth == record.birth),
        Err(error) if error.raw_os_error() == Some(ERROR_ACCESS_DENIED as i32) => {
            // A process can allow identity queries while denying a wait handle.
            // Even then only a missing process or a different birth proves reuse/exit.
            let queried_birth = open_process(record.pid, PROCESS_QUERY_LIMITED_INFORMATION)
                .and_then(|handle| handle.as_ref().map(process_birth).transpose());
            match queried_birth {
                Ok(None) => None,
                Ok(Some(birth)) if birth != record.birth => None,
                Ok(Some(_)) => return Ok(RecordedOwnerObservation::AccessDenied(error)),
                Err(query_error)
                    if query_error.raw_os_error() == Some(ERROR_ACCESS_DENIED as i32) =>
                {
                    return Ok(RecordedOwnerObservation::AccessDenied(error));
                }
                Err(query_error) => return Err(query_error.into()),
            }
        }
        Err(error) => return Err(error.into()),
    };

    Ok(RecordedOwnerObservation::Verified(RecordedOwner {
        lifecycle_lock: record.lifecycle_lock,
        process,
    }))
}

fn open_process(pid: i32, access: u32) -> io::Result<Option<OwnedHandle>> {
    // SAFETY: callers request rights for identity inspection and waiting.
    let raw = unsafe { OpenProcess(access, 0, pid as u32) };
    if raw.is_null() {
        let error = io::Error::last_os_error();
        return match error.raw_os_error() {
            Some(code) if code == ERROR_INVALID_PARAMETER as i32 => Ok(None),
            _ => Err(error),
        };
    }

    // SAFETY: OpenProcess returned a new owned handle.
    Ok(Some(unsafe { OwnedHandle::from_raw_handle(raw) }))
}

fn process_birth(handle: &OwnedHandle) -> io::Result<u64> {
    let mut creation: FILETIME = unsafe { std::mem::zeroed() };
    let mut exit = creation;
    let mut kernel = creation;
    let mut user = creation;
    let result = unsafe {
        GetProcessTimes(
            handle.as_raw_handle(),
            &mut creation,
            &mut exit,
            &mut kernel,
            &mut user,
        )
    };
    if result == 0 {
        return Err(io::Error::last_os_error());
    }

    Ok((u64::from(creation.dwHighDateTime) << 32) | u64::from(creation.dwLowDateTime))
}

/// Whether the matching run recorded that its runtime holds a lifecycle lock.
pub(crate) fn recorded_lifecycle_lock(
    directory: &Path,
    run: &run::Model,
) -> MicrosandboxResult<bool> {
    Ok(matching_record(directory, run)?.is_some_and(|record| record.lifecycle_lock))
}

fn matching_record(directory: &Path, run: &run::Model) -> MicrosandboxResult<Option<Record>> {
    let bytes = match std::fs::read(directory.join("sdk-process.json")) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error.into()),
    };
    let record: Record = serde_json::from_slice(&bytes)?;
    // An old file must never bind an unrelated run, including after removal/recreation.
    if record.sandbox_id != run.sandbox_id || record.run_id != run.id || Some(record.pid) != run.pid
    {
        return Ok(None);
    }
    Ok(Some(record))
}

fn changed() -> MicrosandboxError {
    MicrosandboxError::Runtime("runtime process identity changed during lifecycle operation".into())
}

//--------------------------------------------------------------------------------------------------
// Tests
//--------------------------------------------------------------------------------------------------

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use std::marker::PhantomData;
    use std::process::{Child, Command, Stdio};
    use std::ptr;

    use tokio::net::windows::named_pipe::ServerOptions;
    use windows_sys::Win32::Security::{
        ACL, ACL_REVISION, AddAccessAllowedAce, CreateRestrictedToken, CreateWellKnownSid,
        DACL_SECURITY_INFORMATION, DISABLE_MAX_PRIVILEGE, ImpersonateLoggedOnUser, InitializeAcl,
        InitializeSecurityDescriptor, RevertToSelf, SECURITY_DESCRIPTOR, SECURITY_MAX_SID_SIZE,
        SetKernelObjectSecurity, SetSecurityDescriptorDacl, TOKEN_DUPLICATE, TOKEN_QUERY,
        TokenElevationTypeDefault, TokenElevationTypeLimited, WinWorldSid,
    };
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

    pub(crate) struct ChildFixture(Child);

    pub(crate) struct UnprivilegedThread(PhantomData<*mut ()>);

    impl UnprivilegedThread {
        pub(crate) fn enter() -> Self {
            let mut token = ptr::null_mut();
            let mut restricted = ptr::null_mut();

            // SAFETY: Both token APIs fill the handle on success. Impersonation only
            // changes this test thread and the guard reverts it before the thread returns.
            unsafe {
                assert_ne!(
                    OpenProcessToken(
                        GetCurrentProcess(),
                        TOKEN_DUPLICATE | TOKEN_QUERY,
                        &mut token
                    ),
                    0,
                    "{}",
                    io::Error::last_os_error()
                );
                let token = OwnedHandle::from_raw_handle(token);
                assert_ne!(
                    CreateRestrictedToken(
                        token.as_raw_handle(),
                        DISABLE_MAX_PRIVILEGE,
                        0,
                        ptr::null(),
                        0,
                        ptr::null(),
                        0,
                        ptr::null(),
                        &mut restricted
                    ),
                    0,
                    "{}",
                    io::Error::last_os_error()
                );
                let restricted = OwnedHandle::from_raw_handle(restricted);
                assert_ne!(
                    ImpersonateLoggedOnUser(restricted.as_raw_handle()),
                    0,
                    "{}",
                    io::Error::last_os_error()
                );
            }
            Self(PhantomData)
        }
    }

    impl Drop for UnprivilegedThread {
        fn drop(&mut self) {
            // SAFETY: The guard cannot be moved to another thread and owns impersonation.
            assert_ne!(
                unsafe { RevertToSelf() },
                0,
                "{}",
                io::Error::last_os_error()
            );
        }
    }

    impl ChildFixture {
        pub(crate) fn start() -> Self {
            Self(
                Command::new(std::env::current_exe().unwrap())
                    .args([
                        "--exact",
                        "runtime::ownership::tests::ownership_child",
                        "--ignored",
                    ])
                    .stdin(Stdio::piped())
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .spawn()
                    .unwrap(),
            )
        }

        pub(crate) fn pid(&self) -> i32 {
            self.0.id() as i32
        }

        pub(crate) fn restrict_process_access(&self, access: u32) {
            let mut sid = [0u32; SECURITY_MAX_SID_SIZE as usize / size_of::<u32>()];
            let mut sid_size = size_of_val(&sid) as u32;
            let mut acl = [0u32; 32];
            let acl_size = size_of_val(&acl) as u32;
            let acl = acl.as_mut_ptr().cast::<ACL>();
            let mut descriptor = SECURITY_DESCRIPTOR::default();
            let descriptor = ptr::from_mut(&mut descriptor).cast();

            // SAFETY: all buffers are aligned and sized for their Win32 structures.
            // The new ACL applies only to the fixture and leaves its existing handle usable.
            unsafe {
                let sid = sid.as_mut_ptr().cast();
                assert_ne!(
                    CreateWellKnownSid(WinWorldSid, ptr::null_mut(), sid, &mut sid_size),
                    0
                );
                assert_ne!(InitializeAcl(acl, acl_size, ACL_REVISION), 0);
                if access != 0 {
                    assert_ne!(AddAccessAllowedAce(acl, ACL_REVISION, access, sid), 0);
                }
                assert_ne!(InitializeSecurityDescriptor(descriptor, 1), 0);
                assert_ne!(SetSecurityDescriptorDacl(descriptor, 1, acl, 0), 0);
                assert_ne!(
                    SetKernelObjectSecurity(
                        self.0.as_raw_handle(),
                        DACL_SECURITY_INFORMATION,
                        descriptor
                    ),
                    0,
                    "{}",
                    io::Error::last_os_error()
                );
            }
        }
    }

    impl Drop for ChildFixture {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    fn run(pid: i32) -> run::Model {
        run::Model {
            id: 17,
            sandbox_id: 11,
            pid: Some(pid),
            status: run::RunStatus::Running,
            exit_code: None,
            exit_signal: None,
            termination_reason: None,
            termination_detail: None,
            signals_sent: None,
            started_at: None,
            terminated_at: None,
        }
    }

    pub(crate) fn simulate_recycled_pid(directory: &Path) {
        let path = directory.join("sdk-process.json");
        let mut record: Record = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        record.birth -= 1;
        std::fs::write(path, serde_json::to_vec(&record).unwrap()).unwrap();
    }

    #[test]
    fn retained_owner_observes_real_exit_and_survives_record_reload() {
        let mut child = ChildFixture::start();
        let process = RuntimeProcess::capture(child.0.id() as i32)
            .unwrap()
            .unwrap();
        let directory = tempfile::tempdir().unwrap();
        let run = run(process.pid);
        process.publish(directory.path(), &run, false).unwrap();
        let reattached = recorded_owner(directory.path(), &run).unwrap().unwrap();
        assert!(!reattached.lifecycle_lock);
        assert!(reattached.process.as_ref().unwrap().alive().unwrap());
        child.0.kill().unwrap();
        child.0.wait().unwrap();
        assert!(!process.alive().unwrap());
        assert!(!reattached.process.as_ref().unwrap().alive().unwrap());
    }

    #[test]
    fn old_record_cannot_follow_a_replacement_run_or_recycled_pid() {
        let process = RuntimeProcess::capture(std::process::id() as i32)
            .unwrap()
            .unwrap();
        let directory = tempfile::tempdir().unwrap();
        let mut run = run(process.pid);
        assert!(!recorded_lifecycle_lock(directory.path(), &run).unwrap());
        process.publish(directory.path(), &run, true).unwrap();
        assert!(recorded_lifecycle_lock(directory.path(), &run).unwrap());
        run.id += 1;
        assert!(!recorded_lifecycle_lock(directory.path(), &run).unwrap());
        assert!(recorded_owner(directory.path(), &run).unwrap().is_none());
        run.id -= 1;
        simulate_recycled_pid(directory.path());
        assert!(
            recorded_owner(directory.path(), &run)
                .unwrap()
                .unwrap()
                .process
                .is_none()
        );
        assert!(process.alive().unwrap());
    }

    #[test]
    fn query_only_access_detects_reuse_but_preserves_matching_process() {
        let child = ChildFixture::start();
        let process = RuntimeProcess::capture(child.0.id() as i32)
            .unwrap()
            .unwrap();
        let directory = tempfile::tempdir().unwrap();
        let run = run(process.pid);
        process.publish(directory.path(), &run, false).unwrap();
        child.restrict_process_access(PROCESS_QUERY_LIMITED_INFORMATION);
        let _unprivileged = UnprivilegedThread::enter();

        let observed = observe_recorded_owner(directory.path(), &run).unwrap();
        assert!(matches!(
            observed,
            RecordedOwnerObservation::AccessDenied(_)
        ));

        simulate_recycled_pid(directory.path());

        let owner = recorded_owner(directory.path(), &run).unwrap().unwrap();
        assert!(owner.process.is_none());
        assert!(process.alive().unwrap());
    }

    #[tokio::test]
    async fn shutdown_connection_rejects_a_different_pipe_owner() {
        let child = ChildFixture::start();
        let process = RuntimeProcess::capture(child.0.id() as i32)
            .unwrap()
            .unwrap();
        let path = format!(r"\\.\pipe\msb-owner-test-{}", std::process::id());
        let _server = tokio::net::windows::named_pipe::ServerOptions::new()
            .first_pipe_instance(true)
            .create(&path)
            .unwrap();
        assert!(
            process
                .connect_agent(Path::new(&path), Duration::from_secs(1))
                .await
                .is_err()
        );
        assert!(process.alive().unwrap());
    }

    /// A non-elevated process whose shutdown request is refused the agent pipe gets the
    /// explained denial; any other process gets the plain access-denied error.
    #[tokio::test]
    async fn a_refused_shutdown_connection_is_explained_as_an_elevated_sandbox() {
        let process = RuntimeProcess::capture(std::process::id() as i32)
            .unwrap()
            .unwrap();
        let path = format!(r"\\.\pipe\msb-owner-denied-test-{}", std::process::id());
        // Inbound only, so the client's read/write open is refused with access denied, as an
        // elevated runtime's unshared pipe refuses a non-elevated client.
        let _server = ServerOptions::new()
            .first_pipe_instance(true)
            .access_outbound(false)
            .create(&path)
            .unwrap();
        let explain_as = |elevation| {
            move |error: io::Error| elevation_share::explain_access_denied_as(error, elevation)
        };

        let explained = process
            .connect_agent_as(
                Path::new(&path),
                Duration::from_secs(1),
                explain_as(TokenElevationTypeLimited),
            )
            .await
            .err()
            .unwrap();
        let plain = process
            .connect_agent_as(
                Path::new(&path),
                Duration::from_secs(1),
                explain_as(TokenElevationTypeDefault),
            )
            .await
            .err()
            .unwrap();

        assert!(
            elevation_share::has_elevated_sandbox_denial(&explained),
            "{explained}"
        );
        let MicrosandboxError::Io(plain) = plain else {
            panic!("the refused open is no longer an I/O error");
        };
        assert_eq!(
            plain.raw_os_error(),
            Some(ERROR_ACCESS_DENIED as i32),
            "{plain}"
        );
        assert!(!elevation_share::is_elevated_sandbox_denial(&plain));
    }

    #[test]
    #[ignore = "subprocess fixture controlled by the ownership tests"]
    fn ownership_child() {
        // EOF also releases the fixture if its test parent exits unexpectedly.
        let _ = std::io::Read::read(&mut std::io::stdin(), &mut [0]);
    }
}
