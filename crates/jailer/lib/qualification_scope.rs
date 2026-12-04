//! Fixed kernel checks for abstract-socket denial and filesystem-route preservation.

use std::io;
use std::os::linux::net::SocketAddrExt;
use std::os::unix::fs::DirBuilderExt;
use std::os::unix::net::{SocketAddr, UnixDatagram, UnixListener, UnixStream};

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

/// Exercise the actual Landlock scope and VMM filter in a disposable process. No VM is launched.
///
/// # Safety
/// Call only from the fixed, single-threaded qualification executable before starting workers.
pub unsafe fn qualify_custom_vsock_scope() -> io::Result<()> {
    if std::fs::read_dir("/proc/self/task")?.count() != 1 {
        return Err(io::Error::other(
            "socket-scope qualification requires one thread",
        ));
    }
    crate::require_custom_vsock_landlock()?;
    let label = format!("msb-scope-{}", std::process::id());
    let outside_stream = SocketAddr::from_abstract_name(format!("{label}-stream"))?;
    let outside_datagram = SocketAddr::from_abstract_name(format!("{label}-datagram"))?;
    let stream = UnixListener::bind_addr(&outside_stream)?;
    let datagram = UnixDatagram::bind_addr(&outside_datagram)?;
    let directory = std::env::temp_dir().join(&label);
    std::fs::DirBuilder::new().mode(0o700).create(&directory)?;
    let path = directory.join("granted.sock");
    let filesystem = UnixListener::bind(&path)?;
    // SAFETY: the caller and the check above guarantee no threads/locks across this fork.
    let pid = unsafe { libc::fork() };
    let result = if pid < 0 {
        Err(io::Error::last_os_error())
    } else if pid == 0 {
        drop(stream);
        drop(datagram);
        drop(filesystem);
        let result = check_child(&outside_stream, &outside_datagram, &path);
        if let Err(error) = &result {
            eprintln!("socket scope child failed: {error}");
        }
        // Never return into the parent's ownership/cleanup path.
        unsafe { libc::_exit(if result.is_ok() { 0 } else { 1 }) }
    } else {
        let mut status = 0;
        loop {
            let waited = unsafe { libc::waitpid(pid, &mut status, 0) };
            if waited == pid {
                break if libc::WIFEXITED(status) && libc::WEXITSTATUS(status) == 0 {
                    Ok(())
                } else {
                    Err(io::Error::other(format!(
                        "socket scope child status {status}"
                    )))
                };
            }
            if waited < 0 && io::Error::last_os_error().kind() != io::ErrorKind::Interrupted {
                break Err(io::Error::last_os_error());
            }
        }
    };
    // Remove only the two exact entries created here; never recursively remove an ambient path.
    std::fs::remove_file(&path)?;
    std::fs::remove_dir(&directory)?;
    result
}

fn check_child(
    outside_stream: &SocketAddr,
    outside_datagram: &SocketAddr,
    path: &std::path::Path,
) -> io::Result<()> {
    if unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) } != 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: forked from the checked single-threaded qualification process, before workers.
    let scope = unsafe { crate::restrict_custom_vsock()? };
    crate::activate_scoped_vmm_seccomp(&scope)?;
    denied(UnixStream::connect_addr(outside_stream))?;
    let socket = UnixDatagram::unbound()?;
    denied(socket.connect_addr(outside_datagram))?;
    denied(socket.send_to_addr(b"must not reach host", outside_datagram))?;
    UnixStream::connect(path)?;

    // Connections created inside this domain remain usable, including on future worker threads.
    let inside =
        SocketAddr::from_abstract_name(format!("msb-scope-inside-{}", std::process::id()))?;
    let listener = UnixListener::bind_addr(&inside)?;
    let outside = outside_stream.clone();
    let worker = std::thread::spawn(move || -> io::Result<()> {
        denied(UnixStream::connect_addr(&outside))?;
        UnixStream::connect_addr(&inside)?;
        Ok(())
    });
    let result = worker
        .join()
        .map_err(|_| io::Error::other("scoped worker panicked"))?;
    result?;
    listener.accept()?;
    Ok(())
}

fn denied<T>(result: io::Result<T>) -> io::Result<()> {
    match result {
        Err(error) if error.kind() == io::ErrorKind::PermissionDenied => Ok(()),
        Err(error) => Err(io::Error::other(format!(
            "expected scope denial, got {error}"
        ))),
        Ok(_) => Err(io::Error::other(
            "abstract socket escaped its Landlock domain",
        )),
    }
}
