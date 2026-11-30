//! Fixed production bootstrap; build for a Linux musl target to satisfy static admission.

fn main() {
    #[cfg(all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    {
        let mut args = std::env::args_os().skip(1);
        let role = args.next();
        if args.next().is_some() {
            std::process::exit(126);
        }
        // The supervisor exercises execveat of this exact pinned inode after UID mapping.
        // This fixed role accepts no capabilities, changes no state and cannot launch a VM.
        if role.as_deref() == Some(std::ffi::OsStr::new("--probe-entry")) {
            return;
        }
        if role.as_deref() == Some(std::ffi::OsStr::new("--bundle-identity")) {
            use std::io::Write;
            match microsandbox_jailer::JailerBundleIdentity::current()
                .and_then(|identity| identity.encode())
                .and_then(|bytes| std::io::stdout().write_all(&bytes))
            {
                Ok(()) => return,
                Err(_) => std::process::exit(126),
            }
        }
        // A broker recipe must never be interpreted by the VMM bootstrap. Only the
        // no-argument entry point owns the VMM descriptor layout.
        if role.as_deref() == Some(std::ffi::OsStr::new("--resource-broker")) {
            match unsafe { microsandbox_jailer::enter_broker_stage() } {
                Ok(never) => match never {},
                Err(error) => {
                    microsandbox_jailer::report_jailer_setup_error(&error);
                    std::process::exit(126);
                }
            }
        } else if role.is_some() {
            std::process::exit(126);
        }
        // This binary has not started threads or installed handlers. Every error terminates it;
        // there is no command selection, direct-runtime fallback or host-policy bypass.
        match unsafe { microsandbox_jailer::enter_jailer_stage1() } {
            Ok(never) => match never {},
            Err(error) => {
                microsandbox_jailer::report_jailer_setup_error(&error);
                std::process::exit(126);
            }
        }
    }
    #[cfg(not(all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    )))]
    std::process::exit(126);
}
