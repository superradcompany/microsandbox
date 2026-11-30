//! Fixed-action host qualification driver, never a general-purpose command launcher.

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

fn main() {
    #[cfg(all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    if std::env::args_os().skip(1).collect::<Vec<_>>() == ["--socket-scope"] {
        // SAFETY: this fixed-action entry point has not started any threads. It does not accept
        // commands, endpoint names or executables from the caller.
        match unsafe { microsandbox_jailer::qualify_custom_vsock_scope() } {
            Ok(()) => println!(
                "PASS: Landlock ABI 6+, abstract stream/connect/sendto denial, filesystem route, scoped local sockets, future worker inheritance, VMM seccomp active"
            ),
            Err(error) => {
                eprintln!("FAIL: {error}");
                std::process::exit(1);
            }
        }
        return;
    }
    if std::env::args_os().len() != 1 {
        eprintln!("qualification accepts no arguments or commands");
        std::process::exit(2);
    }
    #[cfg(all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    {
        // SAFETY: this static qualification entry point has not started any threads, installed
        // signal handlers, or loaded plugins. It never executes a caller-supplied program.
        match unsafe { microsandbox_jailer::qualify_namespace_bootstrap() } {
            Ok(()) => println!(
                "PASS: namespace maps, isolation identities, private-root projection and access checks, capability removal, locked securebits, finite rlimits, no-new-privileges, non-dumpability, seccomp allowed exit and forbidden syscall, barrier release, barrier EOF, cgroup limits and task denial, cgroup kill, invalid token, missing maps, pidfd rollback reaping, high-FD cleanup"
            ),
            Err(error) => {
                eprintln!("FAIL: {error}");
                std::process::exit(1);
            }
        }
    }
    #[cfg(not(all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    )))]
    {
        eprintln!("qualification requires Linux x86_64 or aarch64");
        std::process::exit(2);
    }
}
