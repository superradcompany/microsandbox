//--------------------------------------------------------------------------------------------------
// Constants
//--------------------------------------------------------------------------------------------------

/// Match the common Unix main-thread stack reserve without committing it up front.
const WINDOWS_STACK_RESERVE_BYTES: usize = 8 * 1024 * 1024;
const WINDOWS_STACK_COMMIT_BYTES: usize = 64 * 1024;

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

fn main() {
    println!("cargo:rerun-if-changed=build.rs");

    if std::env::var_os("CARGO_CFG_TARGET_OS").as_deref() == Some(std::ffi::OsStr::new("windows")) {
        match std::env::var_os("CARGO_CFG_TARGET_ENV")
            .as_deref()
            .and_then(std::ffi::OsStr::to_str)
        {
            Some("msvc") => {
                // MSVC defaults executable main threads to a 1 MiB stack. Image materialization
                // walks realistic filesystem trees deeply enough for unoptimized Windows builds
                // to exhaust it. Reserve address space comparable to Unix while keeping the
                // initial physical commit low.
                println!(
                    "cargo:rustc-link-arg-bin=msb=/STACK:{WINDOWS_STACK_RESERVE_BYTES},{WINDOWS_STACK_COMMIT_BYTES}"
                );
            }
            Some("gnu") => {
                // MinGW-w64 defaults executable main threads to a 2 MiB stack, which unoptimized
                // Windows GNU builds can also exhaust during deep async CLI flows such as batch
                // fork. Reserve the same 8 MiB stack as MSVC builds (keeping the low PE default
                // commit; `-Wl,` splits on commas so pass only the reserve size).
                println!("cargo:rustc-link-arg-bin=msb=-Wl,--stack,{WINDOWS_STACK_RESERVE_BYTES}");
            }
            _ => {}
        }
    }
}
