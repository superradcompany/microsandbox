//! Resolve the desktop catalog and require an explicit matching runtime pair.

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result, ensure};

use super::Runtime;

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

impl Runtime {
    /// Connect to the packaged runtime or an explicit development runtime directory.
    pub async fn connect() -> Result<Self> {
        let home = std::env::var_os("MSB_DESKTOP_HOME")
            .map(PathBuf::from)
            .or_else(|| {
                if cfg!(unix) {
                    dirs::home_dir().map(|p| p.join(".microsandbox/desktop"))
                } else {
                    dirs::data_local_dir().map(|p| p.join("microsandbox-desktop"))
                }
            })
            .context("Cannot locate the desktop data directory")?;
        let home = std::path::absolute(home)?;
        let runtime = if let Some(path) = std::env::var_os("MSB_DESKTOP_RUNTIME_DIR") {
            std::path::absolute(path)?
        } else {
            let executable = std::env::current_exe()?;
            let parent = executable
                .parent()
                .context("Missing executable directory")?;
            if cfg!(target_os = "macos") {
                parent.join("../Resources/runtime")
            } else {
                parent.join("runtime")
            }
        };
        let msb = runtime
            .join("bin")
            .join(if cfg!(windows) { "msb.exe" } else { "msb" });
        let firmware = runtime.join("lib").join(if cfg!(target_os = "macos") {
            "libkrunfw.5.dylib"
        } else if cfg!(windows) {
            "libkrunfw.dll"
        } else {
            "libkrunfw.so.5"
        });
        ensure!(
            msb.is_file() && firmware.is_file(),
            "Bundled runtime is missing. Build the desktop bundle or set MSB_DESKTOP_RUNTIME_DIR to a complete runtime directory."
        );
        let version = tokio::time::timeout(
            Duration::from_secs(10),
            tokio::process::Command::new(&msb)
                .arg("--version")
                .kill_on_drop(true)
                .output(),
        )
        .await??;
        ensure!(
            version.status.success(),
            "Cannot read the bundled runtime version"
        );
        let reported = String::from_utf8_lossy(&version.stdout);
        ensure!(
            reported.split_whitespace().nth(1) == Some(env!("CARGO_PKG_VERSION")),
            "Runtime version does not match desktop {}: {}",
            env!("CARGO_PKG_VERSION"),
            reported.trim()
        );
        microsandbox::config::set_sdk_msb_path(&msb);
        microsandbox::config::set_sdk_libkrunfw_path(&firmware);
        let (local, settings) = super::settings::load_settings(&home)?;
        // Environment overrides have higher SDK precedence. Refuse an unintended runtime pair.
        ensure!(
            local.config().resolve_msb_path()?.canonicalize()? == msb.canonicalize()?
                && local.config().resolve_libkrunfw_path()?.canonicalize()?
                    == firmware.canonicalize()?,
            "MSB_PATH or MSB_LIBKRUNFW_PATH overrides the desktop runtime. Remove the override before launching."
        );
        local.db().await?;
        Ok(Self {
            backend: Arc::new(local),
            home,
            settings,
        })
    }
}
