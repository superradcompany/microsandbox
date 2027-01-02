//! Context-scoped user host secrets against a temp home.

#![cfg(feature = "local")]

use std::{env, fs};

use microsandbox::{LocalContext, SecretStoreMode, SecretStoreSource};

//--------------------------------------------------------------------------------------------------
// Tests
//--------------------------------------------------------------------------------------------------

#[test]
fn local_context_user_secret_round_trips_against_temp_home() {
    let dir = tempfile::tempdir().unwrap();
    let home = dir.path().join("home");
    fs::create_dir_all(&home).unwrap();
    let previous = [
        ("MSB_SECRET_STORE", env::var_os("MSB_SECRET_STORE")),
        ("MSB_HOME", env::var_os("MSB_HOME")),
    ];
    // SAFETY: this test binary contains one test and no concurrent reader.
    unsafe {
        env::set_var("MSB_SECRET_STORE", "file");
        env::set_var("MSB_HOME", &home);
    }
    let _restore = scopeguard::guard(previous, |previous| {
        // SAFETY: single-test binary; no other thread reads the environment.
        unsafe {
            for (name, value) in previous {
                match value {
                    Some(value) => env::set_var(name, value),
                    None => env::remove_var(name),
                }
            }
        }
    });

    let local = LocalContext::builder()
        .home(&home)
        .config_path(dir.path().join("config.json"))
        .build()
        .unwrap();

    let before = local.host_secret_store_status().unwrap();
    assert_eq!(before.mode, SecretStoreMode::File);
    assert_eq!(before.source, SecretStoreSource::Env);
    assert_eq!(
        before.file_dir.as_deref(),
        Some(home.join("secrets").as_path())
    );

    local.set_secret("team/api-key", "value-a").unwrap();
    assert_eq!(local.host_secret_store_status().unwrap(), before);
    local.remove_secret("team/api-key").unwrap();
    local.remove_secret("team/api-key").unwrap();
}
