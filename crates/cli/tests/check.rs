//! Offline Sandboxfile validation at the CLI boundary.

use std::{
    path::Path,
    process::{Command, Output},
};

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

fn check(dir: &Path, contents: &str) -> Output {
    let file = dir.join("Sandboxfile");
    std::fs::write(&file, contents).unwrap();
    let mut command = Command::new(env!("CARGO_BIN_EXE_msb"));
    for (key, _) in std::env::vars_os() {
        if key.to_string_lossy().starts_with("MSB_") {
            command.env_remove(key);
        }
    }
    command
        .env("MSB_HOME", dir.join("runtime"))
        .env("MSB_CONFIG_PATH", dir.join("invalid-config.json"))
        .env("MSB_BACKEND", "invalid-backend")
        .env("MSB_CHECK_EMPTY_BIND_SOURCE", "")
        .env("NO_COLOR", "1")
        .args(["check", "sandboxfile"])
        .arg(file)
        .output()
        .unwrap()
}

fn parity_directory() -> tempfile::TempDir {
    // Allow CI and local runs to choose a short root for Unix runtime socket paths.
    #[cfg(unix)]
    let default_root = std::path::PathBuf::from("/tmp");
    #[cfg(not(unix))]
    let default_root = std::env::temp_dir();
    let root = std::env::var_os("MSB_CHECK_TEST_TMPDIR")
        .map(std::path::PathBuf::from)
        .unwrap_or(default_root);
    tempfile::Builder::new()
        .prefix("check-")
        .tempdir_in(root)
        .unwrap()
}

fn run_check_and_create(dir: &Path, contents: &str) -> (Output, Output) {
    let file = dir.join("Sandboxfile");
    std::fs::write(&file, contents).unwrap();
    let run = |create: bool| {
        let mut command = Command::new(env!("CARGO_BIN_EXE_msb"));
        for (key, _) in std::env::vars_os() {
            if key.to_string_lossy().starts_with("MSB_") {
                command.env_remove(key);
            }
        }
        command
            .current_dir(dir)
            .env("MSB_HOME", dir.join("h"))
            .env("MSB_CONFIG_PATH", dir.join("config.json"))
            .env("MSB_BACKEND", "local")
            // An explicit incomplete pair fails closed even with embed-binaries enabled.
            .env("MSB_PATH", dir.join("missing-msb"))
            .env("MSB_LIBKRUNFW_PATH", dir.join("missing-libkrunfw"))
            .env("MSB_CHECK_SYNTHETIC_VALUE", "synthetic")
            .env("NO_COLOR", "1");
        if create {
            command.args(["create", "--name", "config-check-parity", "--file"]);
        } else {
            command.args(["check", "sandboxfile"]);
        }
        command.arg(&file).output().unwrap()
    };
    let checked = run(false);
    assert!(!dir.join("h").exists(), "check created runtime state");
    let created = run(true);
    (checked, created)
}

fn parity(dir: &Path, contents: &str, valid: bool) {
    let (checked, created) = run_check_and_create(dir, contents);
    let check_error = String::from_utf8_lossy(&checked.stderr);
    let create_error = String::from_utf8_lossy(&created.stderr);
    assert_eq!(created.status.code(), Some(1), "{contents}: {create_error}");
    assert!(checked.stdout.is_empty(), "{contents}");
    if valid {
        assert!(checked.status.success(), "{contents}: {check_error}");
        assert!(checked.stderr.is_empty(), "{contents}: {check_error}");
        assert!(
            create_error.contains("runtime installation is incomplete"),
            "{contents}: {create_error}"
        );
    } else {
        assert_eq!(checked.status.code(), Some(1), "{contents}: {check_error}");
        assert_eq!(check_error, create_error, "{contents}");
        assert!(!create_error.contains("runtime installation is incomplete"));
    }
}

//--------------------------------------------------------------------------------------------------
// Tests
//--------------------------------------------------------------------------------------------------

#[test]
fn valid_file_passes_without_a_backend_or_runtime_home() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("invalid-config.json"), "not json").unwrap();
    let output = check(
        dir.path(),
        "image: alpine\nmemory: 512M\nmax_duration: 1h\n",
    );
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(output.stdout.is_empty());
    assert!(output.stderr.is_empty());
    assert!(!dir.path().join("runtime").exists());
}

#[test]
fn vsock_routes_validate_without_opening_host_sockets() {
    #[cfg(unix)]
    let socket = "/run/msb-check-vsock-missing.sock";
    #[cfg(windows)]
    let socket = r"\\.\pipe\msb-check-vsock-missing";

    parity(
        parity_directory().path(),
        &format!("image: alpine\nvsock: ['{socket}:5000']\n"),
        true,
    );

    for routes in [
        "':5000'".to_owned(),
        format!("'{socket}:5000/udp'"),
        format!("'{socket}:0'"),
        format!("'{socket}:4294967295'"),
        format!("'{socket}:5000', '{socket}:5000/stream'"),
    ] {
        parity(
            parity_directory().path(),
            &format!("image: alpine\nvsock: [{routes}]\n"),
            false,
        );
    }

    #[cfg(unix)]
    {
        parity(
            parity_directory().path(),
            &format!("image: alpine\nvsock: ['{socket}:123/dgram']\n"),
            false,
        );
        parity(
            parity_directory().path(),
            "image: alpine\nvsock: ['./relative.sock:5000']\n",
            true,
        );
    }

    #[cfg(windows)]
    for route in [
        "relative.sock:5000".to_owned(),
        format!("{socket}:5000/dgram"),
        r"C:\api:5000".to_owned(),
        r"\\server\pipe\api:5000".to_owned(),
    ] {
        parity(
            parity_directory().path(),
            &format!("image: alpine\nvsock: ['{route}']\n"),
            false,
        );
    }
}

#[test]
fn parser_failures_match_create_subprocess() {
    for contents in [
        "image: alpine\n---\nimage: ubuntu\n",
        "image: alpine\nimage: ubuntu\n",
        "image: &image alpine\n",
        "image: alpine\nmemory: nonsense\n",
        "image: alpine\nmax_duration: nonsense\n",
        "image: alpine\nidle_timeout: [1h]\n",
        "image: {oci: alpine, upper_size: nonsense}\n",
        "image: {bind: ./root, upper_size: 1G}\n",
    ] {
        let dir = parity_directory();
        parity(dir.path(), contents, false);
    }
}

#[test]
fn content_verdicts_match_create_before_runtime_preparation() {
    for (fields, valid) in [
        ("env: {SET: '${MSB_CHECK_SYNTHETIC_VALUE}'}", true),
        ("max_duration: 1h\nidle_timeout: 5m", true),
        ("max_duration: '0'\nidle_timeout: '0'", true),
        ("max_duration: 0\nidle_timeout: 0", false),
        ("max_duration: '-1s'", false),
        ("max_duration: 1h30m", false),
        ("idle_timeout: nonsense", false),
        ("workdir: ''", false),
        ("workdir: app", false),
        (r#"workdir: "/app\0""#, false),
        ("workdir: /app", true),
        ("cpus: 0", false),
        ("env: {'BAD=KEY': '${MSB_CHECK_SYNTHETIC_VALUE}'}", false),
        #[cfg(feature = "net")]
        ("network: {policy: public, allow: ['bad host!']}", false),
        #[cfg(feature = "net")]
        ("network: {ports: ['8000-8002:80-81']}", false),
        #[cfg(feature = "net")]
        ("network: {proxy: 'http://example.com:80'}", false),
        #[cfg(feature = "net")]
        ("secrets: {TOKEN: {allow: []}}", false),
        #[cfg(feature = "net")]
        (
            "secrets: {TOKEN: {value: synthetic, allow: [example.com], placeholder: ''}}",
            false,
        ),
        #[cfg(feature = "net")]
        (
            "secrets: {TOKEN: {value: synthetic, allow: [example.com], substitution: {headers: false, query: false, body: false}}}",
            false,
        ),
    ] {
        let dir = parity_directory();
        std::fs::create_dir(dir.path().join("root")).unwrap();
        parity(
            dir.path(),
            &format!("image: {{bind: ./root}}\n{fields}\n"),
            valid,
        );
    }
}

#[test]
fn duplicate_literal_disk_paths_match_create() {
    let dir = parity_directory();
    let dir = dir.path().canonicalize().unwrap();
    std::fs::create_dir(dir.join("root")).unwrap();
    let disk = dir.join("disk.raw");
    std::fs::write(&disk, []).unwrap();
    parity(
        &dir,
        &format!(
            "image: {{bind: ./root}}\nmounts: [{{disk: '{}', target: /d}}, {{disk: '{}', target: /e}}]\n",
            disk.display(),
            disk.display()
        ),
        false,
    );
}

#[cfg(feature = "net")]
#[test]
fn duplicate_published_ports_match_create() {
    for (port, valid) in [(8001, true), (8000, false)] {
        let dir = parity_directory();
        std::fs::create_dir(dir.path().join("root")).unwrap();
        let contents = format!(
            "image: {{bind: ./root}}\nports: ['8000:80']\nnetwork: {{ports: ['{port}:90']}}\n"
        );

        parity(dir.path(), &contents, valid);
    }
}

#[cfg(feature = "net")]
#[test]
fn duplicate_published_ports_match_create_before_image_resolution() {
    for (port, conflict) in [(8000, true), (8001, false)] {
        let dir = parity_directory();
        let contents = format!(
            "image: registry.invalid/dupports:missing\npull_policy: never\n\
             ports: ['8000:80']\nnetwork: {{ports: ['{port}:90']}}\n"
        );

        let (checked, created) = run_check_and_create(dir.path(), &contents);
        let check_error = String::from_utf8_lossy(&checked.stderr);
        let create_error = String::from_utf8_lossy(&created.stderr);

        assert_eq!(created.status.code(), Some(1), "{create_error}");
        if conflict {
            assert_eq!(checked.status.code(), Some(1), "{check_error}");
            assert!(
                check_error.contains("127.0.0.1:8000:80/tcp overlaps 127.0.0.1:8000:90/tcp"),
                "{check_error}"
            );
            assert_eq!(create_error, check_error);
        } else {
            assert!(checked.status.success(), "{check_error}");
            assert!(create_error.contains("image not cached"), "{create_error}");
        }
    }
}

#[cfg(feature = "net")]
#[test]
fn mapped_udp_overlap_matches_runtime_guest_families() {
    use std::net::{Ipv4Addr, UdpSocket};

    use microsandbox_network::config::IpFamilies;

    let mapped = Ipv4Addr::LOCALHOST.to_ipv6_mapped();
    let accepts_mapped = UdpSocket::bind((mapped, 0)).is_ok();
    let routes = IpFamilies::host_routes();
    // The runtime supplies both private addresses for these listeners if there
    // are no host routes. With a single host family it skips the other listener.
    let overlap = accepts_mapped && routes.ipv4 == routes.ipv6;
    let dir = parity_directory();
    let contents = format!(
        "image: registry.invalid/udp:missing\npull_policy: never\n\
         ports: ['127.0.0.1:8000:53/udp', '[{mapped}]:8000:54/udp']\n"
    );

    let (checked, created) = run_check_and_create(dir.path(), &contents);
    let check_error = String::from_utf8_lossy(&checked.stderr);
    let create_error = String::from_utf8_lossy(&created.stderr);

    assert_eq!(created.status.code(), Some(1), "{create_error}");
    if overlap {
        assert_eq!(checked.status.code(), Some(1), "{check_error}");
        assert!(check_error.contains("overlaps"), "{check_error}");
        assert_eq!(create_error, check_error);
    } else {
        assert!(checked.status.success(), "{check_error}");
        assert!(create_error.contains("image not cached"), "{create_error}");
    }
}

#[cfg(feature = "net")]
#[test]
fn earlier_config_errors_match_create_with_overlapping_ports() {
    for (fields, expected) in [
        ("image: 'bad image reference'", "invalid image reference"),
        (
            "image: registry.invalid/missing\ncpus: 0",
            "cpus must be greater than 0",
        ),
    ] {
        let dir = parity_directory();
        let contents = format!("{fields}\npull_policy: never\nports: ['8000:80', '8000:90']\n");
        let (checked, created) = run_check_and_create(dir.path(), &contents);
        let check_error = String::from_utf8_lossy(&checked.stderr);
        let create_error = String::from_utf8_lossy(&created.stderr);

        assert_eq!(checked.status.code(), Some(1), "{check_error}");
        assert_eq!(created.status.code(), Some(1), "{create_error}");
        assert!(check_error.contains(expected), "{check_error}");
        assert_eq!(create_error, check_error);
    }
}

#[cfg(feature = "net")]
#[test]
fn multi_tenant_create_skips_duplicate_published_ports() {
    for (image, next_error) in [
        (
            "image: {bind: ./root}",
            "runtime installation is incomplete",
        ),
        (
            "image: registry.invalid/dupports:missing\npull_policy: never",
            "image not cached",
        ),
    ] {
        let dir = parity_directory();
        std::fs::create_dir(dir.path().join("root")).unwrap();
        std::fs::write(
            dir.path().join("config.json"),
            r#"{"deployment_profile":"multi-tenant"}"#,
        )
        .unwrap();
        let contents = format!("{image}\nports: ['8000:80', '8000:90']\n");

        let (checked, created) = run_check_and_create(dir.path(), &contents);
        let check_error = String::from_utf8_lossy(&checked.stderr);
        let create_error = String::from_utf8_lossy(&created.stderr);

        assert_eq!(checked.status.code(), Some(1), "{check_error}");
        assert!(
            check_error.contains("127.0.0.1:8000:90/tcp overlaps 127.0.0.1:8000:80/tcp"),
            "{check_error}"
        );
        assert_eq!(created.status.code(), Some(1), "{create_error}");
        assert!(create_error.contains(next_error), "{create_error}");
    }
}

#[test]
fn missing_image_names_the_checked_file() {
    let dir = tempfile::tempdir().unwrap();
    let output = check(dir.path(), "memory: 512M\n");
    assert_eq!(output.status.code(), Some(1));
    let error = String::from_utf8_lossy(&output.stderr);
    assert!(
        error.contains("missing required sandbox field `image`"),
        "{error}"
    );
    assert!(!error.contains("image argument"), "{error}");
    assert!(!error.contains("--file"), "{error}");
}

#[test]
fn rejects_semantic_errors_beyond_yaml_materialization() {
    let dir = tempfile::tempdir().unwrap();
    for (fields, message) in [
        ("cpus: 0", "cpus must be greater than 0"),
        ("memory: 0M", "memory must be greater than 0"),
        ("hostname: ''", "hostname"),
        (
            "rlimits: [{resource: nofile, soft: 2, hard: 1}]",
            "must not exceed hard",
        ),
        (
            "mounts: [{tmpfs: {}, target: /same}, {tmpfs: {}, target: /same}]",
            "multiple volumes",
        ),
        ("env: {'BAD=KEY': value}", "environment variable"),
        ("labels: {'sandbox.reserved': value}", "reserved"),
        (r#"init: {cmd: /init, args: ["\0"]}"#, "NUL"),
        #[cfg(feature = "net")]
        ("secrets: {TOKEN: {}}", "allowed host"),
        #[cfg(feature = "net")]
        (
            "secrets: {TOKEN: {value: {env: TOKEN, store: team/key}, allow: [example.com]}}",
            "value must contain exactly one of `store`, `env`, `literal`, or `template`",
        ),
        #[cfg(feature = "net")]
        (
            "secrets: {TOKEN: {value: {env: '123BAD'}, allow: [example.com]}}",
            "invalid environment variable name",
        ),
        #[cfg(feature = "net")]
        (
            "secrets: {TOKEN: {value: {store: ''}, allow: [example.com]}}",
            "must not be empty",
        ),
        #[cfg(feature = "net")]
        (
            "secrets: {TOKEN: {value: {store: 'msb-managed/reserved'}, allow: [example.com]}}",
            "reserved `msb-managed/` prefix",
        ),
        #[cfg(feature = "net")]
        (
            "network: {proxy: {url: 'socks5://127.0.0.1:1080', username: user, password_store: 'msb-managed/proxy'}}",
            "reserved `msb-managed/` prefix",
        ),
    ] {
        let output = check(dir.path(), &format!("image: alpine\n{fields}\n"));
        assert_eq!(
            output.status.code(),
            Some(1),
            "{fields}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(
            String::from_utf8_lossy(&output.stderr).contains(message),
            "{fields}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    }
    let output = check(dir.path(), "image: 'bad image reference'\n");
    assert_eq!(output.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&output.stderr).contains("invalid image reference"));
}

#[test]
fn rejects_empty_sandboxfile_bind_sources() {
    let dir = parity_directory();
    let output = check(dir.path(), "image: alpine\nmounts: ['.:/x']\n");
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );

    for fields in [
        "mounts: [':/x']",
        "mounts: ['${MSB_CHECK_EMPTY_BIND_SOURCE}:/x']",
        "mounts: [{bind: '', target: /x}]",
    ] {
        let output = check(dir.path(), &format!("image: alpine\n{fields}\n"));
        let error = String::from_utf8_lossy(&output.stderr);
        assert_eq!(output.status.code(), Some(1), "{fields}: {error}");
        assert!(
            error.contains("volume source must not be empty"),
            "{fields}: {error}"
        );
    }
}

#[test]
fn external_paths_and_snapshot_metadata_are_not_required() {
    let dir = tempfile::tempdir().unwrap();
    for contents in [
        "image: {bind: ./missing-root}\nmounts: [{disk: ./missing.raw, target: /data}]\npatches: [{copy_file: {src: ./missing-file, dst: /etc/config}}]\n",
        "image: {snapshot: missing-group}\n",
        "image: {snapshot: ./missing.msb}\n",
        #[cfg(feature = "net")]
        "image: alpine\nsecrets: {TOKEN: {value: {store: 'team/api-key'}, allow: [example.com]}, DB_URL: {value: {env: HOST_DB_URL}, allow: [db.example.com]}, LEGACY_PASS: {value: {literal: 'p@ss${not-an-env}'}, allow: [legacy.example.com]}, COMPOSED: {value: {template: 'prefix-${PATH}'}, allow: [template.example.com]}}\nnetwork: {proxy: {url: 'socks5://127.0.0.1:1080', username: user, password_store: 'proxy/prod'}}\n",
    ] {
        let output = check(dir.path(), contents);
        assert!(
            output.status.success(),
            "{contents}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(!dir.path().join("runtime").exists());
    }
    let output = check(dir.path(), "image: {snapshot: 'group:checkpoint'}\n");
    assert_eq!(output.status.code(), Some(1));
    let output = check(dir.path(), "image: alpine\npatch_files: [missing.yaml]\n");
    assert_eq!(output.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&output.stderr).contains("failed to read rootfs patch file"));
}

#[cfg(feature = "net")]
#[test]
fn environment_interpolation_and_deferred_secret_sources_differ() {
    let dir = tempfile::tempdir().unwrap();
    // Synthetic variable names are intentionally absent; do not inspect real credentials.
    let missing = "MSB_CONFIG_CHECK_TEST_UNSET_0C88250C";
    assert!(std::env::var_os(missing).is_none());
    for contents in [
        format!("image: '${{{missing}}}'\n"),
        format!("image: alpine\nregistry: {{username: synthetic, password_env: {missing}}}\n"),
        format!(
            "image: alpine\nsecrets: {{TOKEN: {{value: 'prefix-${{{missing}}}', allow: [example.com]}}}}\n"
        ),
    ] {
        let output = check(dir.path(), &contents);
        assert_eq!(output.status.code(), Some(1));
        assert!(String::from_utf8_lossy(&output.stderr).contains("is not set"));
    }
    let output = check(
        dir.path(),
        &format!(
            "image: alpine\nsecrets: {{TOKEN: {{value: '${{{missing}}}', allow: [example.com]}}}}\n"
        ),
    );
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn bind_patch_destinations_use_the_create_path_checks() {
    let dir = tempfile::tempdir().unwrap();
    let output = check(
        dir.path(),
        "image: {bind: ./missing-root}\npatches: [{text: {path: /../outside, content: synthetic}}]\n",
    );
    assert_eq!(output.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&output.stderr).contains("patch path must not contain"));
}

#[test]
fn image_references_are_checked_without_contacting_the_registry() {
    let dir = tempfile::tempdir().unwrap();
    let registry = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    registry.set_nonblocking(true).unwrap();
    let image = format!(
        "image: {}/synthetic:latest\n",
        registry.local_addr().unwrap()
    );
    let output = check(dir.path(), &image);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(
        registry.accept().unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
}

#[test]
fn help_explains_the_external_checks_that_are_skipped() {
    let output = Command::new(env!("CARGO_BIN_EXE_msb"))
        .args(["check", "sandboxfile", "--help"])
        .output()
        .unwrap();
    assert!(output.status.success());
    let help = String::from_utf8_lossy(&output.stdout);
    assert!(
        help.contains("Skips external resource availability"),
        "{help}"
    );
    assert!(help.contains("Silent on success"), "{help}");
}

#[cfg(not(windows))]
#[test]
fn foreign_snapshot_paths_are_rejected_without_opening_them() {
    let dir = tempfile::tempdir().unwrap();
    for source in [r"C:\backup\snapshot.msb", r"\\server\snapshot.msb"] {
        let output = check(dir.path(), &format!("image: {{snapshot: '{source}'}}\n"));
        assert_eq!(output.status.code(), Some(1));
        assert!(String::from_utf8_lossy(&output.stderr).contains("requires a Windows host"));
    }
}

#[test]
fn snapshot_group_names_use_the_create_path_checks() {
    let dir = tempfile::tempdir().unwrap();
    for name in ["bad group", "CON", "sha256"] {
        let output = check(dir.path(), &format!("image: {{snapshot: '{name}'}}\n"));
        assert_eq!(output.status.code(), Some(1));
        assert!(String::from_utf8_lossy(&output.stderr).contains("invalid group"));
    }
}

#[test]
fn bind_patch_root_paths_are_checked_without_opening_them() {
    let dir = tempfile::tempdir().unwrap();
    let output = check(
        dir.path(),
        "image: {bind: ./root/../other}\npatches: [{text: {path: /file, content: synthetic}}]\n",
    );
    assert_eq!(output.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&output.stderr).contains("contains '..'"));
    let output = check(dir.path(), "image: {bind: ./root/../other}\n");
    assert!(output.status.success());
}

#[test]
fn oci_patch_paths_use_image_rules_without_loading_the_image() {
    let dir = tempfile::tempdir().unwrap();
    for path in ["/../outside", "/"] {
        let output = check(
            dir.path(),
            &format!(
                "image: alpine\npatches: [{{text: {{path: '{path}', content: synthetic}}}}]\n"
            ),
        );
        assert_eq!(output.status.code(), Some(1));
        assert!(String::from_utf8_lossy(&output.stderr).contains("patch path"));
    }
    let output = check(
        dir.path(),
        "image: alpine\npatches: [{text: {path: /a//b, content: synthetic}}]\n",
    );
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn snapshot_patch_paths_are_checked_without_loading_the_snapshot() {
    let dir = tempfile::tempdir().unwrap();
    // Synthetic selectors need no stored snapshot; create resolves it before editing paths.
    for selector in ["missing-group", "./missing.msb"] {
        for path in ["/", "/../outside", "/a/../b", "//", "/./"] {
            let output = check(
                dir.path(),
                &format!(
                    "image: {{snapshot: '{selector}'}}\npatches: [{{mkdir: {{path: '{path}'}}}}]\n"
                ),
            );
            assert_eq!(output.status.code(), Some(1), "{selector}: {path}");
            assert!(
                String::from_utf8_lossy(&output.stderr)
                    .contains("expected an absolute non-root guest path")
            );
        }
        for path in ["/valid", "/a//b", "/a/./b/"] {
            let output = check(
                dir.path(),
                &format!(
                    "image: {{snapshot: '{selector}'}}\npatches: [{{mkdir: {{path: '{path}'}}}}]\n"
                ),
            );
            assert!(output.status.success(), "{selector}: {path}: {:?}", output);
            assert!(output.stdout.is_empty());
            assert!(output.stderr.is_empty());
        }
    }
    assert!(!dir.path().join("runtime").exists());
}

#[test]
fn upper_size_content_checks_do_not_pull() {
    let dir = tempfile::tempdir().unwrap();
    for (size, valid) in [
        ("0M", false),
        ("1G", true),
        ("999999999999999999999G", false),
    ] {
        let output = check(
            dir.path(),
            &format!("image: {{oci: alpine, upper_size: '{size}'}}\n"),
        );
        assert_eq!(
            output.status.success(),
            valid,
            "{size}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    }
}

#[test]
fn disk_filesystem_types_are_checked_without_opening_the_disks() {
    let dir = tempfile::tempdir().unwrap();
    for (contents, field) in [
        (
            "image: {disk: ./root.raw, fstype: \"ext4\\0\"}\n",
            "disk root fstype",
        ),
        (
            "image: alpine\nmounts: [{disk: ./data.raw, target: /data, fstype: \"ext4\\0\"}]\n",
            "disk mount fstype",
        ),
    ] {
        let output = check(dir.path(), contents);
        assert_eq!(output.status.code(), Some(1), "{field}: {output:?}");
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            stderr.contains(field) && stderr.contains("must not contain NUL"),
            "{stderr}"
        );
    }

    let output = check(
        dir.path(),
        "image: {disk: ./root.raw, fstype: ext4}\nmounts: [{disk: ./data.raw, target: /data, fstype: ext4}]\n",
    );
    assert!(output.status.success(), "{output:?}");
    assert!(output.stdout.is_empty());
    assert!(output.stderr.is_empty());
}

#[test]
fn duplicate_missing_disk_paths_are_rejected_without_inspection() {
    let dir = tempfile::tempdir().unwrap();
    let output = check(
        dir.path(),
        "image: {bind: ./missing-root}\nmounts: [{disk: ./missing.raw, target: /d}, {disk: ./missing.raw, target: /e}]\n",
    );
    assert_eq!(output.status.code(), Some(1));
    assert!(
        String::from_utf8_lossy(&output.stderr)
            .contains("disk-image volumes cannot share the same host path")
    );
    assert!(!dir.path().join("runtime").exists());
}

#[test]
fn bootstrap_user_is_checked_offline() {
    let dir = tempfile::tempdir().unwrap();
    for user in ["''", r#""bad\0user""#] {
        let output = check(dir.path(), &format!("image: alpine\nuser: {user}\n"));
        assert_eq!(output.status.code(), Some(1), "{user}: {output:?}");
        assert!(String::from_utf8_lossy(&output.stderr).contains("must be non-empty"));
    }
    let output = check(dir.path(), "image: alpine\nuser: '1000:1000'\n");
    assert!(output.status.success(), "{output:?}");
}

#[test]
fn duplicate_resource_limits_are_checked_offline() {
    let dir = tempfile::tempdir().unwrap();
    let output = check(
        dir.path(),
        "image: alpine\nrlimits: [{resource: nofile, soft: 1, hard: 2}, {resource: nofile, soft: 3, hard: 4}]\n",
    );
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    assert!(String::from_utf8_lossy(&output.stderr).contains("duplicate resource: nofile"));
    let output = check(
        dir.path(),
        "image: alpine\nrlimits: [{resource: nofile, soft: 1, hard: 2}, {resource: nproc, soft: 3, hard: 4}]\n",
    );
    assert!(output.status.success(), "{output:?}");
}

#[test]
fn snapshot_symlink_targets_are_checked_offline() {
    let dir = tempfile::tempdir().unwrap();
    for target in ["''", r#""bad\0target""#] {
        let output = check(
            dir.path(),
            &format!(
                "image: {{snapshot: missing}}\npatches: [{{symlink: {{link: /link, target: {target}}}}}]\n"
            ),
        );
        assert_eq!(output.status.code(), Some(1), "{target}: {output:?}");
        assert!(String::from_utf8_lossy(&output.stderr).contains("symlink target"));
    }
    for target in ["../relative", "/absolute", "missing"] {
        let output = check(
            dir.path(),
            &format!(
                "image: {{snapshot: missing}}\npatches: [{{symlink: {{link: /link, target: '{target}'}}}}]\n"
            ),
        );
        assert!(output.status.success(), "{output:?}");
    }
}

#[test]
fn check_requires_one_sandboxfile_path_without_destination_flags() {
    for (args, message) in [
        (&["check", "sandboxfile"][..], "<PATH>"),
        (
            &["check", "sandboxfile", "Sandboxfile", "other.yaml"][..],
            "unexpected argument",
        ),
        (
            &["check", "sandboxfile", "Sandboxfile", "--local"][..],
            "apply only to",
        ),
        (
            &["check", "sandboxfile", "Sandboxfile", "--remote"][..],
            "apply only to",
        ),
    ] {
        let output = Command::new(env!("CARGO_BIN_EXE_msb"))
            .args(args)
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(2), "{args:?}: {output:?}");
        assert!(
            String::from_utf8_lossy(&output.stderr).contains(message),
            "{args:?}: {output:?}"
        );
    }
}

#[test]
fn check_help_lists_sandboxfile() {
    let output = Command::new(env!("CARGO_BIN_EXE_msb"))
        .args(["check", "--help"])
        .output()
        .unwrap();

    assert!(output.status.success(), "{output:?}");
    assert!(String::from_utf8_lossy(&output.stdout).contains("sandboxfile"));
}

#[test]
fn nested_config_validation_matches_create() {
    for (contents, valid) in [
        (
            "image: alpine\nresources: {cpus: 2, max_cpus: 4, memory: 1G, max_memory: 2G}\nruntime: {cmd: [true]}\n",
            false,
        ),
        (
            "image: alpine\nresources: {cpus: 2, max_cpus: 4, memory: 1G, max_memory: 2G}\nruntime: {cmd: ['true']}\n",
            true,
        ),
        (
            "image: alpine\ncpus: 2\nmax_cpus: 4\nmemory: 1G\nmax_memory: 2G\n",
            true,
        ),
        ("image: alpine\nresources: {cpus: 2, max_cpus: 1}\n", false),
        (
            "image: alpine\nresources: {memory: 2G, max_memory: 1G}\n",
            false,
        ),
        ("image: alpine\ncpus: 2\nresources: {cpus: 2}\n", false),
        ("image: alpine\nruntime: {max_cpus: 2}\n", false),
    ] {
        parity(parity_directory().path(), contents, valid);
    }
}

#[test]
fn snapshot_check_defers_comparison_with_inherited_starting_resources() {
    for (resources, expected_error) in [
        ("max_cpus: 2, max_memory: 384M", None),
        ("max_cpus: 0", Some("max_cpus must be greater than 0")),
        ("max_memory: 0M", Some("max_memory must be greater than 0")),
        (
            "cpus: 2, max_cpus: 1",
            Some("max_cpus 1 must be greater than or equal to cpus 2"),
        ),
        (
            "memory: 512M, max_memory: 384M",
            Some("max_memory 384 MiB must be greater than or equal to memory 512 MiB"),
        ),
    ] {
        let dir = tempfile::tempdir().unwrap();
        let contents = format!("image: {{ snapshot: saved }}\nresources: {{ {resources} }}\n");
        let output = check(dir.path(), &contents);
        let stderr = String::from_utf8_lossy(&output.stderr);

        if let Some(error) = expected_error {
            assert_eq!(output.status.code(), Some(1), "{contents}: {stderr}");
            assert!(stderr.contains(error), "{contents}: {stderr}");
        } else {
            assert!(output.status.success(), "{contents}: {stderr}");
            assert!(stderr.is_empty(), "{contents}: {stderr}");
        }
        assert!(!dir.path().join("runtime").exists());
    }
}
