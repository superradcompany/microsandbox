//! Unit tests for guest backend detection and command-line configuration parsing.

#[cfg(feature = "wasm")]
use std::path::Path;

use microsandbox_protocol::AgentBackend;

use super::{HostShareFs, from_cmdline};
#[cfg(feature = "wasm")]
use super::{RuntimeFsMode, UnkernelConfig};

#[test]
fn from_cmdline_defaults_to_libkrun() {
    let backend = from_cmdline("console=hvc0 quiet").unwrap();
    assert_eq!(backend.kind(), AgentBackend::Vm);
    assert_eq!(backend.name(), "vm");
    assert_eq!(backend.host_share_fs(), HostShareFs::VirtioFs);
    assert!(backend.supports_ipv6());
    assert!(backend.require_mac_config());
}

#[cfg(feature = "wasm")]
#[test]
fn from_cmdline_selects_unkernel_with_defaults() {
    let backend = from_cmdline("console=hvc0 microsandbox.backend=unkernel").unwrap();
    assert_eq!(backend.kind(), AgentBackend::Wasm);
    assert_eq!(backend.name(), "wasm");
    assert_eq!(backend.host_share_fs(), HostShareFs::P9);
    assert_eq!(
        backend.supports_ipv6(),
        Path::new("/proc/net/if_inet6").exists()
    );
    assert!(!backend.require_mac_config());
}

#[cfg(not(feature = "wasm"))]
#[test]
fn from_cmdline_rejects_wasm_when_feature_disabled() {
    let err = from_cmdline("console=hvc0 microsandbox.backend=wasm")
        .err()
        .unwrap();
    assert!(err.to_string().contains("not enabled"));
}

#[test]
fn from_cmdline_rejects_unknown_backend() {
    let err = from_cmdline("microsandbox.backend=qemu").err().unwrap();
    assert!(err.to_string().contains("unsupported guest backend 'qemu'"));
}

#[cfg(feature = "wasm")]
#[test]
fn parse_unkernel_config_reads_overrides() {
    let cfg = UnkernelConfig::from_cmdline(
        "microsandbox.backend=unkernel \
         microsandbox.vsock_control_port=6000 \
         microsandbox.vsock_bulk_port=6001 \
         microsandbox.vsock_9p_port=1564 \
         microsandbox.p9_resume=1 \
         microsandbox.runtime_fs=tmpfs \
         microsandbox.aslr=0",
    )
    .unwrap();

    assert_eq!(cfg.control_port, 6000);
    assert_eq!(cfg.bulk_port, 6001);
    assert_eq!(cfg.p9_port, 1564);
    assert!(cfg.preserve_p9);
    assert_eq!(cfg.runtime_fs, RuntimeFsMode::Tmpfs);
    assert_eq!(cfg.aslr, Some(false));
}

#[cfg(feature = "wasm")]
#[test]
fn parse_unkernel_config_rejects_zero_port_and_bad_runtime_fs() {
    assert!(UnkernelConfig::from_cmdline("microsandbox.vsock_control_port=0").is_err());
    assert!(UnkernelConfig::from_cmdline("microsandbox.runtime_fs=virtiofs").is_err());
    assert!(UnkernelConfig::from_cmdline("microsandbox.aslr=maybe").is_err());
}
