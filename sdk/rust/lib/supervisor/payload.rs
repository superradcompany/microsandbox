//! Explicit mappings between SDK operation inputs and supervisor-owned wire contracts.

use std::collections::BTreeSet;

use microsandbox_protocol::supervisor::{
    InitialWorkload, InputSlotId, OriginalCommand, RestoreConstruction, RestoreResourceChoices,
    RestoreSource, SandboxConstruction, SnapshotCaptureOptions, VersionedDocument,
};
use microsandbox_types::{OutboundProxy, SecretSource, SnapshotSpec};

use crate::sandbox::config::{LaunchIntent, SnapshotRestoreMode};
use crate::snapshot::SnapshotReference;
use crate::{MicrosandboxError, MicrosandboxResult, SandboxConfig, SandboxConfigPatch};

//--------------------------------------------------------------------------------------------------
// Constants
//--------------------------------------------------------------------------------------------------

/// Generation 1: base portable sandbox construction document (`v0.9.0-rc.1`/`v0.9.0-rc.2`).
pub(crate) const SANDBOX_SPEC_GENERATION_BASE: u32 = 1;
/// Generation 2: `linux-jail-v1` sandbox construction requesting TLS (rejected by `v0.9.0-rc.2`
/// executors on both admission and crash recovery before replacement can stop an existing target).
pub(crate) const SANDBOX_SPEC_GENERATION_JAILED_MANAGED_TLS_CA: u32 = 2;

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

/// Encode operation inputs without serializing the persistence-oriented SDK configuration.
/// Leases, prepared checkpoints, credentials, and captured runtime metadata stay process-local.
#[doc(hidden)]
pub fn supervisor_construction_document(
    config: &SandboxConfig,
    source: Option<SnapshotReference>,
    jailed: bool,
) -> MicrosandboxResult<VersionedDocument> {
    let restore = source
        .map(|mut reference| {
            crate::context::local::host_paths::resolve_snapshot_reference(&mut reference)?;
            let source = match reference {
                SnapshotReference::Path(value) => RestoreSource::Path { value },
                SnapshotReference::Id(value) => RestoreSource::Id { value },
                SnapshotReference::Auto(value) if std::path::Path::new(&value).is_absolute() => {
                    RestoreSource::Path { value }
                }
                SnapshotReference::Auto(value) => RestoreSource::Selector { value },
            };
            Ok::<_, MicrosandboxError>(RestoreConstruction {
                source,
                disk_only: config.snapshot_restore_mode == SnapshotRestoreMode::DiskOnly,
                cow_memory: config.forked,
                base: config.snapshot_base.clone(),
            })
        })
        .transpose()?;
    let payload = SandboxConstruction {
        spec: config.spec.clone(),
        caller: config
            .caller_config_overrides
            .as_ref()
            .map(|patch| patch.spec.clone()),
        resources: RestoreResourceChoices {
            allow_missing: config.restore_resources.allow_missing,
            inherit: config.restore_resources.inherit,
            captured: config.restore_resources.captured.iter().cloned().collect(),
            mapped: config.restore_resources.mapped.iter().cloned().collect(),
        },
        external_mount_policy: config.external_mount_policy,
        restore,
        workload: match &config.launch_intent {
            LaunchIntent::None => InitialWorkload::None,
            LaunchIntent::Foreground { command } => InitialWorkload::Foreground {
                command: command.clone(),
            },
            LaunchIntent::Background => InitialWorkload::Background,
        },
        original_command: match &config.launch_cmd_before_override {
            None => OriginalCommand::Unchanged,
            Some(command) => OriginalCommand::Restore {
                command: command.clone(),
            },
        },
        init_owns_workload: config.init_owns_workload,
        init_workload_arg_count: u32::try_from(config.init_workload_arg_count).map_err(|_| {
            MicrosandboxError::InvalidConfig("too many init workload arguments".into())
        })?,
    };
    let mut document = super::document(&payload)?;
    if jailed
        && (super::config_requests_tls(config)
            || (payload.restore.is_some() && super::restore_may_enable_tls(config)))
    {
        document.schema_generation = SANDBOX_SPEC_GENERATION_JAILED_MANAGED_TLS_CA;
    }
    Ok(document)
}

/// Restore the typed operation inputs, never a caller's precomputed runtime capabilities.
#[doc(hidden)]
pub fn supervisor_construction_config(
    document: &VersionedDocument,
    restoring: bool,
) -> MicrosandboxResult<SandboxConfig> {
    let supported = document.schema_generation == SANDBOX_SPEC_GENERATION_BASE
        || (cfg!(feature = "net")
            && document.schema_generation == SANDBOX_SPEC_GENERATION_JAILED_MANAGED_TLS_CA);
    if !supported {
        return Err(MicrosandboxError::InvalidConfig(
            "unsupported supervisor construction schema".into(),
        ));
    }
    let payload: SandboxConstruction = microsandbox_protocol::wire::decode_record(&document.cbor)
        .map_err(|_| {
        MicrosandboxError::InvalidConfig("invalid supervisor construction input".into())
    })?;
    if payload.restore.is_some() != restoring {
        return Err(MicrosandboxError::InvalidConfig(
            "restore requires an explicit source and cannot become a fresh boot".into(),
        ));
    }
    let SandboxConstruction {
        spec,
        caller,
        resources,
        external_mount_policy,
        restore,
        workload,
        original_command,
        init_owns_workload,
        init_workload_arg_count,
    } = payload;
    let mut config = SandboxConfig::from(spec);
    config.caller_config_overrides = caller.map(|spec| {
        Box::new(SandboxConfigPatch {
            spec,
            external_mount_policy: Some(external_mount_policy),
            ..Default::default()
        })
    });
    config.external_mount_policy = external_mount_policy;
    config.restore_resources.allow_missing = resources.allow_missing;
    config.restore_resources.inherit = resources.inherit;
    config.restore_resources.captured = resources.captured.into_iter().collect();
    config.restore_resources.mapped = resources.mapped.into_iter().collect();
    config.launch_intent = match workload {
        InitialWorkload::None => LaunchIntent::None,
        InitialWorkload::Foreground { command } => LaunchIntent::Foreground { command },
        InitialWorkload::Background => LaunchIntent::Background,
    };
    config.launch_cmd_before_override = match original_command {
        OriginalCommand::Unchanged => None,
        OriginalCommand::Restore { command } => Some(command),
    };
    config.init_owns_workload = init_owns_workload;
    config.init_workload_arg_count = init_workload_arg_count as usize;
    if let Some(restore) = restore {
        config.snapshot_reference = Some(match restore.source {
            RestoreSource::Selector { value } => {
                if value.is_empty()
                    || value.contains('\0')
                    || crate::context::local::snapshot::looks_like_path(&value)
                {
                    return Err(MicrosandboxError::InvalidConfig(
                        "supervised snapshot selector must not be a host path".into(),
                    ));
                }
                // This was classified in the caller's cwd. Never probe the supervisor's cwd
                // for a same-named archive and reinterpret a store selector as a host file.
                config.local_restore_paths_resolved = true;
                SnapshotReference::Auto(value)
            }
            RestoreSource::Id { value } => SnapshotReference::Id(value),
            RestoreSource::Path { value } => {
                if !std::path::Path::new(&value).is_absolute() || value.contains('\0') {
                    return Err(MicrosandboxError::InvalidConfig(
                        "supervised restore source must be an absolute host path".into(),
                    ));
                }
                SnapshotReference::Path(value)
            }
        });
        config.snapshot_restore_mode = if restore.disk_only {
            SnapshotRestoreMode::DiskOnly
        } else {
            SnapshotRestoreMode::Full
        };
        config.forked = restore.cow_memory;
        config.snapshot_base = restore.base;
    }
    Ok(config)
}

/// Capture the caller's path base before a deferred request crosses into the supervisor process.
pub(super) fn snapshot_capture_options(
    config: SnapshotSpec,
) -> MicrosandboxResult<SnapshotCaptureOptions> {
    let SnapshotSpec {
        guest_flush,
        name,
        group,
        dest_dir,
        source_sandbox: _,
        labels,
        force,
        record_integrity,
        full,
    } = config;
    let dest_dir = dest_dir
        .map(|path| {
            let absolute = std::path::absolute(path)?;
            absolute.into_os_string().into_string().map_err(|_| {
                MicrosandboxError::InvalidConfig(
                    "supervised snapshot destination must be valid UTF-8".into(),
                )
            })
        })
        .transpose()?;
    let options = SnapshotCaptureOptions {
        guest_flush,
        name,
        group,
        dest_dir,
        labels,
        force,
        record_integrity,
        full,
    };
    if !options.validate() {
        return Err(MicrosandboxError::InvalidConfig(
            "supervised snapshot destination must be an absolute host path without NUL bytes"
                .into(),
        ));
    }
    Ok(options)
}

/// Restore SDK inputs using the target resolved and fenced by durable admission.
///
/// Exhaustive destructuring makes new wire fields a compile-time mapping obligation, rather
/// than silently discarding them through a generic serialization bridge.
#[doc(hidden)]
pub fn snapshot_capture_config(
    options: SnapshotCaptureOptions,
    source_sandbox: String,
) -> MicrosandboxResult<SnapshotSpec> {
    if !options.validate() {
        return Err(MicrosandboxError::InvalidConfig(
            "supervised snapshot destination must be an absolute host path without NUL bytes"
                .into(),
        ));
    }
    let SnapshotCaptureOptions {
        guest_flush,
        name,
        group,
        dest_dir,
        labels,
        force,
        record_integrity,
        full,
    } = options;
    let dest_dir = dest_dir.map(std::path::PathBuf::from);
    Ok(SnapshotSpec {
        guest_flush,
        name,
        group,
        dest_dir,
        source_sandbox,
        labels,
        force,
        record_integrity,
        full,
    })
}

/// Collect every host environment variable referenced by secret sources or proxy credentials
/// in deterministic sorted order so client, store admission, and executor agree on slot IDs.
#[doc(hidden)]
pub fn collect_supervised_env_secret_vars(config: &SandboxConfig) -> Vec<String> {
    fn record_source(vars: &mut BTreeSet<String>, source: &SecretSource) {
        if let SecretSource::Env { var } = source
            && !var.is_empty()
        {
            vars.insert(var.clone());
        }
    }
    fn record_proxy(vars: &mut BTreeSet<String>, proxy: &OutboundProxy) {
        match proxy {
            OutboundProxy::HttpConnect {
                credentials: Some(credentials),
                ..
            } => record_source(vars, &credentials.password),
            OutboundProxy::Socks5 {
                credentials: Some(credentials),
                ..
            } => record_source(vars, &credentials.password),
            _ => {}
        }
    }

    let mut vars = BTreeSet::new();
    if let Some(secrets) = &config.spec.network.secrets {
        for entry in &secrets.secrets {
            if let Some(source) = &entry.source {
                record_source(&mut vars, source);
            }
        }
    }
    if let Some(proxy) = &config.spec.network.outbound_proxy {
        record_proxy(&mut vars, proxy);
    }
    if let Some(caller) = &config.caller_config_overrides {
        if let Some(secrets) = &caller.spec.network.secrets
            && let Some(entries) = secrets.get_secrets()
        {
            for entry in entries {
                if let Some(source) = &entry.source {
                    record_source(&mut vars, source);
                }
            }
        }
        if let Some(Some(proxy)) = &caller.spec.network.outbound_proxy {
            record_proxy(&mut vars, proxy);
        }
    }

    vars.into_iter().collect()
}

/// Map a zero-based index in [`collect_supervised_env_secret_vars`] to its transient slot ID.
///
/// Slot `1` remains reserved for optional `RegistryAuth` so combined requirements stay strictly
/// ordered and non-overlapping.
#[doc(hidden)]
pub fn env_secret_slot_id(index: usize) -> MicrosandboxResult<InputSlotId> {
    let slot = index
        .checked_add(2)
        .and_then(|value| u32::try_from(value).ok())
        .ok_or_else(|| MicrosandboxError::InvalidConfig("too many secret entries".into()))?;
    Ok(InputSlotId(slot))
}

//--------------------------------------------------------------------------------------------------
// Tests
//--------------------------------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn construction_retains_workload_authorization_and_binary_ip_addresses() {
        let mut config = SandboxConfig::default();
        config.spec.name = "typed-child".into();
        config.spec.network.interface = Some(microsandbox_types::InterfaceOverrides {
            ipv4_address: Some("172.16.0.6".parse().unwrap()),
            ipv6_address: Some("fd42:6d73:62:1::2".parse().unwrap()),
            ..Default::default()
        });
        config.restore_resources.inherit = true;
        config.restore_resources.mapped.insert("/data".into());
        config.launch_intent = LaunchIntent::Background;
        config.launch_cmd_before_override = Some(None);
        config.init_owns_workload = true;
        config.init_workload_arg_count = 3;
        let wire = supervisor_construction_document(&config, None, false).unwrap();
        let decoded = supervisor_construction_config(&wire, false).unwrap();
        assert_eq!(
            decoded.spec.network.interface,
            config.spec.network.interface
        );
        assert!(decoded.restore_resources.inherit);
        assert!(decoded.restore_resources.mapped.contains("/data"));
        assert_eq!(decoded.launch_intent, LaunchIntent::Background);
        assert_eq!(decoded.launch_cmd_before_override, Some(None));
        assert!(decoded.init_owns_workload);
        assert_eq!(decoded.init_workload_arg_count, 3);
    }

    #[test]
    fn restore_keeps_source_and_mode_but_never_transports_prepared_files() {
        let config = SandboxConfig {
            snapshot_restore_mode: SnapshotRestoreMode::DiskOnly,
            snapshot_upper_source: Some("/caller/prepared/disk".into()),
            snapshot_base: Some("base:one".into()),
            ..Default::default()
        };
        let wire = supervisor_construction_document(
            &config,
            Some(SnapshotReference::Id("snap:one".into())),
            false,
        )
        .unwrap();
        let decoded = supervisor_construction_config(&wire, true).unwrap();
        assert_eq!(
            decoded.snapshot_reference,
            Some(SnapshotReference::Id("snap:one".into()))
        );
        assert_eq!(decoded.snapshot_restore_mode, SnapshotRestoreMode::DiskOnly);
        assert_eq!(decoded.snapshot_base.as_deref(), Some("base:one"));
        assert!(decoded.snapshot_upper_source.is_none());
        assert!(decoded.snapshot_lease.is_none());
        assert!(supervisor_construction_config(&wire, false).is_err());
        let fresh = supervisor_construction_document(&config, None, false).unwrap();
        assert!(supervisor_construction_config(&fresh, true).is_err());
    }

    #[test]
    fn unsupported_construction_schema_is_not_interpreted_as_defaults() {
        let mut wire =
            supervisor_construction_document(&SandboxConfig::default(), None, false).unwrap();
        wire.schema_generation = 99;
        assert!(supervisor_construction_config(&wire, false).is_err());
    }

    #[cfg(feature = "net")]
    #[test]
    fn jailed_tls_create_and_restore_use_generation_two_while_unjailed_stays_base() {
        let mut config = SandboxConfig {
            snapshot_restore_mode: SnapshotRestoreMode::DiskOnly,
            ..Default::default()
        };
        config.spec.network.enabled = true;
        config.spec.network.tls = Some(microsandbox_types::TlsConfig {
            enabled: true,
            ..Default::default()
        });

        let jailed_create = supervisor_construction_document(&config, None, true).unwrap();
        assert_eq!(
            jailed_create.schema_generation,
            SANDBOX_SPEC_GENERATION_JAILED_MANAGED_TLS_CA
        );
        assert!(supervisor_construction_config(&jailed_create, false).is_ok());
        assert!(supervisor_construction_config(&jailed_create, true).is_err());

        let jailed_restore = supervisor_construction_document(
            &config,
            Some(SnapshotReference::Id("snap:tls-cold".into())),
            true,
        )
        .unwrap();
        assert_eq!(
            jailed_restore.schema_generation,
            SANDBOX_SPEC_GENERATION_JAILED_MANAGED_TLS_CA
        );
        let decoded = supervisor_construction_config(&jailed_restore, true).unwrap();
        assert_eq!(decoded.snapshot_restore_mode, SnapshotRestoreMode::DiskOnly);
        assert!(supervisor_construction_config(&jailed_restore, false).is_err());

        // Plain `--supervised` (`none`) create and restore stay on generation 1 so existing
        // workflows remain compatible with running `v0.9.0-rc.2` supervisors.
        let unjailed_restore = supervisor_construction_document(
            &config,
            Some(SnapshotReference::Id("snap:tls-unjailed".into())),
            false,
        )
        .unwrap();
        assert_eq!(
            unjailed_restore.schema_generation,
            SANDBOX_SPEC_GENERATION_BASE
        );

        let unjailed_create = supervisor_construction_document(&config, None, false).unwrap();
        assert_eq!(
            unjailed_create.schema_generation,
            SANDBOX_SPEC_GENERATION_BASE
        );

        // Non-TLS jailed launches also remain on generation 1.
        let non_tls_jailed =
            supervisor_construction_document(&SandboxConfig::default(), None, true).unwrap();
        assert_eq!(
            non_tls_jailed.schema_generation,
            SANDBOX_SPEC_GENERATION_BASE
        );
    }

    #[test]
    fn named_restore_selector_is_not_reinterpreted_as_an_immutable_id() {
        let config = SandboxConfig::default();
        let wire = supervisor_construction_document(
            &config,
            Some(SnapshotReference::Auto("parity:disk".into())),
            false,
        )
        .unwrap();
        let decoded = supervisor_construction_config(&wire, true).unwrap();
        assert_eq!(
            decoded.snapshot_reference,
            Some(SnapshotReference::Auto("parity:disk".into()))
        );
        assert!(decoded.local_restore_paths_resolved);
    }

    fn config() -> SnapshotSpec {
        SnapshotSpec {
            guest_flush: microsandbox_types::GuestFlush::Required,
            name: "capture".into(),
            group: Some("nightly".into()),
            dest_dir: None,
            source_sandbox: "caller-alias".into(),
            labels: vec![("purpose".into(), "test".into())],
            force: true,
            record_integrity: true,
            full: true,
        }
    }

    #[test]
    fn snapshot_mapping_preserves_all_options_and_uses_the_admitted_source() {
        let original = config();
        let wire = snapshot_capture_options(original.clone()).unwrap();
        let restored = snapshot_capture_config(wire, "admitted-source".into()).unwrap();
        let mut expected = original;
        expected.source_sandbox = "admitted-source".into();
        assert_eq!(
            serde_json::to_value(restored).unwrap(),
            serde_json::to_value(expected).unwrap()
        );
    }

    #[test]
    fn snapshot_mapping_anchors_relative_destinations_without_canonicalizing() {
        let mut original = config();
        original.dest_dir = Some("uncreated-capture-store".into());
        let wire = snapshot_capture_options(original).unwrap();
        assert_eq!(
            wire.dest_dir.unwrap(),
            std::path::absolute("uncreated-capture-store")
                .unwrap()
                .to_str()
                .unwrap()
        );
    }

    #[test]
    fn execution_rejects_relative_destination_instead_of_using_supervisor_cwd() {
        let mut wire = snapshot_capture_options(config()).unwrap();
        wire.dest_dir = Some("relative-store".into());
        assert!(snapshot_capture_config(wire, "source".into()).is_err());
    }

    #[test]
    fn env_secret_vars_collect_deduplicated_sorted_slots_starting_after_registry_auth() {
        use microsandbox_types::{
            HttpConnectCredentials, SecretEntry, SecretsConfig, Socks5Credentials,
        };

        let mut config = SandboxConfig::default();
        config.spec.network.secrets = Some(SecretsConfig {
            secrets: vec![
                SecretEntry {
                    env_var: "B_KEY".into(),
                    value: zeroize::Zeroizing::new(String::new()),
                    source: Some(SecretSource::Env {
                        var: "Z_VAR".into(),
                    }),
                    placeholder: "$MSB_B_KEY".into(),
                    allowed_hosts: Vec::new(),
                    substitution: Default::default(),
                    passthrough_hosts: Vec::new(),
                    violation_action: None,
                    require_tls_identity: true,
                },
                SecretEntry {
                    env_var: "INLINE_KEY".into(),
                    value: zeroize::Zeroizing::new("inline".into()),
                    source: None,
                    placeholder: "$MSB_INLINE_KEY".into(),
                    allowed_hosts: Vec::new(),
                    substitution: Default::default(),
                    passthrough_hosts: Vec::new(),
                    violation_action: None,
                    require_tls_identity: true,
                },
            ],
            ..Default::default()
        });
        config.spec.network.outbound_proxy = Some(OutboundProxy::Socks5 {
            address: "127.0.0.1:1080".into(),
            credentials: Some(Socks5Credentials {
                username: "u".into(),
                password: SecretSource::Env {
                    var: "A_PROXY_PASS".into(),
                },
            }),
        });
        let mut caller = SandboxConfigPatch::default();
        caller.spec.network.outbound_proxy = Some(Some(OutboundProxy::HttpConnect {
            address: "127.0.0.1:3128".into(),
            credentials: Some(HttpConnectCredentials {
                username: "u".into(),
                password: SecretSource::Env {
                    var: "Z_VAR".into(),
                },
            }),
        }));
        config.caller_config_overrides = Some(Box::new(caller));

        let vars = collect_supervised_env_secret_vars(&config);
        assert_eq!(vars, vec!["A_PROXY_PASS", "Z_VAR"]);
        assert_eq!(env_secret_slot_id(0).unwrap(), InputSlotId(2));
        assert_eq!(env_secret_slot_id(1).unwrap(), InputSlotId(3));
    }
}
