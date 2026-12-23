//! Snapshot capture, listing, lookup, removal, and restore operations.

use std::sync::Arc;
use std::time::Duration;

use microsandbox::{
    ContextKind,
    sandbox::SecurityProfile,
    snapshot::{GuestFlush, SnapshotReference},
};
#[cfg(feature = "net")]
use microsandbox::{parse_portable_network_policy, parse_portable_outbound_proxy};
use serde_json::{Value, json};

use crate::error::NativeBridgeError;
use crate::validation::parse_json;

use super::NativeBridgeClient;
use super::parse::{
    parse_opt_bool, parse_opt_str, parse_opt_string_array, parse_opt_string_pairs,
    parse_opt_u8_positive, parse_opt_u32_positive, parse_opt_u64_positive, parse_string_pairs,
};
use super::serialize::{serialize_checkpoint_metadata, serialize_snapshot_group};

//--------------------------------------------------------------------------------------------------
// Constants
//--------------------------------------------------------------------------------------------------

/// Allowed JSON keys in `sandbox_snapshot` capture options.
const SNAPSHOT_CAPTURE_KEYS: &[&str] = &["name", "full", "recordIntegrity", "guestFlush", "labels"];

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

#[derive(Default)]
struct ParsedSnapshotCaptureOptions {
    name: Option<String>,
    full: Option<bool>,
    record_integrity: Option<bool>,
    guest_flush: Option<GuestFlush>,
    labels: Vec<(String, String)>,
}

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

impl NativeBridgeClient {
    pub(super) async fn sandbox_snapshot_inner(
        &self,
        name: &str,
        group: &str,
        options_json: Option<&str>,
    ) -> Result<String, NativeBridgeError> {
        let sandbox = self.resolve_sandbox(name).await?;
        let opts = parse_snapshot_capture_options(options_json)?;

        if self.context.kind() == ContextKind::Remote {
            let snap_name = opts.name.as_deref().unwrap_or(group);
            let mut builder = self
                .context
                .checkpoints()
                .builder(snap_name)
                .from_sandbox(sandbox.name());
            if opts.full == Some(true) {
                builder = builder.full();
            }
            if opts.record_integrity == Some(true) {
                builder = builder.record_integrity();
            }
            if let Some(policy) = opts.guest_flush {
                builder = builder.guest_flush(policy);
            }
            for (k, v) in opts.labels {
                builder = builder.label(k, v);
            }
            let config = builder.build().map_err(NativeBridgeError::from)?;
            let checkpoint = self
                .context
                .snapshot_ops()
                .create_from(Arc::clone(&self.context), config, &sandbox.id())
                .await
                .map_err(NativeBridgeError::from)?;
            let display_name = checkpoint.name().unwrap_or(snap_name);
            let meta = serialize_checkpoint_metadata(
                &self.context,
                display_name,
                Some(sandbox.name()),
                &checkpoint,
            )
            .await;
            return Ok(meta.to_string());
        }

        let created = sandbox
            .snapshot_with(group, |mut capture| {
                if let Some(snap_name) = opts.name.as_deref() {
                    capture = capture.name(snap_name);
                }
                if opts.full == Some(true) {
                    capture = capture.full();
                }
                if opts.record_integrity == Some(true) {
                    capture = capture.record_integrity();
                }
                if let Some(policy) = opts.guest_flush {
                    capture = capture.guest_flush(policy);
                }
                for (k, v) in opts.labels {
                    capture = capture.label(k, v);
                }
                capture
            })
            .await
            .map_err(NativeBridgeError::from)?;

        let meta = serialize_checkpoint_metadata(
            &self.context,
            created.snapshot.name(),
            Some(sandbox.name()),
            &created.checkpoint,
        )
        .await;
        Ok(meta.to_string())
    }

    pub(super) async fn list_snapshots_inner(&self) -> Result<String, NativeBridgeError> {
        if self.context.kind() == ContextKind::Remote {
            let checkpoints = self
                .context
                .checkpoints()
                .list()
                .await
                .map_err(NativeBridgeError::from)?;
            let mut items = Vec::with_capacity(checkpoints.len());
            for cp in checkpoints {
                let group = cp.name().unwrap_or(cp.id()).to_owned();
                items.push(serialize_checkpoint_metadata(&self.context, &group, None, &cp).await);
            }
            return Ok(json!({ "items": items }).to_string());
        }

        let groups = self
            .context
            .snapshots()
            .list()
            .await
            .map_err(NativeBridgeError::from)?;
        let mut items = Vec::with_capacity(groups.len());
        for group in groups {
            items.push(serialize_snapshot_group(&self.context, &group).await?);
        }
        Ok(json!({ "items": items }).to_string())
    }

    pub(super) async fn get_snapshot_inner(&self, name: &str) -> Result<String, NativeBridgeError> {
        if self.context.kind() == ContextKind::Remote {
            let cp = self
                .context
                .checkpoints()
                .get(name)
                .await
                .map_err(|err| NativeBridgeError::from_snapshot_lookup(name, err))?;
            let group = cp.name().unwrap_or(cp.id()).to_owned();
            let meta = serialize_checkpoint_metadata(&self.context, &group, None, &cp).await;
            return Ok(meta.to_string());
        }

        let group = self
            .context
            .snapshots()
            .get(name)
            .await
            .map_err(|err| NativeBridgeError::from_snapshot_lookup(name, err))?;
        let meta = serialize_snapshot_group(&self.context, &group).await?;
        Ok(meta.to_string())
    }

    pub(super) async fn remove_snapshot_inner(&self, name: &str) -> Result<(), NativeBridgeError> {
        if self.context.kind() == ContextKind::Remote {
            let trimmed = verify_cloud_snapshot_ref(
                name,
                "cloud snapshot removal requires a managed snapshot name or ID, not a volume path",
            )?;
            let cp = self
                .context
                .checkpoints()
                .get(trimmed)
                .await
                .map_err(|err| NativeBridgeError::from_snapshot_lookup(trimmed, err))?;
            cp.destroy(false)
                .await
                .map_err(|err| NativeBridgeError::from_snapshot_lookup(trimmed, err))?;
            return Ok(());
        }

        let group = self
            .context
            .snapshots()
            .get(name)
            .await
            .map_err(|err| NativeBridgeError::from_snapshot_lookup(name, err))?;
        group
            .remove()
            .await
            .map_err(|err| NativeBridgeError::from_snapshot_lookup(name, err))?;
        Ok(())
    }

    pub(super) async fn remove_snapshot_by_id_inner(
        &self,
        id: &str,
    ) -> Result<(), NativeBridgeError> {
        if self.context.kind() == ContextKind::Remote {
            let trimmed = verify_cloud_snapshot_ref(
                id,
                "cloud snapshot removal requires a managed snapshot ID, not a volume path",
            )?;
            self.context
                .snapshot_ops()
                .remove(
                    Arc::clone(&self.context),
                    SnapshotReference::Id(trimmed.to_owned()),
                    false,
                )
                .await
                .map_err(|err| NativeBridgeError::from_snapshot_lookup(trimmed, err))?;
            return Ok(());
        }

        self.remove_snapshot_inner(id).await
    }

    pub(super) fn restore_snapshot_inner(
        &self,
        snapshot: &str,
        overrides_json: Option<&str>,
    ) -> Result<String, NativeBridgeError> {
        let restored = self.runtime.block_on(async {
            let opts_val = match overrides_json.filter(|s| !s.trim().is_empty()) {
                Some(raw) => parse_json(raw)?,
                None => json!({}),
            };

            let mut builder = self.context.sandboxes().restore(snapshot);

            if let Some(name) = parse_opt_str(&opts_val, "name")? {
                builder = builder.name(name);
            }
            if let Some(hostname) = parse_opt_str(&opts_val, "hostname")? {
                builder = builder.hostname(hostname);
            }
            if let Some(workdir) = parse_opt_str(&opts_val, "workdir")? {
                builder = builder.workdir(workdir);
            }
            if let Some(shell) = parse_opt_str(&opts_val, "shell")? {
                builder = builder.shell(shell);
            }
            if let Some(entrypoint) = parse_opt_string_array(&opts_val, "entrypoint")? {
                builder = builder.entrypoint(entrypoint);
            }
            if let Some(cmd) = parse_opt_string_array(&opts_val, "cmd")? {
                builder = builder.cmd(cmd);
            }
            if let Some(envs) = parse_opt_string_pairs(&opts_val, "env")? {
                builder = builder.envs(envs);
            }
            if let Some(labels) = parse_opt_string_pairs(&opts_val, "labels")? {
                builder = builder.labels(labels);
            }
            if let Some(cpus) = parse_opt_u8_positive(&opts_val, "cpus")? {
                builder = builder.cpus(cpus);
            }
            if let Some(mib) = parse_opt_u32_positive(&opts_val, "memoryMib")? {
                builder = builder.memory(mib);
            }
            if let Some(max_cpus) = parse_opt_u8_positive(&opts_val, "maxCpus")? {
                builder = builder.max_cpus(max_cpus);
            }
            if let Some(max_mib) = parse_opt_u32_positive(&opts_val, "maxMemoryMib")? {
                builder = builder.max_memory(max_mib);
            }
            if let Some(secs) = parse_opt_u64_positive(&opts_val, "maxDurationSeconds")? {
                builder = builder.max_duration(Duration::from_secs(secs));
            }
            if let Some(secs) = parse_opt_u64_positive(&opts_val, "idleTimeoutSeconds")? {
                builder = builder.idle_timeout(Duration::from_secs(secs));
            }
            if parse_opt_bool(&opts_val, "disableNetwork")? == Some(true) {
                #[cfg(feature = "net")]
                {
                    builder = builder.disable_network();
                }
                #[cfg(not(feature = "net"))]
                {
                    return Err(NativeBridgeError::Unsupported {
                        detail:
                            "disableNetwork restore override requires a build with the `net` feature"
                                .to_owned(),
                    });
                }
            }
            if let Some(raw_policy) = opts_val.get("networkPolicy").filter(|v| !v.is_null()) {
                if !raw_policy.is_object() {
                    return Err(NativeBridgeError::InvalidConfig {
                        detail: "networkPolicy must be a JSON object".to_owned(),
                    });
                }
                #[cfg(feature = "net")]
                {
                    let policy = parse_portable_network_policy(raw_policy)
                        .map_err(NativeBridgeError::from)?;
                    builder = builder.network_policy(policy);
                }
                #[cfg(not(feature = "net"))]
                {
                    return Err(NativeBridgeError::Unsupported {
                        detail:
                            "networkPolicy restore override requires a build with the `net` feature"
                                .to_owned(),
                    });
                }
            }
            if let Some(raw_proxy) = opts_val.get("proxy").filter(|v| !v.is_null()) {
                if !raw_proxy.is_object() {
                    return Err(NativeBridgeError::InvalidConfig {
                        detail: "proxy must be a JSON object".to_owned(),
                    });
                }
                #[cfg(feature = "net")]
                {
                    let proxy = parse_portable_outbound_proxy(raw_proxy)
                        .map_err(NativeBridgeError::from)?;
                    builder = builder.proxy(|_| proxy);
                }
                #[cfg(not(feature = "net"))]
                {
                    return Err(NativeBridgeError::Unsupported {
                        detail: "proxy restore override requires a build with the `net` feature"
                            .to_owned(),
                    });
                }
            }
            if let Some(sec) = parse_opt_str(&opts_val, "security")? {
                let profile = match sec {
                    "default" => SecurityProfile::Default,
                    "restricted" => SecurityProfile::Restricted,
                    other => {
                        return Err(NativeBridgeError::InvalidConfig {
                            detail: format!("unsupported security profile `{other}`"),
                        });
                    }
                };
                builder = builder.security(profile);
            }
            if parse_opt_bool(&opts_val, "diskOnly")? == Some(true) {
                builder = builder.disk_only();
            }

            builder.restore().await.map_err(NativeBridgeError::from)
        })?;

        let restored_name = restored.name().to_owned();
        let handle_id = self.retain_handle(restored);

        Ok(json!({
            "sandboxId": handle_id,
            "name": restored_name,
        })
        .to_string())
    }
}

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

/// Validate a cloud snapshot name or ID, rejecting empty strings and path-like volume strings.
fn verify_cloud_snapshot_ref<'a>(
    raw: &'a str,
    err_message: &str,
) -> Result<&'a str, NativeBridgeError> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.contains('/')
        || trimmed.contains('\\')
        || trimmed == "."
        || trimmed == ".."
    {
        return Err(NativeBridgeError::InvalidConfig {
            detail: err_message.to_owned(),
        });
    }
    Ok(trimmed)
}

/// Strictly parse snapshot capture options, rejecting unknown keys, explicit nulls, and wrong types.
fn parse_snapshot_capture_options(
    options_json: Option<&str>,
) -> Result<ParsedSnapshotCaptureOptions, NativeBridgeError> {
    let Some(raw) = options_json.filter(|s| !s.trim().is_empty()) else {
        return Ok(ParsedSnapshotCaptureOptions::default());
    };
    let opts_val = parse_json(raw)?;
    let Some(obj) = opts_val.as_object() else {
        return Err(NativeBridgeError::InvalidConfig {
            detail: "snapshot capture options must be a JSON object".to_owned(),
        });
    };

    if let Some(unknown) = obj
        .keys()
        .find(|key| !SNAPSHOT_CAPTURE_KEYS.contains(&key.as_str()))
    {
        return Err(NativeBridgeError::InvalidConfig {
            detail: format!("unknown snapshot capture option '{unknown}'"),
        });
    }

    let name = match obj.get("name") {
        None => None,
        Some(val) => Some(parse_non_empty_str(val, "snapshot option 'name'")?),
    };
    let full = match obj.get("full") {
        None => None,
        Some(val) => Some(parse_strict_bool(val, "snapshot option 'full'")?),
    };
    let record_integrity = match obj.get("recordIntegrity") {
        None => None,
        Some(val) => Some(parse_strict_bool(val, "snapshot option 'recordIntegrity'")?),
    };
    let guest_flush = match obj.get("guestFlush") {
        None => None,
        Some(val) => Some(parse_guest_flush(val)?),
    };
    let labels = match obj.get("labels") {
        None => Vec::new(),
        Some(val) => parse_string_pairs(val, "snapshot option 'labels'", "snapshot option 'labels")
            .map_err(|_| parse_snapshot_labels_error(val))?,
    };

    Ok(ParsedSnapshotCaptureOptions {
        name,
        full,
        record_integrity,
        guest_flush,
        labels,
    })
}

fn parse_non_empty_str(val: &Value, label: &str) -> Result<String, NativeBridgeError> {
    let Some(raw) = val.as_str() else {
        return Err(NativeBridgeError::InvalidConfig {
            detail: format!("{label} must be a string"),
        });
    };
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(NativeBridgeError::InvalidConfig {
            detail: format!("{label} must not be empty"),
        });
    }
    Ok(trimmed.to_owned())
}

fn parse_strict_bool(val: &Value, label: &str) -> Result<bool, NativeBridgeError> {
    val.as_bool()
        .ok_or_else(|| NativeBridgeError::InvalidConfig {
            detail: format!("{label} must be a boolean"),
        })
}

fn parse_guest_flush(val: &Value) -> Result<GuestFlush, NativeBridgeError> {
    let Some(raw) = val.as_str() else {
        return Err(NativeBridgeError::InvalidConfig {
            detail: "snapshot option 'guestFlush' must be a string".to_owned(),
        });
    };
    match raw {
        "auto" => Ok(GuestFlush::Auto),
        "required" => Ok(GuestFlush::Required),
        "skip" => Ok(GuestFlush::Skip),
        other => Err(NativeBridgeError::InvalidConfig {
            detail: format!(
                "snapshot option 'guestFlush' has invalid value '{other}' (expected 'auto', 'required', or 'skip')"
            ),
        }),
    }
}

fn parse_snapshot_labels_error(val: &Value) -> NativeBridgeError {
    if let Some(map) = val.as_object()
        && let Some((k, _)) = map.iter().find(|(_, v)| !v.is_string())
    {
        return NativeBridgeError::InvalidConfig {
            detail: format!("snapshot option 'labels.{k}' must be a string"),
        };
    }
    NativeBridgeError::InvalidConfig {
        detail: "snapshot option 'labels' must be a JSON object of string values".to_owned(),
    }
}
