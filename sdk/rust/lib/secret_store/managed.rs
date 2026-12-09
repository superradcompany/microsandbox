//! SDK-managed secret lifecycle: auto-storing literal secrets, cloning for branch, rollback, and cleanup.

use std::{
    collections::{BTreeMap, BTreeSet},
    iter, mem,
    path::{Path, PathBuf},
    thread,
};

use microsandbox_runtime::maintenance;
use microsandbox_types::{OutboundProxy, SandboxModificationPatch, SecretEntry, SecretSource};
use serde_json::Value;
use tokio::{runtime::Handle, task};
use zeroize::Zeroizing;

use super::backend::{
    MANAGED_REFERENCE_PREFIX, SecretNamespace, SecretStore, is_managed_reference,
    reject_managed_reference,
};
use crate::{MicrosandboxError, MicrosandboxResult, context::LocalContext, sandbox::SandboxConfig};

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

/// Newly staged SDK-managed secret entries that can be rolled back if SQLite commit fails.
pub(crate) struct StagedManagedSecrets {
    store: Option<SecretStore>,
    references: Vec<String>,
}

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

impl StagedManagedSecrets {
    /// Create an empty staged set that performs no store writes or cleanup.
    pub(crate) const fn empty() -> Self {
        Self {
            store: None,
            references: Vec::new(),
        }
    }

    /// References currently armed for rollback.
    pub(crate) fn references(&self) -> &[String] {
        &self.references
    }

    /// Disarm rollback once SQLite owns the references.
    pub(crate) fn disarm(&mut self) {
        self.references.clear();
    }

    /// Best-effort delete all newly staged managed entries after an uncommitted failure.
    pub(crate) async fn rollback(mut self) {
        let Some(store) = self.store.take() else {
            return;
        };
        let references = mem::take(&mut self.references);

        delete_managed_refs(store, references).await;
    }
}

//--------------------------------------------------------------------------------------------------
// Trait Implementations
//--------------------------------------------------------------------------------------------------

impl Drop for StagedManagedSecrets {
    fn drop(&mut self) {
        let Some(store) = self.store.take() else {
            return;
        };
        let references = mem::take(&mut self.references);
        if references.is_empty() {
            return;
        }

        if let Ok(handle) = Handle::try_current() {
            handle.spawn_blocking(move || rollback_sync(&store, &references));
        } else {
            let _ = thread::Builder::new()
                .name("msb-secret-rollback".into())
                .spawn(move || rollback_sync(&store, &references));
        }
    }
}

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

/// Reject any caller-supplied `msb-managed/` store references in a sandbox creation config.
pub(crate) fn reject_caller_managed_refs_in_config(
    config: &SandboxConfig,
) -> MicrosandboxResult<()> {
    if let Some(secrets) = &config.spec.network.secrets {
        for entry in &secrets.secrets {
            if let Some(SecretSource::Store { reference }) = &entry.source {
                reject_managed_reference(reference)?;
            }
        }
    }
    if let Some(proxy) = &config.spec.network.outbound_proxy {
        reject_managed_proxy_ref(proxy)?;
    }
    if let Some(overrides) = &config.caller_config_overrides {
        if let Some(secrets) = overrides
            .spec
            .network
            .secrets
            .as_ref()
            .and_then(|secrets| secrets.get_secrets())
        {
            for entry in secrets {
                if let Some(SecretSource::Store { reference }) = &entry.source {
                    reject_managed_reference(reference)?;
                }
            }
        }
        if let Some(Some(proxy)) = &overrides.spec.network.outbound_proxy {
            reject_managed_proxy_ref(proxy)?;
        }
    }
    Ok(())
}

/// Reject any caller-supplied `msb-managed/` store references in a modification patch.
pub(crate) fn reject_caller_managed_refs_in_patch(
    patch: &SandboxModificationPatch,
) -> MicrosandboxResult<()> {
    for spec in &patch.secrets {
        if let Some(SecretSource::Store { reference }) = &spec.source {
            reject_managed_reference(reference)?;
        }
    }
    Ok(())
}

/// Validate secret inputs on a creation/restore/branch config before any staging or side effects.
pub(crate) fn validate_config_secret_inputs(
    config: &SandboxConfig,
    is_branch: bool,
) -> MicrosandboxResult<()> {
    if !is_branch {
        reject_caller_managed_refs_in_config(config)?;
    } else {
        if let Some(proxy) = &config.spec.network.outbound_proxy {
            reject_managed_proxy_ref(proxy)?;
        }
        if let Some(overrides) = &config.caller_config_overrides
            && let Some(Some(proxy)) = &overrides.spec.network.outbound_proxy
        {
            reject_managed_proxy_ref(proxy)?;
        }
    }
    if let Some(secrets) = &config.spec.network.secrets {
        for entry in &secrets.secrets {
            if !entry.value.is_empty() && entry.source.is_some() {
                return Err(MicrosandboxError::InvalidConfig(format!(
                    "secret {}: value and source are mutually exclusive",
                    entry.env_var
                )));
            }
        }
    }
    Ok(())
}

/// Eagerly resolve inherited `msb-managed/` secrets into in-memory `Zeroizing<String>` values for
/// a prepared branch template so `fork_many` siblings do not depend on the parent's entries staying
/// alive after the source transition guard drops.
///
/// Each child stages its own independent `msb-managed/` reference from this in-memory copy before
/// inserting its SQLite row.
pub(crate) async fn materialize_inherited_managed_secrets_for_branch(
    local: &LocalContext,
    config: &mut SandboxConfig,
) -> MicrosandboxResult<()> {
    let has_managed = config.spec.network.secrets.as_ref().is_some_and(|secrets| {
        secrets.secrets.iter().any(|entry| {
            matches!(
                &entry.source,
                Some(SecretSource::Store { reference }) if is_managed_reference(reference)
            )
        })
    });
    if !has_managed {
        return Ok(());
    }

    let store = local.secret_store()?;
    let mut entries = config
        .spec
        .network
        .secrets
        .as_ref()
        .map(|secrets| secrets.secrets.clone())
        .unwrap_or_default();

    let resolved = task::spawn_blocking(move || {
        for entry in &mut entries {
            if let Some(SecretSource::Store { reference }) = &entry.source
                && is_managed_reference(reference)
            {
                let value = store.resolve_reference(reference).map_err(|error| {
                    MicrosandboxError::Custom(format!(
                        "failed to clone inherited managed secret `{}` for branch: {error}",
                        entry.env_var
                    ))
                })?;
                entry.value = value;
                entry.source = None;
            }
        }
        Ok::<_, MicrosandboxError>(entries)
    })
    .await
    .map_err(|error| {
        MicrosandboxError::Runtime(format!("secret staging task failed: {error}"))
    })??;

    if let Some(secrets) = config.spec.network.secrets.as_mut() {
        secrets.secrets = resolved;
    }
    Ok(())
}

/// Normalize a local sandbox creation/restore/branch config before any SQLite persistence.
///
/// - For non-branch creates, rejects caller-supplied `msb-managed/` references.
/// - Stages every literal `SecretEntry.value` into the managed secret store and rewrites it to
///   `SecretSource::Store` with an empty `value`.
/// - For branches (`is_branch == true`), clones inherited `msb-managed/` entries into fresh
///   child-owned entries so parent and child lifecycles stay completely independent.
/// - Mirrors normalized references into `caller_config_overrides` so plaintext never enters SQLite.
pub(crate) async fn stage_config_secrets_for_create(
    local: &LocalContext,
    config: &mut SandboxConfig,
    is_branch: bool,
) -> MicrosandboxResult<StagedManagedSecrets> {
    validate_config_secret_inputs(config, is_branch)?;

    if !config_needs_managed_staging(config, is_branch) {
        return Ok(StagedManagedSecrets::empty());
    }

    let store = local.secret_store()?;
    let catalog_uuid = local.catalog_uuid().await?;
    let owner_uuid = random_uuid_v4();

    let mut entries = config
        .spec
        .network
        .secrets
        .as_ref()
        .map(|secrets| secrets.secrets.clone())
        .unwrap_or_default();

    let (normalized_entries, staged_guard) = task::spawn_blocking(move || {
        let staged =
            stage_secret_entries(&store, &catalog_uuid, &owner_uuid, &mut entries, is_branch)?;
        Ok::<_, MicrosandboxError>((
            entries,
            StagedManagedSecrets {
                store: Some(store),
                references: staged,
            },
        ))
    })
    .await
    .map_err(|error| {
        MicrosandboxError::Runtime(format!("secret staging task failed: {error}"))
    })??;

    // Replace entries in resolved config and mirror them into caller_config_overrides.
    if let Some(secrets) = config.spec.network.secrets.as_mut() {
        secrets.secrets = normalized_entries;
    }
    sync_caller_config_override_secrets(config);

    Ok(staged_guard)
}

/// Normalize literal secrets in a local modification patch before any runtime or SQLite mutation.
///
/// Each literal `SecretModificationPatch.value` is staged under a brand-new immutable entry ID so
/// existing managed entries remain intact until after SQLite commits.
pub(crate) async fn stage_patch_secrets_for_modify(
    local: &LocalContext,
    existing_config: &SandboxConfig,
    existing_active: Option<&SandboxConfig>,
    patch: &mut SandboxModificationPatch,
) -> MicrosandboxResult<StagedManagedSecrets> {
    reject_caller_managed_refs_in_patch(patch)?;

    for spec in &patch.secrets {
        if !spec.value.is_empty() && spec.source.is_some() {
            return Err(MicrosandboxError::Custom(format!(
                "secret {}: value and source are mutually exclusive",
                spec.name
            )));
        }
    }

    if !patch.secrets.iter().any(|spec| !spec.value.is_empty()) {
        return Ok(StagedManagedSecrets::empty());
    }

    let store = local.secret_store()?;
    let catalog_uuid = local.catalog_uuid().await?;
    let owner_uuid = existing_owner_uuid(existing_config, existing_active, &catalog_uuid)
        .unwrap_or_else(random_uuid_v4);

    let mut specs = patch.secrets.clone();
    let (normalized_specs, staged_guard) = task::spawn_blocking(move || {
        let mut guard = StagedManagedSecrets {
            store: Some(store),
            references: Vec::new(),
        };
        for spec in &mut specs {
            if spec.value.is_empty() {
                continue;
            }
            let reference = format_managed_reference(&catalog_uuid, &owner_uuid, &random_uuid_v4());
            // Track the fresh UUID reference before writing so rollback removes any entry left
            // behind if `set` fails after publishing (for example on directory sync).
            guard.references.push(reference.clone());
            let store_ref = guard.store.as_ref().expect("staged guard owns store");
            if let Err(error) =
                store_ref.set(SecretNamespace::Managed, &reference, spec.value.as_bytes())
            {
                return Err(MicrosandboxError::Custom(format!(
                    "failed to store secret `{}` in host secret store: {error}",
                    spec.name
                )));
            }
            spec.value = Zeroizing::new(String::new());
            spec.source = Some(SecretSource::store(reference));
        }
        Ok::<_, MicrosandboxError>((specs, guard))
    })
    .await
    .map_err(|error| {
        MicrosandboxError::Runtime(format!("secret staging task failed: {error}"))
    })??;

    patch.secrets = normalized_specs;

    Ok(staged_guard)
}

/// Collect all `msb-managed/` references present in a parsed [`SandboxConfig`].
pub(crate) fn collect_managed_refs_from_config(config: &SandboxConfig) -> BTreeSet<String> {
    let mut refs = BTreeSet::new();
    if let Some(secrets) = &config.spec.network.secrets {
        for entry in &secrets.secrets {
            if let Some(SecretSource::Store { reference }) = &entry.source
                && is_managed_reference(reference)
            {
                refs.insert(reference.clone());
            }
        }
    }
    if let Some(overrides) = &config.caller_config_overrides
        && let Some(entries) = overrides
            .spec
            .network
            .secrets
            .as_ref()
            .and_then(|secrets| secrets.get_secrets())
    {
        for entry in entries {
            if let Some(SecretSource::Store { reference }) = &entry.source
                && is_managed_reference(reference)
            {
                refs.insert(reference.clone());
            }
        }
    }
    refs
}

/// Collect all `msb-managed/` references from serialized sandbox config or overrides JSON.
///
/// Malformed JSON returns an empty set so cleanup never blocks sandbox removal.
pub(crate) fn collect_managed_refs_from_json(raw: &str) -> BTreeSet<String> {
    let Ok(value) = serde_json::from_str::<Value>(raw) else {
        return BTreeSet::new();
    };
    let mut refs = BTreeSet::new();
    collect_managed_refs_from_value(&value, &mut refs);
    refs
}

/// Collect all `msb-managed/` references across optional JSON columns of a sandbox row.
pub(crate) fn collect_managed_refs_from_row_jsons(
    config: Option<&str>,
    active_config: Option<&str>,
    caller_config_overrides: Option<&str>,
) -> Vec<String> {
    let mut refs = BTreeSet::new();
    for raw in [config, active_config, caller_config_overrides]
        .into_iter()
        .flatten()
    {
        refs.extend(collect_managed_refs_from_json(raw));
    }
    refs.into_iter().collect()
}

/// Collect `msb-managed/` references present in `active_config` that are no longer referenced by
/// `config` or `caller_config_overrides`.
pub(crate) fn collect_superseded_active_managed_refs(
    config: &str,
    active_config: Option<&str>,
    caller_config_overrides: Option<&str>,
) -> Vec<String> {
    let Some(active_json) = active_config else {
        return Vec::new();
    };
    let active_refs = collect_managed_refs_from_json(active_json);
    if active_refs.is_empty() {
        return Vec::new();
    }
    let mut retained = collect_managed_refs_from_json(config);
    if let Some(overrides_json) = caller_config_overrides {
        retained.extend(collect_managed_refs_from_json(overrides_json));
    }
    active_refs.difference(&retained).cloned().collect()
}

/// Register the SDK's managed-secret cleaner with `microsandbox_runtime::maintenance`.
#[doc(hidden)]
pub fn register_runtime_secret_cleaner() {
    maintenance::register_managed_secret_cleaner(cleanup_managed_refs_sync);
}

/// Best-effort synchronous cleanup invoked by runtime maintenance hooks.
fn cleanup_managed_refs_sync(secrets_dir: &Path, refs: Vec<String>) {
    if refs.is_empty() {
        return;
    }
    match SecretStore::from_env_with_secrets_dir(secrets_dir.to_path_buf()) {
        Ok(store) => rollback_sync(&store, &refs),
        Err(error) => {
            tracing::warn!(
                count = refs.len(),
                %error,
                "failed to open host secret store while cleaning up managed secrets"
            );
        }
    }
}

/// Best-effort delete managed secret entries rooted at an explicit `secrets_dir`.
pub(crate) async fn cleanup_managed_refs_at_secrets_dir(secrets_dir: PathBuf, refs: Vec<String>) {
    if refs.is_empty() {
        return;
    }
    match SecretStore::from_env_with_secrets_dir(secrets_dir) {
        Ok(store) => delete_managed_refs(store, refs).await,
        Err(error) => {
            tracing::warn!(
                count = refs.len(),
                %error,
                "failed to open host secret store while cleaning up managed secrets"
            );
        }
    }
}

/// Best-effort delete managed secret entries using `local`'s configured secret store.
pub(crate) async fn cleanup_managed_refs_for_local(local: &LocalContext, refs: Vec<String>) {
    if refs.is_empty() {
        return;
    }
    match local.secret_store() {
        Ok(store) => delete_managed_refs(store, refs).await,
        Err(error) => {
            tracing::warn!(
                count = refs.len(),
                %error,
                "failed to open host secret store while cleaning up managed secrets"
            );
        }
    }
}

/// Best-effort delete managed secret entries without failing the calling operation.
pub(crate) async fn delete_managed_refs(store: SecretStore, refs: Vec<String>) {
    if refs.is_empty() {
        return;
    }
    let _ = task::spawn_blocking(move || {
        rollback_sync(&store, &refs);
    })
    .await;
}

//--------------------------------------------------------------------------------------------------
// Functions: Helpers
//--------------------------------------------------------------------------------------------------

fn reject_managed_proxy_ref(proxy: &OutboundProxy) -> MicrosandboxResult<()> {
    let password = match proxy {
        OutboundProxy::HttpConnect {
            credentials: Some(credentials),
            ..
        } => Some(&credentials.password),
        OutboundProxy::Socks5 {
            credentials: Some(credentials),
            ..
        } => Some(&credentials.password),
        OutboundProxy::HttpConnect {
            credentials: None, ..
        }
        | OutboundProxy::Socks5 {
            credentials: None, ..
        }
        | _ => None,
    };
    if let Some(SecretSource::Store { reference }) = password {
        reject_managed_reference(reference)?;
    }
    Ok(())
}

fn config_needs_managed_staging(config: &SandboxConfig, is_branch: bool) -> bool {
    let spec_needs = config.spec.network.secrets.as_ref().is_some_and(|secrets| {
        secrets.secrets.iter().any(|entry| {
            !entry.value.is_empty()
                || (is_branch
                    && matches!(
                        &entry.source,
                        Some(SecretSource::Store { reference }) if is_managed_reference(reference)
                    ))
        })
    });
    if spec_needs {
        return true;
    }
    config
        .caller_config_overrides
        .as_ref()
        .and_then(|overrides| overrides.spec.network.secrets.as_ref())
        .and_then(|secrets| secrets.get_secrets())
        .is_some_and(|entries| entries.iter().any(|entry| !entry.value.is_empty()))
}

fn stage_secret_entries(
    store: &SecretStore,
    catalog_uuid: &str,
    owner_uuid: &str,
    entries: &mut [SecretEntry],
    is_branch: bool,
) -> MicrosandboxResult<Vec<String>> {
    let mut staged = Vec::new();
    for entry in entries.iter_mut() {
        if !entry.value.is_empty() {
            if entry.source.is_some() {
                rollback_sync(store, &staged);
                return Err(MicrosandboxError::InvalidConfig(format!(
                    "secret {}: value and source are mutually exclusive",
                    entry.env_var
                )));
            }
            let reference = format_managed_reference(catalog_uuid, owner_uuid, &random_uuid_v4());
            // Track the fresh UUID reference before writing so rollback removes any entry left
            // behind if `set` fails after publishing (for example on directory sync).
            staged.push(reference.clone());
            if let Err(error) =
                store.set(SecretNamespace::Managed, &reference, entry.value.as_bytes())
            {
                rollback_sync(store, &staged);
                return Err(MicrosandboxError::Custom(format!(
                    "failed to store secret `{}` in host secret store: {error}",
                    entry.env_var
                )));
            }
            entry.value = Zeroizing::new(String::new());
            entry.source = Some(SecretSource::store(reference));
        } else if is_branch
            && let Some(SecretSource::Store { reference }) = &entry.source
            && is_managed_reference(reference)
        {
            let value = match store.resolve_reference(reference) {
                Ok(value) => value,
                Err(error) => {
                    rollback_sync(store, &staged);
                    return Err(MicrosandboxError::Custom(format!(
                        "failed to clone inherited managed secret `{}` for branch: {error}",
                        entry.env_var
                    )));
                }
            };
            let child_reference =
                format_managed_reference(catalog_uuid, owner_uuid, &random_uuid_v4());
            staged.push(child_reference.clone());
            if let Err(error) =
                store.set(SecretNamespace::Managed, &child_reference, value.as_bytes())
            {
                rollback_sync(store, &staged);
                return Err(MicrosandboxError::Custom(format!(
                    "failed to store cloned secret `{}` for branch: {error}",
                    entry.env_var
                )));
            }
            entry.source = Some(SecretSource::store(child_reference));
        }
    }
    Ok(staged)
}

fn sync_caller_config_override_secrets(config: &mut SandboxConfig) {
    let normalized_by_env: BTreeMap<&str, &SecretEntry> = config
        .spec
        .network
        .secrets
        .as_ref()
        .map(|secrets| {
            secrets
                .secrets
                .iter()
                .map(|entry| (entry.env_var.as_str(), entry))
                .collect()
        })
        .unwrap_or_default();

    let Some(overrides) = config.caller_config_overrides.as_mut() else {
        return;
    };
    let Some(secrets_patch) = overrides.spec.network.secrets.as_mut() else {
        return;
    };
    let Some(existing_entries) = secrets_patch.get_secrets() else {
        return;
    };

    let updated: Vec<SecretEntry> = existing_entries
        .iter()
        .map(|entry| {
            let mut copy = entry.clone();
            if let Some(normalized) = normalized_by_env.get(copy.env_var.as_str()) {
                copy.value = Zeroizing::new(String::new());
                copy.source = normalized.source.clone();
            } else if !copy.value.is_empty() {
                copy.value = Zeroizing::new(String::new());
            }
            copy
        })
        .collect();

    *secrets_patch = secrets_patch.clone().replace_secrets(updated);
}

fn existing_owner_uuid(
    config: &SandboxConfig,
    active: Option<&SandboxConfig>,
    catalog_uuid: &str,
) -> Option<String> {
    for candidate in iter::once(config).chain(active) {
        if let Some(secrets) = &candidate.spec.network.secrets {
            for entry in &secrets.secrets {
                if let Some(SecretSource::Store { reference }) = &entry.source
                    && let Some(owner) = parse_managed_owner_uuid(reference, catalog_uuid)
                {
                    return Some(owner.to_owned());
                }
            }
        }
    }
    None
}

fn format_managed_reference(catalog_uuid: &str, owner_uuid: &str, entry_uuid: &str) -> String {
    format!("{MANAGED_REFERENCE_PREFIX}{catalog_uuid}/{owner_uuid}/{entry_uuid}")
}

fn parse_managed_owner_uuid<'a>(
    reference: &'a str,
    expected_catalog_uuid: &str,
) -> Option<&'a str> {
    let rest = reference.strip_prefix(MANAGED_REFERENCE_PREFIX)?;
    let mut parts = rest.split('/');
    let catalog = parts.next()?;
    let owner = parts.next()?;
    let entry = parts.next()?;
    if parts.next().is_some()
        || catalog != expected_catalog_uuid
        || owner.is_empty()
        || entry.is_empty()
    {
        return None;
    }
    Some(owner)
}

fn random_uuid_v4() -> String {
    let mut bytes: [u8; 16] = rand::random();
    bytes[6] = (bytes[6] & 0x0f) | 0x40;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    let hex = format!("{:032x}", u128::from_be_bytes(bytes));
    format!(
        "{}-{}-{}-{}-{}",
        &hex[..8],
        &hex[8..12],
        &hex[12..16],
        &hex[16..20],
        &hex[20..]
    )
}

fn rollback_sync(store: &SecretStore, refs: &[String]) {
    for reference in refs {
        if !is_managed_reference(reference) {
            continue;
        }
        if let Err(error) = store.remove(SecretNamespace::Managed, reference) {
            tracing::warn!(
                reference = %reference,
                %error,
                "failed to remove managed secret entry during cleanup"
            );
        }
    }
}

fn collect_managed_refs_from_value(value: &Value, refs: &mut BTreeSet<String>) {
    match value {
        Value::Object(map) => {
            if map.get("kind").and_then(Value::as_str) == Some("store")
                && let Some(reference) = map.get("reference").and_then(Value::as_str)
                && is_managed_reference(reference)
            {
                refs.insert(reference.to_owned());
            }
            for child in map.values() {
                collect_managed_refs_from_value(child, refs);
            }
        }
        Value::Array(items) => {
            for item in items {
                collect_managed_refs_from_value(item, refs);
            }
        }
        _ => {}
    }
}

//--------------------------------------------------------------------------------------------------
// Tests
//--------------------------------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use std::{fs, time::Duration};

    use microsandbox_types::{
        HostPattern, SecretEntry, SecretSource, SecretSubstitution, SecretsConfig,
        SecretsConfigPatch,
    };
    use tokio::time::{Instant, sleep};
    use zeroize::Zeroizing;

    use super::{
        StagedManagedSecrets, collect_managed_refs_from_config, collect_managed_refs_from_json,
        format_managed_reference, parse_managed_owner_uuid, random_uuid_v4,
        reject_caller_managed_refs_in_config, stage_secret_entries,
        sync_caller_config_override_secrets,
    };
    use crate::{
        sandbox::{SandboxConfig, SandboxConfigPatch},
        secret_store::backend::{SecretNamespace, SecretStore, is_managed_reference},
    };

    fn literal_entry(env_var: &str, value: &str) -> SecretEntry {
        SecretEntry {
            env_var: env_var.into(),
            value: Zeroizing::new(value.into()),
            source: None,
            placeholder: format!("$MSB_{env_var}"),
            allowed_hosts: vec![HostPattern::Exact("example.com".into())],
            substitution: SecretSubstitution::default(),
            passthrough_hosts: Vec::new(),
            violation_action: None,
            require_tls_identity: true,
        }
    }

    #[test]
    fn stages_literals_and_clones_managed_refs_for_branch_independently() {
        let dir = tempfile::tempdir().unwrap();
        let store = SecretStore::file(dir.path().join("secrets"));
        let catalog = random_uuid_v4();
        let parent_owner = random_uuid_v4();
        let child_owner = random_uuid_v4();

        let mut parent_entries = vec![
            literal_entry("API_KEY", "super-secret-literal"),
            SecretEntry {
                source: Some(SecretSource::env("HOST_ENV_VAR")),
                ..literal_entry("ENV_KEY", "")
            },
            SecretEntry {
                source: Some(SecretSource::store("team/shared")),
                ..literal_entry("USER_STORE_KEY", "")
            },
        ];

        stage_secret_entries(&store, &catalog, &parent_owner, &mut parent_entries, false).unwrap();

        assert!(parent_entries[0].value.is_empty());
        let parent_ref = match &parent_entries[0].source {
            Some(SecretSource::Store { reference }) => reference.clone(),
            other => panic!("expected managed store ref, got {other:?}"),
        };
        assert!(is_managed_reference(&parent_ref));
        assert_eq!(
            parse_managed_owner_uuid(&parent_ref, &catalog),
            Some(parent_owner.as_str())
        );
        assert_eq!(
            store.resolve_reference(&parent_ref).unwrap().as_str(),
            "super-secret-literal"
        );
        // Env and user-owned Store references stay untouched.
        assert_eq!(
            parent_entries[1].source,
            Some(SecretSource::env("HOST_ENV_VAR"))
        );
        assert_eq!(
            parent_entries[2].source,
            Some(SecretSource::store("team/shared"))
        );

        // Branch clones managed refs into fresh child-owned refs while keeping user/env refs.
        let mut child_entries = parent_entries.clone();
        stage_secret_entries(&store, &catalog, &child_owner, &mut child_entries, true).unwrap();
        let child_ref = match &child_entries[0].source {
            Some(SecretSource::Store { reference }) => reference.clone(),
            other => panic!("expected cloned managed store ref, got {other:?}"),
        };
        assert_ne!(child_ref, parent_ref);
        assert_eq!(
            parse_managed_owner_uuid(&child_ref, &catalog),
            Some(child_owner.as_str())
        );
        assert_eq!(
            store.resolve_reference(&child_ref).unwrap().as_str(),
            "super-secret-literal"
        );

        // Removing the parent's managed entry does not break the child.
        store.remove(SecretNamespace::Managed, &parent_ref).unwrap();
        assert!(store.resolve_reference(&parent_ref).is_err());
        assert_eq!(
            store.resolve_reference(&child_ref).unwrap().as_str(),
            "super-secret-literal"
        );
    }

    #[test]
    fn syncs_caller_config_overrides_and_rejects_caller_managed_refs() {
        let mut config = SandboxConfig::default();
        let managed_ref = format_managed_reference("cat", "owner", "entry");
        let entry = SecretEntry {
            source: Some(SecretSource::store(&managed_ref)),
            ..literal_entry("API_KEY", "")
        };
        config.spec.network.secrets = Some(SecretsConfig {
            secrets: vec![entry],
            ..Default::default()
        });
        assert!(reject_caller_managed_refs_in_config(&config).is_err());

        let mut overrides = SandboxConfigPatch::new();
        overrides.spec.network.secrets = Some(
            SecretsConfigPatch::new().secrets(vec![literal_entry("API_KEY", "raw-plaintext")]),
        );
        config.caller_config_overrides = Some(Box::new(overrides));

        sync_caller_config_override_secrets(&mut config);
        let resolved_json = serde_json::to_string(&config).unwrap();
        let overrides_json = config
            .caller_config_overrides_json(&resolved_json)
            .unwrap()
            .unwrap();
        assert!(!resolved_json.contains("raw-plaintext"));
        assert!(!overrides_json.contains("raw-plaintext"));
        assert!(overrides_json.contains(&managed_ref));

        let from_config = collect_managed_refs_from_config(&config);
        let from_json = collect_managed_refs_from_json(&resolved_json);
        let from_overrides = collect_managed_refs_from_json(&overrides_json);
        assert_eq!(from_config.len(), 1);
        assert!(from_config.contains(&managed_ref));
        assert_eq!(from_json, from_config);
        assert_eq!(from_overrides, from_config);
    }

    #[test]
    fn rolls_back_earlier_staged_entries_when_a_later_entry_fails() {
        let dir = tempfile::tempdir().unwrap();
        let secrets_dir = dir.path().join("secrets");
        let store = SecretStore::file(secrets_dir.clone());
        let catalog = random_uuid_v4();
        let owner = random_uuid_v4();

        let mut entries = vec![
            literal_entry("FIRST_KEY", "first-secret"),
            SecretEntry {
                source: Some(SecretSource::env("CONFLICTING_ENV")),
                ..literal_entry("SECOND_KEY", "second-secret")
            },
        ];

        let err = stage_secret_entries(&store, &catalog, &owner, &mut entries, false)
            .unwrap_err()
            .to_string();
        assert!(err.contains("mutually exclusive"));

        let managed_dir = secrets_dir.join("managed");
        let remaining = fs::read_dir(&managed_dir).map(|rd| rd.count()).unwrap_or(0);
        assert_eq!(remaining, 0);
    }

    #[tokio::test]
    async fn drop_rolls_back_armed_staged_managed_secrets_on_cancellation() {
        let dir = tempfile::tempdir().unwrap();
        let secrets_dir = dir.path().join("secrets");
        let store = SecretStore::file(secrets_dir.clone());
        let reference =
            format_managed_reference(&random_uuid_v4(), &random_uuid_v4(), &random_uuid_v4());
        store
            .set(SecretNamespace::Managed, &reference, b"cancel-me")
            .unwrap();
        assert!(store.resolve_reference(&reference).is_ok());

        let staged = StagedManagedSecrets {
            store: Some(store.clone()),
            references: vec![reference.clone()],
        };
        drop(staged);

        // Wait briefly for the spawned Drop rollback task to remove the entry.
        let deadline = Instant::now() + Duration::from_secs(2);
        while store.resolve_reference(&reference).is_ok() && Instant::now() < deadline {
            sleep(Duration::from_millis(10)).await;
        }
        assert!(store.resolve_reference(&reference).is_err());
    }

    #[test]
    fn fork_many_template_materialization_survives_parent_secret_deletion() {
        let dir = tempfile::tempdir().unwrap();
        let store = SecretStore::file(dir.path().join("secrets"));
        let catalog = random_uuid_v4();
        let parent_owner = random_uuid_v4();
        let child_owner = random_uuid_v4();

        let mut parent_entries = vec![literal_entry("API_KEY", "branch-batch-secret")];
        stage_secret_entries(&store, &catalog, &parent_owner, &mut parent_entries, false).unwrap();
        let parent_ref = match &parent_entries[0].source {
            Some(SecretSource::Store { reference }) => reference.clone(),
            other => panic!("expected managed ref, got {other:?}"),
        };

        // Simulate prepare_branch eagerly resolving parent's managed entry into template memory.
        let mut child_entries = parent_entries.clone();
        child_entries[0].value = store.resolve_reference(&parent_ref).unwrap();
        child_entries[0].source = None;

        // Parent deletes its managed secret before queued sibling starts.
        store.remove(SecretNamespace::Managed, &parent_ref).unwrap();
        assert!(store.resolve_reference(&parent_ref).is_err());

        // Queued sibling still stages its own independent managed secret cleanly.
        let child_staged =
            stage_secret_entries(&store, &catalog, &child_owner, &mut child_entries, true).unwrap();
        assert_eq!(child_staged.len(), 1);
        assert_ne!(child_staged[0], parent_ref);
        assert!(child_entries[0].value.is_empty());
        assert_eq!(
            store.resolve_reference(&child_staged[0]).unwrap().as_str(),
            "branch-batch-secret"
        );
    }
}
