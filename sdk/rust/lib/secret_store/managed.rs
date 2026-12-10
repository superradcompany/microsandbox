//! SDK-managed secret lifecycle: auto-storing literal secrets, cloning for branch, rollback, and cleanup.

use std::{
    collections::BTreeMap,
    iter, mem,
    path::{Path, PathBuf},
    thread,
};

use microsandbox_runtime::maintenance;
use microsandbox_types::{SandboxModificationPatch, SecretEntry, SecretSource};
use tokio::{runtime::Handle, task};
use zeroize::Zeroizing;

use super::{
    backend::{MANAGED_REFERENCE_PREFIX, SecretNamespace, SecretStore},
    managed_refs::ManagedSecretRefs,
};
use crate::{MicrosandboxError, MicrosandboxResult, context::LocalContext, sandbox::SandboxConfig};

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

/// Newly staged SDK-managed secret entries that roll back if SQLite commit fails or is cancelled.
pub(crate) struct StagedManagedSecrets {
    store: Option<SecretStore>,
    references: Vec<String>,
}

/// Host store adapter for SDK-managed secret entries (`msb-managed/...`).
#[derive(Debug, Clone)]
pub(crate) struct ManagedSecretStore {
    store: SecretStore,
}

/// Local-context-bound facade for staging, cloning, and cleaning up SDK-managed secrets.
#[derive(Clone, Copy)]
pub(crate) struct LocalManagedSecrets<'a> {
    pub(super) local: &'a LocalContext,
}

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

impl StagedManagedSecrets {
    /// Create a staged set armed to roll back `references` in `store` on drop or explicit rollback.
    pub(super) fn new(store: SecretStore, references: Vec<String>) -> Self {
        Self {
            store: Some(store),
            references,
        }
    }

    /// Create an empty staged set that performs no store writes or cleanup.
    pub(crate) const fn empty() -> Self {
        Self {
            store: None,
            references: Vec::new(),
        }
    }

    /// Arm an additional freshly minted managed reference before writing it to the store.
    pub(super) fn push(&mut self, reference: String) {
        self.references.push(reference);
    }

    /// References currently armed for rollback.
    pub(crate) fn references(&self) -> &[String] {
        &self.references
    }

    /// Disarm rollback once SQLite owns the references.
    pub(crate) fn disarm(&mut self) {
        self.references.clear();
    }

    /// Best-effort synchronous rollback for blocking worker paths so cleanup completes before
    /// returning an error.
    pub(super) fn rollback_sync(mut self) {
        let Some(store) = self.store.take() else {
            return;
        };
        let references = mem::take(&mut self.references);
        if references.is_empty() {
            return;
        }

        ManagedSecretStore::new(store).remove_sync(&references);
    }

    /// Best-effort delete all newly staged managed entries after an uncommitted failure.
    pub(crate) async fn rollback(mut self) {
        let Some(store) = self.store.take() else {
            return;
        };
        let references = mem::take(&mut self.references);

        ManagedSecretStore::new(store).delete(references).await;
    }
}

impl ManagedSecretStore {
    /// Wrap a configured [`SecretStore`] for managed-secret operations.
    pub(crate) fn new(store: SecretStore) -> Self {
        Self { store }
    }

    /// Construct a managed store scoped to an explicit `secrets/` directory.
    pub(crate) fn from_env_with_secrets_dir(secrets_dir: PathBuf) -> MicrosandboxResult<Self> {
        let store = SecretStore::from_env_with_secrets_dir(secrets_dir)?;
        Ok(Self { store })
    }

    /// Best-effort delete managed secret entries rooted at an explicit `secrets_dir`.
    pub(crate) async fn cleanup_at(secrets_dir: PathBuf, refs: ManagedSecretRefs) {
        if refs.is_empty() {
            return;
        }

        let refs = refs.into_vec();
        match Self::from_env_with_secrets_dir(secrets_dir) {
            Ok(managed) => managed.delete(refs).await,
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
    pub(crate) async fn delete(self, refs: Vec<String>) {
        if refs.is_empty() {
            return;
        }

        let _ = task::spawn_blocking(move || {
            self.remove_sync(&refs);
        })
        .await;
    }

    fn remove_sync(&self, refs: &[String]) {
        for reference in refs {
            if !SecretStore::is_managed_reference(reference) {
                continue;
            }
            if let Err(error) = self.store.remove(SecretNamespace::Managed, reference) {
                tracing::warn!(
                    reference = %reference,
                    %error,
                    "failed to remove managed secret entry during cleanup"
                );
            }
        }
    }

    fn stage_entries(
        &self,
        catalog_uuid: &str,
        owner_uuid: &str,
        entries: &mut [SecretEntry],
        is_branch: bool,
    ) -> MicrosandboxResult<Vec<String>> {
        let mut staged = Vec::new();

        for entry in entries.iter_mut() {
            if !entry.value.is_empty() {
                if entry.source.is_some() {
                    self.remove_sync(&staged);
                    return Err(MicrosandboxError::InvalidConfig(format!(
                        "secret {}: value and source are mutually exclusive",
                        entry.env_var
                    )));
                }

                let reference =
                    format_managed_reference(catalog_uuid, owner_uuid, &random_uuid_v4());
                // Track the fresh UUID reference before writing so rollback removes any entry left
                // behind if `set` fails after publishing (for example on directory sync).
                staged.push(reference.clone());

                if let Err(error) =
                    self.store
                        .set(SecretNamespace::Managed, &reference, entry.value.as_bytes())
                {
                    self.remove_sync(&staged);
                    return Err(MicrosandboxError::Custom(format!(
                        "failed to store secret `{}` in host secret store: {error}",
                        entry.env_var
                    )));
                }

                entry.value = Zeroizing::new(String::new());
                entry.source = Some(SecretSource::store(reference));
            } else if is_branch
                && let Some(SecretSource::Store { reference }) = &entry.source
                && SecretStore::is_managed_reference(reference)
            {
                let value = match self.store.resolve_reference(reference) {
                    Ok(value) => value,
                    Err(error) => {
                        self.remove_sync(&staged);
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
                    self.store
                        .set(SecretNamespace::Managed, &child_reference, value.as_bytes())
                {
                    self.remove_sync(&staged);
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
}

impl<'a> LocalManagedSecrets<'a> {
    /// Construct a managed-secret coordinator bound to `local`.
    pub(crate) const fn new(local: &'a LocalContext) -> Self {
        Self { local }
    }

    /// Resolve inherited `msb-managed/` entries on a branch template into in-memory literal values
    /// during branch preparation so concurrent `fork_many` siblings do not race parent rotation or
    /// deletion. Each child later stages its own fresh `msb-managed/` entries before inserting its
    /// SQLite row.
    pub(crate) async fn materialize_branch(
        &self,
        config: &mut SandboxConfig,
    ) -> MicrosandboxResult<()> {
        let has_managed = config.spec.network.secrets.as_ref().is_some_and(|secrets| {
            secrets.secrets.iter().any(|entry| {
                matches!(
                    &entry.source,
                    Some(SecretSource::Store { reference }) if SecretStore::is_managed_reference(reference)
                )
            })
        });
        if !has_managed {
            return Ok(());
        }

        let store = self.local.secret_store()?;
        let alternate = self.local.alternate_secret_store(store.mode());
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
                    && SecretStore::is_managed_reference(reference)
                {
                    let value = store
                        .resolve_reference_with_hint(reference, alternate.as_ref())
                        .map_err(|error| {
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
    pub(crate) async fn stage_create(
        &self,
        config: &mut SandboxConfig,
        is_branch: bool,
    ) -> MicrosandboxResult<StagedManagedSecrets> {
        ManagedSecretRefs::verify_create_inputs(config, is_branch)?;
        if !config_needs_managed_staging(config, is_branch) {
            return Ok(StagedManagedSecrets::empty());
        }

        let managed = ManagedSecretStore::new(self.local.secret_store()?);
        let catalog_uuid = self.local.catalog_uuid().await?;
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
                managed.stage_entries(&catalog_uuid, &owner_uuid, &mut entries, is_branch)?;
            Ok::<_, MicrosandboxError>((
                entries,
                StagedManagedSecrets {
                    store: Some(managed.store),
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
    pub(crate) async fn stage_modify(
        &self,
        existing_config: &SandboxConfig,
        existing_active: Option<&SandboxConfig>,
        patch: &mut SandboxModificationPatch,
    ) -> MicrosandboxResult<StagedManagedSecrets> {
        ManagedSecretRefs::verify_patch(patch)?;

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

        let store = self.local.secret_store()?;
        let catalog_uuid = self.local.catalog_uuid().await?;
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

                let reference =
                    format_managed_reference(&catalog_uuid, &owner_uuid, &random_uuid_v4());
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

    /// Best-effort delete managed secret entries using this local context's configured store.
    pub(crate) async fn cleanup(&self, refs: ManagedSecretRefs) {
        if refs.is_empty() {
            return;
        }

        let refs = refs.into_vec();
        match self.local.secret_store() {
            Ok(store) => ManagedSecretStore::new(store).delete(refs).await,
            Err(error) => {
                tracing::warn!(
                    count = refs.len(),
                    %error,
                    "failed to open host secret store while cleaning up managed secrets"
                );
            }
        }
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

        let managed = ManagedSecretStore::new(store);
        if let Ok(handle) = Handle::try_current() {
            handle.spawn_blocking(move || managed.remove_sync(&references));
        } else {
            let _ = thread::Builder::new()
                .name("msb-secret-rollback".into())
                .spawn(move || managed.remove_sync(&references));
        }
    }
}

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

/// Register the SDK's managed-secret cleaner with `microsandbox_runtime::maintenance`.
#[doc(hidden)]
pub fn register_runtime_secret_cleaner() {
    maintenance::register_managed_secret_cleaner(cleanup_managed_refs_sync);
}

//--------------------------------------------------------------------------------------------------
// Functions: Helpers
//--------------------------------------------------------------------------------------------------

/// Best-effort synchronous cleanup invoked by runtime maintenance hooks.
fn cleanup_managed_refs_sync(secrets_dir: &Path, refs: Vec<String>) {
    if refs.is_empty() {
        return;
    }

    match ManagedSecretStore::from_env_with_secrets_dir(secrets_dir.to_path_buf()) {
        Ok(managed) => managed.remove_sync(&refs),
        Err(error) => {
            tracing::warn!(
                count = refs.len(),
                %error,
                "failed to open host secret store while cleaning up managed secrets"
            );
        }
    }
}

fn config_needs_managed_staging(config: &SandboxConfig, is_branch: bool) -> bool {
    let spec_needs = config.spec.network.secrets.as_ref().is_some_and(|secrets| {
        secrets.secrets.iter().any(|entry| {
            !entry.value.is_empty()
                || (is_branch
                    && matches!(
                        &entry.source,
                        Some(SecretSource::Store { reference }) if SecretStore::is_managed_reference(reference)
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

pub(super) fn sync_caller_config_override_secrets(config: &mut SandboxConfig) {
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
    let Some(existing) = secrets_patch.get_secrets() else {
        return;
    };

    let updated: Vec<SecretEntry> = existing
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

pub(super) fn existing_owner_uuid(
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

pub(super) fn format_managed_reference(
    catalog_uuid: &str,
    owner_uuid: &str,
    entry_uuid: &str,
) -> String {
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

pub(super) fn random_uuid_v4() -> String {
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
        ManagedSecretRefs, ManagedSecretStore, StagedManagedSecrets, format_managed_reference,
        parse_managed_owner_uuid, random_uuid_v4, sync_caller_config_override_secrets,
    };
    use crate::{
        sandbox::{SandboxConfig, SandboxConfigPatch},
        secret_store::backend::{SecretNamespace, SecretStore},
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
            require_tls_identity: false,
        }
    }

    #[test]
    fn stages_literals_and_clones_managed_refs_for_branch_independently() {
        let dir = tempfile::tempdir().unwrap();
        let store = SecretStore::file(dir.path().join("secrets"));
        let managed = ManagedSecretStore::new(store.clone());
        let catalog = random_uuid_v4();
        let owner_a = random_uuid_v4();
        let owner_b = random_uuid_v4();

        let mut parent_entries = vec![
            literal_entry("API_KEY", "super-secret-literal"),
            SecretEntry {
                value: Zeroizing::new(String::new()),
                source: Some(SecretSource::env("HOST_ENV")),
                ..literal_entry("ENV_KEY", "")
            },
        ];

        let staged_parent = managed
            .stage_entries(&catalog, &owner_a, &mut parent_entries, false)
            .unwrap();
        assert_eq!(staged_parent.len(), 1);
        assert!(parent_entries[0].value.is_empty());

        let parent_ref = match &parent_entries[0].source {
            Some(SecretSource::Store { reference }) => reference.clone(),
            other => panic!("expected Store source, got {other:?}"),
        };
        assert!(SecretStore::is_managed_reference(&parent_ref));
        assert_eq!(
            parse_managed_owner_uuid(&parent_ref, &catalog),
            Some(owner_a.as_str())
        );
        assert_eq!(
            store.resolve_reference(&parent_ref).unwrap().as_str(),
            "super-secret-literal"
        );
        assert_eq!(
            parent_entries[1].source,
            Some(SecretSource::env("HOST_ENV"))
        );

        // Branching clones the managed entry into a fresh child-owned reference.
        let mut child_entries = parent_entries.clone();
        let staged_child = managed
            .stage_entries(&catalog, &owner_b, &mut child_entries, true)
            .unwrap();
        assert_eq!(staged_child.len(), 1);

        let child_ref = match &child_entries[0].source {
            Some(SecretSource::Store { reference }) => reference.clone(),
            other => panic!("expected cloned Store source, got {other:?}"),
        };
        assert_ne!(child_ref, parent_ref);
        assert_eq!(
            parse_managed_owner_uuid(&child_ref, &catalog),
            Some(owner_b.as_str())
        );

        // Removing parent's entry leaves child's entry intact.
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
        let managed_ref =
            format_managed_reference(&random_uuid_v4(), &random_uuid_v4(), &random_uuid_v4());
        let normalized_entry = SecretEntry {
            value: Zeroizing::new(String::new()),
            source: Some(SecretSource::store(managed_ref.clone())),
            ..literal_entry("API_KEY", "")
        };
        config.spec.network.secrets = Some(SecretsConfig {
            secrets: vec![normalized_entry],
            ..Default::default()
        });

        let mut overrides = SandboxConfigPatch::default();
        overrides.spec.network.secrets = Some(
            SecretsConfigPatch::default()
                .replace_secrets(vec![literal_entry("API_KEY", "raw-plaintext-sentinel")]),
        );
        config.caller_config_overrides = Some(Box::new(overrides));

        sync_caller_config_override_secrets(&mut config);

        let resolved_json = serde_json::to_string(&config).unwrap();
        let overrides_json = config
            .caller_config_overrides_json(&resolved_json)
            .unwrap()
            .unwrap();
        assert!(!resolved_json.contains("raw-plaintext-sentinel"));
        assert!(!overrides_json.contains("raw-plaintext-sentinel"));
        assert!(overrides_json.contains(&managed_ref));

        let refs = ManagedSecretRefs::from_config(&config);
        assert_eq!(refs.len(), 1);
        assert!(refs.contains(&managed_ref));

        let json_refs = ManagedSecretRefs::from_json(&overrides_json);
        assert_eq!(json_refs.len(), 1);
        assert!(json_refs.contains(&managed_ref));

        assert!(ManagedSecretRefs::verify_create_inputs(&config, false).is_err());
    }

    #[test]
    fn rolls_back_earlier_staged_entries_when_a_later_entry_fails() {
        let dir = tempfile::tempdir().unwrap();
        let secrets_dir = dir.path().join("secrets");
        let managed = ManagedSecretStore::new(SecretStore::file(secrets_dir.clone()));
        let catalog = random_uuid_v4();
        let owner = random_uuid_v4();

        let mut entries = vec![
            literal_entry("FIRST_KEY", "first-secret"),
            SecretEntry {
                source: Some(SecretSource::env("CONFLICTING_ENV")),
                ..literal_entry("SECOND_KEY", "second-secret")
            },
        ];

        let err = managed
            .stage_entries(&catalog, &owner, &mut entries, false)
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
        let managed = ManagedSecretStore::new(store.clone());
        let catalog = random_uuid_v4();
        let parent_owner = random_uuid_v4();
        let child_owner = random_uuid_v4();

        let mut parent_entries = vec![literal_entry("API_KEY", "branch-batch-secret")];
        managed
            .stage_entries(&catalog, &parent_owner, &mut parent_entries, false)
            .unwrap();
        let parent_ref = match &parent_entries[0].source {
            Some(SecretSource::Store { reference }) => reference.clone(),
            other => panic!("expected managed ref, got {other:?}"),
        };

        // Simulate prepare_branch eagerly resolving parent's managed entry into template memory.
        let mut child_entries = parent_entries.clone();
        child_entries[0].value = store.resolve_reference(&parent_ref).unwrap();
        child_entries[0].source = None;

        // Parent is deleted before the queued fork_many child runs create_sandbox.
        store.remove(SecretNamespace::Managed, &parent_ref).unwrap();
        assert!(store.resolve_reference(&parent_ref).is_err());

        // Child still stages its own managed secret cleanly from the materialized literal.
        let staged = managed
            .stage_entries(&catalog, &child_owner, &mut child_entries, true)
            .unwrap();
        assert_eq!(staged.len(), 1);
        assert!(child_entries[0].value.is_empty());
        assert_eq!(
            store.resolve_reference(&staged[0]).unwrap().as_str(),
            "branch-batch-secret"
        );
    }
}
