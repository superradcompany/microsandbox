//! Dispatch for configurations from previous versions stored in the local SQLite database.

use sea_orm::{ConnectionTrait, DatabaseBackend, DbErr, Statement};
use semver::Version;
use serde_json::Value;

use crate::compat;

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

/// Check or rewrite sandbox `config` and `active_config` for a target release.
/// Call inside the caller's rollback transaction when rewriting records; this
/// function does not start or commit a transaction. Targets requiring only
/// representability checks can use a read-only connection.
pub async fn prepare<C: ConnectionTrait>(db: &C, version: &Version) -> Result<(), DbErr> {
    if !requires_downgrade(version) {
        return Ok(());
    }
    let columns = db
        .query_all_raw(Statement::from_string(
            DatabaseBackend::Sqlite,
            "PRAGMA table_info(sandbox)",
        ))
        .await?;
    for column in ["config", "active_config"] {
        if !columns.iter().any(|row| {
            row.try_get::<String>("", "name")
                .is_ok_and(|name| name == column)
        }) {
            continue;
        }
        let rows = db
            .query_all_raw(Statement::from_string(
                DatabaseBackend::Sqlite,
                format!("SELECT id, {column} AS payload FROM sandbox WHERE {column} IS NOT NULL"),
            ))
            .await?;
        for row in rows {
            let id: i64 = row.try_get("", "id")?;
            let raw: String = row.try_get("", "payload")?;
            let encoded = to_previous_version(&raw, version).map_err(|reason| {
                DbErr::Custom(format!(
                    "secret_config_downgrade_unrepresentable: sandbox {id} {column}: {reason}"
                ))
            })?;
            if let Some(encoded) = encoded {
                if !requires_rewrite(version) {
                    return Err(DbErr::Custom(
                        "read-only compatibility check requested a configuration rewrite".into(),
                    ));
                }
                db.execute_raw(Statement::from_sql_and_values(
                    DatabaseBackend::Sqlite,
                    format!("UPDATE sandbox SET {column} = ? WHERE id = ?"),
                    [encoded.into(), id.into()],
                ))
                .await?;
            }
        }
    }
    if columns.iter().any(|row| {
        row.try_get::<String>("", "name")
            .is_ok_and(|name| name == "caller_config_overrides")
    }) {
        let rows = db
            .query_all_raw(Statement::from_string(
                DatabaseBackend::Sqlite,
                "SELECT id, caller_config_overrides AS payload FROM sandbox WHERE caller_config_overrides IS NOT NULL",
            ))
            .await?;
        for row in rows {
            let id: i64 = row.try_get("", "id")?;
            let raw: String = row.try_get("", "payload")?;
            check_caller_overrides(&raw, version).map_err(|reason| {
                DbErr::Custom(format!(
                    "secret_config_downgrade_unrepresentable: sandbox {id} caller_config_overrides: {reason}"
                ))
            })?;
        }
    }
    Ok(())
}

/// Convert supported saved formats from previous versions without dropping unknown fields.
pub fn to_current(value: &mut Value) -> Result<(), &'static str> {
    compat::v0_6_5::config::to_current(value)?;
    compat::v0_5_0::secrets::to_current(value)
}

/// Prepare a saved configuration for a previous contract.
/// Returns `None` when the original bytes already work; rejects lossy conversions.
pub fn to_previous_version(raw: &str, version: &Version) -> Result<Option<String>, &'static str> {
    // Candidates from v0.8.5 on differ from this release only in what is rejected below.
    if !version.pre.is_empty() && predates_store_secret_sources(version) {
        return Err("saved-config compatibility requires a stable release version");
    }
    if matches!(
        (version.major, version.minor, version.patch),
        (0, 6, _) | (0, 7, _) | (0, 8, 0..=1)
    ) {
        reject_isolated_image_cache_dir(raw)?;
    }
    if predates_store_secret_sources(version) {
        reject_store_secret_sources(raw)?;
    }
    if requires_downgrade(version) {
        reject_mount_cache_always(raw)?;
    }
    match (version.major, version.minor, version.patch) {
        (0, 6, patch) => to_v0_6(raw, patch),
        (0, 7, 0..=2) => compat::v0_7_0::secrets::to_previous_version(raw),
        (0, 7, 3..=6) => compat::v0_7_3::secrets::to_previous_version(raw),
        _ => Ok(None),
    }
}

/// Whether this destination requires saved-config conversion or representability checks.
/// Installation support and downgrade floors are checked by the caller.
pub fn requires_downgrade(version: &Version) -> bool {
    matches!(
        (version.major, version.minor, version.patch),
        (0, 6, _) | (0, 7, _) | (0, 8, 0..=7)
    )
}

/// Whether compatibility preparation for this destination can rewrite saved records.
pub fn requires_rewrite(version: &Version) -> bool {
    matches!((version.major, version.minor), (0, 6))
}

fn predates_store_secret_sources(version: &Version) -> bool {
    matches!(
        (version.major, version.minor, version.patch),
        (0, 6, _) | (0, 7, _) | (0, 8, 0..=4)
    )
}

fn reject_isolated_image_cache_dir(raw: &str) -> Result<(), &'static str> {
    let value: Value = serde_json::from_str(raw).map_err(|_| "invalid configuration JSON")?;
    if value
        .get("image_cache_dir")
        .is_some_and(|entry| !entry.is_null())
    {
        return Err("isolated image cache directories require v0.8.2 or later");
    }
    Ok(())
}

// `auto` is what every release does, so only `always` is lost by an older reader.
fn reject_mount_cache_always(raw: &str) -> Result<(), &'static str> {
    let value: Value = serde_json::from_str(raw).map_err(|_| "invalid configuration JSON")?;
    // Saved configurations and caller overrides are checked alike: a later start can
    // resolve the overrides again.
    let requested = ["/mounts", "/caller_config_overrides/spec/mounts"]
        .into_iter()
        .filter_map(|path| value.pointer(path))
        .any(value_has_mount_cache_always);
    if requested {
        return Err("mount cache=always requires v0.8.8 or later");
    }
    Ok(())
}

fn value_has_mount_cache_always(value: &Value) -> bool {
    match value {
        Value::Object(map) => {
            value.pointer("/options/cache").and_then(Value::as_str) == Some("always")
                || map.values().any(value_has_mount_cache_always)
        }
        Value::Array(items) => items.iter().any(value_has_mount_cache_always),
        _ => false,
    }
}

fn reject_store_secret_sources(raw: &str) -> Result<(), &'static str> {
    let value: Value = serde_json::from_str(raw).map_err(|_| "invalid configuration JSON")?;
    let secret_uses_store = value.pointer("/network/secrets").is_some_and(|secrets| {
        secrets
            .get("secrets")
            .or_else(|| secrets.get("entries"))
            .and_then(Value::as_array)
            .is_some_and(|entries| {
                entries.iter().any(|entry| {
                    entry
                        .get("source")
                        .and_then(|source| source.get("kind"))
                        .and_then(Value::as_str)
                        == Some("store")
                })
            })
    });
    let proxy_uses_store = value
        .pointer("/network/outbound_proxy/credentials/password/kind")
        .and_then(Value::as_str)
        == Some("store");
    if secret_uses_store || proxy_uses_store {
        return Err("host secret store references require v0.8.5 or later");
    }
    Ok(())
}

fn value_has_store_source(value: &Value) -> bool {
    match value {
        Value::Object(map) => {
            if map.get("kind").and_then(Value::as_str) == Some("store")
                && map.get("reference").and_then(Value::as_str).is_some()
            {
                return true;
            }
            map.values().any(value_has_store_source)
        }
        Value::Array(items) => items.iter().any(value_has_store_source),
        _ => false,
    }
}

fn check_caller_overrides(raw: &str, version: &Version) -> Result<(), &'static str> {
    if predates_store_secret_sources(version) {
        reject_store_secret_sources_in_caller_overrides(raw)?;
    }
    reject_mount_cache_always(raw)
}

fn reject_store_secret_sources_in_caller_overrides(raw: &str) -> Result<(), &'static str> {
    let value: Value = serde_json::from_str(raw).map_err(|_| "invalid configuration JSON")?;
    let Some(overrides) = value.get("caller_config_overrides") else {
        return Ok(());
    };
    let secret_uses_store = overrides
        .pointer("/network/secrets")
        .is_some_and(value_has_store_source);
    let proxy_uses_store = overrides
        .pointer("/network/outbound_proxy")
        .is_some_and(value_has_store_source);
    if secret_uses_store || proxy_uses_store {
        return Err("host secret store references require v0.8.5 or later");
    }
    Ok(())
}

// Secret source references arrived in v0.6.4; the policy shape predates v0.6.
fn to_v0_6(raw: &str, target_patch: u64) -> Result<Option<String>, &'static str> {
    let value: Value = serde_json::from_str(raw).map_err(|_| "invalid configuration JSON")?;
    if target_patch < 4
        && let Some(secrets) = value.pointer("/network/secrets")
        && secrets
            .get("secrets")
            .or_else(|| secrets.get("entries"))
            .and_then(Value::as_array)
            .is_some_and(|entries| {
                entries
                    .iter()
                    .any(|entry| entry.get("source").is_some_and(|source| !source.is_null()))
            })
    {
        return Err("secret source references require v0.6.4 or later");
    }
    let encoded = compat::v0_5_0::secrets::to_previous_version(raw)?;
    if target_patch != 5 {
        return Ok(encoded);
    }
    let input = encoded.as_deref().unwrap_or(raw);
    let mut value: Value = serde_json::from_str(input).map_err(|_| "invalid configuration JSON")?;
    let original = value.clone();
    compat::v0_6_5::config::to_previous_version(&mut value)?;
    if value == original {
        return Ok(encoded);
    }
    serde_json::to_string(&value)
        .map(Some)
        .map_err(|_| "cannot encode configuration JSON")
}

//--------------------------------------------------------------------------------------------------
// Tests
//--------------------------------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use microsandbox_types::compat::v0_5_0::local::secrets;
    use microsandbox_types::{SecretsConfig, compat};

    fn current() -> String {
        serde_json::json!({"name":"keep-name", "labels":{"keep":"value"}, "network":{"secrets":{
            "violation_action":"block-and-log", "secrets":[{
                "env_var":"TOKEN", "value":"synthetic", "placeholder":"$TOKEN",
                "allowed_hosts":[{"exact":"allowed.example"}],
                "substitution":{"headers":false,"query":true,"body":false},
                "passthrough_hosts":[{"exact":"pass.example"}]
            }]
        }}})
        .to_string()
    }

    #[test]
    fn current_rc_needs_no_historical_saved_config_projection() {
        let version = Version::parse("0.8.8-rc.1").unwrap();
        assert!(!requires_downgrade(&version));
        assert!(!requires_rewrite(&version));
        // Earlier candidates only lose `cache=always`; anything else must stay unblocked.
        let version = Version::parse("0.8.5-rc.1").unwrap();
        assert!(!requires_rewrite(&version));
        assert!(to_previous_version("{}", &version).unwrap().is_none());
        let always = r#"{"mounts":[{"type":"Bind","options":{"cache":"always"}}]}"#;
        assert!(to_previous_version(always, &version).is_err());
        assert!(to_previous_version("{}", &Version::parse("0.8.0-rc.1").unwrap()).is_err());
    }

    #[test]
    fn v0_6_5_downgrade_restores_cpu_and_mount_fields_without_losing_settings() {
        let raw = include_str!("../../../../sdk/rust/lib/db/fixtures/config-0.6.5.json");
        let mut value: Value = serde_json::from_str(raw).unwrap();
        value["resources"]["vcpus"] = serde_json::json!(4);
        value["resources"]["max_vcpus"] = serde_json::json!(8);
        value["unrecognized_saved_field"] = serde_json::json!({"keep": true});
        to_current(&mut value).unwrap();
        let encoded = to_previous_version(&value.to_string(), &Version::new(0, 6, 5))
            .unwrap()
            .unwrap();
        let mut previous: Value = serde_json::from_str(&encoded).unwrap();
        assert_eq!(previous["resources"]["vcpus"], 4);
        assert_eq!(previous["resources"]["max_vcpus"], 8);
        assert!(previous["resources"].get("cpus").is_none());
        assert_eq!(previous["mounts"][0]["tmpfs"]["size_mib"], 64);
        // Root-disk rollback still needs this spelling before schema rollback.
        assert!(previous["image"].get("Oci").is_some());
        to_current(&mut previous).unwrap();
        assert_eq!(previous, value);
        assert!(
            to_previous_version(&encoded, &Version::new(0, 6, 5))
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn v0_6_5_downgrade_rejects_unrepresentable_mounts() {
        let raw = serde_json::json!({"mounts":[{"type":"Owned","guest":"/data"}]}).to_string();
        assert!(
            to_previous_version(&raw, &Version::new(0, 6, 5))
                .unwrap_err()
                .contains("mount type")
        );
    }

    #[test]
    fn header_field_scope_is_rejected_for_targets_that_cannot_preserve_it() {
        let targets = (0..=18)
            .map(|patch| Version::new(0, 6, patch))
            .chain((0..=6).map(|patch| Version::new(0, 7, patch)));
        let mut failures = Vec::new();

        for target in targets {
            for entries_key in ["secrets", "entries"] {
                for scopes_key in ["substitution", "injection"] {
                    for headers in [None, Some(true), Some(false)] {
                        for fields in [
                            None,
                            Some(serde_json::json!([])),
                            Some(serde_json::json!(["authorization", "x-api-key"])),
                        ] {
                            let mut scopes = if scopes_key == "injection" {
                                serde_json::json!({"basic_auth": false, "query_params": true, "body": false})
                            } else {
                                serde_json::json!({"query": true, "body": false})
                            };
                            if let Some(headers) = headers {
                                scopes["headers"] = headers.into();
                            }
                            if let Some(fields) = &fields {
                                scopes["header_fields"] = fields.clone();
                            }

                            let raw = serde_json::json!({"network":{"secrets":{entries_key:[{
                                "env_var":"TOKEN", "value":"synthetic", "placeholder":"$TOKEN",
                                "allowed_hosts":[{"exact":"allowed.example"}], scopes_key: scopes
                            }]}}})
                            .to_string();

                            let restricted = headers != Some(false)
                                && fields
                                    .as_ref()
                                    .is_some_and(|fields| !fields.as_array().unwrap().is_empty());

                            let result = to_previous_version(&raw, &target);
                            let case = format!(
                                "{target} {entries_key}/{scopes_key} headers={headers:?} fields={fields:?}"
                            );

                            if restricted {
                                match result {
                                    Err(error) => {
                                        assert!(error.contains("header-field"), "{case}: {error}");
                                        assert!(!error.contains("synthetic"), "{case}: {error}");
                                    }
                                    Ok(_) => {
                                        failures.push(format!("{case}: unsafe downgrade accepted"))
                                    }
                                }
                            } else if let Err(error) = result {
                                failures.push(format!("{case}: safe downgrade rejected: {error}"));
                            }
                        }
                    }
                }
            }
        }

        assert!(failures.is_empty(), "{}", failures.join("\n"));
    }

    #[test]
    fn downgrade_target_gates_cover_releases_before_0_8_8() {
        for version in [
            "0.6.0", "0.6.18", "0.7.0", "0.7.1", "0.7.2", "0.7.3", "0.7.4", "0.7.5", "0.7.6",
            "0.7.7", "0.8.0", "0.8.1", "0.8.2", "0.8.4", "0.8.5", "0.8.7",
        ] {
            assert!(requires_downgrade(&Version::parse(version).unwrap()));
        }
        for version in [
            "0.7.0", "0.7.1", "0.7.2", "0.7.3", "0.7.4", "0.7.5", "0.7.6", "0.7.7", "0.8.0",
            "0.8.1", "0.8.2", "0.8.4", "0.8.5", "0.8.7",
        ] {
            assert!(!requires_rewrite(&Version::parse(version).unwrap()));
        }
        assert!(requires_rewrite(&Version::parse("0.6.18").unwrap()));
        for version in ["0.5.0", "0.8.8", "1.6.0"] {
            assert!(!requires_downgrade(&Version::parse(version).unwrap()));
        }
    }

    #[test]
    fn downgrade_rejects_mount_cache_always_before_0_8_8() {
        let with_cache = |cache: Value| {
            serde_json::json!({
                "name": "cached-sandbox",
                "mounts": [
                    {"type": "Tmpfs", "guest": "/tmp", "options": {}},
                    {"type": "Bind", "host": "/srv", "guest": "/data", "options": {"cache": cache}}
                ]
            })
            .to_string()
        };
        let always = with_cache("always".into());
        for target in ["0.6.18", "0.7.0", "0.7.7", "0.8.0", "0.8.5", "0.8.7"] {
            let target = Version::parse(target).unwrap();
            let err = to_previous_version(&always, &target)
                .expect_err("mount cache=always must block downgrade");
            assert!(err.contains("v0.8.8"), "{target}: {err}");
            // Older releases already behave as `auto`, so nothing is lost.
            for harmless in [with_cache("auto".into()), with_cache(Value::Null)] {
                to_previous_version(&harmless, &target).unwrap();
            }
        }
        assert!(
            to_previous_version(&always, &Version::new(0, 8, 8))
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn downgrade_rejects_store_secret_and_proxy_sources_before_0_8_5() {
        let with_secret_store = serde_json::json!({
            "name": "secret-sandbox",
            "network": {
                "secrets": {
                    "secrets": [{
                        "env_var": "API_KEY",
                        "value": "",
                        "source": {"kind": "store", "reference": "msb-managed/cat/owner/entry"},
                        "placeholder": "$MSB_API_KEY",
                        "allowed_hosts": [{"exact": "api.example.com"}]
                    }]
                }
            }
        })
        .to_string();
        let with_proxy_store = serde_json::json!({
            "name": "proxy-sandbox",
            "network": {
                "outbound_proxy": {
                    "protocol": "socks5",
                    "address": "127.0.0.1:1080",
                    "credentials": {
                        "username": "user",
                        "password": {"kind": "store", "reference": "proxy/prod"}
                    }
                }
            }
        })
        .to_string();

        for raw in [&with_secret_store, &with_proxy_store] {
            for target in [
                "0.6.0", "0.6.4", "0.6.18", "0.7.6", "0.7.7", "0.8.0", "0.8.4",
            ] {
                let err = to_previous_version(raw, &Version::parse(target).unwrap())
                    .expect_err("store secret source must block downgrade");
                assert!(err.contains("v0.8.5"), "{target}: {err}");
            }
            assert!(
                to_previous_version(raw, &Version::new(0, 8, 5))
                    .unwrap()
                    .is_none()
            );
        }
    }

    #[test]
    fn downgrade_rejects_isolated_image_cache_dir_before_0_8_2() {
        let with_cache = serde_json::json!({
            "name": "org-sandbox",
            "image_cache_dir": "/var/lib/msb/cache/orgs/org-a"
        })
        .to_string();
        for target in ["0.6.18", "0.7.6", "0.7.7", "0.8.0", "0.8.1"] {
            let err = to_previous_version(&with_cache, &Version::parse(target).unwrap())
                .expect_err("isolated image_cache_dir must block downgrade");
            assert!(err.contains("v0.8.2"), "{target}: {err}");
        }
        assert!(
            to_previous_version(&with_cache, &Version::new(0, 8, 2))
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn populated_global_fixture_keeps_inheritance_and_overrides_through_downgrade() {
        // Hand-extended released fixture, not a new captured runtime result.
        let raw = include_str!(
            "../../../../sdk/rust/lib/db/fixtures/config-0.6.18-global-passthrough-with-entries.json"
        );
        assert!(
            to_previous_version(raw, &Version::new(0, 6, 18))
                .unwrap()
                .is_none()
        );
        let mut current: Value = serde_json::from_str(raw).unwrap();
        let policy = &mut current["network"]["secrets"];
        secrets::to_current(policy.as_object_mut().unwrap()).unwrap();
        let expected: SecretsConfig = serde_json::from_value(policy.clone()).unwrap();
        let launch = compat::v0_7_0::local::secrets::to_previous_version(&expected);
        let global = microsandbox_types::HostPattern::Exact("example.com".into());
        assert_eq!(launch.secrets[0].passthrough_hosts, vec![global.clone()]);
        assert!(launch.secrets[1].passthrough_hosts.is_empty());
        assert!(launch.secrets[2].passthrough_hosts.contains(&global));
        assert!(launch.secrets[2].passthrough_hosts.contains(
            &microsandbox_types::HostPattern::Exact("entry.example".into())
        ));
        assert!(expected.secrets[0].passthrough_hosts.is_empty());
        let downgraded = to_previous_version(&current.to_string(), &Version::new(0, 6, 18))
            .unwrap()
            .unwrap();
        let mut restored: Value = serde_json::from_str(&downgraded).unwrap();
        secrets::to_current(restored["network"]["secrets"].as_object_mut().unwrap()).unwrap();
        assert_eq!(
            restored["network"]["secrets"],
            serde_json::to_value(expected).unwrap()
        );
    }

    #[test]
    fn released_v0_7_checks_global_defaults_without_mutating_supported_configs() {
        for patch in 0..=6 {
            let target = Version::new(0, 7, patch);
            let raw = current();
            assert!(to_previous_version(&raw, &target).unwrap().is_none());
            for hosts in [serde_json::json!([]), serde_json::json!(["any"])] {
                let mut value: Value = serde_json::from_str(&raw).unwrap();
                value["network"]["secrets"]["passthrough_hosts"] = hosts;

                let result = to_previous_version(&value.to_string(), &target);
                if patch <= 2 {
                    let error = result.unwrap_err();
                    assert!(error.contains("cannot preserve global secret passthrough defaults"));
                    assert!(!error.contains("synthetic"));
                } else {
                    assert!(result.unwrap().is_none());
                }
            }
            let previous = include_str!(
                "../../../../sdk/rust/lib/db/fixtures/config-0.6.18-global-passthrough-with-entries.json"
            );
            if patch <= 2 {
                assert!(to_previous_version(previous, &target).is_err());
            } else {
                assert!(to_previous_version(previous, &target).unwrap().is_none());
            }
        }
    }

    #[test]
    fn conversion_preserves_unrelated_fields_and_explicit_scopes() {
        let mut input: Value = serde_json::from_str(&current()).unwrap();
        input["network"]["secrets"]["secrets"][0]["substitution"]["header_fields"] =
            serde_json::json!([]);
        let raw = input.to_string();
        let encoded = to_previous_version(&raw, &Version::new(0, 6, 18))
            .unwrap()
            .unwrap();
        let value: Value = serde_json::from_str(&encoded).unwrap();
        assert_eq!(value["labels"]["keep"], "value");
        let secret = &value["network"]["secrets"]["secrets"][0];
        assert_eq!(secret["injection"]["headers"], false);
        assert_eq!(secret["injection"]["basic_auth"], false);
        assert_eq!(secret["injection"]["query_params"], true);
        assert!(secret["on_violation"].get("passthrough").is_some());
        assert!(
            to_previous_version(&encoded, &Version::new(0, 6, 18))
                .unwrap()
                .is_none()
        );

        // Normalizing a known empty list must not discard unknown policy fields.
        input["network"]["secrets"]["secrets"][0]["substitution"]["future_scope"] =
            serde_json::json!([]);
        assert!(
            to_previous_version(&input.to_string(), &Version::new(0, 6, 18))
                .unwrap_err()
                .contains("unsupported by the downgrade codec")
        );
    }

    #[test]
    fn previous_version_config_keeps_independent_header_switches() {
        let raw = r#"{"network":{"secrets":{"on_violation":"block-and-log","secrets":[{"injection":{"headers":false,"basic_auth":true}}]}}}"#;
        assert!(
            to_previous_version(raw, &Version::new(0, 6, 18))
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn source_references_require_a_target_that_can_resolve_them() {
        let mut value: Value = serde_json::from_str(&current()).unwrap();
        value["network"]["secrets"]["secrets"][0]["source"] =
            serde_json::json!({"kind":"env","var":"TOKEN"});
        assert!(to_previous_version(&value.to_string(), &Version::new(0, 6, 3)).is_err());
        assert!(to_previous_version(&value.to_string(), &Version::new(0, 6, 4)).is_ok());
    }

    #[test]
    fn release_boundaries_select_the_saved_config_contract() {
        let raw = r#"{"network":{"secrets":{"passthrough_hosts":[],"secrets":[]}}}"#;
        assert!(
            to_previous_version(raw, &Version::new(0, 6, 18))
                .unwrap()
                .is_some()
        );
        for patch in 0..=2 {
            let version = Version::new(0, 7, patch);
            assert!(requires_downgrade(&version));
            assert!(!requires_rewrite(&version));
            assert!(
                to_previous_version(raw, &version)
                    .unwrap_err()
                    .contains("cannot preserve")
            );
        }
        for patch in 3..=6 {
            let version = Version::new(0, 7, patch);
            assert!(requires_downgrade(&version));
            assert!(!requires_rewrite(&version));
            assert!(to_previous_version(raw, &version).unwrap().is_none());
        }
        assert!(to_previous_version(raw, &Version::parse("0.6.18-preview").unwrap()).is_err());
    }

    #[test]
    fn caller_config_overrides_reject_store_secret_and_proxy_sources() {
        let digest = [0u8; 32];
        let with_secret = serde_json::json!({
            "config_digest": digest,
            "caller_config_overrides": {
                "network": {
                    "secrets": {
                        "secrets": {
                            "replace": [{
                                "env_var": "API_KEY",
                                "source": { "kind": "store", "reference": "msb-managed/c/o/e" }
                            }]
                        }
                    }
                }
            }
        })
        .to_string();
        assert!(reject_store_secret_sources_in_caller_overrides(&with_secret).is_err());

        let with_proxy = serde_json::json!({
            "config_digest": digest,
            "caller_config_overrides": {
                "network": {
                    "outbound_proxy": {
                        "credentials": {
                            "username": "u",
                            "password": { "kind": "store", "reference": "team/proxy" }
                        }
                    }
                }
            }
        })
        .to_string();
        assert!(reject_store_secret_sources_in_caller_overrides(&with_proxy).is_err());

        let with_env = serde_json::json!({
            "config_digest": digest,
            "caller_config_overrides": {
                "network": {
                    "secrets": {
                        "secrets": {
                            "replace": [{
                                "env_var": "API_KEY",
                                "source": { "kind": "env", "var": "API_KEY" }
                            }]
                        }
                    }
                }
            }
        })
        .to_string();
        assert!(reject_store_secret_sources_in_caller_overrides(&with_env).is_ok());

        // v0.8.5 introduced store references, so only older targets refuse them.
        assert!(check_caller_overrides(&with_secret, &Version::new(0, 8, 4)).is_err());
        assert!(check_caller_overrides(&with_secret, &Version::new(0, 8, 5)).is_ok());
    }

    #[tokio::test]
    async fn prepare_rejects_mount_cache_always_only_in_caller_overrides() {
        let db = sea_orm::Database::connect("sqlite::memory:").await.unwrap();
        db.execute_unprepared(
            "CREATE TABLE sandbox (id INTEGER PRIMARY KEY, config TEXT NOT NULL, active_config TEXT, caller_config_overrides TEXT)",
        )
        .await
        .unwrap();
        db.execute_unprepared("INSERT INTO sandbox (id, config) VALUES (1, '{}')")
            .await
            .unwrap();
        for (cache, refused) in [("auto", false), ("always", true)] {
            let overrides = serde_json::json!({
                "config_digest": [],
                "caller_config_overrides": {"spec": {"mounts": [
                    {"type": "Bind", "host": "/srv", "guest": "/data", "options": {"cache": cache}}
                ]}}
            })
            .to_string();
            db.execute_raw(Statement::from_sql_and_values(
                DatabaseBackend::Sqlite,
                "UPDATE sandbox SET caller_config_overrides = ?",
                [overrides.into()],
            ))
            .await
            .unwrap();
            let result = prepare(&db, &Version::new(0, 8, 7)).await;
            assert_eq!(result.is_err(), refused, "{cache}: {result:?}");
            if let Err(error) = result {
                let error = error.to_string();
                assert!(error.contains("caller_config_overrides") && error.contains("v0.8.8"));
            }
            prepare(&db, &Version::new(0, 8, 8)).await.unwrap();
        }
    }
}
