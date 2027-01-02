//! Persistence and failure boundaries exercised without a VM.

use std::time::Duration;

use microsandbox_protocol::control::ErrorEffect;

use super::*;
use crate::retention::RetentionOwner;

//--------------------------------------------------------------------------------------------------
// Types
//--------------------------------------------------------------------------------------------------

struct Fixture {
    directory: tempfile::TempDir,
    db: DbWriteConnection,
    journal: RetentionJournal,
    before: String,
}

//--------------------------------------------------------------------------------------------------
// Methods
//--------------------------------------------------------------------------------------------------

impl Fixture {
    async fn new() -> Self {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("catalog.db");
        let db = DbWriteConnection::open(&path, Duration::from_secs(1), Duration::from_secs(1))
            .await
            .unwrap();
        let before = r#"{"labels":{"remove":"old"},"private":"PRIVATE_SOURCE"}"#.to_owned();
        db.execute_unprepared(&format!(
            "CREATE TABLE sandbox (id INTEGER PRIMARY KEY, created_at TEXT, status TEXT, config TEXT, active_config TEXT, updated_at TEXT); \
             CREATE TABLE sandbox_labels (sandbox_id INTEGER, key TEXT, value TEXT, PRIMARY KEY(sandbox_id,key)); \
             CREATE TABLE run (id INTEGER PRIMARY KEY, sandbox_id INTEGER, started_at TEXT, status TEXT, terminated_at TEXT, pid INTEGER); \
             INSERT INTO sandbox VALUES (1, 'created', 'Running', '{{}}', '{before}', NULL); \
             INSERT INTO run VALUES (1, 1, 'started', 'Running', NULL, {});", std::process::id()
        )).await.unwrap();
        let owner = RetentionOwner::for_run(&db, &path, 1, 1, "boot".into())
            .await
            .unwrap();
        let mut journal = RetentionJournal::begin_start(directory.path(), owner).unwrap();
        journal
            .confirm(Some(serde_json::from_str(&before).unwrap()))
            .unwrap();
        Self {
            directory,
            db,
            journal,
            before,
        }
    }
    fn digest(&self) -> String {
        hex::encode(Sha256::digest(self.before.as_bytes()))
    }
    async fn active(&self) -> String {
        self.db
            .query_one_raw(Statement::from_string(
                DbBackend::Sqlite,
                "SELECT active_config FROM sandbox WHERE id = 1",
            ))
            .await
            .unwrap()
            .unwrap()
            .try_get("", "active_config")
            .unwrap()
    }
    async fn apply(&mut self) -> Result<(), ControlError> {
        let digest = self.digest();
        update_labels(
            &mut self.journal,
            &self.db,
            &digest,
            r#"{"labels":{"added":"PRIVATE_LABEL"},"pending":"PRIVATE_PENDING"}"#,
            &BTreeMap::from([("added".into(), "PRIVATE_LABEL".into())]),
            &["remove".into()],
        )
        .await
    }
}

//--------------------------------------------------------------------------------------------------
// Tests
//--------------------------------------------------------------------------------------------------

#[tokio::test]
async fn label_update_commits_desired_active_and_index_with_confirmation() {
    let mut f = Fixture::new().await;
    let generation = f.journal.record().generation;
    f.apply().await.unwrap();
    let after: Value = serde_json::from_str(&f.active().await).unwrap();
    assert_eq!(
        after["labels"],
        serde_json::json!({"added":"PRIVATE_LABEL"})
    );
    assert_eq!(after["private"], "PRIVATE_SOURCE");
    let record = RetentionJournal::read(f.directory.path()).unwrap().unwrap();
    assert_eq!(record.generation, generation + 1);
    assert_eq!(record.current(&record.owner).unwrap().source, Some(after));
    assert!(
        f.journal
            .select_live_configuration(&f.db)
            .await
            .unwrap()
            .is_some()
    );
    let desired: String =
        f.db.query_one_raw(Statement::from_string(
            DbBackend::Sqlite,
            "SELECT config FROM sandbox",
        ))
        .await
        .unwrap()
        .unwrap()
        .try_get("", "config")
        .unwrap();
    assert_eq!(
        serde_json::from_str::<Value>(&desired).unwrap(),
        serde_json::json!({"labels":{"added":"PRIVATE_LABEL"},"pending":"PRIVATE_PENDING"})
    );
    let labels =
        f.db.query_all_raw(Statement::from_string(
            DbBackend::Sqlite,
            "SELECT key,value FROM sandbox_labels",
        ))
        .await
        .unwrap();
    assert_eq!(labels.len(), 1);
    assert_eq!(labels[0].try_get::<String>("", "key").unwrap(), "added");
    assert_eq!(
        labels[0].try_get::<String>("", "value").unwrap(),
        "PRIVATE_LABEL"
    );
}

#[tokio::test]
async fn guest_defaults_apply_only_after_the_catalog_commits() {
    use microsandbox_protocol::core::{CoreError, CoreErrorKind, Ready};
    use microsandbox_protocol::message::PROTOCOL_VERSION;
    use microsandbox_protocol::restore_transport::GuestReady;

    for (reject_guest, reject_catalog) in [(true, false), (false, true), (false, false)] {
        let mut f = Fixture::new().await;
        f.before = r#"{
          "env":[{"key":"API_KEY","value":"override"},{"key":"DROP_ME","value":"old"}],
          "network":{"enabled":true,"secrets":{"secrets":[
            {"env_var":"API_KEY","placeholder":"$MSB_API_KEY","value":"private"}
          ]}}
        }"#
        .into();
        f.db.execute_raw(Statement::from_sql_and_values(
            DbBackend::Sqlite,
            "UPDATE sandbox SET active_config = ? WHERE id = 1",
            [f.before.clone().into()],
        ))
        .await
        .unwrap();
        let digest = f.digest();
        if reject_catalog {
            f.db.execute_unprepared(
                "CREATE TRIGGER refuse_active_config BEFORE UPDATE OF active_config ON sandbox
                 BEGIN SELECT RAISE(ABORT, 'catalog rejected the write'); END;",
            )
            .await
            .unwrap();
        }
        let guest = WorkloadControl::new();
        guest.install_ready(
            PROTOCOL_VERSION,
            GuestReady {
                private_exec_defaults: true,
                ..GuestReady::from(Ready::default())
            },
            false,
        );
        let mut requests = guest.start();
        let peer = Arc::clone(&guest);
        let db = f.db.clone();
        let original = f.before.clone();
        let exec_defaults = ExecDefaultsUpdate {
            env_set: vec![EnvVar::new("MODE", "new")],
            env_remove: vec!["API_KEY".into(), "DROP_ME".into()],
            ..Default::default()
        };
        let labels = BTreeMap::new();
        let desired = r#"{"env":[{"key":"MODE","value":"new"}]}"#;
        let guest_task = tokio::spawn(async move {
            let validation = requests.recv().await.unwrap();
            let validation = codec::decode_message_frame(&validation.0).unwrap();
            assert!(
                validation
                    .payload::<ExecDefaultsUpdateRequest>()
                    .unwrap()
                    .validate_only
            );
            let reply = if reject_guest {
                Message::with_payload(
                    MessageType::CoreError,
                    WORKLOAD_CONTROL_ID,
                    &CoreError {
                        kind: CoreErrorKind::InvalidSession,
                        message: "guest rejected the update".into(),
                        offending_type: Some(validation.t.as_str().into()),
                        init_failure: None,
                        workload_failure: None,
                    },
                )
                .unwrap()
            } else {
                Message::with_payload(
                    MessageType::ExecDefaultsUpdated,
                    WORKLOAD_CONTROL_ID,
                    &ExecDefaultsUpdated {},
                )
                .unwrap()
            };
            peer.reply(reply.clone()).unwrap();
            if !reject_guest {
                loop {
                    let changed = peer.changed.notified();
                    tokio::pin!(changed);
                    changed.as_mut().enable();
                    if peer.gated() {
                        peer.park(false);
                        break;
                    }
                    changed.await;
                }
            }
            if !reject_guest && !reject_catalog {
                let apply = requests.recv().await.unwrap();
                let apply = codec::decode_message_frame(&apply.0).unwrap();
                let delta: ExecDefaultsUpdateRequest = apply.payload().unwrap();
                assert!(!delta.validate_only);
                assert_eq!(delta.env_set, ["MODE=new", "API_KEY=$MSB_API_KEY"]);
                assert_eq!(delta.env_remove, ["DROP_ME"]);
                let stored: String = db
                    .query_one_raw(Statement::from_string(
                        DbBackend::Sqlite,
                        "SELECT active_config FROM sandbox WHERE id = 1",
                    ))
                    .await
                    .unwrap()
                    .unwrap()
                    .try_get("", "active_config")
                    .unwrap();
                assert_ne!(stored, original);
                assert_eq!(
                    serde_json::from_str::<Value>(&stored).unwrap()["env"][0]["value"],
                    "new"
                );
                peer.reply(reply).unwrap();
            }
            requests
        });

        let result = tokio::time::timeout(
            Duration::from_secs(5),
            update_labels_plan(
                &mut f.journal,
                &f.db,
                &digest,
                DesiredConfig::Complete(desired),
                ActiveMetadataUpdate {
                    #[cfg(feature = "net")]
                    install: None,
                    labels_set: &labels,
                    labels_remove: &[],
                    exec_defaults: Some(&exec_defaults),
                    guest: Some(&guest),
                },
                |journal, source| journal.confirm(source),
            ),
        )
        .await
        .unwrap();
        let mut requests = tokio::time::timeout(Duration::from_secs(2), guest_task)
            .await
            .unwrap()
            .unwrap();
        assert!(requests.try_recv().is_err());
        assert!(!guest.gated());
        assert!(!guest.exec_defaults_pending());

        if reject_guest || reject_catalog {
            assert!(result.is_err());
            assert_eq!(f.active().await, f.before);
        } else {
            result.unwrap();
            assert_eq!(
                serde_json::from_str::<Value>(&f.active().await).unwrap()["env"][0]["value"],
                "new"
            );
        }
    }
}

#[tokio::test]
async fn label_update_does_not_certify_an_older_writers_other_changes() {
    let mut f = Fixture::new().await;
    f.before = r#"{"labels":{},"private":"OTHER_WRITER"}"#.into();
    f.db.execute_raw(Statement::from_sql_and_values(
        DbBackend::Sqlite,
        "UPDATE sandbox SET active_config = ?",
        [f.before.clone().into()],
    ))
    .await
    .unwrap();
    f.apply().await.unwrap();
    assert!(
        f.journal
            .record()
            .confirmed
            .as_ref()
            .unwrap()
            .source
            .is_none()
    );
    assert!(
        f.journal
            .select_live_configuration(&f.db)
            .await
            .unwrap()
            .is_none()
    );
    f.before = f.active().await;
    f.apply().await.unwrap();
    assert!(
        f.journal
            .record()
            .confirmed
            .as_ref()
            .unwrap()
            .source
            .is_none()
    );
}

#[tokio::test]
async fn label_update_refuses_stale_active_record_or_run_before_transition() {
    for sql in [
        "UPDATE sandbox SET active_config = '{}'",
        "UPDATE sandbox SET created_at = 'replaced'",
        "UPDATE run SET pid = -1",
        "UPDATE run SET status = 'Terminated'",
        "INSERT INTO run VALUES (2,1,'later','Terminated','ended',NULL)",
    ] {
        let mut f = Fixture::new().await;
        f.db.execute_unprepared(sql).await.unwrap();
        let before = f.active().await;
        let generation = f.journal.record().generation;
        let error = f.apply().await.unwrap_err();
        assert_eq!(error.effect, ErrorEffect::None);
        assert_eq!(f.active().await, before);
        assert_eq!(f.journal.record().generation, generation);
    }
}

#[tokio::test]
async fn label_confirmation_failure_reports_unknown_without_repeating_the_write() {
    let mut f = Fixture::new().await;
    let digest = f.digest();
    let error = update_labels_with(
        &mut f.journal,
        &f.db,
        &digest,
        r#"{"labels":{"added":"PRIVATE_LABEL"},"pending":"PRIVATE_PENDING"}"#,
        &BTreeMap::from([("added".into(), "PRIVATE_LABEL".into())]),
        &[],
        |_, _| Err(std::io::Error::other("PRIVATE_FAILURE")),
    )
    .await
    .unwrap_err();
    assert_eq!(error.code, "configuration_outcome_unknown");
    assert_eq!(error.effect, ErrorEffect::Unknown);
    assert!(!format!("{error:?}").contains("PRIVATE"));
    assert!(f.active().await.contains("PRIVATE_LABEL"));
    assert!(f.journal.record().pending.is_some());
    assert!(
        f.journal
            .record()
            .current(&f.journal.record().owner)
            .is_none()
    );
    assert!(
        RetentionJournal::read(f.directory.path())
            .unwrap()
            .unwrap()
            .pending
            .is_some()
    );
}

#[tokio::test]
async fn label_database_failure_retains_the_uncertainty_fence_and_redacts_diagnostics() {
    let mut f = Fixture::new().await;
    f.db.execute_unprepared("CREATE TRIGGER refuse_labels BEFORE UPDATE ON sandbox BEGIN SELECT RAISE(ABORT, 'PRIVATE_SQL'); END;").await.unwrap();
    let error = f.apply().await.unwrap_err();
    assert_eq!(error.effect, ErrorEffect::Unknown);
    assert!(!format!("{error:?}").contains("PRIVATE"));
    assert_eq!(f.active().await, f.before);
    assert!(f.journal.record().pending.is_some());
}

#[cfg(unix)]
#[tokio::test]
async fn label_update_requires_a_durable_transition_before_the_catalog_effect() {
    use std::os::unix::fs::PermissionsExt;
    let mut f = Fixture::new().await;
    let directory = f.directory.path().join("last-active");
    std::fs::set_permissions(&directory, std::fs::Permissions::from_mode(0o500)).unwrap();
    let result = f.apply().await;
    std::fs::set_permissions(&directory, std::fs::Permissions::from_mode(0o700)).unwrap();
    let error = result.unwrap_err();
    assert_eq!(error.code, "configuration_not_applied");
    assert_eq!(error.effect, ErrorEffect::None);
    assert_eq!(f.active().await, f.before);
    assert!(f.journal.record().pending.is_none());
}

#[tokio::test]
async fn label_index_failure_rolls_back_desired_and_active_together() {
    let mut f = Fixture::new().await;
    f.db.execute_unprepared("CREATE TRIGGER refuse_index BEFORE INSERT ON sandbox_labels BEGIN SELECT RAISE(ABORT, 'PRIVATE_INDEX'); END;").await.unwrap();
    let error = f.apply().await.unwrap_err();
    assert_eq!(error.effect, ErrorEffect::Unknown);
    assert!(!format!("{error:?}").contains("PRIVATE"));
    assert_eq!(f.active().await, f.before);
    let desired: String =
        f.db.query_one_raw(Statement::from_string(
            DbBackend::Sqlite,
            "SELECT config FROM sandbox",
        ))
        .await
        .unwrap()
        .unwrap()
        .try_get("", "config")
        .unwrap();
    assert_eq!(desired, "{}");
    assert!(f.journal.record().pending.is_some());
}

#[tokio::test]
async fn compact_label_update_preserves_large_scripts_and_commits_mixed_desired_changes() {
    let mut f = Fixture::new().await;
    let before = serde_json::json!({"runtime":{"scripts":{"large":"x".repeat(5 * 1024 * 1024)}},"labels":{"remove":"old"},"pending":false}).to_string();
    f.db.execute_raw(Statement::from_sql_and_values(
        DbBackend::Sqlite,
        "UPDATE sandbox SET config = ?",
        [before.clone().into()],
    ))
    .await
    .unwrap();
    let mut after: Value = serde_json::from_str(&before).unwrap();
    after["labels"] = serde_json::json!({"added":"PRIVATE_LABEL"});
    after["pending"] = Value::Null;
    let delta = microsandbox_protocol::labels_delta::between(&before, &after.to_string()).unwrap();
    assert!(delta.len() < 1024);
    let expected_desired = hex::encode(Sha256::digest(before.as_bytes()));
    let digest = f.digest();
    let labels_set = BTreeMap::from([("added".into(), "PRIVATE_LABEL".into())]);
    update_labels_plan(
        &mut f.journal,
        &f.db,
        &digest,
        DesiredConfig::Delta {
            expected: &expected_desired,
            encoded: &delta,
            overrides: None,
        },
        ActiveMetadataUpdate {
            #[cfg(feature = "net")]
            install: None,
            labels_set: &labels_set,
            labels_remove: &["remove".into()],
            exec_defaults: None,
            guest: None,
        },
        |journal, source| journal.confirm(source),
    )
    .await
    .unwrap();
    let actual: String =
        f.db.query_one_raw(Statement::from_string(
            DbBackend::Sqlite,
            "SELECT config FROM sandbox",
        ))
        .await
        .unwrap()
        .unwrap()
        .try_get("", "config")
        .unwrap();
    assert_eq!(serde_json::from_str::<Value>(&actual).unwrap(), after);
    assert_eq!(
        serde_json::from_str::<Value>(&f.active().await).unwrap()["labels"],
        after["labels"]
    );
}

#[tokio::test]
async fn compact_label_update_refuses_changed_desired_state_before_journaling() {
    let mut f = Fixture::new().await;
    let generation = f.journal.record().generation;
    let delta = microsandbox_protocol::labels_delta::between(
        "{}",
        r#"{"labels":{"added":"PRIVATE_LABEL"}}"#,
    )
    .unwrap();
    f.db.execute_unprepared(r#"UPDATE sandbox SET config = '{"other":true}'"#)
        .await
        .unwrap();
    let digest = f.digest();
    let expected = hex::encode(Sha256::digest(b"{}"));
    let labels_set = BTreeMap::from([("added".into(), "PRIVATE_LABEL".into())]);
    let error = update_labels_plan(
        &mut f.journal,
        &f.db,
        &digest,
        DesiredConfig::Delta {
            expected: &expected,
            encoded: &delta,
            overrides: None,
        },
        ActiveMetadataUpdate {
            #[cfg(feature = "net")]
            install: None,
            labels_set: &labels_set,
            labels_remove: &[],
            exec_defaults: None,
            guest: None,
        },
        |journal, source| journal.confirm(source),
    )
    .await
    .unwrap_err();
    assert_eq!(error.code, "configuration_not_applied");
    assert_eq!(f.journal.record().generation, generation);
    assert_eq!(f.active().await, f.before);
}

#[tokio::test]
async fn caller_overrides_and_labels_commit_together_only_for_the_selected_document() {
    let mut f = Fixture::new().await;
    f.db.execute_unprepared("ALTER TABLE sandbox ADD COLUMN caller_config_overrides TEXT")
        .await
        .unwrap();
    let desired = r#"{"labels":{"added":"new"}}"#;
    let delta = microsandbox_protocol::labels_delta::between("{}", desired).unwrap();
    let next = serde_json::json!({
        "config_digest": Sha256::digest(desired.as_bytes()).as_slice(),
        "caller_config_overrides": {"workdir":null, "labels":{"added":"new"}}
    })
    .to_string();
    let mut overrides = CallerOverridesDelta {
        expected_sha256: Some("not-the-selected-source".into()),
        delta_json: microsandbox_protocol::labels_delta::between("{}", &next).unwrap(),
    };
    let before = f.digest();
    let generation = f.journal.record().generation;
    let expected = hex::encode(Sha256::digest(b"{}"));
    let set = BTreeMap::from([("added".into(), "new".into())]);
    for stale in [true, false] {
        if !stale {
            overrides.expected_sha256 = None;
        }
        let result = update_labels_plan(
            &mut f.journal,
            &f.db,
            &before,
            DesiredConfig::Delta {
                expected: &expected,
                encoded: &delta,
                overrides: Some(&overrides),
            },
            ActiveMetadataUpdate {
                #[cfg(feature = "net")]
                install: None,
                labels_set: &set,
                labels_remove: &[],
                exec_defaults: None,
                guest: None,
            },
            |journal, source| journal.confirm(source),
        )
        .await;
        if stale {
            assert_eq!(result.unwrap_err().code, "configuration_not_applied");
            assert_eq!(f.journal.record().generation, generation);
            assert_eq!(f.active().await, f.before);
        } else {
            result.unwrap();
        }
    }
    let row =
        f.db.query_one_raw(Statement::from_string(
            DbBackend::Sqlite,
            "SELECT config, caller_config_overrides FROM sandbox",
        ))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(row.try_get::<String>("", "config").unwrap(), desired);
    let stored: String = row.try_get("", "caller_config_overrides").unwrap();
    assert_eq!(
        serde_json::from_str::<Value>(&stored).unwrap(),
        serde_json::from_str::<Value>(&next).unwrap()
    );
}

#[tokio::test]
async fn exec_defaults_update_commits_and_preserves_live_retention_evidence() {
    let mut f = Fixture::new().await;
    let keep_digest = Sha256::digest(b"1");
    let old_digest = Sha256::digest(b"old");
    let drop_digest = Sha256::digest(b"bye");
    f.before = serde_json::json!({
        "env": [
            {"key": "MODE", "value": "old"},
            {"key": "DROP_ME", "value": "bye"},
            {"key": "KEEP", "value": "1"}
        ],
        "environment_provenance": {
            "env": {
                "MODE": {"digest": old_digest.as_slice(), "origin": "literal"},
                "DROP_ME": {"digest": drop_digest.as_slice(), "origin": "literal"},
                "KEEP": {"digest": keep_digest.as_slice(), "origin": "literal"}
            },
            "init_env": {}
        },
        "runtime": {"workdir": "/old"},
        "labels": {"existing": "ok"}
    })
    .to_string();
    f.db.execute_raw(Statement::from_sql_and_values(
        DbBackend::Sqlite,
        "UPDATE sandbox SET config = ?, active_config = ? WHERE id = 1",
        [f.before.clone().into(), f.before.clone().into()],
    ))
    .await
    .unwrap();
    f.journal.begin_modify().unwrap();
    f.journal
        .confirm(Some(serde_json::from_str(&f.before).unwrap()))
        .unwrap();

    let desired = serde_json::json!({
        "env": [
            {"key": "MODE", "value": "live"},
            {"key": "KEEP", "value": "1"},
            {"key": "ADDED", "value": "yes"}
        ],
        "runtime": {"workdir": "/app"},
        "labels": {"existing": "ok"}
    })
    .to_string();
    let delta = microsandbox_protocol::labels_delta::between(&f.before, &desired).unwrap();
    let digest = f.digest();
    let generation = f.journal.record().generation;
    let exec_defaults = ExecDefaultsUpdate {
        env_set: vec![EnvVar::new("MODE", "live"), EnvVar::new("ADDED", "yes")],
        env_remove: vec!["DROP_ME".into()],
        workdir: Some(WorkdirUpdate::Set {
            path: "/app".into(),
        }),
    };

    let empty_labels = BTreeMap::new();
    update_labels_plan(
        &mut f.journal,
        &f.db,
        &digest,
        DesiredConfig::Delta {
            expected: &digest,
            encoded: &delta,
            overrides: None,
        },
        ActiveMetadataUpdate {
            #[cfg(feature = "net")]
            install: None,
            labels_set: &empty_labels,
            labels_remove: &[],
            exec_defaults: Some(&exec_defaults),
            guest: None,
        },
        |journal, source| journal.confirm(source),
    )
    .await
    .unwrap();

    let after: Value = serde_json::from_str(&f.active().await).unwrap();
    assert_eq!(after["runtime"]["workdir"], "/app");
    assert_eq!(
        after["env"],
        serde_json::json!([
            {"key": "MODE", "value": "live"},
            {"key": "KEEP", "value": "1"},
            {"key": "ADDED", "value": "yes"}
        ])
    );
    assert_eq!(
        after["environment_provenance"]["env"],
        serde_json::json!({
            "KEEP": {"digest": keep_digest.as_slice(), "origin": "literal"}
        })
    );
    assert_eq!(f.journal.record().generation, generation + 1);
    let selected = f
        .journal
        .select_live_configuration(&f.db)
        .await
        .unwrap()
        .expect("live retention evidence must remain selectable after env/workdir update");
    assert_eq!(selected.configuration().source, Some(after));
}

#[tokio::test]
async fn mixed_label_and_exec_defaults_update_commits_atomically_with_retention() {
    let mut f = Fixture::new().await;
    f.before = serde_json::json!({
        "env": [{"key": "MODE", "value": "old"}],
        "runtime": {"workdir": "/old"},
        "labels": {"remove": "old"}
    })
    .to_string();
    f.db.execute_raw(Statement::from_sql_and_values(
        DbBackend::Sqlite,
        "UPDATE sandbox SET config = ?, active_config = ? WHERE id = 1",
        [f.before.clone().into(), f.before.clone().into()],
    ))
    .await
    .unwrap();
    f.journal.begin_modify().unwrap();
    f.journal
        .confirm(Some(serde_json::from_str(&f.before).unwrap()))
        .unwrap();

    let desired = serde_json::json!({
        "env": [{"key": "MODE", "value": "live"}],
        "runtime": {"workdir": "/srv"},
        "labels": {"team": "core"}
    })
    .to_string();
    let delta = microsandbox_protocol::labels_delta::between(&f.before, &desired).unwrap();
    let digest = f.digest();
    let exec_defaults = ExecDefaultsUpdate {
        env_set: vec![EnvVar::new("MODE", "live")],
        env_remove: vec![],
        workdir: Some(WorkdirUpdate::Set {
            path: "/srv".into(),
        }),
    };

    let labels_set = BTreeMap::from([("team".into(), "core".into())]);
    update_labels_plan(
        &mut f.journal,
        &f.db,
        &digest,
        DesiredConfig::Delta {
            expected: &digest,
            encoded: &delta,
            overrides: None,
        },
        ActiveMetadataUpdate {
            #[cfg(feature = "net")]
            install: None,
            labels_set: &labels_set,
            labels_remove: &["remove".into()],
            exec_defaults: Some(&exec_defaults),
            guest: None,
        },
        |journal, source| journal.confirm(source),
    )
    .await
    .unwrap();

    let after: Value = serde_json::from_str(&f.active().await).unwrap();
    assert_eq!(after["labels"], serde_json::json!({"team": "core"}));
    assert_eq!(
        after["env"],
        serde_json::json!([{"key": "MODE", "value": "live"}])
    );
    assert_eq!(after["runtime"]["workdir"], "/srv");
    let selected = f
        .journal
        .select_live_configuration(&f.db)
        .await
        .unwrap()
        .expect("mixed live update must keep retention evidence selectable");
    assert_eq!(selected.configuration().source, Some(after));
}

#[tokio::test]
async fn exec_defaults_update_refuses_invalid_or_mismatched_desired_before_journaling() {
    let cases = [
        (
            r#"{"env":[{"key":"A","value":"1"}],"runtime":{"workdir":"/ok"}}"#,
            ExecDefaultsUpdate {
                env_set: vec![EnvVar::new("", "1")],
                ..Default::default()
            },
        ),
        (
            r#"{"env":[{"key":"A","value":"1"}],"runtime":{"workdir":"/ok"}}"#,
            ExecDefaultsUpdate {
                env_set: vec![EnvVar::new("A", "1")],
                env_remove: vec!["A".into()],
                workdir: None,
            },
        ),
        (
            r#"{"env":[],"runtime":{"workdir":"relative"}}"#,
            ExecDefaultsUpdate {
                workdir: Some(WorkdirUpdate::Set {
                    path: "relative".into(),
                }),
                ..Default::default()
            },
        ),
        (
            r#"{"env":[{"key":"A","value":"different"}],"runtime":{"workdir":"/ok"}}"#,
            ExecDefaultsUpdate {
                env_set: vec![EnvVar::new("A", "expected")],
                ..Default::default()
            },
        ),
    ];

    for (desired, exec_defaults) in cases {
        let mut f = Fixture::new().await;
        let generation = f.journal.record().generation;
        let digest = f.digest();
        let expected_desired = hex::encode(Sha256::digest(b"{}"));
        let delta = microsandbox_protocol::labels_delta::between("{}", desired).unwrap();
        let empty_labels = BTreeMap::new();
        let err = update_labels_plan(
            &mut f.journal,
            &f.db,
            &digest,
            DesiredConfig::Delta {
                expected: &expected_desired,
                encoded: &delta,
                overrides: None,
            },
            ActiveMetadataUpdate {
                #[cfg(feature = "net")]
                install: None,
                labels_set: &empty_labels,
                labels_remove: &[],
                exec_defaults: Some(&exec_defaults),
                guest: None,
            },
            |journal, source| journal.confirm(source),
        )
        .await
        .unwrap_err();
        assert_eq!(err.code, "invalid_request");
        assert_eq!(err.effect, ErrorEffect::None);
        assert_eq!(f.journal.record().generation, generation);
        assert_eq!(f.active().await, f.before);
    }
}
