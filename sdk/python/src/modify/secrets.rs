//! Convert Python secret edits into canonical modification patches.

use std::collections::HashMap;

use pyo3::exceptions::{PyTypeError, PyValueError};
use pyo3::prelude::*;
use pyo3::types::{PyBool, PyDict};

use crate::helpers::{is_exact_sdk_type, parse_violation_action_obj};

#[cfg(test)]
use super::request::build_modify_patch;

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

/// Convert the `secrets=` kwarg into canonical secret patches, sorted by
/// name for deterministic patch (and plan) ordering.
///
/// The raw value moves straight from the extracted Python string into the
/// patch's `Zeroizing` field; no error path ever echoes secret material.
pub(crate) fn build_secret_patches(
    py: Python<'_>,
    secrets: Option<HashMap<String, HashMap<String, Py<PyAny>>>>,
) -> PyResult<Vec<microsandbox::sandbox::SecretModificationPatch>> {
    use microsandbox::sandbox::{SecretModificationPatch, SecretSource};

    let mut entries: Vec<_> = secrets.unwrap_or_default().into_iter().collect();
    entries.sort_by(|(a, _), (b, _)| a.cmp(b));

    let mut patches = Vec::with_capacity(entries.len());
    for (name, spec) in entries {
        let mut env = None;
        let mut value: Option<String> = None;
        let mut store = None;
        let mut placeholder = None;
        let mut allowed_hosts = Vec::new();
        let mut substitution = None;
        let mut violation_action = None;
        let mut require_tls_identity = None;
        let mut allow_placeholder_for = Vec::new();
        let mut passthrough = Vec::new();
        for (key, obj) in spec {
            let obj = obj.bind(py);
            match key.as_str() {
                "env" => env = Some(extract_secret_str(&name, "env", obj)?),
                "value" => value = Some(extract_secret_str(&name, "value", obj)?),
                "store" => store = Some(extract_secret_str(&name, "store", obj)?),
                "placeholder" => placeholder = Some(extract_secret_str(&name, "placeholder", obj)?),
                "allowed_hosts" => {
                    allowed_hosts = obj.extract().map_err(|_| {
                        PyValueError::new_err(format!(
                            "secret {name:?}: \"allowed_hosts\" must be a list of strings"
                        ))
                    })?
                }
                "substitution" => {
                    if !is_exact_sdk_type(obj, "SecretSubstitution")? {
                        return Err(PyTypeError::new_err(format!(
                            "secret {name:?}: \"substitution\" must be SecretSubstitution"
                        )));
                    }
                    substitution =
                        Some(microsandbox_network::secrets::config::SecretSubstitution {
                            headers: extract_secret_bool(
                                &name,
                                "substitution.headers",
                                &obj.getattr("headers")?,
                            )?,
                            header_fields: obj.getattr("header_fields")?.extract().map_err(|_| {
                                PyValueError::new_err(format!(
                                    "secret {name:?}: \"substitution.header_fields\" must be a sequence of strings"
                                ))
                            })?,
                            query: extract_secret_bool(
                                &name,
                                "substitution.query",
                                &obj.getattr("query")?,
                            )?,
                            body: extract_secret_bool(
                                &name,
                                "substitution.body",
                                &obj.getattr("body")?,
                            )?,
                        });
                }
                "violation_action" => violation_action = Some(parse_violation_action_obj(obj)?),
                "require_tls_identity" => {
                    require_tls_identity = Some(extract_secret_bool(&name, &key, obj)?);
                }
                "allow_placeholder_for" | "passthrough" => {
                    let hosts: Vec<String> = obj.extract().map_err(|_| {
                        PyValueError::new_err(format!(
                            "secret {name:?}: {key:?} must be a sequence of strings"
                        ))
                    })?;
                    if key == "passthrough" {
                        if !hosts.is_empty() {
                            let kwargs = PyDict::new(py);
                            kwargs.set_item("stacklevel", 2)?;
                            py.import("warnings")?.call_method(
                                "warn",
                                (
                                    "passthrough is deprecated; use allow_placeholder_for instead",
                                    py.get_type::<pyo3::exceptions::PyDeprecationWarning>(),
                                ),
                                Some(&kwargs),
                            )?;
                        }
                        passthrough = hosts;
                    } else {
                        allow_placeholder_for = hosts;
                    }
                }
                other => {
                    return Err(PyValueError::new_err(format!(
                        "secret {name:?}: unknown key {other:?}; expected \"env\", \"value\", \
                         \"store\", \"placeholder\", \"allowed_hosts\", \"substitution\", \
                         \"violation_action\", \"require_tls_identity\", \
                         \"allow_placeholder_for\", or \"passthrough\""
                    )));
                }
            }
        }

        validate_secret_source_exclusivity(&name, env.is_some(), value.is_some(), store.is_some())
            .map_err(PyValueError::new_err)?;

        let source = match (env, store) {
            (Some(var), _) => Some(SecretSource::Env { var }),
            (_, Some(reference)) => Some(SecretSource::Store { reference }),
            _ => None,
        };
        allow_placeholder_for.extend(passthrough);
        patches.push(SecretModificationPatch {
            name,
            source,
            value: value.unwrap_or_default().into(),
            placeholder,
            allowed_hosts,
            substitution,
            violation_action,
            require_tls_identity,
            passthrough_hosts: allow_placeholder_for,
        });
    }
    Ok(patches)
}

/// Reject specs that set more than one of `env` / `value` / `store`. The
/// error names only the conflicting keys, never the secret material.
pub(crate) fn validate_secret_source_exclusivity(
    name: &str,
    has_env: bool,
    has_value: bool,
    has_store: bool,
) -> Result<(), String> {
    let set: Vec<_> = [("env", has_env), ("value", has_value), ("store", has_store)]
        .into_iter()
        .filter(|(_, present)| *present)
        .map(|(key, _)| format!("{key:?}"))
        .collect();
    if set.len() > 1 {
        return Err(format!(
            "secret {name:?}: {} are mutually exclusive; set at most one",
            set.join(" and ")
        ));
    }
    Ok(())
}

fn extract_secret_str(name: &str, key: &str, obj: &Bound<'_, PyAny>) -> PyResult<String> {
    obj.extract()
        .map_err(|_| PyValueError::new_err(format!("secret {name:?}: {key:?} must be a string")))
}

fn extract_secret_bool(name: &str, key: &str, obj: &Bound<'_, PyAny>) -> PyResult<bool> {
    if !obj.is_instance_of::<PyBool>() {
        return Err(PyTypeError::new_err(format!(
            "secret {name:?}: {key:?} must be a bool"
        )));
    }
    obj.extract()
}

//--------------------------------------------------------------------------------------------------
// Tests
//--------------------------------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use microsandbox::sandbox::{SecretModificationPatch, SecretSource};
    fn secret_patch(
        name: &str,
        source: Option<SecretSource>,
        value: &str,
    ) -> SecretModificationPatch {
        SecretModificationPatch {
            name: name.to_string(),
            source,
            value: value.to_string().into(),
            ..Default::default()
        }
    }

    #[test]
    fn modify_patch_serializes_each_secret_source_kind() {
        let patch = build_modify_patch(
            None,
            None,
            None,
            None,
            Some(8192),
            None,
            None,
            None,
            None,
            None,
            vec![
                SecretModificationPatch {
                    name: "API_KEY".to_string(),
                    source: Some(SecretSource::Env {
                        var: "HOST_API_KEY".to_string(),
                    }),
                    placeholder: Some("$API_KEY".to_string()),
                    allowed_hosts: vec!["api.example.com".to_string()],
                    ..Default::default()
                },
                secret_patch(
                    "DB_PASS",
                    Some(SecretSource::Store {
                        reference: "vault://prod/db".to_string(),
                    }),
                    "",
                ),
                secret_patch("STRIPE_KEY", None, "sk_test_123"),
            ],
            Some(vec!["OLD".to_string()]),
            vec![
                microsandbox::sandbox::MountBuilder::new("/data")
                    .bind("/srv/data")
                    .readonly()
                    .build()
                    .expect("build mount"),
            ],
            Some(vec!["/old".to_string()]),
        );

        let json = serde_json::to_value(&patch).expect("serialize patch");
        assert_eq!(json["mounts"][0]["type"], "Bind");
        assert_eq!(json["mounts"][0]["guest"], "/data");
        assert_eq!(json["mounts_remove"][0], "/old");
        assert_eq!(json["root_disk_size_mib"], 8192);
        let secrets = json["secrets"].as_array().expect("secrets array");
        assert_eq!(secrets.len(), 3);

        assert_eq!(secrets[0]["name"], "API_KEY");
        assert_eq!(secrets[0]["source"]["kind"], "env");
        assert_eq!(secrets[0]["source"]["var"], "HOST_API_KEY");
        assert_eq!(secrets[0]["placeholder"], "$API_KEY");
        assert_eq!(secrets[0]["allowed_hosts"][0], "api.example.com");
        assert!(
            secrets[0].get("value").is_none(),
            "empty value must be omitted"
        );

        assert_eq!(secrets[1]["source"]["kind"], "store");
        assert_eq!(secrets[1]["source"]["reference"], "vault://prod/db");

        assert!(secrets[2].get("source").is_none());
        assert!(secrets[2]["value"] == "sk_test_123", "value field mismatch");

        assert_eq!(json["secrets_remove"][0], "OLD");
    }

    #[test]
    fn secret_patch_debug_redacts_value() {
        let patch = secret_patch("STRIPE_KEY", None, "sk_test_123");
        let debug = format!("{patch:?}");
        assert!(!debug.contains("sk_test_123"), "debug output leaks value");
    }

    #[test]
    fn python_secret_modify_options_reach_rust_patch() {
        let _guard = crate::helpers::tests::PYTHON_TYPES_LOCK.lock().unwrap();
        Python::initialize();
        Python::attach(|py| {
            // Load the public Python types without requiring a built extension or VM.
            let modules = py.import("sys").unwrap().getattr("modules").unwrap();
            let previous_package = modules.get_item("microsandbox").ok();
            let previous_types = modules.get_item("microsandbox.types").ok();
            let previous_modify = modules.get_item("microsandbox.modify").ok();
            for name in ["microsandbox.types", "microsandbox.modify"] {
                if modules.contains(name).unwrap() {
                    modules.del_item(name).unwrap();
                }
            }
            let package = PyModule::new(py, "microsandbox").unwrap();
            modules.set_item("microsandbox", &package).unwrap();
            package
                .setattr(
                    "__path__",
                    [concat!(env!("CARGO_MANIFEST_DIR"), "/microsandbox")],
                )
                .unwrap();
            let types = py.import("microsandbox.types").unwrap();
            package.setattr("types", &types).unwrap();
            let parse = |expression: &str| {
                let expression = std::ffi::CString::new(expression).unwrap();
                let spec = py.eval(&expression, Some(&types.dict()), None).unwrap();
                let secrets = PyDict::new(py);
                secrets.set_item("KEY", spec).unwrap();
                build_secret_patches(py, Some(secrets.extract().unwrap()))
            };

            let patches = parse(
                "dict(value='private-material', allowed_hosts=['api.example.com'], \
                 substitution=SecretSubstitution(headers=False, query=True, body=True), \
                 violation_action=ViolationAction.BLOCK_AND_TERMINATE, \
                 require_tls_identity=False, allow_placeholder_for=('logs.example.com',))",
            )
            .unwrap();
            let patch = &patches[0];
            let substitution = patch.substitution.as_ref().unwrap();
            assert!(!substitution.headers);
            assert!(substitution.query);
            assert!(substitution.body);
            let wire = serde_json::to_value(patch).unwrap();
            assert_eq!(wire["require_tls_identity"], false);
            assert_eq!(wire["violation_action"], "block-and-terminate");
            assert_eq!(wire["passthrough_hosts"][0], "logs.example.com");
            assert_eq!(wire["allowed_hosts"][0], "api.example.com");
            assert!(!format!("{patch:?}").contains("private-material"));

            for action in ["BLOCK", "BLOCK_AND_LOG", "BLOCK_AND_TERMINATE"] {
                let patches =
                    parse(&format!("dict(violation_action=ViolationAction.{action})")).unwrap();
                assert!(patches[0].violation_action.is_some());
            }
            for required in ["True", "False"] {
                let patches = parse(&format!("dict(require_tls_identity={required})")).unwrap();
                assert_eq!(patches[0].require_tls_identity, Some(required == "True"));
            }
            let patches = parse("dict(substitution=SecretSubstitution())").unwrap();
            let substitution = patches[0].substitution.as_ref().unwrap();
            assert!(substitution.headers);
            assert!(substitution.header_fields.is_empty());
            assert!(!substitution.query);
            assert!(!substitution.body);

            let patches = parse(
                "dict(substitution=SecretSubstitution(header_fields=('authorization', 'x-api-key')))",
            )
            .unwrap();
            let wire = serde_json::to_value(&patches[0]).unwrap();
            assert_eq!(
                wire["substitution"]["header_fields"],
                serde_json::json!(["authorization", "x-api-key"])
            );

            for expression in ["{}", "dict(value='private-material')"] {
                let patches = parse(expression).unwrap();
                let patch = &patches[0];
                assert!(patch.substitution.is_none());
                assert!(patch.violation_action.is_none());
                assert!(patch.require_tls_identity.is_none());
                assert!(patch.passthrough_hosts.is_empty());
                let wire = serde_json::to_value(patch).unwrap();
                for key in [
                    "substitution",
                    "violation_action",
                    "require_tls_identity",
                    "passthrough_hosts",
                ] {
                    assert!(wire.get(key).is_none());
                }
            }

            let warnings = py.import("warnings").unwrap();
            let kwargs = PyDict::new(py);
            kwargs.set_item("record", true).unwrap();
            let context = warnings
                .call_method("catch_warnings", (), Some(&kwargs))
                .unwrap();
            let recorded = context.call_method0("__enter__").unwrap();
            warnings.call_method1("simplefilter", ("always",)).unwrap();
            for expression in [
                "dict(passthrough=['legacy.example'])",
                "dict(allow_placeholder_for=['new.example'], passthrough=['legacy.example'])",
            ] {
                let patches = parse(expression).unwrap();
                assert_eq!(
                    patches[0].passthrough_hosts.last().unwrap(),
                    "legacy.example"
                );
                if expression.contains("allow_placeholder_for") {
                    assert_eq!(patches[0].passthrough_hosts[0], "new.example");
                }
            }
            assert_eq!(recorded.len().unwrap(), 2);
            let warning = recorded.get_item(0).unwrap();
            assert!(
                warning
                    .getattr("category")
                    .unwrap()
                    .is(py.get_type::<pyo3::exceptions::PyDeprecationWarning>())
            );
            assert!(
                warning
                    .getattr("message")
                    .unwrap()
                    .str()
                    .unwrap()
                    .to_str()
                    .unwrap()
                    .contains("allow_placeholder_for")
            );
            assert!(
                parse("dict(passthrough=[])").unwrap()[0]
                    .passthrough_hosts
                    .is_empty()
            );
            assert_eq!(recorded.len().unwrap(), 2);
            context
                .call_method1("__exit__", (py.None(), py.None(), py.None()))
                .unwrap();

            for expression in [
                "dict(substitution={})",
                "dict(substitution=None)",
                "dict(substitution=SecretSubstitution(headers='private-material'))",
                "dict(substitution=SecretSubstitution(query=1))",
                "dict(substitution=SecretSubstitution(body=None))",
                "dict(require_tls_identity=1)",
                "dict(require_tls_identity='private-material')",
                "dict(require_tls_identity=None)",
                "dict(violation_action='private-material')",
                "dict(violation_action=None)",
                "dict(allow_placeholder_for='private-material')",
                "dict(allow_placeholder_for=[1])",
                "dict(passthrough=[None])",
                "dict(unknown='private-material')",
                "dict(env='HOST_KEY', value='private-material')",
            ] {
                let error = match parse(expression) {
                    Ok(_) => panic!("malformed spec accepted: {expression}"),
                    Err(error) => error,
                };
                assert!(!error.to_string().contains("private-material"));
            }
            for (name, previous) in [
                ("microsandbox", previous_package),
                ("microsandbox.types", previous_types),
                ("microsandbox.modify", previous_modify),
            ] {
                if let Some(previous) = previous {
                    modules.set_item(name, previous).unwrap();
                } else {
                    modules.del_item(name).unwrap();
                }
            }
        });
    }

    #[test]
    fn secret_source_exclusivity_rejects_combinations() {
        for (env, value, store) in [
            (true, true, false),
            (true, false, true),
            (false, true, true),
            (true, true, true),
        ] {
            let err = validate_secret_source_exclusivity("STRIPE_KEY", env, value, store)
                .expect_err("combination must be rejected");
            assert!(err.contains("\"STRIPE_KEY\""), "error must name the secret");
            assert!(err.contains("mutually exclusive"));
            assert!(!err.contains("sk_test_123"), "error message leaks value");
        }
    }

    #[test]
    fn secret_source_exclusivity_allows_single_or_none() {
        for (env, value, store) in [
            (false, false, false),
            (true, false, false),
            (false, true, false),
            (false, false, true),
        ] {
            validate_secret_source_exclusivity("API_KEY", env, value, store)
                .expect("single source must be accepted");
        }
    }
}
