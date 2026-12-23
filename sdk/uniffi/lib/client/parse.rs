//! JSON option parsing helpers for UniFFI bridge payloads.

use serde_json::Value;

use crate::error::NativeBridgeError;

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

/// Extract an optional string field from `obj`, ignoring missing keys or explicit JSON `null`.
pub(super) fn parse_opt_str<'a>(
    obj: &'a Value,
    key: &str,
) -> Result<Option<&'a str>, NativeBridgeError> {
    let Some(val) = obj.get(key) else {
        return Ok(None);
    };
    if val.is_null() {
        return Ok(None);
    }
    val.as_str()
        .map(Some)
        .ok_or_else(|| NativeBridgeError::InvalidConfig {
            detail: format!("{key} must be a string"),
        })
}

/// Extract an optional boolean field from `obj`, ignoring missing keys or explicit JSON `null`.
pub(super) fn parse_opt_bool(obj: &Value, key: &str) -> Result<Option<bool>, NativeBridgeError> {
    let Some(val) = obj.get(key) else {
        return Ok(None);
    };
    if val.is_null() {
        return Ok(None);
    }
    val.as_bool()
        .map(Some)
        .ok_or_else(|| NativeBridgeError::InvalidConfig {
            detail: format!("{key} must be a boolean"),
        })
}

/// Extract an optional positive `u8` field from `obj` (`1..=255`).
pub(super) fn parse_opt_u8_positive(
    obj: &Value,
    key: &str,
) -> Result<Option<u8>, NativeBridgeError> {
    let Some(val) = obj.get(key) else {
        return Ok(None);
    };
    if val.is_null() {
        return Ok(None);
    }
    let Some(n) = val.as_u64() else {
        return Err(NativeBridgeError::InvalidConfig {
            detail: format!("{key} must be a positive integer between 1 and {}", u8::MAX),
        });
    };
    if n == 0 || n > u64::from(u8::MAX) {
        return Err(NativeBridgeError::InvalidConfig {
            detail: format!("{key} must be between 1 and {} (got {n})", u8::MAX),
        });
    }
    Ok(Some(n as u8))
}

/// Extract an optional positive `u32` field from `obj` (`1..=u32::MAX`).
pub(super) fn parse_opt_u32_positive(
    obj: &Value,
    key: &str,
) -> Result<Option<u32>, NativeBridgeError> {
    let Some(val) = obj.get(key) else {
        return Ok(None);
    };
    if val.is_null() {
        return Ok(None);
    }
    let Some(n) = val.as_u64() else {
        return Err(NativeBridgeError::InvalidConfig {
            detail: format!(
                "{key} must be a positive integer between 1 and {}",
                u32::MAX
            ),
        });
    };
    if n == 0 || n > u64::from(u32::MAX) {
        return Err(NativeBridgeError::InvalidConfig {
            detail: format!("{key} must be between 1 and {} (got {n})", u32::MAX),
        });
    }
    Ok(Some(n as u32))
}

/// Extract an optional positive `u64` field from `obj` (`>= 1`).
pub(super) fn parse_opt_u64_positive(
    obj: &Value,
    key: &str,
) -> Result<Option<u64>, NativeBridgeError> {
    let Some(val) = obj.get(key) else {
        return Ok(None);
    };
    if val.is_null() {
        return Ok(None);
    }
    let Some(n) = val.as_u64() else {
        return Err(NativeBridgeError::InvalidConfig {
            detail: format!("{key} must be a positive integer"),
        });
    };
    if n == 0 {
        return Err(NativeBridgeError::InvalidConfig {
            detail: format!("{key} must be greater than 0"),
        });
    }
    Ok(Some(n))
}

/// Parse an optional JSON array of strings (`entrypoint`, `cmd`), rejecting non-array or non-string items.
pub(super) fn parse_opt_string_array(
    obj: &Value,
    key: &str,
) -> Result<Option<Vec<String>>, NativeBridgeError> {
    let Some(raw) = obj.get(key).filter(|v| !v.is_null()) else {
        return Ok(None);
    };
    let Some(items) = raw.as_array() else {
        return Err(NativeBridgeError::InvalidConfig {
            detail: format!("{key} must be an array of strings"),
        });
    };

    let mut out = Vec::with_capacity(items.len());
    for item in items {
        let Some(s) = item.as_str() else {
            return Err(NativeBridgeError::InvalidConfig {
                detail: format!("{key} items must be strings"),
            });
        };
        out.push(s.to_owned());
    }

    Ok(Some(out))
}

/// Parse an optional JSON object of string key-value pairs (`env`, `labels`), rejecting non-string values.
pub(super) fn parse_opt_string_pairs(
    obj: &Value,
    key: &str,
) -> Result<Option<Vec<(String, String)>>, NativeBridgeError> {
    let Some(raw) = obj.get(key).filter(|v| !v.is_null()) else {
        return Ok(None);
    };
    let pairs = parse_string_pairs(raw, key, key)?;
    Ok(Some(pairs))
}

/// Parse a JSON object strictly into `(String, String)` pairs, validating every value is a string.
pub(super) fn parse_string_pairs(
    raw: &Value,
    field_label: &str,
    key_prefix: &str,
) -> Result<Vec<(String, String)>, NativeBridgeError> {
    let Some(map) = raw.as_object() else {
        return Err(NativeBridgeError::InvalidConfig {
            detail: format!("{field_label} must be a JSON object of string values"),
        });
    };

    let mut pairs = Vec::with_capacity(map.len());
    for (k, v) in map {
        let Some(val) = v.as_str() else {
            return Err(NativeBridgeError::InvalidConfig {
                detail: format!("{key_prefix}.{k} must be a string"),
            });
        };
        pairs.push((k.clone(), val.to_owned()));
    }

    Ok(pairs)
}

/// Extract lenient string key-value pairs from a JSON object field (skipping non-string values).
pub(super) fn extract_lenient_string_pairs(obj: &Value, key: &str) -> Vec<(String, String)> {
    let Some(map) = obj.get(key).and_then(Value::as_object) else {
        return Vec::new();
    };
    map.iter()
        .filter_map(|(k, v)| v.as_str().map(|s| (k.clone(), s.to_owned())))
        .collect()
}
