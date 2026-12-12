//! Conversions between stored values and domain types. A stored value that does not decode
//! is reported by column name only, never by value.

use serde::Serialize;
use serde::de::DeserializeOwned;
use serde_json::Value;
use truvia_domain::validation::Name;

use crate::error::StoreError;

/// A domain enum from its stored wire name.
pub(crate) fn wire<T: TryFrom<String>>(value: String, column: &str) -> Result<T, StoreError> {
    T::try_from(value).map_err(|_| StoreError::invalid_stored(column))
}

/// A display name.
pub(crate) fn name(value: &str, column: &str) -> Result<Name, StoreError> {
    Name::parse(value).map_err(|_| StoreError::invalid_stored(column))
}

/// A serde type from a `jsonb` column.
pub(crate) fn from_json<T: DeserializeOwned>(value: Value, column: &str) -> Result<T, StoreError> {
    serde_json::from_value(value).map_err(|_| StoreError::invalid_stored(column))
}

/// A serde type into a `jsonb` value. Fails, as a typed misuse naming only `what`, for a
/// type that cannot be represented in JSON or for a string or key containing U+0000, which
/// `jsonb` cannot store (SQLSTATE 22P05). Domain types reject NUL when they are parsed, so
/// either case is a bug, never a database error.
pub(crate) fn to_json<T: Serialize + ?Sized>(value: &T, what: &str) -> Result<Value, StoreError> {
    let json = serde_json::to_value(value)
        .map_err(|_| StoreError::Internal(format!("cannot serialize {what}")))?;
    if contains_nul(&json) {
        return Err(StoreError::misuse(&format!(
            "{what} contains U+0000, which jsonb cannot store"
        )));
    }
    Ok(json)
}

/// Whether any string or object key in `value` contains U+0000.
fn contains_nul(value: &Value) -> bool {
    match value {
        Value::String(text) => text.contains('\0'),
        Value::Array(items) => items.iter().any(contains_nul),
        Value::Object(map) => map
            .iter()
            .any(|(key, item)| key.contains('\0') || contains_nul(item)),
        Value::Null | Value::Bool(_) | Value::Number(_) => false,
    }
}

/// A policy version number from its `integer` column.
pub(crate) fn version(value: i32, column: &str) -> Result<u32, StoreError> {
    u32::try_from(value)
        .ok()
        .filter(|version| *version >= 1)
        .ok_or_else(|| StoreError::invalid_stored(column))
}

#[cfg(test)]
mod tests {
    use truvia_domain::session::SessionStatus;

    use super::*;

    #[test]
    fn enums_decode_and_errors_name_only_the_column() {
        let status: SessionStatus = wire("in_progress".to_owned(), "s.status").unwrap();
        assert_eq!(status, SessionStatus::InProgress);
        let error = wire::<SessionStatus>("leaked-value".to_owned(), "s.status").unwrap_err();
        assert!(!error.to_string().contains("leaked-value"));
        assert!(error.to_string().contains("s.status"));
    }

    #[test]
    fn json_with_nul_is_a_typed_misuse_never_a_database_error() {
        use serde_json::json;
        // PostgreSQL jsonb rejects U+0000 (SQLSTATE 22P05); it must never get that far.
        for value in [
            json!({"note": "secret\u{0}"}),
            json!({"outer": [1, {"inner": "secret\u{0}"}]}),
            json!({"secret\u{0}key": 1}),
            json!("secret\u{0}"),
        ] {
            let error = to_json(&value, "the probe").unwrap_err();
            assert_eq!(
                error,
                StoreError::misuse("the probe contains U+0000, which jsonb cannot store")
            );
            assert!(!error.to_string().contains("secret"), "{error}");
        }
        let fine = json!({"note": "line\nbreak", "list": ["a", 1, null]});
        assert_eq!(to_json(&fine, "the probe").unwrap(), fine);
    }

    #[test]
    fn versions_must_be_positive() {
        assert_eq!(version(3, "v").unwrap(), 3);
        assert!(version(0, "v").is_err());
        assert!(version(-1, "v").is_err());
    }
}
