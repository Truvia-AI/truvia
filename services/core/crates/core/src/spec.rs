//! Parsing a submitted policy spec (raw JSON) into an expanded, validated
//! [`PolicySpec`] with field errors that never echo submitted values (docs/architecture.md
//! §5.5, §10, §11).
//!
//! Two stages:
//!
//! 1. **Shape.** The JSON is deserialized into [`PolicySpecInput`] (unknown fields rejected
//!    everywhere) with `serde_path_to_error`, so a failure is reported at its path, e.g.
//!    `spec.checks[0].engine` or `spec.decision.surprise`. serde's message, which may quote
//!    the value, is reduced to a [`FieldErrorCode`] and replaced by a fixed message. Path
//!    segments that are not plain identifiers (arbitrary keys a client sent) are cut off, so
//!    the path never echoes input either.
//! 2. **Rules.** [`PolicySpecInput::expand`] applies every rule of §5.5 and reports all
//!    violations, including per-option errors such as `spec.checks[0].options.mode`.

use serde_json::Value;
use truvia_domain::errors::{FieldError, FieldErrorCode};
use truvia_domain::policy::{PolicySpec, PolicySpecInput};

/// The request-body field holding the spec.
const FIELD: &str = "spec";

/// Parses and expands a submitted spec. `None` and JSON `null` are `required`.
pub(crate) fn parse(value: Option<Value>) -> Result<PolicySpec, Vec<FieldError>> {
    let value = match value {
        None | Some(Value::Null) => {
            return Err(vec![FieldError::new(
                FIELD,
                FieldErrorCode::Required,
                "is required",
            )]);
        }
        Some(value) => value,
    };
    if !value.is_object() {
        return Err(vec![FieldError::new(
            FIELD,
            FieldErrorCode::InvalidType,
            "must be a JSON object",
        )]);
    }
    let input: PolicySpecInput =
        serde_path_to_error::deserialize(value).map_err(|error| vec![shape_error(&error)])?;
    input.expand()
}

/// Maps a deserialization failure to a value-free field error.
fn shape_error(error: &serde_path_to_error::Error<serde_json::Error>) -> FieldError {
    let mut field = String::from(FIELD);
    for segment in error.path() {
        match segment {
            serde_path_to_error::Segment::Seq { index } => {
                field.push('[');
                field.push_str(&index.to_string());
                field.push(']');
            }
            serde_path_to_error::Segment::Map { key } if is_plain_identifier(key) => {
                field.push('.');
                field.push_str(key);
            }
            // A key that is not a plain identifier, an enum variant or an unknown segment:
            // stop here rather than echo arbitrary input.
            serde_path_to_error::Segment::Map { .. }
            | serde_path_to_error::Segment::Enum { .. }
            | serde_path_to_error::Segment::Unknown => break,
        }
    }
    // serde's messages start with a fixed phrase; anything after it may quote the value and
    // is never used, except the backticked field name of "missing field", which comes from
    // the schema.
    let message = error.inner().to_string();
    if message.starts_with("unknown field") {
        FieldError::new(field, FieldErrorCode::UnknownField, "is not a known field")
    } else if let Some(rest) = message.strip_prefix("missing field `") {
        if let Some(name) = rest
            .split('`')
            .next()
            .filter(|name| is_plain_identifier(name))
        {
            field.push('.');
            field.push_str(name);
        }
        FieldError::new(field, FieldErrorCode::Required, "is required")
    } else if message.starts_with("invalid type") {
        FieldError::new(field, FieldErrorCode::InvalidType, "has the wrong type")
    } else if message.starts_with("unknown variant") {
        FieldError::new(
            field,
            FieldErrorCode::InvalidValue,
            "is not one of the accepted values",
        )
    } else {
        FieldError::new(field, FieldErrorCode::InvalidValue, "is invalid")
    }
}

/// `[A-Za-z0-9_-]{1,64}`: safe to include in a field path.
fn is_plain_identifier(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 64
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
}

#[cfg(test)]
mod tests {
    use serde_json::json;
    use truvia_domain::engine::EngineKind;

    use super::*;

    const SECRET: &str = "SECRET-VALUE-7731";

    fn errors(value: Value) -> Vec<(String, FieldErrorCode)> {
        let errors = parse(Some(value)).unwrap_err();
        for error in &errors {
            assert!(
                !error.message.contains(SECRET) && !error.field.contains(SECRET),
                "error echoes input: {error:?}"
            );
        }
        errors
            .into_iter()
            .map(|error| (error.field, error.code))
            .collect()
    }

    fn one(field: &str, code: FieldErrorCode) -> Vec<(String, FieldErrorCode)> {
        vec![(field.to_owned(), code)]
    }

    #[test]
    fn the_documented_minimal_spec_expands() {
        let spec = parse(Some(json!({"checks": [{"engine": "face_liveness"}]}))).unwrap();
        assert_eq!(spec.checks.len(), 1);
        assert_eq!(spec.checks[0].engine, EngineKind::FaceLiveness);
        assert_eq!(spec.checks[0].key.as_str(), "face_liveness");
        assert!(spec.checks[0].required);
        assert_eq!(spec.session.ttl_seconds, 1800);
    }

    #[test]
    fn missing_and_non_object_specs() {
        assert_eq!(parse(None).unwrap_err()[0].code, FieldErrorCode::Required);
        assert_eq!(parse(Some(Value::Null)).unwrap_err()[0].field, "spec");
        assert_eq!(
            errors(json!([SECRET])),
            one("spec", FieldErrorCode::InvalidType)
        );
        assert_eq!(
            errors(json!(SECRET)),
            one("spec", FieldErrorCode::InvalidType)
        );
    }

    #[test]
    fn unknown_fields_are_reported_at_their_path() {
        assert_eq!(
            errors(json!({"checks": [{"engine": "face_liveness"}], "surprise": SECRET})),
            one("spec.surprise", FieldErrorCode::UnknownField)
        );
        assert_eq!(
            errors(json!({"checks": [{"engine": "face_liveness", "mode": SECRET}]})),
            one("spec.checks[0].mode", FieldErrorCode::UnknownField)
        );
        assert_eq!(
            errors(json!({"checks": [{"engine": "face_liveness"}], "decision": {"x": 1}})),
            one("spec.decision.x", FieldErrorCode::UnknownField)
        );
        assert_eq!(
            errors(json!({"checks": [{"engine": "face_liveness"}], "session": {"ttl": 1}})),
            one("spec.session.ttl", FieldErrorCode::UnknownField)
        );
    }

    #[test]
    fn unknown_options_are_reported_per_option() {
        assert_eq!(
            errors(json!({"checks": [{"engine": "face_liveness", "options": {"mode": SECRET}}]})),
            one("spec.checks[0].options.mode", FieldErrorCode::UnknownField)
        );
    }

    #[test]
    fn keys_that_are_not_identifiers_are_never_echoed() {
        let key = format!("{SECRET} with spaces");
        let mut body = serde_json::Map::new();
        body.insert("checks".into(), json!([{"engine": "face_liveness"}]));
        body.insert(key.clone(), json!(1));
        assert_eq!(
            errors(Value::Object(body)),
            one("spec", FieldErrorCode::UnknownField)
        );
        let mut options = serde_json::Map::new();
        options.insert(key, json!(1));
        assert_eq!(
            errors(json!({"checks": [{"engine": "face_liveness", "options": options}]})),
            one("spec.checks[0].options", FieldErrorCode::UnknownField)
        );
    }

    #[test]
    fn wrong_types_and_values() {
        assert_eq!(
            errors(json!({"checks": [{"engine": SECRET}]})),
            one("spec.checks[0].engine", FieldErrorCode::InvalidValue)
        );
        assert_eq!(
            errors(json!({"checks": [{"engine": 7}]})),
            one("spec.checks[0].engine", FieldErrorCode::InvalidType)
        );
        assert_eq!(
            errors(json!({"checks": SECRET})),
            one("spec.checks", FieldErrorCode::InvalidType)
        );
        assert_eq!(
            errors(
                json!({"checks": [{"engine": "face_liveness"}], "decision": {"review_threshold": SECRET}})
            ),
            one(
                "spec.decision.review_threshold",
                FieldErrorCode::InvalidType
            )
        );
        assert_eq!(
            errors(
                json!({"checks": [{"engine": "face_liveness"}], "session": {"ttl_seconds": -5}})
            ),
            one("spec.session.ttl_seconds", FieldErrorCode::InvalidValue)
        );
        assert_eq!(
            errors(json!({"checks": [{"engine": "face_liveness", "required": "yes"}]})),
            one("spec.checks[0].required", FieldErrorCode::InvalidType)
        );
    }

    #[test]
    fn missing_required_fields_name_the_field() {
        assert_eq!(
            errors(json!({"checks": [{"key": "liveness"}]})),
            one("spec.checks[0].engine", FieldErrorCode::Required)
        );
    }

    #[test]
    fn rule_violations_come_from_the_domain() {
        assert_eq!(
            errors(json!({})),
            one("spec.checks", FieldErrorCode::TooFew)
        );
        assert_eq!(
            errors(json!({
                "checks": [{"engine": "media"}],
                "decision": {"min_assurance": "substantial"},
                "session": {"ttl_seconds": 10}
            })),
            vec![
                (
                    "spec.decision.min_assurance".to_owned(),
                    FieldErrorCode::ExceedsAssuranceCeiling
                ),
                (
                    "spec.session.ttl_seconds".to_owned(),
                    FieldErrorCode::OutOfRange
                ),
            ]
        );
        assert_eq!(
            errors(json!({"checks": [{"engine": "face_liveness", "key": SECRET}]})),
            one("spec.checks[0].key", FieldErrorCode::InvalidFormat)
        );
    }
}
