//! Structured validation errors.
//!
//! A [`FieldError`] names the offending field with a path rooted at the request body (for
//! example `spec.checks[0].options.mode`), a machine-readable [`FieldErrorCode`] and a human
//! message. Messages describe the rule that failed and **never echo the submitted value**:
//! submitted data may be personal data and must not reach logs or responses
//! (docs/architecture.md §10, §11).

use serde::{Deserialize, Serialize};

wire_enum! {
    /// Machine-readable reason for a [`FieldError`]. Open within v1: clients must tolerate
    /// codes they do not know.
    pub enum FieldErrorCode {
        /// A required field is missing.
        Required => "required",
        /// The field is not part of the schema.
        UnknownField => "unknown_field",
        /// The value has the wrong JSON type.
        InvalidType => "invalid_type",
        /// The value is not one of the accepted values.
        InvalidValue => "invalid_value",
        /// The value does not match the required pattern.
        InvalidFormat => "invalid_format",
        /// The value is not an acceptable URL.
        InvalidUrl => "invalid_url",
        /// The value is shorter than allowed.
        TooShort => "too_short",
        /// The value is longer (or larger) than allowed.
        TooLong => "too_long",
        /// The collection has fewer entries than allowed.
        TooFew => "too_few",
        /// The collection has more entries than allowed.
        TooMany => "too_many",
        /// The number is outside its allowed range.
        OutOfRange => "out_of_range",
        /// The value must be unique but repeats an earlier one.
        Duplicate => "duplicate",
        /// A policy has no required check.
        NoRequiredCheck => "no_required_check",
        /// `min_assurance` exceeds what the required checks' engine kinds can provide.
        ExceedsAssuranceCeiling => "exceeds_assurance_ceiling",
    }
}

/// One validation failure: `{field, code, message}` in problem+json `errors[]`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, thiserror::Error)]
#[error("{field}: {message}")]
pub struct FieldError {
    /// Path of the offending field, e.g. `return_url` or `spec.checks[0].key`.
    pub field: String,
    /// Machine-readable error code.
    pub code: FieldErrorCode,
    /// Human-readable rule description. Never contains the submitted value.
    pub message: String,
}

impl FieldError {
    /// Creates a field error. `message` must not contain the submitted value.
    pub fn new(field: impl Into<String>, code: FieldErrorCode, message: impl Into<String>) -> Self {
        Self {
            field: field.into(),
            code,
            message: message.into(),
        }
    }
}

/// A string is not a known value of a domain enum. The input is deliberately not included.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("unknown {type_name} value")]
pub struct ParseEnumError {
    type_name: &'static str,
}

impl ParseEnumError {
    pub(crate) const fn new(type_name: &'static str) -> Self {
        Self { type_name }
    }

    /// The Rust name of the enum that failed to parse.
    #[must_use]
    pub const fn type_name(&self) -> &'static str {
        self.type_name
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn field_error_serializes_as_problem_entry() {
        let error = FieldError::new("return_url", FieldErrorCode::InvalidUrl, "must use https");
        let json = serde_json::to_value(&error).unwrap();
        assert_eq!(
            json,
            serde_json::json!({"field": "return_url", "code": "invalid_url", "message": "must use https"})
        );
        assert_eq!(serde_json::from_value::<FieldError>(json).unwrap(), error);
        assert_eq!(error.to_string(), "return_url: must use https");
    }

    #[test]
    fn codes_round_trip_through_their_wire_names() {
        for code in FieldErrorCode::ALL {
            assert_eq!(code.as_str().parse::<FieldErrorCode>().unwrap(), *code);
            assert_eq!(
                serde_json::to_value(code).unwrap(),
                serde_json::Value::String(code.as_str().to_owned())
            );
        }
    }

    #[test]
    fn parse_enum_error_does_not_echo_the_input() {
        let error = "secret-looking-input"
            .parse::<FieldErrorCode>()
            .unwrap_err();
        assert_eq!(error.type_name(), "FieldErrorCode");
        assert!(!error.to_string().contains("secret-looking-input"));
        assert!(FieldErrorCode::try_from(String::from("required")).is_ok());
    }
}
