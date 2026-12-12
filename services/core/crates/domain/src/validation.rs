//! Validated input values (docs/architecture.md §9, §10; docs/api/v1.md).
//!
//! Each type can only be constructed through its parser, so holding one proves the value is
//! valid. Parsers return [`FieldError`]s under the field's public name (`name`,
//! `external_ref`, `return_url`, `metadata`) and never echo the submitted value. Callers
//! that use a different field name may overwrite `FieldError::field`.

use std::fmt;
use std::net::{Ipv4Addr, Ipv6Addr};

use serde::{Deserialize, Deserializer, Serialize, Serializer};
use serde_json::{Map, Value};
use url::{Host, Url};

use crate::errors::{FieldError, FieldErrorCode};
use crate::tenancy::Environment;

/// A display name for a tenant, project, API key or policy: 1 to 200 characters, not blank,
/// no control characters.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Name(String);

impl Name {
    /// Maximum length in characters.
    pub const MAX_CHARS: usize = 200;
    const FIELD: &'static str = "name";

    /// Validates a name. Errors are reported under the field `name`.
    pub fn parse(value: &str) -> Result<Self, FieldError> {
        let chars = value.chars().count();
        if chars == 0 || chars > Self::MAX_CHARS {
            let code = if chars == 0 {
                FieldErrorCode::TooShort
            } else {
                FieldErrorCode::TooLong
            };
            return Err(FieldError::new(
                Self::FIELD,
                code,
                "must be between 1 and 200 characters",
            ));
        }
        if value.chars().all(char::is_whitespace) {
            return Err(FieldError::new(
                Self::FIELD,
                FieldErrorCode::InvalidValue,
                "must not be blank",
            ));
        }
        if value.chars().any(char::is_control) {
            return Err(FieldError::new(
                Self::FIELD,
                FieldErrorCode::InvalidFormat,
                "must not contain control characters",
            ));
        }
        Ok(Self(value.to_owned()))
    }

    /// The name as given.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// The business's opaque reference for the end user, e.g. its internal user id:
/// `[A-Za-z0-9_.:-]{1,128}`. The character set keeps out email addresses. It is pseudonymous
/// personal data: never log it, copy it into audit events or send it to engines.
///
/// It has no `Display`, so `{}` and `%field` in a log cannot print it; use
/// [`ExternalRef::as_str`] where the raw value is genuinely needed (persistence, responses):
///
/// ```compile_fail
/// let external_ref = truvia_domain::validation::ExternalRef::parse("user_1").unwrap();
/// let _ = format!("{external_ref}");
/// ```
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct ExternalRef(String);

/// Redacted: the value is personal data and must never reach a log.
impl fmt::Debug for ExternalRef {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ExternalRef(<redacted>)")
    }
}

impl ExternalRef {
    /// Maximum length in characters.
    pub const MAX_LEN: usize = 128;
    const FIELD: &'static str = "external_ref";

    /// Validates an external reference. Errors are reported under the field `external_ref`.
    pub fn parse(value: &str) -> Result<Self, FieldError> {
        if value.is_empty() || value.len() > Self::MAX_LEN {
            let code = if value.is_empty() {
                FieldErrorCode::TooShort
            } else {
                FieldErrorCode::TooLong
            };
            return Err(FieldError::new(
                Self::FIELD,
                code,
                "must be between 1 and 128 characters",
            ));
        }
        if !value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b':' | b'-'))
        {
            return Err(FieldError::new(
                Self::FIELD,
                FieldErrorCode::InvalidFormat,
                "may contain only letters, digits, '_', '.', ':' and '-'",
            ));
        }
        Ok(Self(value.to_owned()))
    }

    /// The reference as given.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// The URL the end user is sent back to (docs/architecture.md §9):
///
/// * absolute, at most 2048 characters, no userinfo, no fragment, no whitespace or control
///   characters;
/// * `https` for `live` projects; `test` projects may also use `http` when the parsed host is
///   exactly `localhost`, `127.0.0.1` or `[::1]`.
///
/// The URL is kept in its canonical WHATWG serialization, which browsers parse identically, so
/// what is validated is exactly what the user is redirected to. Truvia never appends anything.
/// It is pseudonymous personal data: log only [`ReturnUrl::origin`]. It has no `Display`,
/// so `{}` and `%field` cannot print it; use [`ReturnUrl::as_str`] for persistence and
/// responses:
///
/// ```compile_fail
/// use truvia_domain::tenancy::Environment;
/// use truvia_domain::validation::ReturnUrl;
/// let url = ReturnUrl::parse("https://shop.example/return?user=1", Environment::Live).unwrap();
/// let _ = format!("{url}");
/// ```
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct ReturnUrl(Url);

/// Shows only the origin, the one part of a return URL that may be logged.
impl fmt::Debug for ReturnUrl {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ReturnUrl")
            .field("origin", &self.origin())
            .finish_non_exhaustive()
    }
}

impl ReturnUrl {
    /// Maximum length in characters, before and after normalization.
    pub const MAX_LEN: usize = 2048;
    const FIELD: &'static str = "return_url";

    /// Validates a return URL for a project in `environment`. Errors are reported under the
    /// field `return_url`.
    pub fn parse(value: &str, environment: Environment) -> Result<Self, FieldError> {
        let url = parse_return_url_structure(value)?;
        match (url.scheme(), environment) {
            ("https", _) => Ok(Self(url)),
            ("http", Environment::Test) if is_loopback_host(&url) => Ok(Self(url)),
            ("http", Environment::Test) => Err(invalid_url(
                "must use https; test projects may use http only for localhost, 127.0.0.1 or [::1]",
            )),
            _ => Err(invalid_url("must be an absolute https URL")),
        }
    }

    /// The canonical URL, exactly as stored and redirected to.
    #[must_use]
    pub fn as_str(&self) -> &str {
        self.0.as_str()
    }

    /// The origin (`scheme://host[:port]`), the only part that may be logged.
    #[must_use]
    pub fn origin(&self) -> String {
        self.0.origin().ascii_serialization()
    }
}

fn invalid_url(message: &'static str) -> FieldError {
    FieldError::new(ReturnUrl::FIELD, FieldErrorCode::InvalidUrl, message)
}

fn too_long_url() -> FieldError {
    FieldError::new(
        ReturnUrl::FIELD,
        FieldErrorCode::TooLong,
        "must be at most 2048 characters",
    )
}

/// The environment-independent rules. The scheme is further restricted by the caller.
fn parse_return_url_structure(value: &str) -> Result<Url, FieldError> {
    if value.chars().count() > ReturnUrl::MAX_LEN {
        return Err(too_long_url());
    }
    if value.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err(invalid_url(
            "must not contain whitespace or control characters",
        ));
    }
    let url = Url::parse(value).map_err(|_| invalid_url("must be an absolute https URL"))?;
    if !matches!(url.scheme(), "https" | "http") || url.host().is_none() {
        return Err(invalid_url("must be an absolute https URL"));
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err(invalid_url("must not contain credentials (userinfo)"));
    }
    if url.fragment().is_some() {
        return Err(invalid_url("must not contain a fragment"));
    }
    if url.as_str().chars().count() > ReturnUrl::MAX_LEN {
        return Err(too_long_url());
    }
    Ok(url)
}

fn is_loopback_host(url: &Url) -> bool {
    match url.host() {
        Some(Host::Domain(domain)) => domain == "localhost",
        Some(Host::Ipv4(ip)) => ip == Ipv4Addr::LOCALHOST,
        Some(Host::Ipv6(ip)) => ip == Ipv6Addr::LOCALHOST,
        None => false,
    }
}

/// Business-supplied session metadata (docs/api/v1.md): a flat JSON object with at most 20
/// keys matching `[A-Za-z0-9_.-]{1,40}`, whose values are strings of at most 500 characters,
/// numbers, booleans or null, and whose serialization is at most 4 KiB. String values must
/// not contain U+0000, which PostgreSQL `jsonb` cannot store. It is pseudonymous
/// personal data: never log it or copy it out of the session row.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct Metadata(Map<String, Value>);

/// Redacted: shows only how many entries there are, never keys or values.
impl fmt::Debug for Metadata {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Metadata")
            .field("entries", &self.0.len())
            .finish_non_exhaustive()
    }
}

impl Metadata {
    /// Maximum number of keys.
    pub const MAX_KEYS: usize = 20;
    /// Maximum key length in characters.
    pub const MAX_KEY_LEN: usize = 40;
    /// Maximum string value length in characters.
    pub const MAX_STRING_CHARS: usize = 500;
    /// Maximum size of the JSON serialization in bytes.
    pub const MAX_BYTES: usize = 4096;
    const FIELD: &'static str = "metadata";

    /// Validates a JSON value, which must be an object. Errors are reported under `metadata`,
    /// or `metadata.<key>` for a bad value under a valid key; invalid keys are never echoed.
    pub fn parse(value: Value) -> Result<Self, Vec<FieldError>> {
        match value {
            Value::Object(map) => Self::from_map(map),
            _ => Err(vec![FieldError::new(
                Self::FIELD,
                FieldErrorCode::InvalidType,
                "must be a JSON object",
            )]),
        }
    }

    /// Validates a JSON object.
    pub fn from_map(map: Map<String, Value>) -> Result<Self, Vec<FieldError>> {
        let mut errors = Vec::new();
        if map.len() > Self::MAX_KEYS {
            errors.push(FieldError::new(
                Self::FIELD,
                FieldErrorCode::TooMany,
                "must have at most 20 keys",
            ));
        }
        let mut bad_key = false;
        for (key, value) in &map {
            if !is_metadata_key(key) {
                bad_key = true;
                continue;
            }
            let field = format!("{}.{key}", Self::FIELD);
            match value {
                Value::String(text) if text.chars().count() > Self::MAX_STRING_CHARS => {
                    errors.push(FieldError::new(
                        field,
                        FieldErrorCode::TooLong,
                        "string values must be at most 500 characters",
                    ));
                }
                // PostgreSQL jsonb cannot store U+0000. Other control characters can.
                Value::String(text) if text.contains('\0') => errors.push(FieldError::new(
                    field,
                    FieldErrorCode::InvalidValue,
                    "string values must not contain U+0000",
                )),
                Value::Array(_) | Value::Object(_) => errors.push(FieldError::new(
                    field,
                    FieldErrorCode::InvalidType,
                    "values must be a string, a number, a boolean or null",
                )),
                _ => {}
            }
        }
        if bad_key {
            errors.push(FieldError::new(
                Self::FIELD,
                FieldErrorCode::InvalidFormat,
                "keys must be 1 to 40 characters of letters, digits, '_', '.' and '-'",
            ));
        }
        let size = serde_json::to_string(&map).map_or(usize::MAX, |json| json.len());
        if size > Self::MAX_BYTES {
            errors.push(FieldError::new(
                Self::FIELD,
                FieldErrorCode::TooLong,
                "must serialize to at most 4096 bytes",
            ));
        }
        if errors.is_empty() {
            Ok(Self(map))
        } else {
            Err(errors)
        }
    }

    /// The validated object.
    #[must_use]
    pub fn as_map(&self) -> &Map<String, Value> {
        &self.0
    }

    /// Consumes the metadata, returning the validated object.
    #[must_use]
    pub fn into_map(self) -> Map<String, Value> {
        self.0
    }

    /// Whether there are no keys.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

fn is_metadata_key(key: &str) -> bool {
    !key.is_empty()
        && key.len() <= Metadata::MAX_KEY_LEN
        && key
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'))
}

/// Error used when a validated value fails to deserialize. Reports only the rule.
fn de_error<E: serde::de::Error>(error: &FieldError) -> E {
    E::custom(format_args!("{}: {}", error.field, error.message))
}

macro_rules! string_serde {
    ($name:ident, |$value:ident| $parse:expr) => {
        impl Serialize for $name {
            fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
                serializer.serialize_str(self.as_str())
            }
        }

        impl<'de> Deserialize<'de> for $name {
            fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
                let $value = String::deserialize(deserializer)?;
                $parse.map_err(|error| de_error(&error))
            }
        }
    };
}

// Only `Name` is displayable. `ExternalRef` and `ReturnUrl` are personal data and have no
// `Display`, so `{}` or a `%field` in a log cannot print them.
impl fmt::Display for Name {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

string_serde!(Name, |value| Name::parse(&value));
string_serde!(ExternalRef, |value| ExternalRef::parse(&value));
// Stored URLs passed the environment check when they were created; on load, only the
// environment-independent rules (https, or http on a loopback host) are re-checked.
string_serde!(ReturnUrl, |value| parse_return_url_structure(&value)
    .and_then(|url| {
        if url.scheme() == "https" || is_loopback_host(&url) {
            Ok(ReturnUrl(url))
        } else {
            Err(invalid_url("must be an absolute https URL"))
        }
    }));

impl Serialize for Metadata {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        self.0.serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for Metadata {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let map = Map::<String, Value>::deserialize(deserializer)?;
        Self::from_map(map).map_err(|errors| match errors.first() {
            Some(error) => de_error(error),
            None => serde::de::Error::custom("invalid metadata"),
        })
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn code<T: fmt::Debug>(result: Result<T, FieldError>) -> FieldErrorCode {
        result.unwrap_err().code
    }

    #[test]
    fn name_accepts_1_to_200_characters() {
        assert_eq!(
            Name::parse("Signup: liveness").unwrap().as_str(),
            "Signup: liveness"
        );
        assert!(Name::parse("x").is_ok());
        assert!(
            Name::parse(&"é".repeat(200)).is_ok(),
            "limit counts characters, not bytes"
        );
        assert_eq!(code(Name::parse("")), FieldErrorCode::TooShort);
        assert_eq!(code(Name::parse(&"a".repeat(201))), FieldErrorCode::TooLong);
    }

    #[test]
    fn name_rejects_blank_and_control_characters() {
        assert_eq!(code(Name::parse("   ")), FieldErrorCode::InvalidValue);
        assert_eq!(code(Name::parse("a\nb")), FieldErrorCode::InvalidFormat);
        assert_eq!(code(Name::parse("a\u{7}b")), FieldErrorCode::InvalidFormat);
        let error = Name::parse("").unwrap_err();
        assert_eq!(error.field, "name");
    }

    #[test]
    fn external_ref_follows_the_documented_pattern() {
        for valid in ["user_8812", "a", "A-b.c:d_e", &"9".repeat(128)] {
            assert_eq!(ExternalRef::parse(valid).unwrap().as_str(), valid);
        }
        assert_eq!(code(ExternalRef::parse("")), FieldErrorCode::TooShort);
        assert_eq!(
            code(ExternalRef::parse(&"9".repeat(129))),
            FieldErrorCode::TooLong
        );
        for invalid in [
            "jane@example.com",
            "has space",
            "slash/es",
            "ümlaut",
            "plus+1",
        ] {
            let error = ExternalRef::parse(invalid).unwrap_err();
            assert_eq!(error.code, FieldErrorCode::InvalidFormat, "{invalid}");
            assert_eq!(error.field, "external_ref");
            assert!(!error.message.contains(invalid));
        }
    }

    #[test]
    fn return_url_requires_https_for_live_projects() {
        let url = ReturnUrl::parse(
            "https://app.example.com/after-verification?x=1",
            Environment::Live,
        )
        .unwrap();
        assert_eq!(
            url.as_str(),
            "https://app.example.com/after-verification?x=1"
        );
        assert_eq!(url.origin(), "https://app.example.com");
        for insecure in [
            "http://app.example.com/",
            "http://localhost:3000/",
            "http://127.0.0.1/",
        ] {
            let error = ReturnUrl::parse(insecure, Environment::Live).unwrap_err();
            assert_eq!(error.code, FieldErrorCode::InvalidUrl, "{insecure}");
            assert_eq!(error.field, "return_url");
        }
    }

    #[test]
    fn return_url_allows_http_only_on_exact_loopback_hosts_in_test() {
        for loopback in [
            "http://localhost:3000/done",
            "http://LOCALHOST/done",
            "http://127.0.0.1:8080/",
            "http://[::1]/",
        ] {
            assert!(
                ReturnUrl::parse(loopback, Environment::Test).is_ok(),
                "{loopback}"
            );
        }
        for other in [
            "http://example.com/",
            "http://localhost.example.com/",
            "http://localhost./",
            "http://127.0.0.2/",
            "http://[::2]/",
            "http://0.0.0.0/",
        ] {
            assert_eq!(
                code(ReturnUrl::parse(other, Environment::Test)),
                FieldErrorCode::InvalidUrl,
                "{other}"
            );
        }
        assert!(ReturnUrl::parse("https://example.com/", Environment::Test).is_ok());
    }

    #[test]
    fn return_url_rejects_structural_problems() {
        for invalid in [
            "",
            "/relative/path",
            "example.com/path",
            "javascript:alert(1)",
            "data:text/html,hi",
            "ftp://example.com/file",
            "https://user:pass@example.com/",
            "https://user@example.com/",
            "https://example.com/#fragment",
            "https://example.com/#",
            "https://example.com/ path",
            " https://example.com/",
            "https://example.com/\n",
            "https://exa\tmple.com/",
        ] {
            assert_eq!(
                code(ReturnUrl::parse(invalid, Environment::Test)),
                FieldErrorCode::InvalidUrl,
                "{invalid:?}"
            );
        }
    }

    #[test]
    fn return_url_length_is_limited_before_and_after_normalization() {
        let base = "https://example.com/";
        let at_limit = format!("{base}{}", "a".repeat(ReturnUrl::MAX_LEN - base.len()));
        assert!(ReturnUrl::parse(&at_limit, Environment::Live).is_ok());
        let over = format!("{at_limit}a");
        assert_eq!(
            code(ReturnUrl::parse(&over, Environment::Live)),
            FieldErrorCode::TooLong
        );
        // A non-ASCII path is percent-encoded by normalization and grows past the limit.
        let grows = format!("{base}{}", "é".repeat(1000));
        assert_eq!(
            code(ReturnUrl::parse(&grows, Environment::Live)),
            FieldErrorCode::TooLong
        );
    }

    #[test]
    fn return_url_is_stored_in_canonical_form() {
        let url = ReturnUrl::parse("HTTPS://App.Example.com", Environment::Live).unwrap();
        assert_eq!(url.as_str(), "https://app.example.com/");
        let url = ReturnUrl::parse("http://127.1:3000/x", Environment::Test).unwrap();
        assert_eq!(url.as_str(), "http://127.0.0.1:3000/x");
    }

    #[test]
    fn return_url_serde_round_trips_and_rechecks_structure() {
        let url = ReturnUrl::parse("https://app.example.com/done", Environment::Live).unwrap();
        let json = serde_json::to_value(&url).unwrap();
        assert_eq!(json, json!("https://app.example.com/done"));
        assert_eq!(serde_json::from_value::<ReturnUrl>(json).unwrap(), url);
        assert!(serde_json::from_value::<ReturnUrl>(json!("http://localhost/")).is_ok());
        assert!(serde_json::from_value::<ReturnUrl>(json!("http://example.com/")).is_err());
        assert!(serde_json::from_value::<ReturnUrl>(json!("https://a.example/#x")).is_err());
    }

    #[test]
    fn metadata_accepts_the_documented_shape() {
        let metadata = Metadata::parse(json!({
            "plan": "pro",
            "seats": 3,
            "ratio": 0.5,
            "trial": false,
            "note": null,
            "A-b.c_9": "x"
        }))
        .unwrap();
        assert_eq!(metadata.as_map().len(), 6);
        assert!(Metadata::parse(json!({})).unwrap().is_empty());
        assert!(Metadata::default().is_empty());
    }

    #[test]
    fn metadata_must_be_a_flat_object() {
        let errors = Metadata::parse(json!(["a"])).unwrap_err();
        assert_eq!(errors[0].code, FieldErrorCode::InvalidType);
        assert_eq!(errors[0].field, "metadata");
        let errors = Metadata::parse(json!({"nested": {"a": 1}, "list": [1]})).unwrap_err();
        let fields: Vec<_> = errors.iter().map(|e| (e.field.as_str(), e.code)).collect();
        assert_eq!(
            fields,
            vec![
                ("metadata.list", FieldErrorCode::InvalidType),
                ("metadata.nested", FieldErrorCode::InvalidType)
            ]
        );
    }

    #[test]
    fn metadata_limits_keys_values_and_size() {
        let too_many: Map<String, Value> = (0..21).map(|i| (format!("k{i}"), json!(i))).collect();
        let errors = Metadata::from_map(too_many).unwrap_err();
        assert_eq!(errors[0].code, FieldErrorCode::TooMany);

        let twenty: Map<String, Value> = (0..20).map(|i| (format!("k{i}"), json!(i))).collect();
        assert!(Metadata::from_map(twenty).is_ok());

        let errors = Metadata::parse(json!({"note": "x".repeat(501)})).unwrap_err();
        assert_eq!(errors[0].field, "metadata.note");
        assert_eq!(errors[0].code, FieldErrorCode::TooLong);
        assert!(Metadata::parse(json!({"note": "é".repeat(500)})).is_ok());

        // 9 keys of 490 characters stay under the per-value limit but exceed 4 KiB in total.
        let big: Map<String, Value> = (0..9)
            .map(|i| (format!("k{i}"), json!("v".repeat(490))))
            .collect();
        let errors = Metadata::from_map(big).unwrap_err();
        assert_eq!(errors.len(), 1);
        assert_eq!(errors[0].code, FieldErrorCode::TooLong);
        assert_eq!(errors[0].field, "metadata");
    }

    #[test]
    fn metadata_rejects_nul_in_string_values_without_echoing_them() {
        // PostgreSQL jsonb cannot store U+0000, so it must be a 422, not a database error.
        let errors =
            Metadata::parse(json!({"note": "secret\u{0}value", "ok": "fine"})).unwrap_err();
        assert_eq!(errors.len(), 1, "{errors:?}");
        assert_eq!(errors[0].field, "metadata.note");
        assert_eq!(errors[0].code, FieldErrorCode::InvalidValue);
        assert!(
            !errors[0].message.contains("secret"),
            "{}",
            errors[0].message
        );
        assert!(!errors[0].message.contains('\0'));
        // Escaped in a request body, the NUL is decoded the same way.
        let decoded: Value = serde_json::from_str(r#"{"note":"a\u0000b"}"#).unwrap();
        assert!(Metadata::parse(decoded).is_err());
        assert!(serde_json::from_str::<Metadata>(r#"{"note":"a\u0000b"}"#).is_err());
        // Other control characters remain storable.
        assert!(Metadata::parse(json!({"note": "line\nbreak\u{1}"})).is_ok());
    }

    #[test]
    fn metadata_rejects_bad_keys_without_echoing_them() {
        let secret_key = "jane@example.com";
        let errors =
            Metadata::parse(json!({ secret_key: "x", "": 1, "k".repeat(41): 2 })).unwrap_err();
        assert_eq!(errors.len(), 1, "one error for all bad keys");
        assert_eq!(errors[0].field, "metadata");
        assert_eq!(errors[0].code, FieldErrorCode::InvalidFormat);
        assert!(
            errors
                .iter()
                .all(|e| !e.field.contains(secret_key) && !e.message.contains(secret_key))
        );
    }

    #[test]
    fn validated_values_round_trip_through_serde() {
        let name = Name::parse("Acme").unwrap();
        assert_eq!(serde_json::to_value(&name).unwrap(), json!("Acme"));
        assert_eq!(serde_json::from_value::<Name>(json!("Acme")).unwrap(), name);
        assert!(serde_json::from_value::<Name>(json!("")).is_err());
        assert_eq!(name.to_string(), "Acme");

        let external_ref = ExternalRef::parse("user_1").unwrap();
        assert_eq!(
            serde_json::to_value(&external_ref).unwrap(),
            json!("user_1")
        );
        let error = serde_json::from_value::<ExternalRef>(json!("a@b.c")).unwrap_err();
        assert!(!error.to_string().contains("a@b.c"));

        let metadata = Metadata::parse(json!({"plan": "pro"})).unwrap();
        let json = serde_json::to_value(&metadata).unwrap();
        assert_eq!(json, json!({"plan": "pro"}));
        assert_eq!(serde_json::from_value::<Metadata>(json).unwrap(), metadata);
        assert!(serde_json::from_value::<Metadata>(json!({"a": [1]})).is_err());
    }

    #[test]
    fn debug_output_never_contains_personal_data() {
        let external_ref = ExternalRef::parse("user_secret_42").unwrap();
        assert_eq!(format!("{external_ref:?}"), "ExternalRef(<redacted>)");

        let return_url = ReturnUrl::parse(
            "https://shop.example/return?user=secret_42#frag-free",
            Environment::Live,
        );
        // A fragment is rejected; use a query-only URL for the Debug check.
        assert!(return_url.is_err());
        let return_url = ReturnUrl::parse(
            "https://shop.example/return?user=secret_42",
            Environment::Live,
        )
        .unwrap();
        let shown = format!("{return_url:?}");
        assert!(shown.contains("https://shop.example"), "{shown}");
        assert!(
            !shown.contains("secret_42") && !shown.contains("/return"),
            "{shown}"
        );

        let metadata = Metadata::parse(json!({"email_hint": "secret_42"})).unwrap();
        let shown = format!("{metadata:?}");
        assert!(shown.contains("entries: 1"), "{shown}");
        assert!(
            !shown.contains("secret_42") && !shown.contains("email_hint"),
            "{shown}"
        );
    }
}
