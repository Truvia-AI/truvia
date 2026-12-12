//! Extractors: the request context, the principal, path ids, list queries and JSON bodies.
//! Every rejection is an [`ApiError`] whose detail names the parameter, never its value.

use std::convert::Infallible;
use std::fmt;
use std::str::FromStr;

use axum::body::Bytes;
use axum::extract::rejection::BytesRejection;
use axum::extract::{FromRequest, FromRequestParts, Path, Query, Request};
use axum::http::request::Parts;
use axum::http::{HeaderMap, StatusCode, Uri, header};
use serde::Deserialize;
use serde::de::{self, DeserializeOwned, Deserializer, MapAccess, SeqAccess, Visitor};
use serde_json::{Map, Number, Value};
use truvia_core::{PageParams, Principal, RequestCtx};
use truvia_domain::errors::{FieldError, FieldErrorCode};
use truvia_domain::ids::{PolicyId, RequestId, SessionId};
use truvia_domain::validation::ExternalRef;

use crate::problem::ApiError;

const NOT_JSON: &str = "The request body is not valid JSON.";
const DUPLICATE_KEY: &str = "The request body contains a duplicate object key.";
const UNREADABLE_BODY: &str = "The request body could not be read.";
const BAD_PATH: &str = "A path parameter is malformed.";
const BAD_QUERY: &str = "The query string is malformed.";
const UNKNOWN_QUERY_PARAMETER: &str = "The query string contains an unsupported parameter.";

/// The request context: the request id assigned by the middleware.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Ctx(pub(crate) RequestCtx);

impl<S: Send + Sync> FromRequestParts<S> for Ctx {
    type Rejection = Infallible;

    async fn from_request_parts(parts: &mut Parts, _state: &S) -> Result<Self, Self::Rejection> {
        Ok(Self(request_ctx(&parts.extensions)))
    }
}

/// The request id assigned by the middleware (a fresh one if it is somehow missing).
pub(crate) fn request_ctx(extensions: &axum::http::Extensions) -> RequestCtx {
    extensions
        .get::<RequestId>()
        .copied()
        .map_or_else(RequestCtx::generate, RequestCtx::new)
}

/// The principal the authentication middleware established.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Authenticated(pub(crate) Principal);

impl<S: Send + Sync> FromRequestParts<S> for Authenticated {
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, _state: &S) -> Result<Self, Self::Rejection> {
        parts
            .extensions
            .get::<Principal>()
            .copied()
            .map(Self)
            .ok_or(ApiError::Unauthenticated)
    }
}

/// The raw path parameter `name`.
async fn path_param<S: Send + Sync>(
    parts: &mut Parts,
    state: &S,
    name: &str,
) -> Result<String, ApiError> {
    let Path(params) = Path::<Vec<(String, String)>>::from_request_parts(parts, state)
        .await
        .map_err(|_| ApiError::InvalidRequest(BAD_PATH))?;
    params
        .into_iter()
        .find_map(|(key, value)| (key == name).then_some(value))
        .ok_or(ApiError::InvalidRequest(BAD_PATH))
}

/// `{policy_id}`: a well-formed policy id, else `400`.
#[derive(Debug, Clone, Copy)]
pub(crate) struct PolicyIdParam(pub(crate) PolicyId);

impl<S: Send + Sync> FromRequestParts<S> for PolicyIdParam {
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, Self::Rejection> {
        let raw = path_param(parts, state, "policy_id").await?;
        PolicyId::from_str(&raw).map(Self).map_err(|_| {
            ApiError::InvalidRequest("The path parameter `policy_id` is not a valid policy id.")
        })
    }
}

/// `{session_id}`: a well-formed session id, else `400`.
#[derive(Debug, Clone, Copy)]
pub(crate) struct SessionIdParam(pub(crate) SessionId);

impl<S: Send + Sync> FromRequestParts<S> for SessionIdParam {
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, Self::Rejection> {
        let raw = path_param(parts, state, "session_id").await?;
        SessionId::from_str(&raw).map(Self).map_err(|_| {
            ApiError::InvalidRequest("The path parameter `session_id` is not a valid session id.")
        })
    }
}

/// `{version}`: decimal digits, else `400`. A number beyond `u32` is `None`: no such version
/// can exist, so the handler answers `404`.
#[derive(Debug, Clone, Copy)]
pub(crate) struct VersionParam(pub(crate) Option<u32>);

impl<S: Send + Sync> FromRequestParts<S> for VersionParam {
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, Self::Rejection> {
        let raw = path_param(parts, state, "version").await?;
        parse_version(&raw).map(Self)
    }
}

fn parse_version(raw: &str) -> Result<Option<u32>, ApiError> {
    if raw.is_empty() || !raw.bytes().all(|b| b.is_ascii_digit()) {
        return Err(ApiError::InvalidRequest(
            "The path parameter `version` must be a decimal integer.",
        ));
    }
    Ok(raw.parse::<u32>().ok())
}

/// The query of a list endpoint: `limit` (1 to 100), `cursor` and, for sessions,
/// `external_ref`. Unknown and repeated parameters are rejected (`400`), so a misspelled
/// filter never silently lists everything.
#[derive(Debug, Default)]
struct ListQuery {
    limit: Option<u32>,
    cursor: Option<String>,
    external_ref: Option<String>,
}

fn set_once<T>(slot: &mut Option<T>, value: T, repeated: &'static str) -> Result<(), ApiError> {
    if slot.replace(value).is_some() {
        return Err(ApiError::InvalidRequest(repeated));
    }
    Ok(())
}

fn parse_limit(raw: &str) -> Result<u32, ApiError> {
    const OUT_OF_RANGE: &str = "The `limit` query parameter must be an integer from 1 to 100.";
    if raw.is_empty() || !raw.bytes().all(|b| b.is_ascii_digit()) {
        return Err(ApiError::InvalidRequest(OUT_OF_RANGE));
    }
    match raw.parse::<u32>() {
        Ok(limit @ 1..=100) => Ok(limit),
        _ => Err(ApiError::InvalidRequest(OUT_OF_RANGE)),
    }
}

impl ListQuery {
    fn parse(uri: &Uri, with_external_ref: bool) -> Result<Self, ApiError> {
        let Query(pairs) = Query::<Vec<(String, String)>>::try_from_uri(uri)
            .map_err(|_| ApiError::InvalidRequest(BAD_QUERY))?;
        let mut query = Self::default();
        for (name, value) in pairs {
            match name.as_str() {
                "limit" => set_once(
                    &mut query.limit,
                    parse_limit(&value)?,
                    "The `limit` query parameter is repeated.",
                )?,
                "cursor" => set_once(
                    &mut query.cursor,
                    value,
                    "The `cursor` query parameter is repeated.",
                )?,
                "external_ref" if with_external_ref => set_once(
                    &mut query.external_ref,
                    value,
                    "The `external_ref` query parameter is repeated.",
                )?,
                _ => return Err(ApiError::InvalidRequest(UNKNOWN_QUERY_PARAMETER)),
            }
        }
        Ok(query)
    }

    fn page<C: FromStr>(&self) -> Result<PageParams<C>, ApiError> {
        let cursor = self
            .cursor
            .as_deref()
            .map(C::from_str)
            .transpose()
            .map_err(|_| {
                ApiError::InvalidRequest("The `cursor` query parameter is not a valid cursor.")
            })?;
        Ok(PageParams {
            limit: self.limit,
            cursor,
        })
    }
}

/// `GET /v1/policies?limit&cursor`.
#[derive(Debug, Clone, Copy)]
pub(crate) struct PolicyListQuery(pub(crate) PageParams<PolicyId>);

impl<S: Send + Sync> FromRequestParts<S> for PolicyListQuery {
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, _state: &S) -> Result<Self, Self::Rejection> {
        ListQuery::parse(&parts.uri, false)?.page().map(Self)
    }
}

/// `GET /v1/verification-sessions?limit&cursor&external_ref`.
#[derive(Debug, Clone)]
pub(crate) struct SessionListQuery {
    pub(crate) page: PageParams<SessionId>,
    pub(crate) external_ref: Option<ExternalRef>,
}

impl<S: Send + Sync> FromRequestParts<S> for SessionListQuery {
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, _state: &S) -> Result<Self, Self::Rejection> {
        let query = ListQuery::parse(&parts.uri, true)?;
        let external_ref = query
            .external_ref
            .as_deref()
            .map(ExternalRef::parse)
            .transpose()
            .map_err(|_| {
                ApiError::InvalidRequest("The `external_ref` query parameter is malformed.")
            })?;
        Ok(Self {
            page: query.page()?,
            external_ref,
        })
    }
}

/// `Content-Type` is exactly one `application/json` or `application/*+json` (parameters
/// such as `charset` allowed).
fn is_json(headers: &HeaderMap) -> bool {
    let mut values = headers.get_all(header::CONTENT_TYPE).iter();
    let (Some(value), None) = (values.next(), values.next()) else {
        return false;
    };
    let Ok(value) = value.to_str() else {
        return false;
    };
    let essence = value
        .split(';')
        .next()
        .unwrap_or_default()
        .trim()
        .to_ascii_lowercase();
    match essence.split_once('/') {
        Some(("application", subtype)) => subtype == "json" || subtype.ends_with("+json"),
        _ => false,
    }
}

fn body_error(rejection: &BytesRejection) -> ApiError {
    if rejection.status() == StatusCode::PAYLOAD_TOO_LARGE {
        ApiError::PayloadTooLarge
    } else {
        ApiError::InvalidRequest(UNREADABLE_BODY)
    }
}

/// A JSON request body: `415` without a JSON content type, `413` over the limit, `400` for
/// malformed JSON (including duplicate keys), `422` with field errors for a valid document
/// of the wrong shape.
#[derive(Debug)]
pub(crate) struct JsonBody<T>(pub(crate) T);

impl<T, S> FromRequest<S> for JsonBody<T>
where
    T: DeserializeOwned,
    S: Send + Sync,
{
    type Rejection = ApiError;

    async fn from_request(request: Request, state: &S) -> Result<Self, Self::Rejection> {
        if !is_json(request.headers()) {
            return Err(ApiError::UnsupportedMediaType);
        }
        let bytes = Bytes::from_request(request, state)
            .await
            .map_err(|rejection| body_error(&rejection))?;
        parse_json(&bytes).map(Self)
    }
}

/// The body of an endpoint that takes no input: none, an empty (or whitespace) body with any
/// content type, or `{}` as JSON. Anything else is `415` (not JSON), `400` (malformed) or
/// `422` (unknown fields, or not an object).
#[derive(Debug, Clone, Copy)]
pub(crate) struct NoInput;

/// `{}`: no fields allowed.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct EmptyObject {}

impl<S: Send + Sync> FromRequest<S> for NoInput {
    type Rejection = ApiError;

    async fn from_request(request: Request, state: &S) -> Result<Self, Self::Rejection> {
        let json = is_json(request.headers());
        let bytes = Bytes::from_request(request, state)
            .await
            .map_err(|rejection| body_error(&rejection))?;
        if bytes
            .iter()
            .all(|b| matches!(b, b' ' | b'\t' | b'\n' | b'\r'))
        {
            return Ok(Self);
        }
        if !json {
            return Err(ApiError::UnsupportedMediaType);
        }
        let EmptyObject {} = parse_json(&bytes)?;
        Ok(Self)
    }
}

/// Parses a JSON document in two steps, so the status never depends on where the first
/// problem is: syntax (and duplicate keys) first, `400`; then the shape, `422`.
pub(crate) fn parse_json<T: DeserializeOwned>(bytes: &[u8]) -> Result<T, ApiError> {
    let mut deserializer = serde_json::Deserializer::from_slice(bytes);
    let StrictValue(value) = StrictValue::deserialize(&mut deserializer).map_err(|error| {
        if error.is_data() && error.to_string().starts_with(DUPLICATE_KEY_ERROR) {
            ApiError::InvalidRequest(DUPLICATE_KEY)
        } else {
            ApiError::InvalidRequest(NOT_JSON)
        }
    })?;
    deserializer
        .end()
        .map_err(|_| ApiError::InvalidRequest(NOT_JSON))?;
    // serde also fills a struct from an array, positionally; bodies are objects.
    if !value.is_object() {
        return Err(ApiError::Validation(vec![FieldError::new(
            "",
            FieldErrorCode::InvalidType,
            "must be a JSON object",
        )]));
    }
    serde_path_to_error::deserialize(value)
        .map_err(|error| ApiError::Validation(vec![shape_error(&error)]))
}

/// The custom error [`StrictVisitor`] raises for a repeated key.
const DUPLICATE_KEY_ERROR: &str = "duplicate object key";

/// A JSON value that rejects duplicate object keys at any depth (`serde_json::Value` keeps
/// the last one silently, which invites parser differentials).
struct StrictValue(Value);

impl<'de> Deserialize<'de> for StrictValue {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer.deserialize_any(StrictVisitor).map(Self)
    }
}

struct StrictVisitor;

impl<'de> Visitor<'de> for StrictVisitor {
    type Value = Value;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("any JSON value")
    }

    fn visit_bool<E: de::Error>(self, value: bool) -> Result<Value, E> {
        Ok(Value::Bool(value))
    }

    fn visit_i64<E: de::Error>(self, value: i64) -> Result<Value, E> {
        Ok(Value::Number(value.into()))
    }

    fn visit_u64<E: de::Error>(self, value: u64) -> Result<Value, E> {
        Ok(Value::Number(value.into()))
    }

    fn visit_f64<E: de::Error>(self, value: f64) -> Result<Value, E> {
        // JSON has no NaN or infinity; serde_json reports out-of-range numbers itself.
        Number::from_f64(value)
            .map(Value::Number)
            .ok_or_else(|| E::custom("number out of range"))
    }

    fn visit_str<E: de::Error>(self, value: &str) -> Result<Value, E> {
        Ok(Value::String(value.to_owned()))
    }

    fn visit_string<E: de::Error>(self, value: String) -> Result<Value, E> {
        Ok(Value::String(value))
    }

    fn visit_unit<E: de::Error>(self) -> Result<Value, E> {
        Ok(Value::Null)
    }

    fn visit_none<E: de::Error>(self) -> Result<Value, E> {
        Ok(Value::Null)
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Value, A::Error> {
        let mut items = Vec::new();
        while let Some(StrictValue(item)) = seq.next_element()? {
            items.push(item);
        }
        Ok(Value::Array(items))
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Value, A::Error> {
        let mut object = Map::new();
        while let Some(key) = map.next_key::<String>()? {
            let StrictValue(value) = map.next_value()?;
            if object.insert(key, value).is_some() {
                return Err(de::Error::custom(DUPLICATE_KEY_ERROR));
            }
        }
        Ok(Value::Object(object))
    }
}

/// `[A-Za-z0-9_-]{1,64}`: safe to include in a field path (the same rule as the Core's spec
/// errors).
fn is_plain_identifier(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 64
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
}

/// Maps a shape error to a value-free field error. The path is rooted at the body (the empty
/// path is the body itself, as in the inference service); a key that is not a plain
/// identifier ends the path rather than being echoed.
fn shape_error(error: &serde_path_to_error::Error<serde_json::Error>) -> FieldError {
    let mut field = String::new();
    for segment in error.path() {
        match segment {
            serde_path_to_error::Segment::Seq { index } => {
                field.push('[');
                field.push_str(&index.to_string());
                field.push(']');
            }
            serde_path_to_error::Segment::Map { key } if is_plain_identifier(key) => {
                if !field.is_empty() {
                    field.push('.');
                }
                field.push_str(key);
            }
            serde_path_to_error::Segment::Map { .. }
            | serde_path_to_error::Segment::Enum { .. }
            | serde_path_to_error::Segment::Unknown => break,
        }
    }
    // serde's messages start with a fixed phrase; the rest may quote the value and is never
    // used, except the backticked name of "missing field", which comes from the schema.
    let message = error.inner().to_string();
    if message.starts_with("unknown field") {
        FieldError::new(field, FieldErrorCode::UnknownField, "is not a known field")
    } else if let Some(rest) = message.strip_prefix("missing field `") {
        if let Some(name) = rest
            .split('`')
            .next()
            .filter(|name| is_plain_identifier(name))
        {
            if !field.is_empty() {
                field.push('.');
            }
            field.push_str(name);
        }
        FieldError::new(field, FieldErrorCode::Required, "is required")
    } else if message.starts_with("invalid type") {
        if field.is_empty() {
            FieldError::new(field, FieldErrorCode::InvalidType, "must be a JSON object")
        } else {
            FieldError::new(field, FieldErrorCode::InvalidType, "has the wrong type")
        }
    } else if message.starts_with("duplicate field") {
        FieldError::new(field, FieldErrorCode::Duplicate, "is repeated")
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

#[cfg(test)]
mod tests {
    use axum::http::HeaderValue;
    use serde_json::json;

    use super::*;

    const SECRET: &str = "SECRET-7731";

    #[derive(Debug, Deserialize)]
    #[serde(deny_unknown_fields)]
    #[allow(dead_code)]
    struct Body {
        #[serde(default)]
        name: Option<String>,
        #[serde(default)]
        spec: Option<Value>,
        #[serde(default)]
        nested: Option<Nested>,
    }

    #[derive(Debug, Deserialize)]
    #[serde(deny_unknown_fields)]
    #[allow(dead_code)]
    struct Nested {
        items: Vec<u8>,
    }

    fn field_error(body: &str) -> (String, FieldErrorCode) {
        match parse_json::<Body>(body.as_bytes()) {
            Err(ApiError::Validation(errors)) => {
                assert_eq!(errors.len(), 1);
                let error = errors.into_iter().next().unwrap();
                assert!(
                    !error.field.contains(SECRET) && !error.message.contains(SECRET),
                    "{error:?}"
                );
                (error.field, error.code)
            }
            other => panic!("expected a validation error, got {other:?}"),
        }
    }

    #[test]
    fn syntax_errors_are_400_and_shape_errors_422() {
        for malformed in [
            "",
            "{",
            "{\"name\": }",
            "{\"name\": \"x\"} trailing",
            "nul",
            // A shape problem before the syntax problem is still a syntax problem.
            "{\"unknown\": 1,",
        ] {
            assert_eq!(
                parse_json::<Body>(malformed.as_bytes()).unwrap_err(),
                ApiError::InvalidRequest(NOT_JSON),
                "{malformed:?}"
            );
        }
        assert_eq!(
            parse_json::<Body>(br#"{"name": "a", "name": "b"}"#).unwrap_err(),
            ApiError::InvalidRequest(DUPLICATE_KEY)
        );
        assert_eq!(
            parse_json::<Body>(br#"{"spec": {"a": 1, "a": 2}}"#).unwrap_err(),
            ApiError::InvalidRequest(DUPLICATE_KEY)
        );
        assert!(parse_json::<Body>(br#"{"name": "a", "spec": {"a": [1, 2.5, null]}}"#).is_ok());
        assert!(parse_json::<Body>(b" {} ").is_ok());
    }

    #[test]
    fn shape_errors_name_the_field_and_never_echo_values() {
        assert_eq!(
            field_error(&format!(r#"{{"name": 5, "spec": "{SECRET}"}}"#)),
            ("name".into(), FieldErrorCode::InvalidType)
        );
        assert_eq!(
            field_error(&format!(r#"{{"surprise": "{SECRET}"}}"#)),
            ("surprise".into(), FieldErrorCode::UnknownField)
        );
        // A key that is not a plain identifier is not echoed.
        assert_eq!(
            field_error(&format!(r#"{{"{SECRET} x": 1}}"#)),
            (String::new(), FieldErrorCode::UnknownField)
        );
        assert_eq!(
            field_error(&format!(r#"["{SECRET}"]"#)),
            (String::new(), FieldErrorCode::InvalidType)
        );
        assert_eq!(
            field_error(&format!(r#""{SECRET}""#)),
            (String::new(), FieldErrorCode::InvalidType)
        );
        assert_eq!(
            field_error(r#"{"nested": {}}"#),
            ("nested.items".into(), FieldErrorCode::Required)
        );
        assert_eq!(
            field_error(&format!(r#"{{"nested": {{"items": [1, "{SECRET}"]}}}}"#)),
            ("nested.items[1]".into(), FieldErrorCode::InvalidType)
        );
        assert_eq!(
            field_error(r#"{"nested": {"items": [1, 300]}}"#),
            ("nested.items[1]".into(), FieldErrorCode::InvalidValue)
        );
    }

    #[test]
    fn content_types() {
        let check = |values: &[&str]| {
            let mut headers = HeaderMap::new();
            for value in values {
                headers.append(header::CONTENT_TYPE, HeaderValue::from_str(value).unwrap());
            }
            is_json(&headers)
        };
        assert!(check(&["application/json"]));
        assert!(check(&["application/json; charset=utf-8"]));
        assert!(check(&["Application/JSON"]));
        assert!(check(&["application/merge-patch+json"]));
        assert!(!check(&[]));
        assert!(!check(&["text/plain"]));
        assert!(!check(&["application/x-www-form-urlencoded"]));
        assert!(!check(&["application/jsonx"]));
        assert!(!check(&["json"]));
        assert!(!check(&["application/json", "application/json"]));
    }

    #[test]
    fn versions() {
        assert_eq!(parse_version("1").unwrap(), Some(1));
        assert_eq!(parse_version("007").unwrap(), Some(7));
        assert_eq!(parse_version("0").unwrap(), Some(0));
        assert_eq!(parse_version("4294967296").unwrap(), None);
        for bad in ["", "-1", "+1", "1.0", "one", "1 ", "١"] {
            assert!(parse_version(bad).is_err(), "{bad:?}");
        }
    }

    fn query(uri: &str, with_external_ref: bool) -> Result<ListQuery, ApiError> {
        ListQuery::parse(&uri.parse().unwrap(), with_external_ref)
    }

    #[test]
    fn list_queries() {
        let parsed = query("/x?limit=5&cursor=ses_0", true).unwrap();
        assert_eq!(parsed.limit, Some(5));
        assert_eq!(parsed.cursor.as_deref(), Some("ses_0"));
        assert!(query("/x", false).unwrap().limit.is_none());
        assert!(query("/x?", false).unwrap().cursor.is_none());
        for bad_limit in ["0", "101", "-1", "1.5", "", "abc", "99999999999"] {
            assert!(
                query(&format!("/x?limit={bad_limit}"), false).is_err(),
                "{bad_limit:?}"
            );
        }
        assert!(query("/x?limit=1", false).is_ok());
        assert!(query("/x?limit=100", false).is_ok());
        assert!(query("/x?limit=1&limit=2", false).is_err());
        assert!(query("/x?cursor=a&cursor=b", false).is_err());
        assert!(query("/x?external_ref=a", false).is_err());
        assert!(query("/x?external_ref=a", true).is_ok());
        assert!(query("/x?external_ref=a&external_ref=b", true).is_err());
        assert!(query("/x?surprise=1", true).is_err());
        let page = query("/x?cursor=nope", false).unwrap().page::<PolicyId>();
        assert!(page.is_err());
        let id = SessionId::new();
        let page = query(&format!("/x?cursor={id}"), true)
            .unwrap()
            .page::<SessionId>()
            .unwrap();
        assert_eq!(page.cursor, Some(id));
        // A cursor of another id type is malformed.
        assert!(
            query(&format!("/x?cursor={id}"), false)
                .unwrap()
                .page::<PolicyId>()
                .is_err()
        );
    }

    #[test]
    fn details_never_echo_input() {
        let detail = |error: ApiError| match error {
            ApiError::InvalidRequest(detail) => detail,
            other => panic!("unexpected {other:?}"),
        };
        let text = detail(query(&format!("/x?{SECRET}=1"), true).unwrap_err());
        assert!(!text.contains(SECRET));
        let text = detail(query(&format!("/x?limit={SECRET}"), true).unwrap_err());
        assert!(!text.contains(SECRET));
        let json = json!({"x": SECRET}).to_string();
        let text = detail(parse_json::<Body>(&json.as_bytes()[..json.len() - 1]).unwrap_err());
        assert!(!text.contains(SECRET));
    }
}
