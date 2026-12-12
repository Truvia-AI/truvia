//! Authentication middleware (docs/api/v1.md "Authentication", docs/architecture.md §5.4,
//! §9). Business routes take `Authorization: Bearer tvsk_…`, the hosted-page routes
//! `Authorization: Bearer tvcs_…`. Every failure, whether the header is missing or
//! malformed, the credential is unknown, revoked or expired, or of the other kind, is the
//! same `401 unauthenticated` with `WWW-Authenticate: Bearer`.

use axum::extract::{Request, State};
use axum::http::{HeaderMap, header};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use tracing::Span;
use tracing::field::display;
use truvia_core::{Actor, Principal};

use crate::AppState;
use crate::extract::request_ctx;
use crate::problem::ApiError;

/// Which credential a group of routes takes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Surface {
    /// `/v1/*` except `/v1/client/*`: a secret API key.
    ApiKey,
    /// `/v1/client/*`: a session client token.
    ClientToken,
}

/// `route_layer` middleware for the business routes.
pub(crate) async fn require_api_key(
    State(state): State<AppState>,
    request: Request,
    next: Next,
) -> Response {
    authenticate(&state, Surface::ApiKey, request, next).await
}

/// `route_layer` middleware for the hosted-page routes.
pub(crate) async fn require_client_token(
    State(state): State<AppState>,
    request: Request,
    next: Next,
) -> Response {
    authenticate(&state, Surface::ClientToken, request, next).await
}

async fn authenticate(
    state: &AppState,
    surface: Surface,
    mut request: Request,
    next: Next,
) -> Response {
    let ctx = request_ctx(request.extensions());
    let result = match bearer(request.headers()) {
        None => Err(ApiError::Unauthenticated),
        Some(credential) => match surface {
            Surface::ApiKey => state.core.auth.authenticate_api_key(credential, &ctx).await,
            Surface::ClientToken => {
                state
                    .core
                    .auth
                    .authenticate_client_token(credential, &ctx)
                    .await
            }
        }
        .map_err(ApiError::from),
    };
    match result {
        Ok(principal) => {
            record_principal(&principal);
            request.extensions_mut().insert(principal);
            next.run(request).await
        }
        Err(error) => error.into_response(),
    }
}

/// The token of exactly one `Authorization: Bearer <token>` header (scheme
/// case-insensitive). The Core checks the token's format.
fn bearer(headers: &HeaderMap) -> Option<&str> {
    let mut values = headers.get_all(header::AUTHORIZATION).iter();
    let (Some(value), None) = (values.next(), values.next()) else {
        return None;
    };
    let (scheme, token) = value.to_str().ok()?.split_once(' ')?;
    if !scheme.eq_ignore_ascii_case("bearer") {
        return None;
    }
    let token = token.trim_matches(' ');
    (!token.is_empty() && !token.contains(' ')).then_some(token)
}

/// Adds the principal's ids to the request span (the current span: the middleware runs
/// inside the trace layer).
fn record_principal(principal: &Principal) {
    let span = Span::current();
    span.record("tenant_id", display(principal.tenant_id));
    span.record("project_id", display(principal.project_id));
    span.record("environment", principal.environment.as_str());
    match principal.actor {
        Actor::ApiKey(id) => {
            span.record("api_key_id", display(id));
        }
        Actor::Client(id) => {
            span.record("session_id", display(id));
        }
        Actor::Admin | Actor::System => {}
    }
}

#[cfg(test)]
mod tests {
    use axum::http::HeaderValue;

    use super::*;

    fn headers(values: &[&str]) -> HeaderMap {
        let mut headers = HeaderMap::new();
        for value in values {
            headers.append(header::AUTHORIZATION, HeaderValue::from_str(value).unwrap());
        }
        headers
    }

    #[test]
    fn bearer_tokens_are_extracted_strictly() {
        assert_eq!(bearer(&headers(&["Bearer tvsk_x"])), Some("tvsk_x"));
        assert_eq!(bearer(&headers(&["bearer tvsk_x"])), Some("tvsk_x"));
        assert_eq!(bearer(&headers(&["BEARER  tvsk_x "])), Some("tvsk_x"));
        assert_eq!(bearer(&headers(&[])), None);
        assert_eq!(bearer(&headers(&["Bearer"])), None);
        assert_eq!(bearer(&headers(&["Bearer "])), None);
        assert_eq!(bearer(&headers(&["Basic dXNlcjpwYXNz"])), None);
        assert_eq!(bearer(&headers(&["Token tvsk_x"])), None);
        assert_eq!(bearer(&headers(&["Bearer a b"])), None);
        assert_eq!(bearer(&headers(&["tvsk_x"])), None);
        assert_eq!(bearer(&headers(&["Bearer a", "Bearer b"])), None);
    }
}
