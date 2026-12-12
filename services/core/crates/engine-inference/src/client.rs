//! The HTTP client for the inference service (docs/architecture.md §8,
//! `contracts/inference/v1/README.md`).
//!
//! * Every call sends `Authorization: Bearer <TRUVIA_INFERENCE_TOKEN>` and
//!   `X-Request-Id: req_…`.
//! * `POST /v1/analyze` has no client-side deadline by default: the orchestrator imposes
//!   `TRUVIA_ENGINE_TIMEOUT_MS` by dropping the future. [`ClientOptions::analyze_timeout`] is
//!   an optional safety net for callers outside the orchestrator; when it fires, the call
//!   fails with [`EngineError::Timeout`].
//! * `GET /v1/detectors` runs under a 1.5 s deadline, below the Core's 2 s availability
//!   deadline. It backs the readiness probe (uncached, see [`InferenceClient`]'s
//!   [`ProviderProbe`] implementation) and engine availability (cached for 30 s, shared by
//!   every engine using the client, fetched lazily in a task of its own).
//! * Responses are read up to [`MAX_RESPONSE_BYTES`]. Redirects are not followed and proxies
//!   are not used: the service is internal and the token must not travel elsewhere.
//! * Nothing here logs. Errors carry static categories only, never URLs, bodies, problem
//!   details or the token.

use std::fmt;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use async_trait::async_trait;
use futures::FutureExt;
use futures::future::{BoxFuture, Shared};
use reqwest::StatusCode;
use secrecy::{ExposeSecret, SecretString};
use tokio::time::Instant;
use truvia_domain::ids::RequestId;
use truvia_engines::{EngineError, ProbeError, ProbeReport, ProviderProbe};
use url::Url;

use crate::contract::{AnalyzeRequest, AnalyzeResponse, DetectorList, Problem};

/// Minimum service token length in bytes; both services refuse shorter tokens.
pub const MIN_TOKEN_BYTES: usize = 32;
/// Largest response body the client reads (1 MiB). Larger bodies are a contract violation.
pub const MAX_RESPONSE_BYTES: usize = 1 << 20;

const X_REQUEST_ID: &str = "x-request-id";
const USER_AGENT: &str = concat!("truvia-core/", env!("CARGO_PKG_VERSION"));

/// Client timeouts and the availability cache lifetime.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ClientOptions {
    /// TCP connect timeout for every call (default 1.5 s).
    pub connect_timeout: Duration,
    /// Optional deadline for a whole `POST /v1/analyze` call, body included (default `None`).
    /// The orchestrator already imposes `TRUVIA_ENGINE_TIMEOUT_MS`; set this a little above
    /// it (for example `engine_timeout + 1 s`) as a safety net for other callers.
    pub analyze_timeout: Option<Duration>,
    /// Deadline for a whole `GET /v1/detectors` call, connect included (default 1.5 s). Keep
    /// it below the Core's 2 s availability deadline.
    pub detectors_timeout: Duration,
    /// How long the detector list (or the failure to get it) backs engine availability
    /// (default 30 s).
    pub availability_ttl: Duration,
}

impl ClientOptions {
    /// Default [`ClientOptions::connect_timeout`]: 1.5 s.
    ///
    /// Invariant: strictly below the Core's 2 s availability deadline
    /// (`AVAILABILITY_TIMEOUT` in `truvia-core`), like
    /// [`DEFAULT_DETECTORS_TIMEOUT`](Self::DEFAULT_DETECTORS_TIMEOUT).
    pub const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_millis(1_500);
    /// Default [`ClientOptions::detectors_timeout`]: 1.5 s, for availability refreshes and
    /// the readiness probe alike.
    ///
    /// Invariant: strictly below the Core's 2 s availability deadline
    /// (`AVAILABILITY_TIMEOUT` in `truvia-core`), and it bounds the whole call, connect
    /// included. An uncontended availability refresh against a stalled service then ends
    /// through this timeout, with its failure cached, before the Core's deadline gives up on
    /// the caller. (The refresh runs in its own task either way, so a caller that gives up
    /// never cancels it; see [`InferenceClient`].) Raise the Core's deadline before raising
    /// this.
    pub const DEFAULT_DETECTORS_TIMEOUT: Duration = Duration::from_millis(1_500);
    /// Default [`ClientOptions::availability_ttl`].
    pub const DEFAULT_AVAILABILITY_TTL: Duration = Duration::from_secs(30);
}

impl Default for ClientOptions {
    fn default() -> Self {
        Self {
            connect_timeout: Self::DEFAULT_CONNECT_TIMEOUT,
            analyze_timeout: None,
            detectors_timeout: Self::DEFAULT_DETECTORS_TIMEOUT,
            availability_ttl: Self::DEFAULT_AVAILABILITY_TTL,
        }
    }
}

/// The client could not be built. Messages never contain the URL or the token.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum InferenceClientError {
    /// The base URL is not an absolute `http`/`https` URL, or has credentials, a query or a
    /// fragment.
    #[error(
        "the inference URL must be an absolute http or https URL without credentials, query or fragment"
    )]
    InvalidBaseUrl,
    /// The token is shorter than [`MIN_TOKEN_BYTES`].
    #[error("the inference token must be at least 32 bytes")]
    TokenTooShort,
    /// The token contains bytes other than visible ASCII, so it cannot be sent in a header.
    #[error("the inference token may contain only visible ASCII characters")]
    InvalidToken,
    /// The HTTP client could not be initialized.
    #[error("the inference HTTP client could not be initialized")]
    HttpClient,
}

/// Client for one inference service. Share it through an `Arc` between every
/// [`RemoteEngine`](crate::RemoteEngine) and the readiness probe, so they share one
/// connection pool and one availability cache.
///
/// The availability cache is refreshed by a spawned task that every waiting caller shares.
/// A caller that is dropped or times out (the Core gives up on availability after 2 s; a
/// hosted-page client may disconnect) never cancels the refresh, and the refresh always
/// stores its result, failures included. An outage therefore costs at most one
/// `GET /v1/detectors` per [`ClientOptions::availability_ttl`].
///
/// `Debug` never prints the token.
pub struct InferenceClient {
    base_url: Url,
    analyze_url: Url,
    detectors: Arc<DetectorsEndpoint>,
    token: SecretString,
    http: reqwest::Client,
    options: ClientOptions,
    cache: Arc<Mutex<DetectorCache>>,
}

type DetectorsResult = Result<Arc<DetectorList>, ProbeError>;

/// Everything a `GET /v1/detectors` call needs, owned, so a spawned refresh can make it.
struct DetectorsEndpoint {
    url: Url,
    token: SecretString,
    http: reqwest::Client,
    timeout: Duration,
}

/// The availability cache. Its mutex is never held across an `.await`.
#[derive(Default)]
struct DetectorCache {
    /// The last refresh's result, failures included.
    entry: Option<CachedDetectors>,
    /// The refresh in progress, if any; every caller that finds no fresh entry awaits it.
    in_flight: Option<Shared<BoxFuture<'static, DetectorsResult>>>,
}

struct CachedDetectors {
    fetched_at: Instant,
    result: DetectorsResult,
}

/// Clears [`DetectorCache::in_flight`] when the refresh task ends, however it ends
/// (completed, panicked, or cancelled at runtime shutdown), so a later caller starts afresh.
struct EndOfRefresh(Arc<Mutex<DetectorCache>>);

impl Drop for EndOfRefresh {
    fn drop(&mut self) {
        lock(&self.0).in_flight = None;
    }
}

/// The cache, even if a thread panicked while holding it: every write leaves it consistent.
fn lock(cache: &Mutex<DetectorCache>) -> MutexGuard<'_, DetectorCache> {
    cache.lock().unwrap_or_else(PoisonError::into_inner)
}

impl InferenceClient {
    /// The name of the readiness check this client's [`ProviderProbe`] reports.
    pub const PROBE_NAME: &'static str = "inference";

    /// A client for the service at `base_url` (`TRUVIA_INFERENCE_URL`) with the default
    /// [`ClientOptions`]. No request is made.
    pub fn new(base_url: &str, token: SecretString) -> Result<Self, InferenceClientError> {
        Self::with_options(base_url, token, ClientOptions::default())
    }

    /// A client with explicit options. No request is made.
    ///
    /// A base path is kept: `http://host/inference` calls `http://host/inference/v1/analyze`.
    pub fn with_options(
        base_url: &str,
        token: SecretString,
        options: ClientOptions,
    ) -> Result<Self, InferenceClientError> {
        let base_url = parse_base_url(base_url)?;
        let analyze_url = base_url
            .join("v1/analyze")
            .map_err(|_| InferenceClientError::InvalidBaseUrl)?;
        let detectors_url = base_url
            .join("v1/detectors")
            .map_err(|_| InferenceClientError::InvalidBaseUrl)?;
        let secret = token.expose_secret();
        if secret.len() < MIN_TOKEN_BYTES {
            return Err(InferenceClientError::TokenTooShort);
        }
        if !secret.bytes().all(|byte| byte.is_ascii_graphic()) {
            return Err(InferenceClientError::InvalidToken);
        }
        // No overall timeout here: analyze calls are bounded by the orchestrator.
        let http = reqwest::Client::builder()
            .connect_timeout(options.connect_timeout)
            .redirect(reqwest::redirect::Policy::none())
            .no_proxy()
            .user_agent(USER_AGENT)
            .build()
            .map_err(|_| InferenceClientError::HttpClient)?;
        let detectors = Arc::new(DetectorsEndpoint {
            url: detectors_url,
            token: token.clone(),
            http: http.clone(),
            timeout: options.detectors_timeout,
        });
        Ok(Self {
            base_url,
            analyze_url,
            detectors,
            token,
            http,
            options,
            cache: Arc::default(),
        })
    }

    /// The normalized base URL (always ending in `/`).
    #[must_use]
    pub fn base_url(&self) -> &str {
        self.base_url.as_str()
    }

    /// The client's options.
    #[must_use]
    pub const fn options(&self) -> &ClientOptions {
        &self.options
    }

    /// `POST /v1/analyze`, mapped per the contract's error table:
    ///
    /// | Result | Error |
    /// |---|---|
    /// | `404 detector_not_found`, `503 detector_unavailable`, `422 unsupported_options`, connection refused | [`EngineError::Unavailable`] |
    /// | `422 unsupported_input` | [`EngineError::InvalidEvidence`] |
    /// | client-side timeout (checked before connection errors) | [`EngineError::Timeout`] |
    /// | anything else: `401`, `400`, `422 validation_failed`, other statuses, malformed or oversized bodies | [`EngineError::Internal`] |
    ///
    /// A problem body counts only if it parses and its `status` matches the response status.
    /// The response is returned as parsed; the correlation and detector checks are the
    /// caller's ([`RemoteEngine`](crate::RemoteEngine) does them).
    pub async fn analyze(
        &self,
        body: &AnalyzeRequest,
        request_id: RequestId,
    ) -> Result<AnalyzeResponse, EngineError> {
        let mut request = self
            .http
            .post(self.analyze_url.clone())
            .bearer_auth(self.token.expose_secret())
            .header(X_REQUEST_ID, request_id.to_string())
            .json(body);
        if let Some(timeout) = self.options.analyze_timeout {
            request = request.timeout(timeout);
        }
        let response = request
            .send()
            .await
            .map_err(|error| transport_error(&error))?;
        let status = response.status();
        let bytes = read_body(response).await.map_err(|error| match error {
            BodyError::TooLarge => EngineError::Internal("response_too_large"),
            BodyError::Transport(error) => transport_error(&error),
        })?;
        if status == StatusCode::OK {
            serde_json::from_slice(&bytes).map_err(|_| EngineError::Internal("malformed_response"))
        } else {
            Err(classify_failure(status, &bytes))
        }
    }

    /// `GET /v1/detectors`, uncached, under [`ClientOptions::detectors_timeout`]:
    /// `401` → [`ProbeError::Unauthenticated`], timeout → [`ProbeError::Timeout`],
    /// connection failure → [`ProbeError::Unreachable`], anything else (another status, a
    /// malformed or oversized body) → [`ProbeError::BadResponse`].
    pub async fn detectors(&self, request_id: RequestId) -> Result<DetectorList, ProbeError> {
        self.detectors.fetch(request_id).await.0
    }

    /// The detector list for availability: fetched lazily on first use, then cached for
    /// [`ClientOptions::availability_ttl`], failures included, so an outage costs at most one
    /// request per period.
    ///
    /// The refresh runs in a spawned task shared by every caller that finds no fresh entry.
    /// Dropping this future (a caller's deadline, a disconnect) only stops the wait: the
    /// refresh still completes and stores its result for the next caller.
    pub(crate) async fn cached_detectors(&self) -> DetectorsResult {
        let refresh = {
            let mut cache = lock(&self.cache);
            if let Some(cached) = cache.entry.as_ref()
                && cached.fetched_at.elapsed() < self.options.availability_ttl
            {
                return cached.result.clone();
            }
            cache
                .in_flight
                .get_or_insert_with(|| self.spawn_refresh())
                .clone()
        };
        refresh.await
    }

    /// Starts a refresh task, which stores its result in the cache before it clears
    /// `in_flight`. Called with the cache locked, so the task cannot finish before the
    /// caller records it as in flight.
    fn spawn_refresh(&self) -> Shared<BoxFuture<'static, DetectorsResult>> {
        let endpoint = Arc::clone(&self.detectors);
        let cache = Arc::clone(&self.cache);
        let task = tokio::spawn(async move {
            let end = EndOfRefresh(Arc::clone(&cache));
            let (result, _) = endpoint.fetch(RequestId::new()).await;
            let result = result.map(Arc::new);
            lock(&cache).entry = Some(CachedDetectors {
                fetched_at: Instant::now(),
                result: result.clone(),
            });
            drop(end);
            result
        });
        // A task that panicked or was cancelled (runtime shutdown) stored nothing; its
        // waiters see a failure, and the next caller starts a new refresh.
        async move { task.await.unwrap_or(Err(ProbeError::BadResponse)) }
            .boxed()
            .shared()
    }
}

impl DetectorsEndpoint {
    /// The list or why it failed, plus the time until the service answered (`None` when it
    /// did not answer: unreachable, timeout).
    async fn fetch(
        &self,
        request_id: RequestId,
    ) -> (Result<DetectorList, ProbeError>, Option<Duration>) {
        let started = Instant::now();
        let sent = self
            .http
            .get(self.url.clone())
            .bearer_auth(self.token.expose_secret())
            .header(X_REQUEST_ID, request_id.to_string())
            .timeout(self.timeout)
            .send()
            .await;
        let response = match sent {
            Ok(response) => response,
            Err(error) => return (Err(probe_error(&error)), None),
        };
        match response.status() {
            StatusCode::OK => {}
            StatusCode::UNAUTHORIZED => {
                return (Err(ProbeError::Unauthenticated), Some(started.elapsed()));
            }
            _ => return (Err(ProbeError::BadResponse), Some(started.elapsed())),
        }
        let bytes = match read_body(response).await {
            Ok(bytes) => bytes,
            Err(BodyError::Transport(error)) if error.is_timeout() => {
                return (Err(ProbeError::Timeout), None);
            }
            Err(_) => return (Err(ProbeError::BadResponse), Some(started.elapsed())),
        };
        let latency = Some(started.elapsed());
        let list = serde_json::from_slice(&bytes).map_err(|_| ProbeError::BadResponse);
        (list, latency)
    }
}

#[async_trait]
impl ProviderProbe for InferenceClient {
    fn name(&self) -> &'static str {
        Self::PROBE_NAME
    }

    /// An authenticated, uncached `GET /v1/detectors` under a 1.5 s deadline (by default).
    /// `Ok { detectors }` counts the detectors offered; the latency is `None` when the service
    /// did not answer.
    async fn probe(&self) -> ProbeReport {
        let (result, latency) = self.detectors.fetch(RequestId::new()).await;
        match result {
            Ok(list) => ProbeReport::ok(list.detectors.len(), latency),
            Err(error) => ProbeReport::failed(error, latency),
        }
    }
}

impl fmt::Debug for InferenceClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("InferenceClient")
            .field("base_url", &self.base_url.as_str())
            .field("token", &self.token)
            .field("options", &self.options)
            .finish_non_exhaustive()
    }
}

fn parse_base_url(value: &str) -> Result<Url, InferenceClientError> {
    let mut url = Url::parse(value.trim()).map_err(|_| InferenceClientError::InvalidBaseUrl)?;
    let acceptable = matches!(url.scheme(), "http" | "https")
        && url.host().is_some()
        && url.username().is_empty()
        && url.password().is_none()
        && url.query().is_none()
        && url.fragment().is_none();
    if !acceptable {
        return Err(InferenceClientError::InvalidBaseUrl);
    }
    // `Url::join` keeps the base path only when it ends in `/`.
    if !url.path().ends_with('/') {
        let path = format!("{}/", url.path());
        url.set_path(&path);
    }
    Ok(url)
}

/// A transport failure of an analyze call. A connect timeout reports both `is_timeout()` and
/// `is_connect()`, so timeouts are checked first.
fn transport_error(error: &reqwest::Error) -> EngineError {
    if error.is_timeout() {
        EngineError::Timeout
    } else if error.is_connect() {
        EngineError::Unavailable
    } else if error.is_builder() {
        EngineError::Internal("request_build")
    } else {
        EngineError::Internal("transport")
    }
}

/// A transport failure of a detectors call; timeouts first, as above.
fn probe_error(error: &reqwest::Error) -> ProbeError {
    if error.is_timeout() {
        ProbeError::Timeout
    } else if error.is_connect() {
        ProbeError::Unreachable
    } else {
        ProbeError::BadResponse
    }
}

/// A non-200 analyze response, per the contract's error table.
fn classify_failure(status: StatusCode, body: &[u8]) -> EngineError {
    let code = serde_json::from_slice::<Problem>(body)
        .ok()
        .filter(|problem| problem.status == status.as_u16())
        .map(|problem| problem.code);
    match (status.as_u16(), code.as_deref()) {
        (404, Some("detector_not_found"))
        | (503, Some("detector_unavailable"))
        | (422, Some("unsupported_options")) => EngineError::Unavailable,
        (422, Some("unsupported_input")) => EngineError::InvalidEvidence,
        (401, _) => EngineError::Internal("unauthenticated"),
        (400..=499, _) => EngineError::Internal("client_error"),
        (500..=599, _) => EngineError::Internal("server_error"),
        _ => EngineError::Internal("unexpected_status"),
    }
}

enum BodyError {
    TooLarge,
    Transport(reqwest::Error),
}

async fn read_body(mut response: reqwest::Response) -> Result<Vec<u8>, BodyError> {
    // The declared length is a hint; the loop below enforces the limit either way.
    if response
        .content_length()
        .is_some_and(|length| length > MAX_RESPONSE_BYTES as u64)
    {
        return Err(BodyError::TooLarge);
    }
    let mut body = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(BodyError::Transport)? {
        if body.len().saturating_add(chunk.len()) > MAX_RESPONSE_BYTES {
            return Err(BodyError::TooLarge);
        }
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}

#[cfg(test)]
mod tests {
    use super::*;

    const TOKEN: &str = "test-token-0123456789abcdef0123456789";

    fn client(base_url: &str) -> Result<InferenceClient, InferenceClientError> {
        InferenceClient::new(base_url, SecretString::from(TOKEN))
    }

    #[test]
    fn base_urls_are_normalized() {
        let cases = [
            ("http://localhost:8000", "http://localhost:8000/"),
            ("http://localhost:8000/", "http://localhost:8000/"),
            (
                "https://inference.internal/api",
                "https://inference.internal/api/",
            ),
            (" http://127.0.0.1:9 ", "http://127.0.0.1:9/"),
        ];
        for (input, expected) in cases {
            let client = client(input).unwrap();
            assert_eq!(client.base_url(), expected);
            assert_eq!(client.analyze_url.as_str(), format!("{expected}v1/analyze"));
            assert_eq!(
                client.detectors.url.as_str(),
                format!("{expected}v1/detectors")
            );
        }
    }

    #[test]
    fn bad_base_urls_are_rejected_without_echo() {
        for input in [
            "",
            "localhost:8000",
            "ftp://inference",
            "http://user:s3cr3t@inference:8000",
            "http://inference:8000/?key=s3cr3t",
            "http://inference:8000/#s3cr3t",
            "data:text/plain,s3cr3t",
        ] {
            let error = client(input).unwrap_err();
            assert_eq!(error, InferenceClientError::InvalidBaseUrl, "{input}");
            assert!(!error.to_string().contains("s3cr3t"));
        }
    }

    #[test]
    fn tokens_are_validated_without_echo() {
        let short =
            InferenceClient::new("http://localhost", SecretString::from("s3cr3t-but-short"));
        assert_eq!(short.unwrap_err(), InferenceClientError::TokenTooShort);
        let with_space = InferenceClient::new(
            "http://localhost",
            SecretString::from("s3cr3t token with spaces 0123456789"),
        );
        let error = with_space.unwrap_err();
        assert_eq!(error, InferenceClientError::InvalidToken);
        assert!(!error.to_string().contains("s3cr3t"));
        assert!(client("http://localhost").is_ok());
        let exact = "x".repeat(MIN_TOKEN_BYTES);
        assert!(InferenceClient::new("http://localhost", SecretString::from(exact)).is_ok());
    }

    #[test]
    fn failures_follow_the_contract_table() {
        let problem = |status: u16, code: &str| {
            serde_json::to_vec(&serde_json::json!({
                "type": format!("urn:truvia:problem:{code}"),
                "title": "t",
                "status": status,
                "code": code,
                "detail": "d",
                "request_id": "req_1"
            }))
            .unwrap()
        };
        let status = |code: u16| StatusCode::from_u16(code).unwrap();
        let cases = [
            (404, "detector_not_found", EngineError::Unavailable),
            (503, "detector_unavailable", EngineError::Unavailable),
            (422, "unsupported_options", EngineError::Unavailable),
            (422, "unsupported_input", EngineError::InvalidEvidence),
            (
                422,
                "validation_failed",
                EngineError::Internal("client_error"),
            ),
            (
                400,
                "invalid_request",
                EngineError::Internal("client_error"),
            ),
            (
                401,
                "unauthenticated",
                EngineError::Internal("unauthenticated"),
            ),
            (404, "not_found", EngineError::Internal("client_error")),
            (
                413,
                "payload_too_large",
                EngineError::Internal("client_error"),
            ),
            (500, "internal_error", EngineError::Internal("server_error")),
            (
                503,
                "service_unavailable",
                EngineError::Internal("server_error"),
            ),
        ];
        for (code, problem_code, expected) in cases {
            assert_eq!(
                classify_failure(status(code), &problem(code, problem_code)),
                expected,
                "{code} {problem_code}"
            );
        }
        // A problem whose status disagrees with the response, or no problem at all.
        assert_eq!(
            classify_failure(status(404), &problem(503, "detector_not_found")),
            EngineError::Internal("client_error")
        );
        assert_eq!(
            classify_failure(status(503), b"<html>bad gateway</html>"),
            EngineError::Internal("server_error")
        );
        assert_eq!(
            classify_failure(status(302), b""),
            EngineError::Internal("unexpected_status")
        );
        assert_eq!(
            classify_failure(status(204), b""),
            EngineError::Internal("unexpected_status")
        );
    }

    #[test]
    fn debug_redacts_the_token() {
        let client = client("http://localhost:8000").unwrap();
        let debug = format!("{client:?}");
        assert!(!debug.contains(TOKEN), "{debug}");
        assert!(debug.contains("REDACTED"), "{debug}");
        assert!(debug.contains("http://localhost:8000/"), "{debug}");
    }
}
