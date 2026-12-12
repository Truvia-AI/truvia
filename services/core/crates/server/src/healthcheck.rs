//! `truvia healthcheck`: the container `HEALTHCHECK` (docs/architecture.md §4.1). The image
//! has no curl, so the binary probes its own liveness endpoint at
//! `http://127.0.0.1:<port of TRUVIA_HTTP_ADDR>/health/live`.
//!
//! It reads `TRUVIA_HTTP_ADDR` only and sets up no logging: the outcome is the exit code (0
//! healthy, 1 otherwise; never 2, which Docker reserves) plus one line on stderr when
//! unhealthy.

use std::fmt;
use std::process::ExitCode;
use std::time::Duration;

use serde::Deserialize;

use crate::config::{self, Env};

/// The whole probe, connect included, must finish within this.
pub const TIMEOUT: Duration = Duration::from_secs(2);

/// The liveness body is a few dozen bytes; anything much larger is not our server.
const MAX_BODY_BYTES: usize = 16 * 1024;

/// Runs the probe and maps the outcome to the exit code.
pub fn main(env: &Env) -> ExitCode {
    let config = match config::load_healthcheck(env) {
        Ok(config) => config,
        Err(errors) => {
            eprintln!("truvia healthcheck: {errors}");
            return ExitCode::FAILURE;
        }
    };
    let runtime = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime,
        Err(_) => {
            eprintln!("truvia healthcheck: could not start the async runtime");
            return ExitCode::FAILURE;
        }
    };
    match runtime.block_on(probe(config.http_addr.port(), TIMEOUT)) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("truvia healthcheck: {error}");
            ExitCode::FAILURE
        }
    }
}

/// The URL probed for `port`.
#[must_use]
pub fn live_url(port: u16) -> String {
    format!("http://127.0.0.1:{port}/health/live")
}

/// Why the server is not healthy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProbeError {
    /// The HTTP client could not be built.
    Client,
    /// Nothing accepted the connection.
    Unreachable(String),
    /// No complete answer within the timeout.
    Timeout(String),
    /// The request failed for another reason.
    Request(String),
    /// The server answered with a status other than 200.
    Status(String, u16),
    /// The body is not the liveness JSON, or its status is not `ok`.
    Body(String),
}

impl fmt::Display for ProbeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Client => f.write_str("could not initialize the HTTP client"),
            Self::Unreachable(url) => write!(f, "{url} is unreachable (connection failed)"),
            Self::Timeout(url) => write!(f, "{url} did not answer within {} s", TIMEOUT.as_secs()),
            Self::Request(url) => write!(f, "the request to {url} failed"),
            Self::Status(url, status) => write!(f, "{url} answered HTTP {status}, expected 200"),
            Self::Body(url) => write!(f, "{url} did not report status \"ok\""),
        }
    }
}

impl std::error::Error for ProbeError {}

#[derive(Deserialize)]
struct Liveness {
    status: String,
}

/// `GET http://127.0.0.1:<port>/health/live`: healthy iff the answer is 200 with a JSON
/// body whose `status` is `ok`, within `timeout`.
pub async fn probe(port: u16, timeout: Duration) -> Result<(), ProbeError> {
    let url = live_url(port);
    let client = reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(timeout)
        .timeout(timeout)
        .user_agent(concat!("truvia-healthcheck/", env!("CARGO_PKG_VERSION")))
        .build()
        .map_err(|_| ProbeError::Client)?;
    let classify = |error: reqwest::Error| {
        // A connect timeout reports both is_timeout and is_connect: check timeout first.
        if error.is_timeout() {
            ProbeError::Timeout(url.clone())
        } else if error.is_connect() {
            ProbeError::Unreachable(url.clone())
        } else {
            ProbeError::Request(url.clone())
        }
    };
    let response = client.get(&url).send().await.map_err(classify)?;
    let status = response.status();
    if status != reqwest::StatusCode::OK {
        return Err(ProbeError::Status(url, status.as_u16()));
    }
    let body = response.bytes().await.map_err(classify)?;
    if body.len() > MAX_BODY_BYTES {
        return Err(ProbeError::Body(url));
    }
    match serde_json::from_slice::<Liveness>(&body) {
        Ok(liveness) if liveness.status == "ok" => Ok(()),
        _ => Err(ProbeError::Body(url)),
    }
}

#[cfg(test)]
mod tests {
    use axum::Router;
    use axum::http::StatusCode;
    use axum::response::IntoResponse;
    use axum::routing::get;

    use super::*;

    /// Serves `router` on 127.0.0.1 and returns the port.
    async fn serve(router: Router) -> u16 {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            let _ = axum::serve(listener, router).await;
        });
        port
    }

    fn live(status: StatusCode, body: &'static str) -> Router {
        Router::new().route(
            "/health/live",
            get(move || async move {
                (
                    status,
                    [(axum::http::header::CONTENT_TYPE, "application/json")],
                    body,
                )
                    .into_response()
            }),
        )
    }

    #[tokio::test]
    async fn healthy_on_200_with_status_ok() {
        let port = serve(live(
            StatusCode::OK,
            r#"{"status":"ok","service":"core-api","version":"0.1.0"}"#,
        ))
        .await;
        assert_eq!(probe(port, TIMEOUT).await, Ok(()));
    }

    #[tokio::test]
    async fn unhealthy_on_other_statuses() {
        let port = serve(live(StatusCode::SERVICE_UNAVAILABLE, r#"{"status":"ok"}"#)).await;
        assert_eq!(
            probe(port, TIMEOUT).await,
            Err(ProbeError::Status(live_url(port), 503))
        );
        // A redirect is not followed.
        let port = serve(Router::new().route(
            "/health/live",
            get(|| async { (StatusCode::FOUND, [("location", "/elsewhere")]) }),
        ))
        .await;
        assert_eq!(
            probe(port, TIMEOUT).await,
            Err(ProbeError::Status(live_url(port), 302))
        );
        // Unknown route.
        let port = serve(Router::new()).await;
        assert!(matches!(
            probe(port, TIMEOUT).await,
            Err(ProbeError::Status(_, 404))
        ));
    }

    #[tokio::test]
    async fn unhealthy_when_the_body_is_not_ok() {
        for body in [
            r#"{"status":"degraded"}"#,
            r#"{"service":"core-api"}"#,
            "ok",
            "",
        ] {
            let port = serve(live(StatusCode::OK, body)).await;
            assert_eq!(
                probe(port, TIMEOUT).await,
                Err(ProbeError::Body(live_url(port))),
                "{body}"
            );
        }
    }

    #[tokio::test]
    async fn unhealthy_when_nothing_listens() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        drop(listener);
        let error = probe(port, TIMEOUT).await.unwrap_err();
        assert_eq!(error, ProbeError::Unreachable(live_url(port)));
        assert_eq!(
            error.to_string(),
            format!("http://127.0.0.1:{port}/health/live is unreachable (connection failed)")
        );
    }

    #[tokio::test]
    async fn unhealthy_when_the_server_hangs() {
        // Accepts connections but never answers.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let holder = tokio::spawn(async move {
            let mut held = Vec::new();
            while let Ok((stream, _)) = listener.accept().await {
                held.push(stream);
            }
        });
        let started = std::time::Instant::now();
        let error = probe(port, Duration::from_millis(300)).await.unwrap_err();
        assert_eq!(error, ProbeError::Timeout(live_url(port)));
        assert!(started.elapsed() < Duration::from_secs(2));
        holder.abort();
    }
}
