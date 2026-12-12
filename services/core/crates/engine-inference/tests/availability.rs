//! `RemoteEngine::availability`: from `GET /v1/detectors`, fetched lazily, cached per client
//! for the availability TTL (30 s by default; short here), and unavailable on any failure.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod support;

use std::sync::Arc;
use std::time::{Duration, Instant};

use serde_json::{Value, json};
use truvia_domain::engine::EngineKind;
use truvia_domain::ids::RequestId;
use truvia_engine_inference::{ClientOptions, RemoteEngine};
use truvia_engines::{Availability, VerificationEngine};
use wiremock::matchers::{header, method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

use support::{TOKEN, client, client_with, face_engine, fixture, options, unused_port};

const LONG_TTL: Duration = Duration::from_secs(30);

/// The Core's deadline on every `availability()` call (`AVAILABILITY_TIMEOUT` in
/// `truvia-core`, docs/architecture.md §7).
const CORE_AVAILABILITY_DEADLINE: Duration = Duration::from_secs(2);

/// A service whose `GET /v1/detectors` answers only after `delay`, far beyond every
/// client timeout.
async fn stalled_service(delay: Duration) -> MockServer {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/v1/detectors"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(fixture("detector-list.json"))
                .set_delay(delay),
        )
        .mount(&server)
        .await;
    server
}

/// `availability()` under the Core's deadline, as `truvia-core` calls it.
async fn availability_within(
    engine: &RemoteEngine,
    deadline: Duration,
) -> Result<Availability, tokio::time::error::Elapsed> {
    tokio::time::timeout(deadline, engine.availability()).await
}

fn detectors_with(mutate: impl FnOnce(&mut Value)) -> ResponseTemplate {
    let mut body = fixture("detector-list.json");
    mutate(&mut body);
    ResponseTemplate::new(200).set_body_json(body)
}

async fn detectors_requests(server: &MockServer) -> usize {
    server
        .received_requests()
        .await
        .unwrap()
        .iter()
        .filter(|request| request.url.path() == "/v1/detectors")
        .count()
}

/// The face-liveness engine's availability when the service answers `response`.
async fn availability_with(response: ResponseTemplate) -> Availability {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/v1/detectors"))
        .respond_with(response)
        .expect(1)
        .mount(&server)
        .await;
    face_engine(client(&server.uri())).availability().await
}

#[test]
fn default_detector_timeouts_stay_below_the_core_availability_deadline() {
    // An uncontended availability call must end through the client's own timeout, so the
    // failure is cached, never through the Core's deadline dropping the call.
    let defaults = ClientOptions::default();
    assert_eq!(defaults.connect_timeout, Duration::from_millis(1_500));
    assert_eq!(defaults.detectors_timeout, Duration::from_millis(1_500));
    assert!(defaults.connect_timeout < CORE_AVAILABILITY_DEADLINE);
    assert!(defaults.detectors_timeout < CORE_AVAILABILITY_DEADLINE);
}

#[tokio::test]
async fn a_cancelled_caller_does_not_cancel_the_refresh() {
    let server = stalled_service(Duration::from_secs(5)).await;
    let engine = face_engine(client_with(&server.uri(), ClientOptions::default()));

    // A caller that gives up early (a hosted-page client disconnecting).
    assert!(
        availability_within(&engine, Duration::from_millis(300))
            .await
            .is_err()
    );
    // The refresh it started keeps running: the next callers wait for it, see its cached
    // failure, and send no request of their own.
    let started = Instant::now();
    assert_eq!(
        availability_within(&engine, CORE_AVAILABILITY_DEADLINE).await,
        Ok(Availability::Unavailable)
    );
    assert!(
        started.elapsed() < CORE_AVAILABILITY_DEADLINE,
        "{:?}",
        started.elapsed()
    );
    let started = Instant::now();
    assert_eq!(
        availability_within(&engine, CORE_AVAILABILITY_DEADLINE).await,
        Ok(Availability::Unavailable)
    );
    assert!(
        started.elapsed() < Duration::from_millis(100),
        "{:?}",
        started.elapsed()
    );
    assert_eq!(detectors_requests(&server).await, 1);
}

#[tokio::test]
async fn queued_callers_share_the_refresh_of_a_dropped_holder() {
    let server = stalled_service(Duration::from_secs(5)).await;
    let engine = Arc::new(face_engine(client_with(
        &server.uri(),
        ClientOptions::default(),
    )));

    let holder = {
        let engine = Arc::clone(&engine);
        tokio::spawn(async move { availability_within(&engine, Duration::from_secs(1)).await })
    };
    let queued: Vec<_> = [50, 250, 450]
        .into_iter()
        .map(|delay_ms| {
            let engine = Arc::clone(&engine);
            tokio::spawn(async move {
                tokio::time::sleep(Duration::from_millis(delay_ms)).await;
                availability_within(&engine, CORE_AVAILABILITY_DEADLINE).await
            })
        })
        .collect();

    assert!(holder.await.unwrap().is_err(), "the holder gives up at 1 s");
    for caller in queued {
        assert_eq!(caller.await.unwrap(), Ok(Availability::Unavailable));
    }
    assert_eq!(detectors_requests(&server).await, 1);
}

#[test]
fn the_default_ttl_is_thirty_seconds() {
    assert_eq!(
        ClientOptions::default().availability_ttl,
        Duration::from_secs(30)
    );
}

#[tokio::test]
async fn availability_is_fetched_lazily_with_credentials_and_shared_by_the_client() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/v1/detectors"))
        .and(header("authorization", format!("Bearer {TOKEN}")))
        .respond_with(ResponseTemplate::new(200).set_body_json(fixture("detector-list.json")))
        .expect(1)
        .mount(&server)
        .await;
    let client = client_with(&server.uri(), options(LONG_TTL));
    let face = face_engine(client.clone());
    let document = RemoteEngine::new(EngineKind::Document, "document", client.clone()).unwrap();
    // Building the client and engines makes no request.
    assert_eq!(detectors_requests(&server).await, 0);

    assert_eq!(face.availability().await, Availability::Available);
    // Not offered by the service.
    assert_eq!(document.availability().await, Availability::Unavailable);
    assert_eq!(face.availability().await, Availability::Available);
    assert_eq!(detectors_requests(&server).await, 1);

    let requests = server.received_requests().await.unwrap();
    let request_id = requests[0].headers.get("x-request-id").unwrap();
    assert!(request_id.to_str().unwrap().parse::<RequestId>().is_ok());
}

#[tokio::test]
async fn concurrent_checks_share_one_fetch() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/v1/detectors"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(fixture("detector-list.json"))
                .set_delay(Duration::from_millis(100)),
        )
        .expect(1)
        .mount(&server)
        .await;
    let client = client_with(&server.uri(), options(LONG_TTL));
    let (a, b, c) = (
        face_engine(client.clone()),
        face_engine(client.clone()),
        face_engine(client),
    );
    let results = tokio::join!(a.availability(), b.availability(), c.availability());
    assert_eq!(
        results,
        (
            Availability::Available,
            Availability::Available,
            Availability::Available
        )
    );
}

#[tokio::test]
async fn availability_is_refreshed_after_the_ttl() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/v1/detectors"))
        .respond_with(ResponseTemplate::new(200).set_body_json(fixture("detector-list.json")))
        .up_to_n_times(1)
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/v1/detectors"))
        .respond_with(detectors_with(|v| {
            v["detectors"][0]["status"] = json!("loading");
        }))
        .expect(1)
        .mount(&server)
        .await;
    let ttl = Duration::from_millis(400);
    let engine = face_engine(client_with(&server.uri(), options(ttl)));

    assert_eq!(engine.availability().await, Availability::Available);
    assert_eq!(engine.availability().await, Availability::Available);
    assert_eq!(detectors_requests(&server).await, 1);

    tokio::time::sleep(ttl + Duration::from_millis(100)).await;
    assert_eq!(engine.availability().await, Availability::Unavailable);
    assert_eq!(engine.availability().await, Availability::Unavailable);
    assert_eq!(detectors_requests(&server).await, 2);
}

#[tokio::test]
async fn a_failed_fetch_is_cached_until_the_next_refresh() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/v1/detectors"))
        .respond_with(ResponseTemplate::new(500))
        .up_to_n_times(1)
        .expect(1)
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/v1/detectors"))
        .respond_with(ResponseTemplate::new(200).set_body_json(fixture("detector-list.json")))
        .expect(1)
        .mount(&server)
        .await;
    let ttl = Duration::from_millis(400);
    let engine = face_engine(client_with(&server.uri(), options(ttl)));

    assert_eq!(engine.availability().await, Availability::Unavailable);
    assert_eq!(engine.availability().await, Availability::Unavailable);
    assert_eq!(detectors_requests(&server).await, 1);

    tokio::time::sleep(ttl + Duration::from_millis(100)).await;
    assert_eq!(engine.availability().await, Availability::Available);
    assert_eq!(detectors_requests(&server).await, 2);
}

#[tokio::test]
async fn detectors_that_cannot_serve_the_engine_are_unavailable() {
    let cases = [
        (
            "empty list",
            ResponseTemplate::new(200).set_body_json(fixture("detector-list-empty.json")),
        ),
        (
            "other detector",
            detectors_with(|v| v["detectors"][0]["name"] = json!("face-liveness-v2")),
        ),
        (
            "loading",
            detectors_with(|v| v["detectors"][0]["status"] = json!("loading")),
        ),
        (
            "unavailable",
            detectors_with(|v| v["detectors"][0]["status"] = json!("unavailable")),
        ),
        (
            "other kind",
            detectors_with(|v| v["detectors"][0]["engine_kind"] = json!("document")),
        ),
    ];
    for (name, response) in cases {
        assert_eq!(
            availability_with(response).await,
            Availability::Unavailable,
            "{name}"
        );
    }
}

#[tokio::test]
async fn failed_fetches_are_unavailable() {
    let cases = [
        ("401", ResponseTemplate::new(401)),
        ("500", ResponseTemplate::new(500)),
        ("not json", ResponseTemplate::new(200).set_body_string("ok")),
        (
            "unknown status",
            detectors_with(|v| v["detectors"][0]["status"] = json!("warming_up")),
        ),
        (
            "slower than the detectors timeout",
            ResponseTemplate::new(200)
                .set_body_json(fixture("detector-list.json"))
                .set_delay(Duration::from_secs(3)),
        ),
    ];
    for (name, response) in cases {
        assert_eq!(
            availability_with(response).await,
            Availability::Unavailable,
            "{name}"
        );
    }

    let unreachable = face_engine(client(&format!("http://127.0.0.1:{}", unused_port())));
    assert_eq!(unreachable.availability().await, Availability::Unavailable);
}
