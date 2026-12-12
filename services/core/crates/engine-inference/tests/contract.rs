//! Golden fixtures of `contracts/inference/v1/examples`: the Rust mirror types parse them,
//! round-trip them exactly, and requests serialize exactly like them.

#![allow(clippy::unwrap_used, clippy::expect_used)]

mod support;

use serde_json::{Value, json};
use truvia_domain::engine::{EngineKind, RiskScore};
use truvia_domain::evidence::EvidenceKind;
use truvia_domain::ids::RequestId;
use truvia_engine_inference::assessment_from;
use truvia_engine_inference::contract::{
    AnalyzeRequest, AnalyzeResponse, DetectorList, DetectorStatus, Problem,
};

use support::{client, face_engine, fixture, fixture_assessment, fixture_request};

/// A named change to a fixture.
type Mutation = (&'static str, fn(&mut Value));

#[test]
fn the_request_built_for_the_fixture_input_is_the_golden_request() {
    let engine = face_engine(client("http://127.0.0.1:9"));
    let body = engine
        .analyze_request(&fixture_request(RequestId::new()))
        .unwrap();
    assert_eq!(
        serde_json::to_value(&body).unwrap(),
        fixture("analyze-request.json")
    );
}

#[test]
fn request_fixtures_round_trip_and_extra_fields_are_dropped() {
    let golden = fixture("analyze-request.json");
    let parsed: AnalyzeRequest = serde_json::from_value(golden.clone()).unwrap();
    assert_eq!(parsed.detector, "face-liveness");
    assert_eq!(parsed.engine_kind, EngineKind::FaceLiveness);
    assert_eq!(parsed.inputs.len(), 1);
    assert_eq!(parsed.inputs[0].kind, EvidenceKind::Image);
    assert_eq!(serde_json::to_value(&parsed).unwrap(), golden);

    // A newer Core may add request fields; this Core never sends them.
    let extra: AnalyzeRequest =
        serde_json::from_value(fixture("analyze-request-extra-field.json")).unwrap();
    assert_eq!(extra, parsed);
    assert_eq!(serde_json::to_value(&extra).unwrap(), golden);
}

#[test]
fn the_response_fixture_maps_to_the_expected_assessment() {
    let golden = fixture("analyze-response.json");
    let response: AnalyzeResponse = serde_json::from_value(golden.clone()).unwrap();
    assert_eq!(response.correlation_id, support::FIXTURE_CHECK_ID);
    assert_eq!(response.detector.name, "face-liveness");
    assert_eq!(response.detector.engine_kind, EngineKind::FaceLiveness);
    assert_eq!(response.duration_ms, 412);
    assert_eq!(response.risk_score, Some(RiskScore::new(0.08).unwrap()));
    assert_eq!(serde_json::to_value(&response).unwrap(), golden);
    assert_eq!(assessment_from(response), fixture_assessment());
}

#[test]
fn detector_list_fixtures_parse_and_round_trip() {
    let golden = fixture("detector-list.json");
    let list: DetectorList = serde_json::from_value(golden.clone()).unwrap();
    assert_eq!(list.detectors.len(), 1);
    let detector = list.find("face-liveness").unwrap();
    assert_eq!(detector.version, "0.0.0-example");
    assert_eq!(detector.engine_kind, EngineKind::FaceLiveness);
    assert_eq!(
        detector.accepted_inputs,
        [EvidenceKind::Image, EvidenceKind::Video]
    );
    assert_eq!(detector.status, DetectorStatus::Available);
    assert!(list.find("document").is_none());
    assert_eq!(serde_json::to_value(&list).unwrap(), golden);

    let empty_golden = fixture("detector-list-empty.json");
    let empty: DetectorList = serde_json::from_value(empty_golden.clone()).unwrap();
    assert!(empty.detectors.is_empty());
    assert_eq!(serde_json::to_value(&empty).unwrap(), empty_golden);
}

#[test]
fn the_problem_fixture_parses_and_round_trips() {
    let golden = fixture("problem-detector-not-found.json");
    let problem: Problem = serde_json::from_value(golden.clone()).unwrap();
    assert_eq!(
        problem.problem_type,
        "urn:truvia:problem:detector_not_found"
    );
    assert_eq!(problem.status, 404);
    assert_eq!(problem.code, "detector_not_found");
    assert_eq!(problem.errors, None);
    assert_eq!(serde_json::to_value(&problem).unwrap(), golden);

    let mut with_errors = golden;
    with_errors["errors"] =
        json!([{ "field": "inputs[0].kind", "code": "unsupported_input", "message": "m" }]);
    let problem: Problem = serde_json::from_value(with_errors.clone()).unwrap();
    assert_eq!(problem.errors.as_ref().map(Vec::len), Some(1));
    assert_eq!(serde_json::to_value(&problem).unwrap(), with_errors);
}

#[test]
fn unknown_response_fields_are_ignored() {
    let mut response = fixture("analyze-response.json");
    response["model_family"] = json!("v2");
    response["detector"]["build"] = json!({ "sha": "abc" });
    response["signals"][0]["region"] = json!([1, 2, 3, 4]);
    let parsed: AnalyzeResponse = serde_json::from_value(response).unwrap();
    assert_eq!(assessment_from(parsed), fixture_assessment());

    let mut list = fixture("detector-list.json");
    list["next_page"] = Value::Null;
    list["detectors"][0]["gpu"] = json!(true);
    assert!(serde_json::from_value::<DetectorList>(list).is_ok());

    let mut problem = fixture("problem-detector-not-found.json");
    problem["instance"] = json!("/v1/analyze");
    assert!(serde_json::from_value::<Problem>(problem).is_ok());
}

#[test]
fn unknown_enum_values_are_contract_violations() {
    let response = fixture("analyze-response.json");
    let response_cases: [Mutation; 4] = [
        ("outcome", |v| v["outcome"] = json!("maybe")),
        ("assurance", |v| v["assurance"] = json!("very_high")),
        ("severity", |v| {
            v["signals"][0]["severity"] = json!("critical")
        }),
        ("detector engine_kind", |v| {
            v["detector"]["engine_kind"] = json!("age_estimation")
        }),
    ];
    for (name, mutate) in response_cases {
        let mut candidate = response.clone();
        mutate(&mut candidate);
        assert!(
            serde_json::from_value::<AnalyzeResponse>(candidate).is_err(),
            "{name}"
        );
    }

    let list = fixture("detector-list.json");
    let list_cases: [Mutation; 3] = [
        ("status", |v| {
            v["detectors"][0]["status"] = json!("warming_up")
        }),
        ("engine_kind", |v| {
            v["detectors"][0]["engine_kind"] = json!("age_estimation")
        }),
        ("accepted_inputs", |v| {
            v["detectors"][0]["accepted_inputs"] = json!(["hologram"])
        }),
    ];
    for (name, mutate) in list_cases {
        let mut candidate = list.clone();
        mutate(&mut candidate);
        assert!(
            serde_json::from_value::<DetectorList>(candidate).is_err(),
            "{name}"
        );
    }
}

#[test]
fn out_of_range_numbers_and_missing_fields_are_contract_violations() {
    let response = fixture("analyze-response.json");
    let cases: [Mutation; 9] = [
        ("risk above 1", |v| v["risk_score"] = json!(1.2)),
        ("negative confidence", |v| v["confidence"] = json!(-0.1)),
        ("signal confidence", |v| {
            v["signals"][0]["confidence"] = json!(2)
        }),
        ("negative duration", |v| v["duration_ms"] = json!(-1)),
        ("risk as text", |v| v["risk_score"] = json!("0.5")),
        ("no correlation id", |v| {
            v.as_object_mut().unwrap().remove("correlation_id");
        }),
        ("no detector", |v| {
            v.as_object_mut().unwrap().remove("detector");
        }),
        ("no detector engine_kind", |v| {
            v["detector"].as_object_mut().unwrap().remove("engine_kind");
        }),
        ("no signals", |v| {
            v.as_object_mut().unwrap().remove("signals");
        }),
    ];
    for (name, mutate) in cases {
        let mut candidate = response.clone();
        mutate(&mut candidate);
        assert!(
            serde_json::from_value::<AnalyzeResponse>(candidate).is_err(),
            "{name}"
        );
    }
    // Null scores are part of the contract.
    let mut nulls = response;
    nulls["risk_score"] = Value::Null;
    nulls["confidence"] = Value::Null;
    let parsed: AnalyzeResponse = serde_json::from_value(nulls).unwrap();
    assert_eq!(parsed.risk_score, None);
    assert_eq!(parsed.confidence, None);
}

#[test]
fn every_engine_kind_is_sent_by_its_snake_case_name() {
    for (kind, wire) in [
        (EngineKind::FaceLiveness, "face_liveness"),
        (EngineKind::Document, "document"),
        (EngineKind::Voice, "voice"),
        (EngineKind::Media, "media"),
        (EngineKind::BotDevice, "bot_device"),
        (EngineKind::Challenge, "challenge"),
    ] {
        let mut request: AnalyzeRequest =
            serde_json::from_value(fixture("analyze-request.json")).unwrap();
        request.engine_kind = kind;
        assert_eq!(
            serde_json::to_value(&request).unwrap()["engine_kind"],
            json!(wire)
        );
    }
}
