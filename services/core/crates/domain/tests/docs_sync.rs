//! Keeps docs/api/signals.md and docs/api/v1.md in sync with the domain crate.

// Integration tests are test code, but clippy's `allow-unwrap-in-tests` and
// `allow-expect-in-tests` only cover `#[test]` functions, not shared helpers.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::BTreeSet;

use serde_json::{Value, json};
use truvia_domain::check::{CheckErrorKind, CheckOutcome, CheckResult, CheckStatus};
use truvia_domain::credentials::{API_KEY_PREFIX, CLIENT_TOKEN_PREFIX};
use truvia_domain::decision::{DecisionOutcome, ReasonCode};
use truvia_domain::engine::{AssuranceLevel, EngineKind, RiskLevel};
use truvia_domain::events::EventType;
use truvia_domain::policy::{CheckOptions, PolicySpec, PolicySpecInput};
use truvia_domain::session::SessionStatus;
use truvia_domain::signal::{CATALOG, SignalCode};
use truvia_domain::webhook::{SIGNATURE_HEADER, TOLERANCE_SECONDS};

const API_DOCS: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../../../docs/api");

fn read_doc(name: &str) -> String {
    let path = format!("{API_DOCS}/{name}");
    std::fs::read_to_string(&path).unwrap_or_else(|error| panic!("cannot read {path}: {error}"))
}

/// The text from `heading` to the next heading of any level.
fn section<'a>(doc: &'a str, heading: &str) -> &'a str {
    let start = doc
        .find(heading)
        .unwrap_or_else(|| panic!("heading {heading:?} not found"));
    let body = &doc[start + heading.len()..];
    let end = body.find("\n#").unwrap_or(body.len());
    &body[..end]
}

/// The first ```json block after `marker`, parsed.
fn json_block_after(doc: &str, marker: &str) -> Value {
    let start = doc
        .find(marker)
        .unwrap_or_else(|| panic!("{marker:?} not found"));
    let rest = &doc[start..];
    let open = rest
        .find("```json\n")
        .expect("a json block after the marker")
        + "```json\n".len();
    let body = &rest[open..];
    let close = body.find("```").expect("a closing fence");
    serde_json::from_str(&body[..close])
        .unwrap_or_else(|error| panic!("the json block after {marker:?} is invalid: {error}"))
}

/// The backticked first cell of a table row, if any.
fn code_cell(line: &str) -> Option<&str> {
    let cell = line.strip_prefix('|')?.split('|').next()?.trim();
    cell.strip_prefix('`')?.strip_suffix('`')
}

/// The backticked values listed after `marker`, up to the end of its sentence or line.
fn listed_after(doc: &str, marker: &str) -> Vec<String> {
    let start = doc
        .find(marker)
        .unwrap_or_else(|| panic!("{marker:?} not found"))
        + marker.len();
    let mut rest = &doc[start..];
    let mut values = Vec::new();
    loop {
        let tick = rest.find('`');
        let stop = rest.find(['.', '\n']);
        match tick {
            Some(tick) if stop.is_none_or(|stop| tick < stop) => {
                let after = &rest[tick + 1..];
                let end = after.find('`').expect("a closing backtick");
                values.push(after[..end].to_owned());
                rest = &after[end + 1..];
            }
            _ => return values,
        }
    }
}

fn wire_names<T: Copy>(all: &[T], name: impl Fn(T) -> &'static str) -> BTreeSet<String> {
    all.iter().map(|value| name(*value).to_owned()).collect()
}

fn as_set(values: Vec<String>) -> BTreeSet<String> {
    let len = values.len();
    let set: BTreeSet<String> = values.into_iter().collect();
    assert_eq!(set.len(), len, "duplicate values in the docs");
    set
}

#[test]
fn signal_catalog_page_matches_catalog() {
    let doc = read_doc("signals.md");
    let mut namespace = None;
    let mut documented = Vec::new();
    for line in doc.lines() {
        if let Some(heading) = line.strip_prefix("## ") {
            namespace = Some(heading.trim());
        } else if let Some(code) = code_cell(line) {
            let (code_namespace, _) = code.split_once('.').expect("a namespaced code");
            assert_eq!(
                Some(code_namespace),
                namespace,
                "{code} is listed under another section"
            );
            documented.push(code);
        }
    }
    assert_eq!(
        documented, CATALOG,
        "docs/api/signals.md and signal::CATALOG differ"
    );
    for code in documented {
        assert_eq!(SignalCode::parse(code).map(SignalCode::as_str), Ok(code));
    }
}

#[test]
fn policy_create_example_expands_to_the_documented_defaults() {
    let doc = read_doc("v1.md");
    let request = json_block_after(&doc, "### `POST /v1/policies` ");
    assert_eq!(
        request["spec"],
        json!({"checks": [{"engine": "face_liveness"}]})
    );
    let input: PolicySpecInput = serde_json::from_value(request["spec"].clone()).unwrap();
    let spec = input.expand().unwrap();

    let check = &spec.checks[0];
    assert_eq!(check.key.as_str(), "face_liveness");
    assert_eq!(check.engine, EngineKind::FaceLiveness);
    assert!(check.required);
    assert_eq!(
        check.options,
        CheckOptions::default_for(EngineKind::FaceLiveness)
    );
    assert_eq!(serde_json::to_value(check.options).unwrap(), json!({}));

    // The policy object example shows the same spec, fully expanded.
    let policy = json_block_after(&doc, "### Policy object");
    assert_eq!(serde_json::to_value(&spec).unwrap(), policy["spec"]);
    let stored: PolicySpec = serde_json::from_value(policy["spec"].clone()).unwrap();
    assert_eq!(stored, spec);
    assert_eq!(stored.validate(), Ok(()));
}

#[test]
fn reason_code_table_matches_reason_codes() {
    let doc = read_doc("v1.md");
    let start = doc
        .find("`reasons[0]` explains the outcome. Codes:")
        .unwrap();
    let documented: Vec<String> = doc[start..]
        .lines()
        .skip_while(|line| !line.starts_with('|'))
        .take_while(|line| line.starts_with('|'))
        .filter_map(code_cell)
        .map(str::to_owned)
        .collect();
    assert_eq!(
        as_set(documented),
        wire_names(ReasonCode::ALL, ReasonCode::as_str)
    );
}

#[test]
fn documented_enum_values_match_wire_names() {
    let doc = read_doc("v1.md");
    let session = section(&doc, "### Session object");
    assert_eq!(
        as_set(listed_after(session, "* `status`:")),
        wire_names(SessionStatus::ALL, SessionStatus::as_str)
    );
    assert_eq!(
        as_set(listed_after(session, "* `decision.outcome`:")),
        wire_names(DecisionOutcome::ALL, DecisionOutcome::as_str)
    );
    assert_eq!(
        as_set(listed_after(session, "* `decision.assurance`:")),
        wire_names(AssuranceLevel::ALL, AssuranceLevel::as_str)
    );
    assert_eq!(
        as_set(listed_after(session, "`level` is ")),
        wire_names(RiskLevel::ALL, RiskLevel::as_str)
    );
    assert_eq!(
        as_set(listed_after(session, "* `checks[].status`:")),
        wire_names(CheckStatus::ALL, CheckStatus::as_str)
    );
    assert_eq!(
        as_set(listed_after(session, "is one of ")),
        wire_names(CheckErrorKind::ALL, CheckErrorKind::as_str)
    );
}

#[test]
fn engine_list_example_matches_kinds_and_ceilings() {
    let doc = read_doc("v1.md");
    let list = json_block_after(&doc, "### `GET /v1/engines`");
    let engines = list["data"].as_array().unwrap();
    let kinds: Vec<EngineKind> = engines
        .iter()
        .map(|engine| {
            let kind: EngineKind = engine["kind"].as_str().unwrap().parse().unwrap();
            let ceiling: AssuranceLevel =
                engine["max_assurance"].as_str().unwrap().parse().unwrap();
            assert_eq!(kind.max_assurance(), ceiling, "{kind}");
            kind
        })
        .collect();
    assert_eq!(kinds, EngineKind::ALL);
}

#[test]
fn check_result_example_is_a_valid_result() {
    let doc = read_doc("v1.md");
    let example = json_block_after(&doc, "* `checks[].result`:");
    let result: CheckResult = serde_json::from_value(example.clone()).unwrap();
    assert_eq!(result.outcome, CheckOutcome::Pass);
    assert_eq!(result.validate_for(EngineKind::FaceLiveness), Ok(()));
    assert_eq!(serde_json::to_value(&result).unwrap(), example);
}

#[test]
fn webhook_section_matches_event_types_and_signature_rules() {
    let doc = read_doc("v1.md");
    let webhooks = section(&doc, "## Webhooks (foundation)");
    let start = webhooks.find("* Types:").unwrap();
    let mut documented = Vec::new();
    for line in webhooks[start..].lines().skip(1) {
        let Some(item) = line.trim_start().strip_prefix("* `") else {
            break;
        };
        let (name, rest) = item.split_once('`').unwrap();
        let event: EventType = name.parse().unwrap();
        assert_eq!(event.is_reserved(), rest.contains("(reserved)"), "{name}");
        documented.push(event);
    }
    assert_eq!(documented, EventType::ALL);
    assert!(webhooks.contains(&format!("{SIGNATURE_HEADER}: t=")));
    assert!(webhooks.contains(&format!(
        "> {TOLERANCE_SECONDS}` seconds (either direction)"
    )));
}

#[test]
fn authentication_table_matches_credential_prefixes() {
    let doc = read_doc("v1.md");
    assert!(doc.contains(&format!("`Authorization: Bearer {API_KEY_PREFIX}…`")));
    assert!(doc.contains(&format!("`Authorization: Bearer {CLIENT_TOKEN_PREFIX}…`")));
}
