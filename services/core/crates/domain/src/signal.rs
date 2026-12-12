//! Signals: graded, catalogued observations attached to check results
//! (docs/architecture.md §5.7, docs/api/signals.md).
//!
//! The catalog is **closed**: a [`SignalCode`] can only hold a code from [`CATALOG`], so an
//! uncatalogued code fails to parse, and the orchestrator turns it into `engine_error`. A code
//! names a condition and never embeds a value. A test keeps [`CATALOG`] equal to
//! docs/api/signals.md.

use std::fmt;

use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::engine::Confidence;

/// Every catalogued signal code, in the order of docs/api/signals.md. Adding a code is an
/// additive release; codes are never removed or renamed within v1.
pub const CATALOG: &[&str] = &[
    // face
    "face.single_face_present",
    "face.no_face_detected",
    "face.multiple_faces_detected",
    "face.low_capture_quality",
    "face.presentation_attack_suspected",
    "face.replay_suspected",
    "face.injection_suspected",
    "face.deepfake_suspected",
    // document
    "document.low_capture_quality",
    "document.unsupported_type",
    "document.screen_capture_suspected",
    "document.tampering_suspected",
    "document.template_mismatch",
    "document.data_inconsistency",
    "document.expired",
    // voice
    "voice.low_audio_quality",
    "voice.synthetic_speech_suspected",
    "voice.replay_suspected",
    "voice.manipulation_suspected",
    // media
    "media.ai_generated_suspected",
    "media.manipulation_suspected",
    "media.recompression_detected",
    "media.metadata_inconsistent",
    "media.provenance_present",
    "media.provenance_invalid",
    // device
    "device.headless_browser",
    "device.automation_framework",
    "device.emulator_suspected",
    "device.fingerprint_inconsistent",
    // network
    "network.vpn_detected",
    "network.proxy_detected",
    "network.tor_exit_node",
    "network.hosting_provider",
    "network.poor_reputation",
    // bot
    "bot.automated_behavior_suspected",
    "bot.velocity_anomaly",
    "bot.repeated_attempts",
    // challenge
    "challenge.passed",
    "challenge.failed",
    "challenge.expired",
    "challenge.replayed",
];

/// A code that is not in the catalog. The code itself is not included.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("signal code is not in the catalog")]
pub struct UncataloguedSignal;

/// A catalogued signal code.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct SignalCode(&'static str);

impl SignalCode {
    /// Looks a code up in the catalog.
    pub fn parse(value: &str) -> Result<Self, UncataloguedSignal> {
        CATALOG
            .iter()
            .find(|code| **code == value)
            .map(|code| Self(code))
            .ok_or(UncataloguedSignal)
    }

    /// The code.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        self.0
    }

    /// Every catalogued code, in catalog order.
    pub fn all() -> impl Iterator<Item = Self> {
        CATALOG.iter().map(|code| Self(code))
    }
}

impl fmt::Display for SignalCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.0)
    }
}

impl std::str::FromStr for SignalCode {
    type Err = UncataloguedSignal;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        Self::parse(value)
    }
}

impl Serialize for SignalCode {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.0)
    }
}

impl<'de> Deserialize<'de> for SignalCode {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct Visitor;

        impl serde::de::Visitor<'_> for Visitor {
            type Value = SignalCode;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a catalogued signal code")
            }

            fn visit_str<E: serde::de::Error>(self, value: &str) -> Result<SignalCode, E> {
                SignalCode::parse(value).map_err(E::custom)
            }
        }

        deserializer.deserialize_str(Visitor)
    }
}

wire_enum! {
    /// How strongly a signal suggests risk. Ordered: `info < low < medium < high`.
    #[derive(PartialOrd, Ord)]
    pub enum Severity {
        /// Neutral or positive information.
        Info => "info",
        /// Weak indication of risk.
        Low => "low",
        /// Moderate indication of risk.
        Medium => "medium",
        /// Strong indication of risk. Still evidence, not proof.
        High => "high",
    }
}

/// One observation: `{ code, severity, confidence }`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Signal {
    /// Catalogued code.
    pub code: SignalCode,
    /// Severity, set per occurrence by the engine.
    pub severity: Severity,
    /// Optional confidence in [0, 1].
    #[serde(default)]
    pub confidence: Option<Confidence>,
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;

    use serde_json::json;

    use super::*;

    fn is_valid_code_format(code: &str) -> bool {
        let mut segments = code.split('.');
        let segment_ok = |segment: &str| {
            let mut bytes = segment.bytes();
            bytes.next().is_some_and(|b| b.is_ascii_lowercase())
                && bytes.all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
        };
        let first = segments.next().is_some_and(segment_ok);
        let rest: Vec<_> = segments.collect();
        first && !rest.is_empty() && rest.into_iter().all(segment_ok)
    }

    #[test]
    fn catalog_codes_follow_the_format_rules() {
        let mut seen = HashSet::new();
        for code in CATALOG {
            assert!(is_valid_code_format(code), "{code}");
            assert!(code.len() <= 64, "{code}");
            assert!(seen.insert(*code), "duplicate {code}");
        }
        assert!(!is_valid_code_format("face"));
        assert!(!is_valid_code_format("Face.x"));
        assert!(!is_valid_code_format("face..x"));
        assert!(!is_valid_code_format("face.1x"));
    }

    #[test]
    fn only_catalogued_codes_parse() {
        let code = SignalCode::parse("network.vpn_detected").unwrap();
        assert_eq!(code.as_str(), "network.vpn_detected");
        assert_eq!(code.to_string(), "network.vpn_detected");
        assert_eq!(
            "challenge.passed".parse::<SignalCode>().unwrap().as_str(),
            "challenge.passed"
        );
        for unknown in [
            "network.vpn",
            "network.ip_1.2.3.4",
            "NETWORK.VPN_DETECTED",
            "",
        ] {
            assert_eq!(
                SignalCode::parse(unknown),
                Err(UncataloguedSignal),
                "{unknown}"
            );
        }
        assert_eq!(SignalCode::all().count(), CATALOG.len());
    }

    #[test]
    fn severity_is_ordered() {
        assert!(Severity::Info < Severity::Low);
        assert!(Severity::Low < Severity::Medium);
        assert!(Severity::Medium < Severity::High);
    }

    #[test]
    fn signals_round_trip_and_reject_uncatalogued_codes() {
        let signal: Signal = serde_json::from_value(json!({
            "code": "face.single_face_present", "severity": "info", "confidence": 0.99
        }))
        .unwrap();
        assert_eq!(signal.code.as_str(), "face.single_face_present");
        assert_eq!(signal.severity, Severity::Info);
        assert_eq!(signal.confidence.map(Confidence::get), Some(0.99));
        let back = serde_json::to_value(signal).unwrap();
        assert_eq!(
            back,
            json!({"code": "face.single_face_present", "severity": "info", "confidence": 0.99})
        );

        let without_confidence: Signal =
            serde_json::from_value(json!({"code": "bot.velocity_anomaly", "severity": "high"}))
                .unwrap();
        assert_eq!(without_confidence.confidence, None);

        let error = serde_json::from_value::<Signal>(
            json!({"code": "network.asn_12345", "severity": "low"}),
        )
        .unwrap_err();
        assert!(!error.to_string().contains("12345"), "{error}");
        assert!(
            serde_json::from_value::<Signal>(
                json!({"code": "bot.velocity_anomaly", "severity": "critical"})
            )
            .is_err()
        );
    }
}
