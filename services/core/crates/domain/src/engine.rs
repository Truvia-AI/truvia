//! Engine kinds, assurance, scores and provider references (docs/architecture.md §5.1, §5.7).

use std::cmp::Ordering;
use std::fmt;

use serde::{Deserialize, Deserializer, Serialize, Serializer};

wire_enum! {
    /// Strength of a positive verification. Ordered: `none < low < substantial < high`.
    #[derive(PartialOrd, Ord, Default)]
    pub enum AssuranceLevel {
        /// No claim about the person.
        #[default]
        None => "none",
        /// An interactive human was present.
        Low => "low",
        /// Strong evidence about one aspect of the person: a single live person (liveness,
        /// voice) or a genuine identity document.
        Substantial => "substantial",
        /// A live person bound to a genuine identity document. Reserved for future
        /// multi-check combination rules (a new evaluator version); no kind reaches it alone.
        High => "high",
    }
}

wire_enum! {
    /// A pluggable kind of assessment. Implemented by providers; open within v1.
    pub enum EngineKind {
        /// Face presence, liveness and presentation-attack detection.
        FaceLiveness => "face_liveness",
        /// Identity-document and document authenticity.
        Document => "document",
        /// Voice authenticity (synthetic speech, replay).
        Voice => "voice",
        /// Media authenticity (AI-generated or manipulated images and videos).
        Media => "media",
        /// Passive bot and device intelligence.
        BotDevice => "bot_device",
        /// Interactive challenges (CAPTCHA, proof of work).
        Challenge => "challenge",
    }
}

impl EngineKind {
    /// The highest assurance an assessment of this kind may report (docs/architecture.md
    /// §5.1). Reporting more is a contract violation and becomes `engine_error`.
    #[must_use]
    pub const fn max_assurance(self) -> AssuranceLevel {
        match self {
            Self::FaceLiveness | Self::Voice | Self::Document => AssuranceLevel::Substantial,
            Self::Challenge => AssuranceLevel::Low,
            Self::Media | Self::BotDevice => AssuranceLevel::None,
        }
    }

    /// Whether the kind runs without end-user interaction. Passive checks are omitted from
    /// the hosted page's client view.
    #[must_use]
    pub const fn is_passive(self) -> bool {
        matches!(self, Self::BotDevice)
    }
}

wire_enum! {
    /// Coarse risk band, fixed per evaluator version:
    /// `low` < 0.30 ≤ `medium` < 0.60 ≤ `high` < 0.85 ≤ `critical`.
    #[derive(PartialOrd, Ord)]
    pub enum RiskLevel {
        /// Score below 0.30.
        Low => "low",
        /// Score in [0.30, 0.60).
        Medium => "medium",
        /// Score in [0.60, 0.85).
        High => "high",
        /// Score of 0.85 or more.
        Critical => "critical",
    }
}

impl RiskLevel {
    /// The band a score falls into.
    #[must_use]
    pub fn from_score(score: RiskScore) -> Self {
        let value = score.get();
        if value >= 0.85 {
            Self::Critical
        } else if value >= 0.60 {
            Self::High
        } else if value >= 0.30 {
            Self::Medium
        } else {
            Self::Low
        }
    }
}

/// A number is not finite or lies outside [0, 1].
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("must be a finite number between 0 and 1")]
pub struct UnitIntervalError;

macro_rules! unit_interval {
    ($(#[$meta:meta])* $name:ident) => {
        $(#[$meta])*
        ///
        /// Always finite and within [0, 1]; `-0.0` is normalized to `0.0`, so equality and
        /// ordering are total.
        #[derive(Debug, Clone, Copy)]
        pub struct $name(f64);

        impl $name {
            /// Validates a value in [0, 1].
            pub fn new(value: f64) -> Result<Self, UnitIntervalError> {
                if value.is_finite() && (0.0..=1.0).contains(&value) {
                    // Adding 0.0 turns -0.0 into 0.0 and leaves every other value unchanged.
                    Ok(Self(value + 0.0))
                } else {
                    Err(UnitIntervalError)
                }
            }

            /// The value.
            #[must_use]
            pub const fn get(self) -> f64 {
                self.0
            }
        }

        impl PartialEq for $name {
            fn eq(&self, other: &Self) -> bool {
                self.0 == other.0
            }
        }

        impl Eq for $name {}

        impl PartialOrd for $name {
            fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
                Some(self.cmp(other))
            }
        }

        impl Ord for $name {
            fn cmp(&self, other: &Self) -> Ordering {
                self.0.total_cmp(&other.0)
            }
        }

        impl TryFrom<f64> for $name {
            type Error = UnitIntervalError;

            fn try_from(value: f64) -> Result<Self, Self::Error> {
                Self::new(value)
            }
        }

        impl From<$name> for f64 {
            fn from(value: $name) -> Self {
                value.0
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                fmt::Display::fmt(&self.0, f)
            }
        }

        impl Serialize for $name {
            fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
                serializer.serialize_f64(self.0)
            }
        }

        impl<'de> Deserialize<'de> for $name {
            fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
                let value = f64::deserialize(deserializer)?;
                Self::new(value).map_err(serde::de::Error::custom)
            }
        }
    };
}

unit_interval!(
    /// A calibrated risk score in [0, 1]; higher is riskier.
    RiskScore
);

unit_interval!(
    /// An engine's confidence in its outcome or signal, in [0, 1]. Recorded, not evaluated by
    /// evaluator v1.
    Confidence
);

impl RiskScore {
    /// The score's risk band.
    #[must_use]
    pub fn level(self) -> RiskLevel {
        RiskLevel::from_score(self)
    }
}

/// The identifier of a provider implementation, e.g. `inference:face-liveness`:
/// `^[a-z0-9][a-z0-9._:-]{0,63}$`.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct ProviderId(String);

impl ProviderId {
    /// Maximum length in characters.
    pub const MAX_LEN: usize = 64;

    /// Validates a provider id.
    pub fn parse(value: &str) -> Result<Self, ProviderRefError> {
        let mut bytes = value.bytes();
        let valid_first = bytes
            .next()
            .is_some_and(|b| b.is_ascii_lowercase() || b.is_ascii_digit());
        let valid_rest = bytes.all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b':' | b'-')
        });
        if valid_first && valid_rest && value.len() <= Self::MAX_LEN {
            Ok(Self(value.to_owned()))
        } else {
            Err(ProviderRefError::InvalidId)
        }
    }

    /// The id.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for ProviderId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl Serialize for ProviderId {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.0)
    }
}

impl<'de> Deserialize<'de> for ProviderId {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let value = String::deserialize(deserializer)?;
        Self::parse(&value).map_err(serde::de::Error::custom)
    }
}

/// A provider reference failed validation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum ProviderRefError {
    /// The id does not match `^[a-z0-9][a-z0-9._:-]{0,63}$`.
    #[error("provider id must match ^[a-z0-9][a-z0-9._:-]{{0,63}}$")]
    InvalidId,
    /// The version is longer than 64 characters or contains U+0000.
    #[error("provider version must be at most 64 characters, without U+0000")]
    InvalidVersion,
}

/// The implementation that actually produced a result: `{ id, version }`.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(try_from = "ProviderRefRepr")]
pub struct ProviderRef {
    id: ProviderId,
    version: String,
}

impl ProviderRef {
    /// Maximum version length in characters.
    pub const MAX_VERSION_LEN: usize = 64;

    /// Builds a reference; the version must be at most 64 characters and must not contain
    /// U+0000 (PostgreSQL `jsonb` cannot store it).
    pub fn new(id: ProviderId, version: impl Into<String>) -> Result<Self, ProviderRefError> {
        let version = version.into();
        if version.chars().count() > Self::MAX_VERSION_LEN || version.contains('\0') {
            return Err(ProviderRefError::InvalidVersion);
        }
        Ok(Self { id, version })
    }

    /// The provider id.
    #[must_use]
    pub fn id(&self) -> &ProviderId {
        &self.id
    }

    /// The implementation version.
    #[must_use]
    pub fn version(&self) -> &str {
        &self.version
    }
}

#[derive(Deserialize)]
struct ProviderRefRepr {
    id: ProviderId,
    version: String,
}

impl TryFrom<ProviderRefRepr> for ProviderRef {
    type Error = ProviderRefError;

    fn try_from(repr: ProviderRefRepr) -> Result<Self, Self::Error> {
        Self::new(repr.id, repr.version)
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn assurance_levels_are_ordered() {
        use AssuranceLevel::{High, Low, None, Substantial};
        assert!(None < Low && Low < Substantial && Substantial < High);
        assert_eq!(AssuranceLevel::default(), None);
        assert_eq!(AssuranceLevel::ALL, &[None, Low, Substantial, High]);
        assert_eq!(
            serde_json::to_value(Substantial).unwrap(),
            json!("substantial")
        );
    }

    #[test]
    fn engine_ceilings_match_the_architecture_table() {
        let expected = [
            (EngineKind::FaceLiveness, AssuranceLevel::Substantial),
            (EngineKind::Document, AssuranceLevel::Substantial),
            (EngineKind::Voice, AssuranceLevel::Substantial),
            (EngineKind::Media, AssuranceLevel::None),
            (EngineKind::BotDevice, AssuranceLevel::None),
            (EngineKind::Challenge, AssuranceLevel::Low),
        ];
        assert_eq!(EngineKind::ALL.len(), expected.len());
        for (kind, ceiling) in expected {
            assert_eq!(kind.max_assurance(), ceiling, "{kind}");
        }
        assert!(
            EngineKind::ALL
                .iter()
                .all(|k| k.max_assurance() < AssuranceLevel::High)
        );
    }

    #[test]
    fn only_bot_device_is_passive() {
        for kind in EngineKind::ALL {
            assert_eq!(kind.is_passive(), *kind == EngineKind::BotDevice, "{kind}");
        }
    }

    #[test]
    fn engine_kinds_use_documented_wire_names() {
        let names: Vec<_> = EngineKind::ALL.iter().map(|k| k.as_str()).collect();
        assert_eq!(
            names,
            [
                "face_liveness",
                "document",
                "voice",
                "media",
                "bot_device",
                "challenge"
            ]
        );
        assert_eq!(
            "bot_device".parse::<EngineKind>().unwrap(),
            EngineKind::BotDevice
        );
        assert!("human_review".parse::<EngineKind>().is_err());
    }

    #[test]
    fn unit_interval_rejects_out_of_range_and_non_finite() {
        for valid in [0.0, 0.5, 1.0, f64::MIN_POSITIVE] {
            assert_eq!(RiskScore::new(valid).unwrap().get(), valid);
            assert_eq!(Confidence::new(valid).unwrap().get(), valid);
        }
        for invalid in [
            -0.000_001,
            1.000_001,
            f64::NAN,
            f64::INFINITY,
            f64::NEG_INFINITY,
        ] {
            assert_eq!(RiskScore::new(invalid), Err(UnitIntervalError), "{invalid}");
            assert_eq!(
                Confidence::new(invalid),
                Err(UnitIntervalError),
                "{invalid}"
            );
        }
    }

    #[test]
    fn negative_zero_is_normalized() {
        let score = RiskScore::new(-0.0).unwrap();
        assert!(score.get().is_sign_positive());
        assert_eq!(score, RiskScore::new(0.0).unwrap());
        assert_eq!(score.cmp(&RiskScore::new(0.0).unwrap()), Ordering::Equal);
    }

    #[test]
    fn scores_order_and_serialize_as_numbers() {
        let low = RiskScore::new(0.1).unwrap();
        let high = RiskScore::new(0.9).unwrap();
        assert!(low < high);
        assert_eq!(low.max(high), high);
        assert_eq!(serde_json::to_value(high).unwrap(), json!(0.9));
        assert_eq!(
            serde_json::from_value::<RiskScore>(json!(0.9)).unwrap(),
            high
        );
        assert_eq!(
            serde_json::from_value::<RiskScore>(json!(1)).unwrap().get(),
            1.0
        );
        assert!(serde_json::from_value::<RiskScore>(json!(1.5)).is_err());
        assert!(serde_json::from_value::<Confidence>(json!(-1)).is_err());
        assert!(serde_json::from_value::<Confidence>(json!("0.5")).is_err());
        assert_eq!(f64::from(high), 0.9);
        assert_eq!(RiskScore::try_from(0.25).unwrap().to_string(), "0.25");
    }

    #[test]
    fn risk_levels_follow_the_fixed_bands() {
        let level = |value: f64| RiskScore::new(value).unwrap().level();
        assert_eq!(level(0.0), RiskLevel::Low);
        assert_eq!(level(0.299_999), RiskLevel::Low);
        assert_eq!(level(0.30), RiskLevel::Medium);
        assert_eq!(level(0.599_999), RiskLevel::Medium);
        assert_eq!(level(0.60), RiskLevel::High);
        assert_eq!(level(0.849_999), RiskLevel::High);
        assert_eq!(level(0.85), RiskLevel::Critical);
        assert_eq!(level(1.0), RiskLevel::Critical);
        assert!(RiskLevel::Low < RiskLevel::Critical);
    }

    #[test]
    fn provider_id_follows_the_documented_pattern() {
        for valid in [
            "inference:face-liveness",
            "a",
            "0vendor",
            "v.e_n:d-or",
            &"a".repeat(64),
        ] {
            assert_eq!(ProviderId::parse(valid).unwrap().as_str(), valid);
        }
        for invalid in [
            "",
            "-leading",
            ".leading",
            "Upper",
            "has space",
            "slash/x",
            "ü",
            &"a".repeat(65),
        ] {
            assert_eq!(
                ProviderId::parse(invalid),
                Err(ProviderRefError::InvalidId),
                "{invalid}"
            );
        }
    }

    #[test]
    fn provider_ref_limits_the_version_and_round_trips() {
        let id = ProviderId::parse("inference:face-liveness").unwrap();
        let provider = ProviderRef::new(id.clone(), "0.0.0-example").unwrap();
        assert_eq!(provider.id(), &id);
        assert_eq!(provider.version(), "0.0.0-example");
        assert!(ProviderRef::new(id.clone(), "v".repeat(64)).is_ok());
        assert_eq!(
            ProviderRef::new(id.clone(), "v".repeat(65)),
            Err(ProviderRefError::InvalidVersion)
        );

        // PostgreSQL jsonb cannot store U+0000: a NUL anywhere is rejected up front.
        assert_eq!(
            ProviderRef::new(id.clone(), "1.0\u{0}"),
            Err(ProviderRefError::InvalidVersion)
        );
        assert_eq!(
            ProviderId::parse("ok\u{0}"),
            Err(ProviderRefError::InvalidId)
        );
        assert!(
            serde_json::from_str::<ProviderRef>(r#"{"id": "ok", "version": "1\u0000"}"#).is_err()
        );
        assert!(
            serde_json::from_str::<ProviderRef>(r#"{"id": "ok\u0000", "version": "1"}"#).is_err()
        );

        let value = serde_json::to_value(&provider).unwrap();
        assert_eq!(
            value,
            json!({"id": "inference:face-liveness", "version": "0.0.0-example"})
        );
        assert_eq!(
            serde_json::from_value::<ProviderRef>(value).unwrap(),
            provider
        );
        assert!(
            serde_json::from_value::<ProviderRef>(json!({"id": "Bad Id", "version": "1"})).is_err()
        );
        assert!(
            serde_json::from_value::<ProviderRef>(json!({"id": "ok", "version": "v".repeat(65)}))
                .is_err()
        );
    }
}
