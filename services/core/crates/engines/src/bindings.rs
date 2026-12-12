//! Engine bindings parsed from `TRUVIA_ENGINES` (docs/architecture.md §7, §13).
//!
//! The variable is a comma-separated list of `kind[@live|@test]=provider:implementation`
//! entries, for example `face_liveness=inference:face-liveness`. An entry without a suffix
//! applies to both environments. Whitespace around entries and around `=` and `@` is
//! ignored; an empty (or blank) value binds nothing.
//!
//! Parsing rejects unknown engine kinds and environment suffixes, provider ids that are not
//! `provider:implementation` or not valid domain [`ProviderId`]s, empty entries, and any
//! `(environment, kind)` bound twice, including a suffix-less entry that overlaps a suffixed
//! one. Errors name the 1-based entry position and never echo the entry's text.

use std::fmt;
use std::str::FromStr;

use truvia_domain::engine::{EngineKind, ProviderId};
use truvia_domain::tenancy::Environment;

/// The name of the environment variable these bindings come from.
pub const ENGINES_VAR: &str = "TRUVIA_ENGINES";

/// One `TRUVIA_ENGINES` entry: an engine kind bound, for one or both environments, to a
/// provider implementation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EngineBinding {
    position: usize,
    kind: EngineKind,
    environments: &'static [Environment],
    provider_id: ProviderId,
    separator: usize,
}

impl EngineBinding {
    /// The entry's 1-based position in `TRUVIA_ENGINES`, for error messages.
    #[must_use]
    pub const fn position(&self) -> usize {
        self.position
    }

    /// The bound engine kind.
    #[must_use]
    pub const fn kind(&self) -> EngineKind {
        self.kind
    }

    /// The environments the entry applies to: both without a suffix, else exactly one.
    #[must_use]
    pub const fn environments(&self) -> &'static [Environment] {
        self.environments
    }

    /// Whether the entry applies to `environment`.
    #[must_use]
    pub fn applies_to(&self, environment: Environment) -> bool {
        self.environments.contains(&environment)
    }

    /// The whole `provider:implementation`, e.g. `inference:face-liveness`. The bound engine's
    /// descriptor must report exactly this provider id.
    #[must_use]
    pub const fn provider_id(&self) -> &ProviderId {
        &self.provider_id
    }

    /// The provider, the part before the first `:`, e.g. `inference`. It selects the provider
    /// crate that builds the engine.
    #[must_use]
    pub fn provider(&self) -> &str {
        self.provider_id
            .as_str()
            .get(..self.separator)
            .unwrap_or_default()
    }

    /// The implementation, everything after the first `:`, e.g. `face-liveness` (for the
    /// inference provider, the detector name). Never empty.
    #[must_use]
    pub fn implementation(&self) -> &str {
        self.provider_id
            .as_str()
            .get(self.separator + 1..)
            .unwrap_or_default()
    }
}

/// Validated engine bindings, in `TRUVIA_ENGINES` order. No `(environment, kind)` is bound
/// twice.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct EngineBindings(Vec<EngineBinding>);

impl EngineBindings {
    /// Parses a `TRUVIA_ENGINES` value. See the [module documentation](self) for the grammar.
    pub fn parse(spec: &str) -> Result<Self, BindingsError> {
        if spec.trim().is_empty() {
            return Ok(Self::default());
        }
        let mut bindings: Vec<EngineBinding> = Vec::new();
        for (index, entry) in spec.split(',').enumerate() {
            let binding = parse_entry(index + 1, entry)?;
            for &environment in binding.environments {
                if let Some(first) = bindings
                    .iter()
                    .find(|b| b.kind == binding.kind && b.applies_to(environment))
                {
                    return Err(BindingsError::Duplicate {
                        position: binding.position,
                        first: first.position,
                        kind: binding.kind,
                        environment,
                    });
                }
            }
            bindings.push(binding);
        }
        Ok(Self(bindings))
    }

    /// The binding of `kind` in `environment`, if any.
    #[must_use]
    pub fn get(&self, environment: Environment, kind: EngineKind) -> Option<&EngineBinding> {
        self.0
            .iter()
            .find(|binding| binding.kind == kind && binding.applies_to(environment))
    }

    /// The bindings, in `TRUVIA_ENGINES` order.
    pub fn iter(&self) -> std::slice::Iter<'_, EngineBinding> {
        self.0.iter()
    }

    /// The bindings as a slice, in `TRUVIA_ENGINES` order.
    #[must_use]
    pub fn as_slice(&self) -> &[EngineBinding] {
        &self.0
    }

    /// The number of entries.
    #[must_use]
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// Whether nothing is bound (the default).
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl FromStr for EngineBindings {
    type Err = BindingsError;

    fn from_str(spec: &str) -> Result<Self, Self::Err> {
        Self::parse(spec)
    }
}

impl<'a> IntoIterator for &'a EngineBindings {
    type Item = &'a EngineBinding;
    type IntoIter = std::slice::Iter<'a, EngineBinding>;

    fn into_iter(self) -> Self::IntoIter {
        self.0.iter()
    }
}

impl IntoIterator for EngineBindings {
    type Item = EngineBinding;
    type IntoIter = std::vec::IntoIter<EngineBinding>;

    fn into_iter(self) -> Self::IntoIter {
        self.0.into_iter()
    }
}

/// Parses a `TRUVIA_ENGINES` value; the same as [`EngineBindings::parse`].
pub fn parse_bindings(spec: &str) -> Result<EngineBindings, BindingsError> {
    EngineBindings::parse(spec)
}

fn parse_entry(position: usize, entry: &str) -> Result<EngineBinding, BindingsError> {
    let entry = entry.trim();
    if entry.is_empty() {
        return Err(BindingsError::EmptyEntry { position });
    }
    let (target, provider) = entry
        .split_once('=')
        .ok_or(BindingsError::Malformed { position })?;
    let (kind, environment) = match target.split_once('@') {
        Some((kind, environment)) => (kind.trim(), Some(environment.trim())),
        None => (target.trim(), None),
    };
    let provider = provider.trim();
    if kind.is_empty() || provider.is_empty() {
        return Err(BindingsError::Malformed { position });
    }
    let kind: EngineKind = kind
        .parse()
        .map_err(|_| BindingsError::UnknownKind { position })?;
    let environments: &'static [Environment] = match environment {
        None => Environment::ALL,
        Some(suffix) => match suffix.parse::<Environment>() {
            Ok(Environment::Live) => &[Environment::Live],
            Ok(Environment::Test) => &[Environment::Test],
            Err(_) => return Err(BindingsError::UnknownEnvironment { position }),
        },
    };
    let provider_id =
        ProviderId::parse(provider).map_err(|_| BindingsError::InvalidProviderId { position })?;
    // `provider:implementation`: both parts non-empty. A valid provider id never starts with
    // `:`, so only the implementation part needs checking.
    let separator = provider
        .find(':')
        .filter(|&separator| separator + 1 < provider.len())
        .ok_or(BindingsError::InvalidProviderId { position })?;
    Ok(EngineBinding {
        position,
        kind,
        environments,
        provider_id,
        separator,
    })
}

/// `TRUVIA_ENGINES` is invalid. Messages name the variable and the 1-based entry position,
/// never the entry's text.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum BindingsError {
    /// An entry is empty, e.g. after a trailing comma.
    #[error("{} entry {position} is empty", ENGINES_VAR)]
    EmptyEntry {
        /// 1-based entry position.
        position: usize,
    },
    /// An entry is not of the form `kind[@live|@test]=provider:implementation`.
    #[error(
        "{} entry {position} is not of the form kind[@live|@test]=provider:implementation",
        ENGINES_VAR
    )]
    Malformed {
        /// 1-based entry position.
        position: usize,
    },
    /// An entry names an unknown engine kind.
    #[error(
        "{} entry {position} names an unknown engine kind (expected one of {})",
        ENGINES_VAR,
        KnownKinds
    )]
    UnknownKind {
        /// 1-based entry position.
        position: usize,
    },
    /// An entry's environment suffix is neither `@live` nor `@test`.
    #[error(
        "{} entry {position} has an unknown environment suffix (expected @live or @test)",
        ENGINES_VAR
    )]
    UnknownEnvironment {
        /// 1-based entry position.
        position: usize,
    },
    /// An entry's provider id is not `provider:implementation` with both parts non-empty, or
    /// not a valid provider id.
    #[error(
        "{} entry {position} has an invalid provider id (expected provider:implementation matching ^[a-z0-9][a-z0-9._:-]{{0,63}}$)",
        ENGINES_VAR
    )]
    InvalidProviderId {
        /// 1-based entry position.
        position: usize,
    },
    /// An `(environment, kind)` pair is bound twice.
    #[error(
        "{} entry {position} binds {kind} for the {environment} environment, which entry {first} already binds",
        ENGINES_VAR
    )]
    Duplicate {
        /// 1-based position of the offending entry.
        position: usize,
        /// 1-based position of the entry that bound the pair first.
        first: usize,
        /// The engine kind bound twice.
        kind: EngineKind,
        /// The environment it is bound twice for.
        environment: Environment,
    },
}

impl BindingsError {
    /// The 1-based position of the offending entry.
    #[must_use]
    pub const fn position(&self) -> usize {
        match self {
            Self::EmptyEntry { position }
            | Self::Malformed { position }
            | Self::UnknownKind { position }
            | Self::UnknownEnvironment { position }
            | Self::InvalidProviderId { position }
            | Self::Duplicate { position, .. } => *position,
        }
    }
}

/// Renders the known engine kinds, comma-separated.
struct KnownKinds;

impl fmt::Display for KnownKinds {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (index, kind) in EngineKind::ALL.iter().enumerate() {
            if index > 0 {
                f.write_str(", ")?;
            }
            f.write_str(kind.as_str())?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(spec: &str) -> Result<EngineBindings, BindingsError> {
        EngineBindings::parse(spec)
    }

    fn summary(bindings: &EngineBindings) -> Vec<(usize, &str, Vec<&str>, &str, &str)> {
        bindings
            .iter()
            .map(|b| {
                (
                    b.position(),
                    b.kind().as_str(),
                    b.environments().iter().map(|e| e.as_str()).collect(),
                    b.provider(),
                    b.implementation(),
                )
            })
            .collect()
    }

    #[test]
    fn parses_the_documented_example() {
        let bindings = parse("face_liveness=inference:face-liveness").unwrap();
        assert_eq!(bindings.len(), 1);
        let binding = &bindings.as_slice()[0];
        assert_eq!(binding.position(), 1);
        assert_eq!(binding.kind(), EngineKind::FaceLiveness);
        assert_eq!(binding.environments(), Environment::ALL);
        assert!(binding.applies_to(Environment::Live) && binding.applies_to(Environment::Test));
        assert_eq!(binding.provider_id().as_str(), "inference:face-liveness");
        assert_eq!(binding.provider(), "inference");
        assert_eq!(binding.implementation(), "face-liveness");
        assert_eq!(
            bindings.get(Environment::Test, EngineKind::FaceLiveness),
            Some(binding)
        );
        assert_eq!(bindings.get(Environment::Test, EngineKind::Document), None);
    }

    #[test]
    fn parses_several_entries_in_order() {
        let bindings: EngineBindings =
            "face_liveness=inference:face-liveness,document@live=acme:docs-v2,document@test=inference:doc.v1:beta"
                .parse()
                .unwrap();
        assert_eq!(
            summary(&bindings),
            [
                (
                    1,
                    "face_liveness",
                    vec!["live", "test"],
                    "inference",
                    "face-liveness"
                ),
                (2, "document", vec!["live"], "acme", "docs-v2"),
                (3, "document", vec!["test"], "inference", "doc.v1:beta"),
            ]
        );
        assert_eq!(
            bindings
                .get(Environment::Live, EngineKind::Document)
                .map(EngineBinding::position),
            Some(2)
        );
        assert_eq!(
            bindings
                .get(Environment::Test, EngineKind::Document)
                .map(EngineBinding::position),
            Some(3)
        );
        let positions: Vec<_> = bindings.into_iter().map(|b| b.position()).collect();
        assert_eq!(positions, [1, 2, 3]);
    }

    #[test]
    fn empty_means_no_bindings() {
        for spec in ["", "   ", "\t\n "] {
            let bindings = parse(spec).unwrap();
            assert!(bindings.is_empty(), "{spec:?}");
            assert_eq!(bindings, EngineBindings::default());
        }
        assert!(parse_bindings("").unwrap().is_empty());
    }

    #[test]
    fn whitespace_is_tolerated_around_separators() {
        let bindings = parse(
            "  face_liveness @ live = inference:face-liveness ,\n\tvoice=inference:voice-1 , media @test= inference:media ",
        )
        .unwrap();
        assert_eq!(
            summary(&bindings),
            [
                (
                    1,
                    "face_liveness",
                    vec!["live"],
                    "inference",
                    "face-liveness"
                ),
                (2, "voice", vec!["live", "test"], "inference", "voice-1"),
                (3, "media", vec!["test"], "inference", "media"),
            ]
        );
    }

    #[test]
    fn environment_suffixes_select_one_environment() {
        let bindings = parse("challenge@live=inference:a,challenge@test=inference:b").unwrap();
        let live = bindings
            .get(Environment::Live, EngineKind::Challenge)
            .unwrap();
        let test = bindings
            .get(Environment::Test, EngineKind::Challenge)
            .unwrap();
        assert_eq!(live.provider_id().as_str(), "inference:a");
        assert_eq!(live.environments(), &[Environment::Live]);
        assert!(!live.applies_to(Environment::Test));
        assert_eq!(test.provider_id().as_str(), "inference:b");
        assert_eq!(test.environments(), &[Environment::Test]);
    }

    #[test]
    fn duplicates_are_rejected() {
        let cases = [
            (
                "face_liveness=inference:a,face_liveness=inference:b",
                2,
                1,
                Environment::Live,
            ),
            (
                "face_liveness@live=inference:a, face_liveness@live=inference:b",
                2,
                1,
                Environment::Live,
            ),
            (
                "face_liveness=inference:a,face_liveness@test=inference:b",
                2,
                1,
                Environment::Test,
            ),
            (
                "document=x:y,face_liveness@test=inference:a,face_liveness=inference:b",
                3,
                2,
                Environment::Test,
            ),
            (
                "face_liveness@live=inference:a,voice=x:y,face_liveness=inference:b",
                3,
                1,
                Environment::Live,
            ),
        ];
        for (spec, position, first, environment) in cases {
            assert_eq!(
                parse(spec),
                Err(BindingsError::Duplicate {
                    position,
                    first,
                    kind: EngineKind::FaceLiveness,
                    environment,
                }),
                "{spec}"
            );
        }
    }

    #[test]
    fn unknown_kinds_are_rejected() {
        for spec in [
            "human_review=inference:x",
            "Face_Liveness=inference:x",
            "face-liveness=inference:x",
        ] {
            assert_eq!(
                parse(spec),
                Err(BindingsError::UnknownKind { position: 1 }),
                "{spec}"
            );
        }
        assert_eq!(
            parse("voice=inference:v, facelive=inference:x"),
            Err(BindingsError::UnknownKind { position: 2 })
        );
    }

    #[test]
    fn unknown_environment_suffixes_are_rejected() {
        for spec in [
            "voice@prod=inference:v",
            "voice@=inference:v",
            "voice@Live=inference:v",
            "voice@live@test=inference:v",
        ] {
            assert_eq!(
                parse(spec),
                Err(BindingsError::UnknownEnvironment { position: 1 }),
                "{spec}"
            );
        }
    }

    #[test]
    fn bad_provider_ids_are_rejected() {
        for spec in [
            "voice=inference",
            "voice=inference:",
            "voice=:voice",
            "voice=Inference:Voice",
            "voice=inference:voice sample",
            "voice=inference/voice",
            "voice=inference:a=b",
            &format!("voice=inference:{}", "v".repeat(55)),
        ] {
            assert_eq!(
                parse(spec),
                Err(BindingsError::InvalidProviderId { position: 1 }),
                "{spec}"
            );
        }
        let longest = format!("voice=inference:{}", "v".repeat(54));
        assert!(parse(&longest).is_ok());
    }

    #[test]
    fn malformed_and_empty_entries_are_rejected() {
        let cases = [
            ("face_liveness", BindingsError::Malformed { position: 1 }),
            ("=inference:x", BindingsError::Malformed { position: 1 }),
            (
                "@live=inference:x",
                BindingsError::Malformed { position: 1 },
            ),
            ("voice=", BindingsError::Malformed { position: 1 }),
            ("voice=  ", BindingsError::Malformed { position: 1 }),
            (
                "voice=inference:v,",
                BindingsError::EmptyEntry { position: 2 },
            ),
            (
                "voice=inference:v,,media=inference:m",
                BindingsError::EmptyEntry { position: 2 },
            ),
            (
                ",voice=inference:v",
                BindingsError::EmptyEntry { position: 1 },
            ),
        ];
        for (spec, expected) in cases {
            assert_eq!(parse(spec), Err(expected.clone()), "{spec}");
            assert_eq!(expected.position(), parse(spec).unwrap_err().position());
        }
    }

    #[test]
    fn messages_name_the_position_and_never_echo_the_entry() {
        let cases = [
            "s3cr3t_kind=inference:x",
            "voice@s3cr3t=inference:x",
            "voice=s3cr3t",
            "voice=inference:x,s3cr3t",
            "voice=inference:x,voice=inference:s3cr3t",
        ];
        for spec in cases {
            let message = parse(spec).unwrap_err().to_string();
            assert!(message.starts_with("TRUVIA_ENGINES entry "), "{message}");
            assert!(!message.contains("s3cr3t"), "{message}");
        }
        let unknown = parse("x=inference:y").unwrap_err().to_string();
        assert!(
            unknown.contains("face_liveness, document, voice, media, bot_device, challenge"),
            "{unknown}"
        );
        let duplicate = parse("voice=a:b,voice@live=c:d").unwrap_err().to_string();
        assert_eq!(
            duplicate,
            "TRUVIA_ENGINES entry 2 binds voice for the live environment, which entry 1 already binds"
        );
    }
}
