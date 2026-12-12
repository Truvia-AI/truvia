//! Evidence references (docs/architecture.md §5.7).
//!
//! Evidence is referenced, never embedded: `EvidenceRef { kind, role, uri, content_type,
//! sha256, size_bytes }`. `kind` is the payload format; `role` is the purpose, drawn from a
//! per-kind vocabulary; `uri` is `evidence://evd_<32 hex>`, one blob per id, with no
//! sub-paths and no tenant or session identifiers. `sha256` and `size_bytes` describe the
//! bytes exactly as received.

use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::ids::EvidenceId;

/// Maximum number of evidence items bound to one check (and sent in one engine request).
pub const MAX_EVIDENCE_PER_CHECK: usize = 16;

wire_enum! {
    /// The payload format of a piece of evidence.
    pub enum EvidenceKind {
        /// A still image.
        Image => "image",
        /// A video.
        Video => "video",
        /// An audio recording.
        Audio => "audio",
        /// A multi-page document file, such as a PDF.
        Document => "document",
        /// Structured device and session telemetry (JSON).
        DeviceTelemetry => "device_telemetry",
        /// A structured challenge response (JSON).
        ChallengeResponse => "challenge_response",
    }
}

impl EvidenceKind {
    /// The roles a piece of evidence of this kind may play. Order within a role is
    /// significant (frames, pages).
    #[must_use]
    pub const fn roles(self) -> &'static [&'static str] {
        match self {
            Self::Image => &[
                "selfie",
                "selfie.frame",
                "document.front",
                "document.back",
                "document.page",
                "media.subject",
            ],
            Self::Video => &["selfie", "media.subject"],
            Self::Audio => &["voice.sample", "media.subject"],
            Self::Document => &["document.file"],
            Self::DeviceTelemetry => &["device.telemetry"],
            Self::ChallengeResponse => &["challenge.response"],
        }
    }

    /// Whether `role` belongs to this kind's vocabulary.
    #[must_use]
    pub fn allows(self, role: EvidenceRole) -> bool {
        self.roles().contains(&role.as_str())
    }
}

/// The purpose of a piece of evidence, from the vocabulary of at least one [`EvidenceKind`].
/// Whether it suits a particular kind is checked by [`EvidenceRef::new`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct EvidenceRole(&'static str);

impl EvidenceRole {
    /// Looks a role up in the vocabulary of every kind.
    pub fn parse(value: &str) -> Result<Self, EvidenceError> {
        EvidenceKind::ALL
            .iter()
            .flat_map(|kind| kind.roles().iter())
            .find(|role| **role == value)
            .map(|role| Self(role))
            .ok_or(EvidenceError::UnknownRole)
    }

    /// The role.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        self.0
    }
}

impl fmt::Display for EvidenceRole {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.0)
    }
}

impl Serialize for EvidenceRole {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.0)
    }
}

impl<'de> Deserialize<'de> for EvidenceRole {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let value = String::deserialize(deserializer)?;
        Self::parse(&value).map_err(serde::de::Error::custom)
    }
}

/// The reference to one evidence blob: `evidence://evd_<32 hex>`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct EvidenceUri(EvidenceId);

impl EvidenceUri {
    /// The URI scheme and separator.
    pub const SCHEME_PREFIX: &'static str = "evidence://";

    /// The URI of an evidence id.
    #[must_use]
    pub const fn new(id: EvidenceId) -> Self {
        Self(id)
    }

    /// The evidence id.
    #[must_use]
    pub const fn id(self) -> EvidenceId {
        self.0
    }
}

impl fmt::Display for EvidenceUri {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}{}", Self::SCHEME_PREFIX, self.0)
    }
}

impl FromStr for EvidenceUri {
    type Err = EvidenceError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        value
            .strip_prefix(Self::SCHEME_PREFIX)
            .and_then(|id| id.parse::<EvidenceId>().ok())
            .map(Self)
            .ok_or(EvidenceError::InvalidUri)
    }
}

impl Serialize for EvidenceUri {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for EvidenceUri {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let value = String::deserialize(deserializer)?;
        value.parse().map_err(serde::de::Error::custom)
    }
}

/// A SHA-256 digest, rendered as 64 lowercase hex characters.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Sha256Digest([u8; 32]);

impl Sha256Digest {
    /// Wraps raw digest bytes.
    #[must_use]
    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// The raw digest bytes.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl fmt::Debug for Sha256Digest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Sha256Digest({self})")
    }
}

impl fmt::Display for Sha256Digest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.iter().try_for_each(|byte| write!(f, "{byte:02x}"))
    }
}

impl FromStr for Sha256Digest {
    type Err = EvidenceError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        // The grammar is lowercase only.
        if value.bytes().any(|byte| byte.is_ascii_uppercase()) {
            return Err(EvidenceError::InvalidSha256);
        }
        crate::crypto::decode_hex_32(value)
            .map(Self)
            .ok_or(EvidenceError::InvalidSha256)
    }
}

impl Serialize for Sha256Digest {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for Sha256Digest {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let value = String::deserialize(deserializer)?;
        value.parse().map_err(serde::de::Error::custom)
    }
}

/// An evidence reference failed validation. Values are never included.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum EvidenceError {
    /// The role is in no kind's vocabulary.
    #[error("evidence role is not in the vocabulary")]
    UnknownRole,
    /// The role exists but not for this kind.
    #[error("evidence role is not allowed for this evidence kind")]
    RoleNotAllowedForKind,
    /// The URI is not `evidence://evd_<32 lowercase hex>`.
    #[error("evidence uri must be evidence://evd_ followed by 32 lowercase hex characters")]
    InvalidUri,
    /// The content type is empty, longer than 128 characters or contains control characters.
    #[error("content type must be 1 to 128 characters without control characters")]
    InvalidContentType,
    /// The digest is not 64 lowercase hex characters.
    #[error("sha256 must be 64 lowercase hex characters")]
    InvalidSha256,
}

/// A reference to one evidence blob bound to a check.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "EvidenceRefRepr")]
pub struct EvidenceRef {
    kind: EvidenceKind,
    role: EvidenceRole,
    uri: EvidenceUri,
    content_type: String,
    sha256: Sha256Digest,
    size_bytes: u64,
}

impl EvidenceRef {
    /// Maximum content type length in characters.
    pub const MAX_CONTENT_TYPE_LEN: usize = 128;

    /// Builds a reference, checking the role against the kind's vocabulary.
    pub fn new(
        kind: EvidenceKind,
        role: &str,
        uri: EvidenceUri,
        content_type: &str,
        sha256: Sha256Digest,
        size_bytes: u64,
    ) -> Result<Self, EvidenceError> {
        let role = EvidenceRole::parse(role)?;
        if !kind.allows(role) {
            return Err(EvidenceError::RoleNotAllowedForKind);
        }
        if content_type.is_empty()
            || content_type.chars().count() > Self::MAX_CONTENT_TYPE_LEN
            || content_type.chars().any(char::is_control)
        {
            return Err(EvidenceError::InvalidContentType);
        }
        Ok(Self {
            kind,
            role,
            uri,
            content_type: content_type.to_owned(),
            sha256,
            size_bytes,
        })
    }

    /// The payload format.
    #[must_use]
    pub const fn kind(&self) -> EvidenceKind {
        self.kind
    }

    /// The purpose.
    #[must_use]
    pub const fn role(&self) -> EvidenceRole {
        self.role
    }

    /// The blob reference.
    #[must_use]
    pub const fn uri(&self) -> EvidenceUri {
        self.uri
    }

    /// The media type, as received.
    #[must_use]
    pub fn content_type(&self) -> &str {
        &self.content_type
    }

    /// Digest of the bytes as received.
    #[must_use]
    pub const fn sha256(&self) -> Sha256Digest {
        self.sha256
    }

    /// Size of the bytes as received.
    #[must_use]
    pub const fn size_bytes(&self) -> u64 {
        self.size_bytes
    }
}

#[derive(Deserialize)]
struct EvidenceRefRepr {
    kind: EvidenceKind,
    role: String,
    uri: EvidenceUri,
    content_type: String,
    sha256: Sha256Digest,
    size_bytes: u64,
}

impl TryFrom<EvidenceRefRepr> for EvidenceRef {
    type Error = EvidenceError;

    fn try_from(repr: EvidenceRefRepr) -> Result<Self, Self::Error> {
        Self::new(
            repr.kind,
            &repr.role,
            repr.uri,
            &repr.content_type,
            repr.sha256,
            repr.size_bytes,
        )
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    const URI: &str = "evidence://evd_019b1a2c3d4e7f8a9b0c1d2e3f4a5b6d";
    const SHA: &str = "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08";

    fn role_grammar_ok(role: &str) -> bool {
        role.len() <= 64
            && role.split('.').all(|segment| {
                let mut bytes = segment.bytes();
                bytes.next().is_some_and(|b| b.is_ascii_lowercase())
                    && bytes.all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
            })
    }

    #[test]
    fn vocabulary_follows_the_role_grammar() {
        for kind in EvidenceKind::ALL {
            assert!(!kind.roles().is_empty(), "{kind}");
            for role in kind.roles() {
                assert!(role_grammar_ok(role), "{kind}: {role}");
                assert!(kind.allows(EvidenceRole::parse(role).unwrap()));
            }
        }
    }

    #[test]
    fn documented_example_roles_exist() {
        for role in [
            "selfie",
            "selfie.frame",
            "document.front",
            "document.back",
            "voice.sample",
            "media.subject",
            "device.telemetry",
        ] {
            assert_eq!(EvidenceRole::parse(role).unwrap().as_str(), role);
        }
        assert_eq!(
            EvidenceRole::parse("selfie.video"),
            Err(EvidenceError::UnknownRole)
        );
        assert_eq!(
            EvidenceRole::parse("Selfie"),
            Err(EvidenceError::UnknownRole)
        );
    }

    #[test]
    fn roles_are_checked_per_kind() {
        let voice = EvidenceRole::parse("voice.sample").unwrap();
        assert!(EvidenceKind::Audio.allows(voice));
        assert!(!EvidenceKind::Image.allows(voice));
        let uri: EvidenceUri = URI.parse().unwrap();
        let sha: Sha256Digest = SHA.parse().unwrap();
        assert_eq!(
            EvidenceRef::new(
                EvidenceKind::Image,
                "voice.sample",
                uri,
                "image/jpeg",
                sha,
                1
            ),
            Err(EvidenceError::RoleNotAllowedForKind)
        );
        assert_eq!(
            EvidenceRef::new(EvidenceKind::Image, "nope", uri, "image/jpeg", sha, 1),
            Err(EvidenceError::UnknownRole)
        );
    }

    #[test]
    fn uri_grammar_is_strict() {
        let uri: EvidenceUri = URI.parse().unwrap();
        assert_eq!(uri.to_string(), URI);
        assert_eq!(EvidenceUri::new(uri.id()), uri);
        for invalid in [
            "evidence://evd_019b1a2c3d4e7f8a9b0c1d2e3f4a5b6d/frame1",
            "evidence://evd_019B1A2C3D4E7F8A9B0C1D2E3F4A5B6D",
            "evidence://ses_019b1a2c3d4e7f8a9b0c1d2e3f4a5b6d",
            "evidence://evd_019b1a2c3d4e7f8a9b0c1d2e3f4a5b6",
            "evidence:/evd_019b1a2c3d4e7f8a9b0c1d2e3f4a5b6d",
            "https://evd_019b1a2c3d4e7f8a9b0c1d2e3f4a5b6d",
            "evidence://evd_019b1a2c3d4e7f8a9b0c1d2e3f4a5b6d?x=1",
            "evd_019b1a2c3d4e7f8a9b0c1d2e3f4a5b6d",
            "",
        ] {
            assert_eq!(
                invalid.parse::<EvidenceUri>(),
                Err(EvidenceError::InvalidUri),
                "{invalid}"
            );
        }
    }

    #[test]
    fn sha256_is_64_lowercase_hex() {
        let digest: Sha256Digest = SHA.parse().unwrap();
        assert_eq!(digest.to_string(), SHA);
        assert_eq!(Sha256Digest::from_bytes(*digest.as_bytes()), digest);
        assert!(format!("{digest:?}").contains(SHA));
        for invalid in [
            &SHA[..63],
            &SHA.to_ascii_uppercase(),
            &format!("{SHA}0"),
            "zz",
        ] {
            assert_eq!(
                invalid.parse::<Sha256Digest>(),
                Err(EvidenceError::InvalidSha256)
            );
        }
    }

    #[test]
    fn content_type_is_bounded() {
        let uri: EvidenceUri = URI.parse().unwrap();
        let sha: Sha256Digest = SHA.parse().unwrap();
        let make = |content_type: &str| {
            EvidenceRef::new(EvidenceKind::Image, "selfie", uri, content_type, sha, 10)
        };
        assert!(make("image/jpeg").is_ok());
        assert!(make(&"a".repeat(128)).is_ok());
        for invalid in ["", "image/jpeg\r\nx: y", &"a".repeat(129)] {
            assert_eq!(make(invalid), Err(EvidenceError::InvalidContentType));
        }
    }

    #[test]
    fn golden_fixture_input_round_trips() {
        // contracts/inference/v1/examples/analyze-request.json, inputs[0].
        let value = json!({
            "kind": "image",
            "role": "selfie.frame",
            "uri": URI,
            "content_type": "image/jpeg",
            "sha256": SHA,
            "size_bytes": 182_044
        });
        let evidence: EvidenceRef = serde_json::from_value(value.clone()).unwrap();
        assert_eq!(evidence.kind(), EvidenceKind::Image);
        assert_eq!(evidence.role().as_str(), "selfie.frame");
        assert_eq!(evidence.uri().to_string(), URI);
        assert_eq!(evidence.content_type(), "image/jpeg");
        assert_eq!(evidence.sha256().to_string(), SHA);
        assert_eq!(evidence.size_bytes(), 182_044);
        assert_eq!(serde_json::to_value(&evidence).unwrap(), value);

        let mut wrong_kind = value;
        wrong_kind["kind"] = json!("audio");
        assert!(serde_json::from_value::<EvidenceRef>(wrong_kind).is_err());
    }
}
