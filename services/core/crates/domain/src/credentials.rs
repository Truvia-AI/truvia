//! API keys, client tokens and their hashing (docs/architecture.md §5.4).
//!
//! | | API key | Client token |
//! |---|---|---|
//! | Format | `tvsk_{live\|test}_{43 base62}` | `tvcs_{43 base62}` |
//! | Stored as | `HMAC-SHA256(k_api, key)` + display prefix | `HMAC-SHA256(k_client, token)` |
//!
//! Secrets are 43 characters drawn uniformly from the 62 base62 symbols (≈ 256 bits) using
//! the operating system's random number generator. The hashing keys are derived from the root
//! secret `TRUVIA_SECRET_PEPPER` with a purpose label,
//! `k_purpose = HMAC-SHA256(pepper, "truvia/v1/" ‖ purpose)`, so one derived key cannot forge
//! the other credential type.
//!
//! Secret-holding types redact their `Debug` output, implement neither `Display` nor serde,
//! and reveal their value only through an explicit `expose_secret()`.

use std::fmt;

use base64::Engine as _;
use rand::TryRng as _;

use crate::crypto::hmac_sha256;
use crate::tenancy::Environment;

/// Prefix of every API key, followed by `live_` or `test_`.
pub const API_KEY_PREFIX: &str = "tvsk_";
/// Prefix of every client token.
pub const CLIENT_TOKEN_PREFIX: &str = "tvcs_";
/// Length of the random part of a credential, in base62 characters.
pub const SECRET_LEN: usize = 43;
/// Secret characters kept in an API key's display prefix.
pub const DISPLAY_SECRET_CHARS: usize = 4;

const BASE62: &[u8; 62] = b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";
/// The largest multiple of 62 that fits in a byte; bytes at or above it are rejected so every
/// symbol is equally likely.
const UNBIASED_LIMIT: u8 = 248;

/// The operating system's random number generator failed.
#[derive(Debug, thiserror::Error)]
#[error("the operating system's random number generator failed")]
pub struct RandomnessError(#[source] rand::rngs::SysError);

/// A presented credential does not have the documented format. Deliberately carries no detail:
/// every authentication failure looks the same.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("malformed credential")]
pub struct MalformedCredential;

/// Draws a uniformly random base62 secret from the OS random number generator.
fn random_secret() -> Result<String, RandomnessError> {
    let mut secret = String::with_capacity(SECRET_LEN);
    let mut buffer = [0u8; 64];
    while secret.len() < SECRET_LEN {
        rand::rngs::SysRng
            .try_fill_bytes(&mut buffer)
            .map_err(RandomnessError)?;
        for byte in buffer {
            if secret.len() == SECRET_LEN {
                break;
            }
            if byte < UNBIASED_LIMIT {
                secret.push(char::from(BASE62[usize::from(byte % 62)]));
            }
        }
    }
    Ok(secret)
}

fn is_secret(value: &str) -> bool {
    value.len() == SECRET_LEN && value.bytes().all(|b| b.is_ascii_alphanumeric())
}

/// A secret server credential scoped to one project: `tvsk_{live|test}_{43 base62}`.
#[derive(Clone)]
pub struct ApiKey {
    environment: Environment,
    value: String,
}

impl ApiKey {
    /// Generates a new key for a project in `environment`.
    pub fn generate(environment: Environment) -> Result<Self, RandomnessError> {
        let secret = random_secret()?;
        Ok(Self {
            environment,
            value: format!("{API_KEY_PREFIX}{environment}_{secret}"),
        })
    }

    /// Checks a presented key's format (`^tvsk_(live|test)_[0-9A-Za-z]{43}$`) before any
    /// lookup.
    pub fn parse(value: &str) -> Result<Self, MalformedCredential> {
        let rest = value
            .strip_prefix(API_KEY_PREFIX)
            .ok_or(MalformedCredential)?;
        let (environment, secret) = if let Some(secret) = rest.strip_prefix("live_") {
            (Environment::Live, secret)
        } else if let Some(secret) = rest.strip_prefix("test_") {
            (Environment::Test, secret)
        } else {
            return Err(MalformedCredential);
        };
        if !is_secret(secret) {
            return Err(MalformedCredential);
        }
        Ok(Self {
            environment,
            value: value.to_owned(),
        })
    }

    /// The environment named by the key's prefix. Authentication fails unless it matches the
    /// project's environment.
    #[must_use]
    pub const fn environment(&self) -> Environment {
        self.environment
    }

    /// The full plaintext key. Shown exactly once, at creation; never log it.
    #[must_use]
    pub fn expose_secret(&self) -> &str {
        &self.value
    }

    /// The non-secret display prefix stored next to the hash, e.g. `tvsk_test_Ab3d`.
    #[must_use]
    pub fn display_prefix(&self) -> &str {
        let len = API_KEY_PREFIX.len() + "test_".len() + DISPLAY_SECRET_CHARS;
        self.value.get(..len).unwrap_or_default()
    }
}

impl fmt::Debug for ApiKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ApiKey")
            .field("environment", &self.environment)
            .field("value", &"[REDACTED]")
            .finish()
    }
}

/// A bearer credential scoped to one session, used by the hosted page: `tvcs_{43 base62}`.
#[derive(Clone)]
pub struct ClientToken(String);

impl ClientToken {
    /// Generates a new token.
    pub fn generate() -> Result<Self, RandomnessError> {
        Ok(Self(format!("{CLIENT_TOKEN_PREFIX}{}", random_secret()?)))
    }

    /// Checks a presented token's format (`^tvcs_[0-9A-Za-z]{43}$`) before any lookup.
    pub fn parse(value: &str) -> Result<Self, MalformedCredential> {
        match value.strip_prefix(CLIENT_TOKEN_PREFIX) {
            Some(secret) if is_secret(secret) => Ok(Self(value.to_owned())),
            _ => Err(MalformedCredential),
        }
    }

    /// The full plaintext token. Returned only in the session-creation response; never log it.
    #[must_use]
    pub fn expose_secret(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for ClientToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ClientToken([REDACTED])")
    }
}

/// The pepper is unusable.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum PepperError {
    /// Not valid standard base64.
    #[error("TRUVIA_SECRET_PEPPER must be valid base64")]
    InvalidBase64,
    /// Fewer than [`Pepper::MIN_LEN`] bytes.
    #[error("TRUVIA_SECRET_PEPPER must decode to at least 32 bytes")]
    TooShort,
}

/// The root secret (`TRUVIA_SECRET_PEPPER`) from which credential hashing keys are derived.
/// Rotating it invalidates every credential.
#[derive(Clone)]
pub struct Pepper(Box<[u8]>);

impl Pepper {
    /// Minimum length in bytes.
    pub const MIN_LEN: usize = 32;

    /// Decodes a standard-alphabet base64 pepper (padding optional). Surrounding whitespace,
    /// such as the trailing newline of a `*_FILE` secret, is ignored.
    pub fn from_base64(encoded: &str) -> Result<Self, PepperError> {
        let bytes = base64::engine::general_purpose::STANDARD_PAD_INDIFFERENT
            .decode(encoded.trim())
            .map_err(|_| PepperError::InvalidBase64)?;
        Self::from_bytes(bytes)
    }

    /// Wraps raw pepper bytes.
    pub fn from_bytes(bytes: Vec<u8>) -> Result<Self, PepperError> {
        if bytes.len() < Self::MIN_LEN {
            return Err(PepperError::TooShort);
        }
        Ok(Self(bytes.into_boxed_slice()))
    }

    /// `HMAC-SHA256(pepper, "truvia/v1/" ‖ purpose)`.
    #[must_use]
    pub fn derive_key(&self, purpose: KeyPurpose) -> DerivedKey {
        DerivedKey(hmac_sha256(
            &self.0,
            &[b"truvia/v1/", purpose.label().as_bytes()],
        ))
    }
}

impl fmt::Debug for Pepper {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Pepper([REDACTED])")
    }
}

/// What a derived key is used for. Each purpose has its own key (domain separation).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum KeyPurpose {
    /// Hashing API keys (`k_api`).
    ApiKey,
    /// Hashing client tokens (`k_client`).
    ClientToken,
}

impl KeyPurpose {
    /// The purpose label appended to `truvia/v1/`.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::ApiKey => "api_key",
            Self::ClientToken => "client_token",
        }
    }
}

/// A key derived from the pepper for one [`KeyPurpose`].
#[derive(Clone)]
pub struct DerivedKey([u8; 32]);

impl DerivedKey {
    /// `HMAC-SHA256(key, message)`.
    #[must_use]
    pub fn mac(&self, message: &[u8]) -> [u8; 32] {
        hmac_sha256(&self.0, &[message])
    }
}

impl fmt::Debug for DerivedKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("DerivedKey([REDACTED])")
    }
}

/// Computes the stored lookup hashes of credentials. Build it once at startup.
#[derive(Clone, Debug)]
pub struct CredentialHasher {
    api_key: DerivedKey,
    client_token: DerivedKey,
}

impl CredentialHasher {
    /// Derives `k_api` and `k_client` from the pepper.
    #[must_use]
    pub fn new(pepper: &Pepper) -> Self {
        Self {
            api_key: pepper.derive_key(KeyPurpose::ApiKey),
            client_token: pepper.derive_key(KeyPurpose::ClientToken),
        }
    }

    /// `HMAC-SHA256(k_api, key)`: the `api_keys.key_hash` lookup value.
    #[must_use]
    pub fn hash_api_key(&self, key: &ApiKey) -> [u8; 32] {
        self.api_key.mac(key.expose_secret().as_bytes())
    }

    /// `HMAC-SHA256(k_client, token)`: the `verification_sessions.client_token_hash` value.
    #[must_use]
    pub fn hash_client_token(&self, token: &ClientToken) -> [u8; 32] {
        self.client_token.mac(token.expose_secret().as_bytes())
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;

    use super::*;
    use crate::crypto::to_hex;

    const PEPPER_B64: &str = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=";
    const KEY: &str = "tvsk_test_0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefg";
    const TOKEN: &str = "tvcs_0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefg";

    fn hasher() -> CredentialHasher {
        CredentialHasher::new(&Pepper::from_base64(PEPPER_B64).unwrap())
    }

    #[test]
    fn generated_api_keys_round_trip() {
        for environment in Environment::ALL {
            let key = ApiKey::generate(*environment).unwrap();
            let text = key.expose_secret();
            assert_eq!(text.len(), "tvsk_live_".len() + SECRET_LEN);
            assert!(text.starts_with(&format!("tvsk_{environment}_")));
            let parsed = ApiKey::parse(text).unwrap();
            assert_eq!(parsed.environment(), *environment);
            assert_eq!(parsed.expose_secret(), text);
            assert_eq!(hasher().hash_api_key(&parsed), hasher().hash_api_key(&key));
        }
    }

    #[test]
    fn generated_client_tokens_round_trip() {
        let token = ClientToken::generate().unwrap();
        let text = token.expose_secret();
        assert_eq!(text.len(), "tvcs_".len() + SECRET_LEN);
        assert_eq!(ClientToken::parse(text).unwrap().expose_secret(), text);
    }

    #[test]
    fn generated_secrets_are_distinct_and_base62() {
        let secrets: HashSet<String> = (0..200)
            .map(|_| ClientToken::generate().unwrap().expose_secret()[5..].to_owned())
            .collect();
        assert_eq!(secrets.len(), 200);
        let symbols: HashSet<char> = secrets.iter().flat_map(|s| s.chars()).collect();
        assert!(symbols.iter().all(char::is_ascii_alphanumeric));
        // 200 × 43 draws cover all 62 symbols with overwhelming probability.
        assert_eq!(symbols.len(), 62);
    }

    #[test]
    fn api_key_format_is_enforced() {
        assert!(ApiKey::parse(KEY).is_ok());
        assert_eq!(ApiKey::parse(KEY).unwrap().environment(), Environment::Test);
        let live = KEY.replace("tvsk_test_", "tvsk_live_");
        assert_eq!(
            ApiKey::parse(&live).unwrap().environment(),
            Environment::Live
        );
        let secret = &KEY[10..];
        for invalid in [
            String::new(),
            secret.to_owned(),
            format!("tvsk_prod_{secret}"),
            format!("tvsk_TEST_{secret}"),
            format!("tvsk_test{secret}"),
            format!("tvsk_test_{}", &secret[..42]),
            format!("tvsk_test_{secret}a"),
            format!("tvsk_test_{}-", &secret[..42]),
            format!("tvsk_test_{}é", &secret[..41]),
            format!("tvcs_{secret}"),
            format!(" {KEY}"),
            format!("{KEY}\n"),
            format!("Bearer {KEY}"),
        ] {
            assert_eq!(
                ApiKey::parse(&invalid).err(),
                Some(MalformedCredential),
                "{invalid:?}"
            );
        }
    }

    #[test]
    fn client_token_format_is_enforced() {
        assert!(ClientToken::parse(TOKEN).is_ok());
        let secret = &TOKEN[5..];
        for invalid in [
            String::new(),
            secret.to_owned(),
            format!("tvsk_test_{secret}"),
            format!("TVCS_{secret}"),
            format!("tvcs_{}", &secret[..42]),
            format!("tvcs_{secret}0"),
            format!("tvcs_{}_", &secret[..42]),
        ] {
            assert_eq!(
                ClientToken::parse(&invalid).err(),
                Some(MalformedCredential),
                "{invalid:?}"
            );
        }
    }

    #[test]
    fn display_prefix_keeps_four_secret_characters() {
        let key = ApiKey::parse(KEY).unwrap();
        assert_eq!(key.display_prefix(), "tvsk_test_0123");
        let generated = ApiKey::generate(Environment::Live).unwrap();
        assert_eq!(generated.display_prefix().len(), 14);
        assert!(
            generated
                .expose_secret()
                .starts_with(generated.display_prefix())
        );
    }

    #[test]
    fn hashes_match_independent_vectors() {
        // Computed independently with Python's hmac module: pepper = bytes 0..=31.
        let hasher = hasher();
        assert_eq!(
            to_hex(&hasher.hash_api_key(&ApiKey::parse(KEY).unwrap())),
            "6c74b52e33ed599b86e81183e4e6c1ff0ee30df36106edc34fecbf20571fe13e"
        );
        assert_eq!(
            to_hex(&hasher.hash_client_token(&ClientToken::parse(TOKEN).unwrap())),
            "af5e41e246c3d0ab71088569f810cbeeb4f8e012a5ea20b8a568a02b4e23f4df"
        );
    }

    #[test]
    fn purposes_and_peppers_separate_hashes() {
        let pepper = Pepper::from_base64(PEPPER_B64).unwrap();
        let message = KEY.as_bytes();
        let api = pepper.derive_key(KeyPurpose::ApiKey).mac(message);
        let client = pepper.derive_key(KeyPurpose::ClientToken).mac(message);
        assert_ne!(api, client);
        let other = Pepper::from_bytes(vec![7u8; 32]).unwrap();
        assert_ne!(other.derive_key(KeyPurpose::ApiKey).mac(message), api);
        assert_eq!(KeyPurpose::ApiKey.label(), "api_key");
        assert_eq!(KeyPurpose::ClientToken.label(), "client_token");
    }

    #[test]
    fn pepper_must_be_base64_of_at_least_32_bytes() {
        assert!(Pepper::from_base64(PEPPER_B64).is_ok());
        assert!(
            Pepper::from_base64(PEPPER_B64.trim_end_matches('=')).is_ok(),
            "padding optional"
        );
        assert_eq!(
            Pepper::from_base64("AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHg==").err(),
            Some(PepperError::TooShort)
        );
        assert_eq!(
            Pepper::from_base64("not base64!").err(),
            Some(PepperError::InvalidBase64)
        );
        assert!(
            Pepper::from_base64(&format!(" {PEPPER_B64}\n")).is_ok(),
            "surrounding whitespace ignored"
        );
        assert_eq!(
            Pepper::from_base64(&format!("{} {}", &PEPPER_B64[..20], &PEPPER_B64[20..])).err(),
            Some(PepperError::InvalidBase64),
            "interior whitespace rejected"
        );
        assert_eq!(
            Pepper::from_base64(&PEPPER_B64.replace('A', "-")).err(),
            Some(PepperError::InvalidBase64),
            "URL-safe alphabet rejected"
        );
        assert_eq!(
            Pepper::from_bytes(vec![0; 31]).err(),
            Some(PepperError::TooShort)
        );
    }

    #[test]
    fn secrets_are_redacted_in_debug_output() {
        let key = ApiKey::parse(KEY).unwrap();
        let token = ClientToken::parse(TOKEN).unwrap();
        let pepper = Pepper::from_base64(PEPPER_B64).unwrap();
        let rendered = format!(
            "{key:?} {token:?} {pepper:?} {:?} {:?}",
            pepper.derive_key(KeyPurpose::ApiKey),
            CredentialHasher::new(&pepper)
        );
        assert!(!rendered.contains(&KEY[10..]), "{rendered}");
        assert!(!rendered.contains(&TOKEN[5..]), "{rendered}");
        assert!(rendered.contains("REDACTED"));
        assert!(
            rendered.contains("Test"),
            "the environment is not secret: {rendered}"
        );
    }
}
