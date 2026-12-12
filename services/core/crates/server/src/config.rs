//! Configuration from the environment (docs/architecture.md §13 and the §4.1 table).
//!
//! Every loader is a pure function over an [`Env`]: a variable lookup closure plus a file
//! reader for `*_FILE` secrets. The binary passes [`Env::process`]; tests pass maps, so they
//! never touch the process environment (`std::env::set_var` is `unsafe` in edition 2024).
//!
//! Each subcommand loads **only** the variables it needs:
//!
//! | Loader | Variables |
//! |---|---|
//! | [`load_serve`] | everything in §13 |
//! | [`load_migrate`] | `TRUVIA_DATABASE_MIGRATION_URL` (never falls back) |
//! | [`load_healthcheck`] | `TRUVIA_HTTP_ADDR` |
//! | [`load_bootstrap`] | `TRUVIA_DATABASE_URL`, `TRUVIA_SECRET_PEPPER` |
//! | [`load_purge`] | `TRUVIA_DATABASE_URL` |
//! | [`load_telemetry`] | `TRUVIA_LOG_FORMAT`, `TRUVIA_LOG` (every subcommand but `healthcheck`) |
//!
//! Rules shared by every variable:
//!
//! * An empty value counts as unset.
//! * Secrets also accept `X_FILE`, a path whose contents are the value. Setting both `X`
//!   and `X_FILE` is an error. Exactly one trailing `\n` or `\r\n` is stripped, as in the
//!   inference service. Secrets are held in `secrecy` types.
//! * Errors name the variable and the rule, never the value: they end up in container logs.
//! * Every error is collected, so one run reports every problem.

use std::ffi::OsString;
use std::fmt;
use std::io;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::Path;
use std::str::FromStr;
use std::time::Duration;

use secrecy::{ExposeSecret, SecretString};
use sqlx::postgres::PgConnectOptions;
use tracing::level_filters::LevelFilter;
use tracing_subscriber::EnvFilter;
use truvia_core::MAX_PROCESSING_TIMEOUT;
use truvia_domain::credentials::{Pepper, PepperError};
use truvia_engine_inference::{MIN_TOKEN_BYTES, PROVIDER, contract::is_valid_detector_name};
use truvia_engines::{BindingsError, ENGINES_VAR, EngineBindings, parse_bindings};
use url::{Host, Url};

/// `TRUVIA_ENV`.
pub const ENV: &str = "TRUVIA_ENV";
/// `TRUVIA_HTTP_ADDR`.
pub const HTTP_ADDR: &str = "TRUVIA_HTTP_ADDR";
/// `TRUVIA_DATABASE_MAX_CONNECTIONS`.
pub const DATABASE_MAX_CONNECTIONS: &str = "TRUVIA_DATABASE_MAX_CONNECTIONS";
/// `TRUVIA_INFERENCE_URL`.
pub const INFERENCE_URL: &str = "TRUVIA_INFERENCE_URL";
/// `TRUVIA_VERIFY_BASE_URL`.
pub const VERIFY_BASE_URL: &str = "TRUVIA_VERIFY_BASE_URL";
/// `TRUVIA_ENGINES`.
pub const ENGINES: &str = ENGINES_VAR;
/// `TRUVIA_ENGINE_TIMEOUT_MS`.
pub const ENGINE_TIMEOUT_MS: &str = "TRUVIA_ENGINE_TIMEOUT_MS";
/// `TRUVIA_PROCESSING_TIMEOUT_MS`.
pub const PROCESSING_TIMEOUT_MS: &str = "TRUVIA_PROCESSING_TIMEOUT_MS";
/// `TRUVIA_HTTP_REQUEST_TIMEOUT_MS`.
pub const HTTP_REQUEST_TIMEOUT_MS: &str = "TRUVIA_HTTP_REQUEST_TIMEOUT_MS";
/// `TRUVIA_RATE_LIMIT_PER_MINUTE`.
pub const RATE_LIMIT_PER_MINUTE: &str = "TRUVIA_RATE_LIMIT_PER_MINUTE";
/// `TRUVIA_CLIENT_RATE_LIMIT_PER_MINUTE`.
pub const CLIENT_RATE_LIMIT_PER_MINUTE: &str = "TRUVIA_CLIENT_RATE_LIMIT_PER_MINUTE";
/// `TRUVIA_PURGE_INTERVAL_SECS`.
pub const PURGE_INTERVAL_SECS: &str = "TRUVIA_PURGE_INTERVAL_SECS";
/// `TRUVIA_LOG_FORMAT`.
pub const LOG_FORMAT: &str = "TRUVIA_LOG_FORMAT";
/// `TRUVIA_LOG`.
pub const LOG: &str = "TRUVIA_LOG";

/// `TRUVIA_DATABASE_URL` (runtime role `truvia_app`).
pub const DATABASE_URL: SecretVar =
    SecretVar::new("TRUVIA_DATABASE_URL", "TRUVIA_DATABASE_URL_FILE");
/// `TRUVIA_DATABASE_MIGRATION_URL` (owner role).
pub const DATABASE_MIGRATION_URL: SecretVar = SecretVar::new(
    "TRUVIA_DATABASE_MIGRATION_URL",
    "TRUVIA_DATABASE_MIGRATION_URL_FILE",
);
/// `TRUVIA_REDIS_URL`.
pub const REDIS_URL: SecretVar = SecretVar::new("TRUVIA_REDIS_URL", "TRUVIA_REDIS_URL_FILE");
/// `TRUVIA_SECRET_PEPPER`.
pub const SECRET_PEPPER: SecretVar =
    SecretVar::new("TRUVIA_SECRET_PEPPER", "TRUVIA_SECRET_PEPPER_FILE");
/// `TRUVIA_INFERENCE_TOKEN`.
pub const INFERENCE_TOKEN: SecretVar =
    SecretVar::new("TRUVIA_INFERENCE_TOKEN", "TRUVIA_INFERENCE_TOKEN_FILE");

/// Default `TRUVIA_LOG`: `info`, without PostgreSQL's informational notices (such as
/// "relation already exists, skipping" on a repeated `migrate`).
pub const DEFAULT_LOG: &str = "info,sqlx::postgres::notice=warn";
/// Default `TRUVIA_HTTP_ADDR`.
pub const DEFAULT_HTTP_ADDR: SocketAddr =
    SocketAddr::new(std::net::IpAddr::V4(Ipv4Addr::UNSPECIFIED), 8080);
/// Default `TRUVIA_DATABASE_MAX_CONNECTIONS`.
pub const DEFAULT_DATABASE_MAX_CONNECTIONS: u32 = 10;
/// Largest `TRUVIA_DATABASE_MAX_CONNECTIONS`.
pub const MAX_DATABASE_CONNECTIONS: u32 = 100;
/// Default `TRUVIA_INFERENCE_URL`.
pub const DEFAULT_INFERENCE_URL: &str = "http://localhost:8000";
/// Default `TRUVIA_ENGINE_TIMEOUT_MS`.
pub const DEFAULT_ENGINE_TIMEOUT_MS: u64 = 10_000;
/// Default `TRUVIA_PROCESSING_TIMEOUT_MS`.
pub const DEFAULT_PROCESSING_TIMEOUT_MS: u64 = 30_000;
/// Default `TRUVIA_HTTP_REQUEST_TIMEOUT_MS`.
pub const DEFAULT_HTTP_REQUEST_TIMEOUT_MS: u64 = 45_000;
/// Default `TRUVIA_RATE_LIMIT_PER_MINUTE`.
pub const DEFAULT_RATE_LIMIT_PER_MINUTE: u32 = 600;
/// Default `TRUVIA_CLIENT_RATE_LIMIT_PER_MINUTE`.
pub const DEFAULT_CLIENT_RATE_LIMIT_PER_MINUTE: u32 = 120;
/// Default `TRUVIA_PURGE_INTERVAL_SECS`.
pub const DEFAULT_PURGE_INTERVAL_SECS: u64 = 3600;
/// Largest `TRUVIA_PURGE_INTERVAL_SECS` (one year). Larger timer periods overflow the
/// runtime's clock arithmetic.
pub const MAX_PURGE_INTERVAL_SECS: u64 = 365 * 24 * 60 * 60;

/// A secret variable and its `_FILE` variant.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SecretVar {
    /// The variable holding the value, e.g. `TRUVIA_SECRET_PEPPER`.
    pub name: &'static str,
    /// The variable holding a path to a file with the value, e.g.
    /// `TRUVIA_SECRET_PEPPER_FILE`.
    pub file: &'static str,
}

impl SecretVar {
    const fn new(name: &'static str, file: &'static str) -> Self {
        Self { name, file }
    }
}

type Lookup = dyn Fn(&str) -> Option<OsString>;
type ReadFile = dyn Fn(&Path) -> io::Result<Vec<u8>>;

/// Where configuration comes from: a variable lookup and a file reader for `*_FILE`.
pub struct Env {
    lookup: Box<Lookup>,
    read_file: Box<ReadFile>,
}

impl fmt::Debug for Env {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Env").finish_non_exhaustive()
    }
}

impl Env {
    /// An environment over `lookup` (a variable's value, `None` when unset) and
    /// `read_file` (the contents of a `*_FILE` path).
    pub fn new(
        lookup: impl Fn(&str) -> Option<OsString> + 'static,
        read_file: impl Fn(&Path) -> io::Result<Vec<u8>> + 'static,
    ) -> Self {
        Self {
            lookup: Box::new(lookup),
            read_file: Box::new(read_file),
        }
    }

    /// The process environment and the real file system.
    #[must_use]
    pub fn process() -> Self {
        Self::new(|name| std::env::var_os(name), |path| std::fs::read(path))
    }

    /// The raw value; empty counts as unset.
    fn raw(&self, name: &str) -> Option<OsString> {
        (self.lookup)(name).filter(|value| !value.is_empty())
    }

    /// A non-secret variable as UTF-8 text.
    fn text(&self, var: &'static str) -> Result<Option<String>, ConfigError> {
        self.raw(var)
            .map(|value| {
                value
                    .into_string()
                    .map_err(|_| ConfigError::NotUnicode { var })
            })
            .transpose()
    }

    /// A secret from `X` or `X_FILE`, with the variable that supplied it.
    fn secret(&self, secret: SecretVar) -> Result<Option<Secret>, ConfigError> {
        match (self.raw(secret.name), self.raw(secret.file)) {
            (Some(_), Some(_)) => Err(ConfigError::BothSet {
                var: secret.name,
                file_var: secret.file,
            }),
            (Some(value), None) => {
                let value = value
                    .into_string()
                    .map_err(|_| ConfigError::NotUnicode { var: secret.name })?;
                Ok(Some(Secret {
                    value: SecretString::from(value),
                    source: secret.name,
                }))
            }
            (None, Some(path)) => {
                let value = self.read_secret_file(secret.file, Path::new(&path))?;
                Ok(Some(Secret {
                    value,
                    source: secret.file,
                }))
            }
            (None, None) => Ok(None),
        }
    }

    fn read_secret_file(
        &self,
        file_var: &'static str,
        path: &Path,
    ) -> Result<SecretString, ConfigError> {
        let mut bytes = (self.read_file)(path).map_err(|error| ConfigError::UnreadableFile {
            file_var,
            kind: error.kind(),
        })?;
        strip_one_newline(&mut bytes);
        let text =
            String::from_utf8(bytes).map_err(|_| ConfigError::NotUnicode { var: file_var })?;
        if text.is_empty() {
            return Err(ConfigError::EmptyFile { file_var });
        }
        Ok(SecretString::from(text))
    }
}

/// Strips exactly one trailing `\r\n` or `\n` (docs/architecture.md §9).
fn strip_one_newline(bytes: &mut Vec<u8>) {
    if bytes.ends_with(b"\r\n") {
        bytes.truncate(bytes.len() - 2);
    } else if bytes.ends_with(b"\n") {
        bytes.truncate(bytes.len() - 1);
    }
}

/// A loaded secret and the variable (`X` or `X_FILE`) it came from, for error messages.
struct Secret {
    value: SecretString,
    source: &'static str,
}

/// One configuration problem. Messages name variables and rules, never values.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ConfigError {
    /// A required variable is unset or empty.
    #[error("{var} is required")]
    Missing {
        /// The variable.
        var: &'static str,
    },
    /// A required secret is unset in both forms.
    #[error("{var} (or {file_var}) is required")]
    MissingSecret {
        /// The variable.
        var: &'static str,
        /// Its `_FILE` variant.
        file_var: &'static str,
    },
    /// A variable or secret file is not valid UTF-8.
    #[error("{var} must be valid UTF-8")]
    NotUnicode {
        /// The variable.
        var: &'static str,
    },
    /// Both `X` and `X_FILE` are set.
    #[error("{var} and {file_var} are mutually exclusive: set only one")]
    BothSet {
        /// The variable.
        var: &'static str,
        /// Its `_FILE` variant.
        file_var: &'static str,
    },
    /// A `_FILE` path cannot be read. The path is not repeated.
    #[error("{file_var} names a file that cannot be read ({kind})")]
    UnreadableFile {
        /// The `_FILE` variable.
        file_var: &'static str,
        /// Why reading failed.
        kind: io::ErrorKind,
    },
    /// A `_FILE` path names an empty file (after stripping one trailing newline).
    #[error("{file_var} names an empty file")]
    EmptyFile {
        /// The `_FILE` variable.
        file_var: &'static str,
    },
    /// A value breaks a rule.
    #[error("{var} {rule}")]
    Invalid {
        /// The variable.
        var: &'static str,
        /// The rule, phrased to follow the variable name.
        rule: &'static str,
    },
    /// `TRUVIA_ENGINES` does not parse. The message names the entry position.
    #[error("{0}")]
    Engines(BindingsError),
    /// A `TRUVIA_ENGINES` entry names a provider no crate implements.
    #[error(
        "{} entry {position} names an unknown provider (the only provider is `{}`)",
        ENGINES,
        PROVIDER
    )]
    UnknownProvider {
        /// 1-based entry position.
        position: usize,
    },
    /// A `TRUVIA_ENGINES` entry names an implementation that is not a valid inference
    /// detector name.
    #[error(
        "{} entry {position} names an invalid inference detector (expected ^[a-z0-9][a-z0-9._-]*$)",
        ENGINES
    )]
    InvalidDetector {
        /// 1-based entry position.
        position: usize,
    },
    /// A variable that is optional elsewhere is unset with `TRUVIA_ENV=production`.
    #[error("{var} is required when {} is production", ENV)]
    RequiredInProduction {
        /// The variable.
        var: &'static str,
    },
    /// The timeouts are not strictly increasing.
    #[error("{longer} must be greater than {shorter}")]
    TimeoutOrder {
        /// The timeout that must be shorter.
        shorter: &'static str,
        /// The timeout that must be longer.
        longer: &'static str,
    },
}

const fn invalid(var: &'static str, rule: &'static str) -> ConfigError {
    ConfigError::Invalid { var, rule }
}

/// Every problem found by a loader.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfigErrors(Vec<ConfigError>);

impl ConfigErrors {
    /// The individual problems.
    #[must_use]
    pub fn errors(&self) -> &[ConfigError] {
        &self.0
    }
}

impl fmt::Display for ConfigErrors {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("invalid configuration: ")?;
        for (index, error) in self.0.iter().enumerate() {
            if index > 0 {
                f.write_str("; ")?;
            }
            write!(f, "{error}")?;
        }
        Ok(())
    }
}

impl std::error::Error for ConfigErrors {}

/// Collects errors so that a loader reports every problem at once.
#[derive(Default)]
struct Collector(Vec<ConfigError>);

impl Collector {
    fn take<T>(&mut self, result: Result<T, ConfigError>) -> Option<T> {
        match result {
            Ok(value) => Some(value),
            Err(error) => {
                self.0.push(error);
                None
            }
        }
    }

    fn take_all<T>(&mut self, result: Result<T, Vec<ConfigError>>) -> Option<T> {
        match result {
            Ok(value) => Some(value),
            Err(errors) => {
                self.0.extend(errors);
                None
            }
        }
    }

    fn push(&mut self, error: ConfigError) {
        self.0.push(error);
    }

    fn into_result<T>(self, value: T) -> Result<T, ConfigErrors> {
        if self.0.is_empty() {
            Ok(value)
        } else {
            Err(ConfigErrors(self.0))
        }
    }

    fn into_errors(self) -> ConfigErrors {
        ConfigErrors(self.0)
    }
}

/// `TRUVIA_ENV`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RuntimeEnv {
    /// A developer machine or the local Compose stack.
    Development,
    /// Automated test environments.
    Test,
    /// Production: Redis is required, `TRUVIA_VERIFY_BASE_URL` must be `https`, and the
    /// server refuses a privileged database role.
    Production,
}

impl RuntimeEnv {
    /// The value used when `TRUVIA_ENV` is unset: the strictest one.
    pub const DEFAULT: Self = Self::Production;

    /// The wire name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Development => "development",
            Self::Test => "test",
            Self::Production => "production",
        }
    }

    /// Whether the production rules apply.
    #[must_use]
    pub const fn is_production(self) -> bool {
        matches!(self, Self::Production)
    }
}

impl fmt::Display for RuntimeEnv {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// `TRUVIA_LOG_FORMAT`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LogFormat {
    /// One JSON object per line (the default; for containers and log shippers).
    Json,
    /// Multi-line human-readable output, coloured only when stderr is a terminal.
    Pretty,
}

/// What `serve` validated against the documented ordering.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Timeouts {
    /// `TRUVIA_ENGINE_TIMEOUT_MS`: the orchestrator's per-engine deadline.
    pub engine: Duration,
    /// `TRUVIA_PROCESSING_TIMEOUT_MS`: a session's processing deadline. Greater than
    /// `engine`, at most one day.
    pub processing: Duration,
    /// `TRUVIA_HTTP_REQUEST_TIMEOUT_MS`: answered with `408` after this long. Greater than
    /// `processing`.
    pub http_request: Duration,
}

/// Logging settings (every subcommand except `healthcheck`).
#[derive(Debug)]
pub struct TelemetryConfig {
    /// `TRUVIA_LOG_FORMAT`, default `json`.
    pub format: LogFormat,
    /// `TRUVIA_LOG`, an `EnvFilter` directive list, default `info`.
    pub filter: EnvFilter,
}

/// `truvia serve`.
#[derive(Debug)]
pub struct ServeConfig {
    /// `TRUVIA_ENV`, default `production`.
    pub env: RuntimeEnv,
    /// `TRUVIA_HTTP_ADDR`, default `0.0.0.0:8080`.
    pub http_addr: SocketAddr,
    /// `TRUVIA_DATABASE_URL` (or `_FILE`), required.
    pub database_url: SecretString,
    /// `TRUVIA_DATABASE_MAX_CONNECTIONS`, default 10, 1..=100.
    pub database_max_connections: u32,
    /// `TRUVIA_REDIS_URL` (or `_FILE`): required in production; `None` disables rate
    /// limiting elsewhere (fail open).
    pub redis_url: Option<SecretString>,
    /// `TRUVIA_SECRET_PEPPER` (or `_FILE`): base64, at least 32 bytes decoded.
    pub pepper: Pepper,
    /// `TRUVIA_INFERENCE_URL`, default `http://localhost:8000`.
    pub inference_url: String,
    /// `TRUVIA_INFERENCE_TOKEN` (or `_FILE`): required, at least 32 bytes of visible ASCII.
    pub inference_token: SecretString,
    /// `TRUVIA_VERIFY_BASE_URL`: a bare origin, normalized without a trailing `/`.
    pub verify_base_url: String,
    /// `TRUVIA_ENGINES`: bindings whose provider is `inference`.
    pub engines: EngineBindings,
    /// The three ordered timeouts.
    pub timeouts: Timeouts,
    /// `TRUVIA_RATE_LIMIT_PER_MINUTE`, default 600, at least 1.
    pub api_key_rate_limit_per_minute: u32,
    /// `TRUVIA_CLIENT_RATE_LIMIT_PER_MINUTE`, default 120, at least 1.
    pub client_rate_limit_per_minute: u32,
    /// `TRUVIA_PURGE_INTERVAL_SECS`, default 3600; `None` when 0 (disabled).
    pub purge_interval: Option<Duration>,
}

/// `truvia migrate`.
#[derive(Debug)]
pub struct MigrateConfig {
    /// `TRUVIA_DATABASE_MIGRATION_URL` (or `_FILE`): the owner role. Required; there is no
    /// fallback to `TRUVIA_DATABASE_URL`.
    pub database_url: SecretString,
}

/// `truvia healthcheck`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HealthcheckConfig {
    /// `TRUVIA_HTTP_ADDR`, default `0.0.0.0:8080`; only its port is used.
    pub http_addr: SocketAddr,
}

/// `truvia admin bootstrap`.
#[derive(Debug)]
pub struct BootstrapConfig {
    /// `TRUVIA_DATABASE_URL` (or `_FILE`).
    pub database_url: SecretString,
    /// `TRUVIA_SECRET_PEPPER` (or `_FILE`).
    pub pepper: Pepper,
}

/// `truvia admin purge`.
#[derive(Debug)]
pub struct PurgeConfig {
    /// `TRUVIA_DATABASE_URL` (or `_FILE`).
    pub database_url: SecretString,
}

/// Loads `TRUVIA_LOG_FORMAT` and `TRUVIA_LOG`.
pub fn load_telemetry(env: &Env) -> Result<TelemetryConfig, ConfigErrors> {
    let mut errors = Collector::default();
    let format = errors.take(log_format(env));
    let filter = errors.take(log_filter(env));
    let (Some(format), Some(filter)) = (format, filter) else {
        return Err(errors.into_errors());
    };
    errors.into_result(TelemetryConfig { format, filter })
}

/// Loads everything `truvia serve` needs (all of §13).
pub fn load_serve(env: &Env) -> Result<ServeConfig, ConfigErrors> {
    let mut errors = Collector::default();
    let runtime = errors.take(runtime_env(env));
    let http_addr = errors.take(http_addr(env));
    let database_url = errors.take(database_url(env, DATABASE_URL));
    let database_max_connections = errors.take(integer(
        env,
        DATABASE_MAX_CONNECTIONS,
        DEFAULT_DATABASE_MAX_CONNECTIONS,
        1..=MAX_DATABASE_CONNECTIONS,
        "must be an integer from 1 to 100",
    ));
    let redis_url = errors.take(redis_url(env));
    let pepper = errors.take(pepper(env));
    let inference_url = errors.take(inference_url(env));
    let inference_token = errors.take(inference_token(env));
    let verify_base_url = errors.take(verify_base_url(
        env,
        runtime.is_some_and(RuntimeEnv::is_production),
    ));
    let engines = errors.take_all(engines(env));
    let engine_timeout = errors.take(millis(
        env,
        ENGINE_TIMEOUT_MS,
        DEFAULT_ENGINE_TIMEOUT_MS,
        u64::MAX,
        "must be a positive integer number of milliseconds",
    ));
    let processing_timeout = errors.take(millis(
        env,
        PROCESSING_TIMEOUT_MS,
        DEFAULT_PROCESSING_TIMEOUT_MS,
        duration_millis(MAX_PROCESSING_TIMEOUT),
        "must be a positive integer number of milliseconds, at most one day (86400000)",
    ));
    let http_request_timeout = errors.take(millis(
        env,
        HTTP_REQUEST_TIMEOUT_MS,
        DEFAULT_HTTP_REQUEST_TIMEOUT_MS,
        u64::MAX,
        "must be a positive integer number of milliseconds",
    ));
    let api_key_rate_limit_per_minute = errors.take(integer(
        env,
        RATE_LIMIT_PER_MINUTE,
        DEFAULT_RATE_LIMIT_PER_MINUTE,
        1..=u32::MAX,
        "must be a positive integer",
    ));
    let client_rate_limit_per_minute = errors.take(integer(
        env,
        CLIENT_RATE_LIMIT_PER_MINUTE,
        DEFAULT_CLIENT_RATE_LIMIT_PER_MINUTE,
        1..=u32::MAX,
        "must be a positive integer",
    ));
    let purge_interval_secs = errors.take(integer(
        env,
        PURGE_INTERVAL_SECS,
        DEFAULT_PURGE_INTERVAL_SECS,
        0..=MAX_PURGE_INTERVAL_SECS,
        "must be an integer number of seconds from 0 (disabled) to 31536000 (one year)",
    ));

    // Rules that combine variables run only once their inputs are valid.
    if let (Some(RuntimeEnv::Production), Some(None)) = (runtime, &redis_url) {
        errors.push(ConfigError::RequiredInProduction {
            var: REDIS_URL.name,
        });
    }
    let timeouts = match (engine_timeout, processing_timeout, http_request_timeout) {
        (Some(engine), Some(processing), Some(http_request)) => {
            if processing <= engine {
                errors.push(ConfigError::TimeoutOrder {
                    shorter: ENGINE_TIMEOUT_MS,
                    longer: PROCESSING_TIMEOUT_MS,
                });
            }
            if http_request <= processing {
                errors.push(ConfigError::TimeoutOrder {
                    shorter: PROCESSING_TIMEOUT_MS,
                    longer: HTTP_REQUEST_TIMEOUT_MS,
                });
            }
            Some(Timeouts {
                engine,
                processing,
                http_request,
            })
        }
        _ => None,
    };

    let (
        Some(env),
        Some(http_addr),
        Some(database_url),
        Some(database_max_connections),
        Some(redis_url),
        Some(pepper),
        Some(inference_url),
        Some(inference_token),
        Some(verify_base_url),
        Some(engines),
        Some(timeouts),
        Some(api_key_rate_limit_per_minute),
        Some(client_rate_limit_per_minute),
        Some(purge_interval_secs),
    ) = (
        runtime,
        http_addr,
        database_url,
        database_max_connections,
        redis_url,
        pepper,
        inference_url,
        inference_token,
        verify_base_url,
        engines,
        timeouts,
        api_key_rate_limit_per_minute,
        client_rate_limit_per_minute,
        purge_interval_secs,
    )
    else {
        return Err(errors.into_errors());
    };
    errors.into_result(ServeConfig {
        env,
        http_addr,
        database_url,
        database_max_connections,
        redis_url,
        pepper,
        inference_url,
        inference_token,
        verify_base_url,
        engines,
        timeouts,
        api_key_rate_limit_per_minute,
        client_rate_limit_per_minute,
        purge_interval: (purge_interval_secs > 0).then(|| Duration::from_secs(purge_interval_secs)),
    })
}

/// Loads `TRUVIA_DATABASE_MIGRATION_URL` only. It never falls back to
/// `TRUVIA_DATABASE_URL`: migrations must run as the owner role.
pub fn load_migrate(env: &Env) -> Result<MigrateConfig, ConfigErrors> {
    let mut errors = Collector::default();
    let Some(database_url) = errors.take(database_url(env, DATABASE_MIGRATION_URL)) else {
        return Err(errors.into_errors());
    };
    errors.into_result(MigrateConfig { database_url })
}

/// Loads `TRUVIA_HTTP_ADDR` only.
pub fn load_healthcheck(env: &Env) -> Result<HealthcheckConfig, ConfigErrors> {
    let mut errors = Collector::default();
    let Some(http_addr) = errors.take(http_addr(env)) else {
        return Err(errors.into_errors());
    };
    errors.into_result(HealthcheckConfig { http_addr })
}

/// Loads `TRUVIA_DATABASE_URL` and `TRUVIA_SECRET_PEPPER` only.
pub fn load_bootstrap(env: &Env) -> Result<BootstrapConfig, ConfigErrors> {
    let mut errors = Collector::default();
    let database_url = errors.take(database_url(env, DATABASE_URL));
    let pepper = errors.take(pepper(env));
    let (Some(database_url), Some(pepper)) = (database_url, pepper) else {
        return Err(errors.into_errors());
    };
    errors.into_result(BootstrapConfig {
        database_url,
        pepper,
    })
}

/// Loads `TRUVIA_DATABASE_URL` only.
pub fn load_purge(env: &Env) -> Result<PurgeConfig, ConfigErrors> {
    let mut errors = Collector::default();
    let Some(database_url) = errors.take(database_url(env, DATABASE_URL)) else {
        return Err(errors.into_errors());
    };
    errors.into_result(PurgeConfig { database_url })
}

fn runtime_env(env: &Env) -> Result<RuntimeEnv, ConfigError> {
    match env.text(ENV)?.as_deref() {
        None => Ok(RuntimeEnv::DEFAULT),
        Some("development") => Ok(RuntimeEnv::Development),
        Some("test") => Ok(RuntimeEnv::Test),
        Some("production") => Ok(RuntimeEnv::Production),
        Some(_) => Err(invalid(ENV, "must be one of development, test, production")),
    }
}

fn log_format(env: &Env) -> Result<LogFormat, ConfigError> {
    match env.text(LOG_FORMAT)?.as_deref() {
        None | Some("json") => Ok(LogFormat::Json),
        Some("pretty") => Ok(LogFormat::Pretty),
        Some(_) => Err(invalid(LOG_FORMAT, "must be json or pretty")),
    }
}

/// `TRUVIA_LOG`, parsed strictly: a typo fails startup instead of silently logging less.
/// Unset means [`DEFAULT_LOG`].
fn log_filter(env: &Env) -> Result<EnvFilter, ConfigError> {
    let directives = env.text(LOG)?;
    EnvFilter::builder()
        .with_default_directive(LevelFilter::INFO.into())
        .parse(directives.as_deref().unwrap_or(DEFAULT_LOG))
        .map_err(|_| {
            invalid(
                LOG,
                "must be a tracing filter such as info or info,truvia_api=debug",
            )
        })
}

fn http_addr(env: &Env) -> Result<SocketAddr, ConfigError> {
    const RULE: &str = "must be an IP address and a non-zero port, such as 0.0.0.0:8080";
    let Some(value) = env.text(HTTP_ADDR)? else {
        return Ok(DEFAULT_HTTP_ADDR);
    };
    let addr = SocketAddr::from_str(&value).map_err(|_| invalid(HTTP_ADDR, RULE))?;
    if addr.port() == 0 {
        return Err(invalid(HTTP_ADDR, RULE));
    }
    Ok(addr)
}

/// A non-negative integer within `range`, ASCII digits only.
fn integer<T>(
    env: &Env,
    var: &'static str,
    default: T,
    range: std::ops::RangeInclusive<T>,
    rule: &'static str,
) -> Result<T, ConfigError>
where
    T: FromStr + PartialOrd,
{
    let Some(value) = env.text(var)? else {
        return Ok(default);
    };
    if !value.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(invalid(var, rule));
    }
    let number = value.parse::<T>().map_err(|_| invalid(var, rule))?;
    if !range.contains(&number) {
        return Err(invalid(var, rule));
    }
    Ok(number)
}

fn millis(
    env: &Env,
    var: &'static str,
    default: u64,
    max: u64,
    rule: &'static str,
) -> Result<Duration, ConfigError> {
    integer(env, var, default, 1..=max, rule).map(Duration::from_millis)
}

fn duration_millis(duration: Duration) -> u64 {
    u64::try_from(duration.as_millis()).unwrap_or(u64::MAX)
}

/// A PostgreSQL connection URL, validated without echoing it.
fn database_url(env: &Env, secret: SecretVar) -> Result<SecretString, ConfigError> {
    let Secret { value, source } = env.secret(secret)?.ok_or(ConfigError::MissingSecret {
        var: secret.name,
        file_var: secret.file,
    })?;
    let rule = "must be a postgres:// or postgresql:// connection URL";
    let url = Url::parse(value.expose_secret()).map_err(|_| invalid(source, rule))?;
    if !matches!(url.scheme(), "postgres" | "postgresql") {
        return Err(invalid(source, rule));
    }
    PgConnectOptions::from_str(value.expose_secret()).map_err(|_| invalid(source, rule))?;
    Ok(value)
}

/// `TRUVIA_REDIS_URL`, optional here; production requires it (checked by the caller).
fn redis_url(env: &Env) -> Result<Option<SecretString>, ConfigError> {
    let Some(Secret { value, source }) = env.secret(REDIS_URL)? else {
        return Ok(None);
    };
    let rule = "must be a redis://, rediss://, redis+unix:// or unix:// URL";
    let url = Url::parse(value.expose_secret()).map_err(|_| invalid(source, rule))?;
    if !matches!(url.scheme(), "redis" | "rediss" | "redis+unix" | "unix") {
        return Err(invalid(source, rule));
    }
    Ok(Some(value))
}

fn pepper(env: &Env) -> Result<Pepper, ConfigError> {
    let Secret { value, source } =
        env.secret(SECRET_PEPPER)?
            .ok_or(ConfigError::MissingSecret {
                var: SECRET_PEPPER.name,
                file_var: SECRET_PEPPER.file,
            })?;
    Pepper::from_base64(value.expose_secret()).map_err(|error| match error {
        PepperError::InvalidBase64 => invalid(source, "must be valid base64"),
        PepperError::TooShort => invalid(source, "must decode to at least 32 bytes"),
    })
}

fn inference_url(env: &Env) -> Result<String, ConfigError> {
    let Some(value) = env.text(INFERENCE_URL)? else {
        return Ok(DEFAULT_INFERENCE_URL.to_owned());
    };
    let rule =
        "must be an absolute http(s) URL with a host and without credentials, query or fragment";
    let url = Url::parse(&value).map_err(|_| invalid(INFERENCE_URL, rule))?;
    let acceptable = matches!(url.scheme(), "http" | "https")
        && url.host().is_some()
        && url.username().is_empty()
        && url.password().is_none()
        && url.query().is_none()
        && url.fragment().is_none();
    if !acceptable {
        return Err(invalid(INFERENCE_URL, rule));
    }
    Ok(value)
}

fn inference_token(env: &Env) -> Result<SecretString, ConfigError> {
    let Secret { value, source } =
        env.secret(INFERENCE_TOKEN)?
            .ok_or(ConfigError::MissingSecret {
                var: INFERENCE_TOKEN.name,
                file_var: INFERENCE_TOKEN.file,
            })?;
    let token = value.expose_secret();
    if token.len() < MIN_TOKEN_BYTES {
        return Err(invalid(source, "must be at least 32 bytes"));
    }
    if !token.bytes().all(|byte| byte.is_ascii_graphic()) {
        return Err(invalid(source, "may contain only visible ASCII characters"));
    }
    Ok(value)
}

/// A bare origin: `https://host[:port]`, or `http://` on an exact loopback host outside
/// production. Returned without the trailing `/`.
fn verify_base_url(env: &Env, production: bool) -> Result<String, ConfigError> {
    let value = env.text(VERIFY_BASE_URL)?.ok_or(ConfigError::Missing {
        var: VERIFY_BASE_URL,
    })?;
    let origin_rule = "must be a bare origin such as https://verify.example.com (no credentials, path, query or fragment)";
    let url = Url::parse(&value).map_err(|_| invalid(VERIFY_BASE_URL, origin_rule))?;
    let bare = url.host().is_some()
        && url.username().is_empty()
        && url.password().is_none()
        && url.path() == "/"
        && url.query().is_none()
        && url.fragment().is_none();
    if !bare {
        return Err(invalid(VERIFY_BASE_URL, origin_rule));
    }
    match url.scheme() {
        "https" => {}
        "http" if production => {
            return Err(invalid(
                VERIFY_BASE_URL,
                "must use https when TRUVIA_ENV is production",
            ));
        }
        "http" if is_loopback_host(&url) => {}
        "http" => {
            return Err(invalid(
                VERIFY_BASE_URL,
                "must use https; http is allowed only for localhost, 127.0.0.1 or [::1] outside production",
            ));
        }
        _ => return Err(invalid(VERIFY_BASE_URL, origin_rule)),
    }
    Ok(url.as_str().trim_end_matches('/').to_owned())
}

/// The parsed host is exactly `localhost`, `127.0.0.1` or `[::1]` (as for return URLs).
fn is_loopback_host(url: &Url) -> bool {
    match url.host() {
        Some(Host::Domain(domain)) => domain == "localhost",
        Some(Host::Ipv4(ip)) => ip == Ipv4Addr::LOCALHOST,
        Some(Host::Ipv6(ip)) => ip == Ipv6Addr::LOCALHOST,
        None => false,
    }
}

/// `TRUVIA_ENGINES`: the engines parser, then the providers this binary implements.
fn engines(env: &Env) -> Result<EngineBindings, Vec<ConfigError>> {
    let spec = env.text(ENGINES).map_err(|error| vec![error])?;
    let bindings = parse_bindings(spec.as_deref().unwrap_or(""))
        .map_err(|error| vec![ConfigError::Engines(error)])?;
    let mut errors = Vec::new();
    for binding in &bindings {
        if binding.provider() != PROVIDER {
            errors.push(ConfigError::UnknownProvider {
                position: binding.position(),
            });
        } else if !is_valid_detector_name(binding.implementation()) {
            errors.push(ConfigError::InvalidDetector {
                position: binding.position(),
            });
        }
    }
    if errors.is_empty() {
        Ok(bindings)
    } else {
        Err(errors)
    }
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;
    use std::collections::{BTreeSet, HashMap};
    use std::path::PathBuf;
    use std::rc::Rc;

    use truvia_domain::engine::EngineKind;
    use truvia_domain::tenancy::Environment;

    use super::*;

    /// 32 bytes, base64.
    const PEPPER: &str = "MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY=";
    const TOKEN: &str = "inference-token-0123456789abcdef-SECRET";
    const DB: &str = "postgres://truvia_app:db-SECRET@localhost:5432/truvia";

    /// A fake environment that records every variable it is asked for.
    #[derive(Default, Clone)]
    struct Fake {
        vars: HashMap<String, OsString>,
        files: HashMap<PathBuf, Vec<u8>>,
        seen: Rc<RefCell<BTreeSet<String>>>,
    }

    impl Fake {
        fn new(vars: &[(&str, &str)]) -> Self {
            let mut fake = Self::default();
            for (name, value) in vars {
                fake.vars.insert((*name).to_owned(), OsString::from(*value));
            }
            fake
        }

        /// The minimum for `serve` outside production.
        fn serve() -> Self {
            Self::new(&[
                (ENV, "development"),
                (DATABASE_URL.name, DB),
                (SECRET_PEPPER.name, PEPPER),
                (INFERENCE_TOKEN.name, TOKEN),
                (VERIFY_BASE_URL, "http://localhost:3001"),
            ])
        }

        fn set(mut self, name: &str, value: &str) -> Self {
            self.vars.insert(name.to_owned(), OsString::from(value));
            self
        }

        fn unset(mut self, name: &str) -> Self {
            self.vars.remove(name);
            self
        }

        fn file(mut self, path: &str, contents: &[u8]) -> Self {
            self.files.insert(PathBuf::from(path), contents.to_vec());
            self
        }

        fn env(&self) -> Env {
            let vars = self.vars.clone();
            let files = self.files.clone();
            let seen = Rc::clone(&self.seen);
            Env::new(
                move |name| {
                    seen.borrow_mut().insert(name.to_owned());
                    vars.get(name).cloned()
                },
                move |path| {
                    files
                        .get(path)
                        .cloned()
                        .ok_or_else(|| io::Error::from(io::ErrorKind::NotFound))
                },
            )
        }

        fn seen(&self) -> BTreeSet<String> {
            self.seen.borrow().clone()
        }
    }

    fn serve(fake: &Fake) -> Result<ServeConfig, ConfigErrors> {
        load_serve(&fake.env())
    }

    fn serve_errors(fake: &Fake) -> Vec<ConfigError> {
        match serve(fake) {
            Ok(_) => panic!("expected configuration errors"),
            Err(errors) => errors.errors().to_vec(),
        }
    }

    fn names(list: &[&str]) -> BTreeSet<String> {
        list.iter().map(|name| (*name).to_owned()).collect()
    }

    #[test]
    fn serve_defaults_match_the_documentation() {
        let config = serve(&Fake::serve()).unwrap();
        assert_eq!(config.env, RuntimeEnv::Development);
        assert_eq!(config.http_addr, "0.0.0.0:8080".parse().unwrap());
        assert_eq!(config.database_url.expose_secret(), DB);
        assert_eq!(config.database_max_connections, 10);
        assert!(config.redis_url.is_none());
        assert_eq!(config.inference_url, "http://localhost:8000");
        assert_eq!(config.inference_token.expose_secret(), TOKEN);
        assert_eq!(config.verify_base_url, "http://localhost:3001");
        assert!(config.engines.is_empty());
        assert_eq!(
            config.timeouts,
            Timeouts {
                engine: Duration::from_millis(10_000),
                processing: Duration::from_millis(30_000),
                http_request: Duration::from_millis(45_000),
            }
        );
        assert_eq!(config.api_key_rate_limit_per_minute, 600);
        assert_eq!(config.client_rate_limit_per_minute, 120);
        assert_eq!(config.purge_interval, Some(Duration::from_secs(3600)));
    }

    #[test]
    fn serve_reads_every_documented_variable_and_nothing_else() {
        let fake = Fake::serve();
        serve(&fake).unwrap();
        let expected = names(&[
            ENV,
            HTTP_ADDR,
            DATABASE_URL.name,
            DATABASE_URL.file,
            DATABASE_MAX_CONNECTIONS,
            REDIS_URL.name,
            REDIS_URL.file,
            SECRET_PEPPER.name,
            SECRET_PEPPER.file,
            INFERENCE_URL,
            INFERENCE_TOKEN.name,
            INFERENCE_TOKEN.file,
            VERIFY_BASE_URL,
            ENGINES,
            ENGINE_TIMEOUT_MS,
            PROCESSING_TIMEOUT_MS,
            HTTP_REQUEST_TIMEOUT_MS,
            RATE_LIMIT_PER_MINUTE,
            CLIENT_RATE_LIMIT_PER_MINUTE,
            PURGE_INTERVAL_SECS,
        ]);
        assert_eq!(fake.seen(), expected);
    }

    #[test]
    fn other_subcommands_read_only_their_own_variables() {
        // Everything is set, so a loader that peeked at another variable would show it.
        let everything = Fake::serve()
            .set(DATABASE_MIGRATION_URL.name, DB)
            .set(REDIS_URL.name, "redis://localhost:6379/0");

        let fake = everything.clone();
        fake.seen.borrow_mut().clear();
        load_migrate(&fake.env()).unwrap();
        assert_eq!(
            fake.seen(),
            names(&[DATABASE_MIGRATION_URL.name, DATABASE_MIGRATION_URL.file])
        );

        let fake = Fake {
            seen: Rc::default(),
            ..everything.clone()
        };
        load_healthcheck(&fake.env()).unwrap();
        assert_eq!(fake.seen(), names(&[HTTP_ADDR]));

        let fake = Fake {
            seen: Rc::default(),
            ..everything.clone()
        };
        load_bootstrap(&fake.env()).unwrap();
        assert_eq!(
            fake.seen(),
            names(&[
                DATABASE_URL.name,
                DATABASE_URL.file,
                SECRET_PEPPER.name,
                SECRET_PEPPER.file
            ])
        );

        let fake = Fake {
            seen: Rc::default(),
            ..everything.clone()
        };
        load_purge(&fake.env()).unwrap();
        assert_eq!(fake.seen(), names(&[DATABASE_URL.name, DATABASE_URL.file]));

        let fake = Fake {
            seen: Rc::default(),
            ..everything
        };
        load_telemetry(&fake.env()).unwrap();
        assert_eq!(fake.seen(), names(&[LOG_FORMAT, LOG]));
    }

    #[test]
    fn migrate_never_falls_back_to_the_runtime_url() {
        let fake = Fake::new(&[(DATABASE_URL.name, DB)]);
        let errors = load_migrate(&fake.env()).unwrap_err();
        assert_eq!(
            errors.errors(),
            [ConfigError::MissingSecret {
                var: "TRUVIA_DATABASE_MIGRATION_URL",
                file_var: "TRUVIA_DATABASE_MIGRATION_URL_FILE",
            }]
        );
        let config = load_migrate(&Fake::new(&[(DATABASE_MIGRATION_URL.name, DB)]).env()).unwrap();
        assert_eq!(config.database_url.expose_secret(), DB);
    }

    #[test]
    fn missing_required_variables_are_all_reported() {
        let errors = load_serve(&Fake::new(&[]).env()).unwrap_err();
        let messages: Vec<String> = errors.errors().iter().map(ToString::to_string).collect();
        assert_eq!(
            messages,
            [
                "TRUVIA_DATABASE_URL (or TRUVIA_DATABASE_URL_FILE) is required",
                "TRUVIA_SECRET_PEPPER (or TRUVIA_SECRET_PEPPER_FILE) is required",
                "TRUVIA_INFERENCE_TOKEN (or TRUVIA_INFERENCE_TOKEN_FILE) is required",
                "TRUVIA_VERIFY_BASE_URL is required",
                // TRUVIA_ENV defaults to production, which requires Redis.
                "TRUVIA_REDIS_URL is required when TRUVIA_ENV is production",
            ]
        );
        assert!(errors.to_string().starts_with("invalid configuration: "));
    }

    #[test]
    fn empty_values_count_as_unset() {
        let fake = Fake::serve()
            .set(HTTP_ADDR, "")
            .set(REDIS_URL.name, "")
            .set(ENGINES, "")
            .set(PURGE_INTERVAL_SECS, "");
        let config = serve(&fake).unwrap();
        assert_eq!(config.http_addr, DEFAULT_HTTP_ADDR);
        assert!(config.redis_url.is_none());
        assert!(config.engines.is_empty());
        assert_eq!(config.purge_interval, Some(Duration::from_secs(3600)));

        let errors = serve_errors(&Fake::serve().set(SECRET_PEPPER.name, ""));
        assert_eq!(
            errors,
            [ConfigError::MissingSecret {
                var: "TRUVIA_SECRET_PEPPER",
                file_var: "TRUVIA_SECRET_PEPPER_FILE",
            }]
        );
    }

    #[test]
    fn runtime_env_values() {
        for (value, expected) in [
            ("development", RuntimeEnv::Development),
            ("test", RuntimeEnv::Test),
            ("production", RuntimeEnv::Production),
        ] {
            let fake = Fake::serve()
                .set(ENV, value)
                .set(REDIS_URL.name, "redis://localhost:6379/0")
                .set(VERIFY_BASE_URL, "https://verify.example.com");
            assert_eq!(serve(&fake).unwrap().env, expected);
            assert_eq!(expected.as_str(), value);
        }
        for bad in ["Production", "prod", "staging", " development"] {
            assert_eq!(
                serve_errors(&Fake::serve().set(ENV, bad)),
                [invalid(ENV, "must be one of development, test, production")]
            );
        }
    }

    #[test]
    fn production_requires_redis_and_an_https_verify_origin() {
        let production = Fake::serve().set(ENV, "production");
        let errors = serve_errors(&production);
        assert_eq!(
            errors,
            [
                invalid(
                    VERIFY_BASE_URL,
                    "must use https when TRUVIA_ENV is production"
                ),
                ConfigError::RequiredInProduction {
                    var: "TRUVIA_REDIS_URL"
                },
            ]
        );
        assert_eq!(
            errors[1].to_string(),
            "TRUVIA_REDIS_URL is required when TRUVIA_ENV is production"
        );

        let fixed = production
            .set(REDIS_URL.name, "rediss://:pw@redis.internal:6380/0")
            .set(VERIFY_BASE_URL, "https://verify.example.com/");
        let config = serve(&fixed).unwrap();
        assert_eq!(config.env, RuntimeEnv::Production);
        assert_eq!(config.verify_base_url, "https://verify.example.com");
        assert!(config.redis_url.is_some());

        // Unset TRUVIA_ENV means production.
        let unset = Fake::serve().unset(ENV);
        assert_eq!(serve_errors(&unset).len(), 2);
    }

    #[test]
    fn verify_base_url_rules() {
        for (value, normalized) in [
            ("http://localhost:3001", "http://localhost:3001"),
            ("http://localhost:3001/", "http://localhost:3001"),
            ("http://127.0.0.1:3001", "http://127.0.0.1:3001"),
            ("http://[::1]:3001", "http://[::1]:3001"),
            ("https://verify.example.com", "https://verify.example.com"),
            (
                "https://verify.example.com:8443/",
                "https://verify.example.com:8443",
            ),
        ] {
            let config = serve(&Fake::serve().set(VERIFY_BASE_URL, value)).unwrap();
            assert_eq!(config.verify_base_url, normalized, "{value}");
        }
        let loopback_only = "must use https; http is allowed only for localhost, 127.0.0.1 or [::1] outside production";
        let origin = "must be a bare origin such as https://verify.example.com (no credentials, path, query or fragment)";
        for (value, rule) in [
            ("http://verify.example.com", loopback_only),
            ("http://localhost.example.com", loopback_only),
            ("http://10.0.0.1:3001", loopback_only),
            ("https://verify.example.com/app", origin),
            ("https://verify.example.com/?a=b", origin),
            ("https://verify.example.com/#x", origin),
            ("https://user:secret@verify.example.com", origin),
            ("ftp://verify.example.com", origin),
            ("verify.example.com", origin),
            ("not a url", origin),
        ] {
            let errors = serve_errors(&Fake::serve().set(VERIFY_BASE_URL, value));
            assert_eq!(errors, [invalid(VERIFY_BASE_URL, rule)], "{value}");
            assert!(!errors[0].to_string().contains("secret"));
        }
    }

    #[test]
    fn http_addr_rules() {
        let config = serve(&Fake::serve().set(HTTP_ADDR, "127.0.0.1:9000")).unwrap();
        assert_eq!(config.http_addr, "127.0.0.1:9000".parse().unwrap());
        let config = serve(&Fake::serve().set(HTTP_ADDR, "[::]:8080")).unwrap();
        assert_eq!(config.http_addr, "[::]:8080".parse().unwrap());
        for bad in [
            "localhost:8080",
            "8080",
            "0.0.0.0",
            "0.0.0.0:0",
            "0.0.0.0:70000",
        ] {
            assert_eq!(
                serve_errors(&Fake::serve().set(HTTP_ADDR, bad)),
                [invalid(
                    HTTP_ADDR,
                    "must be an IP address and a non-zero port, such as 0.0.0.0:8080"
                )],
                "{bad}"
            );
        }
    }

    #[test]
    fn database_url_rules_never_echo_the_value() {
        for bad in [
            "mysql://u:db-SECRET@h/db",
            "postgres//missing-colon-db-SECRET",
            "db-SECRET",
            "postgres://u:db-SECRET@h/db?sslmode=bogus",
        ] {
            let errors = serve_errors(&Fake::serve().set(DATABASE_URL.name, bad));
            assert_eq!(
                errors,
                [invalid(
                    "TRUVIA_DATABASE_URL",
                    "must be a postgres:// or postgresql:// connection URL"
                )],
                "{bad}"
            );
            assert!(!errors[0].to_string().contains("SECRET"));
        }
        let config = serve(&Fake::serve().set(
            DATABASE_URL.name,
            "postgresql://truvia_app:pw@db:5432/truvia?sslmode=require",
        ))
        .unwrap();
        assert!(
            config
                .database_url
                .expose_secret()
                .starts_with("postgresql://")
        );
    }

    #[test]
    fn max_connections_rules() {
        let config = serve(&Fake::serve().set(DATABASE_MAX_CONNECTIONS, "100")).unwrap();
        assert_eq!(config.database_max_connections, 100);
        let config = serve(&Fake::serve().set(DATABASE_MAX_CONNECTIONS, "1")).unwrap();
        assert_eq!(config.database_max_connections, 1);
        for bad in ["0", "101", "-1", "+5", "ten", "1.5", "99999999999"] {
            assert_eq!(
                serve_errors(&Fake::serve().set(DATABASE_MAX_CONNECTIONS, bad)),
                [invalid(
                    DATABASE_MAX_CONNECTIONS,
                    "must be an integer from 1 to 100"
                )],
                "{bad}"
            );
        }
    }

    #[test]
    fn redis_url_rules() {
        for good in [
            "redis://:pw@localhost:6379/0",
            "rediss://redis.internal:6380",
            "unix:///run/redis.sock",
            "redis+unix:///run/redis.sock",
        ] {
            let config = serve(&Fake::serve().set(REDIS_URL.name, good)).unwrap();
            assert_eq!(config.redis_url.unwrap().expose_secret(), good);
        }
        for bad in ["http://localhost:6379", "localhost:6379", "pw-SECRET"] {
            let errors = serve_errors(&Fake::serve().set(REDIS_URL.name, bad));
            assert_eq!(
                errors,
                [invalid(
                    "TRUVIA_REDIS_URL",
                    "must be a redis://, rediss://, redis+unix:// or unix:// URL"
                )],
                "{bad}"
            );
            assert!(!errors[0].to_string().contains("SECRET"));
        }
    }

    #[test]
    fn pepper_rules() {
        assert_eq!(
            serve_errors(&Fake::serve().set(SECRET_PEPPER.name, "not base64!")),
            [invalid("TRUVIA_SECRET_PEPPER", "must be valid base64")]
        );
        // 31 bytes.
        assert_eq!(
            serve_errors(&Fake::serve().set(
                SECRET_PEPPER.name,
                "MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZQ=="
            )),
            [invalid(
                "TRUVIA_SECRET_PEPPER",
                "must decode to at least 32 bytes"
            )]
        );
    }

    #[test]
    fn inference_rules() {
        let config =
            serve(&Fake::serve().set(INFERENCE_URL, "https://inference.internal/base/")).unwrap();
        assert_eq!(config.inference_url, "https://inference.internal/base/");
        let url_rule = "must be an absolute http(s) URL with a host and without credentials, query or fragment";
        for bad in [
            "inference:8000",
            "ftp://inference",
            "http://user:pw@inference:8000",
            "http://inference:8000/?a=b",
            "http://inference:8000/#f",
        ] {
            assert_eq!(
                serve_errors(&Fake::serve().set(INFERENCE_URL, bad)),
                [invalid(INFERENCE_URL, url_rule)],
                "{bad}"
            );
        }
        assert_eq!(
            serve_errors(&Fake::serve().set(INFERENCE_TOKEN.name, "short-SECRET")),
            [invalid(
                "TRUVIA_INFERENCE_TOKEN",
                "must be at least 32 bytes"
            )]
        );
        assert_eq!(
            serve_errors(
                &Fake::serve().set(INFERENCE_TOKEN.name, "has a space 0123456789abcdef-SECRET")
            ),
            [invalid(
                "TRUVIA_INFERENCE_TOKEN",
                "may contain only visible ASCII characters"
            )]
        );
        // Exactly 32 bytes is enough.
        let config = serve(&Fake::serve().set(INFERENCE_TOKEN.name, &"a".repeat(32))).unwrap();
        assert_eq!(config.inference_token.expose_secret().len(), 32);
    }

    #[test]
    fn secret_files() {
        // Exactly one trailing newline is stripped; \r\n counts as one.
        let fake = Fake::serve()
            .unset(SECRET_PEPPER.name)
            .unset(INFERENCE_TOKEN.name)
            .unset(DATABASE_URL.name)
            .set(SECRET_PEPPER.file, "/run/secrets/pepper")
            .set(INFERENCE_TOKEN.file, "/run/secrets/token")
            .set(DATABASE_URL.file, "/run/secrets/db")
            .set(REDIS_URL.file, "/run/secrets/redis")
            .file("/run/secrets/pepper", format!("{PEPPER}\n").as_bytes())
            .file("/run/secrets/token", format!("{TOKEN}\r\n").as_bytes())
            .file("/run/secrets/db", DB.as_bytes())
            .file("/run/secrets/redis", b"redis://:pw@localhost:6379/0\n");
        let config = serve(&fake).unwrap();
        assert_eq!(config.inference_token.expose_secret(), TOKEN);
        assert_eq!(config.database_url.expose_secret(), DB);
        assert_eq!(
            config.redis_url.unwrap().expose_secret(),
            "redis://:pw@localhost:6379/0"
        );

        // Only one newline goes: a second one makes the token invalid, and the message
        // names the _FILE variable that supplied it.
        let fake = Fake::serve()
            .unset(INFERENCE_TOKEN.name)
            .set(INFERENCE_TOKEN.file, "/t")
            .file("/t", format!("{TOKEN}\n\n").as_bytes());
        assert_eq!(
            serve_errors(&fake),
            [invalid(
                "TRUVIA_INFERENCE_TOKEN_FILE",
                "may contain only visible ASCII characters"
            )]
        );

        // An empty TRUVIA_X next to TRUVIA_X_FILE counts as unset.
        let fake = Fake::serve()
            .set(INFERENCE_TOKEN.name, "")
            .set(INFERENCE_TOKEN.file, "/t")
            .file("/t", TOKEN.as_bytes());
        assert_eq!(serve(&fake).unwrap().inference_token.expose_secret(), TOKEN);
    }

    #[test]
    fn secret_file_errors() {
        let fake = Fake::serve()
            .set(SECRET_PEPPER.file, "/run/secrets/pepper")
            .file("/run/secrets/pepper", PEPPER.as_bytes());
        let errors = serve_errors(&fake);
        assert_eq!(
            errors,
            [ConfigError::BothSet {
                var: "TRUVIA_SECRET_PEPPER",
                file_var: "TRUVIA_SECRET_PEPPER_FILE",
            }]
        );
        assert_eq!(
            errors[0].to_string(),
            "TRUVIA_SECRET_PEPPER and TRUVIA_SECRET_PEPPER_FILE are mutually exclusive: set only one"
        );

        let fake = Fake::serve()
            .unset(SECRET_PEPPER.name)
            .set(SECRET_PEPPER.file, "/run/secrets/missing-SECRET-path");
        let errors = serve_errors(&fake);
        assert_eq!(
            errors,
            [ConfigError::UnreadableFile {
                file_var: "TRUVIA_SECRET_PEPPER_FILE",
                kind: io::ErrorKind::NotFound,
            }]
        );
        assert!(!errors[0].to_string().contains("SECRET-path"));

        for contents in [&b""[..], b"\n", b"\r\n"] {
            let fake = Fake::serve()
                .unset(SECRET_PEPPER.name)
                .set(SECRET_PEPPER.file, "/p")
                .file("/p", contents);
            assert_eq!(
                serve_errors(&fake),
                [ConfigError::EmptyFile {
                    file_var: "TRUVIA_SECRET_PEPPER_FILE"
                }]
            );
        }

        let fake = Fake::serve()
            .unset(SECRET_PEPPER.name)
            .set(SECRET_PEPPER.file, "/p")
            .file("/p", &[0xff, 0xfe, b'a']);
        assert_eq!(
            serve_errors(&fake),
            [ConfigError::NotUnicode {
                var: "TRUVIA_SECRET_PEPPER_FILE"
            }]
        );
    }

    #[test]
    fn every_secret_accepts_a_file() {
        for secret in [
            DATABASE_URL,
            DATABASE_MIGRATION_URL,
            REDIS_URL,
            SECRET_PEPPER,
            INFERENCE_TOKEN,
        ] {
            assert_eq!(secret.file, format!("{}_FILE", secret.name));
            let fake = Fake::new(&[(secret.name, "x"), (secret.file, "/x")]);
            assert_eq!(
                fake.env().secret(secret).err(),
                Some(ConfigError::BothSet {
                    var: secret.name,
                    file_var: secret.file,
                })
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn non_unicode_values_are_rejected_without_echo() {
        use std::os::unix::ffi::OsStringExt as _;
        let mut fake = Fake::serve();
        fake.vars.insert(
            INFERENCE_TOKEN.name.to_owned(),
            OsString::from_vec(vec![0xff; 40]),
        );
        assert_eq!(
            serve_errors(&fake),
            [ConfigError::NotUnicode {
                var: "TRUVIA_INFERENCE_TOKEN"
            }]
        );
    }

    #[test]
    fn timeouts_must_increase() {
        let fake = Fake::serve()
            .set(ENGINE_TIMEOUT_MS, "500")
            .set(PROCESSING_TIMEOUT_MS, "1000")
            .set(HTTP_REQUEST_TIMEOUT_MS, "1500");
        assert_eq!(
            serve(&fake).unwrap().timeouts,
            Timeouts {
                engine: Duration::from_millis(500),
                processing: Duration::from_millis(1000),
                http_request: Duration::from_millis(1500),
            }
        );

        let errors = serve_errors(&Fake::serve().set(ENGINE_TIMEOUT_MS, "30000"));
        assert_eq!(
            errors,
            [ConfigError::TimeoutOrder {
                shorter: ENGINE_TIMEOUT_MS,
                longer: PROCESSING_TIMEOUT_MS,
            }]
        );
        assert_eq!(
            errors[0].to_string(),
            "TRUVIA_PROCESSING_TIMEOUT_MS must be greater than TRUVIA_ENGINE_TIMEOUT_MS"
        );

        assert_eq!(
            serve_errors(&Fake::serve().set(HTTP_REQUEST_TIMEOUT_MS, "30000")),
            [ConfigError::TimeoutOrder {
                shorter: PROCESSING_TIMEOUT_MS,
                longer: HTTP_REQUEST_TIMEOUT_MS,
            }]
        );

        // Both violations at once.
        assert_eq!(
            serve_errors(
                &Fake::serve()
                    .set(ENGINE_TIMEOUT_MS, "50000")
                    .set(HTTP_REQUEST_TIMEOUT_MS, "100")
            )
            .len(),
            2
        );

        for (var, bad) in [
            (ENGINE_TIMEOUT_MS, "0"),
            (ENGINE_TIMEOUT_MS, "abc"),
            (HTTP_REQUEST_TIMEOUT_MS, "-5"),
            (PROCESSING_TIMEOUT_MS, "86400001"),
        ] {
            let errors = serve_errors(&Fake::serve().set(var, bad));
            assert!(
                matches!(errors.as_slice(), [ConfigError::Invalid { var: v, .. }] if *v == var),
                "{var}={bad}: {errors:?}"
            );
        }
        // One day is the largest processing timeout.
        let fake = Fake::serve()
            .set(PROCESSING_TIMEOUT_MS, "86400000")
            .set(HTTP_REQUEST_TIMEOUT_MS, "86400001");
        assert_eq!(
            serve(&fake).unwrap().timeouts.processing,
            Duration::from_secs(86_400)
        );
    }

    #[test]
    fn rate_limits_and_purge_interval() {
        let fake = Fake::serve()
            .set(RATE_LIMIT_PER_MINUTE, "1")
            .set(CLIENT_RATE_LIMIT_PER_MINUTE, "5000")
            .set(PURGE_INTERVAL_SECS, "0");
        let config = serve(&fake).unwrap();
        assert_eq!(config.api_key_rate_limit_per_minute, 1);
        assert_eq!(config.client_rate_limit_per_minute, 5000);
        assert_eq!(config.purge_interval, None);

        for var in [RATE_LIMIT_PER_MINUTE, CLIENT_RATE_LIMIT_PER_MINUTE] {
            for bad in ["0", "-1", "lots", "4294967296"] {
                assert_eq!(
                    serve_errors(&Fake::serve().set(var, bad)),
                    [invalid(var, "must be a positive integer")],
                    "{var}={bad}"
                );
            }
        }
        let config = serve(&Fake::serve().set(PURGE_INTERVAL_SECS, "31536000")).unwrap();
        assert_eq!(config.purge_interval, Some(Duration::from_secs(31_536_000)));
        for bad in ["31536001", "-1", "1h"] {
            assert!(matches!(
                serve_errors(&Fake::serve().set(PURGE_INTERVAL_SECS, bad)).as_slice(),
                [ConfigError::Invalid {
                    var: PURGE_INTERVAL_SECS,
                    ..
                }]
            ));
        }
    }

    #[test]
    fn engines_accept_inference_bindings_only() {
        let fake = Fake::serve().set(
            ENGINES,
            "face_liveness=inference:face-liveness, document@test=inference:doc-v2",
        );
        let config = serve(&fake).unwrap();
        assert_eq!(config.engines.len(), 2);
        let binding = config
            .engines
            .get(Environment::Test, EngineKind::Document)
            .unwrap();
        assert_eq!(binding.implementation(), "doc-v2");
        assert!(
            config
                .engines
                .get(Environment::Live, EngineKind::Document)
                .is_none()
        );

        let errors = serve_errors(&Fake::serve().set(
            ENGINES,
            "face_liveness=inference:face-liveness,voice=acme:voice-marker,media=other:x",
        ));
        assert_eq!(
            errors,
            [
                ConfigError::UnknownProvider { position: 2 },
                ConfigError::UnknownProvider { position: 3 },
            ]
        );
        assert_eq!(
            errors[0].to_string(),
            "TRUVIA_ENGINES entry 2 names an unknown provider (the only provider is `inference`)"
        );
        assert!(!errors[0].to_string().contains("marker"));

        // The detector name must be one the inference contract accepts.
        assert_eq!(
            serve_errors(&Fake::serve().set(ENGINES, "voice=inference:a:b")),
            [ConfigError::InvalidDetector { position: 1 }]
        );

        // Syntax errors come from the engines parser and name the entry.
        let errors =
            serve_errors(&Fake::serve().set(ENGINES, "face_liveness=inference:x,nonsense-SECRET"));
        assert_eq!(errors.len(), 1);
        let message = errors[0].to_string();
        assert!(message.starts_with("TRUVIA_ENGINES entry 2 "), "{message}");
        assert!(!message.contains("SECRET"));
    }

    #[test]
    fn telemetry_defaults_and_rules() {
        let config = load_telemetry(&Fake::new(&[]).env()).unwrap();
        assert_eq!(config.format, LogFormat::Json);
        let filter = config.filter.to_string();
        assert!(filter.contains("sqlx::postgres::notice=warn"), "{filter}");
        assert!(filter.contains("info"), "{filter}");

        let config = load_telemetry(
            &Fake::new(&[(LOG_FORMAT, "pretty"), (LOG, "warn,truvia_api=debug")]).env(),
        )
        .unwrap();
        assert_eq!(config.format, LogFormat::Pretty);
        assert!(config.filter.to_string().contains("truvia_api=debug"));

        let errors =
            load_telemetry(&Fake::new(&[(LOG_FORMAT, "text"), (LOG, "=[bad")]).env()).unwrap_err();
        assert_eq!(
            errors.errors(),
            [
                invalid(LOG_FORMAT, "must be json or pretty"),
                invalid(
                    LOG,
                    "must be a tracing filter such as info or info,truvia_api=debug"
                ),
            ]
        );
    }

    #[test]
    fn healthcheck_and_admin_loaders() {
        let config = load_healthcheck(&Fake::new(&[]).env()).unwrap();
        assert_eq!(config.http_addr.port(), 8080);
        let config = load_healthcheck(&Fake::new(&[(HTTP_ADDR, "127.0.0.1:9123")]).env()).unwrap();
        assert_eq!(config.http_addr.port(), 9123);
        assert!(load_healthcheck(&Fake::new(&[(HTTP_ADDR, "nope")]).env()).is_err());

        let errors = load_bootstrap(&Fake::new(&[]).env()).unwrap_err();
        assert_eq!(errors.errors().len(), 2);
        let config = load_bootstrap(
            &Fake::new(&[(DATABASE_URL.name, DB), (SECRET_PEPPER.name, PEPPER)]).env(),
        )
        .unwrap();
        assert_eq!(config.database_url.expose_secret(), DB);

        assert!(load_purge(&Fake::new(&[]).env()).is_err());
        let config = load_purge(&Fake::new(&[(DATABASE_URL.name, DB)]).env()).unwrap();
        assert_eq!(config.database_url.expose_secret(), DB);
    }

    #[test]
    fn debug_output_redacts_secrets() {
        let config =
            serve(&Fake::serve().set(REDIS_URL.name, "redis://:redis-SECRET@localhost/0")).unwrap();
        let debug = format!("{config:?}");
        assert!(!debug.contains("SECRET"), "{debug}");
        assert!(!debug.contains(PEPPER));
    }
}
