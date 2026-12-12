//! `truvia serve`: wires the Core and runs the HTTP server (docs/architecture.md §3.1, §4.1,
//! §9, §16).
//!
//! Startup order:
//!
//! 1. the `truvia_app` pool from `TRUVIA_DATABASE_URL` (retrying an unreachable database
//!    for up to 30 s);
//! 2. the row-level security self-check, which must pass; in production the session user
//!    must also be unprivileged (neither superuser nor `BYPASSRLS`);
//! 3. the Redis rate limiter, built lazily so that Redis may still be down (fail open);
//! 4. one inference client, a remote engine per `TRUVIA_ENGINES` binding and the resolver;
//!    the client is also the readiness probe;
//! 5. the orchestrator, the Core and the router; listen; log one startup line;
//! 6. the periodic retention purge; graceful shutdown on SIGTERM or SIGINT.

use std::fmt::Write as _;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context as _, bail};
use tokio::net::TcpListener;
use tokio::sync::watch;
use tokio::task::JoinHandle;
use tokio::time::MissedTickBehavior;
use tracing::{debug, error, info, warn};
use truvia_api::HttpConfig;
use truvia_core::{Core, CoreDeps, CoreSettings, RequestCtx, RetentionPurge};
use truvia_engine_inference::{
    ClientOptions, InferenceClient, PROVIDER, RemoteEngine, RemoteEngineError,
};
use truvia_engines::{
    ConfiguredResolver, EngineBindings, Orchestrator, ProviderProbe, ResolverError,
    VerificationEngine,
};
use truvia_store::{RateLimiter, Store};

use crate::config::{self, Env, ServeConfig};
use crate::db;

/// How long `serve` keeps retrying an unreachable database at startup.
pub const CONNECT_BUDGET: Duration = Duration::from_secs(30);

/// Sessions deleted per transaction by the periodic purge.
pub const PURGE_BATCH: u32 = 500;

/// The inference client's own `/v1/analyze` timeout: a safety net just above the
/// orchestrator's engine deadline.
const ANALYZE_TIMEOUT_MARGIN: Duration = Duration::from_secs(1);

/// Loads the configuration, then runs the server until a shutdown signal.
pub fn main(env: &Env) -> anyhow::Result<()> {
    let config = config::load_serve(env)?;
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .context("could not start the async runtime")?;
    runtime.block_on(run(config))
}

/// A `TRUVIA_ENGINES` binding could not be turned into an engine.
#[derive(Debug, thiserror::Error)]
enum EngineSetupError {
    #[error(
        "{} entry {position} names an unknown provider (the only provider is `{}`)",
        config::ENGINES,
        PROVIDER
    )]
    UnknownProvider { position: usize },
    #[error("{} entry {position}: {error}", config::ENGINES)]
    Remote {
        position: usize,
        error: RemoteEngineError,
    },
    #[error(transparent)]
    Resolver(#[from] ResolverError),
}

async fn run(config: ServeConfig) -> anyhow::Result<()> {
    // Signal handlers first: failing to install them is a startup error. A signal during
    // startup (for example while PostgreSQL is still unreachable) stops the process at once
    // instead of being swallowed until the server is up.
    let shutdown = Shutdown::install()?;
    let server = tokio::select! {
        biased;
        () = shutdown.requested() => {
            info!("stopped during startup");
            return Ok(());
        }
        server = start(config) => server?,
    };
    server.serve(&shutdown).await
}

/// A started server: checks passed, Core wired, socket bound.
struct Server {
    store: Store,
    router: axum::Router,
    listener: TcpListener,
    purge_interval: Option<Duration>,
}

impl Server {
    /// Serves until a shutdown signal, then drains in-flight requests and closes the pool.
    async fn serve(self, shutdown: &Shutdown) -> anyhow::Result<()> {
        let Self {
            store,
            router,
            listener,
            purge_interval,
        } = self;
        let purge = purge_interval
            .map(|interval| spawn_purge(RetentionPurge::new(store.clone()), interval));
        let served = axum::serve(listener, router)
            .with_graceful_shutdown(shutdown.requested())
            .await
            .context("the HTTP server failed");
        if let Some(purge) = purge {
            purge.abort();
        }
        store.close().await;
        served?;
        info!("shutdown complete");
        Ok(())
    }
}

/// Steps 1 to 5 of the module documentation.
async fn start(config: ServeConfig) -> anyhow::Result<Server> {
    let ServeConfig {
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
        purge_interval,
    } = config;

    let pool = db::connect_with_retry(
        &database_url,
        database_max_connections,
        CONNECT_BUDGET,
        config::DATABASE_URL.name,
    )
    .await?;
    let store = Store::new(pool);

    store
        .rls_self_check()
        .await
        .context("refusing to start: the row-level security self-check failed")?;
    let privileged = store
        .session_user_is_privileged()
        .await
        .context("could not inspect the database role of TRUVIA_DATABASE_URL")?;
    if privileged {
        if env.is_production() {
            bail!(
                "refusing to start: the TRUVIA_DATABASE_URL role is a superuser or has \
                 BYPASSRLS; connect as truvia_app"
            );
        }
        warn!(
            "the TRUVIA_DATABASE_URL role is a superuser or has BYPASSRLS; production refuses \
             this, connect as truvia_app"
        );
    }

    let rate_limiter = match &redis_url {
        Some(url) => {
            // No I/O: the connection opens on first use, so Redis may still be down.
            let limiter = RateLimiter::new(url)
                .context("TRUVIA_REDIS_URL could not be used to build the rate limiter")?;
            match limiter.ping().await {
                Ok(latency) => debug!(latency_ms = latency.as_millis(), "redis reachable"),
                Err(_) => warn!("redis is not reachable yet: rate limiting fails open until it is"),
            }
            Some(limiter)
        }
        // truvia-core warns at construction that rate limiting is disabled (fail open);
        // readiness reports redis as not_configured, and the startup line shows
        // redis_configured=false.
        None => None,
    };

    let client = Arc::new(
        InferenceClient::with_options(
            &inference_url,
            inference_token,
            ClientOptions {
                analyze_timeout: Some(timeouts.engine + ANALYZE_TIMEOUT_MARGIN),
                ..ClientOptions::default()
            },
        )
        .context(
            "could not build the inference client from TRUVIA_INFERENCE_URL and \
             TRUVIA_INFERENCE_TOKEN",
        )?,
    );
    let resolver = build_resolver(&engines, &client)?;
    if engines.is_empty() {
        info!("TRUVIA_ENGINES is empty: every check resolves to engine_unavailable");
    }
    let probes: Vec<Arc<dyn ProviderProbe>> = vec![client];

    let core = Core::new(
        CoreDeps {
            store: store.clone(),
            rate_limiter,
            resolver: Arc::new(resolver),
            orchestrator: Orchestrator::new(timeouts.engine),
            probes,
            pepper,
        },
        CoreSettings {
            verify_base_url,
            processing_timeout: timeouts.processing,
            api_key_rate_limit_per_minute,
            client_rate_limit_per_minute,
        },
    )
    .context("invalid Core settings")?;
    let http = HttpConfig::new(timeouts.http_request, env!("CARGO_PKG_VERSION"));
    let body_limit = http.body_limit;
    let router = truvia_api::router(Arc::new(core), http);

    let listener = TcpListener::bind(http_addr)
        .await
        .with_context(|| format!("could not listen on {http_addr} (TRUVIA_HTTP_ADDR)"))?;
    let local_addr = listener
        .local_addr()
        .context("could not read the listening address")?;

    info!(
        env = env.as_str(),
        addr = %local_addr,
        version = env!("CARGO_PKG_VERSION"),
        engines = %describe_bindings(&engines),
        redis_configured = redis_url.is_some(),
        inference_configured = true,
        database_max_connections,
        engine_timeout_ms = millis(timeouts.engine),
        processing_timeout_ms = millis(timeouts.processing),
        http_request_timeout_ms = millis(timeouts.http_request),
        body_limit_bytes = body_limit,
        rate_limit_per_minute = api_key_rate_limit_per_minute,
        client_rate_limit_per_minute,
        purge_interval_secs = purge_interval.map_or(0, |interval| interval.as_secs()),
        "truvia core-api listening"
    );

    Ok(Server {
        store,
        router,
        listener,
        purge_interval,
    })
}

/// One remote engine per binding, sharing the inference client.
fn build_resolver(
    bindings: &EngineBindings,
    client: &Arc<InferenceClient>,
) -> Result<ConfiguredResolver, EngineSetupError> {
    ConfiguredResolver::from_bindings(
        bindings,
        |binding| -> Result<Arc<dyn VerificationEngine>, EngineSetupError> {
            let position = binding.position();
            if binding.provider() != PROVIDER {
                return Err(EngineSetupError::UnknownProvider { position });
            }
            let engine = RemoteEngine::from_binding(binding, Arc::clone(client))
                .map_err(|error| EngineSetupError::Remote { position, error })?;
            Ok(Arc::new(engine))
        },
    )
}

/// `kind[@environment]=provider:implementation` per binding, comma-separated; `none` when
/// empty. Provider ids are configuration, not secrets.
fn describe_bindings(bindings: &EngineBindings) -> String {
    if bindings.is_empty() {
        return "none".to_owned();
    }
    let mut out = String::new();
    for (index, binding) in bindings.iter().enumerate() {
        if index > 0 {
            out.push(',');
        }
        out.push_str(binding.kind().as_str());
        if let [environment] = binding.environments() {
            let _ = write!(out, "@{}", environment.as_str());
        }
        let _ = write!(out, "={}", binding.provider_id().as_str());
    }
    out
}

fn millis(duration: Duration) -> u64 {
    u64::try_from(duration.as_millis()).unwrap_or(u64::MAX)
}

/// Runs the retention purge now and then every `interval`. Errors are logged and the loop
/// continues; only counts and error codes are logged.
fn spawn_purge(purge: RetentionPurge, interval: Duration) -> JoinHandle<()> {
    tokio::spawn(async move {
        let mut ticker = tokio::time::interval(interval);
        ticker.set_missed_tick_behavior(MissedTickBehavior::Delay);
        loop {
            ticker.tick().await;
            let ctx = RequestCtx::generate();
            // truvia-core logs the count at info when sessions were removed.
            match purge.purge_all(PURGE_BATCH, &ctx).await {
                Ok(sessions) => debug!(
                    request_id = %ctx.request_id,
                    sessions,
                    "retention purge run finished"
                ),
                Err(error) => error!(
                    request_id = %ctx.request_id,
                    error = %error,
                    "retention purge failed; retrying at the next interval"
                ),
            }
        }
    })
}

/// SIGTERM and SIGINT. A watcher task turns the first signal into a flag that every waiter
/// sees, during startup and while serving.
struct Shutdown {
    flag: watch::Receiver<bool>,
}

impl Shutdown {
    /// Installs the handlers (inside the runtime) and starts the watcher.
    fn install() -> anyhow::Result<Self> {
        let signals = Signals::install()?;
        let (sender, flag) = watch::channel(false);
        tokio::spawn(async move {
            let signal = signals.first().await;
            info!(signal, "shutdown requested");
            // send_replace never fails, even when no receiver is waiting yet.
            sender.send_replace(true);
            // Keep the sender, so the flag never reads as closed.
            std::future::pending::<()>().await;
        });
        Ok(Self { flag })
    }

    /// Completes once a shutdown signal has arrived (at once if it already has).
    fn requested(&self) -> impl Future<Output = ()> + Send + 'static {
        let mut flag = self.flag.clone();
        async move {
            if flag.wait_for(|stop| *stop).await.is_err() {
                // The watcher is gone without a signal: never resolve.
                std::future::pending::<()>().await;
            }
        }
    }
}

struct Signals {
    #[cfg(unix)]
    terminate: tokio::signal::unix::Signal,
    #[cfg(unix)]
    interrupt: tokio::signal::unix::Signal,
}

impl Signals {
    #[cfg(unix)]
    fn install() -> anyhow::Result<Self> {
        use tokio::signal::unix::{SignalKind, signal};
        Ok(Self {
            terminate: signal(SignalKind::terminate())
                .context("could not install the SIGTERM handler")?,
            interrupt: signal(SignalKind::interrupt())
                .context("could not install the SIGINT handler")?,
        })
    }

    #[cfg(not(unix))]
    fn install() -> anyhow::Result<Self> {
        Ok(Self {})
    }

    /// The name of the first signal received.
    #[cfg(unix)]
    async fn first(mut self) -> &'static str {
        tokio::select! {
            _ = self.terminate.recv() => "SIGTERM",
            _ = self.interrupt.recv() => "SIGINT",
        }
    }

    #[cfg(not(unix))]
    async fn first(self) -> &'static str {
        if tokio::signal::ctrl_c().await.is_err() {
            std::future::pending::<()>().await;
        }
        "ctrl-c"
    }
}

#[cfg(test)]
mod tests {
    use truvia_engines::parse_bindings;

    use super::*;

    #[test]
    fn bindings_are_described_without_secrets() {
        assert_eq!(describe_bindings(&EngineBindings::default()), "none");
        let bindings =
            parse_bindings("face_liveness=inference:face-liveness,document@test=inference:doc")
                .unwrap();
        assert_eq!(
            describe_bindings(&bindings),
            "face_liveness=inference:face-liveness,document@test=inference:doc"
        );
    }

    #[tokio::test]
    async fn the_resolver_binds_inference_engines() {
        let client = Arc::new(
            InferenceClient::new(
                "http://127.0.0.1:9",
                secrecy::SecretString::from("t".repeat(32)),
            )
            .unwrap(),
        );
        let bindings =
            parse_bindings("face_liveness=inference:face-liveness,voice@live=inference:voice")
                .unwrap();
        let resolver = build_resolver(&bindings, &client).unwrap();
        // face_liveness for both environments plus voice for live.
        assert_eq!(resolver.len(), 3);
    }

    #[tokio::test]
    async fn the_resolver_rejects_other_providers_by_position() {
        let client = Arc::new(
            InferenceClient::new(
                "http://127.0.0.1:9",
                secrecy::SecretString::from("t".repeat(32)),
            )
            .unwrap(),
        );
        let bindings =
            parse_bindings("face_liveness=inference:face-liveness,voice=acme:voice").unwrap();
        let error = build_resolver(&bindings, &client).unwrap_err();
        assert_eq!(
            error.to_string(),
            "TRUVIA_ENGINES entry 2 names an unknown provider (the only provider is `inference`)"
        );
        let bindings = parse_bindings("voice=inference:a:b").unwrap();
        let error = build_resolver(&bindings, &client).unwrap_err();
        assert!(
            error.to_string().starts_with("TRUVIA_ENGINES entry 1: "),
            "{error}"
        );
    }
}
