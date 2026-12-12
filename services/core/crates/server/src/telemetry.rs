//! Structured logging (docs/architecture.md §10, §11): `tracing` events as JSON lines or
//! pretty text, **always on stderr**, so stdout stays clean for command output such as
//! `truvia admin bootstrap --json`.

use std::io::IsTerminal as _;

use tracing_subscriber::Layer as _;
use tracing_subscriber::fmt;
use tracing_subscriber::layer::SubscriberExt as _;
use tracing_subscriber::util::{SubscriberInitExt as _, TryInitError};

use crate::config::{LogFormat, TelemetryConfig};

/// Installs the global subscriber and the panic hook. Call once, before any work.
///
/// * JSON: one object per line, event fields flattened, plus the current span's fields
///   (`request_id`, `route`, `tenant_id`, ...).
/// * Pretty: ANSI colours only when stderr is a terminal.
pub fn init(config: TelemetryConfig) -> Result<(), TryInitError> {
    let layer = match config.format {
        LogFormat::Json => fmt::layer()
            .json()
            .flatten_event(true)
            .with_current_span(true)
            .with_span_list(false)
            .with_ansi(false)
            .with_writer(std::io::stderr)
            .boxed(),
        LogFormat::Pretty => fmt::layer()
            .pretty()
            .with_ansi(std::io::stderr().is_terminal())
            .with_writer(std::io::stderr)
            .boxed(),
    };
    tracing_subscriber::registry()
        .with(config.filter)
        .with(layer)
        .try_init()?;
    install_panic_hook();
    Ok(())
}

/// Logs panics as one structured event. A formatted panic message can contain request
/// data, so only static messages are kept (as the API's panic responses do).
fn install_panic_hook() {
    std::panic::set_hook(Box::new(|info| {
        let message = info
            .payload()
            .downcast_ref::<&'static str>()
            .copied()
            .unwrap_or("<formatted panic message omitted>");
        let location = info.location().map_or_else(
            || "unknown".to_owned(),
            |location| format!("{}:{}", location.file(), location.line()),
        );
        tracing::error!(
            panic.message = message,
            panic.location = %location,
            "panic"
        );
    }));
}
