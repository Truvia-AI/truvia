//! # truvia-server
//!
//! The `truvia` binary (docs/architecture.md §4.1 and §13): configuration from the environment
//! and `*_FILE` secrets, telemetry, wiring, and the CLI (`serve`, `migrate`, `healthcheck`,
//! `admin bootstrap`, `admin create-key`, `admin revoke-key`, `admin purge`). The library holds everything so that the unit tests run
//! with `cargo test --lib`; `src/main.rs` only calls [`run`].
//!
//! Dependency rules (docs/architecture.md §3.1):
//!
//! * The only crate that wires everything together: `truvia-api`, `truvia-core`,
//!   `truvia-store`, `truvia-engines`, `truvia-engine-inference` and `truvia-domain`.
//! * Engine providers are bound here and nowhere else.
//! * Release builds use exactly `cargo build --release --locked -p truvia-server --bin truvia`,
//!   so the `truvia-engines/testing` feature is never compiled in.
//!
//! ## Process contract
//!
//! * Exit 0 on success; 1 on any failure (invalid configuration, unreachable dependency,
//!   rejected input, unhealthy server); 2 for command-line usage errors (clap).
//! * Logs go to **stderr** only (JSON lines by default, `TRUVIA_LOG_FORMAT=pretty` for text).
//!   stdout carries command output only, e.g. the single JSON object of
//!   `truvia admin bootstrap --json` or `truvia admin create-key --json`.
//! * Error messages name variables and rules, never secret values or URLs.

pub mod cli;
pub mod config;
pub mod healthcheck;

mod admin;
mod db;
mod migrate;
mod serve;
mod telemetry;

use std::process::ExitCode;

use clap::Parser as _;
use tracing::error;

use crate::cli::{AdminCommand, Cli, Command};
use crate::config::Env;

/// Parses the command line, runs the subcommand against the process environment and
/// returns the exit code.
pub fn run() -> ExitCode {
    let command = Cli::parse().into_command();
    let env = Env::process();
    if command == Command::Healthcheck {
        // No logging setup: the container runs this every few seconds, and the result is
        // the exit code plus one stderr line.
        return healthcheck::main(&env);
    }
    run_logged(&env, command)
}

/// Sets up logging from `TRUVIA_LOG_FORMAT` and `TRUVIA_LOG`, then runs `command`.
fn run_logged(env: &Env, command: Command) -> ExitCode {
    let name = command.name();
    let telemetry = match config::load_telemetry(env) {
        Ok(telemetry) => telemetry,
        Err(errors) => {
            // Logging is not set up yet: plain stderr.
            eprintln!("truvia {name}: {errors}");
            return ExitCode::FAILURE;
        }
    };
    if let Err(init_error) = telemetry::init(telemetry) {
        eprintln!("truvia {name}: could not set up logging: {init_error}");
        return ExitCode::FAILURE;
    }
    let outcome = match command {
        Command::Serve => serve::main(env),
        Command::Migrate => migrate::main(env),
        Command::Admin(AdminCommand::Bootstrap(args)) => admin::bootstrap_main(env, args),
        Command::Admin(AdminCommand::CreateKey(args)) => admin::create_key_main(env, args),
        Command::Admin(AdminCommand::RevokeKey(args)) => admin::revoke_key_main(env, &args),
        Command::Admin(AdminCommand::Purge(args)) => admin::purge_main(env, &args),
        Command::Healthcheck => {
            return healthcheck::main(env);
        }
    };
    match outcome {
        Ok(()) => ExitCode::SUCCESS,
        Err(failure) => {
            // `{:#}` joins the context chain: "could not connect ...: storage unavailable".
            error!(command = name, error = %format!("{failure:#}"), "truvia {name} failed");
            ExitCode::FAILURE
        }
    }
}
