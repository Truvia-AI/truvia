//! The command line (docs/architecture.md §4.1). Arguments carry only what an operator types;
//! configuration comes from the environment (crate::config), so a broken variable for one
//! subcommand never breaks another.

use clap::{Args, Parser, Subcommand, ValueEnum};
use truvia_domain::ids::{ApiKeyId, ProjectId, TenantId};
use truvia_domain::tenancy::Environment;

/// Default `--batch` of `truvia admin purge` (sessions deleted per transaction).
pub const DEFAULT_PURGE_BATCH: u32 = 500;
/// Largest `--batch` of `truvia admin purge`.
pub const MAX_PURGE_BATCH: u32 = 10_000;

/// `truvia`.
#[derive(Debug, Parser)]
#[command(
    name = "truvia",
    version,
    about = "Truvia Core: the verification API server and its operator commands.",
    long_about = "Truvia Core: the verification API server and its operator commands.\n\n\
        Without a subcommand, `truvia` runs `serve`. Configuration comes from TRUVIA_* \
        environment variables (secrets may use TRUVIA_*_FILE instead); each subcommand \
        reads only the variables it needs. Logs go to stderr, so stdout carries only \
        command output."
)]
pub struct Cli {
    /// What to run; `serve` when omitted.
    #[command(subcommand)]
    pub command: Option<Command>,
}

impl Cli {
    /// The subcommand to run: `serve` when none was given.
    #[must_use]
    pub fn into_command(self) -> Command {
        self.command.unwrap_or(Command::Serve)
    }
}

/// The subcommands.
#[derive(Debug, Clone, PartialEq, Eq, Subcommand)]
pub enum Command {
    /// Run the HTTP API server (the default).
    #[command(
        after_help = "Reads every TRUVIA_* variable of docs/architecture.md §13. \
        Runs the row-level security self-check before listening and the periodic retention \
        purge while running. Stops gracefully on SIGTERM or SIGINT."
    )]
    Serve,
    /// Apply the database migrations as the owner role.
    #[command(
        after_help = "Reads TRUVIA_DATABASE_MIGRATION_URL (or _FILE) only; it never \
        falls back to TRUVIA_DATABASE_URL. Retries the connection for 30 s."
    )]
    Migrate,
    /// Probe the local server's liveness endpoint (the container HEALTHCHECK).
    #[command(after_help = "Reads TRUVIA_HTTP_ADDR only and requests \
        http://127.0.0.1:<its port>/health/live with a 2 s timeout. Exits 0 when the answer is \
        200 with status \"ok\", 1 otherwise.")]
    Healthcheck,
    /// Operator commands.
    #[command(subcommand)]
    Admin(AdminCommand),
}

impl Command {
    /// The subcommand's name for messages, e.g. `admin bootstrap`.
    #[must_use]
    pub const fn name(&self) -> &'static str {
        match self {
            Self::Serve => "serve",
            Self::Migrate => "migrate",
            Self::Healthcheck => "healthcheck",
            Self::Admin(AdminCommand::Bootstrap(_)) => "admin bootstrap",
            Self::Admin(AdminCommand::CreateKey(_)) => "admin create-key",
            Self::Admin(AdminCommand::RevokeKey(_)) => "admin revoke-key",
            Self::Admin(AdminCommand::Purge(_)) => "admin purge",
        }
    }
}

/// `truvia admin …`.
#[derive(Debug, Clone, PartialEq, Eq, Subcommand)]
pub enum AdminCommand {
    /// Create a tenant, a project and an API key; the key is printed once.
    #[command(
        after_help = "Reads TRUVIA_DATABASE_URL and TRUVIA_SECRET_PEPPER (or their \
        _FILE variants) only. With --json, stdout holds exactly one JSON object: \
        {\"tenant_id\",\"project_id\",\"environment\",\"api_key_id\",\"api_key\"}."
    )]
    Bootstrap(BootstrapArgs),
    /// Create another API key for an existing project; the key is printed once.
    #[command(
        after_help = "Reads TRUVIA_DATABASE_URL and TRUVIA_SECRET_PEPPER (or their \
        _FILE variants) only. The key is issued for the project's environment. Use it to \
        replace a leaked key (then revoke-key the old one) or to re-issue keys after the \
        pepper rotated. With --json, stdout holds exactly one JSON object: \
        {\"tenant_id\",\"project_id\",\"environment\",\"api_key_id\",\"api_key\",\"expires_at\"} \
        (expires_at is null or RFC 3339). Exits 1 when the project is not in the tenant."
    )]
    CreateKey(CreateKeyArgs),
    /// Revoke an API key at once; revoking a revoked key succeeds.
    #[command(
        after_help = "Reads TRUVIA_DATABASE_URL (or _FILE) only. Exits 0 when the key is \
        revoked, now or before; 1 when no such key is in that tenant's project."
    )]
    RevokeKey(RevokeKeyArgs),
    /// Run the retention purge once and print how many sessions were deleted.
    #[command(after_help = "Reads TRUVIA_DATABASE_URL (or _FILE) only.")]
    Purge(PurgeArgs),
}

/// `truvia admin bootstrap`.
#[derive(Debug, Clone, PartialEq, Eq, Args)]
pub struct BootstrapArgs {
    /// The tenant's display name (1 to 200 characters).
    #[arg(long, value_name = "NAME")]
    pub tenant_name: String,
    /// The project's display name (1 to 200 characters).
    #[arg(long, value_name = "NAME")]
    pub project_name: String,
    /// The project's environment; the API key is issued for it.
    #[arg(long, value_enum, value_name = "ENVIRONMENT")]
    pub environment: EnvironmentArg,
    /// The API key's display name (default: "default").
    #[arg(long, value_name = "NAME")]
    pub key_name: Option<String>,
    /// Print exactly one JSON object on stdout instead of text.
    #[arg(long)]
    pub json: bool,
}

/// `truvia admin create-key`.
#[derive(Debug, Clone, PartialEq, Eq, Args)]
pub struct CreateKeyArgs {
    /// The project's tenant, e.g. ten_0190f…
    #[arg(long, value_name = "ID")]
    pub tenant_id: TenantId,
    /// The project the key acts on, e.g. prj_0190f…
    #[arg(long, value_name = "ID")]
    pub project_id: ProjectId,
    /// The API key's display name (default: "default").
    #[arg(long, value_name = "NAME")]
    pub key_name: Option<String>,
    /// When the key stops authenticating, in RFC 3339 (e.g. 2030-06-01T00:00:00Z); it
    /// must be in the future. Default: never.
    #[arg(long, value_name = "RFC3339")]
    pub expires_at: Option<String>,
    /// Print exactly one JSON object on stdout instead of text.
    #[arg(long)]
    pub json: bool,
}

/// `truvia admin revoke-key`.
#[derive(Debug, Clone, PartialEq, Eq, Args)]
pub struct RevokeKeyArgs {
    /// The key's tenant, e.g. ten_0190f…
    #[arg(long, value_name = "ID")]
    pub tenant_id: TenantId,
    /// The key's project, e.g. prj_0190f…
    #[arg(long, value_name = "ID")]
    pub project_id: ProjectId,
    /// The key to revoke, e.g. key_0190f…
    #[arg(long, value_name = "ID")]
    pub key_id: ApiKeyId,
}

/// `--environment`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum EnvironmentArg {
    /// Integration testing (`tvsk_test_` keys).
    Test,
    /// Production traffic (`tvsk_live_` keys).
    Live,
}

impl From<EnvironmentArg> for Environment {
    fn from(value: EnvironmentArg) -> Self {
        match value {
            EnvironmentArg::Test => Self::Test,
            EnvironmentArg::Live => Self::Live,
        }
    }
}

/// `truvia admin purge`.
#[derive(Debug, Clone, PartialEq, Eq, Args)]
pub struct PurgeArgs {
    /// Sessions deleted per transaction (1 to 10000).
    #[arg(
        long,
        value_name = "N",
        default_value_t = DEFAULT_PURGE_BATCH,
        value_parser = clap::value_parser!(u32).range(1..=i64::from(MAX_PURGE_BATCH)),
    )]
    pub batch: u32,
}

#[cfg(test)]
mod tests {
    use clap::CommandFactory as _;
    use clap::error::ErrorKind;

    use super::*;

    fn parse(args: &[&str]) -> Result<Command, clap::Error> {
        Cli::try_parse_from(std::iter::once("truvia").chain(args.iter().copied()))
            .map(Cli::into_command)
    }

    #[test]
    fn the_command_definition_is_consistent() {
        Cli::command().debug_assert();
    }

    #[test]
    fn no_subcommand_means_serve() {
        assert_eq!(parse(&[]).unwrap(), Command::Serve);
        assert_eq!(parse(&["serve"]).unwrap(), Command::Serve);
        assert_eq!(parse(&["migrate"]).unwrap(), Command::Migrate);
        assert_eq!(parse(&["healthcheck"]).unwrap(), Command::Healthcheck);
    }

    #[test]
    fn bootstrap_arguments() {
        let command = parse(&[
            "admin",
            "bootstrap",
            "--tenant-name",
            "Acme",
            "--project-name",
            "Web",
            "--environment",
            "test",
        ])
        .unwrap();
        assert_eq!(
            command,
            Command::Admin(AdminCommand::Bootstrap(BootstrapArgs {
                tenant_name: "Acme".to_owned(),
                project_name: "Web".to_owned(),
                environment: EnvironmentArg::Test,
                key_name: None,
                json: false,
            }))
        );
        assert_eq!(command.name(), "admin bootstrap");

        let command = parse(&[
            "admin",
            "bootstrap",
            "--tenant-name=Acme",
            "--project-name=Web",
            "--environment=live",
            "--key-name",
            "ci",
            "--json",
        ])
        .unwrap();
        let Command::Admin(AdminCommand::Bootstrap(args)) = command else {
            panic!("expected bootstrap");
        };
        assert_eq!(args.environment, EnvironmentArg::Live);
        assert_eq!(Environment::from(args.environment), Environment::Live);
        assert_eq!(args.key_name.as_deref(), Some("ci"));
        assert!(args.json);
    }

    #[test]
    fn bootstrap_usage_errors() {
        let missing = parse(&["admin", "bootstrap", "--tenant-name", "Acme"]).unwrap_err();
        assert_eq!(missing.kind(), ErrorKind::MissingRequiredArgument);
        let bad_environment = parse(&[
            "admin",
            "bootstrap",
            "--tenant-name",
            "Acme",
            "--project-name",
            "Web",
            "--environment",
            "staging",
        ])
        .unwrap_err();
        assert_eq!(bad_environment.kind(), ErrorKind::InvalidValue);
        assert_eq!(missing.exit_code(), 2);
    }

    #[test]
    fn create_key_arguments() {
        let tenant = TenantId::new();
        let project = ProjectId::new();
        let (t, p) = (tenant.to_string(), project.to_string());
        let command =
            parse(&["admin", "create-key", "--tenant-id", &t, "--project-id", &p]).unwrap();
        assert_eq!(
            command,
            Command::Admin(AdminCommand::CreateKey(CreateKeyArgs {
                tenant_id: tenant,
                project_id: project,
                key_name: None,
                expires_at: None,
                json: false,
            }))
        );
        assert_eq!(command.name(), "admin create-key");
        let command = parse(&[
            "admin",
            "create-key",
            "--tenant-id",
            &t,
            "--project-id",
            &p,
            "--key-name",
            "ci",
            "--expires-at",
            "2030-06-01T00:00:00Z",
            "--json",
        ])
        .unwrap();
        let Command::Admin(AdminCommand::CreateKey(args)) = command else {
            panic!("expected create-key");
        };
        assert_eq!(args.key_name.as_deref(), Some("ci"));
        assert_eq!(args.expires_at.as_deref(), Some("2030-06-01T00:00:00Z"));
        assert!(args.json);

        // Ids are checked by clap: a usage error (exit 2).
        let error =
            parse(&["admin", "create-key", "--tenant-id", &p, "--project-id", &p]).unwrap_err();
        assert_eq!(error.kind(), ErrorKind::ValueValidation);
        assert_eq!(error.exit_code(), 2);
        let error = parse(&["admin", "create-key", "--tenant-id", &t]).unwrap_err();
        assert_eq!(error.kind(), ErrorKind::MissingRequiredArgument);
    }

    #[test]
    fn revoke_key_arguments() {
        let (tenant, project, key) = (TenantId::new(), ProjectId::new(), ApiKeyId::new());
        let command = parse(&[
            "admin",
            "revoke-key",
            "--tenant-id",
            &tenant.to_string(),
            "--project-id",
            &project.to_string(),
            "--key-id",
            &key.to_string(),
        ])
        .unwrap();
        assert_eq!(
            command,
            Command::Admin(AdminCommand::RevokeKey(RevokeKeyArgs {
                tenant_id: tenant,
                project_id: project,
                key_id: key,
            }))
        );
        assert_eq!(command.name(), "admin revoke-key");
        let error = parse(&[
            "admin",
            "revoke-key",
            "--tenant-id",
            &tenant.to_string(),
            "--project-id",
            &project.to_string(),
        ])
        .unwrap_err();
        assert_eq!(error.kind(), ErrorKind::MissingRequiredArgument);
        let error = parse(&[
            "admin",
            "revoke-key",
            "--tenant-id",
            &tenant.to_string(),
            "--project-id",
            &project.to_string(),
            "--key-id",
            "key_nothex",
        ])
        .unwrap_err();
        assert_eq!(error.kind(), ErrorKind::ValueValidation);
    }

    #[test]
    fn purge_arguments() {
        assert_eq!(
            parse(&["admin", "purge"]).unwrap(),
            Command::Admin(AdminCommand::Purge(PurgeArgs { batch: 500 }))
        );
        assert_eq!(
            parse(&["admin", "purge", "--batch", "10000"]).unwrap(),
            Command::Admin(AdminCommand::Purge(PurgeArgs { batch: 10_000 }))
        );
        for bad in ["0", "10001", "-1", "many"] {
            let error = parse(&["admin", "purge", "--batch", bad]).unwrap_err();
            assert!(
                matches!(
                    error.kind(),
                    ErrorKind::ValueValidation
                        | ErrorKind::InvalidValue
                        | ErrorKind::UnknownArgument
                ),
                "{bad}: {:?}",
                error.kind()
            );
        }
        assert_eq!(parse(&["admin", "purge"]).unwrap().name(), "admin purge");
    }

    #[test]
    fn unknown_subcommands_and_arguments_are_rejected() {
        assert_eq!(
            parse(&["deploy"]).unwrap_err().kind(),
            ErrorKind::InvalidSubcommand
        );
        assert_eq!(
            parse(&["serve", "--port", "1"]).unwrap_err().kind(),
            ErrorKind::UnknownArgument
        );
        assert_eq!(
            parse(&["admin"]).unwrap_err().kind(),
            ErrorKind::DisplayHelpOnMissingArgumentOrSubcommand
        );
    }

    #[test]
    fn help_and_version() {
        assert_eq!(
            parse(&["--help"]).unwrap_err().kind(),
            ErrorKind::DisplayHelp
        );
        assert_eq!(
            parse(&["--version"]).unwrap_err().kind(),
            ErrorKind::DisplayVersion
        );
        let help = Cli::command().render_long_help().to_string();
        for subcommand in ["serve", "migrate", "healthcheck", "admin"] {
            assert!(
                help.contains(subcommand),
                "{subcommand} missing from:\n{help}"
            );
        }
    }
}
