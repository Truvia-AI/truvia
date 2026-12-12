//! `truvia admin bootstrap`, `create-key`, `revoke-key` and `purge` (docs/architecture.md
//! §4.1, §5.4, §10).
//!
//! They run without a full Core: bootstrap and create-key need only the database and the
//! pepper (`AdminService::new`), revoke-key and the purge only the database
//! (`ApiKeyRevoker::new`, `RetentionPurge::new`). Results go to stdout; logs go to stderr.

use std::io::{self, Write};

use anyhow::{Context as _, anyhow};
use serde::Serialize;
use truvia_core::{
    AdminService, ApiKeyRevoker, BootstrapInput, BootstrapResult, CoreError, CreateApiKeyInput,
    CreatedApiKey, RequestCtx, RetentionPurge, RevokedApiKey, parse_expires_at,
};
use truvia_domain::errors::FieldError;
use truvia_domain::tenancy::Environment;
use truvia_store::Store;

use crate::cli::{BootstrapArgs, CreateKeyArgs, PurgeArgs, RevokeKeyArgs};
use crate::config::{self, Env};
use crate::db;

/// Connections opened by the admin commands.
const ADMIN_MAX_CONNECTIONS: u32 = 2;

/// `truvia admin bootstrap`: creates a tenant, a project and an API key and prints them,
/// the plaintext key exactly once.
pub fn bootstrap_main(env: &Env, args: BootstrapArgs) -> anyhow::Result<()> {
    let config = config::load_bootstrap(env)?;
    let runtime = current_thread()?;
    let json = args.json;
    let input = BootstrapInput {
        tenant_name: args.tenant_name,
        project_name: args.project_name,
        environment: Environment::from(args.environment),
        key_name: args.key_name,
    };
    let result = runtime.block_on(async {
        let pool = db::connect_once(
            &config.database_url,
            ADMIN_MAX_CONNECTIONS,
            config::DATABASE_URL.name,
        )
        .await?;
        let store = Store::new(pool);
        let ctx = RequestCtx::generate();
        let result = AdminService::new(store.clone(), &config.pepper)
            .bootstrap(input, &ctx)
            .await;
        store.close().await;
        result.map_err(|error| bootstrap_error(&error))
    })?;
    // truvia-core logs "tenant bootstrapped" with the ids; the key goes to stdout only.
    let mut stdout = io::stdout().lock();
    write_bootstrap(&result, json, &mut stdout)
        .context("bootstrap succeeded, but writing its output failed")
}

/// `truvia admin create-key`: creates an API key for an existing project and prints it,
/// the plaintext key exactly once.
pub fn create_key_main(env: &Env, args: CreateKeyArgs) -> anyhow::Result<()> {
    let config = config::load_bootstrap(env)?;
    // Parsed before connecting, so a typo costs no database round trip.
    let expires_at = args
        .expires_at
        .as_deref()
        .map(parse_expires_at)
        .transpose()
        .map_err(|field| field_error("create-key", &[field]))?;
    let input = CreateApiKeyInput {
        tenant_id: args.tenant_id,
        project_id: args.project_id,
        key_name: args.key_name,
        expires_at,
    };
    let runtime = current_thread()?;
    let created = runtime.block_on(async {
        let pool = db::connect_once(
            &config.database_url,
            ADMIN_MAX_CONNECTIONS,
            config::DATABASE_URL.name,
        )
        .await?;
        let store = Store::new(pool);
        let ctx = RequestCtx::generate();
        let created = AdminService::new(store.clone(), &config.pepper)
            .create_api_key(input, &ctx)
            .await;
        store.close().await;
        created.map_err(|error| create_key_error(&error))
    })?;
    // truvia-core logs "api key created" with the ids; the key goes to stdout only.
    let mut stdout = io::stdout().lock();
    write_created_key(&created, args.json, &mut stdout)
        .context("the key was created, but writing it out failed")
}

/// `truvia admin revoke-key`: revokes an API key; succeeds when it already was revoked.
pub fn revoke_key_main(env: &Env, args: &RevokeKeyArgs) -> anyhow::Result<()> {
    let config = config::load_purge(env)?;
    let runtime = current_thread()?;
    let revoked = runtime.block_on(async {
        let pool = db::connect_once(
            &config.database_url,
            ADMIN_MAX_CONNECTIONS,
            config::DATABASE_URL.name,
        )
        .await?;
        let store = Store::new(pool);
        let ctx = RequestCtx::generate();
        let revoked = ApiKeyRevoker::new(store.clone())
            .revoke(args.tenant_id, args.project_id, args.key_id, &ctx)
            .await;
        store.close().await;
        revoked.map_err(|error| revoke_key_error(&error))
    })?;
    let mut stdout = io::stdout().lock();
    writeln!(stdout, "{}", revoke_summary(&revoked))
        .and_then(|()| stdout.flush())
        .context("writing the output failed")
}

/// `truvia admin purge`: one full retention purge pass.
pub fn purge_main(env: &Env, args: &PurgeArgs) -> anyhow::Result<()> {
    let config = config::load_purge(env)?;
    let runtime = current_thread()?;
    let purged = runtime.block_on(async {
        let pool = db::connect_once(
            &config.database_url,
            ADMIN_MAX_CONNECTIONS,
            config::DATABASE_URL.name,
        )
        .await?;
        let store = Store::new(pool);
        let ctx = RequestCtx::generate();
        let purged = RetentionPurge::new(store.clone())
            .purge_all(args.batch, &ctx)
            .await;
        store.close().await;
        purged.context("the retention purge failed")
    })?;
    // truvia-core logs the count when sessions were removed.
    let mut stdout = io::stdout().lock();
    writeln!(stdout, "{}", purge_summary(purged))
        .and_then(|()| stdout.flush())
        .context("writing the output failed")
}

fn current_thread() -> anyhow::Result<tokio::runtime::Runtime> {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .context("could not start the async runtime")
}

/// Validation problems name the offending flag; other errors stay value-free.
fn bootstrap_error(error: &CoreError) -> anyhow::Error {
    match error {
        CoreError::Validation(fields) => field_error("bootstrap", fields),
        other => anyhow!("bootstrap failed: {other}"),
    }
}

fn create_key_error(error: &CoreError) -> anyhow::Error {
    match error {
        CoreError::Validation(fields) => field_error("create-key", fields),
        CoreError::NotFound => {
            anyhow!("create-key failed: the tenant has no project with that id")
        }
        other => anyhow!("create-key failed: {other}"),
    }
}

fn revoke_key_error(error: &CoreError) -> anyhow::Error {
    match error {
        CoreError::NotFound => {
            anyhow!("revoke-key failed: that tenant's project has no API key with that id")
        }
        other => anyhow!("revoke-key failed: {other}"),
    }
}

/// `"<command> rejected: --flag rule; …"`.
fn field_error(command: &str, fields: &[FieldError]) -> anyhow::Error {
    let problems: Vec<String> = fields.iter().map(describe_field).collect();
    anyhow!("{command} rejected: {}", problems.join("; "))
}

fn describe_field(field: &FieldError) -> String {
    let flag = match field.field.as_str() {
        "tenant_name" => "--tenant-name",
        "project_name" => "--project-name",
        "key_name" => "--key-name",
        "expires_at" => "--expires-at",
        "environment" => "--environment",
        other => other,
    };
    format!("{flag} {}", field.message)
}

/// The `--json` document. Field order is the documented one.
#[derive(Serialize)]
struct BootstrapJson<'a> {
    tenant_id: String,
    project_id: String,
    environment: &'static str,
    api_key_id: String,
    api_key: &'a str,
}

/// Writes the result: exactly one JSON object and a newline with `json`, text otherwise.
fn write_bootstrap(result: &BootstrapResult, json: bool, out: &mut impl Write) -> io::Result<()> {
    if json {
        let document = BootstrapJson {
            tenant_id: result.tenant_id.to_string(),
            project_id: result.project_id.to_string(),
            environment: result.environment.as_str(),
            api_key_id: result.api_key_id.to_string(),
            api_key: result.api_key.expose_secret(),
        };
        serde_json::to_writer(&mut *out, &document)?;
        writeln!(out)?;
    } else {
        writeln!(out, "Created a tenant, a project and an API key.")?;
        writeln!(out)?;
        writeln!(out, "  tenant_id    {}", result.tenant_id)?;
        writeln!(out, "  project_id   {}", result.project_id)?;
        writeln!(out, "  environment  {}", result.environment)?;
        writeln!(out, "  api_key_id   {}", result.api_key_id)?;
        writeln!(out, "  api_key      {}", result.api_key.expose_secret())?;
        writeln!(out)?;
        writeln!(
            out,
            "Store the API key now, for example in a secret manager: it is shown only once \
             and cannot be recovered. Only its keyed hash is stored."
        )?;
    }
    out.flush()
}

/// The create-key `--json` document. Field order is the documented one.
#[derive(Serialize)]
struct CreatedKeyJson<'a> {
    tenant_id: String,
    project_id: String,
    environment: &'static str,
    api_key_id: String,
    api_key: &'a str,
    expires_at: Option<String>,
}

/// Writes a created key: exactly one JSON object and a newline with `json`, text otherwise.
fn write_created_key(created: &CreatedApiKey, json: bool, out: &mut impl Write) -> io::Result<()> {
    let expires_at = created.expires_at_rfc3339();
    if json {
        let document = CreatedKeyJson {
            tenant_id: created.tenant_id.to_string(),
            project_id: created.project_id.to_string(),
            environment: created.environment.as_str(),
            api_key_id: created.api_key_id.to_string(),
            api_key: created.api_key.expose_secret(),
            expires_at,
        };
        serde_json::to_writer(&mut *out, &document)?;
        writeln!(out)?;
    } else {
        writeln!(out, "Created an API key.")?;
        writeln!(out)?;
        writeln!(out, "  tenant_id    {}", created.tenant_id)?;
        writeln!(out, "  project_id   {}", created.project_id)?;
        writeln!(out, "  environment  {}", created.environment)?;
        writeln!(out, "  api_key_id   {}", created.api_key_id)?;
        writeln!(
            out,
            "  expires_at   {}",
            expires_at.as_deref().unwrap_or("never")
        )?;
        writeln!(out, "  api_key      {}", created.api_key.expose_secret())?;
        writeln!(out)?;
        writeln!(
            out,
            "Store the API key now, for example in a secret manager: it is shown only once \
             and cannot be recovered. Only its keyed hash is stored."
        )?;
    }
    out.flush()
}

fn revoke_summary(revoked: &RevokedApiKey) -> String {
    let at = revoked
        .revoked_at_rfc3339()
        .unwrap_or_else(|| "an unrepresentable time".to_owned());
    if revoked.newly_revoked {
        format!("Revoked API key {} at {at}.", revoked.api_key_id)
    } else {
        format!(
            "API key {} was already revoked at {at}; nothing changed.",
            revoked.api_key_id
        )
    }
}

fn purge_summary(purged: u64) -> String {
    if purged == 1 {
        "Purged 1 session past its retention horizon.".to_owned()
    } else {
        format!("Purged {purged} sessions past their retention horizon.")
    }
}

#[cfg(test)]
mod tests {
    use truvia_domain::credentials::ApiKey;
    use truvia_domain::errors::FieldErrorCode;
    use truvia_domain::ids::{ApiKeyId, ProjectId, TenantId};

    use super::*;

    fn result() -> BootstrapResult {
        BootstrapResult {
            tenant_id: TenantId::new(),
            project_id: ProjectId::new(),
            environment: Environment::Test,
            api_key_id: ApiKeyId::new(),
            api_key: ApiKey::generate(Environment::Test).unwrap(),
        }
    }

    #[test]
    fn json_output_is_exactly_one_object() {
        let result = result();
        let mut out = Vec::new();
        write_bootstrap(&result, true, &mut out).unwrap();
        let text = String::from_utf8(out).unwrap();
        assert!(text.ends_with('\n'));
        assert_eq!(text.matches('\n').count(), 1, "{text}");
        let value: serde_json::Value = serde_json::from_str(&text).unwrap();
        let object = value.as_object().unwrap();
        let keys: Vec<&str> = object.keys().map(String::as_str).collect();
        let mut expected = vec![
            "tenant_id",
            "project_id",
            "environment",
            "api_key_id",
            "api_key",
        ];
        expected.sort_unstable();
        let mut sorted = keys.clone();
        sorted.sort_unstable();
        assert_eq!(sorted, expected);
        assert_eq!(object["tenant_id"], result.tenant_id.to_string());
        assert_eq!(object["project_id"], result.project_id.to_string());
        assert_eq!(object["environment"], "test");
        assert_eq!(object["api_key_id"], result.api_key_id.to_string());
        assert_eq!(object["api_key"], result.api_key.expose_secret());
        assert!(text.starts_with(r#"{"tenant_id":"ten_"#), "{text}");
    }

    #[test]
    fn text_output_shows_the_key_once_with_a_warning() {
        let result = result();
        let mut out = Vec::new();
        write_bootstrap(&result, false, &mut out).unwrap();
        let text = String::from_utf8(out).unwrap();
        assert_eq!(text.matches(result.api_key.expose_secret()).count(), 1);
        assert!(text.contains(&result.tenant_id.to_string()));
        assert!(text.contains("shown only once"));
    }

    #[test]
    fn validation_errors_name_the_flags() {
        let error = bootstrap_error(&CoreError::Validation(vec![
            FieldError::new(
                "tenant_name",
                FieldErrorCode::TooLong,
                "must be 1 to 200 characters",
            ),
            FieldError::new("key_name", FieldErrorCode::Required, "is required"),
        ]));
        assert_eq!(
            error.to_string(),
            "bootstrap rejected: --tenant-name must be 1 to 200 characters; --key-name is required"
        );
        let error = bootstrap_error(&CoreError::Unavailable("database"));
        assert_eq!(error.to_string(), "bootstrap failed: database unavailable");
    }

    fn created_key(expires_at: Option<&str>) -> CreatedApiKey {
        let expires_at = expires_at.map(|at| parse_expires_at(at).unwrap());
        CreatedApiKey {
            tenant_id: TenantId::new(),
            project_id: ProjectId::new(),
            environment: Environment::Live,
            api_key_id: ApiKeyId::new(),
            api_key: ApiKey::generate(Environment::Live).unwrap(),
            expires_at,
        }
    }

    #[test]
    fn create_key_json_is_exactly_one_object_in_the_documented_order() {
        let created = created_key(None);
        let mut out = Vec::new();
        write_created_key(&created, true, &mut out).unwrap();
        let text = String::from_utf8(out).unwrap();
        assert_eq!(text.matches('\n').count(), 1, "{text}");
        let value: serde_json::Value = serde_json::from_str(&text).unwrap();
        assert_eq!(
            value,
            serde_json::json!({
                "tenant_id": created.tenant_id.to_string(),
                "project_id": created.project_id.to_string(),
                "environment": "live",
                "api_key_id": created.api_key_id.to_string(),
                "api_key": created.api_key.expose_secret(),
                "expires_at": null,
            })
        );
        let order = [
            "tenant_id",
            "project_id",
            "environment",
            "api_key_id",
            "api_key",
            "expires_at",
        ];
        let positions: Vec<usize> = order
            .iter()
            .map(|key| text.find(&format!("\"{key}\"")).unwrap())
            .collect();
        assert!(positions.windows(2).all(|pair| pair[0] < pair[1]), "{text}");
    }

    #[test]
    fn create_key_output_shows_the_expiry_and_the_key_once() {
        let created = created_key(Some("2030-06-01T02:00:00+02:00"));
        let mut out = Vec::new();
        write_created_key(&created, true, &mut out).unwrap();
        let value: serde_json::Value = serde_json::from_slice(&out).unwrap();
        assert_eq!(value["expires_at"], "2030-06-01T00:00:00Z");
        let mut out = Vec::new();
        write_created_key(&created, false, &mut out).unwrap();
        let text = String::from_utf8(out).unwrap();
        assert_eq!(text.matches(created.api_key.expose_secret()).count(), 1);
        assert!(text.contains("2030-06-01T00:00:00Z"));
        assert!(text.contains("shown only once"));
    }

    #[test]
    fn key_errors_name_flags_and_never_values() {
        let error = create_key_error(&CoreError::Validation(vec![FieldError::new(
            "expires_at",
            FieldErrorCode::OutOfRange,
            "must be in the future",
        )]));
        assert_eq!(
            error.to_string(),
            "create-key rejected: --expires-at must be in the future"
        );
        assert_eq!(
            create_key_error(&CoreError::NotFound).to_string(),
            "create-key failed: the tenant has no project with that id"
        );
        assert_eq!(
            revoke_key_error(&CoreError::NotFound).to_string(),
            "revoke-key failed: that tenant's project has no API key with that id"
        );
        let bad = parse_expires_at("next tuesday").unwrap_err();
        let error = field_error("create-key", &[bad]);
        assert!(
            error
                .to_string()
                .starts_with("create-key rejected: --expires-at must be an RFC 3339")
        );
        assert!(!error.to_string().contains("tuesday"));
    }

    #[test]
    fn revoke_summaries() {
        let at = parse_expires_at("2030-06-01T00:00:00Z").unwrap();
        let key = ApiKeyId::new();
        let mut revoked = RevokedApiKey {
            api_key_id: key,
            revoked_at: at,
            newly_revoked: true,
        };
        assert_eq!(
            revoke_summary(&revoked),
            format!("Revoked API key {key} at 2030-06-01T00:00:00Z.")
        );
        revoked.newly_revoked = false;
        assert_eq!(
            revoke_summary(&revoked),
            format!("API key {key} was already revoked at 2030-06-01T00:00:00Z; nothing changed.")
        );
    }

    #[test]
    fn purge_summary_counts() {
        assert_eq!(
            purge_summary(0),
            "Purged 0 sessions past their retention horizon."
        );
        assert_eq!(
            purge_summary(1),
            "Purged 1 session past its retention horizon."
        );
        assert_eq!(
            purge_summary(42),
            "Purged 42 sessions past their retention horizon."
        );
    }
}
