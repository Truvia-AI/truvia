//! The built `truvia` binary end to end (docs/architecture.md §4.1, §13).
//!
//! * The CLI contract: help, version, usage errors (exit 2).
//! * `truvia healthcheck` exit codes without a server.
//! * Configuration errors name the variable and never echo a secret or URL; `migrate` never
//!   falls back to `TRUVIA_DATABASE_URL`.
//! * Against a fresh database on the `DATABASE_URL` cluster (superuser, as for
//!   `#[sqlx::test]`): `migrate` twice (idempotent), `admin bootstrap --json` (exactly one
//!   JSON object on stdout), `admin create-key --json` and `admin revoke-key` (the key works,
//!   then gets 401), `serve` (healthcheck, HTTP, graceful SIGTERM), `admin purge`,
//!   and the production refusal of a privileged database role. The database is dropped at
//!   the end, also when the test fails.
//!
//! Every child process starts from an empty environment (`env_clear`), so nothing from the
//! developer's shell or CI leaks in.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::BTreeSet;
use std::io::{BufRead as _, BufReader};
use std::process::{Child, Command, Output, Stdio};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde_json::{Value, json};

const BIN: &str = env!("CARGO_BIN_EXE_truvia");

/// 32 bytes, base64; distinctive so that a leak would be found in the logs.
const PEPPER: &str = "TUFSS0VSLXBlcHBlci0wMTIzNDU2Nzg5YWJjZGVmMDEyMw==";
/// 40 bytes of visible ASCII.
const TOKEN: &str = "inference-token-MARKER-0123456789abcdef";

fn truvia(args: &[&str], vars: &[(&str, &str)]) -> Output {
    Command::new(BIN)
        .args(args)
        .env_clear()
        .envs(vars.iter().copied())
        .output()
        .expect("the truvia binary runs")
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

/// A port on 127.0.0.1 that nothing listens on (bound, then released).
fn free_port() -> u16 {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    listener.local_addr().unwrap().port()
}

/// Every stderr line of a JSON-logging subcommand is one JSON object.
fn json_lines(stderr: &[u8]) -> Vec<Value> {
    text(stderr)
        .lines()
        .filter(|line| !line.trim().is_empty())
        .map(|line| {
            serde_json::from_str::<Value>(line)
                .unwrap_or_else(|_| panic!("stderr line is not JSON: {line}"))
        })
        .collect()
}

fn messages(lines: &[Value]) -> Vec<String> {
    lines
        .iter()
        .filter_map(|line| line["message"].as_str().map(str::to_owned))
        .collect()
}

#[test]
fn help_and_version() {
    let help = truvia(&["--help"], &[]);
    assert!(help.status.success());
    let stdout = text(&help.stdout);
    for subcommand in ["serve", "migrate", "healthcheck", "admin"] {
        assert!(
            stdout.contains(subcommand),
            "{subcommand} missing:\n{stdout}"
        );
    }
    assert!(help.stderr.is_empty());

    let admin = truvia(&["admin", "--help"], &[]);
    assert!(admin.status.success());
    let stdout = text(&admin.stdout);
    for command in ["bootstrap", "create-key", "revoke-key", "purge"] {
        assert!(stdout.contains(command), "{command} missing:\n{stdout}");
    }
    let create_key = truvia(&["admin", "create-key", "--help"], &[]);
    assert!(create_key.status.success());
    let stdout = text(&create_key.stdout);
    for flag in [
        "--tenant-id",
        "--project-id",
        "--key-name",
        "--expires-at",
        "--json",
    ] {
        assert!(stdout.contains(flag), "{flag} missing:\n{stdout}");
    }
    let revoke_key = truvia(&["admin", "revoke-key", "--help"], &[]);
    assert!(revoke_key.status.success());
    let stdout = text(&revoke_key.stdout);
    for flag in ["--tenant-id", "--project-id", "--key-id"] {
        assert!(stdout.contains(flag), "{flag} missing:\n{stdout}");
    }

    let bootstrap = truvia(&["admin", "bootstrap", "--help"], &[]);
    assert!(bootstrap.status.success());
    let stdout = text(&bootstrap.stdout);
    for flag in [
        "--tenant-name",
        "--project-name",
        "--environment",
        "--key-name",
        "--json",
    ] {
        assert!(stdout.contains(flag), "{flag} missing:\n{stdout}");
    }

    let version = truvia(&["--version"], &[]);
    assert!(version.status.success());
    assert_eq!(
        text(&version.stdout),
        format!("truvia {}\n", env!("CARGO_PKG_VERSION"))
    );
}

#[test]
fn usage_errors_exit_2() {
    for args in [
        &["admin", "bootstrap", "--tenant-name", "Acme"][..],
        &[
            "admin",
            "bootstrap",
            "--tenant-name",
            "A",
            "--project-name",
            "B",
            "--environment",
            "staging",
        ],
        &["admin", "purge", "--batch", "0"],
        &["deploy"],
        &["serve", "--port", "8080"],
    ] {
        let output = truvia(args, &[]);
        assert_eq!(output.status.code(), Some(2), "{args:?}");
        assert!(output.stdout.is_empty(), "{args:?}");
        assert!(!output.stderr.is_empty(), "{args:?}");
    }
}

#[test]
fn healthcheck_exits_1_when_nothing_listens() {
    let port = free_port();
    let addr = format!("127.0.0.1:{port}");
    let started = Instant::now();
    let output = truvia(&["healthcheck"], &[("TRUVIA_HTTP_ADDR", &addr)]);
    assert_eq!(output.status.code(), Some(1));
    assert!(started.elapsed() < Duration::from_secs(5));
    assert!(output.stdout.is_empty());
    let stderr = text(&output.stderr);
    assert_eq!(stderr.lines().count(), 1, "{stderr}");
    assert!(
        stderr.contains(&format!(
            "http://127.0.0.1:{port}/health/live is unreachable"
        )),
        "{stderr}"
    );

    // Only the port of TRUVIA_HTTP_ADDR counts: the probe always targets 127.0.0.1.
    let output = truvia(
        &["healthcheck"],
        &[("TRUVIA_HTTP_ADDR", &format!("0.0.0.0:{port}"))],
    );
    assert_eq!(output.status.code(), Some(1));

    let output = truvia(&["healthcheck"], &[("TRUVIA_HTTP_ADDR", "not-an-address")]);
    assert_eq!(output.status.code(), Some(1));
    let stderr = text(&output.stderr);
    assert!(stderr.contains("TRUVIA_HTTP_ADDR"), "{stderr}");
    assert!(!stderr.contains("not-an-address"), "{stderr}");
}

#[test]
fn configuration_errors_name_variables_without_echoing_values() {
    let output = truvia(
        &["serve"],
        &[
            ("TRUVIA_ENV", "development"),
            (
                "TRUVIA_DATABASE_URL",
                "postgres://u:dbpw-MARKER@127.0.0.1:1/x",
            ),
            ("TRUVIA_SECRET_PEPPER", "not-base64-MARKER!"),
            ("TRUVIA_INFERENCE_TOKEN", "short-MARKER"),
            ("TRUVIA_VERIFY_BASE_URL", "http://example.com/path-MARKER"),
            ("TRUVIA_ENGINES", "face_liveness=acme:thing"),
        ],
    );
    assert_eq!(output.status.code(), Some(1));
    assert!(output.stdout.is_empty());
    let stderr = text(&output.stderr);
    for expected in [
        "TRUVIA_SECRET_PEPPER must be valid base64",
        "TRUVIA_INFERENCE_TOKEN must be at least 32 bytes",
        "TRUVIA_VERIFY_BASE_URL must be a bare origin",
        "TRUVIA_ENGINES entry 1 names an unknown provider",
    ] {
        assert!(stderr.contains(expected), "{expected} missing:\n{stderr}");
    }
    assert!(!stderr.contains("MARKER"), "{stderr}");
    assert!(!stderr.contains("postgres://"), "{stderr}");
    // The default log format is JSON, on stderr.
    let lines = json_lines(&output.stderr);
    assert_eq!(lines.len(), 1, "{stderr}");
    assert_eq!(lines[0]["level"], "ERROR");
    assert_eq!(lines[0]["message"], "truvia serve failed");

    // Both forms of a secret.
    let output = truvia(
        &["admin", "purge"],
        &[
            (
                "TRUVIA_DATABASE_URL",
                "postgres://u:dbpw-MARKER@127.0.0.1:1/x",
            ),
            ("TRUVIA_DATABASE_URL_FILE", "/run/secrets/db"),
        ],
    );
    assert_eq!(output.status.code(), Some(1));
    let stderr = text(&output.stderr);
    assert!(
        stderr.contains("TRUVIA_DATABASE_URL and TRUVIA_DATABASE_URL_FILE are mutually exclusive"),
        "{stderr}"
    );
    assert!(!stderr.contains("MARKER"), "{stderr}");

    // An unreadable secret file: the path is not repeated.
    let output = truvia(
        &["admin", "purge"],
        &[("TRUVIA_DATABASE_URL_FILE", "/nonexistent/MARKER-path")],
    );
    assert_eq!(output.status.code(), Some(1));
    let stderr = text(&output.stderr);
    assert!(
        stderr.contains("TRUVIA_DATABASE_URL_FILE names a file that cannot be read"),
        "{stderr}"
    );
    assert!(!stderr.contains("MARKER"), "{stderr}");

    // A broken logging variable is reported before logging exists, on plain stderr.
    let output = truvia(&["migrate"], &[("TRUVIA_LOG_FORMAT", "xml")]);
    assert_eq!(output.status.code(), Some(1));
    assert_eq!(
        text(&output.stderr),
        "truvia migrate: invalid configuration: TRUVIA_LOG_FORMAT must be json or pretty\n"
    );
}

#[test]
fn migrate_never_falls_back_to_the_runtime_url() {
    let started = Instant::now();
    let output = truvia(
        &["migrate"],
        &[(
            "TRUVIA_DATABASE_URL",
            "postgres://u:dbpw-MARKER@127.0.0.1:1/x",
        )],
    );
    assert_eq!(output.status.code(), Some(1));
    // It fails on the missing variable instead of trying to connect anywhere.
    assert!(started.elapsed() < Duration::from_secs(5));
    let stderr = text(&output.stderr);
    assert!(
        stderr.contains(
            "TRUVIA_DATABASE_MIGRATION_URL (or TRUVIA_DATABASE_MIGRATION_URL_FILE) is required"
        ),
        "{stderr}"
    );
    assert!(!stderr.contains("MARKER"), "{stderr}");
}

/// A database created for this test on the `DATABASE_URL` cluster, dropped on drop.
struct TempDatabase {
    admin_url: String,
    name: String,
    url: String,
}

impl TempDatabase {
    fn create(runtime: &tokio::runtime::Runtime) -> Self {
        let admin_url = std::env::var("DATABASE_URL").expect(
            "DATABASE_URL must point at a PostgreSQL superuser (as for #[sqlx::test]) to run \
             the database tests of the truvia binary",
        );
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let name = format!("truvia_cli_{}_{nanos}", std::process::id());
        let mut url = url::Url::parse(&admin_url).unwrap();
        url.set_path(&format!("/{name}"));
        runtime.block_on(async {
            let pool = sqlx::PgPool::connect(&admin_url).await.unwrap();
            // The name is ours: lowercase letters, digits and underscores.
            sqlx::query(sqlx::AssertSqlSafe(format!("CREATE DATABASE {name}")))
                .execute(&pool)
                .await
                .unwrap();
            pool.close().await;
        });
        Self {
            admin_url,
            name,
            url: url.to_string(),
        }
    }

    /// The same database under a name that does not exist.
    fn missing_url(&self) -> String {
        let mut url = url::Url::parse(&self.url).unwrap();
        url.set_path(&format!("/{}_missing", self.name));
        url.to_string()
    }
}

impl Drop for TempDatabase {
    fn drop(&mut self) {
        let Ok(runtime) = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
        else {
            return;
        };
        runtime.block_on(async {
            if let Ok(pool) = sqlx::PgPool::connect(&self.admin_url).await {
                let drop = format!("DROP DATABASE IF EXISTS {} WITH (FORCE)", self.name);
                let _ = sqlx::query(sqlx::AssertSqlSafe(drop)).execute(&pool).await;
                pool.close().await;
            }
        });
    }
}

/// A child process that is killed if the test ends early.
struct Running(Option<Child>);

impl Running {
    fn pid(&self) -> u32 {
        self.0.as_ref().unwrap().id()
    }

    fn exited(&mut self) -> bool {
        self.0.as_mut().unwrap().try_wait().unwrap().is_some()
    }

    /// Waits for the process to exit on its own, killing it after `limit`.
    fn wait(mut self, limit: Duration) -> Output {
        let deadline = Instant::now() + limit;
        while !self.exited() && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(50));
        }
        let mut child = self.0.take().unwrap();
        if child.try_wait().unwrap().is_none() {
            let _ = child.kill();
        }
        child.wait_with_output().unwrap()
    }
}

impl Drop for Running {
    fn drop(&mut self) {
        if let Some(mut child) = self.0.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

fn spawn(args: &[&str], vars: &[(&str, &str)]) -> Running {
    let child = Command::new(BIN)
        .args(args)
        .env_clear()
        .envs(vars.iter().copied())
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("the truvia binary starts");
    Running(Some(child))
}

async fn get(url: &str, key: Option<&str>) -> (u16, Value) {
    let client = reqwest::Client::builder().no_proxy().build().unwrap();
    let mut request = client.get(url);
    if let Some(key) = key {
        request = request.bearer_auth(key);
    }
    let response = request.send().await.unwrap();
    let status = response.status().as_u16();
    assert!(response.headers().contains_key("x-request-id"));
    (status, response.json().await.unwrap())
}

async fn post(url: &str, key: &str, body: &Value) -> (u16, Value) {
    let client = reqwest::Client::builder().no_proxy().build().unwrap();
    let response = client
        .post(url)
        .bearer_auth(key)
        .json(body)
        .send()
        .await
        .unwrap();
    (response.status().as_u16(), response.json().await.unwrap())
}

fn is_prefixed_id(value: &Value, prefix: &str) -> bool {
    value.as_str().is_some_and(|id| {
        id.strip_prefix(prefix).is_some_and(|hex| {
            hex.len() == 32
                && hex
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        })
    })
}

#[test]
fn migrate_bootstrap_serve_and_purge_against_a_fresh_database() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let db = TempDatabase::create(&runtime);

    // An unknown database fails at once (no retry loop) and never prints the URL.
    let started = Instant::now();
    let output = truvia(
        &["migrate"],
        &[("TRUVIA_DATABASE_MIGRATION_URL", &db.missing_url())],
    );
    assert_eq!(output.status.code(), Some(1));
    assert!(started.elapsed() < Duration::from_secs(10));
    let stderr = text(&output.stderr);
    assert!(
        stderr.contains("could not connect to PostgreSQL with TRUVIA_DATABASE_MIGRATION_URL"),
        "{stderr}"
    );
    assert!(!stderr.contains("postgres://"), "{stderr}");

    // migrate applies every migration, then is a no-op.
    let migration_env = [("TRUVIA_DATABASE_MIGRATION_URL", db.url.as_str())];
    let first = truvia(&["migrate"], &migration_env);
    let stderr = text(&first.stderr);
    assert!(first.status.success(), "{stderr}");
    assert!(first.stdout.is_empty());
    let lines = json_lines(&first.stderr);
    let applied: Vec<&Value> = lines
        .iter()
        .filter(|line| line["message"] == "migration applied")
        .collect();
    assert_eq!(applied.len(), 4, "{stderr}");
    assert!(applied.iter().all(|line| line["version"].is_i64()));
    let summary = lines
        .iter()
        .find(|line| line["message"] == "migrations complete")
        .unwrap_or_else(|| panic!("no summary in:\n{stderr}"));
    assert_eq!(summary["applied"], 4);
    assert_eq!(summary["total"], 4);

    let second = truvia(&["migrate"], &migration_env);
    let stderr = text(&second.stderr);
    assert!(second.status.success(), "{stderr}");
    let lines = json_lines(&second.stderr);
    assert!(
        !messages(&lines).contains(&"migration applied".to_owned()),
        "{stderr}"
    );
    let summary = lines
        .iter()
        .find(|line| line["message"] == "database schema is up to date")
        .unwrap_or_else(|| panic!("no summary in:\n{stderr}"));
    assert_eq!(summary["applied"], 0);
    assert_eq!(summary["total"], 4);

    let recorded: i64 = runtime.block_on(async {
        let pool = sqlx::PgPool::connect(&db.url).await.unwrap();
        let count = sqlx::query_scalar("SELECT count(*) FROM _sqlx_migrations WHERE success")
            .fetch_one(&pool)
            .await
            .unwrap();
        pool.close().await;
        count
    });
    assert_eq!(recorded, 4);

    // admin bootstrap --json: exactly one JSON object on stdout, logs on stderr.
    let admin_env = [
        ("TRUVIA_DATABASE_URL", db.url.as_str()),
        ("TRUVIA_SECRET_PEPPER", PEPPER),
    ];
    let output = truvia(
        &[
            "admin",
            "bootstrap",
            "--tenant-name",
            "CLI Tenant",
            "--project-name",
            "CLI Project",
            "--environment",
            "test",
            "--json",
        ],
        &admin_env,
    );
    let stderr = text(&output.stderr);
    assert!(output.status.success(), "{stderr}");
    let stdout = text(&output.stdout);
    assert_eq!(stdout.lines().count(), 1, "{stdout}");
    let created: Value = serde_json::from_str(&stdout).expect("stdout is one JSON object");
    let keys: BTreeSet<&str> = created
        .as_object()
        .unwrap()
        .keys()
        .map(String::as_str)
        .collect();
    assert_eq!(
        keys,
        BTreeSet::from([
            "tenant_id",
            "project_id",
            "environment",
            "api_key_id",
            "api_key"
        ])
    );
    assert!(is_prefixed_id(&created["tenant_id"], "ten_"), "{created}");
    assert!(is_prefixed_id(&created["project_id"], "prj_"), "{created}");
    assert!(is_prefixed_id(&created["api_key_id"], "key_"), "{created}");
    assert_eq!(created["environment"], "test");
    let key = created["api_key"].as_str().unwrap().to_owned();
    let secret = key.strip_prefix("tvsk_test_").unwrap();
    assert_eq!(secret.len(), 43);
    assert!(secret.bytes().all(|b| b.is_ascii_alphanumeric()));
    assert!(!stderr.contains(&key), "the key must not be logged");
    let tenant_hex = created["tenant_id"]
        .as_str()
        .unwrap()
        .trim_start_matches("ten_")
        .to_owned();
    let tenants: i64 = runtime.block_on(async {
        let pool = sqlx::PgPool::connect(&db.url).await.unwrap();
        let count = sqlx::query_scalar(
            "SELECT count(*) FROM tenants WHERE replace(id::text, '-', '') = $1",
        )
        .bind(&tenant_hex)
        .fetch_one(&pool)
        .await
        .unwrap();
        pool.close().await;
        count
    });
    assert_eq!(tenants, 1);

    // admin create-key --json: another key for the same project, exactly one JSON object.
    let tenant_id = created["tenant_id"].as_str().unwrap().to_owned();
    let project_id = created["project_id"].as_str().unwrap().to_owned();
    let output = truvia(
        &[
            "admin",
            "create-key",
            "--tenant-id",
            &tenant_id,
            "--project-id",
            &project_id,
            "--key-name",
            "ci",
            "--expires-at",
            "2999-01-01T00:00:00Z",
            "--json",
        ],
        &admin_env,
    );
    let stderr = text(&output.stderr);
    assert!(output.status.success(), "{stderr}");
    let stdout = text(&output.stdout);
    assert_eq!(stdout.lines().count(), 1, "{stdout}");
    let second: Value = serde_json::from_str(&stdout).expect("stdout is one JSON object");
    let keys: BTreeSet<&str> = second
        .as_object()
        .unwrap()
        .keys()
        .map(String::as_str)
        .collect();
    assert_eq!(
        keys,
        BTreeSet::from([
            "tenant_id",
            "project_id",
            "environment",
            "api_key_id",
            "api_key",
            "expires_at"
        ])
    );
    assert_eq!(second["tenant_id"], created["tenant_id"]);
    assert_eq!(second["project_id"], created["project_id"]);
    assert_eq!(second["environment"], "test");
    assert_eq!(second["expires_at"], "2999-01-01T00:00:00Z");
    assert!(is_prefixed_id(&second["api_key_id"], "key_"), "{second}");
    let second_key = second["api_key"].as_str().unwrap().to_owned();
    let second_key_id = second["api_key_id"].as_str().unwrap().to_owned();
    assert!(second_key.starts_with("tvsk_test_") && second_key != key);
    assert!(!stderr.contains(&second_key), "the key must not be logged");
    // A past expiry and an unknown project fail with exit 1 and print nothing on stdout.
    let past = truvia(
        &[
            "admin",
            "create-key",
            "--tenant-id",
            &tenant_id,
            "--project-id",
            &project_id,
            "--expires-at",
            "2001-01-01T00:00:00Z",
        ],
        &admin_env,
    );
    assert_eq!(past.status.code(), Some(1));
    assert!(past.stdout.is_empty());
    assert!(
        text(&past.stderr).contains("create-key rejected: --expires-at must be in the future"),
        "{}",
        text(&past.stderr)
    );
    let unknown = truvia(
        &[
            "admin",
            "create-key",
            "--tenant-id",
            &tenant_id,
            "--project-id",
            "prj_00000000000000000000000000000001",
        ],
        &admin_env,
    );
    assert_eq!(unknown.status.code(), Some(1));
    assert!(unknown.stdout.is_empty());
    // A malformed id is a usage error.
    let malformed = truvia(
        &[
            "admin",
            "create-key",
            "--tenant-id",
            "acme",
            "--project-id",
            &project_id,
        ],
        &admin_env,
    );
    assert_eq!(malformed.status.code(), Some(2));

    // The text form shows the key once, with a warning.
    let output = truvia(
        &[
            "admin",
            "bootstrap",
            "--tenant-name",
            "CLI Tenant 2",
            "--project-name",
            "CLI Project",
            "--environment",
            "live",
            "--key-name",
            "ci",
        ],
        &admin_env,
    );
    assert!(output.status.success(), "{}", text(&output.stderr));
    let stdout = text(&output.stdout);
    assert!(stdout.contains("tvsk_live_"), "{stdout}");
    assert!(stdout.contains("shown only once"), "{stdout}");

    // Invalid input names the flag.
    let output = truvia(
        &[
            "admin",
            "bootstrap",
            "--tenant-name",
            "",
            "--project-name",
            "P",
            "--environment",
            "test",
            "--json",
        ],
        &admin_env,
    );
    assert_eq!(output.status.code(), Some(1));
    assert!(output.stdout.is_empty());
    let stderr = text(&output.stderr);
    assert!(
        stderr.contains("bootstrap rejected: --tenant-name"),
        "{stderr}"
    );

    // serve: healthy, answers HTTP, stops gracefully on SIGTERM.
    let port = free_port();
    let addr = format!("127.0.0.1:{port}");
    let inference = format!("http://127.0.0.1:{}", free_port());
    let mut server = spawn(
        &["serve"],
        &[
            ("TRUVIA_ENV", "development"),
            ("TRUVIA_HTTP_ADDR", &addr),
            ("TRUVIA_DATABASE_URL", &db.url),
            ("TRUVIA_SECRET_PEPPER", PEPPER),
            ("TRUVIA_INFERENCE_URL", &inference),
            ("TRUVIA_INFERENCE_TOKEN", TOKEN),
            ("TRUVIA_VERIFY_BASE_URL", "http://localhost:3001"),
            ("TRUVIA_ENGINES", "face_liveness=inference:face-liveness"),
        ],
    );
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        assert!(!server.exited(), "serve exited early");
        let probe = truvia(&["healthcheck"], &[("TRUVIA_HTTP_ADDR", &addr)]);
        if probe.status.success() {
            assert!(probe.stdout.is_empty() && probe.stderr.is_empty());
            break;
        }
        assert!(Instant::now() < deadline, "serve did not become live");
        std::thread::sleep(Duration::from_millis(100));
    }
    let base = format!("http://{addr}");
    runtime.block_on(async {
        let (status, live) = get(&format!("{base}/health/live"), None).await;
        assert_eq!(status, 200);
        assert_eq!(live["status"], "ok");
        assert_eq!(live["service"], "core-api");
        assert_eq!(live["version"], env!("CARGO_PKG_VERSION"));

        // Postgres is up; Redis is not configured; the inference service is down.
        let (status, ready) = get(&format!("{base}/health/ready"), None).await;
        assert_eq!(status, 200, "{ready}");
        assert_eq!(ready["status"], "degraded");
        assert_eq!(ready["checks"]["postgres"]["status"], "ok");
        assert_eq!(ready["checks"]["redis"]["error"], "not_configured");
        assert_eq!(ready["checks"]["inference"]["status"], "unavailable");

        let (status, engines) = get(&format!("{base}/v1/engines"), Some(&key)).await;
        assert_eq!(status, 200, "{engines}");
        let face = engines["data"]
            .as_array()
            .unwrap()
            .iter()
            .find(|engine| engine["kind"] == "face_liveness")
            .unwrap()
            .clone();
        assert_eq!(face["provider"]["id"], "inference:face-liveness");
        assert_eq!(face["availability"], "unavailable");

        // The key from create-key authenticates; once revoke-key ran, it gets 401.
        let (status, _) = get(&format!("{base}/v1/engines"), Some(&second_key)).await;
        assert_eq!(status, 200);
        let revoke_env = [("TRUVIA_DATABASE_URL", db.url.as_str())];
        let revoke = [
            "admin",
            "revoke-key",
            "--tenant-id",
            tenant_id.as_str(),
            "--project-id",
            project_id.as_str(),
            "--key-id",
            second_key_id.as_str(),
        ];
        let output = truvia(&revoke, &revoke_env);
        assert!(output.status.success(), "{}", text(&output.stderr));
        let stdout = text(&output.stdout);
        assert!(
            stdout.starts_with(&format!("Revoked API key {second_key_id} at ")),
            "{stdout}"
        );
        let (status, body) = get(&format!("{base}/v1/engines"), Some(&second_key)).await;
        assert_eq!(status, 401, "{body}");
        // Idempotent; the bootstrap key is untouched.
        let output = truvia(&revoke, &revoke_env);
        assert!(output.status.success(), "{}", text(&output.stderr));
        assert!(text(&output.stdout).contains("was already revoked"));
        let (status, _) = get(&format!("{base}/v1/engines"), Some(&key)).await;
        assert_eq!(status, 200);
        // An unknown key: exit 1 with a clear message.
        let output = truvia(
            &[
                "admin",
                "revoke-key",
                "--tenant-id",
                tenant_id.as_str(),
                "--project-id",
                project_id.as_str(),
                "--key-id",
                "key_00000000000000000000000000000001",
            ],
            &revoke_env,
        );
        assert_eq!(output.status.code(), Some(1));
        assert!(output.stdout.is_empty());
        assert!(
            text(&output.stderr).contains("no API key with that id"),
            "{}",
            text(&output.stderr)
        );

        let (status, unauthenticated) =
            get(&format!("{base}/v1/engines"), Some("tvsk_test_nope")).await;
        assert_eq!(status, 401);
        assert_eq!(unauthenticated["code"], "unauthenticated");

        let (status, policy) = post(
            &format!("{base}/v1/policies"),
            &key,
            &json!({"name": "CLI policy", "spec": {"checks": [{"engine": "face_liveness"}]}}),
        )
        .await;
        assert_eq!(status, 201, "{policy}");
        let (status, session) = post(
            &format!("{base}/v1/verification-sessions"),
            &key,
            &json!({"policy_id": policy["id"]}),
        )
        .await;
        assert_eq!(status, 201, "{session}");
        assert!(
            session["client"]["url"]
                .as_str()
                .unwrap()
                .starts_with("http://localhost:3001/s/tvcs_")
        );
    });

    terminate(&server);
    let output = server.wait(Duration::from_secs(20));
    let stderr = text(&output.stderr);
    assert_eq!(output.status.code(), Some(0), "{stderr}");
    assert!(output.stdout.is_empty(), "serve wrote to stdout");
    let lines = json_lines(&output.stderr);
    let listening = lines
        .iter()
        .find(|line| line["message"] == "truvia core-api listening")
        .unwrap_or_else(|| panic!("no startup line in:\n{stderr}"));
    assert_eq!(listening["env"], "development");
    assert_eq!(listening["addr"], addr);
    assert_eq!(
        listening["engines"],
        "face_liveness=inference:face-liveness"
    );
    assert_eq!(listening["redis_configured"], false);
    assert_eq!(listening["purge_interval_secs"], 3600);
    let messages = messages(&lines);
    assert!(
        messages.contains(&"shutdown requested".to_owned()),
        "{stderr}"
    );
    assert_eq!(
        messages.last().map(String::as_str),
        Some("shutdown complete")
    );
    // Request logs carry route templates, never raw paths.
    assert!(
        lines
            .iter()
            .any(|line| line["message"] == "request completed"
                && line["span"]["route"] == "/v1/verification-sessions"),
        "{stderr}"
    );
    for secret in [
        PEPPER,
        TOKEN,
        key.as_str(),
        second_key.as_str(),
        "postgres://",
        "tvcs_",
    ] {
        assert!(!stderr.contains(secret), "{secret} leaked into the logs");
    }

    // admin purge deletes the session once it is past its retention horizon.
    runtime.block_on(async {
        let pool = sqlx::PgPool::connect(&db.url).await.unwrap();
        sqlx::query("UPDATE verification_sessions SET purge_after = now() - interval '1 minute'")
            .execute(&pool)
            .await
            .unwrap();
        pool.close().await;
    });
    let purge_env = [("TRUVIA_DATABASE_URL", db.url.as_str())];
    let output = truvia(&["admin", "purge"], &purge_env);
    assert!(output.status.success(), "{}", text(&output.stderr));
    assert_eq!(
        text(&output.stdout),
        "Purged 1 session past its retention horizon.\n"
    );
    let output = truvia(&["admin", "purge", "--batch", "10"], &purge_env);
    assert!(output.status.success(), "{}", text(&output.stderr));
    assert_eq!(
        text(&output.stdout),
        "Purged 0 sessions past their retention horizon.\n"
    );

    // Production refuses a privileged role (this test connects as the superuser).
    let refused = spawn(
        &["serve"],
        &[
            ("TRUVIA_ENV", "production"),
            ("TRUVIA_HTTP_ADDR", &format!("127.0.0.1:{}", free_port())),
            ("TRUVIA_DATABASE_URL", &db.url),
            (
                "TRUVIA_REDIS_URL",
                &format!("redis://127.0.0.1:{}/0", free_port()),
            ),
            ("TRUVIA_SECRET_PEPPER", PEPPER),
            ("TRUVIA_INFERENCE_TOKEN", TOKEN),
            ("TRUVIA_VERIFY_BASE_URL", "https://verify.example.com"),
        ],
    )
    .wait(Duration::from_secs(30));
    let stderr = text(&refused.stderr);
    assert_eq!(refused.status.code(), Some(1), "{stderr}");
    assert!(
        stderr.contains(
            "refusing to start: the TRUVIA_DATABASE_URL role is a superuser or has BYPASSRLS"
        ),
        "{stderr}"
    );
}

fn terminate(running: &Running) {
    let status = Command::new("kill")
        .args(["-TERM", &running.pid().to_string()])
        .status()
        .unwrap();
    assert!(status.success());
}

#[test]
fn a_shutdown_signal_during_startup_stops_serve_at_once() {
    // Nothing listens on the database port, so serve keeps retrying the connection (30 s).
    let database_url = format!("postgres://truvia_app@127.0.0.1:{}/truvia", free_port());
    let mut server = spawn(
        &["serve"],
        &[
            ("TRUVIA_ENV", "development"),
            ("TRUVIA_HTTP_ADDR", &format!("127.0.0.1:{}", free_port())),
            ("TRUVIA_DATABASE_URL", &database_url),
            ("TRUVIA_SECRET_PEPPER", PEPPER),
            ("TRUVIA_INFERENCE_TOKEN", TOKEN),
            ("TRUVIA_VERIFY_BASE_URL", "http://localhost:3001"),
        ],
    );
    // Read stderr while the process runs: the retry warning proves that the startup is
    // under way, with the signal handlers installed.
    let stderr = server.0.as_mut().unwrap().stderr.take().unwrap();
    let (sender, lines) = std::sync::mpsc::channel::<String>();
    let reader = std::thread::spawn(move || {
        for line in BufReader::new(stderr).lines().map_while(Result::ok) {
            if sender.send(line).is_err() {
                break;
            }
        }
    });
    let mut log = Vec::new();
    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        let line = lines
            .recv_timeout(deadline.saturating_duration_since(Instant::now()))
            .unwrap_or_else(|_| panic!("no retry warning; stderr so far: {log:?}"));
        let retrying = line.contains("PostgreSQL is not reachable yet; retrying");
        log.push(line);
        if retrying {
            break;
        }
    }

    terminate(&server);
    let started = Instant::now();
    let output = server.wait(Duration::from_secs(10));
    let elapsed = started.elapsed();
    reader.join().unwrap();
    log.extend(lines.try_iter());
    let stderr = log.join("\n");
    assert!(elapsed < Duration::from_secs(5), "{stderr}");
    assert_eq!(output.status.code(), Some(0), "{stderr}");
    assert!(output.stdout.is_empty());
    let messages = messages(&json_lines(stderr.as_bytes()));
    assert!(
        messages.contains(&"shutdown requested".to_owned()),
        "{stderr}"
    );
    assert_eq!(
        messages.last().map(String::as_str),
        Some("stopped during startup"),
        "{stderr}"
    );
    assert!(!stderr.contains("postgres://"), "{stderr}");
}
