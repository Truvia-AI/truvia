//! A minimal in-memory Redis for the rate-limit and readiness tests, since no Redis runs in
//! this environment (docs/architecture.md §14).
//!
//! It speaks just enough RESP2 for `truvia_store::RateLimiter`:
//!
//! * `EVALSHA <sha1> 1 <key> <window_ms>` applies the fixed-window script's logic (a counter
//!   per key in a window anchored at its first hit) and replies `{count, ttl_ms}`;
//! * `PING` replies `PONG`;
//! * anything else (the connection handshake's `CLIENT SETINFO`) replies `OK`.
//!
//! It records the key of every hit, so tests can check exactly what was counted.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use secrecy::SecretString;
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinHandle;

#[derive(Default)]
struct State {
    /// Per key: the hits in the current window and when the window started.
    windows: HashMap<String, (i64, Instant)>,
    /// The key of every hit, in order.
    hits: Vec<String>,
}

/// The server; it stops accepting connections when dropped.
pub struct FakeRedis {
    url: SecretString,
    state: Arc<Mutex<State>>,
    server: JoinHandle<()>,
}

impl FakeRedis {
    /// Listens on an ephemeral port of 127.0.0.1.
    pub async fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = SecretString::from(format!("redis://{}/", listener.local_addr().unwrap()));
        let state = Arc::new(Mutex::new(State::default()));
        let shared = Arc::clone(&state);
        let server = tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                tokio::spawn(serve(stream, Arc::clone(&shared)));
            }
        });
        Self { url, state, server }
    }

    /// `redis://127.0.0.1:<port>/`.
    pub fn url(&self) -> &SecretString {
        &self.url
    }

    /// The key of every hit so far, in order (with the store's `truvia:rl:v1:` prefix).
    pub fn hits(&self) -> Vec<String> {
        self.state.lock().unwrap().hits.clone()
    }
}

impl Drop for FakeRedis {
    fn drop(&mut self) {
        self.server.abort();
    }
}

async fn serve(stream: TcpStream, state: Arc<Mutex<State>>) {
    let (read, mut write) = stream.into_split();
    let mut read = BufReader::new(read);
    while let Some(command) = read_command(&mut read).await {
        let reply = respond(&command, &state);
        if write.write_all(reply.as_bytes()).await.is_err() {
            return;
        }
    }
}

/// Reads one command (a RESP array of bulk strings); `None` at the end of the stream or on
/// anything else.
async fn read_command(read: &mut (impl AsyncBufRead + Unpin)) -> Option<Vec<String>> {
    let count: usize = read_line(read).await?.strip_prefix('*')?.parse().ok()?;
    let mut args = Vec::with_capacity(count);
    for _ in 0..count {
        let len: usize = read_line(read).await?.strip_prefix('$')?.parse().ok()?;
        let mut bytes = vec![0; len + 2];
        read.read_exact(&mut bytes).await.ok()?;
        bytes.truncate(len);
        args.push(String::from_utf8(bytes).ok()?);
    }
    Some(args)
}

async fn read_line(read: &mut (impl AsyncBufRead + Unpin)) -> Option<String> {
    let mut line = String::new();
    match read.read_line(&mut line).await {
        Ok(0) | Err(_) => None,
        Ok(_) => Some(line.trim_end().to_owned()),
    }
}

fn respond(command: &[String], state: &Mutex<State>) -> String {
    let name = command.first().map(|name| name.to_ascii_uppercase());
    match name.as_deref() {
        Some("PING") => "+PONG\r\n".to_owned(),
        Some("EVALSHA") => {
            // EVALSHA <sha1> 1 <key> <window_ms>
            let key = command.get(3);
            let window = command
                .get(4)
                .and_then(|ms| ms.parse().ok())
                .map(Duration::from_millis);
            let (Some("1"), Some(key), Some(window)) =
                (command.get(2).map(String::as_str), key, window)
            else {
                return "-ERR unexpected EVALSHA arguments\r\n".to_owned();
            };
            let mut state = state.lock().unwrap();
            state.hits.push(key.clone());
            let now = Instant::now();
            let (count, started) = state.windows.entry(key.clone()).or_insert((0, now));
            if now.duration_since(*started) >= window {
                *count = 0;
                *started = now;
            }
            *count += 1;
            let ttl_ms = window
                .saturating_sub(now.duration_since(*started))
                .as_millis();
            format!("*2\r\n:{count}\r\n:{ttl_ms}\r\n")
        }
        _ => "+OK\r\n".to_owned(),
    }
}
