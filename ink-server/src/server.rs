//! TCP Server Daemon for Ink Wire Protocol (IWP/2.0).

use anyhow::{Context, Result};
use ed25519_dalek::{Verifier, VerifyingKey};
use futures_util::{SinkExt, StreamExt};
use ink_core::{auth::Role, record::compute_record_hash, segment::now_micros, Store};
use ink_proto::{
    compute_auth_digest, AppendChallengeMsg, AppendCommitMsg, AppendInitMsg, AuthFailMsg,
    AuthOkMsg, AuthRespMsg, ChallengeMsg, ErrorCode, FrameCodec, FrameType, HelloReqMsg,
    ProofRespMsg, QueryCompleteMsg, QueryReqMsg, RowDataMsg, RowHeaderMsg, TreeHeadRespMsg,
    CURRENT_VERSION,
};
use ink_query::query_authenticated;
use rand_core::{OsRng, RngCore};
use std::collections::HashMap;
use std::io::BufReader;
use std::net::SocketAddr;
use std::path::Path;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context as TaskContext, Poll};
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Mutex, Notify, RwLock, Semaphore};
use tokio_rustls::TlsAcceptor;
use tokio_util::codec::Framed;

/// Stream wrapper supporting both plain TCP and TLS-encrypted TCP connections.
enum ServerStream {
    Plain(TcpStream),
    Tls(Box<tokio_rustls::server::TlsStream<TcpStream>>),
}

impl AsyncRead for ServerStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            ServerStream::Plain(s) => Pin::new(s).poll_read(cx, buf),
            ServerStream::Tls(s) => Pin::new(s.as_mut()).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for ServerStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        match self.get_mut() {
            ServerStream::Plain(s) => Pin::new(s).poll_write(cx, buf),
            ServerStream::Tls(s) => Pin::new(s.as_mut()).poll_write(cx, buf),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            ServerStream::Plain(s) => Pin::new(s).poll_flush(cx),
            ServerStream::Tls(s) => Pin::new(s.as_mut()).poll_flush(cx),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            ServerStream::Plain(s) => Pin::new(s).poll_shutdown(cx),
            ServerStream::Tls(s) => Pin::new(s.as_mut()).poll_shutdown(cx),
        }
    }
}

/// Load a PEM certificate chain and private key into a `TlsAcceptor`, returning the
/// acceptor and the BLAKE3 hash of the leaf DER certificate.
pub fn load_tls_config(cert_path: &Path, key_path: &Path) -> Result<(TlsAcceptor, [u8; 32])> {
    let cert_file = std::fs::File::open(cert_path)
        .with_context(|| format!("Failed to open TLS certificate {:?}", cert_path))?;
    let mut cert_reader = BufReader::new(cert_file);
    let certs: Vec<rustls_pki_types::CertificateDer<'static>> =
        rustls_pemfile::certs(&mut cert_reader)
            .collect::<std::result::Result<Vec<_>, _>>()
            .with_context(|| format!("Failed to parse TLS certificates from {:?}", cert_path))?;
    if certs.is_empty() {
        anyhow::bail!("No certificates found in {:?}", cert_path);
    }
    let cert_hash = *blake3::hash(certs[0].as_ref()).as_bytes();

    let key_file = std::fs::File::open(key_path)
        .with_context(|| format!("Failed to open TLS private key {:?}", key_path))?;
    let mut key_reader = BufReader::new(key_file);
    let key = rustls_pemfile::private_key(&mut key_reader)
        .with_context(|| format!("Failed to parse TLS private key from {:?}", key_path))?
        .ok_or_else(|| anyhow::anyhow!("No private key found in {:?}", key_path))?;

    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let server_config = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .context("Failed to configure TLS protocol versions")?
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .context("Failed to configure TLS server certificate and key")?;

    Ok((TlsAcceptor::from(Arc::new(server_config)), cert_hash))
}

/// Active reservation lease for a remote two-step signed append.
#[derive(Debug, Clone)]
struct AppendLease {
    _lease_token: [u8; 16],
    table_name: String,
    author: [u8; 32],
    record_id: u64,
    timestamp_us: i64,
    _canonical_record_hash: [u8; 32],
    data: Vec<u8>,
    expires_at: Instant,
}

/// Token bucket and failure lockout tracker per IP address.
struct IpTracker {
    last_attempt: Instant,
    tokens: f64,
    failed_handshakes: u32,
    blocked_until: Option<Instant>,
}

impl IpTracker {
    fn new() -> Self {
        Self {
            last_attempt: Instant::now(),
            tokens: 20.0,
            failed_handshakes: 0,
            blocked_until: None,
        }
    }

    fn check_allowed(&mut self) -> Result<(), ErrorCode> {
        let now = Instant::now();
        if let Some(until) = self.blocked_until {
            if now < until {
                return Err(ErrorCode::IpBlocked);
            } else {
                self.blocked_until = None;
                self.failed_handshakes = 0;
            }
        }

        let elapsed = now.duration_since(self.last_attempt).as_secs_f64();
        self.last_attempt = now;
        self.tokens = (self.tokens + elapsed * (20.0 / 60.0)).min(20.0);

        if self.tokens < 1.0 {
            return Err(ErrorCode::RateLimited);
        }
        self.tokens -= 1.0;
        Ok(())
    }

    fn record_failed_handshake(&mut self) {
        self.failed_handshakes = self.failed_handshakes.saturating_add(1);
        if self.failed_handshakes >= 5 {
            // 15-minute ban
            self.blocked_until = Some(Instant::now() + Duration::from_secs(15 * 60));
        }
    }

    fn record_successful_handshake(&mut self) {
        self.failed_handshakes = 0;
    }
}

const DEFAULT_MAX_AUTH_CONNS: usize = 1024;
const DEFAULT_MAX_CONNS_PER_IP: usize = 32;
const DEFAULT_IDLE_TIMEOUT: Duration = Duration::from_secs(120);
const MAX_GLOBAL_LEASES: usize = 4096;
const MAX_SESSION_LEASES: usize = 16;
const MAX_RATE_LIMITER_IPS: usize = 65_536;
const RATE_LIMITER_IDLE_TTL: Duration = Duration::from_secs(15 * 60);
const DEFAULT_MAX_QUERY_ROWS: usize = 10_000;
const DEFAULT_QUERY_TIMEOUT: Duration = Duration::from_secs(30);

struct LeaseStore {
    leases: HashMap<[u8; 16], AppendLease>,
    next_reserved_id: Option<u64>,
    pending_table_hashes: HashMap<String, [u8; 32]>,
}

impl LeaseStore {
    fn new() -> Self {
        Self {
            leases: HashMap::new(),
            next_reserved_id: None,
            pending_table_hashes: HashMap::new(),
        }
    }

    fn prune_expired(&mut self, now: Instant) {
        self.leases.retain(|_, lease| now <= lease.expires_at);
        if self.leases.is_empty() {
            self.next_reserved_id = None;
            self.pending_table_hashes.clear();
        }
    }
}

fn sanitize_log(input: &str) -> String {
    input
        .chars()
        .take(256)
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect()
}

fn prune_rate_limiter(
    limiter: &mut HashMap<std::net::IpAddr, IpTracker>,
    now: Instant,
    max_entries: usize,
) {
    limiter.retain(|_, tracker| {
        let blocked = tracker.blocked_until.is_some_and(|until| now < until);
        blocked || now.duration_since(tracker.last_attempt) < RATE_LIMITER_IDLE_TTL
    });
    if limiter.len() >= max_entries {
        if let Some(oldest_ip) = limiter
            .iter()
            .min_by_key(|(_, t)| t.last_attempt)
            .map(|(ip, _)| *ip)
        {
            limiter.remove(&oldest_ip);
        }
    }
}

struct IpConnGuard {
    ip: std::net::IpAddr,
    counts: Arc<Mutex<HashMap<std::net::IpAddr, usize>>>,
}

impl Drop for IpConnGuard {
    fn drop(&mut self) {
        if let Ok(mut map) = self.counts.try_lock() {
            if let Some(cnt) = map.get_mut(&self.ip) {
                if *cnt <= 1 {
                    map.remove(&self.ip);
                } else {
                    *cnt -= 1;
                }
            }
        }
    }
}

/// Ink TCP server daemon instance.
pub struct TcpDaemon {
    store: Arc<RwLock<Store>>,
    leases: Arc<Mutex<LeaseStore>>,
    commit_notify: Arc<Notify>,
    rate_limiter: Arc<Mutex<HashMap<std::net::IpAddr, IpTracker>>>,
    ip_conns: Arc<Mutex<HashMap<std::net::IpAddr, usize>>>,
    bind_addr: String,
    max_unauth_conns: usize,
    max_auth_conns: usize,
    max_conns_per_ip: usize,
    idle_timeout: Duration,
    max_query_rows: usize,
    query_timeout: Duration,
    tls: Option<(TlsAcceptor, [u8; 32])>,
}

impl TcpDaemon {
    /// Construct a new TCP daemon bound to `bind_addr`.
    pub fn new(store: Store, bind_addr: String, max_unauth_conns: usize) -> Self {
        Self {
            store: Arc::new(RwLock::new(store)),
            leases: Arc::new(Mutex::new(LeaseStore::new())),
            commit_notify: Arc::new(Notify::new()),
            rate_limiter: Arc::new(Mutex::new(HashMap::new())),
            ip_conns: Arc::new(Mutex::new(HashMap::new())),
            bind_addr,
            max_unauth_conns,
            max_auth_conns: DEFAULT_MAX_AUTH_CONNS,
            max_conns_per_ip: DEFAULT_MAX_CONNS_PER_IP,
            idle_timeout: DEFAULT_IDLE_TIMEOUT,
            max_query_rows: DEFAULT_MAX_QUERY_ROWS,
            query_timeout: DEFAULT_QUERY_TIMEOUT,
            tls: None,
        }
    }

    /// Configure maximum rows returned and execution timeout per remote query.
    pub fn with_query_limits(mut self, max_query_rows: usize, query_timeout: Duration) -> Self {
        self.max_query_rows = max_query_rows;
        self.query_timeout = query_timeout;
        self
    }

    /// Configure authenticated connection, per-IP connection, and idle timeout limits.
    pub fn with_limits(
        mut self,
        max_auth_conns: usize,
        max_conns_per_ip: usize,
        idle_timeout: Duration,
    ) -> Self {
        self.max_auth_conns = max_auth_conns;
        self.max_conns_per_ip = max_conns_per_ip;
        self.idle_timeout = idle_timeout;
        self
    }

    /// Enable TLS encryption on this daemon using the given acceptor and leaf certificate hash.
    pub fn with_tls(mut self, acceptor: TlsAcceptor, cert_hash: [u8; 32]) -> Self {
        self.tls = Some((acceptor, cert_hash));
        self
    }

    /// Bind to address, spawn the accept loop in a background task, and return the local `SocketAddr` and handle.
    pub async fn start(
        store: Store,
        bind_addr: &str,
        max_unauth_conns: usize,
    ) -> Result<(SocketAddr, tokio::task::JoinHandle<Result<()>>)> {
        Self::start_with_tls(store, bind_addr, max_unauth_conns, None).await
    }

    /// Bind to address with optional TLS, spawn the accept loop, and return the local `SocketAddr` and handle.
    pub async fn start_with_tls(
        store: Store,
        bind_addr: &str,
        max_unauth_conns: usize,
        tls: Option<(TlsAcceptor, [u8; 32])>,
    ) -> Result<(SocketAddr, tokio::task::JoinHandle<Result<()>>)> {
        let mut daemon = Self::new(store, bind_addr.to_string(), max_unauth_conns);
        if let Some((acceptor, cert_hash)) = tls {
            daemon = daemon.with_tls(acceptor, cert_hash);
        }
        daemon.start_configured().await
    }

    /// Bind this configured daemon and spawn its accept loop in a background task.
    pub async fn start_configured(
        self,
    ) -> Result<(SocketAddr, tokio::task::JoinHandle<Result<()>>)> {
        let listener = TcpListener::bind(&self.bind_addr)
            .await
            .with_context(|| format!("Failed to bind TCP listener to {}", self.bind_addr))?;
        let local_addr = listener.local_addr()?;
        let daemon = Arc::new(self);
        let handle = tokio::spawn(async move { daemon.run_with_listener(listener).await });
        Ok((local_addr, handle))
    }

    /// Run the server accept loop using a pre-bound listener.
    pub async fn run_with_listener(&self, listener: TcpListener) -> Result<()> {
        let unauth_sem = Arc::new(Semaphore::new(self.max_unauth_conns));
        let auth_sem = Arc::new(Semaphore::new(self.max_auth_conns));

        let leases_cleanup = self.leases.clone();
        let notify_cleanup = self.commit_notify.clone();
        let limiter_cleanup = self.rate_limiter.clone();
        tokio::spawn(async move {
            let mut interval = tokio::time::interval(Duration::from_secs(5));
            loop {
                interval.tick().await;
                let now = Instant::now();
                let mut guard = leases_cleanup.lock().await;
                let prev_len = guard.leases.len();
                guard.prune_expired(now);
                if guard.leases.len() < prev_len {
                    notify_cleanup.notify_waiters();
                }
                drop(guard);
                prune_rate_limiter(
                    &mut *limiter_cleanup.lock().await,
                    now,
                    MAX_RATE_LIMITER_IPS,
                );
            }
        });

        loop {
            let (stream, peer_addr) = match listener.accept().await {
                Ok(res) => res,
                Err(e) => {
                    eprintln!("Accept error: {}", e);
                    continue;
                }
            };
            let _ = stream.set_nodelay(true);

            let ip_guard = {
                let mut counts = self.ip_conns.lock().await;
                let entry = counts.entry(peer_addr.ip()).or_insert(0);
                if *entry >= self.max_conns_per_ip {
                    drop(stream);
                    continue;
                }
                *entry += 1;
                IpConnGuard {
                    ip: peer_addr.ip(),
                    counts: self.ip_conns.clone(),
                }
            };

            let permit = match unauth_sem.clone().try_acquire_owned() {
                Ok(p) => p,
                Err(_) => {
                    eprintln!(
                        "Max concurrent unauthenticated connections reached; dropping {}",
                        peer_addr
                    );
                    drop(ip_guard);
                    drop(stream);
                    continue;
                }
            };

            let store_clone = self.store.clone();
            let leases_clone = self.leases.clone();
            let commit_notify_clone = self.commit_notify.clone();
            let rate_limiter_clone = self.rate_limiter.clone();
            let auth_sem_clone = auth_sem.clone();
            let idle_timeout = self.idle_timeout;
            let max_query_rows = self.max_query_rows;
            let query_timeout = self.query_timeout;
            let tls_clone = self.tls.clone();

            tokio::spawn(async move {
                let _ip_guard = ip_guard;
                if let Err(e) = handle_client(
                    stream,
                    peer_addr,
                    store_clone,
                    leases_clone,
                    commit_notify_clone,
                    rate_limiter_clone,
                    permit,
                    auth_sem_clone,
                    idle_timeout,
                    max_query_rows,
                    query_timeout,
                    tls_clone,
                )
                .await
                {
                    eprintln!("Session [{}] error: {}", peer_addr, sanitize_log(&e.to_string()));
                }
            });
        }
    }

    /// Run the server accept loop.
    pub async fn run(&self) -> Result<()> {
        let listener = TcpListener::bind(&self.bind_addr)
            .await
            .with_context(|| format!("Failed to bind TCP listener to {}", self.bind_addr))?;

        println!("Ink TCP server listening on {}", self.bind_addr);
        println!("  Wire Protocol:  IWP/2.0");
        println!("  TLS:            {}", if self.tls.is_some() { "enabled" } else { "disabled" });
        println!("  Max Unauth:     {}", self.max_unauth_conns);

        self.run_with_listener(listener).await
    }
}

async fn handle_client(
    stream: TcpStream,
    peer_addr: SocketAddr,
    store: Arc<RwLock<Store>>,
    leases: Arc<Mutex<LeaseStore>>,
    commit_notify: Arc<Notify>,
    rate_limiter: Arc<Mutex<HashMap<std::net::IpAddr, IpTracker>>>,
    unauth_permit: tokio::sync::OwnedSemaphorePermit,
    auth_sem: Arc<Semaphore>,
    idle_timeout: Duration,
    max_query_rows: usize,
    query_timeout: Duration,
    tls: Option<(TlsAcceptor, [u8; 32])>,
) -> Result<()> {
    // Check IP rate limits
    {
        let mut limiter = rate_limiter.lock().await;
        let now = Instant::now();
        if !limiter.contains_key(&peer_addr.ip()) && limiter.len() >= MAX_RATE_LIMITER_IPS {
            prune_rate_limiter(&mut limiter, now, MAX_RATE_LIMITER_IPS);
        }
        let tracker = limiter.entry(peer_addr.ip()).or_insert_with(IpTracker::new);
        if let Err(code) = tracker.check_allowed() {
            let mut framed = Framed::new(stream, FrameCodec::new());
            let fail = AuthFailMsg {
                error_code: code.as_u16(),
                reason: code.name().to_string(),
            };
            let _ = framed.send(fail.to_frame(0)?).await;
            return Ok(());
        }
    }

    let (client_stream, server_cert_hash) = match tls {
        Some((acceptor, cert_hash)) => {
            let tls_stream = tokio::time::timeout(
                Duration::from_millis(5000),
                acceptor.accept(stream),
            )
            .await
            .map_err(|_| anyhow::anyhow!("TLS handshake timed out"))?
            .context("TLS handshake failed")?;
            (ServerStream::Tls(Box::new(tls_stream)), cert_hash)
        }
        None => (ServerStream::Plain(stream), [0u8; 32]),
    };

    let mut framed = Framed::new(client_stream, FrameCodec::with_max_payload(4096));

    // Step 1: Handshake within 5,000 ms timeout
    let handshake_res = tokio::time::timeout(
        Duration::from_millis(5000),
        perform_handshake(
            &mut framed,
            peer_addr,
            store.clone(),
            rate_limiter.clone(),
            server_cert_hash,
        ),
    )
    .await;

    let client_pubkey = match handshake_res {
        Ok(Ok(pubkey)) => pubkey,
        Ok(Err(e)) => {
            let fail = AuthFailMsg {
                error_code: ErrorCode::AccessDenied.as_u16(),
                reason: "Access denied".into(),
            };
            let _ = framed.send(fail.to_frame(0)?).await;
            return Err(e);
        }
        Err(_) => {
            let fail = AuthFailMsg {
                error_code: ErrorCode::ChallengeTimeout.as_u16(),
                reason: "Authentication challenge timed out".into(),
            };
            let _ = framed.send(fail.to_frame(0)?).await;
            return Ok(());
        }
    };

    framed.codec_mut().max_payload_size = ink_proto::MAX_PAYLOAD_SIZE;
    drop(unauth_permit);

    let _auth_permit = match auth_sem.try_acquire_owned() {
        Ok(p) => p,
        Err(_) => {
            let fail = AuthFailMsg {
                error_code: ErrorCode::RateLimited.as_u16(),
                reason: "Max concurrent authenticated connections reached".into(),
            };
            let _ = framed.send(fail.to_frame(0)?).await;
            return Ok(());
        }
    };

    let mut session_leases: std::collections::HashSet<[u8; 16]> = std::collections::HashSet::new();

    loop {
        let frame = match tokio::time::timeout(idle_timeout, framed.next()).await {
            Ok(Some(frame_res)) => frame_res?,
            Ok(None) => break,
            Err(_) => break,
        };
        let stream_id = frame.header.stream_id;

        match frame.header.frame_type {
            FrameType::HeartbeatPing => {
                // Validate 8-byte timestamp payload and echo it back without reallocating
                let _ = ink_proto::HeartbeatPingMsg::from_payload(&frame.payload)?;
                let pong_frame = ink_proto::RawFrame::new(
                    FrameType::HeartbeatPong,
                    0,
                    stream_id,
                    frame.payload,
                )?;
                framed.send(pong_frame).await?;
            }

            FrameType::QueryReq => {
                let query_msg = QueryReqMsg::from_payload(&frame.payload)?;
                let start = Instant::now();
                let store_for_query = store.clone();
                let iql = query_msg.iql;
                let query_outcome = tokio::time::timeout(
                    query_timeout,
                    tokio::task::spawn_blocking(move || {
                        let mut st = store_for_query.blocking_write();
                        query_authenticated(&mut st, &iql, Some(&client_pubkey), true)
                    }),
                )
                .await;

                let query_outcome = match query_outcome {
                    Ok(Ok(res)) => res,
                    Ok(Err(join_err)) => Err(format!("Query worker failed: {}", join_err)),
                    Err(_) => Err("Query execution timed out".to_string()),
                };

                match query_outcome {
                    Ok(query_res) => {
                        let exec_us = start.elapsed().as_micros() as u64;
                        let (columns, rows) = query_result_to_rows(query_res);
                        if rows.len() > max_query_rows {
                            let fail = AuthFailMsg {
                                error_code: ErrorCode::QueryExecFailed.as_u16(),
                                reason: format!(
                                    "Query result exceeds maximum row limit ({})",
                                    max_query_rows
                                ),
                            };
                            framed.send(fail.to_frame(stream_id)?).await?;
                            continue;
                        }
                        let rows_len = rows.len() as u64;

                        // Batch header, rows, and completion into a single TCP flush
                        framed
                            .feed(RowHeaderMsg { columns }.to_frame(stream_id)?)
                            .await?;

                        for (idx, row) in rows.into_iter().enumerate() {
                            let row_msg = RowDataMsg {
                                row_id: idx as u64,
                                data_json: row.to_string(),
                            };
                            framed.feed(row_msg.to_frame(stream_id)?).await?;
                        }

                        let complete = QueryCompleteMsg {
                            rows_returned: rows_len,
                            execution_time_us: exec_us,
                        };
                        framed.send(complete.to_frame(stream_id)?).await?;
                    }
                    Err(e) => {
                        let err_str = e.to_string();
                        eprintln!(
                            "Session [{}] query error: {}",
                            peer_addr,
                            sanitize_log(&err_str)
                        );
                        let (error_code, reason) = if err_str.contains("Access denied") {
                            (ErrorCode::AccessDenied.as_u16(), "Access denied".to_string())
                        } else if err_str.contains("remote CORRECT is not supported") {
                            (
                                ErrorCode::QueryExecFailed.as_u16(),
                                "remote CORRECT is not supported because IWP has no signed correction flow"
                                    .to_string(),
                            )
                        } else if err_str.contains("remote APPEND queries require") {
                            (
                                ErrorCode::QueryExecFailed.as_u16(),
                                "remote APPEND queries require the signed AppendInit/AppendCommit flow"
                                    .to_string(),
                            )
                        } else {
                            (
                                ErrorCode::QueryExecFailed.as_u16(),
                                "Query execution failed".to_string(),
                            )
                        };
                        let fail = AuthFailMsg { error_code, reason };
                        framed.send(fail.to_frame(stream_id)?).await?;
                    }
                }
            }

            FrameType::AppendInit => {
                let init = AppendInitMsg::from_payload(&frame.payload)?;

                if init.table_name.starts_with("_ink_") {
                    let fail = AuthFailMsg {
                        error_code: ErrorCode::AccessDenied.as_u16(),
                        reason: "Access denied: writes to reserved system tables are not allowed"
                            .into(),
                    };
                    framed.send(fail.to_frame(stream_id)?).await?;
                    continue;
                }

                let st = store.read().await;
                let now = now_micros();

                // Enforce writer permissions on table
                if !st.is_authorized(&client_pubkey, Role::Writer, &init.table_name)
                    && !st.is_authorized(&client_pubkey, Role::Admin, &init.table_name)
                {
                    drop(st);
                    let fail = AuthFailMsg {
                        error_code: ErrorCode::AccessDenied.as_u16(),
                        reason: "Access denied".into(),
                    };
                    framed.send(fail.to_frame(stream_id)?).await?;
                    continue;
                }

                // Validate JSON syntax
                let json_data = init.data_json.as_bytes();
                if let Err(e) = serde_json::from_slice::<serde_json::Value>(json_data) {
                    drop(st);
                    eprintln!(
                        "Session [{}] invalid JSON payload: {}",
                        peer_addr,
                        sanitize_log(&e.to_string())
                    );
                    let fail = AuthFailMsg {
                        error_code: ErrorCode::PayloadValidationError.as_u16(),
                        reason: "Invalid JSON payload".into(),
                    };
                    framed.send(fail.to_frame(stream_id)?).await?;
                    continue;
                }

                let mut leases_guard = leases.lock().await;
                let now_inst = Instant::now();
                leases_guard.prune_expired(now_inst);
                session_leases.retain(|tok| leases_guard.leases.contains_key(tok));

                if session_leases.len() >= MAX_SESSION_LEASES
                    || leases_guard.leases.len() >= MAX_GLOBAL_LEASES
                {
                    drop(leases_guard);
                    drop(st);
                    let fail = AuthFailMsg {
                        error_code: ErrorCode::RateLimited.as_u16(),
                        reason: "Too many active append leases".into(),
                    };
                    framed.send(fail.to_frame(stream_id)?).await?;
                    continue;
                }

                let next_id = leases_guard
                    .next_reserved_id
                    .unwrap_or_else(|| st.next_global_id());
                let prev_hash = leases_guard
                    .pending_table_hashes
                    .get(&init.table_name)
                    .copied()
                    .unwrap_or_else(|| st.last_hash_for_table(&init.table_name));
                let canonical_record_hash = compute_record_hash(
                    next_id,
                    now,
                    &init.table_name,
                    &client_pubkey,
                    0,
                    None,
                    json_data,
                    &prev_hash,
                );

                let mut lease_token = [0u8; 16];
                OsRng.fill_bytes(&mut lease_token);

                let lease = AppendLease {
                    _lease_token: lease_token,
                    table_name: init.table_name.clone(),
                    author: client_pubkey,
                    record_id: next_id,
                    timestamp_us: now,
                    _canonical_record_hash: canonical_record_hash,
                    data: json_data.to_vec(),
                    expires_at: now_inst + Duration::from_millis(2000),
                };

                leases_guard.next_reserved_id = Some(next_id + 1);
                leases_guard
                    .pending_table_hashes
                    .insert(init.table_name, canonical_record_hash);
                leases_guard.leases.insert(lease_token, lease);
                session_leases.insert(lease_token);
                drop(leases_guard);
                drop(st);

                let chal = AppendChallengeMsg {
                    lease_token,
                    record_id: next_id,
                    timestamp_us: now as u64,
                    canonical_record_hash,
                    prev_hash,
                    lease_duration_ms: 2000,
                };
                framed.send(chal.to_frame(stream_id)?).await?;
            }

            FrameType::AppendCommit => {
                let commit = AppendCommitMsg::from_payload(&frame.payload)?;

                let lease = {
                    let mut guard = leases.lock().await;
                    let removed = guard.leases.remove(&commit.lease_token);
                    if guard.leases.is_empty() {
                        guard.next_reserved_id = None;
                        guard.pending_table_hashes.clear();
                    }
                    removed
                };
                session_leases.remove(&commit.lease_token);
                let lease = match lease {
                    Some(l) => {
                        if Instant::now() > l.expires_at {
                            commit_notify.notify_waiters();
                            let fail = AuthFailMsg {
                                error_code: ErrorCode::LeaseExpired.as_u16(),
                                reason: "Append lease expired".into(),
                            };
                            framed.send(fail.to_frame(stream_id)?).await?;
                            continue;
                        }
                        l
                    }
                    None => {
                        let fail = AuthFailMsg {
                            error_code: ErrorCode::LeaseExpired.as_u16(),
                            reason: "Invalid or expired append lease token".into(),
                        };
                        framed.send(fail.to_frame(stream_id)?).await?;
                        continue;
                    }
                };

                loop {
                    let next_id = store.read().await.next_global_id();
                    if next_id >= lease.record_id {
                        break;
                    }
                    let remaining = lease.expires_at.saturating_duration_since(Instant::now());
                    if remaining.is_zero() {
                        break;
                    }
                    let _ = tokio::time::timeout(remaining, commit_notify.notified()).await;
                }

                let mut st = store.write().await;
                let commit_res = st.append_signed_with_signature(
                    &lease.table_name,
                    &lease.data,
                    lease.author,
                    commit.signature,
                    lease.record_id,
                    lease.timestamp_us,
                );
                drop(st);
                commit_notify.notify_waiters();
                match commit_res {
                    Ok(rec) => {
                        let conf_row = RowDataMsg {
                            row_id: rec.id,
                            data_json: format!(
                                "{{\"record_id\":{},\"hash\":\"{}\",\"timestamp\":{}}}",
                                rec.id,
                                hex::encode(rec.record_hash),
                                rec.timestamp
                            ),
                        };
                        framed.send(conf_row.to_frame(stream_id)?).await?;
                        framed
                            .send(
                                QueryCompleteMsg {
                                    rows_returned: 1,
                                    execution_time_us: 100,
                                }
                                .to_frame(stream_id)?,
                            )
                            .await?;
                    }
                    Err(e) => {
                        eprintln!(
                            "Session [{}] commit failed: {}",
                            peer_addr,
                            sanitize_log(&e.to_string())
                        );
                        let fail = AuthFailMsg {
                            error_code: ErrorCode::InvalidSignature.as_u16(),
                            reason: "Failed to commit record".into(),
                        };
                        framed.send(fail.to_frame(stream_id)?).await?;
                    }
                }
            }

            FrameType::TreeHeadReq => {
                let tree_req = ink_proto::TreeHeadReqMsg::from_payload(&frame.payload)?;
                let st = store.read().await;
                if !st.is_authorized(&client_pubkey, Role::Reader, &tree_req.table_name) {
                    drop(st);
                    let fail = AuthFailMsg {
                        error_code: ErrorCode::AccessDenied.as_u16(),
                        reason: "Access denied".into(),
                    };
                    framed.send(fail.to_frame(stream_id)?).await?;
                    continue;
                }
                let (tree_size, root_hash) = st.tree_head_info();
                drop(st);
                let resp = TreeHeadRespMsg {
                    tree_size,
                    root_hash,
                };
                framed.send(resp.to_frame(stream_id)?).await?;
            }

            FrameType::ProofReq => {
                let proof_req = ink_proto::ProofReqMsg::from_payload(&frame.payload)?;
                let st = store.read().await;
                if !st.is_authorized(&client_pubkey, Role::Reader, &proof_req.table_name) {
                    drop(st);
                    let fail = AuthFailMsg {
                        error_code: ErrorCode::AccessDenied.as_u16(),
                        reason: "Access denied".into(),
                    };
                    framed.send(fail.to_frame(stream_id)?).await?;
                    continue;
                }
                let belongs_to_table = if proof_req.table_name == "*" {
                    st.get_record(proof_req.record_id).is_ok()
                } else {
                    st.get_record(proof_req.record_id)
                        .map(|rec| rec.table == proof_req.table_name)
                        .unwrap_or(false)
                };
                if !belongs_to_table {
                    drop(st);
                    let fail = AuthFailMsg {
                        error_code: ErrorCode::AccessDenied.as_u16(),
                        reason: "Access denied".into(),
                    };
                    framed.send(fail.to_frame(stream_id)?).await?;
                    continue;
                }
                match st.get_inclusion_proof(proof_req.record_id) {
                    Ok(proof) => {
                        let audit_path_bytes: Vec<[u8; 32]> = proof
                            .audit_path
                            .iter()
                            .filter_map(|hex_s| {
                                let b = hex::decode(hex_s).ok()?;
                                let arr: [u8; 32] = b.try_into().ok()?;
                                Some(arr)
                            })
                            .collect();
                        let resp = ProofRespMsg {
                            record_id: proof_req.record_id,
                            tree_size: proof.tree_size,
                            audit_path: audit_path_bytes,
                        };
                        framed.send(resp.to_frame(stream_id)?).await?;
                    }
                    Err(e) => {
                        eprintln!(
                            "Session [{}] proof generation failed: {}",
                            peer_addr,
                            sanitize_log(&e.to_string())
                        );
                        let fail = AuthFailMsg {
                            error_code: ErrorCode::QueryExecFailed.as_u16(),
                            reason: "Proof generation failed".into(),
                        };
                        framed.send(fail.to_frame(stream_id)?).await?;
                    }
                }
            }

            _ => {
                // Ignore unexpected frame types
            }
        }
    }

    Ok(())
}

async fn perform_handshake(
    framed: &mut Framed<ServerStream, FrameCodec>,
    peer_addr: SocketAddr,
    store: Arc<RwLock<Store>>,
    rate_limiter: Arc<Mutex<HashMap<std::net::IpAddr, IpTracker>>>,
    server_cert_hash: [u8; 32],
) -> Result<[u8; 32]> {
    // Step 1: Read HELLO_REQ
    let frame = framed
        .next()
        .await
        .ok_or_else(|| anyhow::anyhow!("Connection closed before HELLO_REQ"))??;

    if frame.header.frame_type != FrameType::HelloReq {
        anyhow::bail!("Expected HELLO_REQ, got {:?}", frame.header.frame_type);
    }

    let hello = HelloReqMsg::from_payload(&frame.payload)?;
    let client_pubkey = hello.client_pubkey;

    // Generate fresh single-use random nonce and session ID
    let mut nonce = [0u8; 32];
    let mut session_id = [0u8; 16];
    OsRng.fill_bytes(&mut nonce);
    OsRng.fill_bytes(&mut session_id);

    let (database_id_bytes, is_registered, roles) = {
        let st = store.read().await;
        let db_id_str = st.database_id();
        let db_uuid = uuid::Uuid::parse_str(db_id_str).unwrap_or_else(|_| uuid::Uuid::nil());
        let db_bytes = *db_uuid.as_bytes();

        let now = now_micros();
        // A key is authorized to connect if it holds ANY non-expired grant on ANY table.
        // Per-table grants (e.g. Reader on "sales") do not use the wildcard "*" table;
        // we must check the raw grant list rather than a fixed table scope.
        let authorized = match st.acl().get_grants_for_key(&client_pubkey) {
            Some(grants) => grants.iter().any(|g| !g.is_expired(now)),
            None => false,
        };

        let roles_vec = if st.acl().is_admin(&client_pubkey, now) {
            vec!["admin".to_string()]
        } else {
            vec!["user".to_string()]
        };

        (db_bytes, authorized, roles_vec)
    };

    // Step 2: Send CHALLENGE
    let challenge = ChallengeMsg {
        database_id: database_id_bytes,
        nonce,
        session_id,
        auth_timeout_ms: 5000,
    };
    framed.send(challenge.to_frame(0)?).await?;

    // Step 3: Read AUTH_RESP
    let resp_frame = framed
        .next()
        .await
        .ok_or_else(|| anyhow::anyhow!("Connection closed before AUTH_RESP"))??;

    if resp_frame.header.frame_type != FrameType::AuthResp {
        anyhow::bail!("Expected AUTH_RESP, got {:?}", resp_frame.header.frame_type);
    }

    let auth_resp = AuthRespMsg::from_payload(&resp_frame.payload)?;
    if auth_resp.session_id != session_id {
        anyhow::bail!("Session ID mismatch in AUTH_RESP");
    }

    // Verify signature over canonical challenge digest
    let digest = compute_auth_digest(&database_id_bytes, &nonce, &session_id, &server_cert_hash);
    let vk = VerifyingKey::from_bytes(&client_pubkey);

    let mut sig_valid = false;
    if let Ok(verifying_key) = vk {
        let sig = ed25519_dalek::Signature::from_bytes(&auth_resp.signature);
        if verifying_key.verify(&digest, &sig).is_ok() {
            sig_valid = true;
        }
    }

    // Constant-time check: must have valid signature AND be authorized
    if !sig_valid || !is_registered {
        // Record failure against IP
        let mut limiter = rate_limiter.lock().await;
        if let Some(tracker) = limiter.get_mut(&peer_addr.ip()) {
            tracker.record_failed_handshake();
        }
        anyhow::bail!("Access denied");
    }

    // Record success
    {
        let mut limiter = rate_limiter.lock().await;
        if let Some(tracker) = limiter.get_mut(&peer_addr.ip()) {
            tracker.record_successful_handshake();
        }
    }

    // Step 4: Send AUTH_OK
    let roles_json = serde_json::to_string(&roles)?;
    let auth_ok = AuthOkMsg {
        session_id,
        server_version: CURRENT_VERSION as u16,
        roles_json,
    };
    framed.send(auth_ok.to_frame(0)?).await?;

    Ok(client_pubkey)
}

fn query_result_to_rows(qr: ink_query::QueryResult) -> (Vec<String>, Vec<serde_json::Value>) {
    match qr {
        ink_query::QueryResult::Records(recs) | ink_query::QueryResult::History(recs) => {
            let cols = vec![
                "id".to_string(),
                "timestamp".to_string(),
                "author".to_string(),
                "data".to_string(),
                "hash".to_string(),
            ];
            let rows = recs
                .into_iter()
                .map(|r| {
                    serde_json::json!({
                        "id": r.id,
                        "timestamp": r.timestamp,
                        "author": r.author,
                        "is_correction": r.is_correction,
                        "correction_of": r.correction_of,
                        "data": r.data,
                        "hash": r.hash,
                    })
                })
                .collect();
            (cols, rows)
        }
        ink_query::QueryResult::Appended(r) | ink_query::QueryResult::Corrected(r) => {
            let cols = vec!["id".to_string(), "status".to_string(), "hash".to_string()];
            let rows = vec![serde_json::json!({
                "id": r.id,
                "status": "committed",
                "hash": r.hash,
            })];
            (cols, rows)
        }
        ink_query::QueryResult::Scalar(val) => {
            let cols = vec!["result".to_string()];
            let rows = vec![serde_json::json!({ "result": val })];
            (cols, rows)
        }
        ink_query::QueryResult::Grouped(pairs) => {
            let cols = vec!["group".to_string(), "value".to_string()];
            let rows = pairs
                .into_iter()
                .map(|(g, v)| serde_json::json!({ "group": g, "value": v }))
                .collect();
            (cols, rows)
        }
        ink_query::QueryResult::Tables(tables) => {
            let cols = vec!["table_name".to_string()];
            let rows = tables
                .into_iter()
                .map(|t| serde_json::json!({ "table_name": t }))
                .collect();
            (cols, rows)
        }
        ink_query::QueryResult::Status(s) => {
            let cols = vec!["property".to_string(), "value".to_string()];
            let rows = vec![
                serde_json::json!({ "property": "record_count", "value": s.record_count }),
                serde_json::json!({ "property": "table_count", "value": s.table_count }),
                serde_json::json!({ "property": "tree_head", "value": s.tree_head }),
            ];
            (cols, rows)
        }
        ink_query::QueryResult::Verification(v) => {
            let cols = vec![
                "is_valid".to_string(),
                "records_checked".to_string(),
                "errors".to_string(),
            ];
            let rows = vec![serde_json::json!({
                "is_valid": v.is_valid,
                "records_checked": v.records_checked,
                "errors": v.errors,
            })];
            (cols, rows)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{IpAddr, Ipv4Addr};

    #[test]
    fn test_prune_expired_leases() {
        let now = Instant::now();
        let mut lease_store = LeaseStore::new();
        lease_store.leases.insert(
            [1u8; 16],
            AppendLease {
                _lease_token: [1u8; 16],
                table_name: "sales".into(),
                author: [0u8; 32],
                record_id: 1,
                timestamp_us: 100,
                _canonical_record_hash: [0u8; 32],
                data: vec![1, 2, 3],
                expires_at: now - Duration::from_millis(10),
            },
        );
        lease_store.leases.insert(
            [2u8; 16],
            AppendLease {
                _lease_token: [2u8; 16],
                table_name: "sales".into(),
                author: [0u8; 32],
                record_id: 2,
                timestamp_us: 200,
                _canonical_record_hash: [0u8; 32],
                data: vec![4, 5, 6],
                expires_at: now + Duration::from_secs(2),
            },
        );

        lease_store.prune_expired(now);
        assert_eq!(lease_store.leases.len(), 1);
        assert!(lease_store.leases.contains_key(&[2u8; 16]));
    }

    #[test]
    fn test_prune_rate_limiter_evicts_inactive_and_caps_size() {
        let now = Instant::now();
        let mut limiter = HashMap::new();

        let stale_ip = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));
        let mut stale_tracker = IpTracker::new();
        stale_tracker.last_attempt = now - RATE_LIMITER_IDLE_TTL - Duration::from_secs(1);
        limiter.insert(stale_ip, stale_tracker);

        let active_ip_1 = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2));
        let mut active_1 = IpTracker::new();
        active_1.last_attempt = now - Duration::from_secs(10);
        limiter.insert(active_ip_1, active_1);

        let active_ip_2 = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 3));
        let mut active_2 = IpTracker::new();
        active_2.last_attempt = now - Duration::from_secs(2);
        limiter.insert(active_ip_2, active_2);

        prune_rate_limiter(&mut limiter, now, 2);
        assert!(!limiter.contains_key(&stale_ip));
        assert_eq!(limiter.len(), 1);
        assert!(limiter.contains_key(&active_ip_2));
    }

    #[test]
    fn test_sanitize_log_strips_control_chars_and_truncates() {
        let dirty = "bad\ninput\r\x1b[31mred";
        let clean = sanitize_log(dirty);
        assert!(!clean.contains('\n'));
        assert!(!clean.contains('\r'));
        assert!(!clean.contains('\x1b'));

        let long = "a".repeat(500);
        assert_eq!(sanitize_log(&long).len(), 256);
    }
}
