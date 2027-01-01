//! Lightweight zero-extra-dependency async HTTP/1.1 server embedding the local proxy REST API
//! (`/api/v1/local/*`) and compile-time bundled Zashboard-style Web Console (`vela-proxy-ui/dist/`).

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Semaphore;
use tokio_util::sync::CancellationToken;
use tokio_util::task::AbortOnDropHandle;
use vela_proto::api::manage::SelectProxyGroupTargetRequest;
use vela_routing::{
    DEFAULT_MAX_RULESET_BYTES, DnsRuleSpec, LocalProxyBaseline, OutboundEndpointSpec,
    PolicyGroupSpec, ProxyPolicyBundle, RoutingMode, RuleSetSpec, RuleSpec,
};

use super::device_proxy_manager::{DeviceProxyManager, LocalRuleTestReq};
use super::ruleset_store::{self, LocalRuleSetCacheStatus};

#[path = "clash_api.rs"]
mod clash_api;

mod embedded_assets {
    include!(concat!(env!("OUT_DIR"), "/local_proxy_ui_assets.rs"));
}

const MAX_HEADER_BYTES: usize = 64 * 1024;
const MAX_BODY_BYTES: usize = 4 * 1024 * 1024;
const MAX_CONCURRENT_CONNECTIONS: usize = 128;
const IDLE_KEEPALIVE_TIMEOUT: Duration = Duration::from_secs(30);
const REQUEST_READ_TIMEOUT: Duration = Duration::from_secs(15);
const IMPORT_FETCH_TIMEOUT: Duration = Duration::from_secs(20);
const AUTH_COOKIE_NAME: &str = "vela_local_token";

pub struct LocalProxyWebUiHandle {
    local_addr: SocketAddr,
    cancel: CancellationToken,
    _accept_task: AbortOnDropHandle<()>,
}

impl LocalProxyWebUiHandle {
    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }
}

impl Drop for LocalProxyWebUiHandle {
    fn drop(&mut self) {
        self.cancel.cancel();
    }
}

struct ServerState {
    manager: Arc<DeviceProxyManager>,
    secret: Option<String>,
}

/// Bind a dual-stack-capable async HTTP/1.1 local proxy Web UI + REST API server.
///
/// Supports IPv4 (`127.0.0.1:9090`, `0.0.0.0:9090`) and IPv6 (`[::1]:9090`, `[::]:9090`),
/// setting `IPV6_V6ONLY = false` on Unix when binding `[::]` so a single wildcard listener
/// serves both IPv4 and IPv6 clients cleanly.
pub async fn start_local_proxy_web_ui(
    listen_addr: &str,
    secret: Option<String>,
    manager: Arc<DeviceProxyManager>,
) -> Result<LocalProxyWebUiHandle> {
    let normalized_secret = secret
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty());
    let listener = bind_dual_stack_listener(listen_addr).await?;
    let local_addr = listener
        .local_addr()
        .context("failed to query local_web_ui bound address")?;

    let cancel = CancellationToken::new();
    let state = Arc::new(ServerState {
        manager,
        secret: normalized_secret,
    });
    let conn_limit = Arc::new(Semaphore::new(MAX_CONCURRENT_CONNECTIONS));
    let cancel_loop = cancel.clone();

    let accept_task = AbortOnDropHandle::new(tokio::spawn(async move {
        loop {
            let accept_res = tokio::select! {
                _ = cancel_loop.cancelled() => break,
                res = listener.accept() => res,
            };
            let (stream, peer_addr) = match accept_res {
                Ok(pair) => pair,
                Err(err) => {
                    tracing::warn!(target: "vela::local_web_ui", %err, "accept error on local proxy web UI");
                    tokio::time::sleep(Duration::from_millis(50)).await;
                    continue;
                }
            };
            let Ok(permit) = conn_limit.clone().try_acquire_owned() else {
                drop(stream);
                continue;
            };
            let _ = stream.set_nodelay(true);
            let st = state.clone();
            let conn_cancel = cancel_loop.clone();
            tokio::spawn(async move {
                let _permit = permit;
                if let Err(err) = handle_connection(stream, st, conn_cancel).await {
                    tracing::debug!(
                        target: "vela::local_web_ui",
                        %peer_addr,
                        %err,
                        "local proxy web UI connection closed"
                    );
                }
            });
        }
    }));

    Ok(LocalProxyWebUiHandle {
        local_addr,
        cancel,
        _accept_task: accept_task,
    })
}

async fn bind_dual_stack_listener(listen_addr: &str) -> Result<TcpListener> {
    let trimmed = listen_addr.trim();
    if trimmed.is_empty() {
        bail!("proxy-web-listen address must not be empty");
    }

    let sock_addr: SocketAddr = match trimmed.parse::<SocketAddr>() {
        Ok(addr) => addr,
        Err(_) => tokio::net::lookup_host(trimmed)
            .await
            .with_context(|| format!("failed to resolve proxy-web-listen address '{trimmed}'"))?
            .next()
            .with_context(|| format!("no socket address resolved for '{trimmed}'"))?,
    };

    let domain = match sock_addr {
        SocketAddr::V4(_) => socket2::Domain::IPV4,
        SocketAddr::V6(_) => socket2::Domain::IPV6,
    };
    let sock = socket2::Socket::new(domain, socket2::Type::STREAM, Some(socket2::Protocol::TCP))
        .with_context(|| format!("failed to create TCP socket for {sock_addr}"))?;
    let _ = sock.set_reuse_address(true);
    if let SocketAddr::V6(v6) = sock_addr {
        if v6.ip().is_unspecified() {
            #[cfg(unix)]
            let _ = sock.set_only_v6(false);
        }
    }
    sock.set_nonblocking(true)
        .context("failed to mark local web UI socket nonblocking")?;
    sock.bind(&sock_addr.into())
        .with_context(|| format!("failed to bind local proxy web UI on {sock_addr}"))?;
    sock.listen(128)
        .with_context(|| format!("failed to listen for local proxy web UI on {sock_addr}"))?;

    TcpListener::from_std(sock.into())
        .with_context(|| format!("failed to adopt tokio TcpListener on {sock_addr}"))
}

// ============================================================================
// HTTP/1.1 Wire Framing
// ============================================================================

struct HttpRequest {
    method: String,
    path: String,
    query: Option<String>,
    headers: BTreeMap<String, String>,
    body: Vec<u8>,
    keep_alive: bool,
}

struct HttpResponse {
    status: u16,
    reason: &'static str,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

impl HttpResponse {
    fn json<T: Serialize>(status: u16, value: &T) -> Self {
        let body = serde_json::to_vec(value).unwrap_or_else(|_| b"{}".to_vec());
        Self {
            status,
            reason: status_reason(status),
            headers: vec![
                (
                    "Content-Type".to_owned(),
                    "application/json; charset=utf-8".to_owned(),
                ),
                ("Cache-Control".to_owned(), "no-store".to_owned()),
            ],
            body,
        }
    }

    fn error(status: u16, msg: impl Into<String>) -> Self {
        #[derive(Serialize)]
        struct ErrBody {
            error: String,
        }
        Self::json(status, &ErrBody { error: msg.into() })
    }

    fn empty(status: u16) -> Self {
        Self {
            status,
            reason: status_reason(status),
            headers: Vec::new(),
            body: Vec::new(),
        }
    }

    fn with_header(mut self, name: impl Into<String>, value: impl Into<String>) -> Self {
        self.headers.push((name.into(), value.into()));
        self
    }
}

fn status_reason(status: u16) -> &'static str {
    match status {
        200 => "OK",
        204 => "No Content",
        304 => "Not Modified",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        413 => "Payload Too Large",
        500 => "Internal Server Error",
        504 => "Gateway Timeout",
        _ => "OK",
    }
}

enum ReadReqError {
    Eof,
    BadRequest(&'static str),
    PayloadTooLarge,
    Io(std::io::Error),
}

async fn handle_connection(
    mut stream: TcpStream,
    state: Arc<ServerState>,
    cancel: CancellationToken,
) -> Result<()> {
    #[cfg(target_os = "linux")]
    {
        use std::os::fd::AsRawFd;
        super::tc_nat::apply_linux_proxy_bypass_mark_fd(
            stream.as_raw_fd(),
            stream.peer_addr().ok().map(|a| a.ip()),
        );
    }
    let mut read_buf = Vec::<u8>::with_capacity(8192);
    loop {
        let req_res = tokio::select! {
            _ = cancel.cancelled() => return Ok(()),
            res = read_http_request(&mut stream, &mut read_buf) => res,
        };
        let req = match req_res {
            Ok(req) => req,
            Err(ReadReqError::Eof) => return Ok(()),
            Err(ReadReqError::PayloadTooLarge) => {
                let resp = HttpResponse::error(413, "request body exceeds 4 MiB limit");
                let _ = write_http_response(&mut stream, &resp, false, false, None).await;
                return Ok(());
            }
            Err(ReadReqError::BadRequest(msg)) => {
                let resp = HttpResponse::error(400, msg);
                let _ = write_http_response(&mut stream, &resp, false, false, None).await;
                return Ok(());
            }
            Err(ReadReqError::Io(err)) => return Err(err.into()),
        };

        if clash_api::is_websocket_upgrade(&req) {
            return clash_api::handle_websocket(stream, &state, req, cancel).await;
        }

        let is_head = req.method == "HEAD";
        let keep_alive = req.keep_alive;
        let origin = req.headers.get("origin").cloned();
        let resp = dispatch_request(&state, req).await;
        write_http_response(&mut stream, &resp, is_head, keep_alive, origin.as_deref()).await?;
        if !keep_alive {
            return Ok(());
        }
    }
}

async fn read_http_request(
    stream: &mut TcpStream,
    buf: &mut Vec<u8>,
) -> std::result::Result<HttpRequest, ReadReqError> {
    let mut tmp = [0u8; 4096];

    let hdr_end = loop {
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos;
        }
        if buf.len() > MAX_HEADER_BYTES {
            return Err(ReadReqError::BadRequest("HTTP headers too large"));
        }
        let timeout = if buf.is_empty() {
            IDLE_KEEPALIVE_TIMEOUT
        } else {
            REQUEST_READ_TIMEOUT
        };
        let read_res = tokio::time::timeout(timeout, stream.read(&mut tmp)).await;
        let n = match read_res {
            Ok(Ok(0)) => return Err(ReadReqError::Eof),
            Ok(Ok(n)) => n,
            Ok(Err(err)) => return Err(ReadReqError::Io(err)),
            Err(_) => return Err(ReadReqError::Eof),
        };
        buf.extend_from_slice(&tmp[..n]);
    };

    let hdr_bytes = buf[..hdr_end].to_vec();
    buf.drain(..hdr_end + 4);

    let hdr_str = std::str::from_utf8(&hdr_bytes)
        .map_err(|_| ReadReqError::BadRequest("HTTP headers are not valid UTF-8"))?;
    let mut lines = hdr_str.split("\r\n");
    let req_line = lines
        .next()
        .ok_or(ReadReqError::BadRequest("missing HTTP request line"))?;
    if req_line.contains('\r') || req_line.contains('\n') {
        return Err(ReadReqError::BadRequest(
            "invalid control character in request line",
        ));
    }
    let mut req_parts = req_line.split_whitespace();
    let method = req_parts
        .next()
        .ok_or(ReadReqError::BadRequest("missing HTTP method"))?
        .to_ascii_uppercase();
    let raw_target = req_parts
        .next()
        .ok_or(ReadReqError::BadRequest("missing HTTP request target"))?;
    let version = req_parts
        .next()
        .ok_or(ReadReqError::BadRequest("missing HTTP version"))?;

    let mut headers = BTreeMap::<String, String>::new();
    for line in lines {
        if line.is_empty() {
            continue;
        }
        if line.contains('\r') || line.contains('\n') {
            return Err(ReadReqError::BadRequest(
                "invalid control character in HTTP header",
            ));
        }
        let Some((k, v)) = line.split_once(':') else {
            return Err(ReadReqError::BadRequest("malformed HTTP header"));
        };
        let key = k.trim().to_ascii_lowercase();
        if key.is_empty() || key.bytes().any(|b| b <= 0x20 || b == 0x7f) {
            return Err(ReadReqError::BadRequest("malformed HTTP header name"));
        }
        let val = v.trim();
        headers
            .entry(key)
            .and_modify(|existing| {
                existing.push_str(", ");
                existing.push_str(val);
            })
            .or_insert_with(|| val.to_owned());
    }

    let connection_hdr = headers
        .get("connection")
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_default();
    let keep_alive = if version.eq_ignore_ascii_case("HTTP/1.1") {
        !connection_hdr.split(',').any(|t| t.trim() == "close")
    } else {
        connection_hdr.split(',').any(|t| t.trim() == "keep-alive")
    };

    let is_chunked = headers
        .get("transfer-encoding")
        .is_some_and(|v| v.to_ascii_lowercase().contains("chunked"));
    let content_length = match headers.get("content-length") {
        Some(raw_cl) => {
            let trimmed = raw_cl.split(',').next().unwrap_or("").trim();
            let parsed = trimmed
                .parse::<usize>()
                .map_err(|_| ReadReqError::BadRequest("invalid Content-Length header"))?;
            if parsed > MAX_BODY_BYTES {
                return Err(ReadReqError::PayloadTooLarge);
            }
            Some(parsed)
        }
        None => None,
    };

    let body = if is_chunked {
        read_chunked_request_body(stream, buf).await?
    } else if let Some(cl) = content_length {
        while buf.len() < cl {
            let read_res = tokio::time::timeout(REQUEST_READ_TIMEOUT, stream.read(&mut tmp)).await;
            let n = match read_res {
                Ok(Ok(0)) => {
                    return Err(ReadReqError::BadRequest("unexpected EOF in request body"));
                }
                Ok(Ok(n)) => n,
                Ok(Err(err)) => return Err(ReadReqError::Io(err)),
                Err(_) => return Err(ReadReqError::BadRequest("request body read timed out")),
            };
            buf.extend_from_slice(&tmp[..n]);
        }
        buf.drain(..cl).collect()
    } else {
        Vec::new()
    };

    let (raw_path, query) = match raw_target.split_once('?') {
        Some((p, q)) => (p, Some(q.to_owned())),
        None => (raw_target, None),
    };
    if !raw_path.starts_with('/') {
        return Err(ReadReqError::BadRequest("request path must start with '/'"));
    }

    Ok(HttpRequest {
        method,
        path: raw_path.to_owned(),
        query,
        headers,
        body,
        keep_alive,
    })
}

async fn read_chunked_request_body(
    stream: &mut TcpStream,
    buf: &mut Vec<u8>,
) -> std::result::Result<Vec<u8>, ReadReqError> {
    let mut out = Vec::new();
    let mut tmp = [0u8; 4096];

    loop {
        let line_end = loop {
            if let Some(pos) = buf.windows(2).position(|w| w == b"\r\n") {
                break pos;
            }
            if buf.len() > 4096 {
                return Err(ReadReqError::BadRequest("chunk size line too long"));
            }
            let read_res = tokio::time::timeout(REQUEST_READ_TIMEOUT, stream.read(&mut tmp)).await;
            let n = match read_res {
                Ok(Ok(0)) => {
                    return Err(ReadReqError::BadRequest("unexpected EOF in chunk header"));
                }
                Ok(Ok(n)) => n,
                Ok(Err(err)) => return Err(ReadReqError::Io(err)),
                Err(_) => return Err(ReadReqError::BadRequest("chunk read timed out")),
            };
            buf.extend_from_slice(&tmp[..n]);
        };

        let size_line = std::str::from_utf8(&buf[..line_end])
            .map_err(|_| ReadReqError::BadRequest("invalid UTF-8 in chunk size"))?;
        let size_hex = size_line.split(';').next().unwrap_or("").trim();
        let chunk_size = usize::from_str_radix(size_hex, 16)
            .map_err(|_| ReadReqError::BadRequest("invalid hex chunk size"))?;
        buf.drain(..line_end + 2);

        if chunk_size == 0 {
            // Consume optional trailer headers up to final CRLF.
            loop {
                if buf.starts_with(b"\r\n") {
                    buf.drain(..2);
                    break;
                }
                if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                    buf.drain(..pos + 4);
                    break;
                }
                if buf.len() > MAX_HEADER_BYTES {
                    return Err(ReadReqError::BadRequest("chunk trailers too large"));
                }
                let read_res =
                    tokio::time::timeout(REQUEST_READ_TIMEOUT, stream.read(&mut tmp)).await;
                let n = match read_res {
                    Ok(Ok(0)) => break,
                    Ok(Ok(n)) => n,
                    Ok(Err(err)) => return Err(ReadReqError::Io(err)),
                    Err(_) => return Err(ReadReqError::BadRequest("chunk trailer read timed out")),
                };
                buf.extend_from_slice(&tmp[..n]);
            }
            return Ok(out);
        }

        if out
            .len()
            .checked_add(chunk_size)
            .is_none_or(|n| n > MAX_BODY_BYTES)
        {
            return Err(ReadReqError::PayloadTooLarge);
        }

        let needed = chunk_size + 2;
        while buf.len() < needed {
            let read_res = tokio::time::timeout(REQUEST_READ_TIMEOUT, stream.read(&mut tmp)).await;
            let n = match read_res {
                Ok(Ok(0)) => return Err(ReadReqError::BadRequest("unexpected EOF in chunk body")),
                Ok(Ok(n)) => n,
                Ok(Err(err)) => return Err(ReadReqError::Io(err)),
                Err(_) => return Err(ReadReqError::BadRequest("chunk body read timed out")),
            };
            buf.extend_from_slice(&tmp[..n]);
        }

        if &buf[chunk_size..needed] != b"\r\n" {
            return Err(ReadReqError::BadRequest("malformed chunk trailing CRLF"));
        }
        out.extend_from_slice(&buf[..chunk_size]);
        buf.drain(..needed);
    }
}

pub(super) fn is_allowed_browser_origin(origin: &str) -> bool {
    let trimmed = origin.trim();
    if trimmed.is_empty() || trimmed.bytes().any(|b| b == b'\r' || b == b'\n' || b == 0) {
        return false;
    }
    let Ok(parsed) = url::Url::parse(trimmed) else {
        return false;
    };
    let scheme = parsed.scheme();
    if matches!(scheme, "tauri" | "capacitor" | "app") {
        return true;
    }
    if scheme != "http" && scheme != "https" {
        return false;
    }
    let Some(host) = parsed.host_str() else {
        return false;
    };
    let host_unbracketed = host.trim_start_matches('[').trim_end_matches(']');
    if host_unbracketed.eq_ignore_ascii_case("localhost")
        || host_unbracketed.eq_ignore_ascii_case("tauri.localhost")
        || host_unbracketed
            .to_ascii_lowercase()
            .ends_with(".localhost")
        || host_unbracketed.to_ascii_lowercase().ends_with(".local")
    {
        return true;
    }
    if let Ok(ip) = host_unbracketed.parse::<std::net::IpAddr>() {
        return match ip.to_canonical() {
            std::net::IpAddr::V4(v4) => {
                let o = v4.octets();
                v4.is_loopback()
                    || v4.is_private()
                    || v4.is_link_local()
                    || (o[0] == 100 && (o[1] & 0xc0) == 64)
            }
            std::net::IpAddr::V6(v6) => {
                let seg0 = v6.segments()[0];
                v6.is_loopback() || (seg0 & 0xfe00) == 0xfc00 || (seg0 & 0xffc0) == 0xfe80
            }
        };
    }
    false
}

async fn write_http_response(
    stream: &mut TcpStream,
    resp: &HttpResponse,
    is_head: bool,
    keep_alive: bool,
    origin: Option<&str>,
) -> std::io::Result<()> {
    let mut header_buf = String::with_capacity(384);
    header_buf.push_str(&format!("HTTP/1.1 {} {}\r\n", resp.status, resp.reason));
    for (k, v) in &resp.headers {
        header_buf.push_str(k);
        header_buf.push_str(": ");
        header_buf.push_str(v);
        header_buf.push_str("\r\n");
    }
    if let Some(allowed_origin) = origin.filter(|o| is_allowed_browser_origin(o)) {
        header_buf.push_str(&format!(
            "Access-Control-Allow-Origin: {allowed_origin}\r\n"
        ));
        header_buf.push_str("Vary: Origin\r\n");
        header_buf.push_str(
            "Access-Control-Allow-Methods: GET, HEAD, POST, PUT, PATCH, DELETE, OPTIONS\r\n",
        );
        header_buf.push_str(
            "Access-Control-Allow-Headers: Authorization, Content-Type, X-Requested-With\r\n",
        );
    }
    header_buf.push_str("X-Content-Type-Options: nosniff\r\n");
    header_buf.push_str("Referrer-Policy: same-origin\r\n");
    if resp.status != 304 && resp.status != 204 {
        header_buf.push_str(&format!("Content-Length: {}\r\n", resp.body.len()));
    }
    header_buf.push_str(if keep_alive {
        "Connection: keep-alive\r\n\r\n"
    } else {
        "Connection: close\r\n\r\n"
    });

    stream.write_all(header_buf.as_bytes()).await?;
    if !is_head && resp.status != 304 && resp.status != 204 && !resp.body.is_empty() {
        stream.write_all(&resp.body).await?;
    }
    stream.flush().await
}

// ============================================================================
// Authentication
// ============================================================================

fn constant_time_eq(expected: &[u8], provided: &[u8]) -> bool {
    let mut diff = (expected.len() ^ provided.len()) as u64;
    let max_len = expected.len().max(provided.len());
    for i in 0..max_len {
        let a = expected.get(i).copied().unwrap_or(0);
        let b = provided.get(i).copied().unwrap_or(0);
        diff |= u64::from(a ^ b);
    }
    diff == 0
}

fn encode_cookie_value(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for b in raw.bytes() {
        let safe = b.is_ascii_graphic() && !matches!(b, b';' | b',' | b'"' | b'\\' | b'%');
        if safe {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

fn extract_auth_cookie(headers: &BTreeMap<String, String>) -> Option<String> {
    let raw_cookie = headers.get("cookie")?;
    for part in raw_cookie.split(';') {
        let trimmed = part.trim();
        let Some((name, value)) = trimmed.split_once('=') else {
            continue;
        };
        if name.trim() == AUTH_COOKIE_NAME {
            let decoded = percent_encoding::percent_decode_str(value.trim())
                .decode_utf8_lossy()
                .into_owned();
            if !decoded.is_empty() {
                return Some(decoded);
            }
        }
    }
    None
}

fn extract_bearer_token(headers: &BTreeMap<String, String>) -> Option<&str> {
    let auth = headers.get("authorization")?;
    let mut parts = auth.splitn(2, char::is_whitespace);
    let scheme = parts.next()?;
    let token = parts.next()?.trim();
    if scheme.eq_ignore_ascii_case("bearer") && !token.is_empty() {
        Some(token)
    } else {
        None
    }
}

fn is_authenticated(state: &ServerState, headers: &BTreeMap<String, String>) -> bool {
    is_authenticated_with_query(state, headers, None)
}

fn is_authenticated_with_query(
    state: &ServerState,
    headers: &BTreeMap<String, String>,
    query: Option<&str>,
) -> bool {
    let Some(expected) = state.secret.as_deref() else {
        return true;
    };
    if let Some(bearer) = extract_bearer_token(headers) {
        if constant_time_eq(expected.as_bytes(), bearer.as_bytes()) {
            return true;
        }
    }
    if let Some(token) = clash_api::query_param(query, "token") {
        if constant_time_eq(expected.as_bytes(), token.as_bytes()) {
            return true;
        }
    }
    if let Some(cookie_val) = extract_auth_cookie(headers) {
        if constant_time_eq(expected.as_bytes(), cookie_val.as_bytes()) {
            return true;
        }
    }
    false
}

// ============================================================================
// REST API DTOs (Locked 1:1 Contract with `vela-proxy-ui`)
// ============================================================================

#[derive(Serialize)]
struct LocalAuthStatusResponse {
    auth_required: bool,
    authenticated: bool,
}

#[derive(Deserialize)]
struct LocalAuthRequest {
    secret: String,
}

#[derive(Serialize)]
struct LocalAuthResponse {
    ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<String>,
}

#[derive(Serialize)]
struct LocalNodeInfoResponse {
    hostname: String,
    os: &'static str,
    arch: &'static str,
    version: &'static str,
    controller_connected: bool,
    native_exit_count: usize,
    proxy_compat_supported: bool,
    enabled: bool,
    mode: String,
    apply_state: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    last_apply_error: Option<String>,
}

#[derive(Serialize)]
struct LocalPolicyResponse {
    policy: ProxyPolicyBundle,
    effective_policy: ProxyPolicyBundle,
    selected_group_targets: BTreeMap<String, String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    mode_override: Option<String>,
    visible_native_endpoints: Vec<OutboundEndpointSpec>,
    apply_state: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    last_apply_error: Option<String>,
    applied_effective_revision_sha256: String,
    desired_effective_revision_sha256: String,
}

#[derive(Deserialize)]
struct LocalPolicyUpdateRequest {
    policy: ProxyPolicyBundle,
    #[serde(default)]
    selected_group_targets: Option<BTreeMap<String, String>>,
    #[serde(default)]
    mode_override: Option<String>,
}

#[derive(Deserialize)]
struct LocalModeRequest {
    #[serde(default)]
    enabled: Option<bool>,
    #[serde(default)]
    mode: Option<String>,
}

#[derive(Serialize)]
struct LocalModeResponse {
    ok: bool,
    enabled: bool,
    mode: String,
}

#[derive(Serialize)]
struct ProxyGroupRuntimeDto {
    name: String,
    kind: String,
    active_target: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    manual_selection: Option<String>,
    candidates: Vec<String>,
}

#[derive(Serialize)]
struct ProxyEndpointRuntimeDto {
    id: String,
    name: String,
    kind: String,
    region: String,
    tags: Vec<String>,
    alive: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    rtt_ms: Option<u32>,
    tx_bytes: u64,
    rx_bytes: u64,
}

#[derive(Serialize)]
struct ProxyConnectionSummaryDto {
    id: String,
    protocol: String,
    src_addr: String,
    dst_host: String,
    dst_ip: String,
    dst_port: u32,
    matched_rule: String,
    outbound_id: String,
    outbound_kind: String,
    tx_bytes: u64,
    rx_bytes: u64,
    started_unix_ms: u64,
}

#[derive(Serialize)]
struct LocalRuntimeResponse {
    enabled: bool,
    mode: String,
    active_revision_sha256: String,
    proxy_compat_supported: bool,
    groups: Vec<ProxyGroupRuntimeDto>,
    endpoints: Vec<ProxyEndpointRuntimeDto>,
    connections: Vec<ProxyConnectionSummaryDto>,
}

#[derive(Deserialize)]
struct LocalGroupSelectRequest {
    target_id: String,
    #[serde(default)]
    mode_override: Option<String>,
}

#[derive(Serialize)]
struct LocalGroupSelectResponse {
    ok: bool,
    active_target: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    error_msg: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<String>,
}

#[derive(Default, Deserialize)]
struct LocalProbeRequest {
    #[serde(default)]
    group_name: Option<String>,
    #[serde(default)]
    endpoint_id: Option<String>,
}

#[derive(Serialize)]
struct LocalProbeResponse {
    endpoints: Vec<ProxyEndpointRuntimeDto>,
}

#[derive(Default, Deserialize)]
struct LocalImportRequest {
    #[serde(default)]
    content: Option<String>,
    #[serde(default)]
    url: Option<String>,
    #[serde(default)]
    format: Option<String>,
    #[serde(default)]
    include_regex: Option<String>,
    #[serde(default)]
    exclude_regex: Option<String>,
    #[serde(default)]
    provider_tag: Option<String>,
    #[serde(default)]
    #[allow(dead_code)]
    rule_mode: Option<vela_routing::SubscriptionRuleMode>,
}

#[derive(Serialize)]
struct LocalImportResponse {
    detected_format: String,
    total_parsed: usize,
    endpoints: Vec<OutboundEndpointSpec>,
    groups: Vec<PolicyGroupSpec>,
    rule_sets: Vec<RuleSetSpec>,
    rules: Vec<RuleSpec>,
    sub_rules: BTreeMap<String, Vec<RuleSpec>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    final_target: Option<String>,
    fake_ip_filter: Vec<String>,
    dns_rules: Vec<DnsRuleSpec>,
    warnings: Vec<String>,
}

#[derive(Default, Deserialize)]
struct LocalRefreshRequest {
    #[serde(default)]
    tag: Option<String>,
    #[serde(default)]
    subscription_id: Option<String>,
}

#[derive(Serialize)]
struct LocalRuleSetCacheResponse {
    items: Vec<LocalRuleSetCacheStatus>,
}

#[derive(Deserialize)]
struct LocalRefreshRuleSetCacheRequest {
    spec: RuleSetSpec,
}

#[derive(Deserialize)]
struct LocalParseRulesRequest {
    text: String,
}

#[derive(Serialize)]
struct LocalParseRulesResponse {
    rules: Vec<RuleSpec>,
    rule_sets: Vec<RuleSetSpec>,
    warnings: Vec<String>,
}

// ============================================================================
// Request Dispatcher
// ============================================================================

async fn dispatch_request(state: &ServerState, req: HttpRequest) -> HttpResponse {
    if req.method == "OPTIONS" {
        if let Some(origin) = req.headers.get("origin").map(String::as_str)
            && !is_allowed_browser_origin(origin)
        {
            return HttpResponse::error(403, "forbidden origin");
        }
        return HttpResponse::empty(204)
            .with_header("Allow", "GET, HEAD, POST, PUT, PATCH, DELETE, OPTIONS");
    }

    if state.secret.is_none()
        && let Some(origin) = req.headers.get("origin").map(String::as_str)
        && !is_allowed_browser_origin(origin)
        && (req.path.starts_with("/api/") || clash_api::is_clash_api_path(&req.path))
    {
        return HttpResponse::error(403, "forbidden cross-origin request");
    }

    if req.path.starts_with("/api/") {
        return dispatch_api_request(state, req).await;
    }

    if clash_api::is_clash_api_path(&req.path) {
        return clash_api::dispatch_clash_api(state, req).await;
    }

    if req.method != "GET" && req.method != "HEAD" {
        return HttpResponse::error(405, "method not allowed");
    }
    serve_embedded_asset(&req)
}

async fn dispatch_api_request(state: &ServerState, req: HttpRequest) -> HttpResponse {
    // Public auth endpoints.
    match (req.method.as_str(), req.path.as_str()) {
        ("GET", "/api/v1/local/auth/status") => {
            return HttpResponse::json(
                200,
                &LocalAuthStatusResponse {
                    auth_required: state.secret.is_some(),
                    authenticated: is_authenticated(state, &req.headers),
                },
            );
        }
        ("POST", "/api/v1/local/auth") => {
            return handle_auth_login(state, &req.body);
        }
        ("POST", "/api/v1/local/auth/logout") => {
            return HttpResponse::json(
                200,
                &LocalAuthResponse {
                    ok: true,
                    error: None,
                },
            )
            .with_header(
                "Set-Cookie",
                format!("{AUTH_COOKIE_NAME}=; HttpOnly; SameSite=Lax; Path=/; Max-Age=0"),
            );
        }
        _ => {}
    }

    // All remaining `/api/v1/local/*` endpoints require valid auth when secret is configured.
    if !is_authenticated(state, &req.headers) {
        return HttpResponse::error(401, "unauthorized");
    }

    match (req.method.as_str(), req.path.as_str()) {
        ("GET", "/api/v1/local/info") => handle_info(state).await,
        ("GET", "/api/v1/local/policy") => handle_get_policy(state).await,
        ("PUT", "/api/v1/local/policy") => handle_put_policy(state, &req.body).await,
        ("POST", "/api/v1/local/mode") => handle_set_mode(state, &req.body).await,
        ("GET", "/api/v1/local/runtime") => handle_get_runtime(state).await,
        ("POST", "/api/v1/local/probe") => handle_probe(state, &req.body).await,
        ("POST", "/api/v1/local/import") => handle_import(&req.body).await,
        ("POST", "/api/v1/local/refresh") => handle_refresh(state, &req.body).await,
        ("GET", "/api/v1/local/ruleset-cache") => handle_list_ruleset_cache(state),
        ("POST", "/api/v1/local/ruleset-cache/refresh") => {
            handle_refresh_ruleset_cache(state, &req.body).await
        }
        ("POST", "/api/v1/local/parse-rules") => handle_parse_rules(&req.body),
        ("POST", "/api/v1/local/test-rule") => handle_test_rule(state, &req.body).await,
        ("POST", path)
            if path.starts_with("/api/v1/local/groups/") && path.ends_with("/select") =>
        {
            let Some(encoded) = path
                .strip_prefix("/api/v1/local/groups/")
                .and_then(|s| s.strip_suffix("/select"))
                .filter(|s| !s.is_empty() && !s.contains('/'))
            else {
                return HttpResponse::error(404, "not found");
            };
            let group_name = percent_encoding::percent_decode_str(encoded)
                .decode_utf8_lossy()
                .into_owned();
            handle_select_group(state, group_name, &req.body).await
        }
        _ => HttpResponse::error(404, "not found"),
    }
}

fn handle_auth_login(state: &ServerState, body: &[u8]) -> HttpResponse {
    let Some(expected) = state.secret.as_deref() else {
        return HttpResponse::json(
            200,
            &LocalAuthResponse {
                ok: true,
                error: None,
            },
        );
    };
    let req: LocalAuthRequest = match serde_json::from_slice(body) {
        Ok(r) => r,
        Err(err) => return HttpResponse::error(400, format!("invalid auth request: {err}")),
    };
    if !constant_time_eq(expected.as_bytes(), req.secret.trim().as_bytes()) {
        return HttpResponse::json(
            401,
            &LocalAuthResponse {
                ok: false,
                error: Some("invalid secret".to_owned()),
            },
        );
    }
    let cookie_val = encode_cookie_value(expected);
    HttpResponse::json(
        200,
        &LocalAuthResponse {
            ok: true,
            error: None,
        },
    )
    .with_header(
        "Set-Cookie",
        format!("{AUTH_COOKIE_NAME}={cookie_val}; HttpOnly; SameSite=Lax; Path=/"),
    )
}

async fn handle_info(state: &ServerState) -> HttpResponse {
    let snap = match state.manager.get_host_snapshot().await {
        Ok(s) => s,
        Err(err) => return HttpResponse::error(500, format!("failed to read host state: {err}")),
    };
    let hostname = gethostname::gethostname().to_string_lossy().into_owned();
    HttpResponse::json(
        200,
        &LocalNodeInfoResponse {
            hostname,
            os: std::env::consts::OS,
            arch: std::env::consts::ARCH,
            version: crate::common::constants::EASYTIER_VERSION,
            controller_connected: snap
                .controller_scope
                .as_deref()
                .is_some_and(|s| !s.trim().is_empty()),
            native_exit_count: snap.visible_native_endpoints.len(),
            proxy_compat_supported: cfg!(feature = "proxy-compat"),
            enabled: snap.effective_policy.enabled,
            mode: snap.effective_policy.mode.as_str().to_owned(),
            apply_state: snap.apply_state.as_str().to_owned(),
            last_apply_error: snap.last_apply_error,
        },
    )
}

fn build_policy_response(snap: vela_routing::DeviceProxyHostSnapshot) -> LocalPolicyResponse {
    let (policy, selected_group_targets, mode_override) = match snap.local_baseline {
        Some(b) => (
            b.policy,
            b.selected_group_targets,
            b.mode_override.map(|m| m.as_str().to_owned()),
        ),
        None => (snap.effective_policy.clone(), BTreeMap::new(), None),
    };
    LocalPolicyResponse {
        policy,
        effective_policy: snap.effective_policy,
        selected_group_targets,
        mode_override,
        visible_native_endpoints: snap.visible_native_endpoints,
        apply_state: snap.apply_state.as_str().to_owned(),
        last_apply_error: snap.last_apply_error,
        applied_effective_revision_sha256: snap.applied_effective_revision_sha256,
        desired_effective_revision_sha256: snap.desired_effective_revision_sha256,
    }
}

async fn handle_get_policy(state: &ServerState) -> HttpResponse {
    match state.manager.get_host_snapshot().await {
        Ok(snap) => HttpResponse::json(200, &build_policy_response(snap)),
        Err(err) => HttpResponse::error(500, format!("failed to load local policy: {err}")),
    }
}

async fn handle_put_policy(state: &ServerState, body: &[u8]) -> HttpResponse {
    let req: LocalPolicyUpdateRequest = match serde_json::from_slice(body) {
        Ok(r) => r,
        Err(err) => return HttpResponse::error(400, format!("invalid policy JSON: {err}")),
    };

    let mode_override = match req
        .mode_override
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(raw) => match RoutingMode::parse(raw) {
            Some(mode) => Some(mode),
            None => {
                return HttpResponse::error(400, format!("unsupported routing mode '{raw}'"));
            }
        },
        None => None,
    };

    let existing_targets = match req.selected_group_targets {
        Some(targets) => targets,
        None => state
            .manager
            .get_host_snapshot()
            .await
            .ok()
            .and_then(|s| s.local_baseline)
            .map(|b| b.selected_group_targets)
            .unwrap_or_default(),
    };

    let baseline = LocalProxyBaseline {
        policy: req.policy,
        selected_group_targets: existing_targets,
        mode_override,
        source: "gui".to_owned(),
        updated_unix_ms: unix_now_ms(),
    };

    if let Err(err) = state.manager.save_local_baseline_value(baseline).await {
        return HttpResponse::error(500, format!("failed to save local policy: {err}"));
    }
    match state.manager.get_host_snapshot().await {
        Ok(snap) => HttpResponse::json(200, &build_policy_response(snap)),
        Err(err) => HttpResponse::error(500, format!("failed to reload local policy: {err}")),
    }
}

async fn handle_set_mode(state: &ServerState, body: &[u8]) -> HttpResponse {
    let req: LocalModeRequest = match serde_json::from_slice(body) {
        Ok(r) => r,
        Err(err) => return HttpResponse::error(400, format!("invalid mode request: {err}")),
    };

    let parsed_mode = match req.mode.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        Some(raw) => match RoutingMode::parse(raw) {
            Some(mode) => Some(mode),
            None => {
                return HttpResponse::error(400, format!("unsupported routing mode '{raw}'"));
            }
        },
        None => None,
    };

    let snap = match state.manager.get_host_snapshot().await {
        Ok(s) => s,
        Err(err) => return HttpResponse::error(500, format!("failed to read local state: {err}")),
    };

    let mut baseline = snap.local_baseline.unwrap_or_else(|| LocalProxyBaseline {
        policy: snap.effective_policy,
        selected_group_targets: BTreeMap::new(),
        mode_override: None,
        source: "gui".to_owned(),
        updated_unix_ms: unix_now_ms(),
    });

    if let Some(enabled) = req.enabled {
        baseline.policy.enabled = enabled;
    }
    if let Some(mode) = parsed_mode {
        baseline.policy.mode = mode;
        baseline.mode_override = None;
    }
    baseline.source = "gui".to_owned();
    baseline.updated_unix_ms = unix_now_ms();

    let save_resp = match state.manager.save_local_baseline_value(baseline).await {
        Ok(r) => r,
        Err(err) => return HttpResponse::error(500, format!("failed to update mode: {err}")),
    };
    let updated = match state.manager.get_host_snapshot().await {
        Ok(s) => s,
        Err(err) => return HttpResponse::error(500, format!("failed to reload state: {err}")),
    };

    HttpResponse::json(
        200,
        &LocalModeResponse {
            ok: save_resp.ok,
            enabled: updated.effective_policy.enabled,
            mode: updated.effective_policy.mode.as_str().to_owned(),
        },
    )
}

async fn handle_get_runtime(state: &ServerState) -> HttpResponse {
    let snap = match state.manager.query_runtime(true).await {
        Ok(s) => s,
        Err(err) => return HttpResponse::error(500, format!("failed to query runtime: {err}")),
    };
    HttpResponse::json(
        200,
        &LocalRuntimeResponse {
            enabled: snap.enabled,
            mode: snap.mode.as_str().to_owned(),
            active_revision_sha256: snap.revision_sha256,
            proxy_compat_supported: cfg!(feature = "proxy-compat"),
            groups: snap
                .groups
                .into_iter()
                .map(|g| ProxyGroupRuntimeDto {
                    name: g.name,
                    kind: g.kind.as_str().to_owned(),
                    active_target: g.active_target,
                    manual_selection: g.manual_selection,
                    candidates: g.candidates,
                })
                .collect(),
            endpoints: snap
                .endpoints
                .into_iter()
                .map(map_endpoint_runtime_dto)
                .collect(),
            connections: snap
                .connections
                .into_iter()
                .map(|c| ProxyConnectionSummaryDto {
                    id: c.id,
                    protocol: c.protocol,
                    src_addr: c.src_addr,
                    dst_host: c.dst_host,
                    dst_ip: c.dst_ip,
                    dst_port: u32::from(c.dst_port),
                    matched_rule: c.matched_rule,
                    outbound_id: c.outbound_id,
                    outbound_kind: c.outbound_kind.as_str().to_owned(),
                    tx_bytes: c.tx_bytes,
                    rx_bytes: c.rx_bytes,
                    started_unix_ms: c.started_unix_ms,
                })
                .collect(),
        },
    )
}

async fn handle_select_group(state: &ServerState, group_name: String, body: &[u8]) -> HttpResponse {
    let req: LocalGroupSelectRequest = match serde_json::from_slice(body) {
        Ok(r) => r,
        Err(err) => {
            return HttpResponse::error(400, format!("invalid select group request: {err}"));
        }
    };
    let resp = match state
        .manager
        .select_group_target(SelectProxyGroupTargetRequest {
            inst_id: None,
            group_name,
            target_id: req.target_id,
            mode_override: req.mode_override,
        })
        .await
    {
        Ok(r) => r,
        Err(err) => return HttpResponse::error(500, format!("failed to select target: {err}")),
    };
    let status = if resp.ok { 200 } else { 400 };
    HttpResponse::json(
        status,
        &LocalGroupSelectResponse {
            ok: resp.ok,
            active_target: resp.active_target,
            error: if resp.ok {
                None
            } else {
                resp.error_msg.clone()
            },
            error_msg: resp.error_msg,
        },
    )
}

async fn handle_probe(state: &ServerState, body: &[u8]) -> HttpResponse {
    let req: LocalProbeRequest = if body.is_empty() || body.iter().all(u8::is_ascii_whitespace) {
        LocalProbeRequest::default()
    } else {
        match serde_json::from_slice(body) {
            Ok(r) => r,
            Err(err) => return HttpResponse::error(400, format!("invalid probe request: {err}")),
        }
    };
    match state
        .manager
        .trigger_probe(req.group_name, req.endpoint_id)
        .await
    {
        Ok(endpoints) => HttpResponse::json(
            200,
            &LocalProbeResponse {
                endpoints: endpoints
                    .into_iter()
                    .map(map_endpoint_runtime_dto)
                    .collect(),
            },
        ),
        Err(err) => HttpResponse::error(500, format!("probe failed: {err}")),
    }
}

async fn handle_import(body: &[u8]) -> HttpResponse {
    let req: LocalImportRequest = match serde_json::from_slice(body) {
        Ok(r) => r,
        Err(err) => return HttpResponse::error(400, format!("invalid import request: {err}")),
    };

    let raw_content = match req
        .content
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(content) => content.to_owned(),
        None => {
            let Some(raw_url) = req.url.as_deref().map(str::trim).filter(|s| !s.is_empty()) else {
                return HttpResponse::error(400, "subscription content or url must not be empty");
            };
            let bytes = match ruleset_store::fetch_http_bytes_limited(
                raw_url,
                DEFAULT_MAX_RULESET_BYTES,
                IMPORT_FETCH_TIMEOUT,
            )
            .await
            {
                Ok(b) => b,
                Err(err) => {
                    return HttpResponse::error(
                        400,
                        format!("failed to fetch subscription: {err:#}"),
                    );
                }
            };
            match String::from_utf8(bytes) {
                Ok(text) => text.trim_start_matches('\u{feff}').to_owned(),
                Err(err) => {
                    return HttpResponse::error(
                        400,
                        format!("subscription response is not valid UTF-8: {err}"),
                    );
                }
            }
        }
    };

    #[cfg(not(feature = "proxy-compat"))]
    {
        let _ = raw_content;
        HttpResponse::error(400, "proxy-compat feature is disabled on this node")
    }

    #[cfg(feature = "proxy-compat")]
    {
        let parsed = match vela_proxy_compat::parse_subscription(
            &raw_content,
            &vela_proxy_compat::SubscriptionParseOptions {
                format_hint: req.format,
                include_regex: req.include_regex,
                exclude_regex: req.exclude_regex,
                provider_tag: req.provider_tag,
            },
        ) {
            Ok(p) => p,
            Err(err) => return HttpResponse::error(400, err.to_string()),
        };

        let mut warnings = parsed.warnings;
        let filtered_out = parsed.total_parsed.saturating_sub(parsed.endpoints.len());
        if filtered_out > 0 {
            warnings.push(format!("{filtered_out} endpoint(s) excluded by filters"));
        }
        if parsed.endpoints.is_empty() && parsed.rules.is_empty() && parsed.rule_sets.is_empty() {
            warnings.push("no proxy endpoints matched the submitted content".to_owned());
        }

        HttpResponse::json(
            200,
            &LocalImportResponse {
                detected_format: parsed.detected_format,
                total_parsed: parsed.total_parsed,
                endpoints: parsed.endpoints,
                groups: parsed.groups,
                rule_sets: parsed.rule_sets,
                rules: parsed.rules,
                sub_rules: parsed.sub_rules,
                final_target: parsed.final_target,
                fake_ip_filter: parsed.fake_ip_filter,
                dns_rules: parsed.dns_rules,
                warnings,
            },
        )
    }
}

async fn handle_refresh(state: &ServerState, body: &[u8]) -> HttpResponse {
    let req: LocalRefreshRequest = if body.is_empty() || body.iter().all(u8::is_ascii_whitespace) {
        LocalRefreshRequest::default()
    } else {
        match serde_json::from_slice(body) {
            Ok(r) => r,
            Err(err) => return HttpResponse::error(400, format!("invalid refresh request: {err}")),
        }
    };

    match state
        .manager
        .refresh_local_sources(req.tag, req.subscription_id)
        .await
    {
        Ok(res) => HttpResponse::json(200, &res),
        Err(err) => HttpResponse::error(400, err),
    }
}

fn handle_list_ruleset_cache(state: &ServerState) -> HttpResponse {
    let items = state.manager.ruleset_store().list_status();
    HttpResponse::json(200, &LocalRuleSetCacheResponse { items })
}

async fn handle_refresh_ruleset_cache(state: &ServerState, body: &[u8]) -> HttpResponse {
    let req: LocalRefreshRuleSetCacheRequest = match serde_json::from_slice(body) {
        Ok(r) => r,
        Err(err) => {
            return HttpResponse::error(400, format!("invalid ruleset refresh request: {err}"));
        }
    };
    match state
        .manager
        .ruleset_store()
        .refresh_single_spec(&req.spec)
        .await
    {
        Ok(status) => {
            let _ = state.manager.reconcile_now().await;
            HttpResponse::json(200, &status)
        }
        Err(err) => HttpResponse::error(400, err),
    }
}

fn handle_parse_rules(body: &[u8]) -> HttpResponse {
    let req: LocalParseRulesRequest = match serde_json::from_slice(body) {
        Ok(r) => r,
        Err(err) => return HttpResponse::error(400, format!("invalid parse-rules request: {err}")),
    };

    #[cfg(not(feature = "proxy-compat"))]
    {
        let _ = req;
        HttpResponse::error(400, "proxy-compat feature is disabled on this node")
    }

    #[cfg(feature = "proxy-compat")]
    {
        let (rules, rule_sets, warnings) = vela_proxy_compat::parse_rules_text(&req.text);
        HttpResponse::json(
            200,
            &LocalParseRulesResponse {
                rules,
                rule_sets,
                warnings,
            },
        )
    }
}

async fn handle_test_rule(state: &ServerState, body: &[u8]) -> HttpResponse {
    let req: LocalRuleTestReq = match serde_json::from_slice(body) {
        Ok(r) => r,
        Err(err) => return HttpResponse::error(400, format!("invalid test-rule request: {err}")),
    };
    match state.manager.test_local_rule(req).await {
        Ok(resp) => HttpResponse::json(200, &resp),
        Err(err) => HttpResponse::error(400, err),
    }
}

fn map_endpoint_runtime_dto(e: vela_routing::EndpointRuntimeSnapshot) -> ProxyEndpointRuntimeDto {
    ProxyEndpointRuntimeDto {
        id: e.id,
        name: e.name,
        kind: e.kind.as_str().to_owned(),
        region: e.region,
        tags: e.tags,
        alive: e.alive,
        rtt_ms: e.rtt_ms,
        tx_bytes: e.tx_bytes,
        rx_bytes: e.rx_bytes,
    }
}

// ============================================================================
// Embedded Static Asset Serving + SPA Fallback + Gzip / ETag Negotiation
// ============================================================================

fn serve_embedded_asset(req: &HttpRequest) -> HttpResponse {
    if req.path.contains("..") {
        return HttpResponse::error(404, "not found");
    }

    let asset = embedded_assets::lookup_embedded_ui_asset(&req.path).or_else(|| {
        let last_seg = req.path.rsplit('/').next().unwrap_or("");
        if !last_seg.contains('.') {
            embedded_assets::lookup_embedded_ui_asset("/index.html")
        } else {
            None
        }
    });

    let Some(asset) = asset else {
        return HttpResponse::error(404, "not found");
    };

    let cache_control = if asset.immutable {
        "public, max-age=31536000, immutable"
    } else {
        "no-cache"
    };

    if let Some(inm) = req.headers.get("if-none-match") {
        if etag_matches(inm, asset.etag) {
            return HttpResponse::empty(304)
                .with_header("ETag", asset.etag)
                .with_header("Cache-Control", cache_control)
                .with_header("Vary", "Accept-Encoding");
        }
    }

    let use_gzip = asset.gzip.is_some()
        && req
            .headers
            .get("accept-encoding")
            .is_some_and(|v| accepts_gzip(v));

    let body = if use_gzip {
        asset.gzip.unwrap().to_vec()
    } else {
        asset.raw.to_vec()
    };

    let mut resp = HttpResponse {
        status: 200,
        reason: "OK",
        headers: vec![
            ("Content-Type".to_owned(), asset.content_type.to_owned()),
            ("ETag".to_owned(), asset.etag.to_owned()),
            ("Cache-Control".to_owned(), cache_control.to_owned()),
            ("Vary".to_owned(), "Accept-Encoding".to_owned()),
        ],
        body,
    };
    if use_gzip {
        resp.headers
            .push(("Content-Encoding".to_owned(), "gzip".to_owned()));
    }
    resp
}

fn etag_matches(if_none_match: &str, current_etag: &str) -> bool {
    let trimmed = if_none_match.trim();
    if trimmed == "*" {
        return true;
    }
    let clean_current = current_etag.trim_start_matches("W/");
    trimmed.split(',').any(|part| {
        let candidate = part.trim().trim_start_matches("W/");
        candidate == clean_current
    })
}

fn accepts_gzip(accept_encoding: &str) -> bool {
    for part in accept_encoding.split(',') {
        let mut segs = part.split(';');
        let enc = segs.next().unwrap_or("").trim();
        if !enc.eq_ignore_ascii_case("gzip") {
            continue;
        }
        let disabled = segs.any(|p| {
            let p = p.trim();
            if let Some(q) = p.strip_prefix("q=").or_else(|| p.strip_prefix("Q=")) {
                q.trim().parse::<f32>().ok().is_some_and(|val| val <= 0.0)
            } else {
                false
            }
        });
        if !disabled {
            return true;
        }
    }
    false
}

fn unix_now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis()
        .min(u128::from(u64::MAX)) as u64
}

#[cfg(test)]
mod tests {
    use super::*;
    use async_trait::async_trait;
    use std::sync::atomic::{AtomicBool, Ordering};
    use vela_routing::{CompiledRuleSet, LocalInboundConfig, PolicyGroupKind, RuleMatch};

    use crate::instance::runtime_host::device_proxy_manager::{
        DesiredStandaloneSpec, DeviceProxyInstanceDriver, DeviceProxyManagerConfig,
        PolicyApplyOutcome,
    };

    #[derive(Clone, Default)]
    struct DummyDriver {
        running: Arc<AtomicBool>,
    }

    #[async_trait]
    impl DeviceProxyInstanceDriver for DummyDriver {
        async fn start_standalone(
            &self,
            _spec: &DesiredStandaloneSpec,
            _timeout: Duration,
        ) -> std::result::Result<(), String> {
            self.running.store(true, Ordering::Release);
            Ok(())
        }

        async fn stop_standalone(&self) -> std::result::Result<(), String> {
            self.running.store(false, Ordering::Release);
            Ok(())
        }

        fn is_standalone_running(&self) -> bool {
            self.running.load(Ordering::Acquire)
        }

        async fn apply_policy(
            &self,
            policy: ProxyPolicyBundle,
            _mode_override: Option<RoutingMode>,
            _selected_group_targets: &BTreeMap<String, String>,
        ) -> std::result::Result<PolicyApplyOutcome, String> {
            Ok(PolicyApplyOutcome {
                active_revision_sha256: policy.revision_sha256(),
                mixed_inbound_error: None,
            })
        }

        async fn apply_policy_with_rulesets(
            &self,
            policy: ProxyPolicyBundle,
            mode_override: Option<RoutingMode>,
            selected_group_targets: &BTreeMap<String, String>,
            _compiled_rule_sets: &std::collections::HashMap<String, Arc<CompiledRuleSet>>,
        ) -> std::result::Result<PolicyApplyOutcome, String> {
            self.apply_policy(policy, mode_override, selected_group_targets)
                .await
        }
    }

    struct RawHttpResp {
        status: u16,
        headers: BTreeMap<String, String>,
        body: Vec<u8>,
    }

    async fn send_raw_http(addr: SocketAddr, request: &str) -> RawHttpResp {
        let mut sock = TcpStream::connect(addr).await.unwrap();
        sock.write_all(request.as_bytes()).await.unwrap();
        sock.flush().await.unwrap();

        let mut buf = Vec::new();
        sock.read_to_end(&mut buf).await.unwrap();
        let hdr_end = buf
            .windows(4)
            .position(|w| w == b"\r\n\r\n")
            .expect("HTTP response missing header terminator");
        let hdr_txt = std::str::from_utf8(&buf[..hdr_end]).unwrap();
        let mut lines = hdr_txt.split("\r\n");
        let status: u16 = lines
            .next()
            .unwrap()
            .split_whitespace()
            .nth(1)
            .unwrap()
            .parse()
            .unwrap();
        let mut headers = BTreeMap::new();
        for line in lines {
            if let Some((k, v)) = line.split_once(':') {
                headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_owned());
            }
        }
        RawHttpResp {
            status,
            headers,
            body: buf[hdr_end + 4..].to_vec(),
        }
    }

    async fn send_json_req(
        addr: SocketAddr,
        method: &str,
        path: &str,
        extra_headers: &[(&str, &str)],
        body: Option<&str>,
    ) -> RawHttpResp {
        let host = match addr {
            SocketAddr::V4(v4) => format!("{v4}"),
            SocketAddr::V6(v6) => format!("[{}]:{}", v6.ip(), v6.port()),
        };
        let payload = body.unwrap_or("");
        let mut req = format!(
            "{method} {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\nContent-Length: {}\r\n",
            payload.len()
        );
        if body.is_some() {
            req.push_str("Content-Type: application/json\r\n");
        }
        for (k, v) in extra_headers {
            req.push_str(&format!("{k}: {v}\r\n"));
        }
        req.push_str("\r\n");
        req.push_str(payload);
        send_raw_http(addr, &req).await
    }

    async fn start_test_manager(dir: &std::path::Path) -> Arc<DeviceProxyManager> {
        let cfg = DeviceProxyManagerConfig {
            state_dir: dir.to_path_buf(),
            controller_scope: None,
            mobile_vpn_coordinated: false,
            initial_paused: false,
            instance_start_timeout: Duration::from_secs(5),
            policy_file_override: None,
            ignore_env_policy_file: true,
            subscribe_global_mesh_bridge: false,
        };
        DeviceProxyManager::start_with_driver(cfg, Arc::new(DummyDriver::default()))
            .await
            .unwrap()
    }

    async fn verify_full_local_web_ui_suite(bind_addr: &str) {
        let temp = tempfile::tempdir().unwrap();
        let mgr = start_test_manager(temp.path()).await;
        mgr.ruleset_store().set_allow_loopback_for_test(true);
        let secret = "vela-super-secret-42";
        let handle = start_local_proxy_web_ui(bind_addr, Some(secret.to_owned()), mgr)
            .await
            .unwrap();
        let addr = handle.local_addr();

        // 1. Static embedded `/` HTML, security headers, ETag -> 304, and gzip negotiation.
        let home = send_json_req(addr, "GET", "/", &[("Accept-Encoding", "gzip")], None).await;
        assert_eq!(home.status, 200);
        assert!(
            home.headers["content-type"].contains("text/html"),
            "unexpected content-type: {:?}",
            home.headers
        );
        assert_eq!(home.headers["x-content-type-options"], "nosniff");
        assert_eq!(home.headers["referrer-policy"], "same-origin");
        if embedded_assets::lookup_embedded_ui_asset("/index.html")
            .is_some_and(|a| a.gzip.is_some())
        {
            assert_eq!(
                home.headers.get("content-encoding").map(String::as_str),
                Some("gzip")
            );
            assert!(home.body.starts_with(&[0x1f, 0x8b]));
        }
        let home_plain = send_json_req(addr, "GET", "/", &[], None).await;
        assert_eq!(home_plain.status, 200);
        assert!(!home_plain.headers.contains_key("content-encoding"));
        assert!(
            String::from_utf8_lossy(&home_plain.body)
                .to_ascii_lowercase()
                .contains("<!doctype html")
        );
        let etag = home.headers["etag"].clone();
        assert!(!etag.is_empty());

        let not_modified =
            send_json_req(addr, "GET", "/", &[("If-None-Match", etag.as_str())], None).await;
        assert_eq!(not_modified.status, 304);
        assert!(not_modified.body.is_empty());

        // SPA fallback route serves index.html.
        let spa = send_json_req(addr, "GET", "/ui", &[], None).await;
        assert_eq!(spa.status, 200);
        assert!(spa.headers["content-type"].contains("text/html"));

        // 2. Auth gate: status, 401 without token, login sets HttpOnly cookie, Bearer & cookie both work.
        let auth_status = send_json_req(addr, "GET", "/api/v1/local/auth/status", &[], None).await;
        assert_eq!(auth_status.status, 200);
        let auth_json: serde_json::Value = serde_json::from_slice(&auth_status.body).unwrap();
        assert_eq!(auth_json["auth_required"], true);
        assert_eq!(auth_json["authenticated"], false);

        let unauth_info = send_json_req(addr, "GET", "/api/v1/local/info", &[], None).await;
        assert_eq!(unauth_info.status, 401);

        let bad_login = send_json_req(
            addr,
            "POST",
            "/api/v1/local/auth",
            &[],
            Some(r#"{"secret":"wrong"}"#),
        )
        .await;
        assert_eq!(bad_login.status, 401);

        let login = send_json_req(
            addr,
            "POST",
            "/api/v1/local/auth",
            &[],
            Some(r#"{"secret":"vela-super-secret-42"}"#),
        )
        .await;
        assert_eq!(login.status, 200);
        let set_cookie = login.headers["set-cookie"].clone();
        assert!(set_cookie.contains("vela_local_token=vela-super-secret-42"));
        assert!(set_cookie.contains("HttpOnly"));
        assert!(set_cookie.contains("SameSite=Lax"));
        let cookie_pair = set_cookie.split(';').next().unwrap().to_owned();

        let authed_cookie = send_json_req(
            addr,
            "GET",
            "/api/v1/local/info",
            &[("Cookie", cookie_pair.as_str())],
            None,
        )
        .await;
        assert_eq!(authed_cookie.status, 200);
        let info_json: serde_json::Value = serde_json::from_slice(&authed_cookie.body).unwrap();
        assert_eq!(info_json["enabled"], false);
        assert_eq!(info_json["mode"], "smart_rule");

        let bearer_hdr = format!("Bearer {secret}");
        let auth_hdrs = [("Authorization", bearer_hdr.as_str())];

        // 3. GET/PUT /api/v1/local/policy & POST /api/v1/local/mode & group select.
        let get_pol = send_json_req(addr, "GET", "/api/v1/local/policy", &auth_hdrs, None).await;
        assert_eq!(get_pol.status, 200);
        let pol_json: serde_json::Value = serde_json::from_slice(&get_pol.body).unwrap();
        assert_eq!(pol_json["policy"]["preset_mode"], "bypass_cn");

        let mut custom_policy = ProxyPolicyBundle {
            enabled: true,
            mode: RoutingMode::SmartRule,
            default_group: "节点选择".to_owned(),
            local_inbound: LocalInboundConfig {
                mixed_enabled: false,
                ..Default::default()
            },
            groups: vec![PolicyGroupSpec {
                name: "节点选择".to_owned(),
                kind: PolicyGroupKind::Select,
                candidates: vec!["DIRECT".to_owned()],
                filter: None,
                default_target: Some("DIRECT".to_owned()),
                probe_url: vela_routing::default_probe_url(),
                probe_interval_secs: vela_routing::default_probe_interval_secs(),
                latency_threshold_ms: vela_routing::default_latency_threshold_ms(),
                tolerance_ms: 0,
                region_priority: Vec::new(),
            }],
            rules: vec![RuleSpec {
                id: "r-cn".to_owned(),
                name: "CN Direct".to_owned(),
                enabled: true,
                matcher: RuleMatch {
                    rule_set: vec!["geosite-cn".to_owned()],
                    ..Default::default()
                },
                target: "DIRECT".to_owned(),
                ..Default::default()
            }],
            ..Default::default()
        };
        let put_body = serde_json::json!({ "policy": custom_policy }).to_string();
        let put_resp = send_json_req(
            addr,
            "PUT",
            "/api/v1/local/policy",
            &auth_hdrs,
            Some(&put_body),
        )
        .await;
        assert_eq!(put_resp.status, 200);

        // URL percent-encoded UTF-8 group name selection.
        let select_resp = send_json_req(
            addr,
            "POST",
            "/api/v1/local/groups/%E8%8A%82%E7%82%B9%E9%80%89%E6%8B%A9/select",
            &auth_hdrs,
            Some(r#"{"target_id":"DIRECT"}"#),
        )
        .await;
        assert_eq!(select_resp.status, 200);
        let sel_json: serde_json::Value = serde_json::from_slice(&select_resp.body).unwrap();
        assert_eq!(sel_json["ok"], true);
        assert_eq!(sel_json["active_target"], "DIRECT");

        // POST /api/v1/local/mode
        let mode_resp = send_json_req(
            addr,
            "POST",
            "/api/v1/local/mode",
            &auth_hdrs,
            Some(r#"{"enabled":true,"mode":"global_proxy"}"#),
        )
        .await;
        assert_eq!(mode_resp.status, 200);
        let mode_json: serde_json::Value = serde_json::from_slice(&mode_resp.body).unwrap();
        assert_eq!(mode_json["ok"], true);
        assert_eq!(mode_json["enabled"], true);
        assert_eq!(mode_json["mode"], "global_proxy");

        // GET /api/v1/local/runtime
        let rt_resp = send_json_req(addr, "GET", "/api/v1/local/runtime", &auth_hdrs, None).await;
        assert_eq!(rt_resp.status, 200);
        let rt_json: serde_json::Value = serde_json::from_slice(&rt_resp.body).unwrap();
        assert_eq!(rt_json["enabled"], true);
        assert_eq!(rt_json["mode"], "global_proxy");

        // POST /api/v1/local/probe
        let probe_resp =
            send_json_req(addr, "POST", "/api/v1/local/probe", &auth_hdrs, Some("{}")).await;
        assert_eq!(probe_resp.status, 200);
        let probe_json: serde_json::Value = serde_json::from_slice(&probe_resp.body).unwrap();
        assert!(probe_json["endpoints"].is_array());

        // 4. POST /api/v1/local/parse-rules & POST /api/v1/local/import (Clash YAML & sing-box JSON).
        #[cfg(feature = "proxy-compat")]
        {
            let parse_resp = send_json_req(
                addr,
                "POST",
                "/api/v1/local/parse-rules",
                &auth_hdrs,
                Some(r#"{"text":"DOMAIN-SUFFIX,google.com,PROXY\nIP-CIDR,1.1.1.0/24,DIRECT"}"#),
            )
            .await;
            assert_eq!(parse_resp.status, 200);
            let parsed_rules: serde_json::Value = serde_json::from_slice(&parse_resp.body).unwrap();
            assert_eq!(parsed_rules["rules"].as_array().unwrap().len(), 2);

            let clash_yaml = "proxies:\n  - name: HK-Trojan\n    type: trojan\n    server: 198.51.100.1\n    port: 443\n    password: pass\n";
            let import_clash = send_json_req(
                addr,
                "POST",
                "/api/v1/local/import",
                &auth_hdrs,
                Some(&serde_json::json!({ "content": clash_yaml }).to_string()),
            )
            .await;
            assert_eq!(import_clash.status, 200);
            let clash_json: serde_json::Value = serde_json::from_slice(&import_clash.body).unwrap();
            assert_eq!(clash_json["endpoints"].as_array().unwrap().len(), 1);
            assert_eq!(clash_json["endpoints"][0]["name"], "HK-Trojan");

            let singbox_json = serde_json::json!({
                "outbounds": [
                    {
                        "type": "vless",
                        "tag": "JP-VLESS",
                        "server": "198.51.100.2",
                        "server_port": 443,
                        "uuid": "11111111-2222-3333-4444-555555555555"
                    }
                ]
            })
            .to_string();
            let import_sb = send_json_req(
                addr,
                "POST",
                "/api/v1/local/import",
                &auth_hdrs,
                Some(&serde_json::json!({ "content": singbox_json }).to_string()),
            )
            .await;
            assert_eq!(import_sb.status, 200);
            let sb_json: serde_json::Value = serde_json::from_slice(&import_sb.body).unwrap();
            assert_eq!(sb_json["endpoints"].as_array().unwrap().len(), 1);
            assert_eq!(sb_json["endpoints"][0]["name"], "JP-VLESS");
        }

        // 5. Mock HTTP server for ruleset-cache refresh + GET /api/v1/local/ruleset-cache + POST /api/v1/local/test-rule.
        let mock_rs_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mock_rs_addr = mock_rs_listener.local_addr().unwrap();
        let mock_rs_task = tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = mock_rs_listener.accept().await else {
                    break;
                };
                tokio::spawn(async move {
                    let mut b = [0u8; 1024];
                    let _ = sock.read(&mut b).await;
                    let body = "full:baidu.com\n+.bilibili.com\n";
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                });
            }
        });

        let rs_spec = RuleSetSpec {
            tag: "geosite-cn".to_owned(),
            format: vela_routing::RuleSetFormat::PlainDomain,
            url: Some(format!("http://{mock_rs_addr}/geosite-cn.txt")),
            enabled: true,
            ..Default::default()
        };
        let rs_refresh = send_json_req(
            addr,
            "POST",
            "/api/v1/local/ruleset-cache/refresh",
            &auth_hdrs,
            Some(&serde_json::json!({ "spec": rs_spec }).to_string()),
        )
        .await;
        assert_eq!(rs_refresh.status, 200);
        let rs_status: LocalRuleSetCacheStatus = serde_json::from_slice(&rs_refresh.body).unwrap();
        assert_eq!(rs_status.tag, "geosite-cn");
        assert_eq!(rs_status.domain_count, 2);

        let rs_list =
            send_json_req(addr, "GET", "/api/v1/local/ruleset-cache", &auth_hdrs, None).await;
        assert_eq!(rs_list.status, 200);
        let rs_list_json: serde_json::Value = serde_json::from_slice(&rs_list.body).unwrap();
        assert_eq!(rs_list_json["items"].as_array().unwrap().len(), 1);
        assert_eq!(rs_list_json["items"][0]["domain_count"], 2);

        // Dry-run test-rule against cached rule-set.
        custom_policy.rule_sets = vec![rs_spec];
        let test_rule = send_json_req(
            addr,
            "POST",
            "/api/v1/local/test-rule",
            &auth_hdrs,
            Some(
                &serde_json::json!({
                    "policy": custom_policy,
                    "domain": "www.bilibili.com",
                    "dst_port": 443,
                    "proto": "tcp"
                })
                .to_string(),
            ),
        )
        .await;
        assert_eq!(test_rule.status, 200);
        let tr_json: serde_json::Value = serde_json::from_slice(&test_rule.body).unwrap();
        assert_eq!(tr_json["decision"], "direct");
        assert_eq!(
            tr_json["used_cached_rulesets"],
            serde_json::json!(["geosite-cn"])
        );
        assert_eq!(tr_json["missing_rulesets"], serde_json::json!([]));

        // Verify chunked Transfer-Encoding request decoding works on API endpoint.
        let chunk_payload = r#"{"enabled":false}"#;
        let host = match addr {
            SocketAddr::V4(v4) => format!("{v4}"),
            SocketAddr::V6(v6) => format!("[{}]:{}", v6.ip(), v6.port()),
        };
        let chunked_req = format!(
            "POST /api/v1/local/mode HTTP/1.1\r\nHost: {host}\r\nAuthorization: Bearer {secret}\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n{:x}\r\n{}\r\n0\r\n\r\n",
            chunk_payload.len(),
            chunk_payload
        );
        let chunked_resp = send_raw_http(addr, &chunked_req).await;
        assert_eq!(chunked_resp.status, 200);
        let chunked_json: serde_json::Value = serde_json::from_slice(&chunked_resp.body).unwrap();
        assert_eq!(chunked_json["enabled"], false);

        // Logout clears cookie.
        let logout = send_json_req(addr, "POST", "/api/v1/local/auth/logout", &[], None).await;
        assert_eq!(logout.status, 200);
        assert!(logout.headers["set-cookie"].contains("Max-Age=0"));

        // 6. Clash / Mihomo External Controller REST & WebSocket contract for Zashboard.
        let unauth_ver = send_json_req(addr, "GET", "/version", &[], None).await;
        assert_eq!(unauth_ver.status, 401);

        let ver = send_json_req(addr, "GET", "/version", &auth_hdrs, None).await;
        assert_eq!(ver.status, 200);
        let ver_json: serde_json::Value = serde_json::from_slice(&ver.body).unwrap();
        assert!(ver_json["version"].as_str().unwrap().contains("Vela"));

        let cfg = send_json_req(addr, "GET", "/configs", &auth_hdrs, None).await;
        assert_eq!(cfg.status, 200);
        let cfg_json: serde_json::Value = serde_json::from_slice(&cfg.body).unwrap();
        assert!(cfg_json["mode-list"].is_array());

        let patch_cfg = send_json_req(
            addr,
            "PATCH",
            "/configs",
            &auth_hdrs,
            Some(r#"{"mode":"rule","allow-lan":true}"#),
        )
        .await;
        assert_eq!(patch_cfg.status, 204);

        let proxies = send_json_req(addr, "GET", "/proxies", &auth_hdrs, None).await;
        assert_eq!(proxies.status, 200);
        let proxies_json: serde_json::Value = serde_json::from_slice(&proxies.body).unwrap();
        assert!(proxies_json["proxies"]["GLOBAL"]["all"].is_array());
        assert!(proxies_json["proxies"]["DIRECT"].is_object());

        let delay = send_json_req(
            addr,
            "GET",
            "/proxies/DIRECT/delay?url=https://www.gstatic.com/generate_204&timeout=5000",
            &auth_hdrs,
            None,
        )
        .await;
        assert_eq!(delay.status, 200);
        let delay_json: serde_json::Value = serde_json::from_slice(&delay.body).unwrap();
        assert_eq!(delay_json["delay"], 1);

        let rules = send_json_req(addr, "GET", "/rules", &auth_hdrs, None).await;
        assert_eq!(rules.status, 200);
        let rules_json: serde_json::Value = serde_json::from_slice(&rules.body).unwrap();
        assert!(rules_json["rules"].as_array().unwrap().len() >= 2);

        let toggle_rule = send_json_req(
            addr,
            "PATCH",
            "/rules/disable",
            &auth_hdrs,
            Some(r#"{"0":true}"#),
        )
        .await;
        assert_eq!(toggle_rule.status, 204);

        let rule_provs = send_json_req(addr, "GET", "/providers/rules", &auth_hdrs, None).await;
        assert_eq!(rule_provs.status, 200);

        let proxy_provs = send_json_req(addr, "GET", "/providers/proxies", &auth_hdrs, None).await;
        assert_eq!(proxy_provs.status, 200);

        let conns = send_json_req(addr, "GET", "/connections", &auth_hdrs, None).await;
        assert_eq!(conns.status, 200);
        let conns_json: serde_json::Value = serde_json::from_slice(&conns.body).unwrap();
        assert!(conns_json["connections"].is_array());

        let put_store = send_json_req(
            addr,
            "PUT",
            "/storage/zashboard",
            &auth_hdrs,
            Some(r#"{"config/theme":"dark"}"#),
        )
        .await;
        assert_eq!(put_store.status, 204);
        let get_store = send_json_req(addr, "GET", "/storage/zashboard", &auth_hdrs, None).await;
        assert_eq!(get_store.status, 200);
        let store_json: serde_json::Value = serde_json::from_slice(&get_store.body).unwrap();
        assert_eq!(store_json["config/theme"], "dark");
        let del_store = send_json_req(addr, "DELETE", "/storage/zashboard", &auth_hdrs, None).await;
        assert_eq!(del_store.status, 204);

        // RFC 6455 WebSocket handshake + first text frame on /traffic with ?token= auth.
        let mut ws_sock = TcpStream::connect(addr).await.unwrap();
        let ws_req = format!(
            "GET /traffic?token={secret} HTTP/1.1\r\nHost: {host}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n"
        );
        ws_sock.write_all(ws_req.as_bytes()).await.unwrap();
        let mut ws_buf = Vec::new();
        let mut tmp = [0u8; 512];
        let hdr_end = loop {
            let n = tokio::time::timeout(Duration::from_secs(3), ws_sock.read(&mut tmp))
                .await
                .unwrap()
                .unwrap();
            assert!(n > 0);
            ws_buf.extend_from_slice(&tmp[..n]);
            if let Some(pos) = ws_buf.windows(4).position(|w| w == b"\r\n\r\n") {
                break pos;
            }
        };
        let ws_hdr = std::str::from_utf8(&ws_buf[..hdr_end]).unwrap();
        assert!(ws_hdr.starts_with("HTTP/1.1 101 "));
        assert!(ws_hdr.contains("s3pPLMBiTxaQ9kYGzzhZRbK+xOo="));
        ws_buf.drain(..hdr_end + 4);
        while ws_buf.len() < 4 {
            let n = tokio::time::timeout(Duration::from_secs(3), ws_sock.read(&mut tmp))
                .await
                .unwrap()
                .unwrap();
            assert!(n > 0);
            ws_buf.extend_from_slice(&tmp[..n]);
        }
        assert_eq!(ws_buf[0], 0x81);
        let frame_len = (ws_buf[1] & 0x7f) as usize;
        while ws_buf.len() < 2 + frame_len {
            let n = tokio::time::timeout(Duration::from_secs(3), ws_sock.read(&mut tmp))
                .await
                .unwrap()
                .unwrap();
            ws_buf.extend_from_slice(&tmp[..n]);
        }
        let ws_msg: serde_json::Value = serde_json::from_slice(&ws_buf[2..2 + frame_len]).unwrap();
        assert!(ws_msg["up"].is_number() && ws_msg["down"].is_number());
        drop(ws_sock);

        mock_rs_task.abort();
        drop(handle);
    }

    #[tokio::test]
    async fn local_web_ui_ipv4_full_contract_and_auth() {
        verify_full_local_web_ui_suite("127.0.0.1:0").await;
    }

    #[tokio::test]
    async fn local_web_ui_ipv6_full_contract_and_auth() {
        // Skip gracefully only if kernel has IPv6 loopback disabled.
        if TcpListener::bind("[::1]:0").await.is_err() {
            return;
        }
        verify_full_local_web_ui_suite("[::1]:0").await;
    }

    #[tokio::test]
    async fn local_web_ui_security_hardening_routes_configs_cors_and_crlf() {
        let temp = tempfile::tempdir().unwrap();
        let mgr = start_test_manager(temp.path()).await;
        let handle = start_local_proxy_web_ui("127.0.0.1:0", None, mgr)
            .await
            .unwrap();
        let addr = handle.local_addr();

        // 1. Overlapping prefix/suffix routes must return 404 without panicking.
        for (method, path) in [
            ("GET", "/proxies/delay"),
            ("GET", "/group/delay"),
            ("GET", "/providers/proxies/healthcheck"),
            ("POST", "/api/v1/local/groups/select"),
        ] {
            let resp = send_json_req(addr, method, path, &[], None).await;
            assert_eq!(resp.status, 404, "{method} {path} should return 404");
        }

        // 2. PUT /configs with local filesystem path must be rejected (400).
        let put_path = send_json_req(
            addr,
            "PUT",
            "/configs",
            &[],
            Some(r#"{"path":"/etc/passwd"}"#),
        )
        .await;
        assert_eq!(put_path.status, 400);

        // 3. Cross-origin webpage must be blocked (403) when secret is unset and never get
        //    reflected ACAO or Access-Control-Allow-Private-Network.
        let evil = send_json_req(
            addr,
            "GET",
            "/configs",
            &[("Origin", "https://evil.example")],
            None,
        )
        .await;
        assert_eq!(evil.status, 403);
        assert!(!evil.headers.contains_key("access-control-allow-origin"));
        assert!(
            !evil
                .headers
                .contains_key("access-control-allow-private-network")
        );

        // Localhost origin remains allowed for local Zashboard / Tauri UI.
        let local_origin = send_json_req(
            addr,
            "GET",
            "/configs",
            &[("Origin", "http://127.0.0.1:5173")],
            None,
        )
        .await;
        assert_eq!(local_origin.status, 200);
        assert_eq!(
            local_origin
                .headers
                .get("access-control-allow-origin")
                .map(String::as_str),
            Some("http://127.0.0.1:5173")
        );
        assert!(
            !local_origin
                .headers
                .contains_key("access-control-allow-private-network")
        );

        // 4. Bare-LF header injection must be rejected with 400.
        let injected = send_raw_http(
            addr,
            "GET /version HTTP/1.1\r\nHost: 127.0.0.1\r\nOrigin: http://127.0.0.1\nX-Injected: yes\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert_eq!(injected.status, 400);
        assert!(!injected.headers.contains_key("x-injected"));

        // 5. Cross-origin WebSocket upgrade rejected with 403 when secret is unset.
        let ws_evil = send_raw_http(
            addr,
            "GET /traffic HTTP/1.1\r\nHost: 127.0.0.1\r\nOrigin: https://evil.example\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n",
        )
        .await;
        assert_eq!(ws_evil.status, 403);

        drop(handle);
    }
}
