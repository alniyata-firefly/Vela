use std::{
    collections::HashMap,
    io::{self, IoSlice},
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    task::{Context, Poll},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use bytes::{Buf, BufMut, BytesMut};
use parking_lot::Mutex;
use rand::{Rng, RngCore};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf},
    net::TcpStream,
    sync::Semaphore,
};
use x25519_dalek::{PublicKey, StaticSecret};

use crate::{
    config::{RealityClientConfig, RealityServerConfig},
    crypto::{
        REALITY_PROTO_VERSION, Tls13CipherSuite, TrafficCipher, Transcript,
        build_reality_temp_cert, compute_finished_verify_data, constant_time_eq, derive_app_keys,
        derive_handshake_keys, derive_reality_auth_key, generate_ephemeral_ed25519,
        open_reality_session_id, sign_tls13_cert_verify, verify_reality_temp_cert,
        verify_tls13_cert_verify,
    },
    error::{RealityError, Result},
    utls::{GROUP_X25519, build_reality_client_hello, parse_client_hello},
};

const CONTENT_CHANGE_CIPHER_SPEC: u8 = 20;
const CONTENT_ALERT: u8 = 21;
const CONTENT_HANDSHAKE: u8 = 22;
const CONTENT_APP_DATA: u8 = 23;

const HS_SERVER_HELLO: u8 = 2;
const HS_NEW_SESSION_TICKET: u8 = 4;
const HS_ENCRYPTED_EXTENSIONS: u8 = 8;
const HS_CERTIFICATE: u8 = 11;
const HS_CERTIFICATE_VERIFY: u8 = 15;
const HS_FINISHED: u8 = 20;

const SIG_ED25519: u16 = 0x0807;
const MAX_TLS_RECORD_PLAINTEXT: usize = 16384;
const MAX_TLS_RECORD_CIPHERTEXT: usize = 16384 + 256 + 16;
const MAX_CLIENT_HELLO_BYTES: usize = 16384;
const FALLBACK_IDLE_TIMEOUT: Duration = Duration::from_secs(60);
const FALLBACK_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const REPLAY_TTL_MARGIN_SECS: u64 = 10;
const REPLAY_CACHE_INITIAL_PRUNE_THRESHOLD: usize = 8192;

#[derive(Debug)]
struct ReplayCacheInner {
    seen: HashMap<[u8; 32], Option<Instant>>,
    prune_threshold: usize,
}

impl Default for ReplayCacheInner {
    fn default() -> Self {
        Self {
            seen: HashMap::new(),
            prune_threshold: REPLAY_CACHE_INITIAL_PRUNE_THRESHOLD,
        }
    }
}

/// Timed anti-replay cache preventing captured ClientHello SessionId replay attacks.
#[derive(Debug, Default)]
pub struct ReplayCache {
    inner: Mutex<ReplayCacheInner>,
}

impl ReplayCache {
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns `true` if `session_id` is fresh (inserted), `false` if replayed within `ttl`.
    pub fn check_and_insert(&self, session_id: [u8; 32], ttl: Duration) -> bool {
        self.check_and_insert_opt(session_id, Some(ttl))
    }

    /// Returns `true` if `session_id` is fresh (inserted), `false` if already seen and unexpired.
    /// `ttl == None` stores the entry without expiration (used when timestamp checks are disabled).
    pub fn check_and_insert_opt(&self, session_id: [u8; 32], ttl: Option<Duration>) -> bool {
        let now = Instant::now();
        let mut guard = self.inner.lock();
        if guard.seen.len() > guard.prune_threshold {
            guard.seen.retain(|_, exp| exp.is_none_or(|e| e > now));
            guard.prune_threshold = guard
                .seen
                .len()
                .saturating_mul(2)
                .max(REPLAY_CACHE_INITIAL_PRUNE_THRESHOLD);
        }
        if let Some(&exp) = guard.seen.get(&session_id)
            && exp.is_none_or(|e| e > now)
        {
            return false;
        }
        let expiry = ttl.and_then(|d| now.checked_add(d));
        guard.seen.insert(session_id, expiry);
        true
    }
}

fn replay_cache_ttl(max_time_diff_secs: u64) -> Option<Duration> {
    if max_time_diff_secs == 0 {
        None
    } else {
        Some(Duration::from_secs(
            max_time_diff_secs
                .saturating_mul(2)
                .saturating_add(REPLAY_TTL_MARGIN_SECS),
        ))
    }
}

/// Shared runtime state for a REALITY server listener (anti-replay + bounded fallback concurrency).
pub struct RealityServerState {
    pub config: RealityServerConfig,
    pub replay_cache: ReplayCache,
    pub fallback_sem: Arc<Semaphore>,
}

impl RealityServerState {
    pub fn new(config: RealityServerConfig) -> Arc<Self> {
        let max_fb = config.max_fallback_conns.max(1);
        Arc::new(Self {
            config,
            replay_cache: ReplayCache::new(),
            fallback_sem: Arc::new(Semaphore::new(max_fb)),
        })
    }
}

async fn read_tls_record<S: AsyncRead + Unpin>(stream: &mut S) -> Result<(u8, [u8; 5], Vec<u8>)> {
    let mut hdr = [0u8; 5];
    stream.read_exact(&mut hdr).await?;
    let ctype = hdr[0];
    let len = u16::from_be_bytes([hdr[3], hdr[4]]) as usize;
    if len > MAX_TLS_RECORD_CIPHERTEXT {
        return Err(RealityError::Protocol(format!(
            "TLS record length {len} exceeds maximum"
        )));
    }
    let mut payload = vec![0u8; len];
    stream.read_exact(&mut payload).await?;
    Ok((ctype, hdr, payload))
}

fn build_encrypted_record(
    cipher: &mut TrafficCipher,
    content_type: u8,
    plaintext: &[u8],
    pad_len: usize,
) -> Result<Vec<u8>> {
    let mut inner = Vec::with_capacity(plaintext.len() + 1 + pad_len);
    inner.extend_from_slice(plaintext);
    inner.push(content_type);
    if pad_len > 0 {
        inner.resize(inner.len() + pad_len, 0u8);
    }
    let ct_len = inner.len() + 16; // AEAD tag = 16 bytes
    let aad = [
        CONTENT_APP_DATA,
        0x03,
        0x03,
        ((ct_len >> 8) & 0xff) as u8,
        (ct_len & 0xff) as u8,
    ];
    let ct = cipher.encrypt_record(&inner, &aad)?;
    let mut rec = Vec::with_capacity(5 + ct.len());
    rec.extend_from_slice(&aad);
    rec.extend_from_slice(&ct);
    Ok(rec)
}

fn unwrap_tls13_inner_plaintext(mut inner: Vec<u8>) -> Result<(u8, Vec<u8>)> {
    while inner.last() == Some(&0) {
        inner.pop();
    }
    let ctype = inner
        .pop()
        .ok_or_else(|| RealityError::Protocol("empty TLS 1.3 inner plaintext".into()))?;
    Ok((ctype, inner))
}

fn wrap_handshake_msg(msg_type: u8, body: &[u8]) -> Vec<u8> {
    let len = body.len();
    let mut out = Vec::with_capacity(4 + len);
    out.push(msg_type);
    out.push(((len >> 16) & 0xff) as u8);
    out.push(((len >> 8) & 0xff) as u8);
    out.push((len & 0xff) as u8);
    out.extend_from_slice(body);
    out
}

fn build_server_hello(
    session_id: &[u8; 32],
    suite: Tls13CipherSuite,
    server_x25519_pub: &[u8; 32],
) -> Vec<u8> {
    let mut server_random = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut server_random);

    let mut exts = Vec::with_capacity(48);
    // supported_versions (0x002b) -> 0x0304 (TLS 1.3)
    exts.extend_from_slice(&0x002bu16.to_be_bytes());
    exts.extend_from_slice(&2u16.to_be_bytes());
    exts.extend_from_slice(&0x0304u16.to_be_bytes());
    // key_share (0x0033) -> X25519 (0x001d) + 32 bytes
    exts.extend_from_slice(&0x0033u16.to_be_bytes());
    exts.extend_from_slice(&36u16.to_be_bytes());
    exts.extend_from_slice(&GROUP_X25519.to_be_bytes());
    exts.extend_from_slice(&32u16.to_be_bytes());
    exts.extend_from_slice(server_x25519_pub);

    let mut body = Vec::with_capacity(2 + 32 + 1 + 32 + 2 + 1 + 2 + exts.len());
    body.extend_from_slice(&0x0303u16.to_be_bytes()); // legacy_version TLS 1.2
    body.extend_from_slice(&server_random);
    body.push(32);
    body.extend_from_slice(session_id);
    body.extend_from_slice(&suite.wire_id().to_be_bytes());
    body.push(0x00); // legacy_compression_method
    body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
    body.extend_from_slice(&exts);

    wrap_handshake_msg(HS_SERVER_HELLO, &body)
}

fn build_encrypted_extensions(alpn: Option<&str>) -> Vec<u8> {
    let mut exts = Vec::new();
    if let Some(proto) = alpn {
        let pb = proto.as_bytes();
        let list_len = 1 + pb.len();
        let ext_len = 2 + list_len;
        exts.extend_from_slice(&0x0010u16.to_be_bytes());
        exts.extend_from_slice(&(ext_len as u16).to_be_bytes());
        exts.extend_from_slice(&(list_len as u16).to_be_bytes());
        exts.push(pb.len() as u8);
        exts.extend_from_slice(pb);
    }
    let mut body = Vec::with_capacity(2 + exts.len());
    body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
    body.extend_from_slice(&exts);
    wrap_handshake_msg(HS_ENCRYPTED_EXTENSIONS, &body)
}

fn build_certificate_msg(cert_der: &[u8]) -> Vec<u8> {
    let entry_len = 3 + cert_der.len() + 2;
    let mut body = Vec::with_capacity(1 + 3 + entry_len);
    body.push(0x00); // certificate_request_context = ""
    body.push(((entry_len >> 16) & 0xff) as u8);
    body.push(((entry_len >> 8) & 0xff) as u8);
    body.push((entry_len & 0xff) as u8);
    body.push(((cert_der.len() >> 16) & 0xff) as u8);
    body.push(((cert_der.len() >> 8) & 0xff) as u8);
    body.push((cert_der.len() & 0xff) as u8);
    body.extend_from_slice(cert_der);
    body.extend_from_slice(&0u16.to_be_bytes()); // cert extensions = empty
    wrap_handshake_msg(HS_CERTIFICATE, &body)
}

fn build_certificate_verify_msg(signature: &[u8]) -> Vec<u8> {
    let mut body = Vec::with_capacity(4 + signature.len());
    body.extend_from_slice(&SIG_ED25519.to_be_bytes());
    body.extend_from_slice(&(signature.len() as u16).to_be_bytes());
    body.extend_from_slice(signature);
    wrap_handshake_msg(HS_CERTIFICATE_VERIFY, &body)
}

fn parse_server_hello(hs: &[u8]) -> Result<(Tls13CipherSuite, [u8; 32], Vec<u8>)> {
    if hs.len() < 4 || hs[0] != HS_SERVER_HELLO {
        return Err(RealityError::Protocol("expected ServerHello".into()));
    }
    let body_len = ((hs[1] as usize) << 16) | ((hs[2] as usize) << 8) | (hs[3] as usize);
    if hs.len() < 4 + body_len {
        return Err(RealityError::Protocol("truncated ServerHello".into()));
    }
    let body = &hs[4..4 + body_len];
    let mut pos = 2 + 32; // version + random
    if body.len() < pos + 1 {
        return Err(RealityError::Protocol("short ServerHello".into()));
    }
    let sid_len = body[pos] as usize;
    pos += 1;
    if body.len() < pos + sid_len + 3 {
        return Err(RealityError::Protocol(
            "short ServerHello session_id".into(),
        ));
    }
    let sid = body[pos..pos + sid_len].to_vec();
    pos += sid_len;
    let cipher_id = u16::from_be_bytes([body[pos], body[pos + 1]]);
    let suite = Tls13CipherSuite::from_wire(cipher_id)
        .ok_or_else(|| RealityError::Protocol(format!("unsupported cipher 0x{cipher_id:04x}")))?;
    pos += 3; // cipher(2) + comp(1)

    let mut server_x25519: Option<[u8; 32]> = None;
    let mut is_tls13 = false;
    if pos + 2 <= body.len() {
        let exts_len = u16::from_be_bytes([body[pos], body[pos + 1]]) as usize;
        pos += 2;
        let end = (pos + exts_len).min(body.len());
        while pos + 4 <= end {
            let et = u16::from_be_bytes([body[pos], body[pos + 1]]);
            let el = u16::from_be_bytes([body[pos + 2], body[pos + 3]]) as usize;
            pos += 4;
            if pos + el > end {
                break;
            }
            let eb = &body[pos..pos + el];
            pos += el;
            match et {
                0x002b if eb == [0x03, 0x04] => is_tls13 = true,
                0x0033 if eb.len() == 36 => {
                    let grp = u16::from_be_bytes([eb[0], eb[1]]);
                    let klen = u16::from_be_bytes([eb[2], eb[3]]) as usize;
                    if grp == GROUP_X25519 && klen == 32 {
                        let mut k = [0u8; 32];
                        k.copy_from_slice(&eb[4..36]);
                        server_x25519 = Some(k);
                    }
                }
                _ => {}
            }
        }
    }
    if !is_tls13 {
        return Err(RealityError::Protocol(
            "server did not negotiate TLS 1.3".into(),
        ));
    }
    let key = server_x25519
        .ok_or_else(|| RealityError::Protocol("ServerHello missing X25519 key_share".into()))?;
    Ok((suite, key, sid))
}

fn parse_first_cert_der(hs_body: &[u8]) -> Result<Vec<u8>> {
    if hs_body.len() < 4 {
        return Err(RealityError::Protocol("short Certificate message".into()));
    }
    let ctx_len = hs_body[0] as usize;
    let pos = 1 + ctx_len;
    if hs_body.len() < pos + 6 {
        return Err(RealityError::Protocol("empty Certificate list".into()));
    }
    let list_len = ((hs_body[pos] as usize) << 16)
        | ((hs_body[pos + 1] as usize) << 8)
        | (hs_body[pos + 2] as usize);
    let cert_start = pos + 3;
    if list_len < 3 || hs_body.len() < cert_start + 3 {
        return Err(RealityError::Protocol("truncated Certificate entry".into()));
    }
    let cert_len = ((hs_body[cert_start] as usize) << 16)
        | ((hs_body[cert_start + 1] as usize) << 8)
        | (hs_body[cert_start + 2] as usize);
    if hs_body.len() < cert_start + 3 + cert_len {
        return Err(RealityError::Protocol("truncated Certificate DER".into()));
    }
    Ok(hs_body[cert_start + 3..cert_start + 3 + cert_len].to_vec())
}

fn split_handshake_messages(buf: &mut BytesMut) -> Vec<(u8, Vec<u8>)> {
    let mut msgs = Vec::new();
    while buf.len() >= 4 {
        let len = ((buf[1] as usize) << 16) | ((buf[2] as usize) << 8) | (buf[3] as usize);
        if buf.len() < 4 + len {
            break;
        }
        let raw = buf.split_to(4 + len).to_vec();
        msgs.push((raw[0], raw));
    }
    msgs
}

/// Performs the client-side uTLS + REALITY TLS 1.3 handshake over an established TCP stream.
pub async fn connect_reality<S>(
    mut stream: S,
    cfg: &RealityClientConfig,
) -> Result<RealityStream<S>>
where
    S: AsyncRead + AsyncWrite + Unpin + Send,
{
    let built = build_reality_client_hello(cfg)?;
    stream.write_all(&built.record_bytes).await?;
    stream.flush().await?;

    // Read ServerHello (ignoring any middlebox ChangeCipherSpec if present).
    let sh_raw = loop {
        let (ctype, _hdr, payload) = read_tls_record(&mut stream).await?;
        match ctype {
            CONTENT_CHANGE_CIPHER_SPEC => continue,
            CONTENT_ALERT => {
                let level = *payload.first().unwrap_or(&0);
                let desc = *payload.get(1).unwrap_or(&0);
                return Err(RealityError::Alert { level, desc });
            }
            CONTENT_HANDSHAKE => break payload,
            other => {
                return Err(RealityError::Protocol(format!(
                    "unexpected record type {other} awaiting ServerHello"
                )));
            }
        }
    };

    let mut sh_buf = BytesMut::from(sh_raw.as_slice());
    let sh_msgs = split_handshake_messages(&mut sh_buf);
    let (_, sh_msg) = sh_msgs
        .into_iter()
        .find(|(t, _)| *t == HS_SERVER_HELLO)
        .ok_or_else(|| RealityError::Protocol("missing ServerHello".into()))?;

    let (suite, server_x25519_pub, echoed_sid) = parse_server_hello(&sh_msg)?;
    if echoed_sid.as_slice() != built.session_id.as_slice() {
        return Err(RealityError::AuthFailed(
            "ServerHello did not echo REALITY SessionId (likely hit fallback decoy server)".into(),
        ));
    }

    let client_eph = StaticSecret::from(built.ephemeral_x25519_priv);
    let shared = client_eph.diffie_hellman(&PublicKey::from(server_x25519_pub));
    if shared.as_bytes().iter().all(|&b| b == 0) {
        return Err(RealityError::Crypto("all-zero ECDHE shared secret".into()));
    }

    let mut transcript = Transcript::new(suite);
    transcript.update(&built.handshake_bytes);
    transcript.update(&sh_msg);
    let ch_sh_hash = transcript.current_hash();

    let hs_keys = derive_handshake_keys(suite, shared.as_bytes(), &ch_sh_hash)?;
    let mut server_hs_cipher =
        TrafficCipher::from_traffic_secret(suite, &hs_keys.server_hs_secret)?;
    let mut client_hs_cipher =
        TrafficCipher::from_traffic_secret(suite, &hs_keys.client_hs_secret)?;

    let mut hs_reassembly = BytesMut::new();
    let mut got_ee = false;
    let mut authed_ed25519_pub: Option<[u8; 32]> = None;
    let mut got_cv = false;
    let mut got_sf = false;

    while !got_sf {
        let (ctype, hdr, payload) = read_tls_record(&mut stream).await?;
        match ctype {
            CONTENT_CHANGE_CIPHER_SPEC => continue,
            CONTENT_ALERT => {
                let level = *payload.first().unwrap_or(&0);
                let desc = *payload.get(1).unwrap_or(&0);
                return Err(RealityError::Alert { level, desc });
            }
            CONTENT_APP_DATA => {
                let plain = server_hs_cipher.decrypt_record(&payload, &hdr)?;
                let (inner_type, inner_body) = unwrap_tls13_inner_plaintext(plain)?;
                if inner_type == CONTENT_ALERT {
                    let level = *inner_body.first().unwrap_or(&0);
                    let desc = *inner_body.get(1).unwrap_or(&0);
                    return Err(RealityError::Alert { level, desc });
                }
                if inner_type != CONTENT_HANDSHAKE {
                    return Err(RealityError::Protocol(format!(
                        "unexpected inner content type {inner_type} during handshake"
                    )));
                }
                hs_reassembly.extend_from_slice(&inner_body);
                for (mtype, raw_msg) in split_handshake_messages(&mut hs_reassembly) {
                    let body = &raw_msg[4..];
                    match mtype {
                        HS_ENCRYPTED_EXTENSIONS => {
                            transcript.update(&raw_msg);
                            got_ee = true;
                        }
                        HS_CERTIFICATE => {
                            let cert_der = parse_first_cert_der(body)?;
                            let ed_pub = verify_reality_temp_cert(&cert_der, &built.auth_key)?;
                            authed_ed25519_pub = Some(ed_pub);
                            transcript.update(&raw_msg);
                        }
                        HS_CERTIFICATE_VERIFY => {
                            let ed_pub = authed_ed25519_pub.ok_or_else(|| {
                                RealityError::AuthFailed(
                                    "CertificateVerify received before REALITY Certificate".into(),
                                )
                            })?;
                            if body.len() < 4 {
                                return Err(RealityError::Protocol(
                                    "short CertificateVerify".into(),
                                ));
                            }
                            let sig_scheme = u16::from_be_bytes([body[0], body[1]]);
                            let sig_len = u16::from_be_bytes([body[2], body[3]]) as usize;
                            if sig_scheme != SIG_ED25519 || body.len() < 4 + sig_len {
                                return Err(RealityError::AuthFailed(format!(
                                    "unexpected REALITY CertificateVerify scheme 0x{sig_scheme:04x}"
                                )));
                            }
                            let pre_cv_hash = transcript.current_hash();
                            verify_tls13_cert_verify(&ed_pub, &pre_cv_hash, &body[4..4 + sig_len])?;
                            transcript.update(&raw_msg);
                            got_cv = true;
                        }
                        HS_FINISHED => {
                            if !got_ee || !got_cv {
                                return Err(RealityError::AuthFailed(
                                    "server Finished received without full REALITY auth".into(),
                                ));
                            }
                            let expected_vd = compute_finished_verify_data(
                                suite,
                                &hs_keys.server_hs_secret,
                                &transcript.current_hash(),
                            )?;
                            if !constant_time_eq(body, &expected_vd) {
                                return Err(RealityError::AuthFailed(
                                    "server Finished verify_data mismatch".into(),
                                ));
                            }
                            transcript.update(&raw_msg);
                            got_sf = true;
                        }
                        other => {
                            return Err(RealityError::Protocol(format!(
                                "unexpected handshake message {other}"
                            )));
                        }
                    }
                }
            }
            other => {
                return Err(RealityError::Protocol(format!(
                    "unexpected record type {other} during encrypted handshake"
                )));
            }
        }
    }

    let ch_sf_hash = transcript.current_hash();
    let app_keys = derive_app_keys(suite, &hs_keys.handshake_secret, &ch_sf_hash)?;

    // Send middlebox compatibility ChangeCipherSpec + client Finished.
    let client_vd = compute_finished_verify_data(suite, &hs_keys.client_hs_secret, &ch_sf_hash)?;
    let client_fin = wrap_handshake_msg(HS_FINISHED, &client_vd);
    let client_fin_rec =
        build_encrypted_record(&mut client_hs_cipher, CONTENT_HANDSHAKE, &client_fin, 0)?;

    let mut flight = Vec::with_capacity(6 + client_fin_rec.len());
    flight.extend_from_slice(&[CONTENT_CHANGE_CIPHER_SPEC, 0x03, 0x03, 0x00, 0x01, 0x01]);
    flight.extend_from_slice(&client_fin_rec);
    stream.write_all(&flight).await?;
    stream.flush().await?;

    let read_cipher = TrafficCipher::from_traffic_secret(suite, &app_keys.server_app_secret)?;
    let write_cipher = TrafficCipher::from_traffic_secret(suite, &app_keys.client_app_secret)?;
    Ok(RealityStream::new(
        stream,
        read_cipher,
        write_cipher,
        cfg.padding,
    ))
}

pub enum RealityServerAccept<S> {
    Authenticated(RealityStream<S>),
    Fallback {
        stream: S,
        buffered: Vec<u8>,
        reason: String,
    },
}

/// Attempts server-side REALITY TLS 1.3 authentication on an accepted TCP stream.
/// Any unauthorized probe, non-TLS traffic, invalid SNI/short_id, expired timestamp, or replay
/// returns `RealityServerAccept::Fallback` with the exact initial bytes for transparent proxying to `dest`.
pub async fn accept_reality<S>(
    mut stream: S,
    state: &RealityServerState,
) -> Result<RealityServerAccept<S>>
where
    S: AsyncRead + AsyncWrite + Unpin + Send,
{
    let mut buffered = Vec::with_capacity(1024);
    let mut first_hdr = [0u8; 5];
    match stream.read_exact(&mut first_hdr).await {
        Ok(_) => buffered.extend_from_slice(&first_hdr),
        Err(err) => return Err(RealityError::Io(err)),
    }

    // Must look like a TLS Handshake record (0x16, 0x03, 0x01..=0x03).
    if first_hdr[0] != CONTENT_HANDSHAKE || first_hdr[1] != 0x03 {
        return Ok(RealityServerAccept::Fallback {
            stream,
            buffered,
            reason: "non_tls_initial_bytes".into(),
        });
    }
    let rec_len = u16::from_be_bytes([first_hdr[3], first_hdr[4]]) as usize;
    if rec_len < 42 || rec_len > MAX_CLIENT_HELLO_BYTES {
        return Ok(RealityServerAccept::Fallback {
            stream,
            buffered,
            reason: format!("invalid_client_hello_record_len({rec_len})"),
        });
    }

    let mut rec_body = vec![0u8; rec_len];
    stream.read_exact(&mut rec_body).await?;
    buffered.extend_from_slice(&rec_body);

    let parsed = match parse_client_hello(&rec_body) {
        Ok(p) => p,
        Err(e) => {
            return Ok(RealityServerAccept::Fallback {
                stream,
                buffered,
                reason: format!("client_hello_parse_failed({e})"),
            });
        }
    };

    let Some(sni) = parsed.sni.as_deref() else {
        return Ok(RealityServerAccept::Fallback {
            stream,
            buffered,
            reason: "missing_sni".into(),
        });
    };
    if !state.config.allows_sni(sni) {
        return Ok(RealityServerAccept::Fallback {
            stream,
            buffered,
            reason: format!("disallowed_sni({sni})"),
        });
    }

    let Some(client_x25519_pub) = parsed.x25519_key_share else {
        return Ok(RealityServerAccept::Fallback {
            stream,
            buffered,
            reason: "missing_x25519_key_share".into(),
        });
    };
    if !parsed.supports_tls13 || parsed.session_id.len() != 32 {
        return Ok(RealityServerAccept::Fallback {
            stream,
            buffered,
            reason: "not_tls13_or_bad_session_id_len".into(),
        });
    }
    let Some(suite) = parsed.select_tls13_cipher() else {
        return Ok(RealityServerAccept::Fallback {
            stream,
            buffered,
            reason: "no_supported_tls13_cipher".into(),
        });
    };

    let auth_key = match derive_reality_auth_key(
        &state.config.private_key,
        &client_x25519_pub,
        &parsed.client_random,
    ) {
        Ok(k) => k,
        Err(e) => {
            return Ok(RealityServerAccept::Fallback {
                stream,
                buffered,
                reason: format!("ecdh_failed({e})"),
            });
        }
    };

    let sid_32: [u8; 32] = parsed.session_id.as_slice().try_into().unwrap();
    let payload = match open_reality_session_id(
        &auth_key,
        &parsed.client_random,
        &parsed.aad_handshake_bytes,
        &sid_32,
    ) {
        Ok(p) => p,
        Err(_) => {
            return Ok(RealityServerAccept::Fallback {
                stream,
                buffered,
                reason: "session_id_auth_failed".into(),
            });
        }
    };

    if payload.version[0] != REALITY_PROTO_VERSION[0] {
        return Ok(RealityServerAccept::Fallback {
            stream,
            buffered,
            reason: format!("unsupported_reality_version({:?})", payload.version),
        });
    }
    if !state.config.allows_short_id(&payload.short_id) {
        return Ok(RealityServerAccept::Fallback {
            stream,
            buffered,
            reason: "disallowed_short_id".into(),
        });
    }
    if state.config.max_time_diff_secs > 0 {
        let now_ts = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        let diff = now_ts.abs_diff(payload.timestamp as u64);
        if diff > state.config.max_time_diff_secs {
            return Ok(RealityServerAccept::Fallback {
                stream,
                buffered,
                reason: format!("timestamp_out_of_window(diff={diff}s)"),
            });
        }
    }

    let replay_ttl = replay_cache_ttl(state.config.max_time_diff_secs);
    if !state.replay_cache.check_and_insert_opt(sid_32, replay_ttl) {
        return Ok(RealityServerAccept::Fallback {
            stream,
            buffered,
            reason: "replayed_session_id".into(),
        });
    }

    // Authenticated REALITY client! Complete TLS 1.3 server flight.
    let mut srv_eph_priv_bytes = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut srv_eph_priv_bytes);
    let srv_eph = StaticSecret::from(srv_eph_priv_bytes);
    let srv_eph_pub = PublicKey::from(&srv_eph);
    let shared = srv_eph.diffie_hellman(&PublicKey::from(client_x25519_pub));

    let sh_msg = build_server_hello(&sid_32, suite, srv_eph_pub.as_bytes());
    let mut transcript = Transcript::new(suite);
    transcript.update(&rec_body);
    transcript.update(&sh_msg);
    let ch_sh_hash = transcript.current_hash();

    let hs_keys = derive_handshake_keys(suite, shared.as_bytes(), &ch_sh_hash)?;
    let mut server_hs_cipher =
        TrafficCipher::from_traffic_secret(suite, &hs_keys.server_hs_secret)?;
    let mut client_hs_cipher =
        TrafficCipher::from_traffic_secret(suite, &hs_keys.client_hs_secret)?;

    let negotiated_alpn = parsed.alpn.iter().find(|p| *p == "h2").map(String::as_str);
    let ee_msg = build_encrypted_extensions(negotiated_alpn);
    transcript.update(&ee_msg);

    let (ed_kp, ed_pub) = generate_ephemeral_ed25519()?;
    let temp_cert = build_reality_temp_cert(sni, &ed_pub, &auth_key)?;
    let cert_msg = build_certificate_msg(&temp_cert);
    transcript.update(&cert_msg);

    let cv_sig = sign_tls13_cert_verify(&ed_kp, &transcript.current_hash());
    let cv_msg = build_certificate_verify_msg(&cv_sig);
    transcript.update(&cv_msg);

    let sf_vd =
        compute_finished_verify_data(suite, &hs_keys.server_hs_secret, &transcript.current_hash())?;
    let sf_msg = wrap_handshake_msg(HS_FINISHED, &sf_vd);
    transcript.update(&sf_msg);

    let ch_sf_hash = transcript.current_hash();
    let app_keys = derive_app_keys(suite, &hs_keys.handshake_secret, &ch_sf_hash)?;

    let mut enc_hs =
        Vec::with_capacity(ee_msg.len() + cert_msg.len() + cv_msg.len() + sf_msg.len());
    enc_hs.extend_from_slice(&ee_msg);
    enc_hs.extend_from_slice(&cert_msg);
    enc_hs.extend_from_slice(&cv_msg);
    enc_hs.extend_from_slice(&sf_msg);
    let enc_hs_rec = build_encrypted_record(&mut server_hs_cipher, CONTENT_HANDSHAKE, &enc_hs, 0)?;

    let mut flight = Vec::with_capacity(5 + sh_msg.len() + 6 + enc_hs_rec.len());
    flight.push(CONTENT_HANDSHAKE);
    flight.extend_from_slice(&0x0303u16.to_be_bytes());
    flight.extend_from_slice(&(sh_msg.len() as u16).to_be_bytes());
    flight.extend_from_slice(&sh_msg);
    flight.extend_from_slice(&[CONTENT_CHANGE_CIPHER_SPEC, 0x03, 0x03, 0x00, 0x01, 0x01]);
    flight.extend_from_slice(&enc_hs_rec);
    stream.write_all(&flight).await?;
    stream.flush().await?;

    // Wait for client Finished (skip optional middlebox ChangeCipherSpec).
    let expected_client_vd =
        compute_finished_verify_data(suite, &hs_keys.client_hs_secret, &ch_sf_hash)?;
    let mut hs_reassembly = BytesMut::new();
    let mut got_cf = false;
    while !got_cf {
        let (ctype, hdr, payload) = read_tls_record(&mut stream).await?;
        match ctype {
            CONTENT_CHANGE_CIPHER_SPEC => continue,
            CONTENT_ALERT => {
                let level = *payload.first().unwrap_or(&0);
                let desc = *payload.get(1).unwrap_or(&0);
                return Err(RealityError::Alert { level, desc });
            }
            CONTENT_APP_DATA => {
                let plain = client_hs_cipher.decrypt_record(&payload, &hdr)?;
                let (inner_type, inner_body) = unwrap_tls13_inner_plaintext(plain)?;
                if inner_type != CONTENT_HANDSHAKE {
                    return Err(RealityError::Protocol(format!(
                        "expected client Finished handshake, got {inner_type}"
                    )));
                }
                hs_reassembly.extend_from_slice(&inner_body);
                for (mtype, raw_msg) in split_handshake_messages(&mut hs_reassembly) {
                    if mtype != HS_FINISHED {
                        return Err(RealityError::Protocol(format!(
                            "expected Finished(20), got {mtype}"
                        )));
                    }
                    if !constant_time_eq(&raw_msg[4..], &expected_client_vd) {
                        return Err(RealityError::AuthFailed(
                            "client Finished verify_data mismatch".into(),
                        ));
                    }
                    got_cf = true;
                }
            }
            other => {
                return Err(RealityError::Protocol(format!(
                    "unexpected record type {other} awaiting client Finished"
                )));
            }
        }
    }

    let read_cipher = TrafficCipher::from_traffic_secret(suite, &app_keys.client_app_secret)?;
    let write_cipher = TrafficCipher::from_traffic_secret(suite, &app_keys.server_app_secret)?;
    Ok(RealityServerAccept::Authenticated(RealityStream::new(
        stream,
        read_cipher,
        write_cipher,
        state.config.padding,
    )))
}

struct IdleTrackedStream<'a, S> {
    inner: &'a mut S,
    start: tokio::time::Instant,
    last_activity_us: Arc<AtomicU64>,
}

impl<S> IdleTrackedStream<'_, S> {
    #[inline]
    fn record_activity(&self) {
        let elapsed_us = tokio::time::Instant::now()
            .saturating_duration_since(self.start)
            .as_micros()
            .min(u64::MAX as u128) as u64;
        self.last_activity_us.store(elapsed_us, Ordering::Relaxed);
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for IdleTrackedStream<'_, S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let before = buf.filled().len();
        let res = Pin::new(&mut *self.inner).poll_read(cx, buf);
        if matches!(res, Poll::Ready(Ok(()))) && buf.filled().len() > before {
            self.record_activity();
        }
        res
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for IdleTrackedStream<'_, S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let res = Pin::new(&mut *self.inner).poll_write(cx, buf);
        if let Poll::Ready(Ok(n)) = res
            && n > 0
        {
            self.record_activity();
        }
        res
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let res = Pin::new(&mut *self.inner).poll_write_vectored(cx, bufs);
        if let Poll::Ready(Ok(n)) = res
            && n > 0
        {
            self.record_activity();
        }
        res
    }

    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut *self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut *self.inner).poll_shutdown(cx)
    }
}

async fn copy_bidirectional_with_idle_timeout<A, B>(
    a: &mut A,
    b: &mut B,
    idle_timeout: Duration,
) -> io::Result<(u64, u64)>
where
    A: AsyncRead + AsyncWrite + Unpin,
    B: AsyncRead + AsyncWrite + Unpin,
{
    let start = tokio::time::Instant::now();
    let last_activity_us = Arc::new(AtomicU64::new(0));
    let mut a_tracked = IdleTrackedStream {
        inner: a,
        start,
        last_activity_us: last_activity_us.clone(),
    };
    let mut b_tracked = IdleTrackedStream {
        inner: b,
        start,
        last_activity_us: last_activity_us.clone(),
    };

    let mut copy_fut = std::pin::pin!(tokio::io::copy_bidirectional(
        &mut a_tracked,
        &mut b_tracked
    ));
    let mut sleep = std::pin::pin!(tokio::time::sleep_until(start + idle_timeout));

    std::future::poll_fn(|cx| {
        if let Poll::Ready(res) = copy_fut.as_mut().poll(cx) {
            return Poll::Ready(res);
        }
        loop {
            match sleep.as_mut().poll(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(()) => {
                    let last_us = last_activity_us.load(Ordering::Relaxed);
                    let deadline = start + Duration::from_micros(last_us) + idle_timeout;
                    if tokio::time::Instant::now() >= deadline {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::TimedOut,
                            "fallback proxy idle timeout",
                        )));
                    }
                    sleep.as_mut().reset(deadline);
                }
            }
        }
    })
    .await
}

/// Transparently forwards an unauthorized/probe connection to `dest` (replaying exact initial bytes).
pub async fn run_fallback_proxy<S>(
    mut client_stream: S,
    buffered: Vec<u8>,
    dest: String,
    sem: Arc<Semaphore>,
) where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let Ok(_permit) = sem.try_acquire_owned() else {
        tracing::debug!(dest = %dest, "REALITY fallback concurrency limit reached; dropping probe");
        return;
    };
    let Ok(Ok(mut dest_stream)) =
        tokio::time::timeout(FALLBACK_CONNECT_TIMEOUT, TcpStream::connect(&dest)).await
    else {
        tracing::debug!(dest = %dest, "REALITY fallback connect to dest failed");
        return;
    };
    let _ = dest_stream.set_nodelay(true);
    if !matches!(
        tokio::time::timeout(FALLBACK_IDLE_TIMEOUT, dest_stream.write_all(&buffered)).await,
        Ok(Ok(()))
    ) {
        return;
    }
    let _ = copy_bidirectional_with_idle_timeout(
        &mut client_stream,
        &mut dest_stream,
        FALLBACK_IDLE_TIMEOUT,
    )
    .await;
}

/// Computes RFC 8446 Section 5.4 random inner zero-padding length to mask small control/TLS-in-TLS sizes.
fn choose_anti_dpi_padding(plaintext_len: usize, enabled: bool) -> usize {
    if !enabled || plaintext_len >= MAX_TLS_RECORD_PLAINTEXT - 256 {
        return 0;
    }
    let mut rng = rand::thread_rng();
    if plaintext_len < 128 {
        rng.gen_range(32..=224)
    } else if plaintext_len < 1024 {
        rng.gen_range(16..=128)
    } else {
        rng.gen_range(0..=32)
    }
}

/// Encrypted TLS 1.3 ApplicationData stream with optional Linux kTLS offload,
/// vectored write coalescing, and zero-allocation in-place userspace AEAD.
pub struct RealityStream<S> {
    inner: S,
    read_cipher: TrafficCipher,
    write_cipher: TrafficCipher,
    padding_enabled: bool,
    ktls: crate::ktls::KtlsActivation,
    // Read state (used when !ktls.rx)
    raw_in: BytesMut,
    plain_in: BytesMut,
    read_eof: bool,
    // Write state (used when !ktls.tx)
    raw_out: BytesMut,
    closing: bool,
}

impl<S> RealityStream<S> {
    pub fn new(
        inner: S,
        read_cipher: TrafficCipher,
        write_cipher: TrafficCipher,
        padding_enabled: bool,
    ) -> Self {
        Self {
            inner,
            read_cipher,
            write_cipher,
            padding_enabled,
            ktls: crate::ktls::KtlsActivation::default(),
            raw_in: BytesMut::with_capacity(MAX_TLS_RECORD_CIPHERTEXT * 2),
            plain_in: BytesMut::with_capacity(MAX_TLS_RECORD_PLAINTEXT * 2),
            read_eof: false,
            raw_out: BytesMut::with_capacity(MAX_TLS_RECORD_CIPHERTEXT * 2),
            closing: false,
        }
    }

    pub fn get_ref(&self) -> &S {
        &self.inner
    }

    pub fn ktls_status(&self) -> crate::ktls::KtlsActivation {
        self.ktls
    }

    /// Attempts to offload TLS 1.3 record encryption/decryption onto Linux kernel TLS (`tls.ko`).
    /// Safe to call right after `connect_reality`/`accept_reality` while internal buffers are empty.
    /// Silently falls back to userspace TLS 1.3 if the kernel does not support kTLS for this cipher.
    #[cfg(target_os = "linux")]
    pub fn try_enable_ktls(&mut self, raw_fd: std::os::fd::RawFd) -> crate::ktls::KtlsActivation {
        if !self.raw_in.is_empty() || !self.plain_in.is_empty() || !self.raw_out.is_empty() {
            return self.ktls;
        }
        let tx_mat = (!self.ktls.tx).then(|| self.write_cipher.export_ktls_material());
        let rx_mat = (!self.ktls.rx).then(|| self.read_cipher.export_ktls_material());
        let act = crate::ktls::enable_ktls_on_fd(raw_fd, tx_mat.as_ref(), rx_mat.as_ref());
        self.ktls.tx |= act.tx;
        self.ktls.rx |= act.rx;
        self.ktls
    }

    /// If full-duplex kTLS (`TLS_TX` + `TLS_RX`) is active and buffers are empty, unwraps the
    /// underlying TCP transport so callers can use lock-free split I/O directly on the kernel socket.
    pub fn into_inner_if_full_ktls(self) -> std::result::Result<S, Self> {
        if self.ktls.is_full_duplex()
            && self.raw_in.is_empty()
            && self.plain_in.is_empty()
            && self.raw_out.is_empty()
        {
            Ok(self.inner)
        } else {
            Err(self)
        }
    }

    /// Unwrap the underlying transport and any unread raw bytes for XTLS-Vision direct splice.
    /// Callers must only invoke this after flushing all pending encrypted outbound frames and
    /// observing the Vision `CommandPaddingDirect` (`0x02`) transition.
    pub fn into_raw_parts(self) -> (S, BytesMut, BytesMut) {
        (self.inner, self.plain_in, self.raw_in)
    }

    /// Switch TX to raw unencrypted passthrough (used by XTLS-Vision after flushing `0x02`).
    pub fn enable_tx_raw_passthrough(&mut self) {
        self.ktls.tx = true;
    }

    /// Switch RX to raw unencrypted passthrough (used by XTLS-Vision upon receiving `0x02`).
    /// Any unread raw TCP bytes already buffered are promoted ahead of direct socket reads.
    pub fn enable_rx_raw_passthrough(&mut self) {
        if !self.raw_in.is_empty() {
            self.plain_in.extend_from_slice(&self.raw_in);
            self.raw_in.clear();
        }
        self.ktls.rx = true;
    }

    fn append_encrypted_record_slices(
        &mut self,
        content_type: u8,
        slices: &[&[u8]],
        total_plain: usize,
        pad_len: usize,
    ) -> io::Result<()> {
        let inner_len = total_plain + 1 + pad_len;
        let cipher_len = inner_len + 16;
        let hdr = [
            CONTENT_APP_DATA,
            0x03,
            0x03,
            (cipher_len >> 8) as u8,
            (cipher_len & 0xff) as u8,
        ];
        self.raw_out.reserve(5 + cipher_len);
        self.raw_out.extend_from_slice(&hdr);
        let body_start = self.raw_out.len();
        for s in slices {
            self.raw_out.extend_from_slice(s);
        }
        self.raw_out.put_u8(content_type);
        if pad_len > 0 {
            self.raw_out.put_bytes(0, pad_len);
        }
        let tag = self
            .write_cipher
            .encrypt_in_place(&mut self.raw_out[body_start..], &hdr)
            .map_err(|e| io::Error::other(e.to_string()))?;
        self.raw_out.extend_from_slice(&tag);
        Ok(())
    }

    fn try_decode_one_record(&mut self) -> io::Result<bool> {
        if self.raw_in.len() < 5 {
            return Ok(false);
        }
        let hdr: [u8; 5] = self.raw_in[0..5].try_into().unwrap();
        let ctype = hdr[0];
        let rec_len = u16::from_be_bytes([hdr[3], hdr[4]]) as usize;
        if rec_len > MAX_TLS_RECORD_CIPHERTEXT {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("TLS record too large: {rec_len}"),
            ));
        }
        if self.raw_in.len() < 5 + rec_len {
            return Ok(false);
        }
        self.raw_in.advance(5);
        let mut payload = self.raw_in.split_to(rec_len);

        match ctype {
            CONTENT_CHANGE_CIPHER_SPEC => Ok(true),
            CONTENT_ALERT => Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "unexpected post-handshake plaintext TLS alert (level={}, desc={})",
                    payload.first().copied().unwrap_or(0),
                    payload.get(1).copied().unwrap_or(0)
                ),
            )),
            CONTENT_APP_DATA => {
                let pt_len = self
                    .read_cipher
                    .decrypt_in_place(&mut payload, &hdr)
                    .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;
                // Strip RFC 8446 Section 5.4 trailing zero padding in-place.
                let mut end = pt_len;
                while end > 0 && payload[end - 1] == 0 {
                    end -= 1;
                }
                if end == 0 {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "TLS 1.3 inner plaintext missing content type",
                    ));
                }
                let inner_type = payload[end - 1];
                let inner_body = &payload[..end - 1];
                match inner_type {
                    CONTENT_APP_DATA => {
                        self.plain_in.extend_from_slice(inner_body);
                        Ok(true)
                    }
                    CONTENT_HANDSHAKE => {
                        if inner_body.first() == Some(&HS_NEW_SESSION_TICKET) {
                            Ok(true)
                        } else {
                            Ok(true)
                        }
                    }
                    CONTENT_ALERT => {
                        if inner_body.get(1) == Some(&0) {
                            self.read_eof = true;
                            Ok(true)
                        } else {
                            Err(io::Error::new(
                                io::ErrorKind::ConnectionReset,
                                format!(
                                    "TLS 1.3 alert desc={}",
                                    inner_body.get(1).copied().unwrap_or(0)
                                ),
                            ))
                        }
                    }
                    other => Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("unexpected TLS 1.3 inner content type {other}"),
                    )),
                }
            }
            other => Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("unexpected TLS record type {other}"),
            )),
        }
    }

    fn flush_raw_out(self: &mut Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>>
    where
        S: AsyncWrite + Unpin,
    {
        let this = self.as_mut().get_mut();
        while !this.raw_out.is_empty() {
            match Pin::new(&mut this.inner).poll_write(cx, &this.raw_out) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "write zero on TLS transport",
                    )));
                }
                Poll::Ready(Ok(n)) => this.raw_out.advance(n),
            }
        }
        Poll::Ready(Ok(()))
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for RealityStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if !self.plain_in.is_empty() {
            let n = buf.remaining().min(self.plain_in.len());
            buf.put_slice(&self.plain_in.split_to(n));
            return Poll::Ready(Ok(()));
        }
        if self.ktls.rx {
            return Pin::new(&mut self.inner).poll_read(cx, buf);
        }
        loop {
            if !self.plain_in.is_empty() {
                let n = buf.remaining().min(self.plain_in.len());
                buf.put_slice(&self.plain_in.split_to(n));
                return Poll::Ready(Ok(()));
            }
            if self.read_eof {
                return Poll::Ready(Ok(()));
            }

            if self.try_decode_one_record()? {
                continue;
            }

            let this = self.as_mut().get_mut();
            if this.raw_in.capacity() - this.raw_in.len() < 16384 {
                this.raw_in.reserve(32768);
            }
            let spare_len = (this.raw_in.capacity() - this.raw_in.len()).min(32768);
            let spare = &mut this.raw_in.spare_capacity_mut()[..spare_len];
            let mut rbuf = ReadBuf::uninit(spare);
            let res = Pin::new(&mut this.inner).poll_read(cx, &mut rbuf);
            let n = rbuf.filled().len();
            match res {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(())) => {
                    if n == 0 {
                        this.read_eof = true;
                        return Poll::Ready(Ok(()));
                    }
                    unsafe {
                        this.raw_in.advance_mut(n);
                    }
                }
            }
        }
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for RealityStream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if self.ktls.tx {
            return Pin::new(&mut self.inner).poll_write(cx, buf);
        }
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        if let Poll::Pending = self.flush_raw_out(cx)? {
            return Poll::Pending;
        }
        let max_chunk = MAX_TLS_RECORD_PLAINTEXT - 256;
        let to_send = buf.len().min(max_chunk);
        let pad_len = choose_anti_dpi_padding(to_send, self.padding_enabled);
        self.append_encrypted_record_slices(
            CONTENT_APP_DATA,
            &[&buf[..to_send]],
            to_send,
            pad_len,
        )?;
        let _ = self.flush_raw_out(cx)?;
        Poll::Ready(Ok(to_send))
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        if self.ktls.tx {
            return Pin::new(&mut self.inner).poll_write_vectored(cx, bufs);
        }
        if let Poll::Pending = self.flush_raw_out(cx)? {
            return Poll::Pending;
        }
        // Coalesce multiple queued frames (e.g. FramedWriter's SendBufs) into a single
        // TLS 1.3 record (up to ~16 KiB) to cut AEAD calls & socket syscalls by ~10x.
        let max_chunk = MAX_TLS_RECORD_PLAINTEXT - 256;
        let mut slices: [&[u8]; 64] = [&[]; 64];
        let mut slice_cnt = 0usize;
        let mut total_plain = 0usize;
        for ios in bufs {
            if slice_cnt >= slices.len() || total_plain >= max_chunk {
                break;
            }
            let data: &[u8] = ios;
            if data.is_empty() {
                continue;
            }
            let take = data.len().min(max_chunk - total_plain);
            slices[slice_cnt] = &data[..take];
            slice_cnt += 1;
            total_plain += take;
        }
        if total_plain == 0 {
            return Poll::Ready(Ok(0));
        }
        let pad_len = choose_anti_dpi_padding(total_plain, self.padding_enabled);
        self.append_encrypted_record_slices(
            CONTENT_APP_DATA,
            &slices[..slice_cnt],
            total_plain,
            pad_len,
        )?;
        let _ = self.flush_raw_out(cx)?;
        Poll::Ready(Ok(total_plain))
    }

    fn is_write_vectored(&self) -> bool {
        true
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.ktls.tx {
            return Pin::new(&mut self.inner).poll_flush(cx);
        }
        match self.flush_raw_out(cx)? {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(()) => {}
        }
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.ktls.tx {
            return Pin::new(&mut self.inner).poll_shutdown(cx);
        }
        if !self.closing {
            self.closing = true;
            let _ = self.append_encrypted_record_slices(CONTENT_ALERT, &[&[1, 0]], 2, 0);
        }
        match self.flush_raw_out(cx)? {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(()) => {}
        }
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{FingerprintProfile, RealityKeypair};
    use tokio::net::TcpListener;

    #[tokio::test]
    async fn full_tls13_reality_handshake_and_bidirectional_stream_all_profiles() {
        let kp = RealityKeypair::generate();
        let server_cfg = RealityServerConfig {
            dest: "127.0.0.1:1".into(),
            private_key: kp.private_key,
            server_names: vec!["www.microsoft.com".into()],
            short_ids: vec![kp.short_id.to_vec()],
            max_time_diff_secs: 120,
            max_fallback_conns: 8,
            padding: true,
            ktls: false,
        };
        let state = RealityServerState::new(server_cfg);
        let listener = Arc::new(TcpListener::bind("127.0.0.1:0").await.unwrap());
        let addr = listener.local_addr().unwrap();

        for fp in [
            FingerprintProfile::Chrome,
            FingerprintProfile::Firefox,
            FingerprintProfile::Safari,
        ] {
            let st = state.clone();
            let l = listener.clone();
            let srv = tokio::spawn(async move {
                let (sock, _) = l.accept().await.unwrap();
                match accept_reality(sock, &st).await.unwrap() {
                    RealityServerAccept::Authenticated(mut stream) => {
                        let mut buf = vec![0u8; 8192];
                        loop {
                            let n = stream.read(&mut buf).await.unwrap();
                            if n == 0 {
                                break;
                            }
                            stream.write_all(&buf[..n]).await.unwrap();
                            stream.flush().await.unwrap();
                        }
                        stream.shutdown().await.unwrap();
                    }
                    RealityServerAccept::Fallback { reason, .. } => {
                        panic!("expected authenticated REALITY client, got fallback: {reason}");
                    }
                }
            });

            let c_sock = TcpStream::connect(addr).await.unwrap();
            let c_cfg = RealityClientConfig {
                server_name: "www.microsoft.com".into(),
                public_key: kp.public_key,
                short_id: kp.short_id.to_vec(),
                fingerprint: fp,
                padding: true,
                ktls: false,
            };
            let mut c_stream = connect_reality(c_sock, &c_cfg).await.unwrap();
            let msg = format!("vela-reality-test-{:?}-{}", fp, "X".repeat(20000));
            c_stream.write_all(msg.as_bytes()).await.unwrap();
            c_stream.flush().await.unwrap();

            let mut reply = vec![0u8; msg.len()];
            c_stream.read_exact(&mut reply).await.unwrap();
            assert_eq!(reply, msg.as_bytes());
            c_stream.shutdown().await.unwrap();
            srv.await.unwrap();
        }
    }

    #[tokio::test]
    async fn unauthorized_probe_and_wrong_short_id_transparently_fallback_to_dest() {
        // Spin up a decoy destination TCP server representing real target site `dest`.
        let decoy_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let decoy_addr = decoy_listener.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((mut s, _)) = decoy_listener.accept().await {
                tokio::spawn(async move {
                    let mut buf = [0u8; 1024];
                    let n = s.read(&mut buf).await.unwrap_or(0);
                    if n > 0 {
                        let resp =
                            format!("HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nDECOY_SITE");
                        let _ = s.write_all(resp.as_bytes()).await;
                    }
                });
            }
        });

        let kp = RealityKeypair::generate();
        let server_cfg = RealityServerConfig {
            dest: decoy_addr.to_string(),
            private_key: kp.private_key,
            server_names: vec!["www.microsoft.com".into()],
            short_ids: vec![kp.short_id.to_vec()],
            max_time_diff_secs: 120,
            max_fallback_conns: 8,
            padding: true,
            ktls: false,
        };
        let state = RealityServerState::new(server_cfg);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let st = state.clone();
        tokio::spawn(async move {
            while let Ok((sock, _)) = listener.accept().await {
                let st2 = st.clone();
                tokio::spawn(async move {
                    if let Ok(RealityServerAccept::Fallback {
                        stream, buffered, ..
                    }) = accept_reality(sock, &st2).await
                    {
                        run_fallback_proxy(
                            stream,
                            buffered,
                            st2.config.dest.clone(),
                            st2.fallback_sem.clone(),
                        )
                        .await;
                    }
                });
            }
        });

        // 1. Plain HTTP active prober hits the REALITY port -> transparently gets DECOY_SITE
        let mut prober = TcpStream::connect(addr).await.unwrap();
        prober
            .write_all(b"GET / HTTP/1.1\r\nHost: www.microsoft.com\r\n\r\n")
            .await
            .unwrap();
        let mut resp = vec![0u8; 128];
        let n = prober.read(&mut resp).await.unwrap();
        assert!(String::from_utf8_lossy(&resp[..n]).contains("DECOY_SITE"));

        // 2. Client with WRONG short_id -> falls back to decoy (not authenticated!)
        let bad_sock = TcpStream::connect(addr).await.unwrap();
        let bad_cfg = RealityClientConfig {
            server_name: "www.microsoft.com".into(),
            public_key: kp.public_key,
            short_id: vec![0xde, 0xad, 0xbe, 0xef],
            fingerprint: FingerprintProfile::Chrome,
            padding: true,
            ktls: false,
        };
        assert!(connect_reality(bad_sock, &bad_cfg).await.is_err());
    }

    #[tokio::test]
    async fn replayed_client_hello_is_rejected_to_fallback() {
        let kp = RealityKeypair::generate();
        let server_cfg = RealityServerConfig {
            dest: "127.0.0.1:1".into(),
            private_key: kp.private_key,
            server_names: vec!["www.microsoft.com".into()],
            short_ids: vec![kp.short_id.to_vec()],
            max_time_diff_secs: 120,
            max_fallback_conns: 8,
            padding: true,
            ktls: false,
        };
        let state = RealityServerState::new(server_cfg);
        let c_cfg = RealityClientConfig {
            server_name: "www.microsoft.com".into(),
            public_key: kp.public_key,
            short_id: kp.short_id.to_vec(),
            fingerprint: FingerprintProfile::Chrome,
            padding: true,
            ktls: false,
        };
        let built = build_reality_client_hello(&c_cfg).unwrap();

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        // First delivery of this ClientHello passes auth (triggers server flight)
        let mut c1 = TcpStream::connect(addr).await.unwrap();
        let (s1, _) = listener.accept().await.unwrap();
        c1.write_all(&built.record_bytes).await.unwrap();
        drop(c1);
        // accept_reality will pass auth & fail waiting for client Finished (EOF) — replay cache IS populated!
        let _ = accept_reality(s1, &state).await;

        // Second delivery of the EXACT same ClientHello MUST be routed to Fallback with replayed_session_id!
        let mut c2 = TcpStream::connect(addr).await.unwrap();
        let (s2, _) = listener.accept().await.unwrap();
        c2.write_all(&built.record_bytes).await.unwrap();
        match accept_reality(s2, &state).await.unwrap() {
            RealityServerAccept::Fallback { reason, .. } => {
                assert_eq!(reason, "replayed_session_id");
            }
            RealityServerAccept::Authenticated(_) => panic!("replayed ClientHello must not auth"),
        }
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn linux_ktls_and_vectored_interop_with_userspace_tls13() {
        use std::os::fd::AsRawFd as _;

        let kp = RealityKeypair::generate();
        let server_cfg = RealityServerConfig {
            dest: "127.0.0.1:1".into(),
            private_key: kp.private_key,
            server_names: vec!["www.microsoft.com".into()],
            short_ids: vec![kp.short_id.to_vec()],
            max_time_diff_secs: 120,
            max_fallback_conns: 8,
            padding: false,
            ktls: true,
        };
        let state = RealityServerState::new(server_cfg);
        let listener = Arc::new(TcpListener::bind("127.0.0.1:0").await.unwrap());
        let addr = listener.local_addr().unwrap();

        // Test all 3 combinations: (server_ktls, client_ktls) including mixed kTLS <-> userspace padded!
        for (srv_ktls, cli_ktls, cli_pad) in [
            (true, false, true),
            (false, true, false),
            (true, true, false),
        ] {
            let st = state.clone();
            let l = listener.clone();
            let srv = tokio::spawn(async move {
                let (sock, _) = l.accept().await.unwrap();
                let fd = sock.as_raw_fd();
                match accept_reality(sock, &st).await.unwrap() {
                    RealityServerAccept::Authenticated(mut stream) => {
                        if srv_ktls {
                            let act = stream.try_enable_ktls(fd);
                            eprintln!("srv_ktls={srv_ktls} cli_ktls={cli_ktls} srv_act={act:?}");
                        }
                        let mut buf = vec![0u8; 32768];
                        loop {
                            match stream.read(&mut buf).await {
                                Ok(0) => break,
                                Ok(n) => {
                                    stream.write_all(&buf[..n]).await.unwrap();
                                    stream.flush().await.unwrap();
                                }
                                // Linux kTLS returns EIO when a non-AppData record (e.g. TLS 1.3 close_notify alert) arrives on plain read().
                                Err(e) if srv_ktls && e.raw_os_error() == Some(libc::EIO) => break,
                                Err(e) => panic!("unexpected server read error: {e}"),
                            }
                        }
                        let _ = stream.shutdown().await;
                    }
                    RealityServerAccept::Fallback { reason, .. } => {
                        panic!("expected auth, got fallback: {reason}");
                    }
                }
            });

            let c_sock = TcpStream::connect(addr).await.unwrap();
            let c_fd = c_sock.as_raw_fd();
            let c_cfg = RealityClientConfig {
                server_name: "www.microsoft.com".into(),
                public_key: kp.public_key,
                short_id: kp.short_id.to_vec(),
                fingerprint: FingerprintProfile::Chrome,
                padding: cli_pad,
                ktls: cli_ktls,
            };
            let mut c_stream = connect_reality(c_sock, &c_cfg).await.unwrap();
            if cli_ktls {
                let act = c_stream.try_enable_ktls(c_fd);
                eprintln!("srv_ktls={srv_ktls} cli_ktls={cli_ktls} cli_act={act:?}");
            }

            // Write 128 KiB using vectored writes to exercise multi-record coalescing & kTLS.
            let chunk = vec![0x5Au8; 4096];
            let mut expected = Vec::with_capacity(131072);
            for i in 0..32u8 {
                let mut c1 = chunk[..2048].to_vec();
                let mut c2 = chunk[2048..].to_vec();
                c1[0] = i;
                c2[0] = i ^ 0xFF;
                expected.extend_from_slice(&c1);
                expected.extend_from_slice(&c2);
                let mut off1 = 0;
                let mut off2 = 0;
                while off1 < c1.len() || off2 < c2.len() {
                    let slices = [IoSlice::new(&c1[off1..]), IoSlice::new(&c2[off2..])];
                    let n = c_stream.write_vectored(&slices).await.unwrap();
                    assert!(n > 0);
                    let take1 = n.min(c1.len() - off1);
                    off1 += take1;
                    off2 += n - take1;
                }
            }
            c_stream.flush().await.unwrap();

            let mut reply = vec![0u8; expected.len()];
            c_stream.read_exact(&mut reply).await.unwrap();
            assert_eq!(reply, expected);
            c_stream.shutdown().await.unwrap();
            srv.await.unwrap();
        }
    }

    #[tokio::test]
    async fn post_handshake_plaintext_close_notify_is_error_while_encrypted_is_clean_eof() {
        let secret = [0x42u8; 32];
        let suite = Tls13CipherSuite::Aes128GcmSha256;

        // 1. Injected plaintext close_notify record post-handshake MUST error (never clean EOF).
        let (rx_side, mut tx_raw) = tokio::io::duplex(4096);
        let mut rx_stream = RealityStream::new(
            rx_side,
            TrafficCipher::from_traffic_secret(suite, &secret).unwrap(),
            TrafficCipher::from_traffic_secret(suite, &secret).unwrap(),
            false,
        );
        // TLS plaintext alert: ContentType=21, Version=0x0303, Len=2, Level=Warning(1), Desc=close_notify(0).
        tx_raw
            .write_all(&[CONTENT_ALERT, 0x03, 0x03, 0x00, 0x02, 0x01, 0x00])
            .await
            .unwrap();
        tx_raw.flush().await.unwrap();

        let mut buf = [0u8; 64];
        let err = rx_stream
            .read(&mut buf)
            .await
            .expect_err("plaintext close_notify post-handshake must fail");
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);

        // 2. Authenticated encrypted close_notify MUST still yield clean EOF (Ok(0)).
        let (a_side, b_side) = tokio::io::duplex(4096);
        let mut sender = RealityStream::new(
            a_side,
            TrafficCipher::from_traffic_secret(suite, &secret).unwrap(),
            TrafficCipher::from_traffic_secret(suite, &secret).unwrap(),
            false,
        );
        let mut receiver = RealityStream::new(
            b_side,
            TrafficCipher::from_traffic_secret(suite, &secret).unwrap(),
            TrafficCipher::from_traffic_secret(suite, &secret).unwrap(),
            false,
        );
        sender.write_all(b"hello").await.unwrap();
        sender.shutdown().await.unwrap();

        let mut out = Vec::new();
        receiver.read_to_end(&mut out).await.unwrap();
        assert_eq!(out, b"hello");
    }

    #[tokio::test]
    async fn replay_cache_ttl_covers_boundary_and_unbounded_for_zero_max_time_diff() {
        assert_eq!(replay_cache_ttl(0), None);
        assert_eq!(
            replay_cache_ttl(1),
            Some(Duration::from_secs(2 + REPLAY_TTL_MARGIN_SECS))
        );
        assert_eq!(
            replay_cache_ttl(120),
            Some(Duration::from_secs(240 + REPLAY_TTL_MARGIN_SECS))
        );
        assert!(replay_cache_ttl(120).unwrap() > Duration::from_secs(2 * 120 + 1));

        // Huge max_time_diff must not overflow or panic.
        let cache = ReplayCache::new();
        assert!(cache.check_and_insert_opt([0xAA; 32], replay_cache_ttl(u64::MAX)));
        assert!(!cache.check_and_insert_opt([0xAA; 32], replay_cache_ttl(u64::MAX)));

        // Unbounded entries (max_time_diff == 0) survive cache pruning and still reject replays.
        let sid_unbounded = [0x11; 32];
        assert!(cache.check_and_insert_opt(sid_unbounded, replay_cache_ttl(0)));
        for i in 0..9000u32 {
            let mut k = [0u8; 32];
            k[..4].copy_from_slice(&i.to_le_bytes());
            k[4] = 0x55;
            assert!(cache.check_and_insert_opt(k, Some(Duration::ZERO)));
        }
        assert!(!cache.check_and_insert_opt(sid_unbounded, replay_cache_ttl(0)));

        // End-to-end accept_reality with max_time_diff_secs == 0 rejects replay to fallback.
        let kp = RealityKeypair::generate();
        let state = RealityServerState::new(RealityServerConfig {
            dest: "127.0.0.1:1".into(),
            private_key: kp.private_key,
            server_names: vec!["www.microsoft.com".into()],
            short_ids: vec![kp.short_id.to_vec()],
            max_time_diff_secs: 0,
            max_fallback_conns: 8,
            padding: true,
            ktls: false,
        });
        let c_cfg = RealityClientConfig {
            server_name: "www.microsoft.com".into(),
            public_key: kp.public_key,
            short_id: kp.short_id.to_vec(),
            fingerprint: FingerprintProfile::Chrome,
            padding: true,
            ktls: false,
        };
        let built = build_reality_client_hello(&c_cfg).unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let mut c1 = TcpStream::connect(addr).await.unwrap();
        let (s1, _) = listener.accept().await.unwrap();
        c1.write_all(&built.record_bytes).await.unwrap();
        drop(c1);
        let _ = accept_reality(s1, &state).await;

        let mut c2 = TcpStream::connect(addr).await.unwrap();
        let (s2, _) = listener.accept().await.unwrap();
        c2.write_all(&built.record_bytes).await.unwrap();
        match accept_reality(s2, &state).await.unwrap() {
            RealityServerAccept::Fallback { reason, .. } => {
                assert_eq!(reason, "replayed_session_id");
            }
            RealityServerAccept::Authenticated(_) => {
                panic!("replayed ClientHello with max_time_diff=0 must not auth");
            }
        }
    }

    #[tokio::test]
    async fn fallback_proxy_idle_timeout_resets_on_traffic_and_closes_when_idle() {
        let (mut client_peer, mut proxy_client) = tokio::io::duplex(4096);
        let (mut proxy_dest, mut dest_peer) = tokio::io::duplex(4096);
        let idle = Duration::from_millis(120);

        let relay = tokio::spawn(async move {
            copy_bidirectional_with_idle_timeout(&mut proxy_client, &mut proxy_dest, idle).await
        });

        // 1. Traffic in client -> dest direction keeps connection alive past idle timeout.
        let mut buf = [0u8; 4];
        for i in 0..3u8 {
            tokio::time::sleep(Duration::from_millis(55)).await;
            client_peer.write_all(&[1, 2, 3, i]).await.unwrap();
            dest_peer.read_exact(&mut buf).await.unwrap();
            assert_eq!(buf, [1, 2, 3, i]);
        }

        // 2. Traffic in dest -> client direction also resets idle timeout past 2x idle total.
        for i in 0..3u8 {
            tokio::time::sleep(Duration::from_millis(55)).await;
            dest_peer.write_all(&[9, 8, 7, i]).await.unwrap();
            client_peer.read_exact(&mut buf).await.unwrap();
            assert_eq!(buf, [9, 8, 7, i]);
        }

        // 3. Stop all traffic: relay must close with TimedOut after ~idle.
        let idle_start = Instant::now();
        let res = tokio::time::timeout(Duration::from_secs(2), relay)
            .await
            .expect("relay must exit on idle")
            .unwrap();
        let err = res.expect_err("expected idle timeout error");
        assert_eq!(err.kind(), io::ErrorKind::TimedOut);
        assert!(
            idle_start.elapsed() >= Duration::from_millis(90),
            "closed too early: {:?}",
            idle_start.elapsed()
        );
    }
}
