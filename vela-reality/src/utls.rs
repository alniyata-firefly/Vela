use std::time::{SystemTime, UNIX_EPOCH};

use rand::{Rng, RngCore, seq::SliceRandom};
use x25519_dalek::{PublicKey, StaticSecret};

use crate::{
    config::{FingerprintProfile, RealityClientConfig},
    crypto::{
        REALITY_PROTO_VERSION, RealityAuthPayload, Tls13CipherSuite, derive_reality_auth_key,
        seal_reality_session_id,
    },
    error::{RealityError, Result},
};

const GREASE_TABLE: [u16; 16] = [
    0x0a0a, 0x1a1a, 0x2a2a, 0x3a3a, 0x4a4a, 0x5a5a, 0x6a6a, 0x7a7a, 0x8a8a, 0x9a9a, 0xaaaa, 0xbaba,
    0xcaca, 0xdada, 0xeaea, 0xfafa,
];

const EXT_SERVER_NAME: u16 = 0x0000;
const EXT_STATUS_REQUEST: u16 = 0x0005;
const EXT_SUPPORTED_GROUPS: u16 = 0x000a;
const EXT_EC_POINT_FORMATS: u16 = 0x000b;
const EXT_SIGNATURE_ALGORITHMS: u16 = 0x000d;
const EXT_ALPN: u16 = 0x0010;
const EXT_SCT: u16 = 0x0012;
const EXT_PADDING: u16 = 0x0015;
const EXT_EXTENDED_MASTER_SECRET: u16 = 0x0017;
const EXT_COMPRESS_CERTIFICATE: u16 = 0x001b;
const EXT_RECORD_SIZE_LIMIT: u16 = 0x001c;
const EXT_DELEGATED_CREDENTIALS: u16 = 0x0022;
const EXT_SESSION_TICKET: u16 = 0x0023;
const EXT_SUPPORTED_VERSIONS: u16 = 0x002b;
const EXT_PSK_KEY_EXCHANGE_MODES: u16 = 0x002d;
const EXT_KEY_SHARE: u16 = 0x0033;
const EXT_APPLICATION_SETTINGS: u16 = 0x4469;
const EXT_RENEGOTIATION_INFO: u16 = 0xff01;

pub const GROUP_SECP256R1: u16 = 0x0017;
pub const GROUP_SECP384R1: u16 = 0x0018;
pub const GROUP_SECP521R1: u16 = 0x0019;
pub const GROUP_X25519: u16 = 0x001d;
/// Chrome 131+ hybrid post-quantum key exchange group (`X25519MLKEM768`).
pub const GROUP_X25519_MLKEM768: u16 = 0x11ec;
pub const GROUP_FFDHE2048: u16 = 0x0100;
pub const GROUP_FFDHE3072: u16 = 0x0101;

pub fn is_grease(val: u16) -> bool {
    (val & 0x0f0f) == 0x0a0a && ((val >> 8) == (val & 0xff))
}

fn pick_grease(rng: &mut impl Rng, exclude: &[u16]) -> u16 {
    loop {
        let g = GREASE_TABLE[rng.gen_range(0..GREASE_TABLE.len())];
        if !exclude.contains(&g) {
            return g;
        }
    }
}

fn push_ext(buf: &mut Vec<u8>, ext_type: u16, body: &[u8]) {
    buf.extend_from_slice(&ext_type.to_be_bytes());
    buf.extend_from_slice(&(body.len() as u16).to_be_bytes());
    buf.extend_from_slice(body);
}

fn build_sni_ext(sni: &str) -> Vec<u8> {
    let host_bytes = sni.as_bytes();
    let entry_len = 1 + 2 + host_bytes.len();
    let mut b = Vec::with_capacity(2 + entry_len);
    b.extend_from_slice(&(entry_len as u16).to_be_bytes());
    b.push(0x00); // host_name
    b.extend_from_slice(&(host_bytes.len() as u16).to_be_bytes());
    b.extend_from_slice(host_bytes);
    b
}

fn build_u16_list_ext(items: &[u16]) -> Vec<u8> {
    let mut b = Vec::with_capacity(2 + items.len() * 2);
    b.extend_from_slice(&((items.len() * 2) as u16).to_be_bytes());
    for &item in items {
        b.extend_from_slice(&item.to_be_bytes());
    }
    b
}

fn build_alpn_ext(protos: &[&[u8]]) -> Vec<u8> {
    let list_len: usize = protos.iter().map(|p| 1 + p.len()).sum();
    let mut b = Vec::with_capacity(2 + list_len);
    b.extend_from_slice(&(list_len as u16).to_be_bytes());
    for p in protos {
        b.push(p.len() as u8);
        b.extend_from_slice(p);
    }
    b
}

fn build_key_share_ext(entries: &[(u16, Vec<u8>)]) -> Vec<u8> {
    let total: usize = entries.iter().map(|(_, k)| 4 + k.len()).sum();
    let mut b = Vec::with_capacity(2 + total);
    b.extend_from_slice(&(total as u16).to_be_bytes());
    for (group, key) in entries {
        b.extend_from_slice(&group.to_be_bytes());
        b.extend_from_slice(&(key.len() as u16).to_be_bytes());
        b.extend_from_slice(key);
    }
    b
}

fn build_supported_versions_ext(versions: &[u16]) -> Vec<u8> {
    let mut b = Vec::with_capacity(1 + versions.len() * 2);
    b.push((versions.len() * 2) as u8);
    for &v in versions {
        b.extend_from_slice(&v.to_be_bytes());
    }
    b
}

fn generate_valid_p256_pubkey() -> Vec<u8> {
    let rng = ring::rand::SystemRandom::new();
    if let Ok(priv_key) =
        ring::agreement::EphemeralPrivateKey::generate(&ring::agreement::ECDH_P256, &rng)
        && let Ok(pub_key) = priv_key.compute_public_key()
    {
        return pub_key.as_ref().to_vec();
    }
    // Fallback generator point G of secp256r1 (always a valid curve point)
    vec![
        0x04, 0x6b, 0x17, 0xd1, 0xf2, 0xe1, 0x2c, 0x42, 0x47, 0xf8, 0xbc, 0xe6, 0xe5, 0x63, 0xa4,
        0x40, 0xf2, 0x77, 0x03, 0x7d, 0x81, 0x2d, 0xeb, 0x33, 0xa0, 0xf4, 0xa1, 0x39, 0x45, 0xd8,
        0x98, 0xc2, 0x96, 0x4f, 0xe3, 0x42, 0xe2, 0xfe, 0x1a, 0x7f, 0x9b, 0x8e, 0xe7, 0xeb, 0x4a,
        0x7c, 0x0f, 0x9e, 0x16, 0x2b, 0xce, 0x33, 0x57, 0x6b, 0x31, 0x5e, 0xce, 0xcb, 0xb6, 0x40,
        0x68, 0x37, 0xbf, 0x51, 0xf5,
    ]
}

pub struct BuiltClientHello {
    /// Complete TLS record bytes (`0x16 0x03 0x01 len(2) || handshake_bytes`).
    pub record_bytes: Vec<u8>,
    /// Raw TLS handshake message (`0x01 len(3) || ClientHelloBody`) with sealed SessionId.
    pub handshake_bytes: Vec<u8>,
    pub client_random: [u8; 32],
    pub session_id: [u8; 32],
    pub ephemeral_x25519_priv: [u8; 32],
    pub auth_key: [u8; 32],
    pub concrete_profile: FingerprintProfile,
}

/// Builds a wire-authentic browser TLS 1.3 `ClientHello` (uTLS) with REALITY's AEAD-sealed
/// 32-byte `legacy_session_id` authenticated over the exact ClientHello bytes.
pub fn build_reality_client_hello(cfg: &RealityClientConfig) -> Result<BuiltClientHello> {
    let mut rng = rand::rngs::OsRng;
    let profile = cfg.fingerprint.resolve_concrete();

    let mut client_random = [0u8; 32];
    rng.fill_bytes(&mut client_random);

    let mut eph_priv = [0u8; 32];
    rng.fill_bytes(&mut eph_priv);
    let eph_secret = StaticSecret::from(eph_priv);
    let eph_pub = PublicKey::from(&eph_secret);

    let auth_key = derive_reality_auth_key(&eph_priv, &cfg.public_key, &client_random)?;

    let (ciphers, mut exts, pad_target) = match profile {
        FingerprintProfile::Chrome | FingerprintProfile::Random => {
            let g_cipher = pick_grease(&mut rng, &[]);
            let g_ext1 = pick_grease(&mut rng, &[g_cipher]);
            let g_ext2 = pick_grease(&mut rng, &[g_cipher, g_ext1]);
            let g_group = pick_grease(&mut rng, &[g_cipher, g_ext1, g_ext2]);
            let g_ver = pick_grease(&mut rng, &[g_cipher, g_ext1, g_ext2, g_group]);

            let ciphers = vec![
                g_cipher, 0x1301, 0x1302, 0x1303, 0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca9, 0xcca8,
                0xc013, 0xc014, 0x009c, 0x009d, 0x002f, 0x0035,
            ];

            // Inner extensions permuted just like modern BoringSSL / Chrome 110+.
            let mut middle: Vec<(u16, Vec<u8>)> = vec![
                (EXT_SERVER_NAME, build_sni_ext(&cfg.server_name)),
                (EXT_EXTENDED_MASTER_SECRET, vec![]),
                (EXT_RENEGOTIATION_INFO, vec![0x00]),
                (
                    EXT_SUPPORTED_GROUPS,
                    build_u16_list_ext(&[
                        g_group,
                        GROUP_X25519_MLKEM768,
                        GROUP_X25519,
                        GROUP_SECP256R1,
                        GROUP_SECP384R1,
                    ]),
                ),
                (EXT_EC_POINT_FORMATS, vec![0x01, 0x00]),
                (EXT_SESSION_TICKET, vec![]),
                (EXT_ALPN, build_alpn_ext(&[b"h2", b"http/1.1"])),
                (EXT_STATUS_REQUEST, vec![0x01, 0x00, 0x00, 0x00, 0x00]),
                (
                    EXT_SIGNATURE_ALGORITHMS,
                    build_u16_list_ext(&[
                        0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601, 0x0807,
                    ]),
                ),
                (EXT_SCT, vec![]),
                (
                    EXT_KEY_SHARE,
                    build_key_share_ext(&[
                        (g_group, vec![0x00]),
                        (GROUP_X25519, eph_pub.as_bytes().to_vec()),
                    ]),
                ),
                (EXT_PSK_KEY_EXCHANGE_MODES, vec![0x01, 0x01]),
                (
                    EXT_SUPPORTED_VERSIONS,
                    build_supported_versions_ext(&[g_ver, 0x0304, 0x0303]),
                ),
                (EXT_COMPRESS_CERTIFICATE, vec![0x02, 0x00, 0x02]), // brotli
                (EXT_APPLICATION_SETTINGS, build_alpn_ext(&[b"h2"])),
            ];
            middle.shuffle(&mut rng);

            let mut exts = Vec::with_capacity(middle.len() + 2);
            exts.push((g_ext1, vec![]));
            exts.extend(middle);
            exts.push((g_ext2, vec![0x00]));
            (ciphers, exts, Some(512usize))
        }
        FingerprintProfile::Firefox => {
            let ciphers = vec![
                0x1301, 0x1303, 0x1302, 0xc02b, 0xc02f, 0xcca9, 0xcca8, 0xc02c, 0xc030, 0xc00a,
                0xc009, 0xc013, 0xc014, 0x009c, 0x009d, 0x002f, 0x0035,
            ];
            let p256_pub = generate_valid_p256_pubkey();
            let exts = vec![
                (EXT_SERVER_NAME, build_sni_ext(&cfg.server_name)),
                (EXT_EXTENDED_MASTER_SECRET, vec![]),
                (EXT_RENEGOTIATION_INFO, vec![0x00]),
                (
                    EXT_SUPPORTED_GROUPS,
                    build_u16_list_ext(&[
                        GROUP_X25519,
                        GROUP_SECP256R1,
                        GROUP_SECP384R1,
                        GROUP_SECP521R1,
                        GROUP_FFDHE2048,
                        GROUP_FFDHE3072,
                    ]),
                ),
                (EXT_EC_POINT_FORMATS, vec![0x01, 0x00]),
                (EXT_ALPN, build_alpn_ext(&[b"h2", b"http/1.1"])),
                (EXT_STATUS_REQUEST, vec![0x01, 0x00, 0x00, 0x00, 0x00]),
                (
                    EXT_DELEGATED_CREDENTIALS,
                    build_u16_list_ext(&[0x0403, 0x0503, 0x0603, 0x0203]),
                ),
                (
                    EXT_KEY_SHARE,
                    build_key_share_ext(&[
                        (GROUP_X25519, eph_pub.as_bytes().to_vec()),
                        (GROUP_SECP256R1, p256_pub),
                    ]),
                ),
                (
                    EXT_SUPPORTED_VERSIONS,
                    build_supported_versions_ext(&[0x0304, 0x0303]),
                ),
                (
                    EXT_SIGNATURE_ALGORITHMS,
                    build_u16_list_ext(&[
                        0x0403, 0x0503, 0x0603, 0x0804, 0x0805, 0x0806, 0x0401, 0x0501, 0x0601,
                        0x0203, 0x0201, 0x0807,
                    ]),
                ),
                (EXT_PSK_KEY_EXCHANGE_MODES, vec![0x01, 0x01]),
                (EXT_RECORD_SIZE_LIMIT, vec![0x40, 0x01]),
            ];
            (ciphers, exts, Some(512usize))
        }
        FingerprintProfile::Safari => {
            let g_cipher = pick_grease(&mut rng, &[]);
            let g_ext1 = pick_grease(&mut rng, &[g_cipher]);
            let g_ext2 = pick_grease(&mut rng, &[g_cipher, g_ext1]);
            let g_group = pick_grease(&mut rng, &[g_cipher, g_ext1, g_ext2]);
            let g_ver = pick_grease(&mut rng, &[g_cipher, g_ext1, g_ext2, g_group]);

            let ciphers = vec![
                g_cipher, 0x1301, 0x1302, 0x1303, 0xc02c, 0xc02b, 0xcca9, 0xc030, 0xc02f, 0xcca8,
                0xc00a, 0xc009, 0xc014, 0xc013, 0x009d, 0x009c, 0x0035, 0x002f,
            ];
            let exts = vec![
                (g_ext1, vec![]),
                (EXT_SERVER_NAME, build_sni_ext(&cfg.server_name)),
                (EXT_EXTENDED_MASTER_SECRET, vec![]),
                (EXT_RENEGOTIATION_INFO, vec![0x00]),
                (
                    EXT_SUPPORTED_GROUPS,
                    build_u16_list_ext(&[
                        g_group,
                        GROUP_X25519,
                        GROUP_SECP256R1,
                        GROUP_SECP384R1,
                        GROUP_SECP521R1,
                    ]),
                ),
                (EXT_EC_POINT_FORMATS, vec![0x01, 0x00]),
                (EXT_ALPN, build_alpn_ext(&[b"h2", b"http/1.1"])),
                (EXT_STATUS_REQUEST, vec![0x01, 0x00, 0x00, 0x00, 0x00]),
                (
                    EXT_SIGNATURE_ALGORITHMS,
                    build_u16_list_ext(&[
                        0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601, 0x0201,
                        0x0807,
                    ]),
                ),
                (EXT_SCT, vec![]),
                (
                    EXT_KEY_SHARE,
                    build_key_share_ext(&[
                        (g_group, vec![0x00]),
                        (GROUP_X25519, eph_pub.as_bytes().to_vec()),
                    ]),
                ),
                (EXT_PSK_KEY_EXCHANGE_MODES, vec![0x01, 0x01]),
                (
                    EXT_SUPPORTED_VERSIONS,
                    build_supported_versions_ext(&[g_ver, 0x0304, 0x0303]),
                ),
                (EXT_COMPRESS_CERTIFICATE, vec![0x02, 0x00, 0x01]), // zlib
                (g_ext2, vec![0x00]),
            ];
            (ciphers, exts, Some(512usize))
        }
    };

    // Pass 1: Assemble ClientHello body with 32-byte zeroed SessionId.
    let mut exts_buf = Vec::with_capacity(512);
    for (et, eb) in &exts {
        push_ext(&mut exts_buf, *et, eb);
    }

    let base_body_len = 2 + 32 + 1 + 32 + 2 + ciphers.len() * 2 + 2 + 2 + exts_buf.len();
    let base_hs_len = 4 + base_body_len;
    if let Some(target) = pad_target
        && base_hs_len > 255
        && base_hs_len < target
    {
        let pad_len = (target - base_hs_len).saturating_sub(4);
        exts.push((EXT_PADDING, vec![0u8; pad_len]));
        push_ext(&mut exts_buf, EXT_PADDING, &vec![0u8; pad_len]);
    }

    let body_len = 2 + 32 + 1 + 32 + 2 + ciphers.len() * 2 + 2 + 2 + exts_buf.len();
    let mut hs = Vec::with_capacity(4 + body_len);
    hs.push(0x01); // HandshakeType::ClientHello
    hs.push(((body_len >> 16) & 0xff) as u8);
    hs.push(((body_len >> 8) & 0xff) as u8);
    hs.push((body_len & 0xff) as u8);

    // legacy_version = TLS 1.2 (0x0303)
    hs.extend_from_slice(&0x0303u16.to_be_bytes());
    // random (32 bytes)
    hs.extend_from_slice(&client_random);
    // legacy_session_id (len=32, zeroed for AAD calculation)
    hs.push(32);
    let session_id_offset = hs.len();
    hs.extend_from_slice(&[0u8; 32]);
    // cipher_suites
    hs.extend_from_slice(&((ciphers.len() * 2) as u16).to_be_bytes());
    for c in &ciphers {
        hs.extend_from_slice(&c.to_be_bytes());
    }
    // legacy_compression_methods = [0]
    hs.push(1);
    hs.push(0);
    // extensions
    hs.extend_from_slice(&(exts_buf.len() as u16).to_be_bytes());
    hs.extend_from_slice(&exts_buf);

    // Pass 2: Seal REALITY auth payload into SessionId using zeroed-SessionId handshake bytes as AAD.
    let now_ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as u32;
    let mut sid_8 = [0u8; 8];
    sid_8[..cfg.short_id.len()].copy_from_slice(&cfg.short_id);
    let payload = RealityAuthPayload {
        version: REALITY_PROTO_VERSION,
        timestamp: now_ts,
        short_id: sid_8,
    };
    let sealed_sid = seal_reality_session_id(&auth_key, &client_random, &hs, &payload)?;
    hs[session_id_offset..session_id_offset + 32].copy_from_slice(&sealed_sid);

    let mut record = Vec::with_capacity(5 + hs.len());
    record.push(0x16); // ContentType::Handshake
    record.extend_from_slice(&0x0301u16.to_be_bytes()); // legacy_record_version TLS 1.0 (browser standard)
    record.extend_from_slice(&(hs.len() as u16).to_be_bytes());
    record.extend_from_slice(&hs);

    Ok(BuiltClientHello {
        record_bytes: record,
        handshake_bytes: hs,
        client_random,
        session_id: sealed_sid,
        ephemeral_x25519_priv: eph_priv,
        auth_key,
        concrete_profile: profile,
    })
}

#[derive(Debug, Clone)]
pub struct ParsedClientHello {
    pub legacy_version: u16,
    pub client_random: [u8; 32],
    pub session_id: Vec<u8>,
    /// Exact ClientHello handshake message with `session_id` zeroed for REALITY AAD verification.
    pub aad_handshake_bytes: Vec<u8>,
    pub cipher_suites: Vec<u16>,
    pub sni: Option<String>,
    pub x25519_key_share: Option<[u8; 32]>,
    pub supports_tls13: bool,
    pub alpn: Vec<String>,
    pub extension_ids: Vec<u16>,
    pub supported_groups: Vec<u16>,
    pub ec_point_formats: Vec<u8>,
}

impl ParsedClientHello {
    pub fn select_tls13_cipher(&self) -> Option<Tls13CipherSuite> {
        for &cs in &self.cipher_suites {
            if let Some(suite) = Tls13CipherSuite::from_wire(cs) {
                return Some(suite);
            }
        }
        None
    }

    /// Computes standard JA3 fingerprint string (GREASE-stripped) for validation tests.
    pub fn ja3_string(&self) -> String {
        let ciphers: Vec<String> = self
            .cipher_suites
            .iter()
            .copied()
            .filter(|&c| !is_grease(c))
            .map(|c| c.to_string())
            .collect();
        let exts: Vec<String> = self
            .extension_ids
            .iter()
            .copied()
            .filter(|&e| !is_grease(e))
            .map(|e| e.to_string())
            .collect();
        let groups: Vec<String> = self
            .supported_groups
            .iter()
            .copied()
            .filter(|&g| !is_grease(g))
            .map(|g| g.to_string())
            .collect();
        let formats: Vec<String> = self
            .ec_point_formats
            .iter()
            .map(|f| f.to_string())
            .collect();
        format!(
            "{},{},{},{},{}",
            self.legacy_version,
            ciphers.join("-"),
            exts.join("-"),
            groups.join("-"),
            formats.join("-")
        )
    }
}

/// Parses a raw TLS `ClientHello` handshake message (`0x01 len(3) ...`).
pub fn parse_client_hello(hs: &[u8]) -> Result<ParsedClientHello> {
    if hs.len() < 4 || hs[0] != 0x01 {
        return Err(RealityError::Protocol(
            "not a ClientHello handshake message".into(),
        ));
    }
    let body_len = ((hs[1] as usize) << 16) | ((hs[2] as usize) << 8) | (hs[3] as usize);
    if hs.len() < 4 + body_len {
        return Err(RealityError::Protocol("truncated ClientHello".into()));
    }
    let body = &hs[4..4 + body_len];
    let mut pos = 0usize;
    let need = |p: usize, n: usize| -> Result<()> {
        if p + n > body.len() {
            Err(RealityError::Protocol(
                "ClientHello field out of bounds".into(),
            ))
        } else {
            Ok(())
        }
    };

    need(pos, 2 + 32 + 1)?;
    let legacy_version = u16::from_be_bytes([body[pos], body[pos + 1]]);
    pos += 2;
    let mut client_random = [0u8; 32];
    client_random.copy_from_slice(&body[pos..pos + 32]);
    pos += 32;

    let sid_len = body[pos] as usize;
    pos += 1;
    need(pos, sid_len)?;
    let sid_start_in_hs = 4 + pos;
    let session_id = body[pos..pos + sid_len].to_vec();
    pos += sid_len;

    let mut aad_handshake_bytes = hs[..4 + body_len].to_vec();
    for b in &mut aad_handshake_bytes[sid_start_in_hs..sid_start_in_hs + sid_len] {
        *b = 0;
    }

    need(pos, 2)?;
    let cs_len = u16::from_be_bytes([body[pos], body[pos + 1]]) as usize;
    pos += 2;
    if cs_len % 2 != 0 {
        return Err(RealityError::Protocol("odd cipher_suites length".into()));
    }
    need(pos, cs_len)?;
    let mut cipher_suites = Vec::with_capacity(cs_len / 2);
    for chunk in body[pos..pos + cs_len].chunks_exact(2) {
        cipher_suites.push(u16::from_be_bytes([chunk[0], chunk[1]]));
    }
    pos += cs_len;

    need(pos, 1)?;
    let comp_len = body[pos] as usize;
    pos += 1;
    need(pos, comp_len)?;
    pos += comp_len;

    let mut sni = None;
    let mut x25519_key_share = None;
    let mut supports_tls13 = false;
    let mut alpn = Vec::new();
    let mut extension_ids = Vec::new();
    let mut supported_groups = Vec::new();
    let mut ec_point_formats = Vec::new();

    if pos < body.len() {
        need(pos, 2)?;
        let exts_len = u16::from_be_bytes([body[pos], body[pos + 1]]) as usize;
        pos += 2;
        need(pos, exts_len)?;
        let exts_end = pos + exts_len;
        while pos + 4 <= exts_end {
            let et = u16::from_be_bytes([body[pos], body[pos + 1]]);
            let el = u16::from_be_bytes([body[pos + 2], body[pos + 3]]) as usize;
            pos += 4;
            if pos + el > exts_end {
                return Err(RealityError::Protocol("extension truncated".into()));
            }
            let eb = &body[pos..pos + el];
            pos += el;
            extension_ids.push(et);

            match et {
                EXT_SERVER_NAME => {
                    if eb.len() >= 5 {
                        let list_len = u16::from_be_bytes([eb[0], eb[1]]) as usize;
                        let mut p = 2;
                        let end = (2 + list_len).min(eb.len());
                        while p + 3 <= end {
                            let name_type = eb[p];
                            let nlen = u16::from_be_bytes([eb[p + 1], eb[p + 2]]) as usize;
                            p += 3;
                            if p + nlen <= end && name_type == 0 {
                                if let Ok(s) = std::str::from_utf8(&eb[p..p + nlen]) {
                                    sni = Some(s.to_owned());
                                }
                                break;
                            }
                            p += nlen;
                        }
                    }
                }
                EXT_KEY_SHARE => {
                    if eb.len() >= 2 {
                        let list_len = u16::from_be_bytes([eb[0], eb[1]]) as usize;
                        let mut p = 2;
                        let end = (2 + list_len).min(eb.len());
                        while p + 4 <= end {
                            let group = u16::from_be_bytes([eb[p], eb[p + 1]]);
                            let klen = u16::from_be_bytes([eb[p + 2], eb[p + 3]]) as usize;
                            p += 4;
                            if p + klen <= end {
                                if group == GROUP_X25519 && klen == 32 {
                                    let mut key = [0u8; 32];
                                    key.copy_from_slice(&eb[p..p + 32]);
                                    x25519_key_share = Some(key);
                                }
                                p += klen;
                            } else {
                                break;
                            }
                        }
                    }
                }
                EXT_SUPPORTED_VERSIONS => {
                    if !eb.is_empty() {
                        let vlen = eb[0] as usize;
                        for chunk in eb[1..(1 + vlen).min(eb.len())].chunks_exact(2) {
                            if u16::from_be_bytes([chunk[0], chunk[1]]) == 0x0304 {
                                supports_tls13 = true;
                            }
                        }
                    }
                }
                EXT_ALPN => {
                    if eb.len() >= 2 {
                        let list_len = u16::from_be_bytes([eb[0], eb[1]]) as usize;
                        let mut p = 2;
                        let end = (2 + list_len).min(eb.len());
                        while p < end {
                            let plen = eb[p] as usize;
                            p += 1;
                            if p + plen <= end {
                                if let Ok(s) = std::str::from_utf8(&eb[p..p + plen]) {
                                    alpn.push(s.to_owned());
                                }
                                p += plen;
                            } else {
                                break;
                            }
                        }
                    }
                }
                EXT_SUPPORTED_GROUPS => {
                    if eb.len() >= 2 {
                        let glen = u16::from_be_bytes([eb[0], eb[1]]) as usize;
                        for chunk in eb[2..(2 + glen).min(eb.len())].chunks_exact(2) {
                            supported_groups.push(u16::from_be_bytes([chunk[0], chunk[1]]));
                        }
                    }
                }
                EXT_EC_POINT_FORMATS => {
                    if !eb.is_empty() {
                        let flen = eb[0] as usize;
                        ec_point_formats.extend_from_slice(&eb[1..(1 + flen).min(eb.len())]);
                    }
                }
                _ => {}
            }
        }
    }

    Ok(ParsedClientHello {
        legacy_version,
        client_random,
        session_id,
        aad_handshake_bytes,
        cipher_suites,
        sni,
        x25519_key_share,
        supports_tls13,
        alpn,
        extension_ids,
        supported_groups,
        ec_point_formats,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::RealityKeypair;
    use crate::crypto::open_reality_session_id;

    #[test]
    fn utls_profiles_produce_distinct_valid_client_hellos() {
        let kp = RealityKeypair::generate();
        let mut ja3s = Vec::new();
        for fp in [
            FingerprintProfile::Chrome,
            FingerprintProfile::Firefox,
            FingerprintProfile::Safari,
        ] {
            let cfg = RealityClientConfig {
                server_name: "www.microsoft.com".into(),
                public_key: kp.public_key,
                short_id: kp.short_id.to_vec(),
                fingerprint: fp,
                padding: true,
                ktls: false,
            };
            let built = build_reality_client_hello(&cfg).unwrap();
            assert_eq!(built.record_bytes[0], 0x16);
            assert_eq!(&built.record_bytes[1..3], &[0x03, 0x01]);
            let parsed = parse_client_hello(&built.handshake_bytes).unwrap();
            assert_eq!(parsed.sni.as_deref(), Some("www.microsoft.com"));
            assert!(parsed.supports_tls13);
            assert!(parsed.x25519_key_share.is_some());
            assert_eq!(parsed.session_id.len(), 32);

            let server_auth = derive_reality_auth_key(
                &kp.private_key,
                &parsed.x25519_key_share.unwrap(),
                &parsed.client_random,
            )
            .unwrap();
            let sid: [u8; 32] = parsed.session_id.clone().try_into().unwrap();
            let opened = open_reality_session_id(
                &server_auth,
                &parsed.client_random,
                &parsed.aad_handshake_bytes,
                &sid,
            )
            .unwrap();
            assert_eq!(opened.short_id, kp.short_id);
            ja3s.push(parsed.ja3_string());
        }
        // Chrome, Firefox, and Safari must emit distinct JA3 signatures
        assert_ne!(ja3s[0], ja3s[1]);
        assert_ne!(ja3s[1], ja3s[2]);
        assert_ne!(ja3s[0], ja3s[2]);
    }
}
