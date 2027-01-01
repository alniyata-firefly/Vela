//! VMess client outbound implementation (AEAD `alter_id == 0` and Legacy MD5 `alter_id > 0`).
//!
//! Pure-Rust implementation reusing existing workspace crypto crates (`aes_gcm::aes::Aes128`,
//! `ring::aead`, `md-5`, `sha2`) with zero additional external dependencies.

use std::io;
use std::net::IpAddr;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::{SystemTime, UNIX_EPOCH};

use aes_gcm::aes::Aes128;
use aes_gcm::aes::cipher::{BlockEncrypt, KeyInit, generic_array::GenericArray};
use anyhow::{Context as _, bail};
use bytes::{Buf, BufMut, BytesMut};
use md5::Md5;
use rand::RngCore;
use ring::aead::{self as ring_aead, Aad as RingAad, LessSafeKey, Nonce as RingNonce, UnboundKey};
use sha2::Sha256;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use uuid::Uuid;

use crate::outbound::TargetAddr;
use crate::transport::BoxedTransport;

const VMESS_VERSION: u8 = 1;
const VMESS_CMD_TCP: u8 = 0x01;

const OPT_CHUNK_STREAM: u8 = 0x01;
const OPT_CHUNK_MASKING: u8 = 0x04;

const SEC_AES_128_CFB: u8 = 0x01;
const SEC_AES_128_GCM: u8 = 0x03;
const SEC_CHACHA20_POLY1305: u8 = 0x04;
const SEC_NONE: u8 = 0x05;
const SEC_ZERO: u8 = 0x06;

const VMESS_CMD_KEY_MAGIC: &[u8] = b"c48619fe-8f02-49e0-b9e9-edf763e17e21";
const VMESS_ALTER_ID_MAGIC: &[u8] = b"16167dc8-16b6-4e6d-b8bb-65dd68113a81";

const KDF_SALT_VMESS_AEAD_KDF: &[u8] = b"VMess AEAD KDF";
const KDF_SALT_AUTH_ID_ENCRYPTION_KEY: &[u8] = b"AES Auth ID Encryption";
const KDF_SALT_HEADER_PAYLOAD_LENGTH_KEY: &[u8] = b"VMess Header AEAD Key_Length";
const KDF_SALT_HEADER_PAYLOAD_LENGTH_NONCE: &[u8] = b"VMess Header AEAD Nonce_Length";
const KDF_SALT_HEADER_PAYLOAD_KEY: &[u8] = b"VMess Header AEAD Key";
const KDF_SALT_HEADER_PAYLOAD_NONCE: &[u8] = b"VMess Header AEAD Nonce";
const KDF_SALT_AEAD_RESP_HEADER_LEN_KEY: &[u8] = b"AEAD Resp Header Len Key";
const KDF_SALT_AEAD_RESP_HEADER_LEN_IV: &[u8] = b"AEAD Resp Header Len IV";
const KDF_SALT_AEAD_RESP_HEADER_PAYLOAD_KEY: &[u8] = b"AEAD Resp Header Key";
const KDF_SALT_AEAD_RESP_HEADER_PAYLOAD_IV: &[u8] = b"AEAD Resp Header IV";

/// Maximum plaintext payload per VMess data chunk (well within 16 KiB wire ceiling).
const VMESS_MAX_CHUNK_PLAIN: usize = 16_000;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum VmessSecurity {
    Aes128Gcm,
    ChaCha20Poly1305,
    Aes128Cfb,
    None,
    Zero,
}

impl VmessSecurity {
    pub(crate) fn parse(raw: &str) -> anyhow::Result<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "" | "auto" | "aes-128-gcm" => Ok(Self::Aes128Gcm),
            "chacha20-poly1305" => Ok(Self::ChaCha20Poly1305),
            "aes-128-cfb" => Ok(Self::Aes128Cfb),
            "none" => Ok(Self::None),
            "zero" => Ok(Self::Zero),
            other => bail!("unsupported VMess security cipher: {other}"),
        }
    }

    fn wire_code(self) -> u8 {
        match self {
            Self::Aes128Cfb => SEC_AES_128_CFB,
            Self::Aes128Gcm => SEC_AES_128_GCM,
            Self::ChaCha20Poly1305 => SEC_CHACHA20_POLY1305,
            Self::None => SEC_NONE,
            Self::Zero => SEC_ZERO,
        }
    }

    fn request_option(self) -> u8 {
        match self {
            Self::Zero => 0x00,
            _ => OPT_CHUNK_STREAM | OPT_CHUNK_MASKING,
        }
    }

    fn eof_wire_len(self) -> usize {
        match self {
            Self::Aes128Gcm | Self::ChaCha20Poly1305 => 16,
            Self::Aes128Cfb | Self::None | Self::Zero => 0,
        }
    }

    fn min_data_wire_len(self) -> usize {
        match self {
            Self::Aes128Gcm | Self::ChaCha20Poly1305 => 17,
            Self::Aes128Cfb => 5,
            Self::None => 1,
            Self::Zero => 0,
        }
    }
}

// ============================================================================
// Pure-Rust Crypto Primitives (MD5, HMAC-MD5, HMAC-SHA256, VMess AEAD KDF,
// AES-128-ECB, AES-128-CFB-128, CRC32-IEEE, FNV1a-32, SHAKE128)
// ============================================================================

fn md5_digest(parts: &[&[u8]]) -> [u8; 16] {
    use md5::Digest as _;
    let mut h = Md5::new();
    for p in parts {
        h.update(p);
    }
    h.finalize().into()
}

fn sha256_digest(parts: &[&[u8]]) -> [u8; 32] {
    use sha2::Digest as _;
    let mut h = Sha256::new();
    for p in parts {
        h.update(p);
    }
    h.finalize().into()
}

fn hmac_md5(key: &[u8], msg: &[u8]) -> [u8; 16] {
    let mut k_block = [0u8; 64];
    if key.len() > 64 {
        k_block[..16].copy_from_slice(&md5_digest(&[key]));
    } else {
        k_block[..key.len()].copy_from_slice(key);
    }
    let mut ipad = [0x36u8; 64];
    let mut opad = [0x5cu8; 64];
    for i in 0..64 {
        ipad[i] ^= k_block[i];
        opad[i] ^= k_block[i];
    }
    let inner = md5_digest(&[&ipad, msg]);
    md5_digest(&[&opad, &inner])
}

fn hmac_sha256(key: &[u8], msg: &[u8]) -> [u8; 32] {
    let mut k_block = [0u8; 64];
    if key.len() > 64 {
        k_block[..32].copy_from_slice(&sha256_digest(&[key]));
    } else {
        k_block[..key.len()].copy_from_slice(key);
    }
    let mut ipad = [0x36u8; 64];
    let mut opad = [0x5cu8; 64];
    for i in 0..64 {
        ipad[i] ^= k_block[i];
        opad[i] ^= k_block[i];
    }
    let inner = sha256_digest(&[&ipad, msg]);
    sha256_digest(&[&opad, &inner])
}

/// Nested HMAC-SHA256 KDF matching V2Ray `proxy/vmess/aead/kdf.go`.
fn vmess_kdf(key: &[u8], path: &[&[u8]]) -> [u8; 32] {
    fn eval(path: &[&[u8]], msg: &[u8]) -> [u8; 32] {
        if let Some((last, rest)) = path.split_last() {
            let mut k_block = [0u8; 64];
            if last.len() > 64 {
                k_block[..32].copy_from_slice(&eval(rest, last));
            } else {
                k_block[..last.len()].copy_from_slice(last);
            }
            let mut ipad = [0x36u8; 64];
            let mut opad = [0x5cu8; 64];
            for i in 0..64 {
                ipad[i] ^= k_block[i];
                opad[i] ^= k_block[i];
            }
            let mut inner_in = Vec::with_capacity(64 + msg.len());
            inner_in.extend_from_slice(&ipad);
            inner_in.extend_from_slice(msg);
            let inner = eval(rest, &inner_in);

            let mut outer_in = [0u8; 96];
            outer_in[..64].copy_from_slice(&opad);
            outer_in[64..].copy_from_slice(&inner);
            eval(rest, &outer_in)
        } else {
            hmac_sha256(KDF_SALT_VMESS_AEAD_KDF, msg)
        }
    }
    eval(path, key)
}

fn vmess_kdf_16(key: &[u8], path: &[&[u8]]) -> [u8; 16] {
    let full = vmess_kdf(key, path);
    let mut out = [0u8; 16];
    out.copy_from_slice(&full[..16]);
    out
}

fn vmess_kdf_12(key: &[u8], path: &[&[u8]]) -> [u8; 12] {
    let full = vmess_kdf(key, path);
    let mut out = [0u8; 12];
    out.copy_from_slice(&full[..12]);
    out
}

fn crc32_ieee(data: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &b in data {
        crc ^= b as u32;
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xEDB8_8320u32 & mask);
        }
    }
    !crc
}

fn fnv1a_32(data: &[u8]) -> u32 {
    let mut h = 0x811c_9dc5u32;
    for &b in data {
        h ^= b as u32;
        h = h.wrapping_mul(0x0100_0193);
    }
    h
}

fn aes128_ecb_encrypt(key: &[u8; 16], block_in: &[u8; 16]) -> [u8; 16] {
    let cipher = Aes128::new(GenericArray::from_slice(key));
    let mut block = GenericArray::clone_from_slice(block_in);
    cipher.encrypt_block(&mut block);
    let mut out = [0u8; 16];
    out.copy_from_slice(&block);
    out
}

fn aes128_gcm_seal(key: &[u8; 16], nonce: &[u8; 12], aad: &[u8], pt: &[u8]) -> io::Result<Vec<u8>> {
    let unbound = UnboundKey::new(&ring_aead::AES_128_GCM, key)
        .map_err(|_| io::Error::other("invalid AES-128-GCM key"))?;
    let less_safe = LessSafeKey::new(unbound);
    let mut buf = pt.to_vec();
    less_safe
        .seal_in_place_append_tag(
            RingNonce::assume_unique_for_key(*nonce),
            RingAad::from(aad),
            &mut buf,
        )
        .map_err(|_| io::Error::other("AES-128-GCM seal failed"))?;
    Ok(buf)
}

fn aes128_gcm_open(key: &[u8; 16], nonce: &[u8; 12], aad: &[u8], ct: &[u8]) -> io::Result<Vec<u8>> {
    let unbound = UnboundKey::new(&ring_aead::AES_128_GCM, key)
        .map_err(|_| io::Error::other("invalid AES-128-GCM key"))?;
    let less_safe = LessSafeKey::new(unbound);
    let mut buf = ct.to_vec();
    let plain_len = less_safe
        .open_in_place(
            RingNonce::assume_unique_for_key(*nonce),
            RingAad::from(aad),
            &mut buf,
        )
        .map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "VMess AEAD authentication failed",
            )
        })?
        .len();
    buf.truncate(plain_len);
    Ok(buf)
}

/// Streaming AES-128-CFB-128 cipher matching Go `crypto/cipher.NewCFBEncrypter`/`NewCFBDecrypter`.
struct Aes128Cfb {
    cipher: Aes128,
    next: [u8; 16],
    out: [u8; 16],
    out_used: usize,
}

impl Aes128Cfb {
    fn new(key: &[u8; 16], iv: &[u8; 16]) -> Self {
        Self {
            cipher: Aes128::new(GenericArray::from_slice(key)),
            next: *iv,
            out: [0u8; 16],
            out_used: 16,
        }
    }

    fn refill(&mut self) {
        let mut blk = GenericArray::clone_from_slice(&self.next);
        self.cipher.encrypt_block(&mut blk);
        self.out.copy_from_slice(&blk);
        self.out_used = 0;
    }

    fn encrypt_in_place(&mut self, data: &mut [u8]) {
        for b in data.iter_mut() {
            if self.out_used == 16 {
                self.refill();
            }
            let c = *b ^ self.out[self.out_used];
            self.next[self.out_used] = c;
            *b = c;
            self.out_used += 1;
        }
    }

    fn decrypt_in_place(&mut self, data: &mut [u8]) {
        for b in data.iter_mut() {
            if self.out_used == 16 {
                self.refill();
            }
            let c = *b;
            self.next[self.out_used] = c;
            *b = c ^ self.out[self.out_used];
            self.out_used += 1;
        }
    }
}

/// NIST FIPS 202 SHAKE128 XOF for VMess chunk-length masking (`OPT_CHUNK_MASKING`).
struct Shake128Xof {
    state: [u64; 25],
    block: [u8; 168],
    pos: usize,
}

impl Shake128Xof {
    fn new(seed: &[u8]) -> Self {
        let mut state = [0u64; 25];
        let mut offset = 0usize;
        while seed.len().saturating_sub(offset) >= 168 {
            xor_rate_into_state(&mut state, &seed[offset..offset + 168]);
            keccak_f1600(&mut state);
            offset += 168;
        }
        let mut last = [0u8; 168];
        let rem = seed.len() - offset;
        last[..rem].copy_from_slice(&seed[offset..]);
        last[rem] ^= 0x1F;
        last[167] ^= 0x80;
        xor_rate_into_state(&mut state, &last);
        keccak_f1600(&mut state);

        let mut xof = Self {
            state,
            block: [0u8; 168],
            pos: 0,
        };
        xof.extract_block();
        xof
    }

    fn extract_block(&mut self) {
        for i in 0..21 {
            self.block[i * 8..(i + 1) * 8].copy_from_slice(&self.state[i].to_le_bytes());
        }
        self.pos = 0;
    }

    fn squeeze(&mut self, out: &mut [u8]) {
        let mut written = 0usize;
        while written < out.len() {
            if self.pos == 168 {
                keccak_f1600(&mut self.state);
                self.extract_block();
            }
            let take = (168 - self.pos).min(out.len() - written);
            out[written..written + take].copy_from_slice(&self.block[self.pos..self.pos + take]);
            self.pos += take;
            written += take;
        }
    }

    fn next_u16(&mut self) -> u16 {
        let mut b = [0u8; 2];
        self.squeeze(&mut b);
        u16::from_be_bytes(b)
    }
}

fn xor_rate_into_state(state: &mut [u64; 25], block: &[u8]) {
    for i in 0..21 {
        let lane = u64::from_le_bytes(block[i * 8..(i + 1) * 8].try_into().unwrap());
        state[i] ^= lane;
    }
}

fn keccak_f1600(a: &mut [u64; 25]) {
    const RC: [u64; 24] = [
        0x0000_0000_0000_0001,
        0x0000_0000_0000_8082,
        0x8000_0000_0000_808a,
        0x8000_0000_8000_8000,
        0x0000_0000_0000_808b,
        0x0000_0000_8000_0001,
        0x8000_0000_8000_8081,
        0x8000_0000_0000_8009,
        0x0000_0000_0000_008a,
        0x0000_0000_0000_0088,
        0x0000_0000_8000_8009,
        0x0000_0000_8000_000a,
        0x0000_0000_8000_808b,
        0x8000_0000_0000_008b,
        0x8000_0000_0000_8089,
        0x8000_0000_0000_8003,
        0x8000_0000_0000_8002,
        0x8000_0000_0000_0080,
        0x0000_0000_0000_800a,
        0x8000_0000_8000_000a,
        0x8000_0000_8000_8081,
        0x8000_0000_0000_8080,
        0x0000_0000_8000_0001,
        0x8000_0000_8000_8008,
    ];
    const RHO: [u32; 24] = [
        1, 3, 6, 10, 15, 21, 28, 36, 45, 55, 2, 14, 27, 41, 56, 8, 25, 43, 62, 18, 39, 61, 20, 44,
    ];
    const PI: [usize; 24] = [
        10, 7, 11, 17, 18, 3, 5, 16, 8, 21, 24, 4, 15, 23, 19, 13, 12, 2, 20, 14, 22, 9, 6, 1,
    ];

    for &rc in &RC {
        let mut c = [0u64; 5];
        for x in 0..5 {
            c[x] = a[x] ^ a[x + 5] ^ a[x + 10] ^ a[x + 15] ^ a[x + 20];
        }
        for x in 0..5 {
            let d = c[(x + 4) % 5] ^ c[(x + 1) % 5].rotate_left(1);
            for y in (0..25).step_by(5) {
                a[x + y] ^= d;
            }
        }
        let mut cur = a[1];
        for i in 0..24 {
            let idx = PI[i];
            let tmp = a[idx];
            a[idx] = cur.rotate_left(RHO[i]);
            cur = tmp;
        }
        for y in (0..25).step_by(5) {
            let t = [a[y], a[y + 1], a[y + 2], a[y + 3], a[y + 4]];
            for x in 0..5 {
                a[y + x] = t[x] ^ ((!t[(x + 1) % 5]) & t[(x + 2) % 5]);
            }
        }
        a[0] ^= rc;
    }
}

// ============================================================================
// VMess Header & Key Derivation Helpers
// ============================================================================

fn derive_cmd_key(primary_uuid: &[u8; 16]) -> [u8; 16] {
    md5_digest(&[primary_uuid, VMESS_CMD_KEY_MAGIC])
}

fn derive_alter_id(primary_uuid: &[u8; 16], alter_id: u16) -> [u8; 16] {
    let mut cur = *primary_uuid;
    for _ in 0..alter_id {
        cur = md5_digest(&[&cur, VMESS_ALTER_ID_MAGIC]);
    }
    cur
}

fn derive_chacha20_key(key16: &[u8; 16]) -> [u8; 32] {
    let first = md5_digest(&[key16]);
    let second = md5_digest(&[&first]);
    let mut out = [0u8; 32];
    out[..16].copy_from_slice(&first);
    out[16..].copy_from_slice(&second);
    out
}

fn make_body_aead_key(sec: VmessSecurity, key16: &[u8; 16]) -> anyhow::Result<Option<LessSafeKey>> {
    match sec {
        VmessSecurity::Aes128Gcm => {
            let unbound = UnboundKey::new(&ring_aead::AES_128_GCM, key16)
                .map_err(|_| anyhow::anyhow!("invalid VMess AES-128-GCM body key"))?;
            Ok(Some(LessSafeKey::new(unbound)))
        }
        VmessSecurity::ChaCha20Poly1305 => {
            let key32 = derive_chacha20_key(key16);
            let unbound = UnboundKey::new(&ring_aead::CHACHA20_POLY1305, &key32)
                .map_err(|_| anyhow::anyhow!("invalid VMess ChaCha20-Poly1305 body key"))?;
            Ok(Some(LessSafeKey::new(unbound)))
        }
        VmessSecurity::Aes128Cfb | VmessSecurity::None | VmessSecurity::Zero => Ok(None),
    }
}

fn encode_vmess_request_command(
    body_iv: &[u8; 16],
    body_key: &[u8; 16],
    response_auth_v: u8,
    security: VmessSecurity,
    target: &TargetAddr,
    padding_bytes: &[u8],
) -> anyhow::Result<Vec<u8>> {
    let pad_len = padding_bytes.len().min(15) as u8;
    let option = security.request_option();
    let p_and_sec = (pad_len << 4) | (security.wire_code() & 0x0F);

    let mut buf = Vec::with_capacity(64 + pad_len as usize);
    buf.push(VMESS_VERSION);
    buf.extend_from_slice(body_iv);
    buf.extend_from_slice(body_key);
    buf.push(response_auth_v);
    buf.push(option);
    buf.push(p_and_sec);
    buf.push(0x00); // reserved
    buf.push(VMESS_CMD_TCP);

    match target {
        TargetAddr::Ip(IpAddr::V4(ip), port) => {
            buf.extend_from_slice(&port.to_be_bytes());
            buf.push(0x01); // VMess IPv4
            buf.extend_from_slice(&ip.octets());
        }
        TargetAddr::Domain(host, port) => {
            let b = host.as_bytes();
            if b.len() > 255 {
                bail!("VMess target domain exceeds 255 bytes");
            }
            buf.extend_from_slice(&port.to_be_bytes());
            buf.push(0x02); // VMess Domain (differs from SOCKS5 0x03!)
            buf.push(b.len() as u8);
            buf.extend_from_slice(b);
        }
        TargetAddr::Ip(IpAddr::V6(ip), port) => {
            buf.extend_from_slice(&port.to_be_bytes());
            buf.push(0x03); // VMess IPv6 (differs from SOCKS5 0x04!)
            buf.extend_from_slice(&ip.octets());
        }
    }

    buf.extend_from_slice(&padding_bytes[..pad_len as usize]);
    let f = fnv1a_32(&buf);
    buf.extend_from_slice(&f.to_be_bytes());
    Ok(buf)
}

fn seal_vmess_aead_request_header(
    cmd_key: &[u8; 16],
    timestamp: u64,
    auth_rand: [u8; 4],
    conn_nonce: [u8; 8],
    header_plain: &[u8],
) -> io::Result<Vec<u8>> {
    let mut auth_plain = [0u8; 16];
    auth_plain[..8].copy_from_slice(&timestamp.to_be_bytes());
    auth_plain[8..12].copy_from_slice(&auth_rand);
    let crc = crc32_ieee(&auth_plain[..12]);
    auth_plain[12..16].copy_from_slice(&crc.to_be_bytes());

    let auth_aes_key = vmess_kdf_16(cmd_key, &[KDF_SALT_AUTH_ID_ENCRYPTION_KEY]);
    let auth_id = aes128_ecb_encrypt(&auth_aes_key, &auth_plain);

    let len_key = vmess_kdf_16(
        cmd_key,
        &[KDF_SALT_HEADER_PAYLOAD_LENGTH_KEY, &auth_id, &conn_nonce],
    );
    let len_nonce = vmess_kdf_12(
        cmd_key,
        &[KDF_SALT_HEADER_PAYLOAD_LENGTH_NONCE, &auth_id, &conn_nonce],
    );
    let len_be = (header_plain.len() as u16).to_be_bytes();
    let enc_len = aes128_gcm_seal(&len_key, &len_nonce, &auth_id, &len_be)?;

    let hdr_key = vmess_kdf_16(
        cmd_key,
        &[KDF_SALT_HEADER_PAYLOAD_KEY, &auth_id, &conn_nonce],
    );
    let hdr_nonce = vmess_kdf_12(
        cmd_key,
        &[KDF_SALT_HEADER_PAYLOAD_NONCE, &auth_id, &conn_nonce],
    );
    let enc_hdr = aes128_gcm_seal(&hdr_key, &hdr_nonce, &auth_id, header_plain)?;

    let mut wire = Vec::with_capacity(16 + enc_len.len() + 8 + enc_hdr.len());
    wire.extend_from_slice(&auth_id);
    wire.extend_from_slice(&enc_len);
    wire.extend_from_slice(&conn_nonce);
    wire.extend_from_slice(&enc_hdr);
    Ok(wire)
}

fn seal_vmess_legacy_request_header(
    primary_uuid: &[u8; 16],
    alter_id: u16,
    chosen_alter_idx: u16,
    timestamp: u64,
    header_plain: &[u8],
) -> Vec<u8> {
    let cmd_key = derive_cmd_key(primary_uuid);
    let chosen_id = derive_alter_id(primary_uuid, chosen_alter_idx.min(alter_id));
    let ts_be = timestamp.to_be_bytes();
    let auth_id = hmac_md5(&chosen_id, &ts_be);
    let cmd_iv = md5_digest(&[&ts_be, &ts_be, &ts_be, &ts_be]);

    let mut enc_hdr = header_plain.to_vec();
    let mut cfb = Aes128Cfb::new(&cmd_key, &cmd_iv);
    cfb.encrypt_in_place(&mut enc_hdr);

    let mut wire = Vec::with_capacity(16 + enc_hdr.len());
    wire.extend_from_slice(&auth_id);
    wire.extend_from_slice(&enc_hdr);
    wire
}

// ============================================================================
// VMess AsyncRead / AsyncWrite Stream
// ============================================================================

enum VmessRxState {
    AeadReadLen,
    AeadReadPayload(usize),
    LegacyReadHeader(Aes128Cfb),
    LegacySkipCmd { cfb: Aes128Cfb, remaining: usize },
    Body,
}

pub struct VmessStream {
    inner: BoxedTransport,
    security: VmessSecurity,
    use_mask: bool,
    response_auth_v: u8,

    // TX state
    tx_key: Option<LessSafeKey>,
    tx_cfb: Option<Aes128Cfb>,
    tx_iv: [u8; 16],
    tx_count: u16,
    tx_shake: Shake128Xof,
    tx_buf: BytesMut,
    tx_plain_len: usize,
    tx_eof_queued: bool,

    // RX state
    resp_body_key: [u8; 16],
    resp_body_iv: [u8; 16],
    rx_state: VmessRxState,
    rx_key: Option<LessSafeKey>,
    rx_cfb: Option<Aes128Cfb>,
    rx_count: u16,
    rx_shake: Shake128Xof,
    rx_wire: BytesMut,
    rx_chunk_len: Option<usize>,
    rx_plain: BytesMut,
    rx_eof: bool,
}

impl VmessStream {
    pub fn connect(
        inner: BoxedTransport,
        uuid_str: &str,
        alter_id: u16,
        security_str: &str,
        target: &TargetAddr,
    ) -> anyhow::Result<Self> {
        let uuid = Uuid::parse_str(uuid_str.trim()).context("invalid VMess UUID")?;
        let security = VmessSecurity::parse(security_str)?;
        let timestamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        Self::connect_with_timestamp(
            inner,
            *uuid.as_bytes(),
            alter_id,
            security,
            target,
            timestamp,
        )
    }

    pub(crate) fn connect_with_timestamp(
        inner: BoxedTransport,
        primary_uuid: [u8; 16],
        alter_id: u16,
        security: VmessSecurity,
        target: &TargetAddr,
        timestamp: u64,
    ) -> anyhow::Result<Self> {
        let mut rng = rand::thread_rng();
        let mut body_iv = [0u8; 16];
        let mut body_key = [0u8; 16];
        let mut pad_buf = [0u8; 16];
        let mut misc = [0u8; 16];
        rng.fill_bytes(&mut body_iv);
        rng.fill_bytes(&mut body_key);
        rng.fill_bytes(&mut pad_buf);
        rng.fill_bytes(&mut misc);

        let response_auth_v = misc[0];
        let pad_len = (misc[1] & 0x0F) as usize;
        let is_aead = alter_id == 0;

        let header_plain = encode_vmess_request_command(
            &body_iv,
            &body_key,
            response_auth_v,
            security,
            target,
            &pad_buf[..pad_len],
        )?;

        let wire_header = if is_aead {
            let cmd_key = derive_cmd_key(&primary_uuid);
            let mut auth_rand = [0u8; 4];
            let mut conn_nonce = [0u8; 8];
            auth_rand.copy_from_slice(&misc[2..6]);
            conn_nonce.copy_from_slice(&misc[6..14]);
            seal_vmess_aead_request_header(
                &cmd_key,
                timestamp,
                auth_rand,
                conn_nonce,
                &header_plain,
            )?
        } else {
            let chosen_idx = u16::from_be_bytes([misc[2], misc[3]]) % (alter_id.saturating_add(1));
            seal_vmess_legacy_request_header(
                &primary_uuid,
                alter_id,
                chosen_idx,
                timestamp,
                &header_plain,
            )
        };

        let (resp_body_key, resp_body_iv) = if is_aead {
            let k = sha256_digest(&[&body_key]);
            let iv = sha256_digest(&[&body_iv]);
            let mut rk = [0u8; 16];
            let mut riv = [0u8; 16];
            rk.copy_from_slice(&k[..16]);
            riv.copy_from_slice(&iv[..16]);
            (rk, riv)
        } else {
            (md5_digest(&[&body_key]), md5_digest(&[&body_iv]))
        };

        let tx_key = make_body_aead_key(security, &body_key)?;
        let rx_key = make_body_aead_key(security, &resp_body_key)?;
        let tx_cfb = if security == VmessSecurity::Aes128Cfb {
            Some(Aes128Cfb::new(&body_key, &body_iv))
        } else {
            None
        };
        let rx_cfb = if security == VmessSecurity::Aes128Cfb {
            Some(Aes128Cfb::new(&resp_body_key, &resp_body_iv))
        } else {
            None
        };

        let rx_state = if is_aead {
            VmessRxState::AeadReadLen
        } else {
            VmessRxState::LegacyReadHeader(Aes128Cfb::new(&resp_body_key, &resp_body_iv))
        };

        let mut tx_buf = BytesMut::with_capacity(wire_header.len() + 256);
        tx_buf.extend_from_slice(&wire_header);

        Ok(Self {
            inner,
            security,
            use_mask: (security.request_option() & OPT_CHUNK_MASKING) != 0,
            response_auth_v,
            tx_key,
            tx_cfb,
            tx_iv: body_iv,
            tx_count: 0,
            tx_shake: Shake128Xof::new(&body_iv),
            tx_buf,
            tx_plain_len: 0,
            tx_eof_queued: false,
            resp_body_key,
            resp_body_iv,
            rx_state,
            rx_key,
            rx_cfb,
            rx_count: 0,
            rx_shake: Shake128Xof::new(&resp_body_iv),
            rx_wire: BytesMut::with_capacity(16 * 1024),
            rx_chunk_len: None,
            rx_plain: BytesMut::new(),
            rx_eof: false,
        })
    }

    fn flush_tx_buf(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while !self.tx_buf.is_empty() {
            match Pin::new(&mut self.inner).poll_write(cx, &self.tx_buf) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "VMess underlying transport write zero",
                    )));
                }
                Poll::Ready(Ok(n)) => {
                    self.tx_buf.advance(n);
                }
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            }
        }
        Poll::Ready(Ok(()))
    }

    fn encode_tx_chunk(&mut self, plain: &[u8]) -> io::Result<()> {
        if self.security == VmessSecurity::Zero {
            self.tx_buf.extend_from_slice(plain);
            return Ok(());
        }
        match self.security {
            VmessSecurity::Aes128Gcm | VmessSecurity::ChaCha20Poly1305 => {
                let key = self
                    .tx_key
                    .as_ref()
                    .ok_or_else(|| io::Error::other("missing VMess TX AEAD key"))?;
                let mut nonce = [0u8; 12];
                nonce[0..2].copy_from_slice(&self.tx_count.to_be_bytes());
                nonce[2..12].copy_from_slice(&self.tx_iv[2..12]);
                self.tx_count = self.tx_count.wrapping_add(1);

                let mut ct = plain.to_vec();
                key.seal_in_place_append_tag(
                    RingNonce::assume_unique_for_key(nonce),
                    RingAad::empty(),
                    &mut ct,
                )
                .map_err(|_| io::Error::other("VMess TX AEAD seal failed"))?;

                let mut wire_len = ct.len() as u16;
                if self.use_mask {
                    wire_len ^= self.tx_shake.next_u16();
                }
                self.tx_buf.put_u16(wire_len);
                self.tx_buf.extend_from_slice(&ct);
            }
            VmessSecurity::Aes128Cfb => {
                let cfb = self
                    .tx_cfb
                    .as_mut()
                    .ok_or_else(|| io::Error::other("missing VMess TX CFB cipher"))?;
                let f = fnv1a_32(plain);
                let mut ct = Vec::with_capacity(4 + plain.len());
                ct.extend_from_slice(&f.to_be_bytes());
                ct.extend_from_slice(plain);
                cfb.encrypt_in_place(&mut ct);

                let mut wire_len = ct.len() as u16;
                if self.use_mask {
                    wire_len ^= self.tx_shake.next_u16();
                }
                self.tx_buf.put_u16(wire_len);
                self.tx_buf.extend_from_slice(&ct);
            }
            VmessSecurity::None => {
                let mut wire_len = plain.len() as u16;
                if self.use_mask {
                    wire_len ^= self.tx_shake.next_u16();
                }
                self.tx_buf.put_u16(wire_len);
                self.tx_buf.extend_from_slice(plain);
            }
            VmessSecurity::Zero => unreachable!(),
        }
        Ok(())
    }

    fn queue_tx_eof_marker(&mut self) {
        if self.tx_eof_queued || self.security == VmessSecurity::Zero {
            self.tx_eof_queued = true;
            return;
        }
        self.tx_eof_queued = true;
        let mut wire_len = self.security.eof_wire_len() as u16;
        if self.use_mask {
            wire_len ^= self.tx_shake.next_u16();
        }
        self.tx_buf.put_u16(wire_len);
    }

    fn advance_rx_machine(&mut self) -> io::Result<bool> {
        loop {
            match &mut self.rx_state {
                VmessRxState::AeadReadLen => {
                    if self.rx_wire.len() < 18 {
                        return Ok(false);
                    }
                    let enc_len = self.rx_wire.split_to(18);
                    let len_key =
                        vmess_kdf_16(&self.resp_body_key, &[KDF_SALT_AEAD_RESP_HEADER_LEN_KEY]);
                    let len_nonce =
                        vmess_kdf_12(&self.resp_body_iv, &[KDF_SALT_AEAD_RESP_HEADER_LEN_IV]);
                    let plain_len = aes128_gcm_open(&len_key, &len_nonce, b"", &enc_len)?;
                    if plain_len.len() != 2 {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "VMess AEAD response length invalid",
                        ));
                    }
                    let hdr_len = u16::from_be_bytes([plain_len[0], plain_len[1]]) as usize;
                    if hdr_len < 4 {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "VMess AEAD response header too short",
                        ));
                    }
                    self.rx_state = VmessRxState::AeadReadPayload(hdr_len);
                }
                VmessRxState::AeadReadPayload(hdr_len) => {
                    let need = *hdr_len + 16;
                    if self.rx_wire.len() < need {
                        return Ok(false);
                    }
                    let enc_hdr = self.rx_wire.split_to(need);
                    let hdr_key = vmess_kdf_16(
                        &self.resp_body_key,
                        &[KDF_SALT_AEAD_RESP_HEADER_PAYLOAD_KEY],
                    );
                    let hdr_nonce =
                        vmess_kdf_12(&self.resp_body_iv, &[KDF_SALT_AEAD_RESP_HEADER_PAYLOAD_IV]);
                    let hdr = aes128_gcm_open(&hdr_key, &hdr_nonce, b"", &enc_hdr)?;
                    if hdr.len() < 4 || hdr[0] != self.response_auth_v {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "VMess AEAD response auth mismatch",
                        ));
                    }
                    self.rx_state = VmessRxState::Body;
                }
                VmessRxState::LegacyReadHeader(_) => {
                    if self.rx_wire.len() < 4 {
                        return Ok(false);
                    }
                    let mut raw = [0u8; 4];
                    raw.copy_from_slice(&self.rx_wire.split_to(4));
                    let VmessRxState::LegacyReadHeader(mut cfb) =
                        std::mem::replace(&mut self.rx_state, VmessRxState::Body)
                    else {
                        unreachable!();
                    };
                    cfb.decrypt_in_place(&mut raw);
                    if raw[0] != self.response_auth_v {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "VMess legacy response auth mismatch",
                        ));
                    }
                    let cmd_len = raw[3] as usize;
                    if cmd_len > 0 {
                        self.rx_state = VmessRxState::LegacySkipCmd {
                            cfb,
                            remaining: cmd_len,
                        };
                    } else {
                        self.rx_state = VmessRxState::Body;
                    }
                }
                VmessRxState::LegacySkipCmd { cfb, remaining } => {
                    if self.rx_wire.is_empty() {
                        return Ok(false);
                    }
                    let take = (*remaining).min(self.rx_wire.len());
                    let mut chunk = self.rx_wire.split_to(take);
                    cfb.decrypt_in_place(&mut chunk);
                    *remaining -= take;
                    if *remaining == 0 {
                        self.rx_state = VmessRxState::Body;
                    }
                }
                VmessRxState::Body => {
                    if self.security == VmessSecurity::Zero {
                        if self.rx_wire.is_empty() {
                            return Ok(false);
                        }
                        self.rx_plain.extend_from_slice(&self.rx_wire.split());
                        return Ok(true);
                    }

                    if self.rx_chunk_len.is_none() {
                        if self.rx_wire.len() < 2 {
                            return Ok(false);
                        }
                        let mut raw_len = u16::from_be_bytes([self.rx_wire[0], self.rx_wire[1]]);
                        self.rx_wire.advance(2);
                        if self.use_mask {
                            raw_len ^= self.rx_shake.next_u16();
                        }
                        let chunk_len = raw_len as usize;
                        if chunk_len == self.security.eof_wire_len() {
                            self.rx_eof = true;
                            return Ok(true);
                        }
                        if chunk_len < self.security.min_data_wire_len() {
                            return Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                format!("invalid VMess chunk length {chunk_len}"),
                            ));
                        }
                        self.rx_chunk_len = Some(chunk_len);
                    }

                    let need = self.rx_chunk_len.unwrap();
                    if self.rx_wire.len() < need {
                        return Ok(false);
                    }
                    let mut chunk = self.rx_wire.split_to(need);
                    self.rx_chunk_len = None;

                    match self.security {
                        VmessSecurity::Aes128Gcm | VmessSecurity::ChaCha20Poly1305 => {
                            let key = self
                                .rx_key
                                .as_ref()
                                .ok_or_else(|| io::Error::other("missing VMess RX AEAD key"))?;
                            let mut nonce = [0u8; 12];
                            nonce[0..2].copy_from_slice(&self.rx_count.to_be_bytes());
                            nonce[2..12].copy_from_slice(&self.resp_body_iv[2..12]);
                            self.rx_count = self.rx_count.wrapping_add(1);

                            let plain = key
                                .open_in_place(
                                    RingNonce::assume_unique_for_key(nonce),
                                    RingAad::empty(),
                                    &mut chunk,
                                )
                                .map_err(|_| {
                                    io::Error::new(
                                        io::ErrorKind::InvalidData,
                                        "VMess RX AEAD chunk authentication failed",
                                    )
                                })?;
                            self.rx_plain.extend_from_slice(plain);
                        }
                        VmessSecurity::Aes128Cfb => {
                            let cfb = self
                                .rx_cfb
                                .as_mut()
                                .ok_or_else(|| io::Error::other("missing VMess RX CFB cipher"))?;
                            cfb.decrypt_in_place(&mut chunk);
                            let expected = u32::from_be_bytes(chunk[..4].try_into().unwrap());
                            let actual = fnv1a_32(&chunk[4..]);
                            if expected != actual {
                                return Err(io::Error::new(
                                    io::ErrorKind::InvalidData,
                                    "VMess RX CFB chunk FNV1a mismatch",
                                ));
                            }
                            self.rx_plain.extend_from_slice(&chunk[4..]);
                        }
                        VmessSecurity::None => {
                            self.rx_plain.extend_from_slice(&chunk);
                        }
                        VmessSecurity::Zero => unreachable!(),
                    }
                    if !self.rx_plain.is_empty() {
                        return Ok(true);
                    }
                }
            }
        }
    }
}

impl AsyncWrite for VmessStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }

        if this.tx_plain_len == 0 {
            let take = buf.len().min(VMESS_MAX_CHUNK_PLAIN);
            if let Err(e) = this.encode_tx_chunk(&buf[..take]) {
                return Poll::Ready(Err(e));
            }
            this.tx_plain_len = take;
        }

        match this.flush_tx_buf(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Err(e)) => {
                this.tx_plain_len = 0;
                Poll::Ready(Err(e))
            }
            Poll::Ready(Ok(())) => {
                let n = this.tx_plain_len;
                this.tx_plain_len = 0;
                Poll::Ready(Ok(n))
            }
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        match this.flush_tx_buf(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            Poll::Ready(Ok(())) => {}
        }
        Pin::new(&mut this.inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        this.queue_tx_eof_marker();
        match this.flush_tx_buf(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            Poll::Ready(Ok(())) => {}
        }
        Pin::new(&mut this.inner).poll_shutdown(cx)
    }
}

impl AsyncRead for VmessStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }

        // Flush request header if caller reads before writing (server-speaks-first protocols).
        if !this.tx_buf.is_empty() && this.tx_plain_len == 0 {
            let _ = this.flush_tx_buf(cx)?;
        }

        loop {
            if !this.rx_plain.is_empty() {
                let take = this.rx_plain.len().min(buf.remaining());
                buf.put_slice(&this.rx_plain.split_to(take));
                return Poll::Ready(Ok(()));
            }
            if this.rx_eof {
                return Poll::Ready(Ok(()));
            }

            if this.advance_rx_machine()? {
                continue;
            }

            let mut tmp = [0u8; 16 * 1024];
            let mut rbuf = ReadBuf::new(&mut tmp);
            match Pin::new(&mut this.inner).poll_read(cx, &mut rbuf) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(())) => {
                    let n = rbuf.filled().len();
                    if n == 0 {
                        if matches!(this.rx_state, VmessRxState::Body)
                            && this.rx_wire.is_empty()
                            && this.rx_chunk_len.is_none()
                        {
                            this.rx_eof = true;
                            return Poll::Ready(Ok(()));
                        }
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            "VMess stream closed unexpectedly",
                        )));
                    }
                    this.rx_wire.extend_from_slice(rbuf.filled());
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    fn hex(bytes: &[u8]) -> String {
        let mut s = String::with_capacity(bytes.len() * 2);
        for b in bytes {
            s.push_str(&format!("{b:02x}"));
        }
        s
    }

    #[test]
    fn shake128_matches_nist_fips202_vectors() {
        let mut out_empty = [0u8; 16];
        Shake128Xof::new(b"").squeeze(&mut out_empty);
        assert_eq!(hex(&out_empty), "7f9c2ba4e88f827d616045507605853e");

        let mut out_abc = [0u8; 16];
        Shake128Xof::new(b"abc").squeeze(&mut out_abc);
        assert_eq!(hex(&out_abc), "5881092dd818bf5cf8a3ddb793fbcba7");
    }

    #[test]
    fn aes128_cfb_matches_nist_sp800_38a_vector() {
        let key: [u8; 16] = [
            0x2b, 0x7e, 0x15, 0x16, 0x28, 0xae, 0xd2, 0xa6, 0xab, 0xf7, 0x15, 0x88, 0x09, 0xcf,
            0x4f, 0x3c,
        ];
        let iv: [u8; 16] = [
            0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d,
            0x0e, 0x0f,
        ];
        let pt: [u8; 32] = [
            0x6b, 0xc1, 0xbe, 0xe2, 0x2e, 0x40, 0x9f, 0x96, 0xe9, 0x3d, 0x7e, 0x11, 0x73, 0x93,
            0x17, 0x2a, 0xae, 0x2d, 0x8a, 0x57, 0x1e, 0x03, 0xac, 0x9c, 0x9e, 0xb7, 0x6f, 0xac,
            0x45, 0xaf, 0x8e, 0x51,
        ];
        let expected_ct = "3b3fd92eb72dad20333449f8e83cfb4ac8a64537a0b3a93fcde3cdad9f1ce58b";

        let mut ct = pt;
        let mut enc = Aes128Cfb::new(&key, &iv);
        enc.encrypt_in_place(&mut ct);
        assert_eq!(hex(&ct), expected_ct);

        // Decrypt 1 byte at a time to verify streaming state.
        let mut dec_out = ct;
        let mut dec = Aes128Cfb::new(&key, &iv);
        for b in dec_out.iter_mut() {
            dec.decrypt_in_place(std::slice::from_mut(b));
        }
        assert_eq!(dec_out, pt);
    }

    #[test]
    fn hmac_md5_crc32_fnv1a_vectors() {
        // RFC 2202 test case 2: key="Jefe", data="what do ya want for nothing?"
        let mac = hmac_md5(b"Jefe", b"what do ya want for nothing?");
        assert_eq!(hex(&mac), "750c783e6ab0b503eaa86e310a5db738");
        assert_eq!(crc32_ieee(b"123456789"), 0xCBF4_3926);
        assert_eq!(fnv1a_32(b"foobar"), 0xBF9C_F968);
    }

    async fn run_mock_vmess_server(
        mut srv: tokio::io::DuplexStream,
        primary_uuid: [u8; 16],
        alter_id: u16,
        timestamp: u64,
        expected_target_domain: &str,
        expected_port: u16,
        legacy_resp_cmd_len: u8,
    ) -> Vec<u8> {
        let cmd_key = derive_cmd_key(&primary_uuid);
        let is_aead = alter_id == 0;

        let hdr_plain = if is_aead {
            let mut auth_id = [0u8; 16];
            srv.read_exact(&mut auth_id).await.unwrap();
            let mut enc_len = [0u8; 18];
            srv.read_exact(&mut enc_len).await.unwrap();
            let mut conn_nonce = [0u8; 8];
            srv.read_exact(&mut conn_nonce).await.unwrap();

            let len_key = vmess_kdf_16(
                &cmd_key,
                &[KDF_SALT_HEADER_PAYLOAD_LENGTH_KEY, &auth_id, &conn_nonce],
            );
            let len_nonce = vmess_kdf_12(
                &cmd_key,
                &[KDF_SALT_HEADER_PAYLOAD_LENGTH_NONCE, &auth_id, &conn_nonce],
            );
            let len_plain = aes128_gcm_open(&len_key, &len_nonce, &auth_id, &enc_len).unwrap();
            let hdr_len = u16::from_be_bytes([len_plain[0], len_plain[1]]) as usize;

            let mut enc_hdr = vec![0u8; hdr_len + 16];
            srv.read_exact(&mut enc_hdr).await.unwrap();
            let hdr_key = vmess_kdf_16(
                &cmd_key,
                &[KDF_SALT_HEADER_PAYLOAD_KEY, &auth_id, &conn_nonce],
            );
            let hdr_nonce = vmess_kdf_12(
                &cmd_key,
                &[KDF_SALT_HEADER_PAYLOAD_NONCE, &auth_id, &conn_nonce],
            );
            aes128_gcm_open(&hdr_key, &hdr_nonce, &auth_id, &enc_hdr).unwrap()
        } else {
            let mut auth_id = [0u8; 16];
            srv.read_exact(&mut auth_id).await.unwrap();
            let ts_be = timestamp.to_be_bytes();
            let mut matched = false;
            for idx in 0..=alter_id {
                let candidate = derive_alter_id(&primary_uuid, idx);
                if hmac_md5(&candidate, &ts_be) == auth_id {
                    matched = true;
                    break;
                }
            }
            assert!(matched, "legacy VMess HMAC-MD5 auth_id mismatch");
            let cmd_iv = md5_digest(&[&ts_be, &ts_be, &ts_be, &ts_be]);
            let mut cfb = Aes128Cfb::new(&cmd_key, &cmd_iv);

            // Fixed prefix 41 bytes: ver(1)+iv(16)+key(16)+v(1)+opt(1)+psec(1)+res(1)+cmd(1)+port(2)+atyp(1)
            let mut fixed = [0u8; 41];
            srv.read_exact(&mut fixed).await.unwrap();
            cfb.decrypt_in_place(&mut fixed);
            let pad_len = (fixed[35] >> 4) as usize;
            assert_eq!(fixed[40], 0x02, "expected VMess domain addr type 0x02");
            let mut dlen = [0u8; 1];
            srv.read_exact(&mut dlen).await.unwrap();
            cfb.decrypt_in_place(&mut dlen);
            let mut rest = vec![0u8; dlen[0] as usize + pad_len + 4];
            srv.read_exact(&mut rest).await.unwrap();
            cfb.decrypt_in_place(&mut rest);

            let mut all = Vec::with_capacity(fixed.len() + 1 + rest.len());
            all.extend_from_slice(&fixed);
            all.push(dlen[0]);
            all.extend_from_slice(&rest);
            all
        };

        // Verify FNV1a checksum + target parsing.
        assert_eq!(hdr_plain[0], VMESS_VERSION);
        let body_iv: [u8; 16] = hdr_plain[1..17].try_into().unwrap();
        let body_key: [u8; 16] = hdr_plain[17..33].try_into().unwrap();
        let resp_v = hdr_plain[33];
        let opt = hdr_plain[34];
        let sec_code = hdr_plain[35] & 0x0F;
        let port = u16::from_be_bytes([hdr_plain[38], hdr_plain[39]]);
        assert_eq!(port, expected_port);
        assert_eq!(hdr_plain[40], 0x02);
        let dlen = hdr_plain[41] as usize;
        assert_eq!(&hdr_plain[42..42 + dlen], expected_target_domain.as_bytes());
        let expected_fnv = u32::from_be_bytes(hdr_plain[hdr_plain.len() - 4..].try_into().unwrap());
        assert_eq!(fnv1a_32(&hdr_plain[..hdr_plain.len() - 4]), expected_fnv);

        let sec = match sec_code {
            SEC_AES_128_GCM => VmessSecurity::Aes128Gcm,
            SEC_CHACHA20_POLY1305 => VmessSecurity::ChaCha20Poly1305,
            SEC_AES_128_CFB => VmessSecurity::Aes128Cfb,
            SEC_NONE => VmessSecurity::None,
            SEC_ZERO => VmessSecurity::Zero,
            other => panic!("unexpected sec_code {other}"),
        };
        let use_mask = (opt & OPT_CHUNK_MASKING) != 0;

        // Read client request body until VMess EOF marker (or Zero raw read).
        let mut req_shake = Shake128Xof::new(&body_iv);
        let req_aead = make_body_aead_key(sec, &body_key).unwrap();
        let mut req_cfb = Aes128Cfb::new(&body_key, &body_iv);
        let mut req_count = 0u16;
        let mut received = Vec::new();
        if sec == VmessSecurity::Zero {
            let mut b = [0u8; 4096];
            let n = srv.read(&mut b).await.unwrap();
            received.extend_from_slice(&b[..n]);
        } else {
            loop {
                let mut len_b = [0u8; 2];
                srv.read_exact(&mut len_b).await.unwrap();
                let mut clen = u16::from_be_bytes(len_b);
                if use_mask {
                    clen ^= req_shake.next_u16();
                }
                if clen as usize == sec.eof_wire_len() {
                    break;
                }
                let mut chunk = vec![0u8; clen as usize];
                srv.read_exact(&mut chunk).await.unwrap();
                match sec {
                    VmessSecurity::Aes128Gcm | VmessSecurity::ChaCha20Poly1305 => {
                        let mut nonce = [0u8; 12];
                        nonce[0..2].copy_from_slice(&req_count.to_be_bytes());
                        nonce[2..12].copy_from_slice(&body_iv[2..12]);
                        req_count = req_count.wrapping_add(1);
                        let p = req_aead
                            .as_ref()
                            .unwrap()
                            .open_in_place(
                                RingNonce::assume_unique_for_key(nonce),
                                RingAad::empty(),
                                &mut chunk,
                            )
                            .unwrap();
                        received.extend_from_slice(p);
                    }
                    VmessSecurity::Aes128Cfb => {
                        req_cfb.decrypt_in_place(&mut chunk);
                        let f = u32::from_be_bytes(chunk[..4].try_into().unwrap());
                        assert_eq!(f, fnv1a_32(&chunk[4..]));
                        received.extend_from_slice(&chunk[4..]);
                    }
                    VmessSecurity::None => received.extend_from_slice(&chunk),
                    VmessSecurity::Zero => unreachable!(),
                }
            }
        }

        // Write VMess response header + echoed payload (split across 2 chunks) + EOF marker.
        let (resp_key, resp_iv) = if is_aead {
            let k = sha256_digest(&[&body_key]);
            let iv = sha256_digest(&[&body_iv]);
            let mut rk = [0u8; 16];
            let mut riv = [0u8; 16];
            rk.copy_from_slice(&k[..16]);
            riv.copy_from_slice(&iv[..16]);
            (rk, riv)
        } else {
            (md5_digest(&[&body_key]), md5_digest(&[&body_iv]))
        };

        if is_aead {
            let rhdr = [resp_v, 0u8, 0u8, 0u8];
            let lk = vmess_kdf_16(&resp_key, &[KDF_SALT_AEAD_RESP_HEADER_LEN_KEY]);
            let ln = vmess_kdf_12(&resp_iv, &[KDF_SALT_AEAD_RESP_HEADER_LEN_IV]);
            let enc_len =
                aes128_gcm_seal(&lk, &ln, b"", &(rhdr.len() as u16).to_be_bytes()).unwrap();
            let hk = vmess_kdf_16(&resp_key, &[KDF_SALT_AEAD_RESP_HEADER_PAYLOAD_KEY]);
            let hn = vmess_kdf_12(&resp_iv, &[KDF_SALT_AEAD_RESP_HEADER_PAYLOAD_IV]);
            let enc_hdr = aes128_gcm_seal(&hk, &hn, b"", &rhdr).unwrap();
            srv.write_all(&enc_len).await.unwrap();
            srv.write_all(&enc_hdr).await.unwrap();
        } else {
            let mut rhdr = vec![resp_v, 0u8, 0u8, legacy_resp_cmd_len];
            rhdr.extend(std::iter::repeat_n(0x42u8, legacy_resp_cmd_len as usize));
            let mut rcfb = Aes128Cfb::new(&resp_key, &resp_iv);
            rcfb.encrypt_in_place(&mut rhdr);
            srv.write_all(&rhdr).await.unwrap();
        }

        let mut resp_shake = Shake128Xof::new(&resp_iv);
        let resp_aead = make_body_aead_key(sec, &resp_key).unwrap();
        let mut resp_cfb = Aes128Cfb::new(&resp_key, &resp_iv);
        let mut resp_count = 0u16;
        let reply = [b"ECHO:".as_slice(), &received].concat();
        if sec == VmessSecurity::Zero {
            srv.write_all(&reply).await.unwrap();
            srv.shutdown().await.unwrap();
        } else {
            for piece in reply.chunks(19) {
                match sec {
                    VmessSecurity::Aes128Gcm | VmessSecurity::ChaCha20Poly1305 => {
                        let mut nonce = [0u8; 12];
                        nonce[0..2].copy_from_slice(&resp_count.to_be_bytes());
                        nonce[2..12].copy_from_slice(&resp_iv[2..12]);
                        resp_count = resp_count.wrapping_add(1);
                        let mut ct = piece.to_vec();
                        resp_aead
                            .as_ref()
                            .unwrap()
                            .seal_in_place_append_tag(
                                RingNonce::assume_unique_for_key(nonce),
                                RingAad::empty(),
                                &mut ct,
                            )
                            .unwrap();
                        let mut wlen = ct.len() as u16;
                        if use_mask {
                            wlen ^= resp_shake.next_u16();
                        }
                        srv.write_all(&wlen.to_be_bytes()).await.unwrap();
                        srv.write_all(&ct).await.unwrap();
                    }
                    VmessSecurity::Aes128Cfb => {
                        let f = fnv1a_32(piece);
                        let mut ct = Vec::with_capacity(4 + piece.len());
                        ct.extend_from_slice(&f.to_be_bytes());
                        ct.extend_from_slice(piece);
                        resp_cfb.encrypt_in_place(&mut ct);
                        let mut wlen = ct.len() as u16;
                        if use_mask {
                            wlen ^= resp_shake.next_u16();
                        }
                        srv.write_all(&wlen.to_be_bytes()).await.unwrap();
                        srv.write_all(&ct).await.unwrap();
                    }
                    VmessSecurity::None => {
                        let mut wlen = piece.len() as u16;
                        if use_mask {
                            wlen ^= resp_shake.next_u16();
                        }
                        srv.write_all(&wlen.to_be_bytes()).await.unwrap();
                        srv.write_all(piece).await.unwrap();
                    }
                    VmessSecurity::Zero => unreachable!(),
                }
            }
            // Write 2-byte VMess EOF marker.
            let mut eof_len = sec.eof_wire_len() as u16;
            if use_mask {
                eof_len ^= resp_shake.next_u16();
            }
            srv.write_all(&eof_len.to_be_bytes()).await.unwrap();
            srv.flush().await.unwrap();
        }
        received
    }

    #[tokio::test]
    async fn vmess_aead_and_legacy_roundtrip_across_all_ciphers() {
        let uuid = *Uuid::parse_str("b831381d-6324-4d53-ad4f-8cda48b30811")
            .unwrap()
            .as_bytes();
        let target = TargetAddr::Domain("www.gstatic.com".to_owned(), 443);
        let ts = 1_798_800_000u64;

        let cases = [
            (0u16, VmessSecurity::Aes128Gcm, 0u8),
            (0u16, VmessSecurity::ChaCha20Poly1305, 0u8),
            (0u16, VmessSecurity::None, 0u8),
            (0u16, VmessSecurity::Zero, 0u8),
            (1u16, VmessSecurity::Aes128Gcm, 0u8),
            (1u16, VmessSecurity::ChaCha20Poly1305, 6u8),
            (4u16, VmessSecurity::Aes128Cfb, 0u8),
        ];

        for (alter_id, sec, cmd_len) in cases {
            let (client_io, server_io) = tokio::io::duplex(64 * 1024);
            let srv = tokio::spawn(run_mock_vmess_server(
                server_io,
                uuid,
                alter_id,
                ts,
                "www.gstatic.com",
                443,
                cmd_len,
            ));

            let mut client = VmessStream::connect_with_timestamp(
                Box::new(client_io),
                uuid,
                alter_id,
                sec,
                &target,
                ts,
            )
            .unwrap();
            let payload =
                b"GET /generate_204 HTTP/1.1\r\nHost: www.gstatic.com\r\nConnection: close\r\n\r\n";
            client.write_all(&payload[..20]).await.unwrap();
            client.write_all(&payload[20..]).await.unwrap();
            client.shutdown().await.unwrap();

            let mut resp = Vec::new();
            client.read_to_end(&mut resp).await.unwrap();
            let srv_got = srv.await.unwrap();
            assert_eq!(srv_got, payload, "alter_id={alter_id} sec={sec:?}");
            assert_eq!(
                resp,
                [b"ECHO:".as_slice(), payload].concat(),
                "alter_id={alter_id} sec={sec:?}"
            );
        }
    }
}
