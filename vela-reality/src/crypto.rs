use aes_gcm::{
    Aes128Gcm, Aes256Gcm, Nonce, Tag as AesTag,
    aead::{Aead, AeadInPlace, KeyInit, Payload},
};
use chacha20poly1305::{ChaCha20Poly1305, Tag as ChaChaTag};
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use ring::signature::{ED25519, Ed25519KeyPair, KeyPair, UnparsedPublicKey};
use sha2::{Digest, Sha256, Sha384, Sha512};
use x25519_dalek::{PublicKey, StaticSecret};

use crate::error::{RealityError, Result};

pub const TLS_AES_128_GCM_SHA256: u16 = 0x1301;
pub const TLS_AES_256_GCM_SHA384: u16 = 0x1302;
pub const TLS_CHACHA20_POLY1305_SHA256: u16 = 0x1303;

pub const REALITY_PROTO_VERSION: [u8; 3] = [3, 0, 0];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tls13CipherSuite {
    Aes128GcmSha256,
    Aes256GcmSha384,
    ChaCha20Poly1305Sha256,
}

impl Tls13CipherSuite {
    pub fn from_wire(id: u16) -> Option<Self> {
        match id {
            TLS_AES_128_GCM_SHA256 => Some(Self::Aes128GcmSha256),
            TLS_AES_256_GCM_SHA384 => Some(Self::Aes256GcmSha384),
            TLS_CHACHA20_POLY1305_SHA256 => Some(Self::ChaCha20Poly1305Sha256),
            _ => None,
        }
    }

    pub fn wire_id(self) -> u16 {
        match self {
            Self::Aes128GcmSha256 => TLS_AES_128_GCM_SHA256,
            Self::Aes256GcmSha384 => TLS_AES_256_GCM_SHA384,
            Self::ChaCha20Poly1305Sha256 => TLS_CHACHA20_POLY1305_SHA256,
        }
    }

    pub fn hash_len(self) -> usize {
        match self {
            Self::Aes256GcmSha384 => 48,
            Self::Aes128GcmSha256 | Self::ChaCha20Poly1305Sha256 => 32,
        }
    }

    pub fn key_len(self) -> usize {
        match self {
            Self::Aes128GcmSha256 => 16,
            Self::Aes256GcmSha384 | Self::ChaCha20Poly1305Sha256 => 32,
        }
    }

    pub fn is_sha384(self) -> bool {
        matches!(self, Self::Aes256GcmSha384)
    }
}

#[derive(Clone)]
pub enum Transcript {
    Sha256(Sha256),
    Sha384(Sha384),
}

impl Transcript {
    pub fn new(suite: Tls13CipherSuite) -> Self {
        if suite.is_sha384() {
            Self::Sha384(Sha384::new())
        } else {
            Self::Sha256(Sha256::new())
        }
    }

    pub fn update(&mut self, data: &[u8]) {
        match self {
            Self::Sha256(h) => h.update(data),
            Self::Sha384(h) => h.update(data),
        }
    }

    pub fn current_hash(&self) -> Vec<u8> {
        match self {
            Self::Sha256(h) => h.clone().finalize().to_vec(),
            Self::Sha384(h) => h.clone().finalize().to_vec(),
        }
    }
}

fn hash_empty(suite: Tls13CipherSuite) -> Vec<u8> {
    if suite.is_sha384() {
        Sha384::digest(b"").to_vec()
    } else {
        Sha256::digest(b"").to_vec()
    }
}

pub fn hkdf_extract(suite: Tls13CipherSuite, salt: &[u8], ikm: &[u8]) -> Vec<u8> {
    if suite.is_sha384() {
        let (prk, _) = Hkdf::<Sha384>::extract(Some(salt), ikm);
        prk.to_vec()
    } else {
        let (prk, _) = Hkdf::<Sha256>::extract(Some(salt), ikm);
        prk.to_vec()
    }
}

pub fn hkdf_expand_label(
    suite: Tls13CipherSuite,
    secret: &[u8],
    label: &[u8],
    context: &[u8],
    out_len: usize,
) -> Result<Vec<u8>> {
    let full_label_len = 6 + label.len();
    let mut info = Vec::with_capacity(2 + 1 + full_label_len + 1 + context.len());
    info.extend_from_slice(&(out_len as u16).to_be_bytes());
    info.push(full_label_len as u8);
    info.extend_from_slice(b"tls13 ");
    info.extend_from_slice(label);
    info.push(context.len() as u8);
    info.extend_from_slice(context);

    let mut out = vec![0u8; out_len];
    if suite.is_sha384() {
        let hk = Hkdf::<Sha384>::from_prk(secret)
            .map_err(|_| RealityError::Crypto("invalid sha384 prk".into()))?;
        hk.expand(&info, &mut out)
            .map_err(|_| RealityError::Crypto("sha384 hkdf expand failed".into()))?;
    } else {
        let hk = Hkdf::<Sha256>::from_prk(secret)
            .map_err(|_| RealityError::Crypto("invalid sha256 prk".into()))?;
        hk.expand(&info, &mut out)
            .map_err(|_| RealityError::Crypto("sha256 hkdf expand failed".into()))?;
    }
    Ok(out)
}

pub fn derive_secret(
    suite: Tls13CipherSuite,
    secret: &[u8],
    label: &[u8],
    transcript_hash: &[u8],
) -> Result<Vec<u8>> {
    hkdf_expand_label(suite, secret, label, transcript_hash, suite.hash_len())
}

pub fn compute_finished_verify_data(
    suite: Tls13CipherSuite,
    base_key: &[u8],
    transcript_hash: &[u8],
) -> Result<Vec<u8>> {
    let finished_key = hkdf_expand_label(suite, base_key, b"finished", b"", suite.hash_len())?;
    if suite.is_sha384() {
        let mut mac = <Hmac<Sha384> as Mac>::new_from_slice(&finished_key)
            .map_err(|_| RealityError::Crypto("hmac sha384 init failed".into()))?;
        mac.update(transcript_hash);
        Ok(mac.finalize().into_bytes().to_vec())
    } else {
        let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(&finished_key)
            .map_err(|_| RealityError::Crypto("hmac sha256 init failed".into()))?;
        mac.update(transcript_hash);
        Ok(mac.finalize().into_bytes().to_vec())
    }
}

pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

pub struct HandshakeKeys {
    pub handshake_secret: Vec<u8>,
    pub client_hs_secret: Vec<u8>,
    pub server_hs_secret: Vec<u8>,
}

pub struct AppKeys {
    pub client_app_secret: Vec<u8>,
    pub server_app_secret: Vec<u8>,
}

pub fn derive_handshake_keys(
    suite: Tls13CipherSuite,
    ecdhe_shared: &[u8; 32],
    ch_sh_hash: &[u8],
) -> Result<HandshakeKeys> {
    let zeros = vec![0u8; suite.hash_len()];
    let early_secret = hkdf_extract(suite, &zeros, &zeros);
    let derived_early = derive_secret(suite, &early_secret, b"derived", &hash_empty(suite))?;
    let handshake_secret = hkdf_extract(suite, &derived_early, ecdhe_shared);
    let client_hs_secret = derive_secret(suite, &handshake_secret, b"c hs traffic", ch_sh_hash)?;
    let server_hs_secret = derive_secret(suite, &handshake_secret, b"s hs traffic", ch_sh_hash)?;
    Ok(HandshakeKeys {
        handshake_secret,
        client_hs_secret,
        server_hs_secret,
    })
}

pub fn derive_app_keys(
    suite: Tls13CipherSuite,
    handshake_secret: &[u8],
    ch_sf_hash: &[u8],
) -> Result<AppKeys> {
    let zeros = vec![0u8; suite.hash_len()];
    let derived_hs = derive_secret(suite, handshake_secret, b"derived", &hash_empty(suite))?;
    let master_secret = hkdf_extract(suite, &derived_hs, &zeros);
    let client_app_secret = derive_secret(suite, &master_secret, b"c ap traffic", ch_sf_hash)?;
    let server_app_secret = derive_secret(suite, &master_secret, b"s ap traffic", ch_sf_hash)?;
    Ok(AppKeys {
        client_app_secret,
        server_app_secret,
    })
}

enum AeadCipher {
    Aes128(Box<Aes128Gcm>),
    Aes256(Box<Aes256Gcm>),
    ChaCha20(Box<ChaCha20Poly1305>),
}

/// Exported TLS 1.3 traffic key material for Linux kernel TLS (kTLS) offload.
#[derive(Clone)]
pub struct KtlsCryptoMaterial {
    pub suite: Tls13CipherSuite,
    pub key: Vec<u8>,
    pub iv: [u8; 12],
    pub seq: u64,
}

pub struct TrafficCipher {
    suite: Tls13CipherSuite,
    cipher: AeadCipher,
    raw_key: Vec<u8>,
    iv: [u8; 12],
    seq: u64,
}

impl TrafficCipher {
    pub fn from_traffic_secret(suite: Tls13CipherSuite, secret: &[u8]) -> Result<Self> {
        let key = hkdf_expand_label(suite, secret, b"key", b"", suite.key_len())?;
        let iv_vec = hkdf_expand_label(suite, secret, b"iv", b"", 12)?;
        let mut iv = [0u8; 12];
        iv.copy_from_slice(&iv_vec);

        let cipher = match suite {
            Tls13CipherSuite::Aes128GcmSha256 => {
                AeadCipher::Aes128(Box::new(Aes128Gcm::new_from_slice(&key).map_err(|_| {
                    RealityError::Crypto("aes128 key init failed".into())
                })?))
            }
            Tls13CipherSuite::Aes256GcmSha384 => {
                AeadCipher::Aes256(Box::new(Aes256Gcm::new_from_slice(&key).map_err(|_| {
                    RealityError::Crypto("aes256 key init failed".into())
                })?))
            }
            Tls13CipherSuite::ChaCha20Poly1305Sha256 => AeadCipher::ChaCha20(Box::new(
                ChaCha20Poly1305::new_from_slice(&key)
                    .map_err(|_| RealityError::Crypto("chacha20 key init failed".into()))?,
            )),
        };

        Ok(Self {
            suite,
            cipher,
            raw_key: key,
            iv,
            seq: 0,
        })
    }

    pub fn export_ktls_material(&self) -> KtlsCryptoMaterial {
        KtlsCryptoMaterial {
            suite: self.suite,
            key: self.raw_key.clone(),
            iv: self.iv,
            seq: self.seq,
        }
    }

    fn next_nonce(&mut self) -> Result<[u8; 12]> {
        if self.seq == u64::MAX {
            return Err(RealityError::Crypto("TLS 1.3 sequence number overflow".into()));
        }
        let mut nonce = self.iv;
        let seq_bytes = self.seq.to_be_bytes();
        for i in 0..8 {
            nonce[4 + i] ^= seq_bytes[i];
        }
        self.seq += 1;
        Ok(nonce)
    }

    pub fn encrypt_record(&mut self, inner_plaintext: &[u8], aad: &[u8; 5]) -> Result<Vec<u8>> {
        let mut out = Vec::with_capacity(inner_plaintext.len() + 16);
        out.extend_from_slice(inner_plaintext);
        let tag = self.encrypt_in_place(&mut out, aad)?;
        out.extend_from_slice(&tag);
        Ok(out)
    }

    pub fn encrypt_in_place(&mut self, buf: &mut [u8], aad: &[u8; 5]) -> Result<[u8; 16]> {
        let nonce_bytes = self.next_nonce()?;
        let mut tag_out = [0u8; 16];
        match &self.cipher {
            AeadCipher::Aes128(c) => {
                let tag = c
                    .encrypt_in_place_detached(Nonce::from_slice(&nonce_bytes), aad, buf)
                    .map_err(|_| RealityError::Crypto("TLS 1.3 record encryption failed".into()))?;
                tag_out.copy_from_slice(&tag);
            }
            AeadCipher::Aes256(c) => {
                let tag = c
                    .encrypt_in_place_detached(Nonce::from_slice(&nonce_bytes), aad, buf)
                    .map_err(|_| RealityError::Crypto("TLS 1.3 record encryption failed".into()))?;
                tag_out.copy_from_slice(&tag);
            }
            AeadCipher::ChaCha20(c) => {
                let tag = c
                    .encrypt_in_place_detached(Nonce::from_slice(&nonce_bytes), aad, buf)
                    .map_err(|_| RealityError::Crypto("TLS 1.3 record encryption failed".into()))?;
                tag_out.copy_from_slice(&tag);
            }
        }
        Ok(tag_out)
    }

    pub fn decrypt_record(&mut self, ciphertext: &[u8], aad: &[u8; 5]) -> Result<Vec<u8>> {
        let mut buf = ciphertext.to_vec();
        let pt_len = self.decrypt_in_place(&mut buf, aad)?;
        buf.truncate(pt_len);
        Ok(buf)
    }

    pub fn decrypt_in_place(&mut self, ciphertext_and_tag: &mut [u8], aad: &[u8; 5]) -> Result<usize> {
        if ciphertext_and_tag.len() < 16 {
            return Err(RealityError::Protocol("TLS 1.3 ciphertext shorter than tag".into()));
        }
        let nonce_bytes = self.next_nonce()?;
        let pt_len = ciphertext_and_tag.len() - 16;
        let (buf, tag_slice) = ciphertext_and_tag.split_at_mut(pt_len);
        match &self.cipher {
            AeadCipher::Aes128(c) => c
                .decrypt_in_place_detached(
                    Nonce::from_slice(&nonce_bytes),
                    aad,
                    buf,
                    AesTag::from_slice(tag_slice),
                )
                .map_err(|_| {
                    RealityError::Protocol("TLS 1.3 record decryption / tag verification failed".into())
                })?,
            AeadCipher::Aes256(c) => c
                .decrypt_in_place_detached(
                    Nonce::from_slice(&nonce_bytes),
                    aad,
                    buf,
                    AesTag::from_slice(tag_slice),
                )
                .map_err(|_| {
                    RealityError::Protocol("TLS 1.3 record decryption / tag verification failed".into())
                })?,
            AeadCipher::ChaCha20(c) => c
                .decrypt_in_place_detached(
                    Nonce::from_slice(&nonce_bytes),
                    aad,
                    buf,
                    ChaChaTag::from_slice(tag_slice),
                )
                .map_err(|_| {
                    RealityError::Protocol("TLS 1.3 record decryption / tag verification failed".into())
                })?,
        }
        Ok(pt_len)
    }
}

/// Derives the 32-byte REALITY authentication key from X25519 ECDH shared secret and client_random[0..20].
pub fn derive_reality_auth_key(
    local_priv: &[u8; 32],
    remote_pub: &[u8; 32],
    client_random: &[u8; 32],
) -> Result<[u8; 32]> {
    let secret = StaticSecret::from(*local_priv);
    let peer_pub = PublicKey::from(*remote_pub);
    let shared = secret.diffie_hellman(&peer_pub);
    if shared.as_bytes().iter().all(|&b| b == 0) {
        return Err(RealityError::AuthFailed("all-zero X25519 shared secret".into()));
    }
    let hk = Hkdf::<Sha256>::new(Some(&client_random[0..20]), shared.as_bytes());
    let mut auth_key = [0u8; 32];
    hk.expand(b"REALITY", &mut auth_key)
        .map_err(|_| RealityError::Crypto("REALITY HKDF expand failed".into()))?;
    Ok(auth_key)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RealityAuthPayload {
    pub version: [u8; 3],
    pub timestamp: u32,
    pub short_id: [u8; 8],
}

impl RealityAuthPayload {
    pub fn to_bytes(&self) -> [u8; 16] {
        let mut buf = [0u8; 16];
        buf[0..3].copy_from_slice(&self.version);
        buf[3] = 0;
        buf[4..8].copy_from_slice(&self.timestamp.to_be_bytes());
        buf[8..16].copy_from_slice(&self.short_id);
        buf
    }

    pub fn from_bytes(buf: &[u8]) -> Result<Self> {
        if buf.len() != 16 {
            return Err(RealityError::AuthFailed("invalid payload length".into()));
        }
        let version = [buf[0], buf[1], buf[2]];
        let timestamp = u32::from_be_bytes([buf[4], buf[5], buf[6], buf[7]]);
        let mut short_id = [0u8; 8];
        short_id.copy_from_slice(&buf[8..16]);
        Ok(Self {
            version,
            timestamp,
            short_id,
        })
    }
}

/// Seals the 16-byte REALITY auth payload into the 32-byte TLS 1.3 `legacy_session_id`.
pub fn seal_reality_session_id(
    auth_key: &[u8; 32],
    client_random: &[u8; 32],
    aad_client_hello: &[u8],
    payload: &RealityAuthPayload,
) -> Result<[u8; 32]> {
    let cipher = Aes128Gcm::new_from_slice(&auth_key[0..16])
        .map_err(|_| RealityError::Crypto("REALITY AES-128-GCM init failed".into()))?;
    let nonce = Nonce::from_slice(&client_random[20..32]);
    let pt = payload.to_bytes();
    let sealed = cipher
        .encrypt(
            nonce,
            Payload {
                msg: &pt,
                aad: aad_client_hello,
            },
        )
        .map_err(|_| RealityError::Crypto("REALITY SessionId seal failed".into()))?;
    sealed
        .try_into()
        .map_err(|_| RealityError::Crypto("sealed SessionId must be 32 bytes".into()))
}

/// Opens and authenticates the 32-byte REALITY `legacy_session_id` using ClientHello AAD.
pub fn open_reality_session_id(
    auth_key: &[u8; 32],
    client_random: &[u8; 32],
    aad_client_hello: &[u8],
    session_id: &[u8; 32],
) -> Result<RealityAuthPayload> {
    let cipher = Aes128Gcm::new_from_slice(&auth_key[0..16])
        .map_err(|_| RealityError::Crypto("REALITY AES-128-GCM init failed".into()))?;
    let nonce = Nonce::from_slice(&client_random[20..32]);
    let pt = cipher
        .decrypt(
            nonce,
            Payload {
                msg: session_id,
                aad: aad_client_hello,
            },
        )
        .map_err(|_| RealityError::AuthFailed("SessionId AEAD verification failed".into()))?;
    RealityAuthPayload::from_bytes(&pt)
}

/// Computes the 64-byte REALITY temporary certificate signature: HMAC-SHA512(auth_key, ed25519_pub).
pub fn reality_cert_hmac(auth_key: &[u8; 32], ed25519_pub: &[u8; 32]) -> Result<[u8; 64]> {
    let mut mac = <Hmac<Sha512> as Mac>::new_from_slice(auth_key)
        .map_err(|_| RealityError::Crypto("HMAC-SHA512 init failed".into()))?;
    mac.update(ed25519_pub);
    let bytes = mac.finalize().into_bytes();
    let mut out = [0u8; 64];
    out.copy_from_slice(&bytes);
    Ok(out)
}

fn der_tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(content.len() + 5);
    out.push(tag);
    let len = content.len();
    if len < 0x80 {
        out.push(len as u8);
    } else if len < 0x100 {
        out.push(0x81);
        out.push(len as u8);
    } else {
        out.push(0x82);
        out.extend_from_slice(&(len as u16).to_be_bytes());
    }
    out.extend_from_slice(content);
    out
}

/// Minimal DER X.509 v3 certificate carrying an ephemeral Ed25519 public key and
/// REALITY's 64-byte `HMAC-SHA512(auth_key, ed25519_pub)` inside `signatureValue`.
pub fn build_reality_temp_cert(
    sni: &str,
    ed25519_pub: &[u8; 32],
    auth_key: &[u8; 32],
) -> Result<Vec<u8>> {
    // OID 1.3.101.112 (id-Ed25519)
    let ed25519_oid = der_tlv(0x06, &[0x2b, 0x65, 0x70]);
    let alg_id = der_tlv(0x30, &ed25519_oid);

    // version [0] EXPLICIT INTEGER v3(2)
    let version = der_tlv(0xa0, &der_tlv(0x02, &[0x02]));
    // serialNumber INTEGER (random 8 bytes, high bit clear for positive DER integer)
    let mut serial_bytes = [0u8; 8];
    rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut serial_bytes);
    serial_bytes[0] &= 0x7f;
    if serial_bytes[0] == 0 {
        serial_bytes[0] = 1;
    }
    let serial = der_tlv(0x02, &serial_bytes);

    // CN = sni (OID 2.5.4.3)
    let cn_oid = der_tlv(0x06, &[0x55, 0x04, 0x03]);
    let cn_val = der_tlv(0x0c, sni.as_bytes());
    let mut atv = Vec::new();
    atv.extend_from_slice(&cn_oid);
    atv.extend_from_slice(&cn_val);
    let name = der_tlv(0x30, &der_tlv(0x31, &der_tlv(0x30, &atv)));

    // Validity: 2025-01-01 to 2035-01-01 UTCTime
    let not_before = der_tlv(0x17, b"250101000000Z");
    let not_after = der_tlv(0x17, b"350101000000Z");
    let mut val_inner = Vec::new();
    val_inner.extend_from_slice(&not_before);
    val_inner.extend_from_slice(&not_after);
    let validity = der_tlv(0x30, &val_inner);

    // SubjectPublicKeyInfo: SEQUENCE { alg_id, BIT STRING (0x00 || pubkey) }
    let mut spki_bits = Vec::with_capacity(33);
    spki_bits.push(0x00);
    spki_bits.extend_from_slice(ed25519_pub);
    let mut spki_inner = Vec::new();
    spki_inner.extend_from_slice(&alg_id);
    spki_inner.extend_from_slice(&der_tlv(0x03, &spki_bits));
    let spki = der_tlv(0x30, &spki_inner);

    let mut tbs_inner = Vec::new();
    tbs_inner.extend_from_slice(&version);
    tbs_inner.extend_from_slice(&serial);
    tbs_inner.extend_from_slice(&alg_id);
    tbs_inner.extend_from_slice(&name);
    tbs_inner.extend_from_slice(&validity);
    tbs_inner.extend_from_slice(&name);
    tbs_inner.extend_from_slice(&spki);
    let tbs = der_tlv(0x30, &tbs_inner);

    let hmac_sig = reality_cert_hmac(auth_key, ed25519_pub)?;
    let mut sig_bits = Vec::with_capacity(65);
    sig_bits.push(0x00);
    sig_bits.extend_from_slice(&hmac_sig);
    let sig_val = der_tlv(0x03, &sig_bits);

    let mut cert_inner = Vec::new();
    cert_inner.extend_from_slice(&tbs);
    cert_inner.extend_from_slice(&alg_id);
    cert_inner.extend_from_slice(&sig_val);
    Ok(der_tlv(0x30, &cert_inner))
}

fn read_der_tlv(data: &[u8]) -> Result<(u8, &[u8], &[u8])> {
    if data.len() < 2 {
        return Err(RealityError::Protocol("truncated DER TLV".into()));
    }
    let tag = data[0];
    let first_len = data[1];
    let (len, hdr_len) = if first_len < 0x80 {
        (first_len as usize, 2)
    } else {
        let num_bytes = (first_len & 0x7f) as usize;
        if num_bytes == 0 || num_bytes > 4 || data.len() < 2 + num_bytes {
            return Err(RealityError::Protocol("invalid DER length".into()));
        }
        let mut len = 0usize;
        for &b in &data[2..2 + num_bytes] {
            len = (len << 8) | (b as usize);
        }
        (len, 2 + num_bytes)
    };
    if data.len() < hdr_len + len {
        return Err(RealityError::Protocol("DER value out of bounds".into()));
    }
    Ok((tag, &data[hdr_len..hdr_len + len], &data[hdr_len + len..]))
}

/// Parses a REALITY temporary Ed25519 DER certificate, verifies `HMAC-SHA512(auth_key, ed25519_pub)`,
/// and returns the authenticated 32-byte Ed25519 public key.
pub fn verify_reality_temp_cert(cert_der: &[u8], auth_key: &[u8; 32]) -> Result<[u8; 32]> {
    let (tag, cert_seq, rem) = read_der_tlv(cert_der)?;
    if tag != 0x30 || !rem.is_empty() {
        return Err(RealityError::AuthFailed("invalid X.509 outer SEQUENCE".into()));
    }
    let (tbs_tag, mut tbs, rest) = read_der_tlv(cert_seq)?;
    if tbs_tag != 0x30 {
        return Err(RealityError::AuthFailed("invalid tbsCertificate".into()));
    }
    let (alg_tag, _, rest) = read_der_tlv(rest)?;
    if alg_tag != 0x30 {
        return Err(RealityError::AuthFailed("invalid signatureAlgorithm".into()));
    }
    let (sig_tag, sig_bits, _) = read_der_tlv(rest)?;
    if sig_tag != 0x03 || sig_bits.len() != 65 || sig_bits[0] != 0x00 {
        return Err(RealityError::AuthFailed(
            "invalid REALITY signatureValue length".into(),
        ));
    }
    let cert_sig = &sig_bits[1..65];

    // Walk tbsCertificate fields: [0] version (optional), serial, sigAlg, issuer, validity, subject, SPKI
    let (first_tag, _, after_first) = read_der_tlv(tbs)?;
    if first_tag == 0xa0 {
        tbs = after_first;
    }
    for _ in 0..5 {
        let (_, _, next) = read_der_tlv(tbs)?;
        tbs = next;
    }
    let (spki_tag, spki_body, _) = read_der_tlv(tbs)?;
    if spki_tag != 0x30 {
        return Err(RealityError::AuthFailed("invalid SPKI".into()));
    }
    let (_, _, spki_rest) = read_der_tlv(spki_body)?;
    let (pk_tag, pk_bits, _) = read_der_tlv(spki_rest)?;
    if pk_tag != 0x03 || pk_bits.len() != 33 || pk_bits[0] != 0x00 {
        return Err(RealityError::AuthFailed("invalid Ed25519 SPKI".into()));
    }
    let mut ed25519_pub = [0u8; 32];
    ed25519_pub.copy_from_slice(&pk_bits[1..33]);

    let expected_hmac = reality_cert_hmac(auth_key, &ed25519_pub)?;
    if !constant_time_eq(cert_sig, &expected_hmac) {
        return Err(RealityError::AuthFailed(
            "REALITY certificate HMAC mismatch".into(),
        ));
    }
    Ok(ed25519_pub)
}

pub fn tls13_cert_verify_content(transcript_hash: &[u8]) -> Vec<u8> {
    let mut msg = Vec::with_capacity(64 + 34 + transcript_hash.len());
    msg.extend_from_slice(&[0x20u8; 64]);
    msg.extend_from_slice(b"TLS 1.3, server CertificateVerify\0");
    msg.extend_from_slice(transcript_hash);
    msg
}

pub fn generate_ephemeral_ed25519() -> Result<(Ed25519KeyPair, [u8; 32])> {
    let rng = ring::rand::SystemRandom::new();
    let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng)
        .map_err(|_| RealityError::Crypto("ed25519 keygen failed".into()))?;
    let kp = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref())
        .map_err(|_| RealityError::Crypto("ed25519 parse failed".into()))?;
    let mut pub_bytes = [0u8; 32];
    pub_bytes.copy_from_slice(kp.public_key().as_ref());
    Ok((kp, pub_bytes))
}

pub fn sign_tls13_cert_verify(kp: &Ed25519KeyPair, transcript_hash: &[u8]) -> Vec<u8> {
    let content = tls13_cert_verify_content(transcript_hash);
    kp.sign(&content).as_ref().to_vec()
}

pub fn verify_tls13_cert_verify(
    ed25519_pub: &[u8; 32],
    transcript_hash: &[u8],
    signature: &[u8],
) -> Result<()> {
    let content = tls13_cert_verify_content(transcript_hash);
    let pk = UnparsedPublicKey::new(&ED25519, ed25519_pub);
    pk.verify(&content, signature)
        .map_err(|_| RealityError::AuthFailed("TLS 1.3 CertificateVerify Ed25519 failed".into()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::RealityKeypair;

    #[test]
    fn reality_session_id_and_temp_cert_roundtrip() {
        let server_kp = RealityKeypair::generate();
        let client_kp = RealityKeypair::generate();
        let client_random = [0x42u8; 32];
        let aad = b"sample-client-hello-with-zero-session-id";

        let c_auth =
            derive_reality_auth_key(&client_kp.private_key, &server_kp.public_key, &client_random)
                .unwrap();
        let s_auth =
            derive_reality_auth_key(&server_kp.private_key, &client_kp.public_key, &client_random)
                .unwrap();
        assert_eq!(c_auth, s_auth);

        let payload = RealityAuthPayload {
            version: REALITY_PROTO_VERSION,
            timestamp: 1_766_700_000,
            short_id: server_kp.short_id,
        };
        let sid = seal_reality_session_id(&c_auth, &client_random, aad, &payload).unwrap();
        let opened = open_reality_session_id(&s_auth, &client_random, aad, &sid).unwrap();
        assert_eq!(opened, payload);

        // Tampered AAD must fail
        assert!(open_reality_session_id(&s_auth, &client_random, b"tampered", &sid).is_err());

        // Temporary cert roundtrip
        let (ed_kp, ed_pub) = generate_ephemeral_ed25519().unwrap();
        let cert_der = build_reality_temp_cert("www.microsoft.com", &ed_pub, &s_auth).unwrap();
        let verified_pub = verify_reality_temp_cert(&cert_der, &c_auth).unwrap();
        assert_eq!(verified_pub, ed_pub);

        let fake_hash = [0xABu8; 32];
        let sig = sign_tls13_cert_verify(&ed_kp, &fake_hash);
        verify_tls13_cert_verify(&verified_pub, &fake_hash, &sig).unwrap();
        assert!(verify_tls13_cert_verify(&verified_pub, &[0xCDu8; 32], &sig).is_err());
    }
}
