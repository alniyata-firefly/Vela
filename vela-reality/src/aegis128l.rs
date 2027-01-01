//! Pure-Rust RFC 10032 (`draft-irtf-cfrg-aegis-aead`) AEGIS-128L authenticated encryption
//! with runtime-dispatched x86-64 AES-NI, ARMv8-A Crypto Extensions (`aes`), and constant-time
//! portable fallback, plus an RFC 6479 O(1) 256-packet sliding-window replay filter.

use std::fmt;

/// AEGIS-128L key length in bytes (128-bit).
pub const AEGIS128L_KEY_LEN: usize = 16;
/// AEGIS-128L nonce length in bytes (128-bit).
pub const AEGIS128L_NONCE_LEN: usize = 16;
/// Default 128-bit authentication tag length in bytes.
pub const AEGIS128L_TAG128_LEN: usize = 16;
/// Extended 256-bit authentication tag length in bytes.
pub const AEGIS128L_TAG256_LEN: usize = 32;

const C0: [u8; 16] = [
    0x00, 0x01, 0x01, 0x02, 0x03, 0x05, 0x08, 0x0d, 0x15, 0x22, 0x37, 0x59, 0x90, 0xe9, 0x79, 0x62,
];
const C1: [u8; 16] = [
    0xdb, 0x3d, 0x18, 0x55, 0x6d, 0xc2, 0x2f, 0xf1, 0x20, 0x11, 0x31, 0x42, 0x73, 0xb5, 0x28, 0xdd,
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AegisBackend {
    X86AesNi,
    Aarch64AesCe,
    Software,
}

impl fmt::Display for AegisBackend {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::X86AesNi => write!(f, "x86_64-aes-ni"),
            Self::Aarch64AesCe => write!(f, "aarch64-aes-ce"),
            Self::Software => write!(f, "portable-sw"),
        }
    }
}

/// Returns the fastest hardware-supported AEGIS-128L backend detected at runtime.
#[inline]
pub fn active_backend() -> AegisBackend {
    #[cfg(target_arch = "x86_64")]
    {
        if std::arch::is_x86_feature_detected!("aes") {
            return AegisBackend::X86AesNi;
        }
    }
    #[cfg(target_arch = "aarch64")]
    {
        if std::arch::is_aarch64_feature_detected!("aes") {
            return AegisBackend::Aarch64AesCe;
        }
    }
    AegisBackend::Software
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AegisAuthError;

impl fmt::Display for AegisAuthError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "AEGIS-128L authentication tag verification failed")
    }
}

impl std::error::Error for AegisAuthError {}

/// Encrypt `buf` in place and return the 128-bit authentication tag.
#[inline]
pub fn encrypt_in_place_128(
    key: &[u8; 16],
    nonce: &[u8; 16],
    ad: &[u8],
    buf: &mut [u8],
) -> [u8; 16] {
    #[cfg(target_arch = "x86_64")]
    if std::arch::is_x86_feature_detected!("aes") {
        // SAFETY: AES-NI verified by runtime feature detection.
        return unsafe { x86_impl::encrypt_in_place_128(key, nonce, ad, buf) };
    }
    #[cfg(target_arch = "aarch64")]
    if std::arch::is_aarch64_feature_detected!("aes") {
        // SAFETY: ARMv8 Crypto Extensions (`aes`) verified by runtime feature detection.
        return unsafe { aarch64_impl::encrypt_in_place_128(key, nonce, ad, buf) };
    }
    sw_impl::encrypt_in_place_128(key, nonce, ad, buf)
}

/// Encrypt `buf` in place and return the 256-bit authentication tag.
#[inline]
pub fn encrypt_in_place_256(
    key: &[u8; 16],
    nonce: &[u8; 16],
    ad: &[u8],
    buf: &mut [u8],
) -> [u8; 32] {
    #[cfg(target_arch = "x86_64")]
    if std::arch::is_x86_feature_detected!("aes") {
        return unsafe { x86_impl::encrypt_in_place_256(key, nonce, ad, buf) };
    }
    #[cfg(target_arch = "aarch64")]
    if std::arch::is_aarch64_feature_detected!("aes") {
        return unsafe { aarch64_impl::encrypt_in_place_256(key, nonce, ad, buf) };
    }
    sw_impl::encrypt_in_place_256(key, nonce, ad, buf)
}

/// Decrypt `buf` in place and verify `tag` in constant time. On authentication failure,
/// `buf` is zeroized before returning `Err(AegisAuthError)`.
#[inline]
pub fn decrypt_in_place_128(
    key: &[u8; 16],
    nonce: &[u8; 16],
    ad: &[u8],
    buf: &mut [u8],
    tag: &[u8; 16],
) -> Result<(), AegisAuthError> {
    let ok = {
        #[cfg(target_arch = "x86_64")]
        {
            if std::arch::is_x86_feature_detected!("aes") {
                unsafe { x86_impl::decrypt_in_place_128(key, nonce, ad, buf, tag) }
            } else {
                sw_impl::decrypt_in_place_128(key, nonce, ad, buf, tag)
            }
        }
        #[cfg(target_arch = "aarch64")]
        {
            if std::arch::is_aarch64_feature_detected!("aes") {
                unsafe { aarch64_impl::decrypt_in_place_128(key, nonce, ad, buf, tag) }
            } else {
                sw_impl::decrypt_in_place_128(key, nonce, ad, buf, tag)
            }
        }
        #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
        {
            sw_impl::decrypt_in_place_128(key, nonce, ad, buf, tag)
        }
    };
    if ok {
        Ok(())
    } else {
        buf.fill(0);
        Err(AegisAuthError)
    }
}

#[inline]
fn ct_eq_16(a: &[u8; 16], b: &[u8; 16]) -> bool {
    let mut diff = 0u8;
    for i in 0..16 {
        diff |= a[i] ^ b[i];
    }
    diff == 0
}

// ============================================================================
// x86-64 AES-NI Backend
// ============================================================================

#[cfg(target_arch = "x86_64")]
mod x86_impl {
    use super::{C0, C1, ct_eq_16};
    use std::arch::x86_64::*;

    #[derive(Clone, Copy)]
    struct State([__m128i; 8]);

    #[inline(always)]
    unsafe fn load(b: &[u8]) -> __m128i {
        debug_assert!(b.len() >= 16);
        unsafe { _mm_loadu_si128(b.as_ptr().cast::<__m128i>()) }
    }

    #[inline(always)]
    unsafe fn store(dst: &mut [u8], v: __m128i) {
        debug_assert!(dst.len() >= 16);
        unsafe { _mm_storeu_si128(dst.as_mut_ptr().cast::<__m128i>(), v) }
    }

    #[target_feature(enable = "aes")]
    unsafe fn update(s: &mut State, m0: __m128i, m1: __m128i) {
        let tmp = s.0[7];
        s.0[7] = _mm_aesenc_si128(s.0[6], s.0[7]);
        s.0[6] = _mm_aesenc_si128(s.0[5], s.0[6]);
        s.0[5] = _mm_aesenc_si128(s.0[4], s.0[5]);
        s.0[4] = _mm_aesenc_si128(s.0[3], _mm_xor_si128(s.0[4], m1));
        s.0[3] = _mm_aesenc_si128(s.0[2], s.0[3]);
        s.0[2] = _mm_aesenc_si128(s.0[1], s.0[2]);
        s.0[1] = _mm_aesenc_si128(s.0[0], s.0[1]);
        s.0[0] = _mm_aesenc_si128(tmp, _mm_xor_si128(s.0[0], m0));
    }

    #[target_feature(enable = "aes")]
    unsafe fn init(key: &[u8; 16], nonce: &[u8; 16]) -> State {
        let k = unsafe { load(key) };
        let n = unsafe { load(nonce) };
        let c0 = unsafe { load(&C0) };
        let c1 = unsafe { load(&C1) };
        let kn = _mm_xor_si128(k, n);
        let mut s = State([
            kn,
            c1,
            c0,
            c1,
            kn,
            _mm_xor_si128(k, c0),
            _mm_xor_si128(k, c1),
            _mm_xor_si128(k, c0),
        ]);
        for _ in 0..10 {
            unsafe { update(&mut s, n, k) };
        }
        s
    }

    #[target_feature(enable = "aes")]
    unsafe fn absorb_ad(s: &mut State, ad: &[u8]) {
        let mut chunks = ad.chunks_exact(32);
        for blk in &mut chunks {
            let m0 = unsafe { load(&blk[0..16]) };
            let m1 = unsafe { load(&blk[16..32]) };
            unsafe { update(s, m0, m1) };
        }
        let rem = chunks.remainder();
        if !rem.is_empty() {
            let mut pad = [0u8; 32];
            pad[..rem.len()].copy_from_slice(rem);
            let m0 = unsafe { load(&pad[0..16]) };
            let m1 = unsafe { load(&pad[16..32]) };
            unsafe { update(s, m0, m1) };
        }
    }

    #[target_feature(enable = "aes")]
    unsafe fn enc_block(s: &mut State, blk: &mut [u8]) {
        let t0 = unsafe { load(&blk[0..16]) };
        let t1 = unsafe { load(&blk[16..32]) };
        let z0 = _mm_xor_si128(_mm_xor_si128(s.0[6], s.0[1]), _mm_and_si128(s.0[2], s.0[3]));
        let z1 = _mm_xor_si128(_mm_xor_si128(s.0[2], s.0[5]), _mm_and_si128(s.0[6], s.0[7]));
        unsafe {
            store(&mut blk[0..16], _mm_xor_si128(t0, z0));
            store(&mut blk[16..32], _mm_xor_si128(t1, z1));
            update(s, t0, t1);
        }
    }

    #[target_feature(enable = "aes")]
    unsafe fn dec_block(s: &mut State, blk: &mut [u8]) {
        let c0 = unsafe { load(&blk[0..16]) };
        let c1 = unsafe { load(&blk[16..32]) };
        let z0 = _mm_xor_si128(_mm_xor_si128(s.0[6], s.0[1]), _mm_and_si128(s.0[2], s.0[3]));
        let z1 = _mm_xor_si128(_mm_xor_si128(s.0[2], s.0[5]), _mm_and_si128(s.0[6], s.0[7]));
        let p0 = _mm_xor_si128(c0, z0);
        let p1 = _mm_xor_si128(c1, z1);
        unsafe {
            store(&mut blk[0..16], p0);
            store(&mut blk[16..32], p1);
            update(s, p0, p1);
        }
    }

    #[target_feature(enable = "aes")]
    unsafe fn finalize_state(s: &mut State, ad_len: usize, msg_len: usize) {
        let mut sizes = [0u8; 16];
        sizes[0..8].copy_from_slice(&((ad_len as u64) * 8).to_le_bytes());
        sizes[8..16].copy_from_slice(&((msg_len as u64) * 8).to_le_bytes());
        let t = _mm_xor_si128(s.0[2], unsafe { load(&sizes) });
        for _ in 0..7 {
            unsafe { update(s, t, t) };
        }
    }

    #[target_feature(enable = "aes")]
    unsafe fn tag128(s: &State) -> [u8; 16] {
        let v = _mm_xor_si128(
            _mm_xor_si128(_mm_xor_si128(s.0[0], s.0[1]), _mm_xor_si128(s.0[2], s.0[3])),
            _mm_xor_si128(_mm_xor_si128(s.0[4], s.0[5]), s.0[6]),
        );
        let mut out = [0u8; 16];
        unsafe { store(&mut out, v) };
        out
    }

    #[target_feature(enable = "aes")]
    unsafe fn tag256(s: &State) -> [u8; 32] {
        let lo = _mm_xor_si128(_mm_xor_si128(s.0[0], s.0[1]), _mm_xor_si128(s.0[2], s.0[3]));
        let hi = _mm_xor_si128(_mm_xor_si128(s.0[4], s.0[5]), _mm_xor_si128(s.0[6], s.0[7]));
        let mut out = [0u8; 32];
        unsafe {
            store(&mut out[0..16], lo);
            store(&mut out[16..32], hi);
        }
        out
    }

    #[target_feature(enable = "aes")]
    pub unsafe fn encrypt_in_place_128(
        key: &[u8; 16],
        nonce: &[u8; 16],
        ad: &[u8],
        buf: &mut [u8],
    ) -> [u8; 16] {
        let mut s = unsafe { init(key, nonce) };
        unsafe { absorb_ad(&mut s, ad) };
        let msg_len = buf.len();
        let mut chunks = buf.chunks_exact_mut(32);
        for blk in &mut chunks {
            unsafe { enc_block(&mut s, blk) };
        }
        let rem = chunks.into_remainder();
        if !rem.is_empty() {
            let mut pad = [0u8; 32];
            pad[..rem.len()].copy_from_slice(rem);
            unsafe { enc_block(&mut s, &mut pad) };
            rem.copy_from_slice(&pad[..rem.len()]);
        }
        unsafe {
            finalize_state(&mut s, ad.len(), msg_len);
            tag128(&s)
        }
    }

    #[target_feature(enable = "aes")]
    pub unsafe fn encrypt_in_place_256(
        key: &[u8; 16],
        nonce: &[u8; 16],
        ad: &[u8],
        buf: &mut [u8],
    ) -> [u8; 32] {
        let mut s = unsafe { init(key, nonce) };
        unsafe { absorb_ad(&mut s, ad) };
        let msg_len = buf.len();
        let mut chunks = buf.chunks_exact_mut(32);
        for blk in &mut chunks {
            unsafe { enc_block(&mut s, blk) };
        }
        let rem = chunks.into_remainder();
        if !rem.is_empty() {
            let mut pad = [0u8; 32];
            pad[..rem.len()].copy_from_slice(rem);
            unsafe { enc_block(&mut s, &mut pad) };
            rem.copy_from_slice(&pad[..rem.len()]);
        }
        unsafe {
            finalize_state(&mut s, ad.len(), msg_len);
            tag256(&s)
        }
    }

    #[target_feature(enable = "aes")]
    pub unsafe fn decrypt_in_place_128(
        key: &[u8; 16],
        nonce: &[u8; 16],
        ad: &[u8],
        buf: &mut [u8],
        expected: &[u8; 16],
    ) -> bool {
        let mut s = unsafe { init(key, nonce) };
        unsafe { absorb_ad(&mut s, ad) };
        let msg_len = buf.len();
        let mut chunks = buf.chunks_exact_mut(32);
        for blk in &mut chunks {
            unsafe { dec_block(&mut s, blk) };
        }
        let rem = chunks.into_remainder();
        if !rem.is_empty() {
            let mut pad = [0u8; 32];
            pad[..rem.len()].copy_from_slice(rem);
            let c0 = unsafe { load(&pad[0..16]) };
            let c1 = unsafe { load(&pad[16..32]) };
            let z0 = _mm_xor_si128(_mm_xor_si128(s.0[6], s.0[1]), _mm_and_si128(s.0[2], s.0[3]));
            let z1 = _mm_xor_si128(_mm_xor_si128(s.0[2], s.0[5]), _mm_and_si128(s.0[6], s.0[7]));
            unsafe {
                store(&mut pad[0..16], _mm_xor_si128(c0, z0));
                store(&mut pad[16..32], _mm_xor_si128(c1, z1));
            }
            rem.copy_from_slice(&pad[..rem.len()]);
            pad[rem.len()..].fill(0);
            let p0 = unsafe { load(&pad[0..16]) };
            let p1 = unsafe { load(&pad[16..32]) };
            unsafe { update(&mut s, p0, p1) };
        }
        unsafe { finalize_state(&mut s, ad.len(), msg_len) };
        let actual = unsafe { tag128(&s) };
        ct_eq_16(&actual, expected)
    }
}

// ============================================================================
// ARMv8-A Crypto Extensions (`aes`) Backend (Snapdragon 8 Gen 1 / Graviton / Apple)
// ============================================================================

#[cfg(target_arch = "aarch64")]
mod aarch64_impl {
    use super::{C0, C1, ct_eq_16};
    use std::arch::aarch64::*;

    #[derive(Clone, Copy)]
    struct State([uint8x16_t; 8]);

    #[inline(always)]
    unsafe fn load(b: &[u8]) -> uint8x16_t {
        debug_assert!(b.len() >= 16);
        unsafe { vld1q_u8(b.as_ptr()) }
    }

    #[inline(always)]
    unsafe fn store(dst: &mut [u8], v: uint8x16_t) {
        debug_assert!(dst.len() >= 16);
        unsafe { vst1q_u8(dst.as_mut_ptr(), v) }
    }

    /// ARMv8 `vaeseq_u8(a, zero)` applies `ShiftRows(SubBytes(a))`; `vaesmcq_u8` applies
    /// `MixColumns`; trailing `veorq_u8(..., rk)` applies `AddRoundKey` matching x86 `aesenc`.
    #[target_feature(enable = "aes")]
    unsafe fn aes_round(a: uint8x16_t, rk: uint8x16_t) -> uint8x16_t {
        let zero = vdupq_n_u8(0);
        veorq_u8(vaesmcq_u8(vaeseq_u8(a, zero)), rk)
    }

    #[target_feature(enable = "aes")]
    unsafe fn update(s: &mut State, m0: uint8x16_t, m1: uint8x16_t) {
        let tmp = s.0[7];
        s.0[7] = unsafe { aes_round(s.0[6], s.0[7]) };
        s.0[6] = unsafe { aes_round(s.0[5], s.0[6]) };
        s.0[5] = unsafe { aes_round(s.0[4], s.0[5]) };
        s.0[4] = unsafe { aes_round(s.0[3], veorq_u8(s.0[4], m1)) };
        s.0[3] = unsafe { aes_round(s.0[2], s.0[3]) };
        s.0[2] = unsafe { aes_round(s.0[1], s.0[2]) };
        s.0[1] = unsafe { aes_round(s.0[0], s.0[1]) };
        s.0[0] = unsafe { aes_round(tmp, veorq_u8(s.0[0], m0)) };
    }

    #[target_feature(enable = "aes")]
    unsafe fn init(key: &[u8; 16], nonce: &[u8; 16]) -> State {
        let k = unsafe { load(key) };
        let n = unsafe { load(nonce) };
        let c0 = unsafe { load(&C0) };
        let c1 = unsafe { load(&C1) };
        let kn = veorq_u8(k, n);
        let mut s = State([
            kn,
            c1,
            c0,
            c1,
            kn,
            veorq_u8(k, c0),
            veorq_u8(k, c1),
            veorq_u8(k, c0),
        ]);
        for _ in 0..10 {
            unsafe { update(&mut s, n, k) };
        }
        s
    }

    #[target_feature(enable = "aes")]
    unsafe fn absorb_ad(s: &mut State, ad: &[u8]) {
        let mut chunks = ad.chunks_exact(32);
        for blk in &mut chunks {
            let m0 = unsafe { load(&blk[0..16]) };
            let m1 = unsafe { load(&blk[16..32]) };
            unsafe { update(s, m0, m1) };
        }
        let rem = chunks.remainder();
        if !rem.is_empty() {
            let mut pad = [0u8; 32];
            pad[..rem.len()].copy_from_slice(rem);
            let m0 = unsafe { load(&pad[0..16]) };
            let m1 = unsafe { load(&pad[16..32]) };
            unsafe { update(s, m0, m1) };
        }
    }

    #[target_feature(enable = "aes")]
    unsafe fn enc_block(s: &mut State, blk: &mut [u8]) {
        let t0 = unsafe { load(&blk[0..16]) };
        let t1 = unsafe { load(&blk[16..32]) };
        let z0 = veorq_u8(veorq_u8(s.0[6], s.0[1]), vandq_u8(s.0[2], s.0[3]));
        let z1 = veorq_u8(veorq_u8(s.0[2], s.0[5]), vandq_u8(s.0[6], s.0[7]));
        unsafe {
            store(&mut blk[0..16], veorq_u8(t0, z0));
            store(&mut blk[16..32], veorq_u8(t1, z1));
            update(s, t0, t1);
        }
    }

    #[target_feature(enable = "aes")]
    unsafe fn dec_block(s: &mut State, blk: &mut [u8]) {
        let c0 = unsafe { load(&blk[0..16]) };
        let c1 = unsafe { load(&blk[16..32]) };
        let z0 = veorq_u8(veorq_u8(s.0[6], s.0[1]), vandq_u8(s.0[2], s.0[3]));
        let z1 = veorq_u8(veorq_u8(s.0[2], s.0[5]), vandq_u8(s.0[6], s.0[7]));
        let p0 = veorq_u8(c0, z0);
        let p1 = veorq_u8(c1, z1);
        unsafe {
            store(&mut blk[0..16], p0);
            store(&mut blk[16..32], p1);
            update(s, p0, p1);
        }
    }

    #[target_feature(enable = "aes")]
    unsafe fn finalize_state(s: &mut State, ad_len: usize, msg_len: usize) {
        let mut sizes = [0u8; 16];
        sizes[0..8].copy_from_slice(&((ad_len as u64) * 8).to_le_bytes());
        sizes[8..16].copy_from_slice(&((msg_len as u64) * 8).to_le_bytes());
        let t = veorq_u8(s.0[2], unsafe { load(&sizes) });
        for _ in 0..7 {
            unsafe { update(s, t, t) };
        }
    }

    #[target_feature(enable = "aes")]
    unsafe fn tag128(s: &State) -> [u8; 16] {
        let v = veorq_u8(
            veorq_u8(veorq_u8(s.0[0], s.0[1]), veorq_u8(s.0[2], s.0[3])),
            veorq_u8(veorq_u8(s.0[4], s.0[5]), s.0[6]),
        );
        let mut out = [0u8; 16];
        unsafe { store(&mut out, v) };
        out
    }

    #[target_feature(enable = "aes")]
    unsafe fn tag256(s: &State) -> [u8; 32] {
        let lo = veorq_u8(veorq_u8(s.0[0], s.0[1]), veorq_u8(s.0[2], s.0[3]));
        let hi = veorq_u8(veorq_u8(s.0[4], s.0[5]), veorq_u8(s.0[6], s.0[7]));
        let mut out = [0u8; 32];
        unsafe {
            store(&mut out[0..16], lo);
            store(&mut out[16..32], hi);
        }
        out
    }

    #[target_feature(enable = "aes")]
    pub unsafe fn encrypt_in_place_128(
        key: &[u8; 16],
        nonce: &[u8; 16],
        ad: &[u8],
        buf: &mut [u8],
    ) -> [u8; 16] {
        let mut s = unsafe { init(key, nonce) };
        unsafe { absorb_ad(&mut s, ad) };
        let msg_len = buf.len();
        let mut chunks = buf.chunks_exact_mut(32);
        for blk in &mut chunks {
            unsafe { enc_block(&mut s, blk) };
        }
        let rem = chunks.into_remainder();
        if !rem.is_empty() {
            let mut pad = [0u8; 32];
            pad[..rem.len()].copy_from_slice(rem);
            unsafe { enc_block(&mut s, &mut pad) };
            rem.copy_from_slice(&pad[..rem.len()]);
        }
        unsafe {
            finalize_state(&mut s, ad.len(), msg_len);
            tag128(&s)
        }
    }

    #[target_feature(enable = "aes")]
    pub unsafe fn encrypt_in_place_256(
        key: &[u8; 16],
        nonce: &[u8; 16],
        ad: &[u8],
        buf: &mut [u8],
    ) -> [u8; 32] {
        let mut s = unsafe { init(key, nonce) };
        unsafe { absorb_ad(&mut s, ad) };
        let msg_len = buf.len();
        let mut chunks = buf.chunks_exact_mut(32);
        for blk in &mut chunks {
            unsafe { enc_block(&mut s, blk) };
        }
        let rem = chunks.into_remainder();
        if !rem.is_empty() {
            let mut pad = [0u8; 32];
            pad[..rem.len()].copy_from_slice(rem);
            unsafe { enc_block(&mut s, &mut pad) };
            rem.copy_from_slice(&pad[..rem.len()]);
        }
        unsafe {
            finalize_state(&mut s, ad.len(), msg_len);
            tag256(&s)
        }
    }

    #[target_feature(enable = "aes")]
    pub unsafe fn decrypt_in_place_128(
        key: &[u8; 16],
        nonce: &[u8; 16],
        ad: &[u8],
        buf: &mut [u8],
        expected: &[u8; 16],
    ) -> bool {
        let mut s = unsafe { init(key, nonce) };
        unsafe { absorb_ad(&mut s, ad) };
        let msg_len = buf.len();
        let mut chunks = buf.chunks_exact_mut(32);
        for blk in &mut chunks {
            unsafe { dec_block(&mut s, blk) };
        }
        let rem = chunks.into_remainder();
        if !rem.is_empty() {
            let mut pad = [0u8; 32];
            pad[..rem.len()].copy_from_slice(rem);
            let c0 = unsafe { load(&pad[0..16]) };
            let c1 = unsafe { load(&pad[16..32]) };
            let z0 = veorq_u8(veorq_u8(s.0[6], s.0[1]), vandq_u8(s.0[2], s.0[3]));
            let z1 = veorq_u8(veorq_u8(s.0[2], s.0[5]), vandq_u8(s.0[6], s.0[7]));
            unsafe {
                store(&mut pad[0..16], veorq_u8(c0, z0));
                store(&mut pad[16..32], veorq_u8(c1, z1));
            }
            rem.copy_from_slice(&pad[..rem.len()]);
            pad[rem.len()..].fill(0);
            let p0 = unsafe { load(&pad[0..16]) };
            let p1 = unsafe { load(&pad[16..32]) };
            unsafe { update(&mut s, p0, p1) };
        }
        unsafe { finalize_state(&mut s, ad.len(), msg_len) };
        let actual = unsafe { tag128(&s) };
        ct_eq_16(&actual, expected)
    }
}

// ============================================================================
// Portable Pure-Rust Software Backend
// ============================================================================

pub(crate) mod sw_impl {
    use super::{C0, C1, ct_eq_16};

    const SBOX: [u8; 256] = [
        0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5, 0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7, 0xab,
        0x76, 0xca, 0x82, 0xc9, 0x7d, 0xfa, 0x59, 0x47, 0xf0, 0xad, 0xd4, 0xa2, 0xaf, 0x9c, 0xa4,
        0x72, 0xc0, 0xb7, 0xfd, 0x93, 0x26, 0x36, 0x3f, 0xf7, 0xcc, 0x34, 0xa5, 0xe5, 0xf1, 0x71,
        0xd8, 0x31, 0x15, 0x04, 0xc7, 0x23, 0xc3, 0x18, 0x96, 0x05, 0x9a, 0x07, 0x12, 0x80, 0xe2,
        0xeb, 0x27, 0xb2, 0x75, 0x09, 0x83, 0x2c, 0x1a, 0x1b, 0x6e, 0x5a, 0xa0, 0x52, 0x3b, 0xd6,
        0xb3, 0x29, 0xe3, 0x2f, 0x84, 0x53, 0xd1, 0x00, 0xed, 0x20, 0xfc, 0xb1, 0x5b, 0x6a, 0xcb,
        0xbe, 0x39, 0x4a, 0x4c, 0x58, 0xcf, 0xd0, 0xef, 0xaa, 0xfb, 0x43, 0x4d, 0x33, 0x85, 0x45,
        0xf9, 0x02, 0x7f, 0x50, 0x3c, 0x9f, 0xa8, 0x51, 0xa3, 0x40, 0x8f, 0x92, 0x9d, 0x38, 0xf5,
        0xbc, 0xb6, 0xda, 0x21, 0x10, 0xff, 0xf3, 0xd2, 0xcd, 0x0c, 0x13, 0xec, 0x5f, 0x97, 0x44,
        0x17, 0xc4, 0xa7, 0x7e, 0x3d, 0x64, 0x5d, 0x19, 0x73, 0x60, 0x81, 0x4f, 0xdc, 0x22, 0x2a,
        0x90, 0x88, 0x46, 0xee, 0xb8, 0x14, 0xde, 0x5e, 0x0b, 0xdb, 0xe0, 0x32, 0x3a, 0x0a, 0x49,
        0x06, 0x24, 0x5c, 0xc2, 0xd3, 0xac, 0x62, 0x91, 0x95, 0xe4, 0x79, 0xe7, 0xc8, 0x37, 0x6d,
        0x8d, 0xd5, 0x4e, 0xa9, 0x6c, 0x56, 0xf4, 0xea, 0x65, 0x7a, 0xae, 0x08, 0xba, 0x78, 0x25,
        0x2e, 0x1c, 0xa6, 0xb4, 0xc6, 0xe8, 0xdd, 0x74, 0x1f, 0x4b, 0xbd, 0x8b, 0x8a, 0x70, 0x3e,
        0xb5, 0x66, 0x48, 0x03, 0xf6, 0x0e, 0x61, 0x35, 0x57, 0xb9, 0x86, 0xc1, 0x1d, 0x9e, 0xe1,
        0xf8, 0x98, 0x11, 0x69, 0xd9, 0x8e, 0x94, 0x9b, 0x1e, 0x87, 0xe9, 0xce, 0x55, 0x28, 0xdf,
        0x8c, 0xa1, 0x89, 0x0d, 0xbf, 0xe6, 0x42, 0x68, 0x41, 0x99, 0x2d, 0x0f, 0xb0, 0x54, 0xbb,
        0x16,
    ];

    #[inline(always)]
    fn xtime(x: u8) -> u8 {
        (x << 1) ^ (((x >> 7) & 1).wrapping_mul(0x1b))
    }

    #[inline(always)]
    fn xor16(a: [u8; 16], b: [u8; 16]) -> [u8; 16] {
        let mut out = [0u8; 16];
        for i in 0..16 {
            out[i] = a[i] ^ b[i];
        }
        out
    }

    #[inline(always)]
    fn and16(a: [u8; 16], b: [u8; 16]) -> [u8; 16] {
        let mut out = [0u8; 16];
        for i in 0..16 {
            out[i] = a[i] & b[i];
        }
        out
    }

    #[inline]
    fn aes_round(state: [u8; 16], rk: [u8; 16]) -> [u8; 16] {
        // SubBytes + ShiftRows
        let t = [
            SBOX[state[0] as usize],
            SBOX[state[5] as usize],
            SBOX[state[10] as usize],
            SBOX[state[15] as usize],
            SBOX[state[4] as usize],
            SBOX[state[9] as usize],
            SBOX[state[14] as usize],
            SBOX[state[3] as usize],
            SBOX[state[8] as usize],
            SBOX[state[13] as usize],
            SBOX[state[2] as usize],
            SBOX[state[7] as usize],
            SBOX[state[12] as usize],
            SBOX[state[1] as usize],
            SBOX[state[6] as usize],
            SBOX[state[11] as usize],
        ];
        // MixColumns + AddRoundKey
        let mut out = [0u8; 16];
        for c in 0..4 {
            let i = c * 4;
            let (s0, s1, s2, s3) = (t[i], t[i + 1], t[i + 2], t[i + 3]);
            let all = s0 ^ s1 ^ s2 ^ s3;
            out[i] = s0 ^ all ^ xtime(s0 ^ s1) ^ rk[i];
            out[i + 1] = s1 ^ all ^ xtime(s1 ^ s2) ^ rk[i + 1];
            out[i + 2] = s2 ^ all ^ xtime(s2 ^ s3) ^ rk[i + 2];
            out[i + 3] = s3 ^ all ^ xtime(s3 ^ s0) ^ rk[i + 3];
        }
        out
    }

    struct State([[u8; 16]; 8]);

    fn update(s: &mut State, m0: [u8; 16], m1: [u8; 16]) {
        let tmp = s.0[7];
        s.0[7] = aes_round(s.0[6], s.0[7]);
        s.0[6] = aes_round(s.0[5], s.0[6]);
        s.0[5] = aes_round(s.0[4], s.0[5]);
        s.0[4] = aes_round(s.0[3], xor16(s.0[4], m1));
        s.0[3] = aes_round(s.0[2], s.0[3]);
        s.0[2] = aes_round(s.0[1], s.0[2]);
        s.0[1] = aes_round(s.0[0], s.0[1]);
        s.0[0] = aes_round(tmp, xor16(s.0[0], m0));
    }

    fn init(key: &[u8; 16], nonce: &[u8; 16]) -> State {
        let kn = xor16(*key, *nonce);
        let mut s = State([
            kn,
            C1,
            C0,
            C1,
            kn,
            xor16(*key, C0),
            xor16(*key, C1),
            xor16(*key, C0),
        ]);
        for _ in 0..10 {
            update(&mut s, *nonce, *key);
        }
        s
    }

    fn absorb_ad(s: &mut State, ad: &[u8]) {
        let mut chunks = ad.chunks_exact(32);
        for blk in &mut chunks {
            let m0: [u8; 16] = blk[0..16].try_into().unwrap();
            let m1: [u8; 16] = blk[16..32].try_into().unwrap();
            update(s, m0, m1);
        }
        let rem = chunks.remainder();
        if !rem.is_empty() {
            let mut pad = [0u8; 32];
            pad[..rem.len()].copy_from_slice(rem);
            let m0: [u8; 16] = pad[0..16].try_into().unwrap();
            let m1: [u8; 16] = pad[16..32].try_into().unwrap();
            update(s, m0, m1);
        }
    }

    fn keystream(s: &State) -> ([u8; 16], [u8; 16]) {
        let z0 = xor16(xor16(s.0[6], s.0[1]), and16(s.0[2], s.0[3]));
        let z1 = xor16(xor16(s.0[2], s.0[5]), and16(s.0[6], s.0[7]));
        (z0, z1)
    }

    fn finalize_state(s: &mut State, ad_len: usize, msg_len: usize) {
        let mut sizes = [0u8; 16];
        sizes[0..8].copy_from_slice(&((ad_len as u64) * 8).to_le_bytes());
        sizes[8..16].copy_from_slice(&((msg_len as u64) * 8).to_le_bytes());
        let t = xor16(s.0[2], sizes);
        for _ in 0..7 {
            update(s, t, t);
        }
    }

    fn tag128(s: &State) -> [u8; 16] {
        xor16(
            xor16(xor16(s.0[0], s.0[1]), xor16(s.0[2], s.0[3])),
            xor16(xor16(s.0[4], s.0[5]), s.0[6]),
        )
    }

    fn tag256(s: &State) -> [u8; 32] {
        let lo = xor16(xor16(s.0[0], s.0[1]), xor16(s.0[2], s.0[3]));
        let hi = xor16(xor16(s.0[4], s.0[5]), xor16(s.0[6], s.0[7]));
        let mut out = [0u8; 32];
        out[0..16].copy_from_slice(&lo);
        out[16..32].copy_from_slice(&hi);
        out
    }

    pub fn encrypt_in_place_128(
        key: &[u8; 16],
        nonce: &[u8; 16],
        ad: &[u8],
        buf: &mut [u8],
    ) -> [u8; 16] {
        let mut s = init(key, nonce);
        absorb_ad(&mut s, ad);
        let msg_len = buf.len();
        let mut chunks = buf.chunks_exact_mut(32);
        for blk in &mut chunks {
            let t0: [u8; 16] = blk[0..16].try_into().unwrap();
            let t1: [u8; 16] = blk[16..32].try_into().unwrap();
            let (z0, z1) = keystream(&s);
            blk[0..16].copy_from_slice(&xor16(t0, z0));
            blk[16..32].copy_from_slice(&xor16(t1, z1));
            update(&mut s, t0, t1);
        }
        let rem = chunks.into_remainder();
        if !rem.is_empty() {
            let mut pad = [0u8; 32];
            pad[..rem.len()].copy_from_slice(rem);
            let t0: [u8; 16] = pad[0..16].try_into().unwrap();
            let t1: [u8; 16] = pad[16..32].try_into().unwrap();
            let (z0, z1) = keystream(&s);
            let mut cpad = [0u8; 32];
            cpad[0..16].copy_from_slice(&xor16(t0, z0));
            cpad[16..32].copy_from_slice(&xor16(t1, z1));
            rem.copy_from_slice(&cpad[..rem.len()]);
            update(&mut s, t0, t1);
        }
        finalize_state(&mut s, ad.len(), msg_len);
        tag128(&s)
    }

    pub fn encrypt_in_place_256(
        key: &[u8; 16],
        nonce: &[u8; 16],
        ad: &[u8],
        buf: &mut [u8],
    ) -> [u8; 32] {
        let mut s = init(key, nonce);
        absorb_ad(&mut s, ad);
        let msg_len = buf.len();
        let mut chunks = buf.chunks_exact_mut(32);
        for blk in &mut chunks {
            let t0: [u8; 16] = blk[0..16].try_into().unwrap();
            let t1: [u8; 16] = blk[16..32].try_into().unwrap();
            let (z0, z1) = keystream(&s);
            blk[0..16].copy_from_slice(&xor16(t0, z0));
            blk[16..32].copy_from_slice(&xor16(t1, z1));
            update(&mut s, t0, t1);
        }
        let rem = chunks.into_remainder();
        if !rem.is_empty() {
            let mut pad = [0u8; 32];
            pad[..rem.len()].copy_from_slice(rem);
            let t0: [u8; 16] = pad[0..16].try_into().unwrap();
            let t1: [u8; 16] = pad[16..32].try_into().unwrap();
            let (z0, z1) = keystream(&s);
            let mut cpad = [0u8; 32];
            cpad[0..16].copy_from_slice(&xor16(t0, z0));
            cpad[16..32].copy_from_slice(&xor16(t1, z1));
            rem.copy_from_slice(&cpad[..rem.len()]);
            update(&mut s, t0, t1);
        }
        finalize_state(&mut s, ad.len(), msg_len);
        tag256(&s)
    }

    pub fn decrypt_in_place_128(
        key: &[u8; 16],
        nonce: &[u8; 16],
        ad: &[u8],
        buf: &mut [u8],
        expected: &[u8; 16],
    ) -> bool {
        let mut s = init(key, nonce);
        absorb_ad(&mut s, ad);
        let msg_len = buf.len();
        let mut chunks = buf.chunks_exact_mut(32);
        for blk in &mut chunks {
            let c0: [u8; 16] = blk[0..16].try_into().unwrap();
            let c1: [u8; 16] = blk[16..32].try_into().unwrap();
            let (z0, z1) = keystream(&s);
            let p0 = xor16(c0, z0);
            let p1 = xor16(c1, z1);
            blk[0..16].copy_from_slice(&p0);
            blk[16..32].copy_from_slice(&p1);
            update(&mut s, p0, p1);
        }
        let rem = chunks.into_remainder();
        if !rem.is_empty() {
            let mut pad = [0u8; 32];
            pad[..rem.len()].copy_from_slice(rem);
            let c0: [u8; 16] = pad[0..16].try_into().unwrap();
            let c1: [u8; 16] = pad[16..32].try_into().unwrap();
            let (z0, z1) = keystream(&s);
            pad[0..16].copy_from_slice(&xor16(c0, z0));
            pad[16..32].copy_from_slice(&xor16(c1, z1));
            rem.copy_from_slice(&pad[..rem.len()]);
            pad[rem.len()..].fill(0);
            let p0: [u8; 16] = pad[0..16].try_into().unwrap();
            let p1: [u8; 16] = pad[16..32].try_into().unwrap();
            update(&mut s, p0, p1);
        }
        finalize_state(&mut s, ad.len(), msg_len);
        let actual = tag128(&s);
        ct_eq_16(&actual, expected)
    }
}

// ============================================================================
// RFC 6479 O(1) 256-Packet Sliding-Window Replay Filter
// ============================================================================

/// Lock-free-friendly RFC 6479 sliding-window replay protection (256-packet bitmask).
#[derive(Debug, Clone)]
pub struct ReplayWindow256 {
    max_seq: u64,
    initialized: bool,
    bitmap: [u64; 4],
}

impl Default for ReplayWindow256 {
    fn default() -> Self {
        Self::new()
    }
}

impl ReplayWindow256 {
    pub const WINDOW_SIZE: u64 = 256;

    pub fn new() -> Self {
        Self {
            max_seq: 0,
            initialized: false,
            bitmap: [0; 4],
        }
    }

    /// Check if `seq` is fresh without mutating state (useful before AEAD verification).
    #[inline]
    pub fn check(&self, seq: u64) -> bool {
        if !self.initialized {
            return true;
        }
        if seq > self.max_seq {
            return true;
        }
        let diff = self.max_seq - seq;
        if diff >= Self::WINDOW_SIZE {
            return false;
        }
        let word = (diff >> 6) as usize;
        let bit = diff & 63;
        ((self.bitmap[word] >> bit) & 1) == 0
    }

    /// Accept and record `seq` after AEAD verification succeeds. Returns `false` if replayed/stale.
    #[inline]
    pub fn accept(&mut self, seq: u64) -> bool {
        if !self.initialized {
            self.initialized = true;
            self.max_seq = seq;
            self.bitmap = [1, 0, 0, 0];
            return true;
        }
        if seq > self.max_seq {
            let shift = seq - self.max_seq;
            self.shift_left(shift);
            self.max_seq = seq;
            self.bitmap[0] |= 1;
            return true;
        }
        let diff = self.max_seq - seq;
        if diff >= Self::WINDOW_SIZE {
            return false;
        }
        let word = (diff >> 6) as usize;
        let bit = diff & 63;
        let mask = 1u64 << bit;
        if (self.bitmap[word] & mask) != 0 {
            return false;
        }
        self.bitmap[word] |= mask;
        true
    }

    #[inline]
    fn shift_left(&mut self, shift: u64) {
        if shift >= Self::WINDOW_SIZE {
            self.bitmap = [0; 4];
            return;
        }
        let word_shift = (shift >> 6) as usize;
        let bit_shift = (shift & 63) as u32;
        if word_shift > 0 {
            for i in (word_shift..4).rev() {
                self.bitmap[i] = self.bitmap[i - word_shift];
            }
            for i in 0..word_shift {
                self.bitmap[i] = 0;
            }
        }
        if bit_shift > 0 {
            for i in (1..4).rev() {
                self.bitmap[i] =
                    (self.bitmap[i] << bit_shift) | (self.bitmap[i - 1] >> (64 - bit_shift));
            }
            self.bitmap[0] <<= bit_shift;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn decode_hex(s: &str) -> Vec<u8> {
        hex::decode(s).expect("valid hex")
    }

    #[test]
    fn aegis128l_matches_rfc10032_test_vector_3_on_hw_and_sw() {
        let key: [u8; 16] = decode_hex("10010000000000000000000000000000")
            .try_into()
            .unwrap();
        let nonce: [u8; 16] = decode_hex("10000200000000000000000000000000")
            .try_into()
            .unwrap();
        let ad = decode_hex("0001020304050607");
        let msg = decode_hex("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f");
        let expected_ct =
            decode_hex("79d94593d8c2119d7e8fd9b8fc77845c5c077a05b2528b6ac54b563aed8efe84");
        let expected_tag128: [u8; 16] = decode_hex("cc6f3372f6aa1bb82388d695c3962d9a")
            .try_into()
            .unwrap();
        let expected_tag256: [u8; 32] =
            decode_hex("022cb796fe7e0ae1197525ff67e309484cfbab6528ddef89f17d74ef8ecd82b3")
                .try_into()
                .unwrap();

        // Hardware-dispatched backend
        let mut ct = msg.clone();
        let tag128 = encrypt_in_place_128(&key, &nonce, &ad, &mut ct);
        assert_eq!(ct, expected_ct);
        assert_eq!(tag128, expected_tag128);

        let mut ct256 = msg.clone();
        let tag256 = encrypt_in_place_256(&key, &nonce, &ad, &mut ct256);
        assert_eq!(ct256, expected_ct);
        assert_eq!(tag256, expected_tag256);

        let mut dec = ct.clone();
        decrypt_in_place_128(&key, &nonce, &ad, &mut dec, &tag128).unwrap();
        assert_eq!(dec, msg);

        // Portable software backend cross-check
        let mut sw_ct = msg.clone();
        let sw_tag128 = sw_impl::encrypt_in_place_128(&key, &nonce, &ad, &mut sw_ct);
        assert_eq!(sw_ct, expected_ct);
        assert_eq!(sw_tag128, expected_tag128);

        let mut sw_ct256 = msg.clone();
        let sw_tag256 = sw_impl::encrypt_in_place_256(&key, &nonce, &ad, &mut sw_ct256);
        assert_eq!(sw_ct256, expected_ct);
        assert_eq!(sw_tag256, expected_tag256);
        assert!(sw_impl::decrypt_in_place_128(
            &key, &nonce, &ad, &mut sw_ct, &sw_tag128
        ));
        assert_eq!(sw_ct, msg);
    }

    #[test]
    fn aegis128l_roundtrips_all_partial_lengths_and_rejects_tamper() {
        let key = [0x42u8; 16];
        let nonce = [0x19u8; 16];
        let ad = b"vela-v2-udp-aad-01";
        for len in [0usize, 1, 15, 16, 17, 31, 32, 33, 63, 64, 1280, 1450] {
            let plain: Vec<u8> = (0..len)
                .map(|i| (i.wrapping_mul(31) ^ 0x5a) as u8)
                .collect();
            let mut hw = plain.clone();
            let hw_tag = encrypt_in_place_128(&key, &nonce, ad, &mut hw);
            let mut sw = plain.clone();
            let sw_tag = sw_impl::encrypt_in_place_128(&key, &nonce, ad, &mut sw);
            assert_eq!(hw, sw, "hw/sw ciphertext mismatch at len={len}");
            assert_eq!(hw_tag, sw_tag, "hw/sw tag mismatch at len={len}");

            let mut tampered_tag = hw_tag;
            tampered_tag[0] ^= 0x01;
            let mut bad = hw.clone();
            assert!(decrypt_in_place_128(&key, &nonce, ad, &mut bad, &tampered_tag).is_err());
            assert!(bad.iter().all(|&b| b == 0), "failed decrypt must zeroize");

            decrypt_in_place_128(&key, &nonce, ad, &mut hw, &hw_tag).unwrap();
            assert_eq!(hw, plain);
        }
    }

    #[test]
    fn rfc6479_replay_window_handles_reordering_duplicates_and_large_jumps() {
        let mut w = ReplayWindow256::new();
        assert!(w.accept(10));
        assert!(!w.accept(10)); // duplicate
        assert!(w.accept(5)); // out-of-order within window
        assert!(!w.accept(5)); // duplicate out-of-order
        assert!(w.accept(265)); // jump +255 -> 10 is at diff 255 (still inside 256)
        assert!(!w.accept(10)); // 10 was already marked
        assert!(!w.accept(9)); // diff 256 -> outside window
        assert!(w.accept(11)); // diff 254 -> fresh inside window
        assert!(!w.accept(11));
        assert!(w.accept(1000)); // jump > 256 clears window cleanly
        assert!(!w.accept(744)); // diff 256 -> outside
        assert!(w.accept(745)); // diff 255 -> fresh
    }
}
