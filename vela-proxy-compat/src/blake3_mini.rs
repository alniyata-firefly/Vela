//! Self-contained pure-Rust BLAKE3 `derive_key` / hash implementation for Shadowsocks 2022
//! (`2022-blake3-aes-128-gcm`, `2022-blake3-aes-256-gcm`, `2022-blake3-chacha20-poly1305`).

const IV: [u32; 8] = [
    0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A, 0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19,
];

const MSG_PERM: [usize; 16] = [2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8];

const CHUNK_START: u32 = 1 << 0;
const CHUNK_END: u32 = 1 << 1;
const ROOT: u32 = 1 << 3;
const DERIVE_KEY_CONTEXT: u32 = 1 << 5;
const DERIVE_KEY_MATERIAL: u32 = 1 << 6;

fn g(state: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize, mx: u32, my: u32) {
    state[a] = state[a].wrapping_add(state[b]).wrapping_add(mx);
    state[d] = (state[d] ^ state[a]).rotate_right(16);
    state[c] = state[c].wrapping_add(state[d]);
    state[b] = (state[b] ^ state[c]).rotate_right(12);
    state[a] = state[a].wrapping_add(state[b]).wrapping_add(my);
    state[d] = (state[d] ^ state[a]).rotate_right(8);
    state[c] = state[c].wrapping_add(state[d]);
    state[b] = (state[b] ^ state[c]).rotate_right(7);
}

fn round(state: &mut [u32; 16], m: &[u32; 16]) {
    g(state, 0, 4, 8, 12, m[0], m[1]);
    g(state, 1, 5, 9, 13, m[2], m[3]);
    g(state, 2, 6, 10, 14, m[4], m[5]);
    g(state, 3, 7, 11, 15, m[6], m[7]);
    g(state, 0, 5, 10, 15, m[8], m[9]);
    g(state, 1, 6, 11, 12, m[10], m[11]);
    g(state, 2, 7, 8, 13, m[12], m[13]);
    g(state, 3, 4, 9, 14, m[14], m[15]);
}

fn permute(m: &mut [u32; 16]) {
    let mut out = [0u32; 16];
    for i in 0..16 {
        out[i] = m[MSG_PERM[i]];
    }
    *m = out;
}

fn compress(
    cv: &[u32; 8],
    block_words: &[u32; 16],
    counter: u64,
    block_len: u32,
    flags: u32,
) -> [u32; 16] {
    let mut state = [
        cv[0],
        cv[1],
        cv[2],
        cv[3],
        cv[4],
        cv[5],
        cv[6],
        cv[7],
        IV[0],
        IV[1],
        IV[2],
        IV[3],
        counter as u32,
        (counter >> 32) as u32,
        block_len,
        flags,
    ];
    let mut m = *block_words;
    for r in 0..7 {
        round(&mut state, &m);
        if r < 6 {
            permute(&mut m);
        }
    }
    for i in 0..8 {
        state[i] ^= state[i + 8];
        state[i + 8] ^= cv[i];
    }
    state
}

fn hash_single_chunk(key_words: &[u32; 8], input: &[u8], base_flags: u32) -> [u32; 8] {
    assert!(
        input.len() <= 1024,
        "single-chunk helper supports <= 1024 bytes"
    );
    let mut cv = *key_words;
    let total_blocks = (input.len().max(1) + 63) / 64;
    for idx in 0..total_blocks {
        let start = idx * 64;
        let end = (start + 64).min(input.len());
        let slice = &input[start..end];
        let mut block = [0u8; 64];
        block[..slice.len()].copy_from_slice(slice);
        let mut words = [0u32; 16];
        for i in 0..16 {
            words[i] = u32::from_le_bytes([
                block[i * 4],
                block[i * 4 + 1],
                block[i * 4 + 2],
                block[i * 4 + 3],
            ]);
        }
        let mut flags = base_flags;
        if idx == 0 {
            flags |= CHUNK_START;
        }
        if idx + 1 == total_blocks {
            flags |= CHUNK_END | ROOT;
        }
        let out = compress(&cv, &words, 0, slice.len() as u32, flags);
        cv.copy_from_slice(&out[..8]);
    }
    cv
}

/// Official BLAKE3 unkeyed hash (single-chunk <= 1024 bytes).
pub fn hash(input: &[u8]) -> [u8; 32] {
    let words = hash_single_chunk(&IV, input, 0);
    let mut out = [0u8; 32];
    for (i, w) in words.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&w.to_le_bytes());
    }
    out
}

/// Official BLAKE3 `derive_key(context, key_material)` producing 32 bytes.
pub fn derive_key(context: &str, key_material: &[u8]) -> [u8; 32] {
    let context_key = hash_single_chunk(&IV, context.as_bytes(), DERIVE_KEY_CONTEXT);
    let derived = hash_single_chunk(&context_key, key_material, DERIVE_KEY_MATERIAL);
    let mut out = [0u8; 32];
    for (i, w) in derived.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&w.to_le_bytes());
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matches_official_blake3_vectors() {
        // Official BLAKE3 empty-input hash test vector (BLAKE3-team/BLAKE3 test_vectors.json)
        assert_eq!(
            vela_routing::hex_encode(&hash(b"")),
            "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262"
        );
        // Official BLAKE3 "abc" test vector
        assert_eq!(
            vela_routing::hex_encode(&hash(b"abc")),
            "6437b3ac38465133ffb63b75273a8db548c558465d79db03fd359c6cd5bd9d85"
        );
        // Deterministic KDF check (different contexts / key material produce distinct 32-byte keys)
        let k1 = derive_key("shadowsocks 2022 session subkey", b"test-psk-and-salt");
        let k2 = derive_key("shadowsocks 2022 session subkey", b"other-psk-and-salt");
        let k3 = derive_key("other context", b"test-psk-and-salt");
        assert_ne!(k1, k2);
        assert_ne!(k1, k3);
    }
}
