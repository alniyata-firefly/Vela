//! Pure-Rust TLS 1.3 uTLS & REALITY anti-censorship transport for Vela.
//!
//! Provides:
//! - Browser-accurate TLS 1.3 `ClientHello` synthesis (`Chrome`, `Firefox`, `Safari`, `Random`)
//!   with GREASE, extension ordering/permutation, X25519 + P-256 key shares, ALPS, and padding;
//! - REALITY X25519 ECDH + AES-GCM `SessionId` mutual authentication bound to the exact
//!   `ClientHello` bytes as AAD, plus `HMAC-SHA512` temporary Ed25519 certificate verification;
//! - Anti-replay timed `SessionId` cache and bounded transparent fallback proxying to `dest`
//!   so active probes / browsers receive the real target website;
//! - RFC 8446 Section 5.4 random inner zero-padding to obfuscate small packet & TLS-in-TLS lengths.

pub mod aegis128l;
pub mod anchor_hash;
pub mod config;
pub mod copa_sched;
pub mod crypto;
pub mod error;
pub mod front_obfs;
pub mod ktls;
pub mod l3_tunnel;
pub mod streaming_fec;
pub mod tls13;
pub mod utls;

pub use anchor_hash::AnchorHash;

pub use config::{
    FingerprintProfile, RealityClientConfig, RealityKeypair, RealityServerConfig, decode_key_32,
    decode_short_id,
};
pub use error::{RealityError, Result};
pub use ktls::KtlsActivation;
pub use l3_tunnel::{
    L3FrameFlags, L3InboundPacket, NativeL3ClientPool, NativeL3EndpointTarget, NativeL3ExitServer,
    NativeL4Stream, NativeL4Target, NativeV2EndpointStats, UDP_FEC_DISABLED,
    android_primary_network_handle, notify_underlay_network_changed, rewrite_l3_dst_ip,
    rewrite_l3_src_ip, set_android_primary_network_handle,
};
pub use tls13::{
    RealityServerAccept, RealityServerState, RealityStream, ReplayCache, accept_reality,
    connect_reality, run_fallback_proxy,
};
pub use utls::{
    BuiltClientHello, ParsedClientHello, build_reality_client_hello, parse_client_hello,
};
