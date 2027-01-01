//! Optional Clash / sing-box compatibility layer for Vela (`proxy-compat` feature).
//!
//! Strictly decoupled from Vela's pure-L3 native mesh and `proxy_exit` paths:
//! - `subscription`: Clash YAML, sing-box JSON, Base64 URI list, and single URI parser
//! - `transport`: Orthogonal TCP / TLS / REALITY / WebSocket / HTTPUpgrade / gRPC dialers
//! - `outbound`: VLESS, Trojan, Shadowsocks (AEAD + 2022-BLAKE3), and Direct outbounds
//! - `stack` (optional feature): On-demand `smoltcp` L3->L4 TCP/UDP terminator for TUN packets

pub mod blake3_mini;
pub mod mixed_inbound;
pub mod outbound;
pub mod quic_outbound;
#[cfg(feature = "stack")]
pub mod stack;
pub mod subscription;
pub mod transport;
pub mod vmess;

pub use mixed_inbound::{MeshStreamDialer, MixedInboundServer};
pub use outbound::{CompatEndpointProber, ExternalOutboundDialer, TargetAddr};
#[cfg(feature = "stack")]
pub use stack::{CompatNetStack, CompatStackConfig};
pub use subscription::{
    ParsedSubscriptionRule, SubscriptionParseOptions, SubscriptionParseResult,
    apply_subscription_to_bundle, parse_rules_text, parse_subscription,
};
pub use transport::{BoxedTransport, TransportDialer, TransportStream};
