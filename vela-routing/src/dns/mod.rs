//! Unified sing-box 1.12+ style DNS router (`magic_dns` | `local` | `udp`/`tls`/`https` | `fakeip` | `reject` | `predefined`).

pub mod fakeip;
pub mod router;

pub use fakeip::FakeIpPool;
pub use router::{DnsRouter, DnsUpstreamResolver, MagicDnsUpstream};
