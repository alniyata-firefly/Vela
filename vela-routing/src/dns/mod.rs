//! Unified sing-box 1.12+ style DNS router (`magic_dns` | `local` | `udp`/`tls`/`https` | `fakeip` | `reject` | `predefined`).

pub mod fakeip;
pub mod router;

pub use fakeip::FakeIpPool;
pub use router::{
    DnsRouter, DnsUpstreamResolver, MagicDnsUpstream, build_ip_response_from_query,
    build_query_wire, extract_response_ips, invalidate_all_dns_router_caches, parse_query_domain,
};
