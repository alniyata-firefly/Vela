//! Unified routing, policy groups, sing-box-style DNS router, FakeIP pool,
//! first-packet sniffer, and client-side pure-L3 FakeIP NAT for Vela.

pub mod dns;
pub mod fakeip_l3_nat;
pub mod model;
pub mod policy_router;
pub mod probe;
pub mod rules;
pub mod sniffer;

pub use dns::{DnsRouter, DnsUpstreamResolver, FakeIpPool, MagicDnsUpstream};
pub use fakeip_l3_nat::{FakeIpL3Nat, L3RewriteAction};
pub use model::*;
pub use policy_router::{
    ConnectionGuard, ConnectionRecord, EndpointHealth, EndpointRuntimeSnapshot, FastPolicyDecision,
    GroupRuntimeSnapshot, PolicyDecision, PolicyRouter, ProxyRuntimeSnapshot, TrafficCounters,
};
pub use probe::{EndpointProber, ProbeResult, ProbeScheduler};
pub use rules::{
    BpfIpPolicyPlan, BuiltinBypassContext, CompiledRuleEngine, CompiledRuleSet,
    DEFAULT_MAX_RULESET_BYTES, IpOffloadRule, RouteEvalOptions, RuleMatchResult, RuleSetData,
    verify_sha256,
};
pub use sniffer::{SniffResult, SniffedProtocol, sniff_ip_packet};
