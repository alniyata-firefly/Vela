//! Data model for Vela unified mesh + native proxy_exit + external proxy policy.

use std::collections::BTreeMap;
use std::net::IpAddr;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MemberRole {
    #[default]
    Mesh,
    ProxyExit,
    Gateway,
}

impl MemberRole {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Mesh => "mesh",
            Self::ProxyExit => "proxy_exit",
            Self::Gateway => "gateway",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        match value.trim().to_ascii_lowercase().as_str() {
            "mesh" | "" => Some(Self::Mesh),
            "proxy_exit" | "proxy-exit" => Some(Self::ProxyExit),
            "gateway" => Some(Self::Gateway),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProxyIsolationMode {
    #[default]
    ProxyOnly,
    MeshAndProxy,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RoutingMode {
    #[default]
    MeshOnly,
    SmartRule,
    GlobalProxy,
}

impl RoutingMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::MeshOnly => "mesh_only",
            Self::SmartRule => "smart_rule",
            Self::GlobalProxy => "global_proxy",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        match value.trim().to_ascii_lowercase().as_str() {
            "mesh_only" | "mesh-only" | "direct" => Some(Self::MeshOnly),
            "smart_rule" | "smart-rule" | "rule" => Some(Self::SmartRule),
            "global_proxy" | "global-proxy" | "global" => Some(Self::GlobalProxy),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OutboundKind {
    Mesh,
    VelaNative,
    External,
    Direct,
    Reject,
}

impl OutboundKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Mesh => "mesh",
            Self::VelaNative => "vela_native",
            Self::External => "external",
            Self::Direct => "direct",
            Self::Reject => "reject",
        }
    }
}

/// Transport layer parameters for external L4 proxy outbounds (orthogonal to protocol).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct TransportSpec {
    /// "tcp" | "ws" | "grpc" | "httpupgrade" | "quic"
    pub network: String,
    pub tls: bool,
    pub server_name: Option<String>,
    pub alpn: Vec<String>,
    pub skip_cert_verify: bool,
    pub reality_public_key: Option<String>,
    pub reality_short_id: Option<String>,
    pub fingerprint: Option<String>,
    pub ws_path: Option<String>,
    pub ws_headers: BTreeMap<String, String>,
    pub grpc_service_name: Option<String>,
}

/// Protocol-layer specification for external L4 proxy outbounds.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "protocol", rename_all = "snake_case")]
pub enum ProtocolSpec {
    Vless {
        uuid: String,
        #[serde(default)]
        flow: Option<String>,
    },
    Trojan {
        password: String,
    },
    Shadowsocks {
        method: String,
        password: String,
    },
    Vmess {
        uuid: String,
        #[serde(default)]
        alter_id: u16,
        #[serde(default)]
        security: String,
    },
    Hysteria2 {
        password: String,
        #[serde(default)]
        obfs: Option<String>,
        #[serde(default)]
        obfs_password: Option<String>,
        #[serde(default)]
        up_mbps: Option<u32>,
        #[serde(default)]
        down_mbps: Option<u32>,
    },
    Tuic {
        uuid: String,
        password: String,
        #[serde(default)]
        congestion_control: Option<String>,
    },
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExternalOutboundConfig {
    pub server: String,
    pub port: u16,
    #[serde(default)]
    pub transport: TransportSpec,
    pub protocol: ProtocolSpec,
    #[serde(default)]
    pub udp: bool,
}

/// Direct pure-L3 REALITY outbound configuration for a standalone Vela native proxy exit.
/// Runs as a first-class L3 outbound without creating a second mesh instance or virtual subnet.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct NativeL3OutboundConfig {
    pub public_endpoints: Vec<String>,
    pub reality_public_key: String,
    pub reality_short_id: String,
    #[serde(default = "default_native_sni")]
    pub reality_sni: String,
    #[serde(default = "default_native_port")]
    pub reality_listen_port: u16,
    #[serde(default = "default_native_lanes")]
    pub parallel_lanes: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fingerprint: Option<String>,
}

fn default_native_sni() -> String {
    "www.microsoft.com".to_owned()
}

fn default_native_port() -> u16 {
    443
}

fn default_native_lanes() -> u32 {
    2
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OutboundEndpointSpec {
    pub id: String,
    pub name: String,
    pub kind: OutboundKind,
    #[serde(default)]
    pub region: String,
    #[serde(default)]
    pub tags: Vec<String>,
    /// Legacy/optional mesh peer IP hint for in-mesh exit nodes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub native_peer_ip: Option<IpAddr>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub native_member_id: Option<String>,
    /// Standalone direct REALITY-L3 outbound config (zero mesh coupling, zero second TUN IP).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub native_l3: Option<NativeL3OutboundConfig>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub external: Option<ExternalOutboundConfig>,
    #[serde(default = "default_weight")]
    pub weight: u16,
    #[serde(default = "default_true")]
    pub enabled: bool,
}

fn default_weight() -> u16 {
    1
}

fn default_true() -> bool {
    true
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PolicyGroupKind {
    #[default]
    Select,
    UrlTest,
    Fallback,
    LoadBalance,
}

impl PolicyGroupKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Select => "select",
            Self::UrlTest => "url_test",
            Self::Fallback => "fallback",
            Self::LoadBalance => "load_balance",
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct PolicyGroupFilter {
    pub kinds: Vec<OutboundKind>,
    pub regions: Vec<String>,
    pub include_tags: Vec<String>,
    pub exclude_tags: Vec<String>,
    pub include_regex: Option<String>,
    pub exclude_regex: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyGroupSpec {
    pub name: String,
    pub kind: PolicyGroupKind,
    /// Ordered static candidates (endpoint IDs or nested group names).
    #[serde(default)]
    pub candidates: Vec<String>,
    /// Dynamic filter to automatically enroll matching endpoints without hardcoding names.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub filter: Option<PolicyGroupFilter>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_target: Option<String>,
    #[serde(default = "default_probe_url")]
    pub probe_url: String,
    #[serde(default = "default_probe_interval_secs")]
    pub probe_interval_secs: u64,
    /// Switch immediately when latency >= threshold (default 200ms).
    #[serde(default = "default_latency_threshold_ms")]
    pub latency_threshold_ms: u32,
    /// Tolerance delta for url-test hysteresis (0 = switch immediately without hold time).
    #[serde(default)]
    pub tolerance_ms: u32,
    /// Region priority ordering (e.g. ["HK", "TW", "JP"]); earlier regions win on recovery.
    #[serde(default)]
    pub region_priority: Vec<String>,
}

pub fn default_probe_url() -> String {
    "https://www.google.com/generate_204".to_owned()
}

pub fn default_probe_interval_secs() -> u64 {
    300
}

pub fn default_latency_threshold_ms() -> u32 {
    200
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum RuleCondition {
    Domain { values: Vec<String> },
    DomainSuffix { values: Vec<String> },
    DomainKeyword { values: Vec<String> },
    DomainRegex { pattern: String },
    IpCidr { values: Vec<String> },
    DstPort { ports: Vec<String> },
    Protocol { values: Vec<String> },
    RuleSet { tags: Vec<String> },
    ProcessName { values: Vec<String> },
    AppPackage { values: Vec<String> },
    MatchAll,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuleSpec {
    pub id: String,
    #[serde(default)]
    pub name: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
    pub condition: RuleCondition,
    /// Target group name, endpoint ID, "DIRECT", "REJECT", or "MESH".
    pub target: String,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RuleSetFormat {
    #[default]
    SrsBinary,
    PlainDomain,
    PlainIpCidr,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuleSetSpec {
    pub tag: String,
    #[serde(default)]
    pub format: RuleSetFormat,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    #[serde(default = "default_ruleset_update_secs")]
    pub update_interval_secs: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
}

fn default_ruleset_update_secs() -> u64 {
    86_400
}

/// sing-box 1.12+ style unified DNS server specification.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DnsGroupStrategy {
    /// Query all member servers concurrently and return the first valid response.
    #[default]
    Race,
    /// Query member servers sequentially and fail over on error or SERVFAIL/REFUSED.
    Fallback,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum DnsServerSpec {
    MagicDns {
        tag: String,
        #[serde(default = "default_true")]
        accept_search_domain: bool,
    },
    Local {
        tag: String,
    },
    Udp {
        tag: String,
        server: String,
        #[serde(default = "default_dns_port")]
        server_port: u16,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        detour: Option<String>,
    },
    Tls {
        tag: String,
        server: String,
        #[serde(default = "default_dot_port")]
        server_port: u16,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        detour: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        domain_resolver: Option<String>,
    },
    Https {
        tag: String,
        server: String,
        #[serde(default = "default_https_port")]
        server_port: u16,
        #[serde(default = "default_doh_path")]
        path: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        detour: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        domain_resolver: Option<String>,
    },
    FakeIp {
        tag: String,
        #[serde(default = "default_fakeip_v4")]
        inet4_range: String,
        #[serde(default = "default_fakeip_v6")]
        inet6_range: String,
        #[serde(default = "default_fakeip_ttl")]
        ttl_secs: u32,
    },
    Reject {
        tag: String,
    },
    Predefined {
        tag: String,
        #[serde(default)]
        records: BTreeMap<String, Vec<IpAddr>>,
    },
    Group {
        tag: String,
        #[serde(default)]
        servers: Vec<String>,
        #[serde(default)]
        strategy: DnsGroupStrategy,
    },
}

impl DnsServerSpec {
    pub fn tag(&self) -> &str {
        match self {
            Self::MagicDns { tag, .. }
            | Self::Local { tag }
            | Self::Udp { tag, .. }
            | Self::Tls { tag, .. }
            | Self::Https { tag, .. }
            | Self::FakeIp { tag, .. }
            | Self::Reject { tag }
            | Self::Predefined { tag, .. }
            | Self::Group { tag, .. } => tag,
        }
    }
}

fn default_dns_port() -> u16 {
    53
}
fn default_dot_port() -> u16 {
    853
}
fn default_https_port() -> u16 {
    443
}
fn default_doh_path() -> String {
    "/dns-query".to_owned()
}
pub fn default_fakeip_v4() -> String {
    "198.18.0.0/15".to_owned()
}
pub fn default_fakeip_v6() -> String {
    "fc00:f853:ccd:e793::/64".to_owned()
}
fn default_fakeip_ttl() -> u32 {
    5
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DnsAction {
    #[default]
    Route,
    Reject,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DnsRuleSpec {
    #[serde(default)]
    pub id: String,
    #[serde(default)]
    pub domains: Vec<String>,
    #[serde(default)]
    pub domain_suffixes: Vec<String>,
    #[serde(default)]
    pub domain_keywords: Vec<String>,
    #[serde(default)]
    pub rule_sets: Vec<String>,
    /// Optional query types filter, e.g. ["A", "AAAA"]. Empty means all query types.
    #[serde(default)]
    pub query_types: Vec<String>,
    #[serde(default)]
    pub action: DnsAction,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub server: Option<String>,
    /// Response anti-poisoning validation: if response IPs do NOT match these rule-sets/CIDRs, fall through.
    #[serde(default)]
    pub expect_response_cidrs: Vec<String>,
    #[serde(default)]
    pub expect_response_rule_sets: Vec<String>,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DnsMode {
    /// Native DNS resolution returning real IPs (Clash `redir-host` / sing-box real-IP + reverse_mapping).
    #[default]
    RealIp,
    /// Synthetic FakeIP allocation for rules targeting `fake_ip` servers (Clash `fake-ip` / sing-box fakeip).
    FakeIp,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct DnsConfigSpec {
    pub enabled: bool,
    pub mode: DnsMode,
    pub hijack_port_53: bool,
    pub reverse_mapping: bool,
    pub store_fakeip: bool,
    pub servers: Vec<DnsServerSpec>,
    pub rules: Vec<DnsRuleSpec>,
    pub final_server: String,
    /// Built-in default upstream tag for bootstrap resolution of tunnel/DNS domains.
    pub default_domain_resolver: String,
}

impl Default for DnsConfigSpec {
    fn default() -> Self {
        Self {
            enabled: true,
            mode: DnsMode::RealIp,
            hijack_port_53: true,
            reverse_mapping: true,
            store_fakeip: true,
            servers: vec![
                DnsServerSpec::MagicDns {
                    tag: "magic-dns".to_owned(),
                    accept_search_domain: true,
                },
                DnsServerSpec::Local {
                    tag: "direct-dns".to_owned(),
                },
                DnsServerSpec::Https {
                    tag: "remote-dns".to_owned(),
                    server: "dns.google".to_owned(),
                    server_port: 443,
                    path: "/dns-query".to_owned(),
                    detour: Some("PROXY".to_owned()),
                    domain_resolver: Some("direct-dns".to_owned()),
                },
                DnsServerSpec::FakeIp {
                    tag: "fakeip".to_owned(),
                    inet4_range: default_fakeip_v4(),
                    inet6_range: default_fakeip_v6(),
                    ttl_secs: default_fakeip_ttl(),
                },
                DnsServerSpec::Reject {
                    tag: "reject".to_owned(),
                },
            ],
            rules: vec![
                DnsRuleSpec {
                    id: "builtin-direct-cn".to_owned(),
                    domains: Vec::new(),
                    domain_suffixes: vec![
                        "lan".to_owned(),
                        "local".to_owned(),
                        "home.arpa".to_owned(),
                    ],
                    domain_keywords: Vec::new(),
                    rule_sets: vec!["geosite-cn".to_owned()],
                    query_types: Vec::new(),
                    action: DnsAction::Route,
                    server: Some("direct-dns".to_owned()),
                    expect_response_cidrs: Vec::new(),
                    expect_response_rule_sets: Vec::new(),
                },
                DnsRuleSpec {
                    id: "builtin-ad-reject".to_owned(),
                    domains: Vec::new(),
                    domain_suffixes: Vec::new(),
                    domain_keywords: Vec::new(),
                    rule_sets: vec!["ad-reject".to_owned()],
                    query_types: Vec::new(),
                    action: DnsAction::Reject,
                    server: None,
                    expect_response_cidrs: Vec::new(),
                    expect_response_rule_sets: Vec::new(),
                },
                DnsRuleSpec {
                    id: "builtin-overseas-fakeip".to_owned(),
                    domains: Vec::new(),
                    domain_suffixes: Vec::new(),
                    domain_keywords: Vec::new(),
                    rule_sets: Vec::new(),
                    query_types: vec!["A".to_owned(), "AAAA".to_owned()],
                    action: DnsAction::Route,
                    server: Some("fakeip".to_owned()),
                    expect_response_cidrs: Vec::new(),
                    expect_response_rule_sets: Vec::new(),
                },
            ],
            final_server: "remote-dns".to_owned(),
            default_domain_resolver: "direct-dns".to_owned(),
        }
    }
}

/// Local mixed HTTP CONNECT + SOCKS5 (TCP/UDP) inbound proxy configuration.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct LocalInboundConfig {
    pub mixed_enabled: bool,
    #[serde(default = "default_mixed_port")]
    pub mixed_port: u16,
    /// When false, binds loopback (`127.0.0.1` / `[::1]`); when true, binds LAN (`0.0.0.0` / `[::]`).
    pub allow_lan: bool,
    pub auth_username: String,
    pub auth_password: String,
}

fn default_mixed_port() -> u16 {
    7890
}

impl Default for LocalInboundConfig {
    fn default() -> Self {
        Self {
            mixed_enabled: false,
            mixed_port: default_mixed_port(),
            allow_lan: false,
            auth_username: String::new(),
            auth_password: String::new(),
        }
    }
}

/// Complete hot-reloadable routing & proxy policy bundle synchronized from controller.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ProxyPolicyBundle {
    pub enabled: bool,
    pub mode: RoutingMode,
    pub default_group: String,
    pub endpoints: Vec<OutboundEndpointSpec>,
    pub groups: Vec<PolicyGroupSpec>,
    pub rule_sets: Vec<RuleSetSpec>,
    pub rules: Vec<RuleSpec>,
    pub dns: DnsConfigSpec,
    /// Mobile Android per-app bypass package names.
    pub disallowed_applications: Vec<String>,
    /// Explicit direct bypass CIDRs (Linux TC-BPF LPM Trie / Android excluded routes).
    pub direct_bypass_cidrs: Vec<String>,
    /// Enable first-packet TLS SNI / HTTP Host / QUIC Initial sniffing.
    #[serde(default = "default_true")]
    pub sniffer_enabled: bool,
    /// Optional local TUN MTU hint so user-space compat stack matches the active TUN MTU dynamically.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tun_mtu: Option<u32>,
    /// Optional local mixed HTTP + SOCKS5 inbound listener (for LAN/local proxy sharing).
    #[serde(default)]
    pub local_inbound: LocalInboundConfig,
}

impl ProxyPolicyBundle {
    /// Compute deterministic SHA-256 revision digest over canonical JSON.
    pub fn revision_sha256(&self) -> String {
        let bytes = serde_json::to_vec(self).unwrap_or_default();
        let digest = Sha256::digest(&bytes);
        hex_encode(&digest)
    }
}

pub fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct FlowKey {
    pub proto: u8,
    pub src_ip: IpAddr,
    pub dst_ip: IpAddr,
    pub src_port: u16,
    pub dst_port: u16,
}

#[derive(Clone, Debug, Default)]
pub struct ConnectionMeta {
    pub proto: u8,
    pub src_ip: Option<IpAddr>,
    pub dst_ip: Option<IpAddr>,
    pub src_port: u16,
    pub dst_port: u16,
    pub domain: Option<String>,
    pub process_name: Option<String>,
    pub app_package: Option<String>,
}
