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
    /// Opt-in RFC 7413 TCP Fast Open (`TCP_FASTOPEN_CONNECT`). Defaults to `false` to prevent
    /// middlebox Option 34 SYN drops when peer/transit relays do not support TFO.
    pub tcp_fast_open: bool,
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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_network_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_network_name: Option<String>,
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

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RuleAction {
    #[default]
    Route,
    Reject,
    RejectDrop,
    HijackDns,
    Sniff,
    Resolve,
    RouteOptions,
    SubRule,
}

fn is_default_rule_action(action: &RuleAction) -> bool {
    *action == RuleAction::Route
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct RuleRouteOptions {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sniff_override_destination: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sniff_timeout_ms: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub domain_strategy: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub udp_disable_domain_unmapping: Option<bool>,
}

/// Multi-field structured rule matcher (default AND across populated fields,
/// with nested `any`/`all` logical combinators, `invert`, and `no_resolve`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct RuleMatch {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub network: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sniff_protocol: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub inbound: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub inbound_user: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub domain: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub domain_suffix: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub domain_keyword: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub domain_regex: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ip_cidr: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub src_ip_cidr: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ip_is_private: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub src_ip_is_private: Option<bool>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub dst_port: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub src_port: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub rule_set: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub process_name: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub process_path: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub app_package: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub uid: Vec<u32>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub dscp: Vec<u8>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub wifi_ssid: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub network_type: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub mesh_network: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub member_group: Vec<String>,
    /// Logical OR over nested matchers.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub any: Vec<RuleMatch>,
    /// Logical AND over nested matchers.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub all: Vec<RuleMatch>,
    /// Invert the boolean outcome of this matcher.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub invert: bool,
    /// Do not trigger DNS resolution to evaluate IP/rule-set conditions.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub no_resolve: bool,
}

impl RuleMatch {
    pub fn is_empty(&self) -> bool {
        self.network.is_empty()
            && self.sniff_protocol.is_empty()
            && self.inbound.is_empty()
            && self.inbound_user.is_empty()
            && self.domain.is_empty()
            && self.domain_suffix.is_empty()
            && self.domain_keyword.is_empty()
            && self.domain_regex.is_empty()
            && self.ip_cidr.is_empty()
            && self.src_ip_cidr.is_empty()
            && self.ip_is_private.is_none()
            && self.src_ip_is_private.is_none()
            && self.dst_port.is_empty()
            && self.src_port.is_empty()
            && self.rule_set.is_empty()
            && self.process_name.is_empty()
            && self.process_path.is_empty()
            && self.app_package.is_empty()
            && self.uid.is_empty()
            && self.dscp.is_empty()
            && self.wifi_ssid.is_empty()
            && self.network_type.is_empty()
            && self.mesh_network.is_empty()
            && self.member_group.is_empty()
            && self.any.is_empty()
            && self.all.is_empty()
    }

    pub fn from_legacy_condition(cond: &RuleCondition) -> Self {
        let mut m = Self::default();
        match cond {
            RuleCondition::Domain { values } => m.domain = values.clone(),
            RuleCondition::DomainSuffix { values } => m.domain_suffix = values.clone(),
            RuleCondition::DomainKeyword { values } => m.domain_keyword = values.clone(),
            RuleCondition::DomainRegex { pattern } => {
                if !pattern.is_empty() {
                    m.domain_regex = vec![pattern.clone()];
                }
            }
            RuleCondition::IpCidr { values } => m.ip_cidr = values.clone(),
            RuleCondition::DstPort { ports } => m.dst_port = ports.clone(),
            RuleCondition::Protocol { values } => m.network = values.clone(),
            RuleCondition::RuleSet { tags } => m.rule_set = tags.clone(),
            RuleCondition::ProcessName { values } => m.process_name = values.clone(),
            RuleCondition::AppPackage { values } => m.app_package = values.clone(),
            RuleCondition::MatchAll => {}
        }
        m
    }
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
#[serde(default)]
pub struct RuleSpec {
    pub id: String,
    #[serde(default)]
    pub name: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// Legacy single-condition format kept for 100% backward-compatible JSON deserialization.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub condition: Option<RuleCondition>,
    /// Unified Vela structured multi-field AND / logical matcher.
    #[serde(flatten)]
    pub matcher: RuleMatch,
    /// Rule action (`route` by default; supports `reject`, `reject_drop`, `hijack_dns`,
    /// `sniff`, `resolve`, `route_options`, `sub_rule`).
    #[serde(default, skip_serializing_if = "is_default_rule_action")]
    pub action: RuleAction,
    /// Target group name, endpoint ID, "DIRECT", "REJECT", or "MESH".
    #[serde(default)]
    pub target: String,
    /// Target sub-rule table name when `action == RuleAction::SubRule`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sub_rule: Option<String>,
    /// Optional non-terminal route options (sniff / domain strategy).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub route_options: Option<RuleRouteOptions>,
}

impl Default for RuleSpec {
    fn default() -> Self {
        Self {
            id: String::new(),
            name: String::new(),
            enabled: true,
            condition: None,
            matcher: RuleMatch::default(),
            action: RuleAction::Route,
            target: String::new(),
            sub_rule: None,
            route_options: None,
        }
    }
}

impl RuleSpec {
    pub fn legacy(
        id: impl Into<String>,
        name: impl Into<String>,
        condition: RuleCondition,
        target: impl Into<String>,
    ) -> Self {
        Self {
            id: id.into(),
            name: name.into(),
            enabled: true,
            condition: Some(condition),
            matcher: RuleMatch::default(),
            action: RuleAction::Route,
            target: target.into(),
            sub_rule: None,
            route_options: None,
        }
    }

    pub fn from_matcher(
        id: impl Into<String>,
        name: impl Into<String>,
        matcher: RuleMatch,
        target: impl Into<String>,
    ) -> Self {
        Self {
            id: id.into(),
            name: name.into(),
            enabled: true,
            condition: None,
            matcher,
            action: RuleAction::Route,
            target: target.into(),
            sub_rule: None,
            route_options: None,
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RuleSetFormat {
    #[default]
    SrsBinary,
    PlainDomain,
    PlainIpCidr,
    PlainClassical,
    ClashYamlDomain,
    ClashYamlIpCidr,
    ClashYamlClassical,
}

impl RuleSetFormat {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::SrsBinary => "srs_binary",
            Self::PlainDomain => "plain_domain",
            Self::PlainIpCidr => "plain_ip_cidr",
            Self::PlainClassical => "plain_classical",
            Self::ClashYamlDomain => "clash_yaml_domain",
            Self::ClashYamlIpCidr => "clash_yaml_ip_cidr",
            Self::ClashYamlClassical => "clash_yaml_classical",
        }
    }

    pub fn parse(raw: &str) -> Self {
        match raw.trim().to_ascii_lowercase().as_str() {
            "plain_domain" | "domain" | "text_domain" => Self::PlainDomain,
            "plain_ip_cidr" | "ipcidr" | "ip_cidr" | "text_ipcidr" => Self::PlainIpCidr,
            "plain_classical" | "classical" | "text_classical" => Self::PlainClassical,
            "clash_yaml_domain" | "yaml_domain" => Self::ClashYamlDomain,
            "clash_yaml_ip_cidr" | "yaml_ipcidr" | "yaml_ip_cidr" => Self::ClashYamlIpCidr,
            "clash_yaml_classical" | "yaml_classical" => Self::ClashYamlClassical,
            _ => Self::SrsBinary,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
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
    /// Optional outbound/group tag used to fetch remote rule-set (e.g. "DIRECT" or "PROXY").
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub download_detour: Option<String>,
    /// Hard safety size cap in bytes (default 16 MiB) to protect low-memory gateways.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_bytes: Option<u64>,
    #[serde(default = "default_true")]
    pub enabled: bool,
}

impl Default for RuleSetSpec {
    fn default() -> Self {
        Self {
            tag: String::new(),
            format: RuleSetFormat::SrsBinary,
            url: None,
            update_interval_secs: default_ruleset_update_secs(),
            sha256: None,
            download_detour: None,
            max_bytes: None,
            enabled: true,
        }
    }
}

fn default_ruleset_update_secs() -> u64 {
    86_400
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SubscriptionRuleMode {
    /// Import endpoints only; keep Vela's preset / custom routing rules intact.
    #[default]
    NodesOnly,
    /// Import endpoints, policy groups, rule-sets, rules, sub-rules, final target, and DNS filter.
    FullProfile,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct SubscriptionSourceSpec {
    pub id: String,
    pub name: String,
    pub url: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// "auto" | "clash" | "singbox" | "uri"
    #[serde(default = "default_subscription_format")]
    pub format: String,
    pub rule_mode: SubscriptionRuleMode,
    #[serde(default = "default_ruleset_update_secs")]
    pub update_interval_secs: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub download_detour: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub include_regex: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exclude_regex: Option<String>,
    /// Inject Vela native `proxy_exit` endpoints into these policy groups in `FullProfile` mode.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub inject_native_exits_to_groups: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_updated_unix_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_error: Option<String>,
}

fn default_subscription_format() -> String {
    "auto".to_owned()
}

impl Default for SubscriptionSourceSpec {
    fn default() -> Self {
        Self {
            id: String::new(),
            name: String::new(),
            url: String::new(),
            enabled: true,
            format: default_subscription_format(),
            rule_mode: SubscriptionRuleMode::NodesOnly,
            update_interval_secs: default_ruleset_update_secs(),
            download_detour: None,
            include_regex: None,
            exclude_regex: None,
            inject_native_exits_to_groups: Vec::new(),
            last_updated_unix_ms: None,
            last_error: None,
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProxyPresetMode {
    /// Bypass private LAN & CN domains/IPs; proxy everything else (OpenClash Bypass Mainland).
    #[default]
    BypassCn,
    /// Proxy only GFW / non-CN listed domains/IPs; direct everything else.
    GfwList,
    /// Route all non-Mesh/non-underlay/non-LAN traffic through default proxy group.
    Global,
    /// Keep all non-Mesh traffic direct.
    MeshOnly,
    /// Fully user-defined or imported full profile.
    Custom,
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

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct DnsRuleSpec {
    #[serde(default)]
    pub id: String,
    #[serde(default)]
    pub domains: Vec<String>,
    #[serde(default)]
    pub domain_suffixes: Vec<String>,
    #[serde(default)]
    pub domain_keywords: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub domain_regexes: Vec<String>,
    #[serde(default)]
    pub rule_sets: Vec<String>,
    /// Optional query types filter, e.g. ["A", "AAAA"]. Empty means all query types.
    #[serde(default)]
    pub query_types: Vec<String>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub invert: bool,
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

pub fn default_fake_ip_filter() -> Vec<String> {
    vec![
        "*.lan".to_owned(),
        "*.local".to_owned(),
        "*.home.arpa".to_owned(),
        "time.*".to_owned(),
        "time.*.*".to_owned(),
        "ntp.*".to_owned(),
        "ntp.*.*".to_owned(),
        "stun.*.*".to_owned(),
        "stun.*.*.*".to_owned(),
        "localhost.ptlogin2.qq.com".to_owned(),
        "localhost.sec.qq.com".to_owned(),
        "dns.msftncsi.com".to_owned(),
        "www.msftncsi.com".to_owned(),
        "www.msftconnecttest.com".to_owned(),
    ]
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
    /// Domain patterns that bypass FakeIP allocation and resolve to real IPs (Clash `fake-ip-filter`).
    #[serde(default = "default_fake_ip_filter")]
    pub fake_ip_filter: Vec<String>,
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
                    domain_suffixes: vec![
                        "lan".to_owned(),
                        "local".to_owned(),
                        "home.arpa".to_owned(),
                    ],
                    rule_sets: vec!["geosite-cn".to_owned()],
                    action: DnsAction::Route,
                    server: Some("direct-dns".to_owned()),
                    ..Default::default()
                },
                DnsRuleSpec {
                    id: "builtin-ad-reject".to_owned(),
                    rule_sets: vec!["ad-reject".to_owned()],
                    action: DnsAction::Reject,
                    ..Default::default()
                },
                DnsRuleSpec {
                    id: "builtin-overseas-fakeip".to_owned(),
                    query_types: vec!["A".to_owned(), "AAAA".to_owned()],
                    action: DnsAction::Route,
                    server: Some("fakeip".to_owned()),
                    ..Default::default()
                },
            ],
            final_server: "remote-dns".to_owned(),
            default_domain_resolver: "direct-dns".to_owned(),
            fake_ip_filter: default_fake_ip_filter(),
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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub system_http_proxy: Option<bool>,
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
            system_http_proxy: None,
        }
    }
}

/// Complete hot-reloadable routing & proxy policy bundle synchronized from controller.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ProxyPolicyBundle {
    pub enabled: bool,
    pub mode: RoutingMode,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub preset_mode: Option<ProxyPresetMode>,
    pub default_group: String,
    /// Explicit fallback target when no rule matches in `SmartRule` mode (e.g. `"PROXY"` or `"DIRECT"`).
    /// When empty/None, falls back to `default_group` (or `"PROXY"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub final_target: Option<String>,
    pub endpoints: Vec<OutboundEndpointSpec>,
    pub groups: Vec<PolicyGroupSpec>,
    pub rule_sets: Vec<RuleSetSpec>,
    /// Highest-priority user rules evaluated before `rules` (preserved across subscription refreshes).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub override_rules: Vec<RuleSpec>,
    pub rules: Vec<RuleSpec>,
    /// Named sub-rule tables referenced by `RuleAction::SubRule`.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub sub_rules: BTreeMap<String, Vec<RuleSpec>>,
    /// Managed remote subscription sources (Clash YAML / sing-box JSON / URI list).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub subscriptions: Vec<SubscriptionSourceSpec>,
    pub dns: DnsConfigSpec,
    /// Mobile Android per-app bypass package names.
    pub disallowed_applications: Vec<String>,
    /// Explicit direct bypass CIDRs (Linux TC-BPF LPM Trie / Android excluded routes).
    pub direct_bypass_cidrs: Vec<String>,
    /// Enable first-packet TLS SNI / HTTP Host / QUIC Initial sniffing.
    #[serde(default = "default_true")]
    pub sniffer_enabled: bool,
    /// Enable TUN capture mode on desktop / headless Linux (mixed-inbound only when false).
    #[serde(default)]
    pub tun_enabled: bool,
    /// Optional local TUN MTU hint so user-space compat stack matches the active TUN MTU dynamically.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tun_mtu: Option<u32>,
    /// Bypass private / LAN CIDRs directly instead of proxying them.
    #[serde(default = "default_true")]
    pub bypass_lan: bool,
    /// Optional local mixed HTTP + SOCKS5 inbound listener (for LAN/local proxy sharing).
    #[serde(default)]
    pub local_inbound: LocalInboundConfig,
}

impl Default for ProxyPolicyBundle {
    fn default() -> Self {
        Self {
            enabled: false,
            mode: RoutingMode::default(),
            preset_mode: None,
            default_group: String::new(),
            final_target: None,
            endpoints: Vec::new(),
            groups: Vec::new(),
            rule_sets: Vec::new(),
            override_rules: Vec::new(),
            rules: Vec::new(),
            sub_rules: BTreeMap::new(),
            subscriptions: Vec::new(),
            dns: DnsConfigSpec::default(),
            disallowed_applications: Vec::new(),
            direct_bypass_cidrs: Vec::new(),
            sniffer_enabled: true,
            tun_enabled: false,
            tun_mtu: None,
            bypass_lan: true,
            local_inbound: LocalInboundConfig::default(),
        }
    }
}

impl ProxyPolicyBundle {
    /// Compute deterministic SHA-256 revision digest over canonical JSON.
    pub fn revision_sha256(&self) -> String {
        let bytes = serde_json::to_vec(self).unwrap_or_default();
        let digest = Sha256::digest(&bytes);
        hex_encode(&digest)
    }

    /// Resolve the effective fallback target for unmatched flows in `SmartRule` mode.
    pub fn effective_final_target(&self) -> &str {
        if let Some(ft) = self.final_target.as_deref() {
            let trimmed = ft.trim();
            if !trimmed.is_empty() {
                return trimmed;
            }
        }
        let dg = self.default_group.trim();
        if !dg.is_empty() { dg } else { "PROXY" }
    }

    /// Read configured IPv4/IPv6 FakeIP CIDR ranges from `dns.servers` when FakeIP mode is active.
    /// Returns `(None, None)` in `RealIp` mode so real LAN/ULA/benchmark ranges are never treated as FakeIP.
    pub fn configured_fakeip_ranges(&self) -> (Option<cidr::Ipv4Cidr>, Option<cidr::Ipv6Cidr>) {
        if self.dns.mode != DnsMode::FakeIp {
            return (None, None);
        }
        for srv in &self.dns.servers {
            if let DnsServerSpec::FakeIp {
                inet4_range,
                inet6_range,
                ..
            } = srv
            {
                return (inet4_range.parse().ok(), inet6_range.parse().ok());
            }
        }
        (
            default_fakeip_v4().parse().ok(),
            default_fakeip_v6().parse().ok(),
        )
    }
}

/// Default curated `.srs` rule-sets for out-of-the-box OpenClash / sing-box split routing.
pub fn default_builtin_rulesets() -> Vec<RuleSetSpec> {
    const MAX_BYTES: u64 = 16 * 1024 * 1024;
    vec![
        RuleSetSpec {
            tag: "geosite-cn".to_owned(),
            format: RuleSetFormat::SrsBinary,
            url: Some(
                "https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-cn.srs"
                    .to_owned(),
            ),
            update_interval_secs: 86_400,
            sha256: None,
            download_detour: None,
            max_bytes: Some(MAX_BYTES),
            enabled: true,
        },
        RuleSetSpec {
            tag: "geoip-cn".to_owned(),
            format: RuleSetFormat::SrsBinary,
            url: Some(
                "https://raw.githubusercontent.com/SagerNet/sing-geoip/rule-set/geoip-cn.srs"
                    .to_owned(),
            ),
            update_interval_secs: 86_400,
            sha256: None,
            download_detour: None,
            max_bytes: Some(MAX_BYTES),
            enabled: true,
        },
        RuleSetSpec {
            tag: "geosite-geolocation-!cn".to_owned(),
            format: RuleSetFormat::SrsBinary,
            url: Some(
                "https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-geolocation-!cn.srs"
                    .to_owned(),
            ),
            update_interval_secs: 86_400,
            sha256: None,
            download_detour: None,
            max_bytes: Some(MAX_BYTES),
            enabled: true,
        },
        RuleSetSpec {
            tag: "geosite-private".to_owned(),
            format: RuleSetFormat::SrsBinary,
            url: Some(
                "https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-private.srs"
                    .to_owned(),
            ),
            update_interval_secs: 86_400,
            sha256: None,
            download_detour: None,
            max_bytes: Some(MAX_BYTES),
            enabled: true,
        },
        RuleSetSpec {
            tag: "ad-reject".to_owned(),
            format: RuleSetFormat::SrsBinary,
            url: Some(
                "https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-category-ads-all.srs"
                    .to_owned(),
            ),
            update_interval_secs: 86_400,
            sha256: None,
            download_detour: None,
            max_bytes: Some(MAX_BYTES),
            enabled: true,
        },
    ]
}

fn ensure_builtin_rulesets(bundle: &mut ProxyPolicyBundle, required_tags: &[&str]) {
    let builtins = default_builtin_rulesets();
    for tag in required_tags {
        if !bundle.rule_sets.iter().any(|rs| rs.tag == *tag) {
            if let Some(spec) = builtins.iter().find(|b| b.tag == *tag) {
                bundle.rule_sets.push(spec.clone());
            }
        }
    }
}

/// Apply one of Vela's built-in split-routing presets (`BypassCn`, `GfwList`, `Global`, `MeshOnly`, `Custom`)
/// while preserving user endpoints, groups, `override_rules`, and subscriptions.
pub fn apply_proxy_preset(bundle: &mut ProxyPolicyBundle, preset: ProxyPresetMode) {
    let proxy_target = if bundle.default_group.trim().is_empty() {
        "PROXY".to_owned()
    } else {
        bundle.default_group.clone()
    };
    bundle.preset_mode = Some(preset);
    match preset {
        ProxyPresetMode::BypassCn => {
            bundle.mode = RoutingMode::SmartRule;
            bundle.final_target = Some(proxy_target);
            ensure_builtin_rulesets(
                bundle,
                &["ad-reject", "geosite-private", "geosite-cn", "geoip-cn"],
            );
            bundle.rules = vec![
                RuleSpec {
                    id: "preset-ad-reject".to_owned(),
                    name: "Block ads".to_owned(),
                    enabled: true,
                    matcher: RuleMatch {
                        rule_set: vec!["ad-reject".to_owned()],
                        ..Default::default()
                    },
                    action: RuleAction::Reject,
                    target: "REJECT".to_owned(),
                    ..Default::default()
                },
                RuleSpec {
                    id: "preset-private-ip".to_owned(),
                    name: "Direct private IPs".to_owned(),
                    enabled: true,
                    matcher: RuleMatch {
                        ip_is_private: Some(true),
                        ..Default::default()
                    },
                    target: "DIRECT".to_owned(),
                    ..Default::default()
                },
                RuleSpec {
                    id: "preset-private-domain".to_owned(),
                    name: "Direct private domains".to_owned(),
                    enabled: true,
                    matcher: RuleMatch {
                        rule_set: vec!["geosite-private".to_owned()],
                        ..Default::default()
                    },
                    target: "DIRECT".to_owned(),
                    ..Default::default()
                },
                RuleSpec {
                    id: "preset-cn-domain".to_owned(),
                    name: "Direct CN domains".to_owned(),
                    enabled: true,
                    matcher: RuleMatch {
                        rule_set: vec!["geosite-cn".to_owned()],
                        ..Default::default()
                    },
                    target: "DIRECT".to_owned(),
                    ..Default::default()
                },
                RuleSpec {
                    id: "preset-cn-ip".to_owned(),
                    name: "Direct CN IPs".to_owned(),
                    enabled: true,
                    matcher: RuleMatch {
                        rule_set: vec!["geoip-cn".to_owned()],
                        ..Default::default()
                    },
                    target: "DIRECT".to_owned(),
                    ..Default::default()
                },
            ];
        }
        ProxyPresetMode::GfwList => {
            bundle.mode = RoutingMode::SmartRule;
            bundle.final_target = Some("DIRECT".to_owned());
            ensure_builtin_rulesets(bundle, &["ad-reject", "geosite-geolocation-!cn"]);
            bundle.rules = vec![
                RuleSpec {
                    id: "preset-ad-reject".to_owned(),
                    name: "Block ads".to_owned(),
                    enabled: true,
                    matcher: RuleMatch {
                        rule_set: vec!["ad-reject".to_owned()],
                        ..Default::default()
                    },
                    action: RuleAction::Reject,
                    target: "REJECT".to_owned(),
                    ..Default::default()
                },
                RuleSpec {
                    id: "preset-private-ip".to_owned(),
                    name: "Direct private IPs".to_owned(),
                    enabled: true,
                    matcher: RuleMatch {
                        ip_is_private: Some(true),
                        ..Default::default()
                    },
                    target: "DIRECT".to_owned(),
                    ..Default::default()
                },
                RuleSpec {
                    id: "preset-proxy-overseas".to_owned(),
                    name: "Proxy non-CN domains".to_owned(),
                    enabled: true,
                    matcher: RuleMatch {
                        rule_set: vec!["geosite-geolocation-!cn".to_owned()],
                        ..Default::default()
                    },
                    target: proxy_target,
                    ..Default::default()
                },
            ];
        }
        ProxyPresetMode::Global => {
            bundle.mode = RoutingMode::GlobalProxy;
            bundle.final_target = Some(proxy_target);
        }
        ProxyPresetMode::MeshOnly => {
            bundle.mode = RoutingMode::MeshOnly;
            bundle.final_target = Some("DIRECT".to_owned());
        }
        ProxyPresetMode::Custom => {}
    }
}

/// Construct a default `BypassCn` split-routing bundle with standard `PROXY` group and built-in rule-sets.
pub fn preset_bypass_cn_bundle(default_group: impl Into<String>) -> ProxyPolicyBundle {
    let group_name = default_group.into();
    let mut bundle = ProxyPolicyBundle {
        default_group: if group_name.trim().is_empty() {
            "PROXY".to_owned()
        } else {
            group_name
        },
        ..Default::default()
    };
    apply_proxy_preset(&mut bundle, ProxyPresetMode::BypassCn);
    bundle
}

/// Protocol schema version for `SyncDeviceProxyState` payloads.
pub const DEVICE_PROXY_SYNC_SCHEMA_VERSION: u32 = 2;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DeviceProxyApplyState {
    #[default]
    Pending,
    Applied,
    Degraded,
    Failed,
}

impl DeviceProxyApplyState {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Applied => "applied",
            Self::Degraded => "degraded",
            Self::Failed => "failed",
        }
    }

    pub fn parse(s: &str) -> Self {
        match s.trim().to_ascii_lowercase().as_str() {
            "applied" => Self::Applied,
            "degraded" => Self::Degraded,
            "failed" => Self::Failed,
            _ => Self::Pending,
        }
    }
}

/// Controller-to-device canonical proxy synchronization payload (schema v2).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct DeviceProxySyncPayload {
    pub schema_version: u32,
    pub sync_seq: u64,
    pub controller_scope: String,
    pub account_scope: String,
    pub binding_generation: u64,
    pub authoritative_network_ids: Vec<String>,
    pub revoked_endpoint_ids: Vec<String>,
    pub managed_native_endpoints: Vec<OutboundEndpointSpec>,
    pub remote_override_enabled: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remote_policy: Option<ProxyPolicyBundle>,
    pub controller_revision_sha256: String,
}

impl DeviceProxySyncPayload {
    /// Compute deterministic SHA-256 revision digest over canonical JSON with
    /// `controller_revision_sha256` cleared so the payload digest is self-verifiable.
    pub fn compute_controller_revision_sha256(&self) -> String {
        let mut canonical = self.clone();
        canonical.controller_revision_sha256.clear();
        let bytes = serde_json::to_vec(&canonical).unwrap_or_default();
        let digest = Sha256::digest(&bytes);
        hex_encode(&digest)
    }

    pub fn with_computed_revision(mut self) -> Self {
        self.controller_revision_sha256 = self.compute_controller_revision_sha256();
        self
    }
}

/// Device-local proxy policy baseline owned by the host reconciler.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct LocalProxyBaseline {
    pub policy: ProxyPolicyBundle,
    pub selected_group_targets: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mode_override: Option<RoutingMode>,
    /// Origin of this baseline: `"gui"`, `"policy_file"`, or `"default"`.
    pub source: String,
    pub updated_unix_ms: u64,
}

/// Derived Android / mobile VPN coordination hints computed from effective policy.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct MobileProxyHints {
    pub enabled: bool,
    pub desired_mtu: u32,
    pub system_http_proxy_enabled: bool,
    pub mixed_enabled: bool,
    pub mixed_port: u16,
    pub allow_lan: bool,
    pub has_inbound_auth: bool,
    pub bypass_lan: bool,
    pub disallowed_applications: Vec<String>,
}

/// Compute deterministic Android / mobile VPN hints from an effective `ProxyPolicyBundle`.
pub fn compute_mobile_proxy_hints(
    policy: &ProxyPolicyBundle,
    has_mesh_instance: bool,
) -> MobileProxyHints {
    let configured_mtu = policy.tun_mtu.unwrap_or(9000).clamp(1280, 9000);
    let desired_mtu = if has_mesh_instance {
        configured_mtu.min(1300)
    } else {
        configured_mtu
    };
    let has_inbound_auth = !policy.local_inbound.auth_username.is_empty()
        || !policy.local_inbound.auth_password.is_empty();
    let system_http_proxy_enabled =
        policy.enabled && policy.local_inbound.system_http_proxy == Some(true) && !has_inbound_auth;
    let mixed_enabled = policy.local_inbound.mixed_enabled || system_http_proxy_enabled;
    let allow_lan = if policy.local_inbound.mixed_enabled {
        policy.local_inbound.allow_lan
    } else {
        false
    };
    let mixed_port = if policy.local_inbound.mixed_port == 0 {
        default_mixed_port()
    } else {
        policy.local_inbound.mixed_port
    };

    MobileProxyHints {
        enabled: policy.enabled,
        desired_mtu,
        system_http_proxy_enabled,
        mixed_enabled,
        mixed_port,
        allow_lan,
        has_inbound_auth,
        bypass_lan: policy.bypass_lan,
        disallowed_applications: policy.disallowed_applications.clone(),
    }
}

/// Compute deterministic SHA-256 effective revision over both `policy` and `hints`,
/// keeping local effective revision strictly separated from controller payload revision.
pub fn compute_effective_revision_sha256(
    policy: &ProxyPolicyBundle,
    hints: &MobileProxyHints,
) -> String {
    #[derive(Serialize)]
    struct EffectiveRevisionInput<'a> {
        schema_version: u32,
        policy: &'a ProxyPolicyBundle,
        mobile_hints: &'a MobileProxyHints,
    }

    let input = EffectiveRevisionInput {
        schema_version: DEVICE_PROXY_SYNC_SCHEMA_VERSION,
        policy,
        mobile_hints: hints,
    };
    let bytes = serde_json::to_vec(&input).unwrap_or_default();
    let digest = Sha256::digest(&bytes);
    hex_encode(&digest)
}

/// Authoritative host-layer snapshot exposed via `GetDeviceProxySyncState`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct DeviceProxyHostSnapshot {
    pub state_generation: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub controller_scope: Option<String>,
    pub remote_override_enabled: bool,
    pub has_local_baseline: bool,
    pub visible_native_endpoints: Vec<OutboundEndpointSpec>,
    pub effective_policy: ProxyPolicyBundle,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub local_baseline: Option<LocalProxyBaseline>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remote_policy: Option<ProxyPolicyBundle>,
    pub mobile_hints: MobileProxyHints,
    pub accepted_sync_seq: u64,
    pub persisted_controller_revision_sha256: String,
    pub desired_effective_revision_sha256: String,
    pub applied_effective_revision_sha256: String,
    pub apply_state: DeviceProxyApplyState,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_apply_error: Option<String>,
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
    pub inbound: Option<String>,
    pub inbound_user: Option<String>,
    pub sniff_protocol: Option<String>,
    pub process_path: Option<String>,
    pub uid: Option<u32>,
    pub dscp: Option<u8>,
    pub wifi_ssid: Option<String>,
    pub network_type: Option<String>,
    pub mesh_network: Option<String>,
    pub member_groups: Vec<String>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn legacy_json_deserialization_uses_expected_defaults() {
        let empty_bundle: ProxyPolicyBundle = serde_json::from_str("{}").unwrap();
        assert_eq!(empty_bundle, ProxyPolicyBundle::default());
        assert!(!empty_bundle.enabled);
        assert!(!empty_bundle.tun_enabled);
        assert!(empty_bundle.bypass_lan);
        assert!(empty_bundle.sniffer_enabled);
        assert_eq!(empty_bundle.tun_mtu, None);
        assert_eq!(empty_bundle.local_inbound.mixed_port, 7890);
        assert_eq!(empty_bundle.local_inbound.system_http_proxy, None);

        let legacy_bundle_json = r#"{
            "enabled": true,
            "mode": "smart_rule",
            "default_group": "PROXY",
            "local_inbound": {
                "mixed_enabled": true,
                "mixed_port": 7891,
                "allow_lan": true,
                "auth_username": "",
                "auth_password": ""
            }
        }"#;
        let bundle: ProxyPolicyBundle = serde_json::from_str(legacy_bundle_json).unwrap();
        assert!(bundle.enabled);
        assert!(!bundle.tun_enabled);
        assert!(bundle.bypass_lan);
        assert!(bundle.sniffer_enabled);
        assert_eq!(bundle.tun_mtu, None);
        assert_eq!(bundle.local_inbound.mixed_port, 7891);
        assert_eq!(bundle.local_inbound.system_http_proxy, None);

        let legacy_inbound: LocalInboundConfig =
            serde_json::from_str(r#"{"mixed_enabled":false,"allow_lan":false}"#).unwrap();
        assert_eq!(legacy_inbound.mixed_port, 7890);
        assert_eq!(legacy_inbound.system_http_proxy, None);
        let serialized_inbound = serde_json::to_string(&legacy_inbound).unwrap();
        assert!(!serialized_inbound.contains("system_http_proxy"));

        let legacy_ep_json = r#"{
            "id": "native:exit-1",
            "name": "HK Exit",
            "kind": "vela_native",
            "region": "HK"
        }"#;
        let ep: OutboundEndpointSpec = serde_json::from_str(legacy_ep_json).unwrap();
        assert_eq!(ep.source_network_id, None);
        assert_eq!(ep.source_network_name, None);
        assert_eq!(ep.weight, 1);
        assert!(ep.enabled);
        let serialized_ep = serde_json::to_string(&ep).unwrap();
        assert!(!serialized_ep.contains("source_network_id"));
        assert!(!serialized_ep.contains("source_network_name"));
    }

    #[test]
    fn compute_mobile_proxy_hints_handles_mtu_mesh_cap_auth_and_bypass() {
        let mut policy = ProxyPolicyBundle::default();
        policy.enabled = true;
        policy.bypass_lan = true;
        policy.disallowed_applications = vec!["com.example.bank".to_owned()];

        let hints = compute_mobile_proxy_hints(&policy, false);
        assert!(hints.enabled);
        assert_eq!(hints.desired_mtu, 9000);
        assert!(!hints.system_http_proxy_enabled);
        assert!(!hints.mixed_enabled);
        assert!(!hints.allow_lan);
        assert!(!hints.has_inbound_auth);
        assert_eq!(hints.mixed_port, 7890);
        assert!(hints.bypass_lan);
        assert_eq!(hints.disallowed_applications, vec!["com.example.bank"]);

        // Clamping lower and upper bounds without mesh.
        policy.tun_mtu = Some(500);
        assert_eq!(compute_mobile_proxy_hints(&policy, false).desired_mtu, 1280);
        policy.tun_mtu = Some(16_000);
        assert_eq!(compute_mobile_proxy_hints(&policy, false).desired_mtu, 9000);

        // Coexisting with a mesh instance caps MTU at 1300 while honoring lower explicit values.
        policy.tun_mtu = None;
        assert_eq!(compute_mobile_proxy_hints(&policy, true).desired_mtu, 1300);
        policy.tun_mtu = Some(1280);
        assert_eq!(compute_mobile_proxy_hints(&policy, true).desired_mtu, 1280);

        // system_http_proxy = Some(true) without auth enables loopback-only mixed inbound even if
        // mixed_enabled is false and allow_lan is true; port 0 falls back to 7890.
        policy.local_inbound = LocalInboundConfig {
            mixed_enabled: false,
            mixed_port: 0,
            allow_lan: true,
            auth_username: String::new(),
            auth_password: String::new(),
            system_http_proxy: Some(true),
        };
        policy.bypass_lan = false;
        let sys_proxy_hints = compute_mobile_proxy_hints(&policy, false);
        assert!(sys_proxy_hints.system_http_proxy_enabled);
        assert!(sys_proxy_hints.mixed_enabled);
        assert!(!sys_proxy_hints.allow_lan);
        assert!(!sys_proxy_hints.has_inbound_auth);
        assert_eq!(sys_proxy_hints.mixed_port, 7890);
        assert!(!sys_proxy_hints.bypass_lan);

        // Adding inbound auth disables system_http_proxy_enabled and turns off auto mixed inbound.
        policy.local_inbound.auth_username = "vela".to_owned();
        let auth_hints = compute_mobile_proxy_hints(&policy, false);
        assert!(auth_hints.has_inbound_auth);
        assert!(!auth_hints.system_http_proxy_enabled);
        assert!(!auth_hints.mixed_enabled);
        assert!(!auth_hints.allow_lan);

        // Password-only auth also counts as inbound auth.
        policy.local_inbound.auth_username.clear();
        policy.local_inbound.auth_password = "secret".to_owned();
        let pass_only_hints = compute_mobile_proxy_hints(&policy, false);
        assert!(pass_only_hints.has_inbound_auth);
        assert!(!pass_only_hints.system_http_proxy_enabled);

        // Explicit mixed_enabled preserves allow_lan and custom port; disabled policy disables system proxy.
        policy.local_inbound.auth_password.clear();
        policy.local_inbound.mixed_enabled = true;
        policy.local_inbound.mixed_port = 8899;
        policy.local_inbound.allow_lan = true;
        let explicit_mixed = compute_mobile_proxy_hints(&policy, false);
        assert!(explicit_mixed.system_http_proxy_enabled);
        assert!(explicit_mixed.mixed_enabled);
        assert!(explicit_mixed.allow_lan);
        assert_eq!(explicit_mixed.mixed_port, 8899);

        policy.enabled = false;
        let disabled_hints = compute_mobile_proxy_hints(&policy, false);
        assert!(!disabled_hints.enabled);
        assert!(!disabled_hints.system_http_proxy_enabled);
        assert!(disabled_hints.mixed_enabled);
        assert!(disabled_hints.allow_lan);
    }

    #[test]
    fn sync_payload_and_effective_revisions_are_deterministic_and_separated() {
        let mut policy = ProxyPolicyBundle::default();
        policy.enabled = true;
        policy.mode = RoutingMode::SmartRule;
        policy.default_group = "PROXY".to_owned();

        let payload = DeviceProxySyncPayload {
            schema_version: DEVICE_PROXY_SYNC_SCHEMA_VERSION,
            sync_seq: 7,
            controller_scope: "https://ctrl.example.test".to_owned(),
            account_scope: "acct-1".to_owned(),
            binding_generation: 2,
            authoritative_network_ids: vec!["net-1".to_owned()],
            revoked_endpoint_ids: vec!["native:old-exit".to_owned()],
            managed_native_endpoints: vec![OutboundEndpointSpec {
                id: "native:exit-hk".to_owned(),
                name: "HK Exit".to_owned(),
                kind: OutboundKind::VelaNative,
                region: "HK".to_owned(),
                tags: vec!["vela-native".to_owned()],
                native_peer_ip: None,
                native_member_id: Some("exit-hk".to_owned()),
                source_network_id: Some("net-1".to_owned()),
                source_network_name: Some("Office".to_owned()),
                native_l3: None,
                external: None,
                weight: 1,
                enabled: true,
            }],
            remote_override_enabled: true,
            remote_policy: Some(policy.clone()),
            controller_revision_sha256: "stale-value".to_owned(),
        };

        let rev_from_stale = payload.compute_controller_revision_sha256();
        let computed = payload.clone().with_computed_revision();
        assert_eq!(computed.controller_revision_sha256, rev_from_stale);
        assert_eq!(
            computed.compute_controller_revision_sha256(),
            computed.controller_revision_sha256
        );
        assert_eq!(computed.controller_revision_sha256.len(), 64);

        let mut mutated = computed.clone();
        mutated.sync_seq += 1;
        assert_ne!(
            mutated.compute_controller_revision_sha256(),
            computed.controller_revision_sha256
        );

        let hints_no_mesh = compute_mobile_proxy_hints(&policy, false);
        let hints_with_mesh = compute_mobile_proxy_hints(&policy, true);
        let eff_no_mesh = compute_effective_revision_sha256(&policy, &hints_no_mesh);
        let eff_with_mesh = compute_effective_revision_sha256(&policy, &hints_with_mesh);
        assert_eq!(
            eff_no_mesh,
            compute_effective_revision_sha256(&policy, &hints_no_mesh)
        );
        assert_ne!(eff_no_mesh, eff_with_mesh);
        assert_ne!(eff_no_mesh, computed.controller_revision_sha256);
        assert_ne!(eff_no_mesh, policy.revision_sha256());

        for (raw, expected) in [
            ("pending", DeviceProxyApplyState::Pending),
            ("applied", DeviceProxyApplyState::Applied),
            ("degraded", DeviceProxyApplyState::Degraded),
            ("failed", DeviceProxyApplyState::Failed),
            ("APPLIED", DeviceProxyApplyState::Applied),
            ("unknown", DeviceProxyApplyState::Pending),
        ] {
            assert_eq!(DeviceProxyApplyState::parse(raw), expected);
        }
        assert_eq!(DeviceProxyApplyState::Degraded.as_str(), "degraded");

        let snapshot = DeviceProxyHostSnapshot {
            state_generation: 3,
            controller_scope: Some("https://ctrl.example.test".to_owned()),
            remote_override_enabled: true,
            has_local_baseline: true,
            visible_native_endpoints: computed.managed_native_endpoints.clone(),
            effective_policy: policy.clone(),
            local_baseline: Some(LocalProxyBaseline {
                policy: policy.clone(),
                selected_group_targets: BTreeMap::from([(
                    "PROXY".to_owned(),
                    "native:exit-hk".to_owned(),
                )]),
                mode_override: Some(RoutingMode::GlobalProxy),
                source: "gui".to_owned(),
                updated_unix_ms: 1_700_000_000_000,
            }),
            remote_policy: Some(policy),
            mobile_hints: hints_no_mesh,
            accepted_sync_seq: 7,
            persisted_controller_revision_sha256: computed.controller_revision_sha256,
            desired_effective_revision_sha256: eff_no_mesh.clone(),
            applied_effective_revision_sha256: eff_no_mesh,
            apply_state: DeviceProxyApplyState::Applied,
            last_apply_error: None,
        };
        let encoded = serde_json::to_vec(&snapshot).unwrap();
        let decoded: DeviceProxyHostSnapshot = serde_json::from_slice(&encoded).unwrap();
        assert_eq!(decoded, snapshot);
    }

    #[test]
    fn rule_spec_backward_compat_and_structured_grammar_roundtrip() {
        // 1. Legacy JSON with `condition` and omitted `enabled` deserializes cleanly.
        let legacy_json = r#"{
            "id": "r-legacy",
            "name": "Google",
            "condition": { "type": "domain_suffix", "values": ["google.com"] },
            "target": "PROXY"
        }"#;
        let legacy: RuleSpec = serde_json::from_str(legacy_json).unwrap();
        assert!(legacy.enabled);
        assert_eq!(legacy.action, RuleAction::Route);
        assert_eq!(
            legacy.condition,
            Some(RuleCondition::DomainSuffix {
                values: vec!["google.com".to_owned()]
            })
        );
        assert!(legacy.matcher.is_empty());

        // 2. New structured multi-field JSON with nested logic & action roundtrips cleanly.
        let structured_json = r#"{
            "id": "r-quic-block",
            "name": "Block YouTube QUIC",
            "network": ["udp"],
            "dst_port": ["443"],
            "any": [
                { "domain_suffix": ["googlevideo.com"] },
                { "rule_set": ["geosite-youtube"] }
            ],
            "no_resolve": true,
            "action": "reject_drop",
            "target": "REJECT"
        }"#;
        let rule: RuleSpec = serde_json::from_str(structured_json).unwrap();
        assert!(rule.enabled);
        assert!(rule.condition.is_none());
        assert_eq!(rule.matcher.network, vec!["udp"]);
        assert_eq!(rule.matcher.dst_port, vec!["443"]);
        assert_eq!(rule.matcher.any.len(), 2);
        assert!(rule.matcher.no_resolve);
        assert_eq!(rule.action, RuleAction::RejectDrop);
        let roundtrip: RuleSpec =
            serde_json::from_str(&serde_json::to_string(&rule).unwrap()).unwrap();
        assert_eq!(roundtrip, rule);

        // 3. Explicit enabled: false is respected.
        let disabled: RuleSpec = serde_json::from_str(
            r#"{"id":"r-off","enabled":false,"domain":["a.com"],"target":"DIRECT"}"#,
        )
        .unwrap();
        assert!(!disabled.enabled);

        // 4. Built-in BypassCn & GfwList presets populate expected final targets and rule sets.
        let bypass = preset_bypass_cn_bundle("PROXY");
        assert_eq!(bypass.mode, RoutingMode::SmartRule);
        assert_eq!(bypass.effective_final_target(), "PROXY");
        assert!(bypass.rule_sets.iter().any(|rs| rs.tag == "geosite-cn"));
        assert!(bypass.rule_sets.iter().any(|rs| rs.tag == "geoip-cn"));

        let mut gfw = ProxyPolicyBundle {
            default_group: "PROXY".to_owned(),
            ..Default::default()
        };
        apply_proxy_preset(&mut gfw, ProxyPresetMode::GfwList);
        assert_eq!(gfw.effective_final_target(), "DIRECT");
        assert!(
            gfw.rule_sets
                .iter()
                .any(|rs| rs.tag == "geosite-geolocation-!cn")
        );
    }
}
