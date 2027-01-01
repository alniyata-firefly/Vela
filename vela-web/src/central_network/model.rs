use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashSet};
use uuid::Uuid;

use vela::common::config::{Flags, NetworkConfig};
use vela::proto::common::CompressionAlgoPb;
use vela::tunnel::IpScheme;
use vela_core::config::EncryptionAlgorithm;
pub use vela_routing::{MemberRole, ProxyIsolationMode};

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct NetworkTransportSettings {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub enable_udp_fec: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub enable_udp_fec_kcp: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub enable_udp_fec_quic: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub enable_mss_clamp: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub data_compress_algo: Option<i32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub enable_kcp_proxy: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub disable_kcp_input: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub enable_quic_proxy: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub disable_quic_input: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub encryption_algorithm: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub disable_encryption: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub default_protocol: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tld_dns_zone: Option<String>,
}

impl NetworkTransportSettings {
    pub(crate) fn validate(&self) -> Result<(), String> {
        if self.data_compress_algo.is_some_and(|algorithm| {
            algorithm != CompressionAlgoPb::None as i32
                && algorithm != CompressionAlgoPb::Zstd as i32
                && algorithm != CompressionAlgoPb::Lzo as i32
                && algorithm != CompressionAlgoPb::Lz4 as i32
        }) {
            return Err(
                "data_compress_algo must be 1 (None), 2 (Zstd), 3 (Lzo) or 4 (Lz4)".to_owned(),
            );
        }
        if let Some(algorithm) = &self.encryption_algorithm {
            algorithm
                .parse::<EncryptionAlgorithm>()
                .map_err(|_| "invalid encryption_algorithm".to_owned())?;
        }
        if let Some(protocol) = &self.default_protocol {
            protocol
                .parse::<IpScheme>()
                .map_err(|_| "invalid default_protocol".to_owned())?;
        }
        if let Some(zone) = &self.tld_dns_zone {
            let name = zone.strip_suffix('.').unwrap_or(zone);
            if !name.is_ascii()
                || name.is_empty()
                || name.len() > 253
                || !name.split('.').all(|label| {
                    !label.is_empty()
                        && label.len() <= 63
                        && label.as_bytes()[0].is_ascii_alphanumeric()
                        && label.as_bytes()[label.len() - 1].is_ascii_alphanumeric()
                        && label
                            .bytes()
                            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
                })
            {
                return Err("tld_dns_zone must be a valid ASCII domain name".to_owned());
            }
        }
        Ok(())
    }

    pub(crate) fn apply_to_config(&self, config: &mut NetworkConfig) {
        if let Some(value) = self.enable_udp_fec {
            config.enable_udp_fec = Some(value);
        }
        if let Some(value) = self.enable_udp_fec_kcp {
            config.enable_udp_fec_kcp = Some(value);
        }
        if let Some(value) = self.enable_udp_fec_quic {
            config.enable_udp_fec_quic = Some(value);
        }
        if let Some(value) = self.enable_mss_clamp {
            config.enable_mss_clamp = Some(value);
        }

        if let Some(value) = self.data_compress_algo {
            config.data_compress_algo = Some(value);
        }
        if let Some(value) = self.enable_kcp_proxy {
            config.enable_kcp_proxy = Some(value);
        }
        if let Some(value) = self.disable_kcp_input {
            config.disable_kcp_input = Some(value);
        }
        if let Some(value) = self.enable_quic_proxy {
            config.enable_quic_proxy = Some(value);
        }
        if let Some(value) = self.disable_quic_input {
            config.disable_quic_input = Some(value);
        }
        if let Some(value) = &self.encryption_algorithm {
            config.encryption_algorithm = Some(value.clone());
        }
        if let Some(value) = self.disable_encryption {
            config.disable_encryption = Some(value);
        }
        if let Some(value) = &self.default_protocol {
            config.default_protocol = Some(value.clone());
        }
        if let Some(value) = &self.tld_dns_zone {
            config.tld_dns_zone = Some(value.clone());
        }
    }

    pub(crate) fn apply_to_flags(&self, flags: &mut Flags) {
        if let Some(value) = self.enable_udp_fec {
            flags.enable_udp_fec = value;
        }
        if let Some(value) = self.enable_udp_fec_kcp {
            flags.enable_udp_fec_kcp = value;
        }
        if let Some(value) = self.enable_udp_fec_quic {
            flags.enable_udp_fec_quic = value;
        }
        if let Some(value) = self.enable_mss_clamp {
            flags.enable_mss_clamp = value;
        }

        if let Some(value) = self.data_compress_algo {
            flags.data_compress_algo = value;
        }
        if let Some(value) = self.enable_kcp_proxy {
            flags.enable_kcp_proxy = value;
        }
        if let Some(value) = self.disable_kcp_input {
            flags.disable_kcp_input = value;
        }
        if let Some(value) = self.enable_quic_proxy {
            flags.enable_quic_proxy = value;
        }
        if let Some(value) = self.disable_quic_input {
            flags.disable_quic_input = value;
        }
        if let Some(value) = &self.encryption_algorithm {
            flags.encryption_algorithm = value.clone();
        }
        if let Some(value) = self.disable_encryption {
            flags.enable_encryption = !value;
        }
        if let Some(value) = &self.default_protocol {
            flags.default_protocol = value.clone();
        }
        // 为兼容旧版对端，保留对已弃用字段 flags.tld_dns_zone 的同步写入。
        #[allow(deprecated)]
        if let Some(value) = &self.tld_dns_zone {
            flags.tld_dns_zone = value.clone();
        }
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct CentralNetworkIntent {
    pub id: Uuid,
    pub user_id: i32,
    pub display_name: String,
    pub network_name: String,
    pub network_secret: String,
    pub mode: NetworkMode,
    pub virtual_cidr: Option<String>,
    pub secure_mode: bool,
    #[serde(default)]
    pub prefer_ipv6: bool,
    #[serde(default)]
    pub transport: NetworkTransportSettings,
    pub members: Vec<NetworkMemberIntent>,
    pub credentials: Vec<NetworkCredentialIntent>,
    pub acl_policy: Option<AclPolicy>,
}

impl CentralNetworkIntent {
    pub fn remove_device(&mut self, device_id: Uuid) -> bool {
        let removed_members: Vec<_> = self
            .members
            .iter()
            .filter(|member| member.device_id == device_id.to_string())
            .cloned()
            .collect();
        if removed_members.is_empty() {
            return false;
        }
        let removed_member_ids: HashSet<_> =
            removed_members.iter().map(|member| member.id).collect();
        let removed_credential_ids: HashSet<_> = removed_members
            .iter()
            .filter_map(|member| member.credential_id.as_deref())
            .collect();
        let removed_groups: HashSet<_> = self
            .credentials
            .iter()
            .filter(|credential| removed_credential_ids.contains(credential.id.as_str()))
            .flat_map(|credential| credential.grant.acl_groups.iter().cloned())
            .collect();

        self.members
            .retain(|member| !removed_member_ids.contains(&member.id));
        let removed_device_id = device_id.to_string();
        for member in &mut self.members {
            if let Some(exit) = member.proxy_exit.as_mut() {
                exit.allowed_member_device_ids
                    .retain(|id| id != &removed_device_id);
            }
        }
        self.credentials
            .retain(|credential| !removed_credential_ids.contains(credential.id.as_str()));
        let remaining_groups: HashSet<_> = self
            .credentials
            .iter()
            .flat_map(|credential| credential.grant.acl_groups.iter().cloned())
            .collect();
        let removed_groups: HashSet<_> = removed_groups
            .difference(&remaining_groups)
            .cloned()
            .collect();

        if let Some(policy) = &mut self.acl_policy {
            policy
                .member_defaults
                .retain(|id, _| !removed_member_ids.contains(id));
            policy.rules.retain_mut(|rule| {
                rule.sources.retain(|source| match source {
                    AclSource::Member { member_id } => !removed_member_ids.contains(member_id),
                    AclSource::Group { name } => !removed_groups.contains(name),
                    AclSource::All => true,
                });
                rule.destinations.retain(|destination| match destination {
                    AclDestination::Member { member_id }
                    | AclDestination::Subnet { member_id, .. } => {
                        !removed_member_ids.contains(member_id)
                    }
                    AclDestination::All | AclDestination::Address { .. } => true,
                });
                !rule.sources.is_empty() && !rule.destinations.is_empty()
            });
        }
        true
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum NetworkMode {
    PublicServer {
        url: String,
    },
    Manual {
        peer_urls: Vec<String>,
    },
    Standalone,
    Gateway {
        peer_urls: Vec<String>,
        #[serde(default)]
        listeners: Vec<String>,
    },
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ProxyExitSpec {
    pub region: String,
    pub public_endpoints: Vec<String>,
    pub isolation: ProxyIsolationMode,
    pub reality_private_key: String,
    pub reality_public_key: String,
    pub reality_short_id: String,
    pub reality_sni: String,
    pub reality_listen_port: u16,
    pub parallel_lanes: u32,
    pub disable_inner_encryption_on_tls: bool,
    /// When true, only members in `allowed_member_device_ids` receive exit peer URLs and ACL access.
    pub restrict_to_allowed_members: bool,
    /// Explicitly authorized network member device IDs allowed to use this proxy exit.
    pub allowed_member_device_ids: Vec<String>,
    /// Monotonically incremented whenever authorized membership shrinks or credentials rotate.
    #[serde(default)]
    pub revocation_epoch: u64,
}

impl Default for ProxyExitSpec {
    fn default() -> Self {
        Self {
            region: String::new(),
            public_endpoints: Vec::new(),
            isolation: ProxyIsolationMode::ProxyOnly,
            reality_private_key: String::new(),
            reality_public_key: String::new(),
            reality_short_id: String::new(),
            reality_sni: "www.microsoft.com".to_owned(),
            reality_listen_port: 443,
            parallel_lanes: 2,
            disable_inner_encryption_on_tls: true,
            restrict_to_allowed_members: false,
            allowed_member_device_ids: Vec::new(),
            revocation_epoch: 0,
        }
    }
}

impl ProxyExitSpec {
    pub fn allows_member(&self, device_id: &str) -> bool {
        !self.restrict_to_allowed_members
            || self
                .allowed_member_device_ids
                .iter()
                .any(|id| id == device_id)
    }

    /// Rotate `reality_short_id` to a fresh 8-byte hex value guaranteed to differ from
    /// `previous_short_id` and ensure `revocation_epoch` advances beyond `previous_epoch`.
    pub fn rotate_short_id_for_revocation(&mut self, previous_short_id: &str, previous_epoch: u64) {
        use rand::RngCore as _;
        if self.reality_short_id.trim().is_empty() || self.reality_short_id == previous_short_id {
            let mut sid = [0u8; 8];
            rand::rngs::OsRng.fill_bytes(&mut sid);
            let mut next = vela_routing::hex_encode(&sid);
            if next == previous_short_id {
                sid[0] ^= 0xff;
                next = vela_routing::hex_encode(&sid);
            }
            self.reality_short_id = next;
        }
        self.revocation_epoch = self.revocation_epoch.max(previous_epoch.saturating_add(1));
    }

    /// Auto-generate REALITY X25519 keypair and short_id if absent (zero manual key handling).
    pub fn ensure_generated_keys(&mut self) {
        use base64::Engine as _;
        use rand::RngCore as _;
        if self.reality_private_key.trim().is_empty() || self.reality_public_key.trim().is_empty() {
            let mut raw = [0u8; 32];
            rand::rngs::OsRng.fill_bytes(&mut raw);
            let secret = x25519_dalek::StaticSecret::from(raw);
            let public = x25519_dalek::PublicKey::from(&secret);
            self.reality_private_key =
                base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(secret.to_bytes());
            self.reality_public_key =
                base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(public.to_bytes());
        }
        if self.reality_short_id.trim().is_empty() {
            let mut sid = [0u8; 8];
            rand::rngs::OsRng.fill_bytes(&mut sid);
            self.reality_short_id = vela_routing::hex_encode(&sid);
        }
        if self.reality_sni.trim().is_empty() {
            self.reality_sni = "www.microsoft.com".to_owned();
        }
        if self.reality_listen_port == 0 {
            self.reality_listen_port = 443;
        }
        if self.parallel_lanes == 0 {
            self.parallel_lanes = 2;
        }
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct NetworkMemberIntent {
    pub id: Uuid,
    pub device_id: String,
    pub hostname: Option<String>,
    pub virtual_ipv4: Option<String>,
    #[serde(default)]
    pub allocated_ipv4: Option<String>,
    #[serde(default)]
    pub config_override: Option<NetworkConfig>,
    pub credential_id: Option<String>,
    /// 永久管理员分组证明所用的 HMAC 密钥材料；临时成员通过凭据授权认证分组，须留空。
    pub acl_group_secret: Option<String>,
    #[serde(default)]
    pub role: MemberRole,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proxy_exit: Option<ProxyExitSpec>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetworkCredentialIntent {
    pub id: String,
    pub secret: String,
    pub expiry_unix: i64,
    pub grant: CredentialGrant,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CredentialGrant {
    pub acl_groups: Vec<String>,
    pub allow_relay: bool,
    pub allowed_proxy_cidrs: Vec<String>,
    pub reusable: bool,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AclPolicy {
    pub default_action: AclAction,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub member_defaults: BTreeMap<Uuid, AclAction>,
    pub rules: Vec<AclRule>,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AclAction {
    #[default]
    Allow,
    Deny,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AclRule {
    pub id: String,
    pub name: String,
    pub enabled: bool,
    pub action: AclAction,
    pub sources: Vec<AclSource>,
    pub destinations: Vec<AclDestination>,
    pub protocols: Vec<AclProtocolTarget>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum AclSource {
    All,
    Member { member_id: Uuid },
    Group { name: String },
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum AclDestination {
    All,
    Address { cidrs: Vec<String> },
    Member { member_id: Uuid },
    Subnet { member_id: Uuid, cidrs: Vec<String> },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AclProtocol {
    Tcp,
    Udp,
    Icmp,
    Icmpv6,
    Any,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AclProtocolTarget {
    pub protocol: AclProtocol,
    pub ports: Vec<String>,
    pub stateful: bool,
}

pub fn validate_reality_sni(sni: &str) -> Result<(), String> {
    if !sni.is_ascii()
        || sni.is_empty()
        || sni.len() > 253
        || !sni.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && label.as_bytes()[0].is_ascii_alphanumeric()
                && label.as_bytes()[label.len() - 1].is_ascii_alphanumeric()
                && label
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        })
    {
        return Err("reality_sni must be a valid bare ASCII hostname".to_owned());
    }
    Ok(())
}

pub fn validate_public_endpoint(endpoint: &str) -> Result<(), String> {
    if endpoint.is_empty()
        || endpoint.chars().any(char::is_whitespace)
        || endpoint.contains("://")
        || endpoint.contains('/')
        || endpoint.contains('?')
        || endpoint.contains('#')
        || endpoint.contains('&')
    {
        return Err(format!("invalid public endpoint: {endpoint}"));
    }
    if let Ok(addr) = endpoint.parse::<std::net::SocketAddr>() {
        if addr.port() == 0 {
            return Err(format!("public endpoint port must be non-zero: {endpoint}"));
        }
        return Ok(());
    }
    let Some((host, port_str)) = endpoint.rsplit_once(':') else {
        return Err(format!(
            "public endpoint must be host:port or [ipv6]:port: {endpoint}"
        ));
    };
    let port: u16 = port_str
        .parse()
        .map_err(|_| format!("invalid public endpoint port: {endpoint}"))?;
    if port == 0 {
        return Err(format!("public endpoint port must be non-zero: {endpoint}"));
    }
    validate_reality_sni(host).map_err(|_| format!("invalid public endpoint host: {endpoint}"))
}

pub fn member_group_name(member_id: Uuid) -> String {
    format!("member:{member_id}")
}

#[cfg(test)]
mod transport_tests {
    use super::*;

    #[test]
    fn transport_json_is_optional_and_rejects_unknown_fields() {
        let inherited: NetworkTransportSettings = serde_json::from_str("{}").unwrap();
        assert_eq!(inherited, NetworkTransportSettings::default());
        assert_eq!(serde_json::to_string(&inherited).unwrap(), "{}");
        assert!(serde_json::from_str::<NetworkTransportSettings>(r#"{"mtu":1300}"#).is_err());
        assert!(
            serde_json::from_str::<NetworkTransportSettings>(r#"{"enable_kcp_proxy":"false"}"#)
                .is_err()
        );
        for algorithm in [-1, 0, 5, 99] {
            assert!(
                NetworkTransportSettings {
                    data_compress_algo: Some(algorithm),
                    ..Default::default()
                }
                .validate()
                .is_err()
            );
        }
        for algorithm in [1, 2, 3, 4] {
            assert!(
                NetworkTransportSettings {
                    data_compress_algo: Some(algorithm),
                    ..Default::default()
                }
                .validate()
                .is_ok()
            );
        }
    }

    #[test]
    fn config_and_gateway_flags_share_explicit_transport_values() {
        let policy = NetworkTransportSettings {
            enable_udp_fec: None,
            enable_udp_fec_kcp: None,
            enable_udp_fec_quic: None,
            enable_mss_clamp: Some(false),
            data_compress_algo: Some(2),
            enable_kcp_proxy: Some(false),
            disable_kcp_input: Some(false),
            enable_quic_proxy: Some(true),
            disable_quic_input: Some(true),
            encryption_algorithm: Some("aes-256-gcm".to_owned()),
            disable_encryption: Some(false),
            default_protocol: Some("udp".to_owned()),
            tld_dns_zone: Some("mesh.example.".to_owned()),
        };
        let mut config = NetworkConfig {
            mtu: Some(1300),
            enable_kcp_proxy: Some(true),
            disable_kcp_input: Some(true),
            encryption_algorithm: Some("xor".to_owned()),
            disable_encryption: Some(true),
            ..Default::default()
        };
        let mut flags = Flags {
            mtu: 1300,
            enable_kcp_proxy: true,
            disable_kcp_input: true,
            encryption_algorithm: "xor".to_owned(),
            enable_encryption: false,
            ..Default::default()
        };
        policy.apply_to_config(&mut config);
        policy.apply_to_flags(&mut flags);
        assert_eq!(config.data_compress_algo, Some(flags.data_compress_algo));
        assert_eq!(config.enable_mss_clamp, Some(flags.enable_mss_clamp));
        assert_eq!(config.enable_kcp_proxy, Some(flags.enable_kcp_proxy));
        assert_eq!(config.disable_kcp_input, Some(flags.disable_kcp_input));
        assert_eq!(config.enable_quic_proxy, Some(flags.enable_quic_proxy));
        assert_eq!(config.disable_quic_input, Some(flags.disable_quic_input));
        assert_eq!(
            config.encryption_algorithm,
            Some(flags.encryption_algorithm)
        );
        assert_eq!(config.disable_encryption, Some(!flags.enable_encryption));
        assert_eq!(config.default_protocol, Some(flags.default_protocol));
        assert_eq!(config.tld_dns_zone, Some(flags.tld_dns_zone));
        assert_eq!(config.mtu, Some(1300));
        assert_eq!(flags.mtu, 1300);
    }

    #[test]
    fn network_transport_validates_core_algorithms_protocols_and_dns_names() {
        for algorithm in [
            "xor",
            "aes-gcm",
            "aes-256-gcm",
            "chacha20",
            "openssl-aes-gcm",
        ] {
            assert!(
                NetworkTransportSettings {
                    encryption_algorithm: Some(algorithm.to_owned()),
                    ..Default::default()
                }
                .validate()
                .is_ok()
            );
        }
        for protocol in ["tcp", "udp"] {
            assert!(
                NetworkTransportSettings {
                    default_protocol: Some(protocol.to_owned()),
                    ..Default::default()
                }
                .validate()
                .is_ok()
            );
        }
        for zone in ["et.net.", "mesh.example", "MESH.example.", "vpn-1", "a"] {
            assert!(
                NetworkTransportSettings {
                    tld_dns_zone: Some(zone.to_owned()),
                    ..Default::default()
                }
                .validate()
                .is_ok()
            );
        }
        let mut invalid = vec![
            "".to_owned(),
            ".".to_owned(),
            "mesh..example".to_owned(),
            "-mesh.example".to_owned(),
            "mesh-.example".to_owned(),
            "mesh_example".to_owned(),
            "mesh.example..".to_owned(),
            " mesh.example".to_owned(),
            "内网.example".to_owned(),
            "mesh.example\n".to_owned(),
            format!("{}.example", "a".repeat(64)),
        ];
        invalid.push(format!(
            "{}.{}.{}.{}",
            "a".repeat(63),
            "b".repeat(63),
            "c".repeat(63),
            "d".repeat(63)
        ));
        for zone in invalid {
            assert!(
                NetworkTransportSettings {
                    tld_dns_zone: Some(zone),
                    ..Default::default()
                }
                .validate()
                .is_err()
            );
        }
        for policy in [
            NetworkTransportSettings {
                encryption_algorithm: Some("invalid".to_owned()),
                ..Default::default()
            },
            NetworkTransportSettings {
                default_protocol: Some("https".to_owned()),
                ..Default::default()
            },
            NetworkTransportSettings {
                default_protocol: Some("".to_owned()),
                ..Default::default()
            },
        ] {
            assert!(policy.validate().is_err());
        }
    }

    #[test]
    fn remove_device_prunes_proxy_exit_allowed_member_device_ids() {
        let exit_dev = Uuid::new_v4();
        let removed_dev = Uuid::new_v4();
        let kept_dev = Uuid::new_v4();
        let mut intent = CentralNetworkIntent {
            id: Uuid::new_v4(),
            user_id: 1,
            display_name: "mesh".to_owned(),
            network_name: "mesh".to_owned(),
            network_secret: "secret".to_owned(),
            mode: NetworkMode::Standalone,
            virtual_cidr: Some("10.42.0.0/24".to_owned()),
            secure_mode: false,
            prefer_ipv6: false,
            transport: Default::default(),
            members: vec![
                NetworkMemberIntent {
                    id: Uuid::new_v4(),
                    device_id: exit_dev.to_string(),
                    hostname: None,
                    virtual_ipv4: None,
                    allocated_ipv4: None,
                    config_override: None,
                    credential_id: None,
                    acl_group_secret: None,
                    role: MemberRole::ProxyExit,
                    proxy_exit: Some(ProxyExitSpec {
                        restrict_to_allowed_members: true,
                        allowed_member_device_ids: vec![
                            removed_dev.to_string(),
                            kept_dev.to_string(),
                        ],
                        ..Default::default()
                    }),
                },
                NetworkMemberIntent {
                    id: Uuid::new_v4(),
                    device_id: removed_dev.to_string(),
                    hostname: None,
                    virtual_ipv4: None,
                    allocated_ipv4: None,
                    config_override: None,
                    credential_id: None,
                    acl_group_secret: None,
                    role: MemberRole::Mesh,
                    proxy_exit: None,
                },
                NetworkMemberIntent {
                    id: Uuid::new_v4(),
                    device_id: kept_dev.to_string(),
                    hostname: None,
                    virtual_ipv4: None,
                    allocated_ipv4: None,
                    config_override: None,
                    credential_id: None,
                    acl_group_secret: None,
                    role: MemberRole::Mesh,
                    proxy_exit: None,
                },
            ],
            credentials: Vec::new(),
            acl_policy: None,
        };

        assert!(intent.remove_device(removed_dev));
        let exit = intent
            .members
            .iter()
            .find(|m| m.device_id == exit_dev.to_string())
            .unwrap()
            .proxy_exit
            .as_ref()
            .unwrap();
        assert_eq!(exit.allowed_member_device_ids, vec![kept_dev.to_string()]);
    }

    #[test]
    fn reality_sni_and_public_endpoint_validation() {
        for sni in ["www.microsoft.com", "sub-1.example.org", "localhost"] {
            assert!(validate_reality_sni(sni).is_ok(), "{sni}");
        }
        for sni in [
            "",
            "example.com:443",
            "example.com&advertise=1",
            "example.com#frag",
            "example.com?foo=bar",
            "https://example.com",
            "bad host.com",
            "example..com",
            "-bad.com",
        ] {
            assert!(validate_reality_sni(sni).is_err(), "{sni}");
        }
        for ep in [
            "198.51.100.10:443",
            "[2001:db8::30]:8443",
            "edge.example.com:443",
        ] {
            assert!(validate_public_endpoint(ep).is_ok(), "{ep}");
        }
        for ep in [
            "",
            "198.51.100.10",
            "198.51.100.10:0",
            "2001:db8::30:443",
            "https://198.51.100.10:443",
            "198.51.100.10:443?x=1",
            "198.51.100.10:443&x=1",
            "198.51.100.10:443#x",
            "bad host:443",
        ] {
            assert!(validate_public_endpoint(ep).is_err(), "{ep}");
        }
    }
}
