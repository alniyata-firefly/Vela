//! Clash YAML, sing-box JSON, Base64 URI list, and single share URI subscription parser.
//!
//! Normalizes external nodes into `vela_routing::OutboundEndpointSpec` with automatic
//! region inference and regex filtering (never hardcoding node names).

use std::collections::BTreeMap;

use anyhow::{Context, bail};
use base64::Engine as _;
use percent_encoding::percent_decode_str;
use regex::Regex;
use sha2::{Digest, Sha256};
use url::Url;
use vela_routing::{
    ExternalOutboundConfig, OutboundEndpointSpec, OutboundKind, ProtocolSpec, TransportSpec,
    hex_encode,
};

#[derive(Clone, Debug, Default)]
pub struct SubscriptionParseOptions {
    pub format_hint: Option<String>,
    pub include_regex: Option<String>,
    pub exclude_regex: Option<String>,
    pub provider_tag: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct ParsedSubscriptionRule {
    pub match_type: String,
    pub value: String,
    pub target: String,
}

#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub struct SubscriptionParseResult {
    pub detected_format: String,
    pub content_sha256: String,
    pub total_parsed: usize,
    pub endpoints: Vec<OutboundEndpointSpec>,
    #[serde(default)]
    pub rules: Vec<ParsedSubscriptionRule>,
}

pub fn parse_subscription(
    raw: &str,
    opts: &SubscriptionParseOptions,
) -> anyhow::Result<SubscriptionParseResult> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        bail!("subscription content is empty");
    }
    let content_sha256 = hex_encode(&Sha256::digest(trimmed.as_bytes()));
    let hint = opts
        .format_hint
        .as_deref()
        .unwrap_or("auto")
        .trim()
        .to_ascii_lowercase();

    let (detected_format, parsed, parsed_rules) = match hint.as_str() {
        "sing-box" | "singbox" | "json" => (
            "sing-box".to_owned(),
            parse_singbox_json(trimmed)?,
            Vec::new(),
        ),
        "clash" | "yaml" => {
            let (eps, rules) = parse_clash_yaml_with_rules(trimmed)?;
            ("clash".to_owned(), eps, rules)
        }
        "uri" | "base64" => ("uri".to_owned(), parse_uri_or_base64(trimmed)?, Vec::new()),
        _ => auto_detect_and_parse(trimmed)?,
    };

    let total_parsed = parsed.len();
    let include_re = opts
        .include_regex
        .as_deref()
        .filter(|s| !s.trim().is_empty())
        .map(Regex::new)
        .transpose()
        .context("invalid include_regex")?;
    let exclude_re = opts
        .exclude_regex
        .as_deref()
        .filter(|s| !s.trim().is_empty())
        .map(Regex::new)
        .transpose()
        .context("invalid exclude_regex")?;

    let mut endpoints = Vec::with_capacity(parsed.len());
    for (idx, mut ep) in parsed.into_iter().enumerate() {
        if let Some(re) = &include_re {
            if !re.is_match(&ep.name) {
                continue;
            }
        }
        if let Some(re) = &exclude_re {
            if re.is_match(&ep.name) {
                continue;
            }
        }
        if ep.region.is_empty() {
            ep.region = infer_region(&ep.name);
        }
        if !ep.region.is_empty() && !ep.tags.iter().any(|t| t.eq_ignore_ascii_case(&ep.region)) {
            ep.tags.push(ep.region.to_ascii_lowercase());
        }
        if let Some(tag) = &opts.provider_tag {
            if !tag.is_empty() {
                ep.tags.push(tag.clone());
            }
        }
        if ep.id.is_empty() {
            let hash = hex_encode(&Sha256::digest(
                format!("{}:{}:{}", ep.name, idx, ep.region).as_bytes(),
            ));
            ep.id = format!("ext-{}", &hash[..12]);
        }
        endpoints.push(ep);
    }

    Ok(SubscriptionParseResult {
        detected_format,
        content_sha256,
        total_parsed,
        endpoints,
        rules: parsed_rules,
    })
}

fn auto_detect_and_parse(
    text: &str,
) -> anyhow::Result<(
    String,
    Vec<OutboundEndpointSpec>,
    Vec<ParsedSubscriptionRule>,
)> {
    if text.starts_with('{') || text.starts_with('[') {
        if let Ok(list) = parse_singbox_json(text) {
            if !list.is_empty() {
                return Ok(("sing-box".to_owned(), list, Vec::new()));
            }
        }
    }
    if text.contains("proxies:") {
        if let Ok((list, rules)) = parse_clash_yaml_with_rules(text) {
            if !list.is_empty() {
                return Ok(("clash".to_owned(), list, rules));
            }
        }
    }
    let list = parse_uri_or_base64(text)?;
    Ok(("uri".to_owned(), list, Vec::new()))
}

fn parse_singbox_json(text: &str) -> anyhow::Result<Vec<OutboundEndpointSpec>> {
    let val: serde_json::Value = serde_json::from_str(text).context("invalid JSON")?;
    let arr = val
        .get("outbounds")
        .and_then(|v| v.as_array())
        .or_else(|| val.as_array())
        .context("sing-box JSON missing outbounds array")?;
    let mut out = Vec::new();
    for item in arr {
        let Some(kind) = item.get("type").and_then(|v| v.as_str()) else {
            continue;
        };
        let tag = item
            .get("tag")
            .and_then(|v| v.as_str())
            .unwrap_or("unnamed")
            .to_owned();
        let Some(server) = item.get("server").and_then(|v| v.as_str()) else {
            continue;
        };
        let Some(port) = item.get("server_port").and_then(|v| v.as_u64()) else {
            continue;
        };

        let mut transport = TransportSpec {
            network: item
                .get("transport")
                .and_then(|t| t.get("type"))
                .and_then(|v| v.as_str())
                .unwrap_or("tcp")
                .to_owned(),
            ws_path: item
                .get("transport")
                .and_then(|t| t.get("path"))
                .and_then(|v| v.as_str())
                .map(ToOwned::to_owned),
            grpc_service_name: item
                .get("transport")
                .and_then(|t| t.get("service_name"))
                .and_then(|v| v.as_str())
                .map(ToOwned::to_owned),
            ..Default::default()
        };
        if let Some(tls) = item.get("tls") {
            transport.tls = tls
                .get("enabled")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            transport.server_name = tls
                .get("server_name")
                .and_then(|v| v.as_str())
                .map(ToOwned::to_owned);
            transport.skip_cert_verify = tls
                .get("insecure")
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            if let Some(reality) = tls.get("reality") {
                if reality
                    .get("enabled")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false)
                {
                    transport.reality_public_key = reality
                        .get("public_key")
                        .and_then(|v| v.as_str())
                        .map(ToOwned::to_owned);
                    transport.reality_short_id = reality
                        .get("short_id")
                        .and_then(|v| v.as_str())
                        .map(ToOwned::to_owned);
                }
            }
        }

        let protocol = match kind {
            "vless" => ProtocolSpec::Vless {
                uuid: item
                    .get("uuid")
                    .and_then(|v| v.as_str())
                    .unwrap_or_default()
                    .to_owned(),
                flow: item
                    .get("flow")
                    .and_then(|v| v.as_str())
                    .filter(|s| !s.is_empty())
                    .map(ToOwned::to_owned),
            },
            "trojan" => {
                transport.tls = true;
                ProtocolSpec::Trojan {
                    password: item
                        .get("password")
                        .and_then(|v| v.as_str())
                        .unwrap_or_default()
                        .to_owned(),
                }
            }
            "shadowsocks" => ProtocolSpec::Shadowsocks {
                method: item
                    .get("method")
                    .and_then(|v| v.as_str())
                    .unwrap_or("aes-128-gcm")
                    .to_owned(),
                password: item
                    .get("password")
                    .and_then(|v| v.as_str())
                    .unwrap_or_default()
                    .to_owned(),
            },
            "vmess" => ProtocolSpec::Vmess {
                uuid: item
                    .get("uuid")
                    .and_then(|v| v.as_str())
                    .unwrap_or_default()
                    .to_owned(),
                alter_id: item.get("alter_id").and_then(|v| v.as_u64()).unwrap_or(0) as u16,
                security: item
                    .get("security")
                    .and_then(|v| v.as_str())
                    .unwrap_or("auto")
                    .to_owned(),
            },
            "hysteria2" => {
                transport.network = "quic".to_owned();
                transport.tls = true;
                ProtocolSpec::Hysteria2 {
                    password: item
                        .get("password")
                        .and_then(|v| v.as_str())
                        .unwrap_or_default()
                        .to_owned(),
                    obfs: item
                        .get("obfs")
                        .and_then(|o| o.get("type"))
                        .and_then(|v| v.as_str())
                        .map(ToOwned::to_owned),
                    obfs_password: item
                        .get("obfs")
                        .and_then(|o| o.get("password"))
                        .and_then(|v| v.as_str())
                        .map(ToOwned::to_owned),
                    up_mbps: item
                        .get("up_mbps")
                        .and_then(|v| v.as_u64())
                        .map(|v| v as u32),
                    down_mbps: item
                        .get("down_mbps")
                        .and_then(|v| v.as_u64())
                        .map(|v| v as u32),
                }
            }
            "tuic" => {
                transport.network = "quic".to_owned();
                transport.tls = true;
                ProtocolSpec::Tuic {
                    uuid: item
                        .get("uuid")
                        .and_then(|v| v.as_str())
                        .unwrap_or_default()
                        .to_owned(),
                    password: item
                        .get("password")
                        .and_then(|v| v.as_str())
                        .unwrap_or_default()
                        .to_owned(),
                    congestion_control: item
                        .get("congestion_control")
                        .and_then(|v| v.as_str())
                        .map(ToOwned::to_owned),
                }
            }
            _ => continue,
        };

        out.push(OutboundEndpointSpec {
            id: String::new(),
            name: tag.clone(),
            kind: OutboundKind::External,
            region: infer_region(&tag),
            tags: vec![kind.to_owned()],
            native_peer_ip: None,
            native_member_id: None,
            native_l3: None,
            external: Some(ExternalOutboundConfig {
                server: server.to_owned(),
                port: port as u16,
                transport,
                protocol,
                udp: true,
            }),
            weight: 1,
            enabled: true,
        });
    }
    Ok(out)
}

#[derive(serde::Deserialize)]
struct ClashRoot {
    #[serde(default)]
    proxies: Vec<serde_json::Value>,
    #[serde(default)]
    rules: Vec<String>,
}

fn normalize_clash_rule_target(raw: &str) -> &'static str {
    let t = raw.trim();
    let upper = t.to_ascii_uppercase();
    if upper == "DIRECT" || t.contains("直连") || t.contains("国内") {
        "DIRECT"
    } else if upper == "REJECT"
        || upper == "REJECT-DROP"
        || t.contains("拦截")
        || t.contains("广告")
    {
        "REJECT"
    } else {
        "PROXY"
    }
}

fn parse_clash_rules(raw_rules: &[String]) -> Vec<ParsedSubscriptionRule> {
    // Preserve rule semantics while compacting consecutive/grouped rules of identical
    // `(match_type, target)` so hundreds of Clash entries compile cleanly without bloating UI.
    let mut grouped: BTreeMap<(String, String), Vec<String>> = BTreeMap::new();
    let mut order: Vec<(String, String)> = Vec::new();

    for line in raw_rules {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let parts: Vec<&str> = trimmed.split(',').map(str::trim).collect();
        if parts.len() < 3 {
            continue;
        }
        let kind = parts[0].to_ascii_uppercase();
        let val = parts[1];
        let target = normalize_clash_rule_target(parts[2]);
        if val.is_empty() {
            continue;
        }
        let match_type = match kind.as_str() {
            "DOMAIN-SUFFIX" => "domain_suffix",
            "DOMAIN" => "domain",
            "DOMAIN-KEYWORD" => "domain_keyword",
            "IP-CIDR" | "IP-CIDR6" => "ip_cidr",
            "DST-PORT" => "dst_port",
            "RULE-SET" => "rule_set",
            _ => continue,
        };
        let key = (match_type.to_owned(), target.to_owned());
        let list = grouped.entry(key.clone()).or_insert_with(|| {
            order.push(key);
            Vec::new()
        });
        if !list
            .iter()
            .any(|existing| existing.eq_ignore_ascii_case(val))
        {
            list.push(val.to_owned());
        }
    }

    order
        .into_iter()
        .filter_map(|key| {
            let values = grouped.remove(&key)?;
            if values.is_empty() {
                return None;
            }
            Some(ParsedSubscriptionRule {
                match_type: key.0,
                value: values.join(","),
                target: key.1,
            })
        })
        .collect()
}

fn parse_clash_yaml_with_rules(
    text: &str,
) -> anyhow::Result<(Vec<OutboundEndpointSpec>, Vec<ParsedSubscriptionRule>)> {
    let root: ClashRoot = serde_saphyr::from_str(text).context("invalid Clash YAML")?;
    let parsed_rules = parse_clash_rules(&root.rules);
    let mut out = Vec::new();
    for item in root.proxies {
        let Some(kind) = item.get("type").and_then(|v| v.as_str()) else {
            continue;
        };
        let name = item
            .get("name")
            .and_then(|v| v.as_str())
            .unwrap_or("unnamed")
            .to_owned();
        let Some(server) = item.get("server").and_then(|v| v.as_str()) else {
            continue;
        };
        let Some(port) = item.get("port").and_then(|v| {
            v.as_u64()
                .or_else(|| v.as_str().and_then(|s| s.parse::<u64>().ok()))
        }) else {
            continue;
        };

        let mut ws_headers = BTreeMap::new();
        if let Some(hdrs) = item
            .get("ws-opts")
            .and_then(|w| w.get("headers"))
            .and_then(|h| h.as_object())
        {
            for (k, v) in hdrs {
                if let Some(s) = v.as_str() {
                    ws_headers.insert(k.clone(), s.to_owned());
                }
            }
        }
        let mut transport = TransportSpec {
            network: item
                .get("network")
                .and_then(|v| v.as_str())
                .unwrap_or("tcp")
                .to_owned(),
            tls: item.get("tls").and_then(|v| v.as_bool()).unwrap_or(false),
            server_name: item
                .get("servername")
                .or_else(|| item.get("sni"))
                .and_then(|v| v.as_str())
                .map(ToOwned::to_owned),
            skip_cert_verify: item
                .get("skip-cert-verify")
                .and_then(|v| v.as_bool())
                .unwrap_or(false),
            reality_public_key: item
                .get("reality-opts")
                .and_then(|r| r.get("public-key"))
                .and_then(|v| v.as_str())
                .map(ToOwned::to_owned),
            reality_short_id: item
                .get("reality-opts")
                .and_then(|r| r.get("short-id"))
                .and_then(|v| v.as_str())
                .map(ToOwned::to_owned),
            fingerprint: item
                .get("client-fingerprint")
                .and_then(|v| v.as_str())
                .map(ToOwned::to_owned),
            ws_path: item
                .get("ws-opts")
                .and_then(|w| w.get("path"))
                .and_then(|v| v.as_str())
                .map(ToOwned::to_owned),
            ws_headers,
            grpc_service_name: item
                .get("grpc-opts")
                .and_then(|g| g.get("grpc-service-name"))
                .and_then(|v| v.as_str())
                .map(ToOwned::to_owned),
            ..Default::default()
        };

        let protocol = match kind {
            "vless" => ProtocolSpec::Vless {
                uuid: item
                    .get("uuid")
                    .and_then(|v| v.as_str())
                    .unwrap_or_default()
                    .to_owned(),
                flow: item
                    .get("flow")
                    .and_then(|v| v.as_str())
                    .filter(|s| !s.is_empty())
                    .map(ToOwned::to_owned),
            },
            "trojan" => {
                transport.tls = true;
                ProtocolSpec::Trojan {
                    password: item
                        .get("password")
                        .and_then(|v| v.as_str())
                        .unwrap_or_default()
                        .to_owned(),
                }
            }
            "ss" | "shadowsocks" => ProtocolSpec::Shadowsocks {
                method: item
                    .get("cipher")
                    .and_then(|v| v.as_str())
                    .unwrap_or("aes-128-gcm")
                    .to_owned(),
                password: item
                    .get("password")
                    .and_then(|v| v.as_str())
                    .unwrap_or_default()
                    .to_owned(),
            },
            "vmess" => ProtocolSpec::Vmess {
                uuid: item
                    .get("uuid")
                    .and_then(|v| v.as_str())
                    .unwrap_or_default()
                    .to_owned(),
                alter_id: item.get("alterId").and_then(|v| v.as_u64()).unwrap_or(0) as u16,
                security: item
                    .get("cipher")
                    .and_then(|v| v.as_str())
                    .unwrap_or("auto")
                    .to_owned(),
            },
            "hysteria2" => {
                transport.network = "quic".to_owned();
                transport.tls = true;
                ProtocolSpec::Hysteria2 {
                    password: item
                        .get("password")
                        .and_then(|v| v.as_str())
                        .unwrap_or_default()
                        .to_owned(),
                    obfs: item
                        .get("obfs")
                        .and_then(|v| v.as_str())
                        .map(ToOwned::to_owned),
                    obfs_password: item
                        .get("obfs-password")
                        .and_then(|v| v.as_str())
                        .map(ToOwned::to_owned),
                    up_mbps: None,
                    down_mbps: None,
                }
            }
            "tuic" => {
                transport.network = "quic".to_owned();
                transport.tls = true;
                ProtocolSpec::Tuic {
                    uuid: item
                        .get("uuid")
                        .and_then(|v| v.as_str())
                        .unwrap_or_default()
                        .to_owned(),
                    password: item
                        .get("password")
                        .and_then(|v| v.as_str())
                        .unwrap_or_default()
                        .to_owned(),
                    congestion_control: item
                        .get("congestion-controller")
                        .and_then(|v| v.as_str())
                        .map(ToOwned::to_owned),
                }
            }
            _ => continue,
        };

        out.push(OutboundEndpointSpec {
            id: String::new(),
            name: name.clone(),
            kind: OutboundKind::External,
            region: infer_region(&name),
            tags: vec![kind.to_owned()],
            native_peer_ip: None,
            native_member_id: None,
            native_l3: None,
            external: Some(ExternalOutboundConfig {
                server: server.to_owned(),
                port: port as u16,
                transport,
                protocol,
                udp: item.get("udp").and_then(|v| v.as_bool()).unwrap_or(true),
            }),
            weight: 1,
            enabled: true,
        });
    }
    Ok((out, parsed_rules))
}

fn parse_uri_or_base64(text: &str) -> anyhow::Result<Vec<OutboundEndpointSpec>> {
    let decoded = if !text.contains("://") {
        let cleaned: String = text.chars().filter(|c| !c.is_whitespace()).collect();
        let bytes = base64::engine::general_purpose::STANDARD
            .decode(&cleaned)
            .or_else(|_| base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(&cleaned))
            .context("input is neither URI list nor valid Base64")?;
        String::from_utf8(bytes).context("decoded base64 subscription is not UTF-8")?
    } else {
        text.to_owned()
    };

    let mut out = Vec::new();
    for line in decoded.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Ok(Some(ep)) = parse_single_uri(line) {
            out.push(ep);
        }
    }
    Ok(out)
}

pub fn parse_single_uri(uri: &str) -> anyhow::Result<Option<OutboundEndpointSpec>> {
    let url = Url::parse(uri)?;
    let scheme = url.scheme().to_ascii_lowercase();
    let name = url
        .fragment()
        .map(|f| percent_decode_str(f).decode_utf8_lossy().into_owned())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| {
            format!(
                "{}:{}",
                url.host_str().unwrap_or("node"),
                url.port().unwrap_or(443)
            )
        });
    let query: BTreeMap<String, String> = url
        .query_pairs()
        .map(|(k, v)| (k.into_owned(), v.into_owned()))
        .collect();

    match scheme.as_str() {
        "vless" => {
            let server = url.host_str().context("vless missing host")?.to_owned();
            let port = url.port().unwrap_or(443);
            let security = query.get("security").map(String::as_str).unwrap_or("none");
            let transport = TransportSpec {
                network: query
                    .get("type")
                    .cloned()
                    .unwrap_or_else(|| "tcp".to_owned()),
                tls: security == "tls" || security == "reality",
                server_name: query.get("sni").cloned(),
                reality_public_key: query.get("pbk").cloned(),
                reality_short_id: query.get("sid").cloned(),
                fingerprint: query.get("fp").cloned(),
                ws_path: query.get("path").cloned(),
                grpc_service_name: query.get("serviceName").cloned(),
                ..Default::default()
            };
            Ok(Some(OutboundEndpointSpec {
                id: String::new(),
                name: name.clone(),
                kind: OutboundKind::External,
                region: infer_region(&name),
                tags: vec!["vless".to_owned()],
                native_peer_ip: None,
                native_member_id: None,
                native_l3: None,
                external: Some(ExternalOutboundConfig {
                    server,
                    port,
                    transport,
                    protocol: ProtocolSpec::Vless {
                        uuid: url.username().to_owned(),
                        flow: query.get("flow").filter(|s| !s.is_empty()).cloned(),
                    },
                    udp: true,
                }),
                weight: 1,
                enabled: true,
            }))
        }
        "trojan" => {
            let server = url.host_str().context("trojan missing host")?.to_owned();
            let port = url.port().unwrap_or(443);
            let transport = TransportSpec {
                network: query
                    .get("type")
                    .cloned()
                    .unwrap_or_else(|| "tcp".to_owned()),
                tls: true,
                server_name: query.get("sni").cloned(),
                skip_cert_verify: query
                    .get("allowInsecure")
                    .is_some_and(|v| v == "1" || v == "true"),
                ws_path: query.get("path").cloned(),
                ..Default::default()
            };
            Ok(Some(OutboundEndpointSpec {
                id: String::new(),
                name: name.clone(),
                kind: OutboundKind::External,
                region: infer_region(&name),
                tags: vec!["trojan".to_owned()],
                native_peer_ip: None,
                native_member_id: None,
                native_l3: None,
                external: Some(ExternalOutboundConfig {
                    server,
                    port,
                    transport,
                    protocol: ProtocolSpec::Trojan {
                        password: percent_decode_str(url.username())
                            .decode_utf8_lossy()
                            .into_owned(),
                    },
                    udp: true,
                }),
                weight: 1,
                enabled: true,
            }))
        }
        "ss" => {
            let server = url.host_str().context("ss missing host")?.to_owned();
            let port = url.port().unwrap_or(8388);
            let (method, password) = if let Some(pass) = url.password() {
                (
                    percent_decode_str(url.username())
                        .decode_utf8_lossy()
                        .into_owned(),
                    percent_decode_str(pass).decode_utf8_lossy().into_owned(),
                )
            } else {
                let raw_user = percent_decode_str(url.username())
                    .decode_utf8_lossy()
                    .into_owned();
                let decoded = base64::engine::general_purpose::URL_SAFE_NO_PAD
                    .decode(raw_user.trim_end_matches('='))
                    .or_else(|_| base64::engine::general_purpose::STANDARD.decode(&raw_user))
                    .context("invalid base64 ss userinfo")?;
                let pair = String::from_utf8(decoded)?;
                let (m, p) = pair
                    .split_once(':')
                    .context("ss userinfo missing ':' separator")?;
                (m.to_owned(), p.to_owned())
            };
            Ok(Some(OutboundEndpointSpec {
                id: String::new(),
                name: name.clone(),
                kind: OutboundKind::External,
                region: infer_region(&name),
                tags: vec!["shadowsocks".to_owned()],
                native_peer_ip: None,
                native_member_id: None,
                native_l3: None,
                external: Some(ExternalOutboundConfig {
                    server,
                    port,
                    transport: TransportSpec {
                        network: "tcp".to_owned(),
                        ..Default::default()
                    },
                    protocol: ProtocolSpec::Shadowsocks { method, password },
                    udp: true,
                }),
                weight: 1,
                enabled: true,
            }))
        }
        "vmess" => {
            let raw_b64 = uri
                .strip_prefix("vmess://")
                .or_else(|| uri.strip_prefix("VMESS://"))
                .unwrap_or_default()
                .trim();
            let cleaned: String = raw_b64.chars().filter(|c| !c.is_whitespace()).collect();
            let decoded = base64::engine::general_purpose::STANDARD
                .decode(&cleaned)
                .or_else(|_| {
                    base64::engine::general_purpose::URL_SAFE_NO_PAD
                        .decode(cleaned.trim_end_matches('='))
                })
                .context("invalid base64 vmess payload")?;
            let json: serde_json::Value = serde_json::from_slice(&decoded)?;
            let server = json
                .get("add")
                .and_then(|v| v.as_str())
                .context("vmess missing add")?
                .to_owned();
            let port = json
                .get("port")
                .and_then(|v| {
                    v.as_u64()
                        .or_else(|| v.as_str().and_then(|s| s.parse::<u64>().ok()))
                })
                .unwrap_or(443) as u16;
            let uuid = json
                .get("id")
                .and_then(|v| v.as_str())
                .unwrap_or_default()
                .to_owned();
            let alter_id = json
                .get("aid")
                .and_then(|v| {
                    v.as_u64()
                        .or_else(|| v.as_str().and_then(|s| s.parse::<u64>().ok()))
                })
                .unwrap_or(0) as u16;
            let ps = json
                .get("ps")
                .and_then(|v| v.as_str())
                .filter(|s| !s.is_empty())
                .map(ToOwned::to_owned)
                .unwrap_or_else(|| format!("{server}:{port}"));
            let net = json
                .get("net")
                .and_then(|v| v.as_str())
                .unwrap_or("tcp")
                .to_owned();
            let tls = json
                .get("tls")
                .and_then(|v| v.as_str())
                .is_some_and(|v| v.eq_ignore_ascii_case("tls"));
            let mut ws_headers = BTreeMap::new();
            if let Some(host) = json
                .get("host")
                .and_then(|v| v.as_str())
                .filter(|s| !s.is_empty())
            {
                ws_headers.insert("Host".to_owned(), host.to_owned());
            }
            let transport = TransportSpec {
                network: net,
                tls,
                server_name: json
                    .get("sni")
                    .or_else(|| json.get("host"))
                    .and_then(|v| v.as_str())
                    .filter(|s| !s.is_empty())
                    .map(ToOwned::to_owned),
                ws_path: json
                    .get("path")
                    .and_then(|v| v.as_str())
                    .filter(|s| !s.is_empty())
                    .map(ToOwned::to_owned),
                ws_headers,
                ..Default::default()
            };
            Ok(Some(OutboundEndpointSpec {
                id: String::new(),
                name: ps.clone(),
                kind: OutboundKind::External,
                region: infer_region(&ps),
                tags: vec!["vmess".to_owned()],
                native_peer_ip: None,
                native_member_id: None,
                native_l3: None,
                external: Some(ExternalOutboundConfig {
                    server,
                    port,
                    transport,
                    protocol: ProtocolSpec::Vmess {
                        uuid,
                        alter_id,
                        security: json
                            .get("scy")
                            .and_then(|v| v.as_str())
                            .unwrap_or("auto")
                            .to_owned(),
                    },
                    udp: true,
                }),
                weight: 1,
                enabled: true,
            }))
        }
        "hysteria2" | "hy2" => {
            let server = url.host_str().context("hysteria2 missing host")?.to_owned();
            let port = url.port().unwrap_or(443);
            let password = percent_decode_str(url.username())
                .decode_utf8_lossy()
                .into_owned();
            let transport = TransportSpec {
                network: "quic".to_owned(),
                tls: true,
                server_name: query.get("sni").cloned(),
                skip_cert_verify: query
                    .get("insecure")
                    .is_some_and(|v| v == "1" || v == "true"),
                ..Default::default()
            };
            Ok(Some(OutboundEndpointSpec {
                id: String::new(),
                name: name.clone(),
                kind: OutboundKind::External,
                region: infer_region(&name),
                tags: vec!["hysteria2".to_owned()],
                native_peer_ip: None,
                native_member_id: None,
                native_l3: None,
                external: Some(ExternalOutboundConfig {
                    server,
                    port,
                    transport,
                    protocol: ProtocolSpec::Hysteria2 {
                        password,
                        obfs: query.get("obfs").cloned(),
                        obfs_password: query.get("obfs-password").cloned(),
                        up_mbps: None,
                        down_mbps: None,
                    },
                    udp: true,
                }),
                weight: 1,
                enabled: true,
            }))
        }
        "tuic" => {
            let server = url.host_str().context("tuic missing host")?.to_owned();
            let port = url.port().unwrap_or(443);
            let uuid = percent_decode_str(url.username())
                .decode_utf8_lossy()
                .into_owned();
            let password = url
                .password()
                .map(|p| percent_decode_str(p).decode_utf8_lossy().into_owned())
                .unwrap_or_default();
            let transport = TransportSpec {
                network: "quic".to_owned(),
                tls: true,
                server_name: query.get("sni").cloned(),
                skip_cert_verify: query
                    .get("allow_insecure")
                    .or_else(|| query.get("insecure"))
                    .is_some_and(|v| v == "1" || v == "true"),
                ..Default::default()
            };
            Ok(Some(OutboundEndpointSpec {
                id: String::new(),
                name: name.clone(),
                kind: OutboundKind::External,
                region: infer_region(&name),
                tags: vec!["tuic".to_owned()],
                native_peer_ip: None,
                native_member_id: None,
                native_l3: None,
                external: Some(ExternalOutboundConfig {
                    server,
                    port,
                    transport,
                    protocol: ProtocolSpec::Tuic {
                        uuid,
                        password,
                        congestion_control: query.get("congestion_control").cloned(),
                    },
                    udp: true,
                }),
                weight: 1,
                enabled: true,
            }))
        }
        _ => Ok(None),
    }
}

pub fn infer_region(name: &str) -> String {
    let upper = name.to_ascii_uppercase();
    if name.contains("香港") || upper.contains("HK") || upper.contains("HONG KONG") {
        "HK".to_owned()
    } else if name.contains("台湾")
        || name.contains("台灣")
        || upper.contains("TW")
        || upper.contains("TAIWAN")
    {
        "TW".to_owned()
    } else if name.contains("日本")
        || upper.contains("JP")
        || upper.contains("TOKYO")
        || upper.contains("OSAKA")
    {
        "JP".to_owned()
    } else if name.contains("新加坡")
        || name.contains("狮城")
        || upper.contains("SG")
        || upper.contains("SINGAPORE")
    {
        "SG".to_owned()
    } else if name.contains("美国")
        || name.contains("美國")
        || upper.contains("US")
        || upper.contains("USA")
    {
        "US".to_owned()
    } else if name.contains("韩国") || upper.contains("KR") || upper.contains("SEOUL") {
        "KR".to_owned()
    } else if name.contains("德国") || upper.contains("DE") || upper.contains("FRANKFURT") {
        "DE".to_owned()
    } else if name.contains("英国") || upper.contains("UK") || upper.contains("LONDON") {
        "GB".to_owned()
    } else if name.contains("法国") || upper.contains("FR") || upper.contains("PARIS") {
        "FR".to_owned()
    } else if name.contains("加拿大") || upper.contains("CANADA") {
        "CA".to_owned()
    } else if name.contains("澳大利亚") || name.contains("澳洲") || upper.contains("AUSTRALIA")
    {
        "AU".to_owned()
    } else if name.contains("印度") || upper.contains("INDIA") {
        "IN".to_owned()
    } else if name.contains("土耳其") || upper.contains("TURKEY") {
        "TR".to_owned()
    } else if name.contains("俄罗斯") || upper.contains("RUSSIA") {
        "RU".to_owned()
    } else if name.contains("阿根廷") || upper.contains("ARGENTINA") {
        "AR".to_owned()
    } else if name.contains("乌克兰") || upper.contains("UKRAINE") {
        "UA".to_owned()
    } else {
        String::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_clash_yaml_and_filters_free_nodes() {
        let yaml = r#"
proxies:
  - name: "香港 IEPL 01"
    type: trojan
    server: hk1.example.com
    port: 443
    password: secret
    sni: hk1.example.com
  - name: "免费试用-新加坡"
    type: ss
    server: free.example.com
    port: 8388
    cipher: aes-128-gcm
    password: pass
  - name: "TW-Reality"
    type: vless
    server: 203.0.113.5
    port: 443
    uuid: 11111111-2222-3333-4444-555555555555
    tls: true
    servername: www.microsoft.com
    reality-opts:
      public-key: abcdef
      short-id: 01020304
"#;
        let res = parse_subscription(
            yaml,
            &SubscriptionParseOptions {
                exclude_regex: Some("免费|试用".to_owned()),
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(res.detected_format, "clash");
        assert_eq!(res.total_parsed, 3);
        assert_eq!(res.endpoints.len(), 2);
        assert_eq!(res.endpoints[0].region, "HK");
        assert_eq!(res.endpoints[1].region, "TW");
    }

    #[test]
    fn parses_singbox_json_and_base64_uris() {
        let sb = r#"{
          "outbounds": [
            {"type":"shadowsocks","tag":"JP-Tokyo","server":"jp.example.com","server_port":8388,"method":"2022-blake3-aes-128-gcm","password":"YWJjZGVmZ2hpamtsbW5vcA=="}
          ]
        }"#;
        let res = parse_subscription(sb, &SubscriptionParseOptions::default()).unwrap();
        assert_eq!(res.detected_format, "sing-box");
        assert_eq!(res.endpoints.len(), 1);
        assert_eq!(res.endpoints[0].region, "JP");

        let uris = "vless://11111111-2222-3333-4444-555555555555@203.0.113.9:443?security=reality&sni=www.microsoft.com&pbk=pub&sid=abcd#Taiwan%20Node\ntrojan://pw@hk.example.com:443?sni=hk.example.com#HK-01\n";
        let encoded = base64::engine::general_purpose::STANDARD.encode(uris);
        let res2 = parse_subscription(&encoded, &SubscriptionParseOptions::default()).unwrap();
        assert_eq!(res2.endpoints.len(), 2);
        assert_eq!(res2.endpoints[0].region, "TW");
        assert_eq!(res2.endpoints[1].region, "HK");
    }

    #[test]
    fn parses_vmess_hysteria2_and_tuic_share_uris() {
        let vmess_json = r#"{"v":"2","ps":"新加坡 VMess","add":"sg.example.com","port":"443","id":"11111111-2222-3333-4444-555555555555","aid":"0","net":"ws","path":"/ws","tls":"tls","sni":"sg.example.com"}"#;
        let vmess_uri = format!(
            "vmess://{}",
            base64::engine::general_purpose::STANDARD.encode(vmess_json)
        );
        let text = format!(
            "{vmess_uri}\nhysteria2://hy2pass@jp.example.com:8443?sni=jp.example.com&obfs=salamander&obfs-password=ob#日本-Hy2\ntuic://11111111-2222-3333-4444-555555555555:tuicpass@us.example.com:443?sni=us.example.com&congestion_control=bbr#US-TUIC\n"
        );
        let parsed = parse_subscription(&text, &SubscriptionParseOptions::default()).unwrap();
        assert_eq!(parsed.endpoints.len(), 3);
        assert_eq!(parsed.endpoints[0].region, "SG");
        assert_eq!(parsed.endpoints[1].region, "JP");
        assert_eq!(parsed.endpoints[2].region, "US");
        assert!(matches!(
            parsed.endpoints[0].external.as_ref().unwrap().protocol,
            ProtocolSpec::Vmess { .. }
        ));
        assert!(matches!(
            parsed.endpoints[1].external.as_ref().unwrap().protocol,
            ProtocolSpec::Hysteria2 { .. }
        ));
        assert!(matches!(
            parsed.endpoints[2].external.as_ref().unwrap().protocol,
            ProtocolSpec::Tuic { .. }
        ));
    }
}
