//! Clash YAML, sing-box JSON, Base64 URI list, and single share URI subscription parser.
//!
//! Normalizes external nodes, policy groups, rule-sets, ordered routing rules, sub-rules,
//! and DNS policies into `vela_routing` types with automatic region inference and regex
//! filtering (never hardcoding node names).

use std::collections::{BTreeMap, HashMap, HashSet};

use anyhow::{Context, bail};
use base64::Engine as _;
use percent_encoding::percent_decode_str;
use regex::Regex;
use sha2::{Digest, Sha256};
use url::Url;
use vela_routing::rules::wildcard_domain_to_regex;
use vela_routing::{
    DnsAction, DnsRuleSpec, ExternalOutboundConfig, NativeL3OutboundConfig, OutboundEndpointSpec,
    OutboundKind, PolicyGroupFilter, PolicyGroupKind, PolicyGroupSpec, ProtocolSpec,
    ProxyPolicyBundle, ProxyPresetMode, RoutingMode, RuleAction, RuleMatch, RuleRouteOptions,
    RuleSetFormat, RuleSetSpec, RuleSpec, SubscriptionRuleMode, SubscriptionSourceSpec,
    TransportSpec, default_latency_threshold_ms, default_probe_interval_secs, default_probe_url,
    hex_encode,
};

const DEFAULT_RULESET_MAX_BYTES: u64 = 16 * 1024 * 1024;
const DEFAULT_RULESET_UPDATE_SECS: u64 = 86_400;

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

#[derive(Clone, Debug, Default, serde::Serialize, serde::Deserialize)]
pub struct SubscriptionParseResult {
    pub detected_format: String,
    pub content_sha256: String,
    pub total_parsed: usize,
    pub endpoints: Vec<OutboundEndpointSpec>,
    #[serde(default)]
    pub groups: Vec<PolicyGroupSpec>,
    #[serde(default)]
    pub rule_sets: Vec<RuleSetSpec>,
    #[serde(default)]
    pub rules: Vec<RuleSpec>,
    #[serde(default)]
    pub sub_rules: BTreeMap<String, Vec<RuleSpec>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub final_target: Option<String>,
    #[serde(default)]
    pub fake_ip_filter: Vec<String>,
    #[serde(default)]
    pub dns_rules: Vec<DnsRuleSpec>,
    #[serde(default)]
    pub warnings: Vec<String>,
    #[serde(default)]
    pub legacy_rules: Vec<ParsedSubscriptionRule>,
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

    let mut result = match hint.as_str() {
        "sing-box" | "singbox" | "json" => parse_singbox_json_full(trimmed, opts)?,
        "clash" | "yaml" => parse_clash_yaml_full(trimmed, opts)?,
        "uri" | "base64" => parse_uri_or_base64_full(trimmed, opts)?,
        _ => auto_detect_and_parse(trimmed, opts)?,
    };
    result.content_sha256 = content_sha256;
    Ok(result)
}

/// Parse standalone rule text in either sing-box JSON (`[...]` / `{ "rules": [...] }` /
/// `{ "route": { "rules": [...] } }`) or Clash YAML/text line format.
pub fn parse_rules_text(text: &str) -> (Vec<RuleSpec>, Vec<RuleSetSpec>, Vec<String>) {
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return (Vec::new(), Vec::new(), Vec::new());
    }

    if trimmed.starts_with('[') || trimmed.starts_with('{') {
        return parse_singbox_rules_json_text(trimmed);
    }

    let mut cleaned_lines = Vec::new();
    for raw in trimmed.lines() {
        if let Some(line) = clean_clash_rule_line(raw) {
            cleaned_lines.push(line);
        }
    }

    let name_to_id = HashMap::new();
    let excluded_names = HashSet::new();
    let mut rule_sets = Vec::new();
    let mut warnings = Vec::new();
    let (rules, _final_target) = parse_clash_rule_list(
        &cleaned_lines,
        "rule",
        false,
        &name_to_id,
        &excluded_names,
        &mut rule_sets,
        &mut warnings,
    );
    (rules, rule_sets, warnings)
}

/// Apply a parsed subscription result into a `ProxyPolicyBundle` according to `source.rule_mode`.
///
/// - Tags imported endpoints with `sub:<source.id>` (deduped) and replaces only previous endpoints
///   belonging to `sub:<source.id>`.
/// - In `NodesOnly` mode: preserves all existing rules, override rules, sub-rules, final target,
///   and rule-sets; updates the default group (or `"PROXY"`) with the fresh endpoints.
/// - In `FullProfile` mode: preserves `bundle.override_rules`, replaces groups/rules/sub-rules,
///   injects `native_exit_ids`, merges rule-sets, updates `final_target`, sets `SmartRule` +
///   `ProxyPresetMode::Custom`, and merges DNS `fake_ip_filter` and `dns_rules`.
pub fn apply_subscription_to_bundle(
    bundle: &mut ProxyPolicyBundle,
    source: &SubscriptionSourceSpec,
    parsed: &SubscriptionParseResult,
    native_exit_ids: &[String],
) {
    let sub_tag = format!("sub:{}", source.id);

    let old_sub_ep_ids: HashSet<String> = bundle
        .endpoints
        .iter()
        .filter(|ep| ep.tags.iter().any(|t| t == &sub_tag))
        .map(|ep| ep.id.clone())
        .collect();

    bundle
        .endpoints
        .retain(|ep| !ep.tags.iter().any(|t| t == &sub_tag));

    let mut new_endpoints = Vec::with_capacity(parsed.endpoints.len());
    let mut new_ep_ids = Vec::with_capacity(parsed.endpoints.len());
    let mut new_id_set = HashSet::with_capacity(parsed.endpoints.len());
    for ep in &parsed.endpoints {
        let mut cloned = ep.clone();
        if !cloned.tags.iter().any(|t| t == &sub_tag) {
            cloned.tags.push(sub_tag.clone());
        }
        if new_id_set.insert(cloned.id.clone()) {
            new_ep_ids.push(cloned.id.clone());
            new_endpoints.push(cloned);
        }
    }

    // Avoid duplicate IDs if another endpoint happened to share the same ID.
    bundle.endpoints.retain(|ep| !new_id_set.contains(&ep.id));
    bundle.endpoints.extend(new_endpoints);

    match source.rule_mode {
        SubscriptionRuleMode::NodesOnly => {
            // Remove stale IDs from the previous refresh of this subscription from all groups.
            for group in &mut bundle.groups {
                group
                    .candidates
                    .retain(|c| !old_sub_ep_ids.contains(c) || new_id_set.contains(c));
                if let Some(def) = &group.default_target {
                    if old_sub_ep_ids.contains(def) && !new_id_set.contains(def) {
                        group.default_target = None;
                    }
                }
            }

            let target_group = if bundle.default_group.trim().is_empty() {
                bundle.default_group = "PROXY".to_owned();
                "PROXY".to_owned()
            } else {
                bundle.default_group.clone()
            };

            if let Some(group) = bundle.groups.iter_mut().find(|g| g.name == target_group) {
                for id in &new_ep_ids {
                    if !group.candidates.contains(id) {
                        group.candidates.push(id.clone());
                    }
                }
            } else {
                bundle.groups.push(PolicyGroupSpec {
                    name: target_group,
                    kind: PolicyGroupKind::Select,
                    candidates: new_ep_ids.clone(),
                    filter: None,
                    default_target: new_ep_ids.first().cloned(),
                    probe_url: default_probe_url(),
                    probe_interval_secs: default_probe_interval_secs(),
                    latency_threshold_ms: default_latency_threshold_ms(),
                    tolerance_ms: 0,
                    region_priority: Vec::new(),
                });
            }
        }
        SubscriptionRuleMode::FullProfile => {
            // 1. Replace groups with parsed groups (or build default PROXY Select group if empty).
            if !parsed.groups.is_empty() {
                bundle.groups = parsed.groups.clone();
            } else {
                bundle.groups = vec![PolicyGroupSpec {
                    name: "PROXY".to_owned(),
                    kind: PolicyGroupKind::Select,
                    candidates: new_ep_ids.clone(),
                    filter: None,
                    default_target: new_ep_ids.first().cloned(),
                    probe_url: default_probe_url(),
                    probe_interval_secs: default_probe_interval_secs(),
                    latency_threshold_ms: default_latency_threshold_ms(),
                    tolerance_ms: 0,
                    region_priority: Vec::new(),
                }];
            }

            // 2. Inject native exit IDs into configured target groups (or primary/default/first Select group).
            if !native_exit_ids.is_empty() {
                if !source.inject_native_exits_to_groups.is_empty() {
                    let target_set: HashSet<&str> = source
                        .inject_native_exits_to_groups
                        .iter()
                        .map(String::as_str)
                        .collect();
                    for group in &mut bundle.groups {
                        if target_set.contains(group.name.as_str()) {
                            for nid in native_exit_ids {
                                if !group.candidates.contains(nid) {
                                    group.candidates.push(nid.clone());
                                }
                            }
                        }
                    }
                } else {
                    let primary_idx = bundle
                        .groups
                        .iter()
                        .position(|g| {
                            !bundle.default_group.is_empty() && g.name == bundle.default_group
                        })
                        .or_else(|| {
                            parsed
                                .final_target
                                .as_deref()
                                .and_then(|ft| bundle.groups.iter().position(|g| g.name == ft))
                        })
                        .or_else(|| {
                            bundle
                                .groups
                                .iter()
                                .position(|g| g.kind == PolicyGroupKind::Select)
                        })
                        .or_else(|| (!bundle.groups.is_empty()).then_some(0));

                    if let Some(idx) = primary_idx {
                        let group = &mut bundle.groups[idx];
                        for nid in native_exit_ids {
                            if !group.candidates.contains(nid) {
                                group.candidates.push(nid.clone());
                            }
                        }
                    }
                }
            }

            // Keep default_group aligned with an existing group when it does not match.
            if bundle.default_group.trim().is_empty()
                || !bundle.groups.iter().any(|g| g.name == bundle.default_group)
            {
                if let Some(ft) = parsed
                    .final_target
                    .as_deref()
                    .filter(|ft| bundle.groups.iter().any(|g| g.name == *ft))
                {
                    bundle.default_group = ft.to_owned();
                } else if let Some(sel) = bundle
                    .groups
                    .iter()
                    .find(|g| g.kind == PolicyGroupKind::Select)
                {
                    bundle.default_group = sel.name.clone();
                } else if let Some(first) = bundle.groups.first() {
                    bundle.default_group = first.name.clone();
                }
            }

            // 3. Merge rule-sets by tag (updating URL / format / interval / detour).
            for rs in &parsed.rule_sets {
                if let Some(existing) = bundle.rule_sets.iter_mut().find(|e| e.tag == rs.tag) {
                    existing.format = rs.format;
                    if rs.url.is_some() {
                        existing.url = rs.url.clone();
                    }
                    existing.update_interval_secs = rs.update_interval_secs;
                    if rs.download_detour.is_some() {
                        existing.download_detour = rs.download_detour.clone();
                    }
                    if rs.max_bytes.is_some() {
                        existing.max_bytes = rs.max_bytes;
                    }
                    existing.enabled = rs.enabled;
                } else {
                    bundle.rule_sets.push(rs.clone());
                }
            }

            // 4. Preserve `bundle.override_rules` untouched; replace `rules`, `sub_rules`, `final_target`.
            bundle.rules = parsed.rules.clone();
            bundle.sub_rules = parsed.sub_rules.clone();
            bundle.final_target = parsed
                .final_target
                .clone()
                .or_else(|| bundle.groups.first().map(|g| g.name.clone()));

            bundle.mode = RoutingMode::SmartRule;
            bundle.preset_mode = Some(ProxyPresetMode::Custom);

            // 5. Merge DNS fake_ip_filter (deduped) and dns_rules.
            for pat in &parsed.fake_ip_filter {
                let p = pat.trim();
                if !p.is_empty() && !bundle.dns.fake_ip_filter.iter().any(|x| x == p) {
                    bundle.dns.fake_ip_filter.push(p.to_owned());
                }
            }

            if !parsed.dns_rules.is_empty() {
                for dr in &parsed.dns_rules {
                    if !dr.id.is_empty() {
                        if let Some(existing) = bundle.dns.rules.iter_mut().find(|r| r.id == dr.id)
                        {
                            *existing = dr.clone();
                            continue;
                        }
                    }
                    if !bundle.dns.rules.contains(dr) {
                        bundle.dns.rules.push(dr.clone());
                    }
                }
            }
        }
    }
}

fn auto_detect_and_parse(
    text: &str,
    opts: &SubscriptionParseOptions,
) -> anyhow::Result<SubscriptionParseResult> {
    if text.starts_with('{') || text.starts_with('[') {
        if let Ok(res) = parse_singbox_json_full(text, opts) {
            if res.total_parsed > 0
                || !res.groups.is_empty()
                || !res.rules.is_empty()
                || !res.rule_sets.is_empty()
                || !res.dns_rules.is_empty()
            {
                return Ok(res);
            }
        }
    }
    if text.contains("proxies:")
        || text.contains("proxy-groups:")
        || text.contains("rule-providers:")
        || text.contains("rules:")
    {
        if let Ok(res) = parse_clash_yaml_full(text, opts) {
            if res.total_parsed > 0
                || !res.groups.is_empty()
                || !res.rules.is_empty()
                || !res.rule_sets.is_empty()
                || !res.sub_rules.is_empty()
                || !res.dns_rules.is_empty()
            {
                return Ok(res);
            }
        }
    }
    parse_uri_or_base64_full(text, opts)
}

fn finalize_endpoints(
    raw_endpoints: Vec<OutboundEndpointSpec>,
    opts: &SubscriptionParseOptions,
) -> anyhow::Result<(
    Vec<OutboundEndpointSpec>,
    HashMap<String, String>,
    HashSet<String>,
)> {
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

    let mut endpoints = Vec::with_capacity(raw_endpoints.len());
    let mut name_to_id = HashMap::with_capacity(raw_endpoints.len());
    let mut excluded_names = HashSet::new();

    for (idx, mut ep) in raw_endpoints.into_iter().enumerate() {
        if let Some(re) = &include_re {
            if !re.is_match(&ep.name) {
                excluded_names.insert(ep.name);
                continue;
            }
        }
        if let Some(re) = &exclude_re {
            if re.is_match(&ep.name) {
                excluded_names.insert(ep.name);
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
            if !tag.is_empty() && !ep.tags.iter().any(|t| t == tag) {
                ep.tags.push(tag.clone());
            }
        }
        if ep.id.is_empty() {
            let hash = hex_encode(&Sha256::digest(
                format!("{}:{}:{}", ep.name, idx, ep.region).as_bytes(),
            ));
            ep.id = format!("ext-{}", &hash[..12]);
        }
        name_to_id
            .entry(ep.name.clone())
            .or_insert_with(|| ep.id.clone());
        endpoints.push(ep);
    }

    Ok((endpoints, name_to_id, excluded_names))
}

fn ensure_geo_ruleset(
    rule_sets: &mut Vec<RuleSetSpec>,
    is_geosite: bool,
    raw_name: &str,
) -> String {
    let lower = raw_name.trim().to_ascii_lowercase();
    let (tag, url) = if is_geosite {
        (
            format!("geosite-{lower}"),
            format!(
                "https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-{lower}.srs"
            ),
        )
    } else {
        (
            format!("geoip-{lower}"),
            format!(
                "https://raw.githubusercontent.com/SagerNet/sing-geoip/rule-set/geoip-{lower}.srs"
            ),
        )
    };
    if !rule_sets.iter().any(|rs| rs.tag == tag) {
        rule_sets.push(RuleSetSpec {
            tag: tag.clone(),
            format: RuleSetFormat::SrsBinary,
            url: Some(url),
            update_interval_secs: DEFAULT_RULESET_UPDATE_SECS,
            sha256: None,
            download_detour: None,
            max_bytes: Some(DEFAULT_RULESET_MAX_BYTES),
            enabled: true,
        });
    }
    tag
}

fn json_as_u64(val: &serde_json::Value) -> Option<u64> {
    val.as_u64()
        .or_else(|| val.as_str().and_then(|s| s.trim().parse::<u64>().ok()))
}

/// Parse integer seconds or Go-style duration strings (e.g. `"5m"`, `"1h30m"`, `"24h"`, `"1d"`, `"300s"`).
fn parse_duration_secs(val: &serde_json::Value) -> Option<u64> {
    if let Some(n) = val.as_u64() {
        return Some(n);
    }
    let s = val.as_str()?.trim();
    if s.is_empty() {
        return None;
    }
    if let Ok(n) = s.parse::<u64>() {
        return Some(n);
    }
    let ms = parse_go_duration_ms_str(s)?;
    if ms == 0 {
        Some(0)
    } else {
        Some((ms / 1000).max(1))
    }
}

/// Parse integer milliseconds or Go-style duration strings (e.g. `"300ms"`, `"1s"`, `"500ms"`).
fn parse_duration_ms(val: &serde_json::Value) -> Option<u32> {
    if let Some(n) = val.as_u64() {
        return Some(n.min(u32::MAX as u64) as u32);
    }
    let s = val.as_str()?.trim();
    if s.is_empty() {
        return None;
    }
    if let Ok(n) = s.parse::<u64>() {
        return Some(n.min(u32::MAX as u64) as u32);
    }
    parse_go_duration_ms_str(s).map(|ms| ms.min(u32::MAX as u64) as u32)
}

fn parse_go_duration_ms_str(raw: &str) -> Option<u64> {
    let mut s = raw.trim();
    if s.is_empty() {
        return None;
    }
    let mut total_ms: f64 = 0.0;
    let mut parsed_any = false;
    while !s.is_empty() {
        let num_end = s
            .find(|c: char| !c.is_ascii_digit() && c != '.')
            .unwrap_or(s.len());
        if num_end == 0 {
            return None;
        }
        let num: f64 = s[..num_end].parse().ok()?;
        s = &s[num_end..];
        let unit_end = s
            .find(|c: char| c.is_ascii_digit() || c == '.')
            .unwrap_or(s.len());
        let unit = s[..unit_end].trim().to_ascii_lowercase();
        s = &s[unit_end..];
        let mult_ms = match unit.as_str() {
            "ms" => 1.0,
            "s" | "" => 1000.0,
            "m" => 60_000.0,
            "h" => 3_600_000.0,
            "d" => 86_400_000.0,
            _ => return None,
        };
        total_ms += num * mult_ms;
        parsed_any = true;
    }
    parsed_any.then_some(total_ms.round() as u64)
}

fn json_str_list(obj: &serde_json::Value, key: &str) -> Vec<String> {
    let Some(val) = obj.get(key) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    match val {
        serde_json::Value::String(s) => {
            let t = s.trim();
            if !t.is_empty() {
                out.push(t.to_owned());
            }
        }
        serde_json::Value::Number(n) => out.push(n.to_string()),
        serde_json::Value::Array(arr) => {
            for item in arr {
                match item {
                    serde_json::Value::String(s) => {
                        let t = s.trim();
                        if !t.is_empty() {
                            out.push(t.to_owned());
                        }
                    }
                    serde_json::Value::Number(n) => out.push(n.to_string()),
                    _ => {}
                }
            }
        }
        _ => {}
    }
    out
}

fn json_u32_list(obj: &serde_json::Value, key: &str) -> Vec<u32> {
    let Some(val) = obj.get(key) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    match val {
        serde_json::Value::Number(n) => {
            if let Some(u) = n.as_u64() {
                if u <= u32::MAX as u64 {
                    out.push(u as u32);
                }
            }
        }
        serde_json::Value::String(s) => {
            if let Ok(u) = s.trim().parse::<u32>() {
                out.push(u);
            }
        }
        serde_json::Value::Array(arr) => {
            for item in arr {
                if let Some(u) = json_as_u64(item) {
                    if u <= u32::MAX as u64 {
                        out.push(u as u32);
                    }
                }
            }
        }
        _ => {}
    }
    out
}

// ============================================================================
// Lossless sing-box JSON parser
// ============================================================================

struct SingboxTagMaps {
    direct_tags: HashSet<String>,
    block_tags: HashSet<String>,
    dns_out_tags: HashSet<String>,
    name_to_id: HashMap<String, String>,
    excluded_names: HashSet<String>,
}

impl SingboxTagMaps {
    fn resolve_target(&self, raw: &str) -> String {
        let t = raw.trim();
        if self.direct_tags.contains(t) || t.eq_ignore_ascii_case("direct") {
            return "DIRECT".to_owned();
        }
        if self.block_tags.contains(t)
            || t.eq_ignore_ascii_case("block")
            || t.eq_ignore_ascii_case("reject")
        {
            return "REJECT".to_owned();
        }
        if t.eq_ignore_ascii_case("mesh") {
            return "MESH".to_owned();
        }
        if let Some(ep_id) = self.name_to_id.get(t) {
            return ep_id.clone();
        }
        t.to_owned()
    }
}

fn parse_singbox_json_full(
    text: &str,
    opts: &SubscriptionParseOptions,
) -> anyhow::Result<SubscriptionParseResult> {
    let val: serde_json::Value = serde_json::from_str(text).context("invalid JSON")?;
    let outbounds = val
        .get("outbounds")
        .and_then(|v| v.as_array())
        .or_else(|| val.as_array());

    let mut warnings = Vec::new();
    let mut direct_tags = HashSet::new();
    let mut block_tags = HashSet::new();
    let mut dns_out_tags = HashSet::new();
    let mut raw_endpoints = Vec::new();
    let mut raw_groups: Vec<(&str, &serde_json::Value)> = Vec::new();

    if let Some(arr) = outbounds {
        for item in arr {
            let Some(kind) = item.get("type").and_then(|v| v.as_str()) else {
                continue;
            };
            let tag = item
                .get("tag")
                .and_then(|v| v.as_str())
                .unwrap_or("unnamed")
                .to_owned();

            match kind {
                "direct" => {
                    direct_tags.insert(tag);
                }
                "block" => {
                    block_tags.insert(tag);
                }
                "dns" => {
                    dns_out_tags.insert(tag);
                }
                "selector" | "urltest" => {
                    raw_groups.push((kind, item));
                }
                "vless" | "trojan" | "shadowsocks" | "vmess" | "hysteria2" | "tuic" => {
                    if let Some(ep) = parse_singbox_outbound_endpoint(kind, &tag, item) {
                        raw_endpoints.push(ep);
                    } else {
                        warnings.push(format!(
                            "sing-box outbound '{tag}' (type '{kind}') missing server or server_port; skipped"
                        ));
                    }
                }
                other => {
                    warnings.push(format!(
                        "unsupported sing-box outbound type '{other}' for tag '{tag}'; skipped"
                    ));
                }
            }
        }
    }

    let total_parsed = raw_endpoints.len();
    let (endpoints, name_to_id, excluded_names) = finalize_endpoints(raw_endpoints, opts)?;
    let maps = SingboxTagMaps {
        direct_tags,
        block_tags,
        dns_out_tags,
        name_to_id,
        excluded_names,
    };

    // Parse selector / urltest groups
    let mut groups = Vec::with_capacity(raw_groups.len());
    for (kind, item) in raw_groups {
        let Some(tag) = item
            .get("tag")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
        else {
            continue;
        };
        let group_kind = match kind {
            "urltest" => PolicyGroupKind::UrlTest,
            _ => PolicyGroupKind::Select,
        };
        let mut candidates = Vec::new();
        if let Some(list) = item.get("outbounds").and_then(|v| v.as_array()) {
            for entry in list {
                let Some(raw_name) = entry.as_str().map(str::trim).filter(|s| !s.is_empty()) else {
                    continue;
                };
                if maps.excluded_names.contains(raw_name) {
                    continue;
                }
                let resolved = maps.resolve_target(raw_name);
                if !candidates.contains(&resolved) {
                    candidates.push(resolved);
                }
            }
        }
        let default_target = item
            .get("default")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty() && !maps.excluded_names.contains(*s))
            .map(|s| maps.resolve_target(s));
        let probe_url = item
            .get("url")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned)
            .unwrap_or_else(default_probe_url);
        let probe_interval_secs = item
            .get("interval")
            .and_then(parse_duration_secs)
            .unwrap_or_else(default_probe_interval_secs);
        let tolerance_ms = item
            .get("tolerance")
            .and_then(json_as_u64)
            .unwrap_or(0)
            .min(u32::MAX as u64) as u32;

        groups.push(PolicyGroupSpec {
            name: tag.to_owned(),
            kind: group_kind,
            candidates,
            filter: None,
            default_target,
            probe_url,
            probe_interval_secs,
            latency_threshold_ms: default_latency_threshold_ms(),
            tolerance_ms,
            region_priority: Vec::new(),
        });
    }

    let mut rule_sets = Vec::new();
    let mut rules = Vec::new();
    let mut final_target = None;

    if let Some(route) = val.get("route") {
        if let Some(rs_arr) = route.get("rule_set").and_then(|v| v.as_array()) {
            parse_singbox_rule_sets(rs_arr, &maps, &mut rule_sets, &mut warnings);
        }
        if let Some(rules_arr) = route.get("rules").and_then(|v| v.as_array()) {
            for (idx, item) in rules_arr.iter().enumerate() {
                if let Some(rule) =
                    parse_singbox_route_rule(idx, item, &maps, &mut rule_sets, &mut warnings)
                {
                    rules.push(rule);
                }
            }
        }
        if let Some(ft) = route
            .get("final")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            final_target = Some(maps.resolve_target(ft));
        }
    }

    let mut dns_rules = Vec::new();
    if let Some(dns) = val.get("dns") {
        if let Some(arr) = dns.get("rules").and_then(|v| v.as_array()) {
            for (idx, item) in arr.iter().enumerate() {
                if let Some(dr) = parse_singbox_dns_rule(idx, item, &mut rule_sets) {
                    dns_rules.push(dr);
                }
            }
        }
    }

    Ok(SubscriptionParseResult {
        detected_format: "sing-box".to_owned(),
        content_sha256: String::new(),
        total_parsed,
        endpoints,
        groups,
        rule_sets,
        rules,
        sub_rules: BTreeMap::new(),
        final_target,
        fake_ip_filter: Vec::new(),
        dns_rules,
        warnings,
        legacy_rules: Vec::new(),
    })
}

fn parse_singbox_outbound_endpoint(
    kind: &str,
    tag: &str,
    item: &serde_json::Value,
) -> Option<OutboundEndpointSpec> {
    let server = item.get("server").and_then(|v| v.as_str())?;
    let port = item
        .get("server_port")
        .and_then(json_as_u64)
        .and_then(|p| u16::try_from(p).ok())
        .filter(|&p| p > 0)?;

    let mut ws_headers = BTreeMap::new();
    if let Some(hdrs) = item
        .get("transport")
        .and_then(|t| t.get("headers"))
        .and_then(|h| h.as_object())
    {
        for (k, v) in hdrs {
            if let Some(s) = v.as_str() {
                ws_headers.insert(k.clone(), s.to_owned());
            } else if let Some(first) = v
                .as_array()
                .and_then(|a| a.first())
                .and_then(|x| x.as_str())
            {
                ws_headers.insert(k.clone(), first.to_owned());
            }
        }
    }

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
        ws_headers,
        grpc_service_name: item
            .get("transport")
            .and_then(|t| t.get("service_name"))
            .and_then(|v| v.as_str())
            .map(ToOwned::to_owned),
        tcp_fast_open: item
            .get("tcp_fast_open")
            .and_then(|v| v.as_bool())
            .unwrap_or(false),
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
        transport.alpn = json_str_list(tls, "alpn");
        transport.skip_cert_verify = tls
            .get("insecure")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        if let Some(utls) = tls.get("utls") {
            if utls
                .get("enabled")
                .and_then(|v| v.as_bool())
                .unwrap_or(true)
            {
                transport.fingerprint = utls
                    .get("fingerprint")
                    .and_then(|v| v.as_str())
                    .map(ToOwned::to_owned);
            }
        }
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
            alter_id: item.get("alter_id").and_then(json_as_u64).unwrap_or(0) as u16,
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
                up_mbps: item.get("up_mbps").and_then(json_as_u64).map(|v| v as u32),
                down_mbps: item
                    .get("down_mbps")
                    .and_then(json_as_u64)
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
        _ => return None,
    };

    Some(OutboundEndpointSpec {
        id: String::new(),
        name: tag.to_owned(),
        kind: OutboundKind::External,
        region: infer_region(tag),
        tags: vec![kind.to_owned()],
        native_peer_ip: None,
        native_member_id: None,
        source_network_id: None,
        source_network_name: None,
        native_l3: None,
        external: Some(ExternalOutboundConfig {
            server: server.to_owned(),
            port,
            transport,
            protocol,
            udp: true,
        }),
        weight: 1,
        enabled: true,
    })
}

fn parse_singbox_rule_sets(
    rs_arr: &[serde_json::Value],
    maps: &SingboxTagMaps,
    out: &mut Vec<RuleSetSpec>,
    warnings: &mut Vec<String>,
) {
    for item in rs_arr {
        let Some(tag) = item
            .get("tag")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
        else {
            continue;
        };
        let rs_type = item
            .get("type")
            .and_then(|v| v.as_str())
            .unwrap_or("remote")
            .trim()
            .to_ascii_lowercase();
        let format_raw = item
            .get("format")
            .and_then(|v| v.as_str())
            .unwrap_or("binary")
            .trim()
            .to_ascii_lowercase();
        let format = match format_raw.as_str() {
            "binary" | "" => RuleSetFormat::SrsBinary,
            other => {
                warnings.push(format!(
                    "sing-box rule_set '{tag}' uses non-binary format '{other}'; skipped"
                ));
                continue;
            }
        };
        let url = item
            .get("url")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned);
        if rs_type == "inline" && url.is_none() {
            warnings.push(format!(
                "sing-box inline rule_set '{tag}' has no remote url; registered placeholder"
            ));
        } else if rs_type == "local" && url.is_none() {
            warnings.push(format!(
                "sing-box local rule_set '{tag}' has no remote url; registered placeholder"
            ));
        }
        let download_detour = item
            .get("download_detour")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|s| maps.resolve_target(s));
        let update_interval_secs = item
            .get("update_interval")
            .and_then(parse_duration_secs)
            .unwrap_or(DEFAULT_RULESET_UPDATE_SECS);

        if let Some(existing) = out.iter_mut().find(|rs| rs.tag == tag) {
            existing.format = format;
            existing.url = url;
            existing.download_detour = download_detour;
            existing.update_interval_secs = update_interval_secs;
            existing.enabled = true;
        } else {
            out.push(RuleSetSpec {
                tag: tag.to_owned(),
                format,
                url,
                update_interval_secs,
                sha256: None,
                download_detour,
                max_bytes: Some(DEFAULT_RULESET_MAX_BYTES),
                enabled: true,
            });
        }
    }
}

fn parse_singbox_rule_match(
    obj: &serde_json::Value,
    rule_sets: &mut Vec<RuleSetSpec>,
) -> RuleMatch {
    if obj
        .get("type")
        .and_then(|v| v.as_str())
        .is_some_and(|t| t.eq_ignore_ascii_case("logical"))
    {
        let mode = obj
            .get("mode")
            .and_then(|v| v.as_str())
            .unwrap_or("and")
            .trim()
            .to_ascii_lowercase();
        let invert = obj.get("invert").and_then(|v| v.as_bool()).unwrap_or(false);
        let children: Vec<RuleMatch> = obj
            .get("rules")
            .and_then(|v| v.as_array())
            .map(|arr| {
                arr.iter()
                    .map(|child| parse_singbox_rule_match(child, rule_sets))
                    .collect()
            })
            .unwrap_or_default();
        return if mode == "or" {
            RuleMatch {
                any: children,
                invert,
                ..Default::default()
            }
        } else {
            RuleMatch {
                all: children,
                invert,
                ..Default::default()
            }
        };
    }

    let mut m = RuleMatch {
        domain: json_str_list(obj, "domain")
            .into_iter()
            .map(|s| s.to_ascii_lowercase())
            .collect(),
        domain_suffix: json_str_list(obj, "domain_suffix")
            .into_iter()
            .map(|s| s.trim_start_matches('.').to_ascii_lowercase())
            .filter(|s| !s.is_empty())
            .collect(),
        domain_keyword: json_str_list(obj, "domain_keyword")
            .into_iter()
            .map(|s| s.to_ascii_lowercase())
            .collect(),
        domain_regex: json_str_list(obj, "domain_regex"),
        ip_cidr: json_str_list(obj, "ip_cidr"),
        src_ip_cidr: json_str_list(obj, "source_ip_cidr"),
        ip_is_private: obj.get("ip_is_private").and_then(|v| v.as_bool()),
        src_ip_is_private: obj.get("source_ip_is_private").and_then(|v| v.as_bool()),
        dst_port: {
            let mut ports = json_str_list(obj, "port");
            ports.extend(json_str_list(obj, "port_range"));
            ports
        },
        src_port: {
            let mut ports = json_str_list(obj, "source_port");
            ports.extend(json_str_list(obj, "source_port_range"));
            ports
        },
        network: json_str_list(obj, "network")
            .into_iter()
            .map(|s| s.to_ascii_lowercase())
            .collect(),
        sniff_protocol: json_str_list(obj, "protocol")
            .into_iter()
            .map(|s| s.to_ascii_lowercase())
            .collect(),
        inbound: json_str_list(obj, "inbound")
            .into_iter()
            .map(|s| s.to_ascii_lowercase())
            .collect(),
        inbound_user: json_str_list(obj, "auth_user"),
        rule_set: json_str_list(obj, "rule_set"),
        process_name: json_str_list(obj, "process_name"),
        process_path: json_str_list(obj, "process_path"),
        app_package: json_str_list(obj, "package_name"),
        uid: json_u32_list(obj, "user_id"),
        wifi_ssid: json_str_list(obj, "wifi_ssid"),
        network_type: json_str_list(obj, "network_type")
            .into_iter()
            .map(|s| s.to_ascii_lowercase())
            .collect(),
        invert: obj.get("invert").and_then(|v| v.as_bool()).unwrap_or(false),
        ..Default::default()
    };

    // Legacy sing-box `geosite` -> `rule_set` + auto-synthesized `RuleSetSpec`
    for site in json_str_list(obj, "geosite") {
        let tag = ensure_geo_ruleset(rule_sets, true, &site);
        if !m.rule_set.contains(&tag) {
            m.rule_set.push(tag);
        }
    }

    // Legacy sing-box `geoip` -> `ip_is_private` (for "private") and/or `geoip-<cc>` rule-set
    let geoips = json_str_list(obj, "geoip");
    if !geoips.is_empty() {
        let mut has_private = false;
        let mut cc_tags = Vec::new();
        for cc in geoips {
            if cc.eq_ignore_ascii_case("private") {
                has_private = true;
            } else {
                let tag = ensure_geo_ruleset(rule_sets, false, &cc);
                if !cc_tags.contains(&tag) {
                    cc_tags.push(tag);
                }
            }
        }
        match (has_private, cc_tags.is_empty()) {
            (true, true) => {
                m.ip_is_private = Some(true);
            }
            (false, false) => {
                for tag in cc_tags {
                    if !m.rule_set.contains(&tag) {
                        m.rule_set.push(tag);
                    }
                }
            }
            (true, false) => {
                // Both `private` and country code in the same `geoip` array mean OR.
                m.all.push(RuleMatch {
                    any: vec![
                        RuleMatch {
                            ip_is_private: Some(true),
                            ..Default::default()
                        },
                        RuleMatch {
                            rule_set: cc_tags,
                            ..Default::default()
                        },
                    ],
                    ..Default::default()
                });
            }
            (false, true) => {}
        }
    }

    m
}

fn parse_singbox_route_options(obj: &serde_json::Value) -> Option<RuleRouteOptions> {
    let sniff_override_destination = obj
        .get("override_destination")
        .and_then(|v| v.as_bool())
        .or_else(|| {
            obj.get("override_address")
                .and_then(|v| v.as_str())
                .filter(|s| !s.trim().is_empty())
                .map(|_| true)
        });
    let sniff_timeout_ms = obj.get("timeout").and_then(parse_duration_ms);
    let domain_strategy = obj
        .get("strategy")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned);
    let udp_disable_domain_unmapping = obj
        .get("udp_disable_domain_unmapping")
        .and_then(|v| v.as_bool());

    if sniff_override_destination.is_some()
        || sniff_timeout_ms.is_some()
        || domain_strategy.is_some()
        || udp_disable_domain_unmapping.is_some()
    {
        Some(RuleRouteOptions {
            sniff_override_destination,
            sniff_timeout_ms,
            domain_strategy,
            udp_disable_domain_unmapping,
        })
    } else {
        None
    }
}

fn parse_singbox_route_rule(
    idx: usize,
    item: &serde_json::Value,
    maps: &SingboxTagMaps,
    rule_sets: &mut Vec<RuleSetSpec>,
    warnings: &mut Vec<String>,
) -> Option<RuleSpec> {
    if !item.is_object() {
        return None;
    }

    let matcher = parse_singbox_rule_match(item, rule_sets);
    let route_options = parse_singbox_route_options(item);
    let raw_action = item
        .get("action")
        .and_then(|v| v.as_str())
        .unwrap_or("route")
        .trim()
        .to_ascii_lowercase();

    let (action, target) = match raw_action.as_str() {
        "route" | "" => {
            let outbound = item
                .get("outbound")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .unwrap_or("");
            if outbound.is_empty() {
                warnings.push(format!(
                    "sing-box route rule #{idx} missing outbound; skipped"
                ));
                return None;
            }
            if maps.dns_out_tags.contains(outbound) {
                (RuleAction::HijackDns, String::new())
            } else if maps.block_tags.contains(outbound)
                || outbound.eq_ignore_ascii_case("block")
                || outbound.eq_ignore_ascii_case("reject")
            {
                (RuleAction::Reject, "REJECT".to_owned())
            } else {
                (RuleAction::Route, maps.resolve_target(outbound))
            }
        }
        "reject" => {
            let is_drop = item
                .get("method")
                .and_then(|v| v.as_str())
                .is_some_and(|m| m.trim().eq_ignore_ascii_case("drop"));
            if is_drop {
                (RuleAction::RejectDrop, "REJECT".to_owned())
            } else {
                (RuleAction::Reject, "REJECT".to_owned())
            }
        }
        "hijack-dns" | "hijack_dns" => (RuleAction::HijackDns, String::new()),
        "sniff" => (RuleAction::Sniff, String::new()),
        "resolve" => (RuleAction::Resolve, String::new()),
        "route-options" | "route_options" => (RuleAction::RouteOptions, String::new()),
        other => {
            warnings.push(format!(
                "unsupported sing-box route action '{other}' in rule #{idx}; skipped"
            ));
            return None;
        }
    };

    let id = format!("singbox-rule-{idx}");
    let name = if target.is_empty() {
        format!("singbox:{raw_action}#{idx}")
    } else {
        format!("singbox:{target}#{idx}")
    };

    Some(RuleSpec {
        id,
        name,
        enabled: true,
        condition: None,
        matcher,
        action,
        target,
        sub_rule: None,
        route_options,
    })
}

fn parse_singbox_dns_rule(
    idx: usize,
    item: &serde_json::Value,
    rule_sets: &mut Vec<RuleSetSpec>,
) -> Option<DnsRuleSpec> {
    if !item.is_object() {
        return None;
    }
    let domains: Vec<String> = json_str_list(item, "domain")
        .into_iter()
        .map(|s| s.to_ascii_lowercase())
        .collect();
    let domain_suffixes: Vec<String> = json_str_list(item, "domain_suffix")
        .into_iter()
        .map(|s| s.trim_start_matches('.').to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        .collect();
    let domain_keywords: Vec<String> = json_str_list(item, "domain_keyword")
        .into_iter()
        .map(|s| s.to_ascii_lowercase())
        .collect();
    let domain_regexes = json_str_list(item, "domain_regex");
    let mut rs_tags = json_str_list(item, "rule_set");
    for site in json_str_list(item, "geosite") {
        let tag = ensure_geo_ruleset(rule_sets, true, &site);
        if !rs_tags.contains(&tag) {
            rs_tags.push(tag);
        }
    }
    let query_types: Vec<String> = json_str_list(item, "query_type")
        .into_iter()
        .map(|s| s.to_ascii_uppercase())
        .collect();
    let invert = item
        .get("invert")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);

    let raw_action = item
        .get("action")
        .and_then(|v| v.as_str())
        .unwrap_or("route")
        .trim()
        .to_ascii_lowercase();
    let (action, server) = match raw_action.as_str() {
        "reject" => (DnsAction::Reject, None),
        _ => (
            DnsAction::Route,
            item.get("server")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(ToOwned::to_owned),
        ),
    };

    if domains.is_empty()
        && domain_suffixes.is_empty()
        && domain_keywords.is_empty()
        && domain_regexes.is_empty()
        && rs_tags.is_empty()
        && query_types.is_empty()
        && server.is_none()
        && action == DnsAction::Route
    {
        return None;
    }

    Some(DnsRuleSpec {
        id: format!("singbox-dns-{idx}"),
        domains,
        domain_suffixes,
        domain_keywords,
        domain_regexes,
        rule_sets: rs_tags,
        query_types,
        invert,
        action,
        server,
        expect_response_cidrs: Vec::new(),
        expect_response_rule_sets: Vec::new(),
    })
}

fn parse_singbox_rules_json_text(text: &str) -> (Vec<RuleSpec>, Vec<RuleSetSpec>, Vec<String>) {
    let mut warnings = Vec::new();
    let val: serde_json::Value = match serde_json::from_str(text) {
        Ok(v) => v,
        Err(err) => {
            warnings.push(format!("invalid JSON rules: {err}"));
            return (Vec::new(), Vec::new(), warnings);
        }
    };

    let mut direct_tags = HashSet::new();
    let mut block_tags = HashSet::new();
    let mut dns_out_tags = HashSet::new();
    if let Some(outbounds) = val.get("outbounds").and_then(|v| v.as_array()) {
        for item in outbounds {
            if let (Some(kind), Some(tag)) = (
                item.get("type").and_then(|v| v.as_str()),
                item.get("tag").and_then(|v| v.as_str()),
            ) {
                match kind {
                    "direct" => {
                        direct_tags.insert(tag.to_owned());
                    }
                    "block" => {
                        block_tags.insert(tag.to_owned());
                    }
                    "dns" => {
                        dns_out_tags.insert(tag.to_owned());
                    }
                    _ => {}
                }
            }
        }
    }
    let maps = SingboxTagMaps {
        direct_tags,
        block_tags,
        dns_out_tags,
        name_to_id: HashMap::new(),
        excluded_names: HashSet::new(),
    };

    let mut rule_sets = Vec::new();
    if let Some(rs_arr) = val
        .get("route")
        .and_then(|r| r.get("rule_set"))
        .or_else(|| val.get("rule_set"))
        .and_then(|v| v.as_array())
    {
        parse_singbox_rule_sets(rs_arr, &maps, &mut rule_sets, &mut warnings);
    }

    let rules_slice: Vec<&serde_json::Value> = if let Some(arr) = val.as_array() {
        arr.iter().collect()
    } else if let Some(arr) = val
        .get("route")
        .and_then(|r| r.get("rules"))
        .and_then(|v| v.as_array())
    {
        arr.iter().collect()
    } else if let Some(arr) = val.get("rules").and_then(|v| v.as_array()) {
        arr.iter().collect()
    } else if val.is_object() {
        vec![&val]
    } else {
        Vec::new()
    };

    let mut rules = Vec::with_capacity(rules_slice.len());
    for (idx, item) in rules_slice.into_iter().enumerate() {
        if let Some(rule) =
            parse_singbox_route_rule(idx, item, &maps, &mut rule_sets, &mut warnings)
        {
            rules.push(rule);
        }
    }

    (rules, rule_sets, warnings)
}

// ============================================================================
// Lossless Clash YAML parser
// ============================================================================

#[derive(serde::Deserialize, Default)]
struct ClashRoot {
    #[serde(default)]
    proxies: Option<Vec<serde_json::Value>>,
    #[serde(rename = "proxy-groups", default)]
    proxy_groups: Option<Vec<serde_json::Value>>,
    #[serde(rename = "rule-providers", default)]
    rule_providers: Option<BTreeMap<String, serde_json::Value>>,
    #[serde(default)]
    rules: Option<Vec<serde_json::Value>>,
    #[serde(rename = "sub-rules", default)]
    sub_rules: Option<BTreeMap<String, Vec<serde_json::Value>>>,
    #[serde(default)]
    dns: Option<serde_json::Value>,
}

fn parse_clash_yaml_full(
    text: &str,
    opts: &SubscriptionParseOptions,
) -> anyhow::Result<SubscriptionParseResult> {
    let root: ClashRoot = serde_saphyr::from_str(text).context("invalid Clash YAML")?;
    let mut warnings = Vec::new();

    // 1. Parse proxies
    let mut raw_endpoints = Vec::new();
    for item in root.proxies.unwrap_or_default() {
        let Some(kind) = item.get("type").and_then(|v| v.as_str()) else {
            continue;
        };
        let name = item
            .get("name")
            .and_then(|v| v.as_str())
            .unwrap_or("unnamed")
            .to_owned();
        if let Some(ep) = parse_clash_proxy_endpoint(kind, &name, &item) {
            raw_endpoints.push(ep);
        } else if !matches!(
            kind,
            "vless" | "trojan" | "ss" | "shadowsocks" | "vmess" | "hysteria2" | "tuic"
        ) {
            warnings.push(format!(
                "unsupported Clash proxy type '{kind}' for proxy '{name}'; skipped"
            ));
        } else {
            warnings.push(format!(
                "Clash proxy '{name}' (type '{kind}') missing server or port; skipped"
            ));
        }
    }

    let total_parsed = raw_endpoints.len();
    let (endpoints, name_to_id, excluded_names) = finalize_endpoints(raw_endpoints, opts)?;

    // 2. Parse proxy-groups (preserving original group names!)
    let mut groups = Vec::new();
    for item in root.proxy_groups.unwrap_or_default() {
        if let Some(group) =
            parse_clash_proxy_group(&item, &name_to_id, &excluded_names, &mut warnings)
        {
            groups.push(group);
        }
    }

    // 3. Parse rule-providers
    let mut rule_sets = Vec::new();
    for (tag, obj) in root.rule_providers.unwrap_or_default() {
        parse_clash_rule_provider(&tag, &obj, &name_to_id, &mut rule_sets, &mut warnings);
    }

    // 4. Parse rules in strict original order
    let raw_rule_lines: Vec<String> = root
        .rules
        .unwrap_or_default()
        .into_iter()
        .filter_map(|v| v.as_str().map(ToOwned::to_owned))
        .collect();
    let legacy_rules = parse_clash_legacy_rules(&raw_rule_lines);
    let (rules, final_target) = parse_clash_rule_list(
        &raw_rule_lines,
        "clash-rule",
        true,
        &name_to_id,
        &excluded_names,
        &mut rule_sets,
        &mut warnings,
    );

    // 5. Parse sub-rules in strict original order
    let mut sub_rules = BTreeMap::new();
    for (sub_name, entries) in root.sub_rules.unwrap_or_default() {
        let lines: Vec<String> = entries
            .into_iter()
            .filter_map(|v| v.as_str().map(ToOwned::to_owned))
            .collect();
        let (parsed_sub, _sub_final) = parse_clash_rule_list(
            &lines,
            &format!("clash-sub-{sub_name}"),
            false,
            &name_to_id,
            &excluded_names,
            &mut rule_sets,
            &mut warnings,
        );
        sub_rules.insert(sub_name, parsed_sub);
    }

    // 6. Parse DNS (`fake-ip-filter` and `nameserver-policy`)
    let mut fake_ip_filter = Vec::new();
    let mut dns_rules = Vec::new();
    if let Some(dns) = root.dns {
        parse_clash_dns(&dns, &mut fake_ip_filter, &mut dns_rules, &mut rule_sets);
    }

    Ok(SubscriptionParseResult {
        detected_format: "clash".to_owned(),
        content_sha256: String::new(),
        total_parsed,
        endpoints,
        groups,
        rule_sets,
        rules,
        sub_rules,
        final_target,
        fake_ip_filter,
        dns_rules,
        warnings,
        legacy_rules,
    })
}

fn parse_clash_proxy_endpoint(
    kind: &str,
    name: &str,
    item: &serde_json::Value,
) -> Option<OutboundEndpointSpec> {
    let server = item.get("server").and_then(|v| v.as_str())?;
    let port = item
        .get("port")
        .and_then(json_as_u64)
        .and_then(|p| u16::try_from(p).ok())
        .filter(|&p| p > 0)?;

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
        alpn: json_str_list(item, "alpn"),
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
        tcp_fast_open: item.get("tfo").and_then(|v| v.as_bool()).unwrap_or(false),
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
            alter_id: item.get("alterId").and_then(json_as_u64).unwrap_or(0) as u16,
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
                up_mbps: parse_clash_bandwidth_mbps(item.get("up")),
                down_mbps: parse_clash_bandwidth_mbps(item.get("down")),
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
        _ => return None,
    };

    Some(OutboundEndpointSpec {
        id: String::new(),
        name: name.to_owned(),
        kind: OutboundKind::External,
        region: infer_region(name),
        tags: vec![kind.to_owned()],
        native_peer_ip: None,
        native_member_id: None,
        source_network_id: None,
        source_network_name: None,
        native_l3: None,
        external: Some(ExternalOutboundConfig {
            server: server.to_owned(),
            port,
            transport,
            protocol,
            udp: item.get("udp").and_then(|v| v.as_bool()).unwrap_or(true),
        }),
        weight: 1,
        enabled: true,
    })
}

fn parse_clash_bandwidth_mbps(val: Option<&serde_json::Value>) -> Option<u32> {
    let val = val?;
    if let Some(n) = val.as_u64() {
        return Some(n.min(u32::MAX as u64) as u32);
    }
    let s = val.as_str()?.trim();
    let digits: String = s.chars().take_while(|c| c.is_ascii_digit()).collect();
    digits.parse::<u32>().ok()
}

fn resolve_clash_candidate(
    raw: &str,
    name_to_id: &HashMap<String, String>,
    excluded_names: &HashSet<String>,
) -> Option<String> {
    let t = raw.trim();
    if t.is_empty() {
        return None;
    }
    if t.eq_ignore_ascii_case("DIRECT")
        || t.eq_ignore_ascii_case("COMPATIBLE")
        || t.eq_ignore_ascii_case("PASS")
    {
        return Some("DIRECT".to_owned());
    }
    if t.eq_ignore_ascii_case("REJECT") || t.eq_ignore_ascii_case("REJECT-DROP") {
        return Some("REJECT".to_owned());
    }
    if t.eq_ignore_ascii_case("MESH") {
        return Some("MESH".to_owned());
    }
    if let Some(ep_id) = name_to_id.get(t) {
        return Some(ep_id.clone());
    }
    if excluded_names.contains(t) {
        return None;
    }
    Some(t.to_owned())
}

fn resolve_clash_action_target(
    raw_target: &str,
    name_to_id: &HashMap<String, String>,
    excluded_names: &HashSet<String>,
    warnings: &mut Vec<String>,
) -> (RuleAction, String) {
    let t = raw_target.trim();
    if t.eq_ignore_ascii_case("REJECT-DROP") {
        return (RuleAction::RejectDrop, "REJECT".to_owned());
    }
    if t.eq_ignore_ascii_case("REJECT") {
        return (RuleAction::Reject, "REJECT".to_owned());
    }
    if t.eq_ignore_ascii_case("DIRECT")
        || t.eq_ignore_ascii_case("COMPATIBLE")
        || t.eq_ignore_ascii_case("PASS")
    {
        return (RuleAction::Route, "DIRECT".to_owned());
    }
    if t.eq_ignore_ascii_case("MESH") {
        return (RuleAction::Route, "MESH".to_owned());
    }
    if let Some(ep_id) = name_to_id.get(t) {
        return (RuleAction::Route, ep_id.clone());
    }
    if excluded_names.contains(t) {
        warnings.push(format!(
            "Clash rule target '{t}' references a proxy excluded by subscription filter"
        ));
    }
    (RuleAction::Route, t.to_owned())
}

fn parse_clash_proxy_group(
    item: &serde_json::Value,
    name_to_id: &HashMap<String, String>,
    excluded_names: &HashSet<String>,
    warnings: &mut Vec<String>,
) -> Option<PolicyGroupSpec> {
    let name = item
        .get("name")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())?
        .to_owned();
    let raw_type = item
        .get("type")
        .and_then(|v| v.as_str())
        .unwrap_or("select")
        .trim()
        .to_ascii_lowercase();
    let kind = match raw_type.as_str() {
        "select" => PolicyGroupKind::Select,
        "url-test" | "url_test" | "urltest" => PolicyGroupKind::UrlTest,
        "fallback" => PolicyGroupKind::Fallback,
        "load-balance" | "load_balance" | "loadbalance" => PolicyGroupKind::LoadBalance,
        other => {
            warnings.push(format!(
                "unsupported Clash proxy-group type '{other}' for group '{name}'; falling back to select"
            ));
            PolicyGroupKind::Select
        }
    };

    let mut candidates = Vec::new();
    if let Some(proxies) = item.get("proxies").and_then(|v| v.as_array()) {
        for p in proxies {
            if let Some(raw_name) = p.as_str() {
                if let Some(resolved) =
                    resolve_clash_candidate(raw_name, name_to_id, excluded_names)
                {
                    if !candidates.contains(&resolved) {
                        candidates.push(resolved);
                    }
                }
            }
        }
    }

    let include_regex = item
        .get("filter")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned);
    let exclude_regex = item
        .get("exclude-filter")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned);
    let include_all = item
        .get("include-all")
        .and_then(|v| v.as_bool())
        .unwrap_or(false)
        || item
            .get("include-all-proxies")
            .and_then(|v| v.as_bool())
            .unwrap_or(false)
        || item
            .get("include-all-providers")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);

    let filter = if include_all || include_regex.is_some() || exclude_regex.is_some() {
        Some(PolicyGroupFilter {
            include_regex,
            exclude_regex,
            ..Default::default()
        })
    } else {
        None
    };

    let default_target = item
        .get("default")
        .and_then(|v| v.as_str())
        .and_then(|s| resolve_clash_candidate(s, name_to_id, excluded_names));
    let probe_url = item
        .get("url")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
        .unwrap_or_else(default_probe_url);
    let probe_interval_secs = item
        .get("interval")
        .and_then(parse_duration_secs)
        .unwrap_or_else(default_probe_interval_secs);
    let tolerance_ms = item
        .get("tolerance")
        .and_then(json_as_u64)
        .unwrap_or(0)
        .min(u32::MAX as u64) as u32;

    Some(PolicyGroupSpec {
        name,
        kind,
        candidates,
        filter,
        default_target,
        probe_url,
        probe_interval_secs,
        latency_threshold_ms: default_latency_threshold_ms(),
        tolerance_ms,
        region_priority: Vec::new(),
    })
}

fn parse_clash_rule_provider(
    tag: &str,
    obj: &serde_json::Value,
    name_to_id: &HashMap<String, String>,
    out: &mut Vec<RuleSetSpec>,
    warnings: &mut Vec<String>,
) {
    let provider_type = obj
        .get("type")
        .and_then(|v| v.as_str())
        .unwrap_or("http")
        .trim()
        .to_ascii_lowercase();
    let behavior = obj
        .get("behavior")
        .and_then(|v| v.as_str())
        .unwrap_or("classical")
        .trim()
        .to_ascii_lowercase();
    let format_raw = obj
        .get("format")
        .and_then(|v| v.as_str())
        .unwrap_or("yaml")
        .trim()
        .to_ascii_lowercase();

    let format = match format_raw.as_str() {
        "mrs" => {
            warnings.push(format!(
                "rule-provider '{tag}' uses unsupported binary format 'mrs'; skipped"
            ));
            return;
        }
        "text" => match behavior.as_str() {
            "domain" => RuleSetFormat::PlainDomain,
            "ipcidr" | "ip-cidr" | "ip_cidr" => RuleSetFormat::PlainIpCidr,
            "classical" => RuleSetFormat::PlainClassical,
            other => {
                warnings.push(format!(
                    "rule-provider '{tag}' has unknown behavior '{other}'; skipped"
                ));
                return;
            }
        },
        "yaml" | "yml" | "" => match behavior.as_str() {
            "domain" => RuleSetFormat::ClashYamlDomain,
            "ipcidr" | "ip-cidr" | "ip_cidr" => RuleSetFormat::ClashYamlIpCidr,
            "classical" => RuleSetFormat::ClashYamlClassical,
            other => {
                warnings.push(format!(
                    "rule-provider '{tag}' has unknown behavior '{other}'; skipped"
                ));
                return;
            }
        },
        other => {
            warnings.push(format!(
                "rule-provider '{tag}' uses unsupported format '{other}'; skipped"
            ));
            return;
        }
    };

    let url = obj
        .get("url")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned);
    if provider_type == "file" && url.is_none() {
        warnings.push(format!(
            "rule-provider '{tag}' uses local file provider without remote url"
        ));
    }
    let update_interval_secs = obj
        .get("interval")
        .and_then(parse_duration_secs)
        .unwrap_or(DEFAULT_RULESET_UPDATE_SECS);
    let download_detour = obj
        .get("proxy")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| {
            if s.eq_ignore_ascii_case("DIRECT") {
                "DIRECT".to_owned()
            } else if let Some(id) = name_to_id.get(s) {
                id.clone()
            } else {
                s.to_owned()
            }
        });

    out.push(RuleSetSpec {
        tag: tag.to_owned(),
        format,
        url,
        update_interval_secs,
        sha256: None,
        download_detour,
        max_bytes: Some(DEFAULT_RULESET_MAX_BYTES),
        enabled: true,
    });
}

fn parse_clash_dns(
    dns: &serde_json::Value,
    fake_ip_filter: &mut Vec<String>,
    dns_rules: &mut Vec<DnsRuleSpec>,
    rule_sets: &mut Vec<RuleSetSpec>,
) {
    if let Some(arr) = dns.get("fake-ip-filter").and_then(|v| v.as_array()) {
        for item in arr {
            if let Some(pat) = item.as_str().map(str::trim).filter(|s| !s.is_empty()) {
                if !fake_ip_filter.iter().any(|existing| existing == pat) {
                    fake_ip_filter.push(pat.to_owned());
                }
            }
        }
    }

    if let Some(policy) = dns.get("nameserver-policy").and_then(|v| v.as_object()) {
        for (idx, (raw_key, raw_val)) in policy.iter().enumerate() {
            let server_raw = raw_val
                .as_str()
                .or_else(|| {
                    raw_val
                        .as_array()
                        .and_then(|arr| arr.first())
                        .and_then(|v| v.as_str())
                })
                .map(str::trim)
                .filter(|s| !s.is_empty());
            let Some(server_str) = server_raw else {
                continue;
            };

            let (action, server) = if server_str.eq_ignore_ascii_case("REJECT")
                || server_str.eq_ignore_ascii_case("rcode://refused")
                || server_str.eq_ignore_ascii_case("rcode://name_error")
            {
                (DnsAction::Reject, None)
            } else {
                (DnsAction::Route, Some(server_str.to_owned()))
            };

            let mut rule = DnsRuleSpec {
                id: format!("clash-dns-{idx}"),
                action,
                server,
                ..Default::default()
            };

            let mut active_prefix: Option<&str> = None;
            for part in raw_key.split(',') {
                let token = part.trim();
                if token.is_empty() {
                    continue;
                }
                if let Some(rest) = token.strip_prefix("geosite:") {
                    active_prefix = Some("geosite:");
                    let tag = ensure_geo_ruleset(rule_sets, true, rest);
                    if !rule.rule_sets.contains(&tag) {
                        rule.rule_sets.push(tag);
                    }
                } else if let Some(rest) = token.strip_prefix("rule-set:") {
                    active_prefix = Some("rule-set:");
                    let tag = rest.trim().to_owned();
                    if !tag.is_empty() && !rule.rule_sets.contains(&tag) {
                        rule.rule_sets.push(tag);
                    }
                } else if let Some(rest) = token.strip_prefix("full:") {
                    active_prefix = None;
                    let d = rest.trim().to_ascii_lowercase();
                    if !d.is_empty() {
                        rule.domains.push(d);
                    }
                } else if let Some(rest) = token.strip_prefix("keyword:") {
                    active_prefix = None;
                    let k = rest.trim().to_ascii_lowercase();
                    if !k.is_empty() {
                        rule.domain_keywords.push(k);
                    }
                } else if let Some(rest) = token.strip_prefix("regexp:") {
                    active_prefix = None;
                    let r = rest.trim();
                    if !r.is_empty() {
                        rule.domain_regexes.push(r.to_owned());
                    }
                } else if let Some(rest) = token
                    .strip_prefix("domain:")
                    .or_else(|| token.strip_prefix("+."))
                    .or_else(|| token.strip_prefix('.'))
                {
                    active_prefix = None;
                    let s = rest.trim();
                    if !s.is_empty() {
                        if s.contains('*') || s.contains('?') {
                            rule.domain_regexes.push(wildcard_domain_to_regex(s));
                        } else {
                            rule.domain_suffixes.push(s.to_ascii_lowercase());
                        }
                    }
                } else if !token.contains('.') && !token.contains(':') && !token.contains('*') {
                    match active_prefix {
                        Some("geosite:") => {
                            let tag = ensure_geo_ruleset(rule_sets, true, token);
                            if !rule.rule_sets.contains(&tag) {
                                rule.rule_sets.push(tag);
                            }
                        }
                        Some("rule-set:") => {
                            let tag = token.to_owned();
                            if !rule.rule_sets.contains(&tag) {
                                rule.rule_sets.push(tag);
                            }
                        }
                        _ => {
                            rule.domains.push(token.to_ascii_lowercase());
                        }
                    }
                } else if token.contains('*') || token.contains('?') {
                    active_prefix = None;
                    rule.domain_regexes.push(wildcard_domain_to_regex(token));
                } else {
                    active_prefix = None;
                    rule.domains.push(token.to_ascii_lowercase());
                }
            }

            if !rule.domains.is_empty()
                || !rule.domain_suffixes.is_empty()
                || !rule.domain_keywords.is_empty()
                || !rule.domain_regexes.is_empty()
                || !rule.rule_sets.is_empty()
            {
                dns_rules.push(rule);
            }
        }
    }
}

fn clean_clash_rule_line(raw: &str) -> Option<String> {
    let mut in_single = false;
    let mut in_double = false;
    let mut prev_escape = false;
    let mut end_idx = raw.len();
    for (idx, ch) in raw.char_indices() {
        if in_double {
            if prev_escape {
                prev_escape = false;
            } else if ch == '\\' {
                prev_escape = true;
            } else if ch == '"' {
                in_double = false;
            }
        } else if in_single {
            if ch == '\'' {
                in_single = false;
            }
        } else {
            match ch {
                '\'' => in_single = true,
                '"' => in_double = true,
                '#' => {
                    end_idx = idx;
                    break;
                }
                _ => {}
            }
        }
    }

    let mut s = raw[..end_idx].trim();
    if s.is_empty() || s.eq_ignore_ascii_case("rules:") || s == "---" || s == "..." {
        return None;
    }
    if let Some(rest) = s.strip_prefix("- ") {
        s = rest.trim();
    } else if s == "-" {
        return None;
    }
    let unquoted = if s.len() >= 2 && s.starts_with('\'') && s.ends_with('\'') {
        s[1..s.len() - 1].replace("''", "'")
    } else if s.len() >= 2 && s.starts_with('"') && s.ends_with('"') {
        s[1..s.len() - 1]
            .replace("\\\"", "\"")
            .replace("\\\\", "\\")
    } else {
        s.to_owned()
    };
    let trimmed = unquoted.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_owned())
    }
}

fn split_top_level_commas(input: &str) -> Result<Vec<&str>, String> {
    let mut parts = Vec::new();
    let mut depth = 0usize;
    let mut start = 0usize;
    for (idx, ch) in input.char_indices() {
        match ch {
            '(' => depth += 1,
            ')' => {
                if depth == 0 {
                    return Err(format!("unbalanced ')' in Clash rule expression '{input}'"));
                }
                depth -= 1;
            }
            ',' if depth == 0 => {
                parts.push(input[start..idx].trim());
                start = idx + 1;
            }
            _ => {}
        }
    }
    if depth != 0 {
        return Err(format!("unbalanced '(' in Clash rule expression '{input}'"));
    }
    parts.push(input[start..].trim());
    Ok(parts)
}

/// Strip one matching outer pair of `(...)` only when the opening `(` matches the very last `)`.
fn strip_outer_parens(input: &str) -> &str {
    let s = input.trim();
    if !(s.starts_with('(') && s.ends_with(')')) {
        return s;
    }
    let mut depth = 0usize;
    for (idx, ch) in s.char_indices() {
        match ch {
            '(' => depth += 1,
            ')' => {
                if depth == 0 {
                    return s;
                }
                depth -= 1;
                if depth == 0 && idx < s.len() - 1 {
                    return s;
                }
            }
            _ => {}
        }
    }
    if depth == 0 { &s[1..s.len() - 1] } else { s }
}

fn parse_clash_leaf_condition(
    kind_upper: &str,
    val: &str,
    no_resolve: bool,
    rule_sets: &mut Vec<RuleSetSpec>,
) -> Result<RuleMatch, String> {
    let v = val.trim();
    if v.is_empty() {
        return Err(format!("Clash rule '{kind_upper}' missing value"));
    }
    let mut m = RuleMatch {
        no_resolve,
        ..Default::default()
    };
    match kind_upper {
        "DOMAIN" => {
            m.domain.push(v.trim_end_matches('.').to_ascii_lowercase());
        }
        "DOMAIN-SUFFIX" => {
            m.domain_suffix.push(
                v.trim_start_matches('.')
                    .trim_end_matches('.')
                    .to_ascii_lowercase(),
            );
        }
        "DOMAIN-KEYWORD" => {
            m.domain_keyword.push(v.to_ascii_lowercase());
        }
        "DOMAIN-REGEX" => {
            m.domain_regex.push(v.to_owned());
        }
        "DOMAIN-WILDCARD" => {
            m.domain_regex.push(wildcard_domain_to_regex(v));
        }
        "IP-CIDR" | "IP-CIDR6" | "IP-SUFFIX" => {
            m.ip_cidr.push(v.to_owned());
        }
        "SRC-IP-CIDR" => {
            m.src_ip_cidr.push(v.to_owned());
        }
        "GEOIP" => {
            if v.eq_ignore_ascii_case("PRIVATE") {
                m.ip_is_private = Some(true);
            } else {
                let tag = ensure_geo_ruleset(rule_sets, false, v);
                m.rule_set.push(tag);
            }
        }
        "SRC-GEOIP" => {
            if v.eq_ignore_ascii_case("PRIVATE") {
                m.src_ip_is_private = Some(true);
            } else {
                return Err(format!("unsupported Clash SRC-GEOIP value '{v}'"));
            }
        }
        "GEOSITE" => {
            let tag = ensure_geo_ruleset(rule_sets, true, v);
            m.rule_set.push(tag);
        }
        "RULE-SET" => {
            m.rule_set.push(v.to_owned());
        }
        "DST-PORT" => {
            m.dst_port.push(v.to_owned());
        }
        "SRC-PORT" => {
            m.src_port.push(v.to_owned());
        }
        "NETWORK" => {
            m.network.push(v.to_ascii_lowercase());
        }
        "PROCESS-NAME" => {
            m.process_name.push(v.to_owned());
        }
        "PROCESS-PATH" => {
            m.process_path.push(v.to_owned());
        }
        "UID" => {
            for part in v.split('/') {
                let u = part
                    .trim()
                    .parse::<u32>()
                    .map_err(|_| format!("invalid Clash UID value '{v}'"))?;
                m.uid.push(u);
            }
        }
        "DSCP" => {
            let d = v
                .parse::<u8>()
                .map_err(|_| format!("invalid Clash DSCP value '{v}'"))?;
            m.dscp.push(d);
        }
        "IN-TYPE" => {
            m.inbound.push(v.to_ascii_lowercase());
        }
        "IN-USER" => {
            m.inbound_user.push(v.to_owned());
        }
        other => {
            return Err(format!("unsupported Clash rule type '{other}'"));
        }
    }
    Ok(m)
}

fn parse_clash_logical_children(
    expr: &str,
    rule_sets: &mut Vec<RuleSetSpec>,
) -> Result<Vec<RuleMatch>, String> {
    let inner = strip_outer_parens(expr.trim());
    let items = split_top_level_commas(inner)?;
    let mut children = Vec::with_capacity(items.len());
    for item in items {
        let trimmed = item.trim();
        if trimmed.is_empty() {
            continue;
        }
        children.push(parse_clash_condition(trimmed, rule_sets)?);
    }
    if children.is_empty() {
        return Err(format!("empty Clash logical condition '{expr}'"));
    }
    Ok(children)
}

fn parse_clash_not_condition(
    expr: &str,
    rule_sets: &mut Vec<RuleSetSpec>,
) -> Result<RuleMatch, String> {
    let inner = strip_outer_parens(expr.trim()).trim();
    let parts = split_top_level_commas(inner)?;
    if parts.len() > 1 && parts.iter().all(|p| p.starts_with('(') && p.ends_with(')')) {
        let mut children = Vec::with_capacity(parts.len());
        for p in parts {
            children.push(parse_clash_condition(p, rule_sets)?);
        }
        return Ok(RuleMatch {
            all: children,
            invert: true,
            ..Default::default()
        });
    }
    let mut m = parse_clash_condition(inner, rule_sets)?;
    m.invert = !m.invert;
    Ok(m)
}

fn parse_clash_condition(
    raw_expr: &str,
    rule_sets: &mut Vec<RuleSetSpec>,
) -> Result<RuleMatch, String> {
    let expr = strip_outer_parens(raw_expr.trim()).trim();
    let Some((head_raw, rest_raw)) = expr.split_once(',') else {
        return Err(format!("malformed Clash condition '{raw_expr}'"));
    };
    let kind = head_raw.trim().to_ascii_uppercase();
    let rest = rest_raw.trim();

    match kind.as_str() {
        "AND" => {
            let children = parse_clash_logical_children(rest, rule_sets)?;
            Ok(RuleMatch {
                all: children,
                ..Default::default()
            })
        }
        "OR" => {
            let children = parse_clash_logical_children(rest, rule_sets)?;
            Ok(RuleMatch {
                any: children,
                ..Default::default()
            })
        }
        "NOT" => parse_clash_not_condition(rest, rule_sets),
        "DOMAIN-REGEX" => {
            let (pattern, no_resolve) = strip_trailing_no_resolve(rest);
            parse_clash_leaf_condition("DOMAIN-REGEX", pattern, no_resolve, rule_sets)
        }
        _ => {
            let parts = split_top_level_commas(rest)?;
            let val = parts.first().copied().unwrap_or("");
            let no_resolve = parts[1..]
                .iter()
                .any(|opt| opt.eq_ignore_ascii_case("no-resolve"));
            parse_clash_leaf_condition(&kind, val, no_resolve, rule_sets)
        }
    }
}

fn strip_trailing_no_resolve(rest: &str) -> (&str, bool) {
    if let Some((before, last)) = rest.rsplit_once(',') {
        if last.trim().eq_ignore_ascii_case("no-resolve") {
            return (before.trim(), true);
        }
    }
    (rest.trim(), false)
}

fn parse_clash_rule_list(
    raw_lines: &[String],
    id_prefix: &str,
    match_sets_final: bool,
    name_to_id: &HashMap<String, String>,
    excluded_names: &HashSet<String>,
    rule_sets: &mut Vec<RuleSetSpec>,
    warnings: &mut Vec<String>,
) -> (Vec<RuleSpec>, Option<String>) {
    let mut rules = Vec::new();
    let mut final_target = None;

    for (idx, raw_line) in raw_lines.iter().enumerate() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some((head_raw, rest_raw)) = line.split_once(',') else {
            warnings.push(format!("malformed Clash rule '{line}'; skipped"));
            continue;
        };
        let kind = head_raw.trim().to_ascii_uppercase();
        let rest = rest_raw.trim();

        if kind == "MATCH" {
            let (action, target) =
                resolve_clash_action_target(rest, name_to_id, excluded_names, warnings);
            if match_sets_final {
                final_target = Some(target);
                break;
            }
            rules.push(RuleSpec {
                id: format!("{id_prefix}-{idx}"),
                name: line.to_owned(),
                enabled: true,
                condition: None,
                matcher: RuleMatch::default(),
                action,
                target,
                sub_rule: None,
                route_options: None,
            });
            continue;
        }

        if kind == "DOMAIN-REGEX" {
            let (before_opt, no_resolve) = strip_trailing_no_resolve(rest);
            let Some((pattern, target_raw)) = before_opt.rsplit_once(',') else {
                warnings.push(format!(
                    "malformed Clash DOMAIN-REGEX rule '{line}'; skipped"
                ));
                continue;
            };
            match parse_clash_leaf_condition("DOMAIN-REGEX", pattern, no_resolve, rule_sets) {
                Ok(matcher) => {
                    let (action, target) = resolve_clash_action_target(
                        target_raw,
                        name_to_id,
                        excluded_names,
                        warnings,
                    );
                    rules.push(RuleSpec {
                        id: format!("{id_prefix}-{idx}"),
                        name: line.to_owned(),
                        enabled: true,
                        condition: None,
                        matcher,
                        action,
                        target,
                        sub_rule: None,
                        route_options: None,
                    });
                }
                Err(msg) => warnings.push(format!("{msg} in rule '{line}'")),
            }
            continue;
        }

        let parts = match split_top_level_commas(rest) {
            Ok(p) => p,
            Err(err) => {
                warnings.push(format!("{err} in rule '{line}'"));
                continue;
            }
        };

        if parts.len() < 2 {
            warnings.push(format!("incomplete Clash rule '{line}'; skipped"));
            continue;
        }

        let expr_or_val = parts[0];
        let target_or_sub = parts[1];
        let trailing_no_resolve = parts[2..]
            .iter()
            .any(|opt| opt.eq_ignore_ascii_case("no-resolve"));

        if kind == "SUB-RULE" {
            match parse_clash_condition(expr_or_val, rule_sets) {
                Ok(mut matcher) => {
                    if trailing_no_resolve {
                        matcher.no_resolve = true;
                    }
                    let sub_name = target_or_sub.trim().to_owned();
                    if sub_name.is_empty() {
                        warnings.push(format!("Clash SUB-RULE missing target name in '{line}'"));
                        continue;
                    }
                    rules.push(RuleSpec {
                        id: format!("{id_prefix}-{idx}"),
                        name: line.to_owned(),
                        enabled: true,
                        condition: None,
                        matcher,
                        action: RuleAction::SubRule,
                        target: String::new(),
                        sub_rule: Some(sub_name),
                        route_options: None,
                    });
                }
                Err(msg) => warnings.push(format!("{msg} in rule '{line}'")),
            }
            continue;
        }

        let parsed_matcher = match kind.as_str() {
            "AND" => parse_clash_logical_children(expr_or_val, rule_sets).map(|all| RuleMatch {
                all,
                no_resolve: trailing_no_resolve,
                ..Default::default()
            }),
            "OR" => parse_clash_logical_children(expr_or_val, rule_sets).map(|any| RuleMatch {
                any,
                no_resolve: trailing_no_resolve,
                ..Default::default()
            }),
            "NOT" => parse_clash_not_condition(expr_or_val, rule_sets).map(|mut m| {
                if trailing_no_resolve {
                    m.no_resolve = true;
                }
                m
            }),
            _ => parse_clash_leaf_condition(&kind, expr_or_val, trailing_no_resolve, rule_sets),
        };

        match parsed_matcher {
            Ok(matcher) => {
                let (action, target) = resolve_clash_action_target(
                    target_or_sub,
                    name_to_id,
                    excluded_names,
                    warnings,
                );
                rules.push(RuleSpec {
                    id: format!("{id_prefix}-{idx}"),
                    name: line.to_owned(),
                    enabled: true,
                    condition: None,
                    matcher,
                    action,
                    target,
                    sub_rule: None,
                    route_options: None,
                });
            }
            Err(msg) => {
                warnings.push(format!("{msg} in rule '{line}'"));
            }
        }
    }

    (rules, final_target)
}

fn normalize_clash_legacy_target(raw: &str) -> &'static str {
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

fn parse_clash_legacy_rules(raw_rules: &[String]) -> Vec<ParsedSubscriptionRule> {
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
        let target = normalize_clash_legacy_target(parts[2]);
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

// ============================================================================
// Share URI / Base64 URI list parser
// ============================================================================

fn parse_uri_or_base64_full(
    text: &str,
    opts: &SubscriptionParseOptions,
) -> anyhow::Result<SubscriptionParseResult> {
    let raw_endpoints = parse_uri_or_base64(text)?;
    let total_parsed = raw_endpoints.len();
    let (endpoints, _name_to_id, _excluded) = finalize_endpoints(raw_endpoints, opts)?;
    Ok(SubscriptionParseResult {
        detected_format: "uri".to_owned(),
        content_sha256: String::new(),
        total_parsed,
        endpoints,
        ..Default::default()
    })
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
                source_network_id: None,
                source_network_name: None,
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
                source_network_id: None,
                source_network_name: None,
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
                source_network_id: None,
                source_network_name: None,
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
            let port = match json.get("port") {
                None | Some(serde_json::Value::Null) => 443,
                Some(v) => {
                    let raw = json_as_u64(v).context("invalid vmess port")?;
                    u16::try_from(raw)
                        .ok()
                        .filter(|&p| p > 0)
                        .context("vmess port out of valid range 1..=65535")?
                }
            };
            let uuid = json
                .get("id")
                .and_then(|v| v.as_str())
                .unwrap_or_default()
                .to_owned();
            let alter_id = json.get("aid").and_then(json_as_u64).unwrap_or(0) as u16;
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
                source_network_id: None,
                source_network_name: None,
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
                source_network_id: None,
                source_network_name: None,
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
                source_network_id: None,
                source_network_name: None,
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
        "vela" | "vela-l3" => {
            let host = url.host_str().context("vela missing host")?;
            let port = url.port().unwrap_or(443);
            let pbk = query
                .get("pbk")
                .or_else(|| query.get("public_key"))
                .filter(|s| !s.trim().is_empty())
                .context("vela missing pbk")?
                .trim()
                .to_owned();
            let sid = query
                .get("sid")
                .or_else(|| query.get("short_id"))
                .map(|s| s.trim().to_owned())
                .unwrap_or_default();
            let sni = query
                .get("sni")
                .filter(|s| !s.trim().is_empty())
                .map(|s| s.trim().to_owned())
                .unwrap_or_else(|| "www.microsoft.com".to_owned());
            let lanes = query
                .get("lanes")
                .or_else(|| query.get("parallel_lanes"))
                .and_then(|s| s.parse::<u32>().ok())
                .unwrap_or(4)
                .clamp(1, 8);
            let primary_ep = if host.contains(':') && !host.starts_with('[') {
                format!("[{host}]:{port}")
            } else {
                format!("{host}:{port}")
            };
            let mut public_endpoints = vec![primary_ep];
            if let Some(extra) = query.get("endpoints") {
                for item in extra.split(',') {
                    let trimmed = item.trim();
                    if !trimmed.is_empty() && !public_endpoints.iter().any(|e| e == trimmed) {
                        public_endpoints.push(trimmed.to_owned());
                    }
                }
            }
            Ok(Some(OutboundEndpointSpec {
                id: String::new(),
                name: name.clone(),
                kind: OutboundKind::VelaNative,
                region: infer_region(&name),
                tags: vec!["vela".to_owned()],
                native_peer_ip: None,
                native_member_id: None,
                source_network_id: None,
                source_network_name: None,
                native_l3: Some(NativeL3OutboundConfig {
                    public_endpoints,
                    reality_public_key: pbk,
                    reality_short_id: sid,
                    reality_sni: sni,
                    reality_listen_port: port,
                    parallel_lanes: lanes,
                    fingerprint: query
                        .get("fp")
                        .or_else(|| query.get("fingerprint"))
                        .filter(|s| !s.trim().is_empty())
                        .cloned(),
                }),
                external: None,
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
        || name.contains("台北")
        || upper.contains("TW")
        || upper.contains("TAIWAN")
        || upper.contains("TAIPEI")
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
    use vela_routing::{ConnectionMeta, PolicyDecision, PolicyRouter, RuleSetData};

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

    #[test]
    fn parses_vela_native_l3_share_uri() {
        let uri = "vela://203.0.113.10:8443?pbk=dGVzdC1wdWJsaWMta2V5&sid=a1b2c3d4&sni=www.microsoft.com&fp=chrome&lanes=4&endpoints=[2001:db8::1]:8443#%E5%8F%B0%E5%8C%97-Native";
        let parsed = parse_subscription(uri, &SubscriptionParseOptions::default()).unwrap();
        assert_eq!(parsed.endpoints.len(), 1);
        let ep = &parsed.endpoints[0];
        assert_eq!(ep.kind, OutboundKind::VelaNative);
        assert_eq!(ep.region, "TW");
        assert!(ep.external.is_none());
        let l3 = ep.native_l3.as_ref().expect("native_l3 must be populated");
        assert_eq!(
            l3.public_endpoints,
            vec![
                "203.0.113.10:8443".to_owned(),
                "[2001:db8::1]:8443".to_owned()
            ]
        );
        assert_eq!(l3.reality_public_key, "dGVzdC1wdWJsaWMta2V5");
        assert_eq!(l3.reality_short_id, "a1b2c3d4");
        assert_eq!(l3.reality_sni, "www.microsoft.com");
        assert_eq!(l3.reality_listen_port, 8443);
        assert_eq!(l3.parallel_lanes, 4);
        assert_eq!(l3.fingerprint.as_deref(), Some("chrome"));
    }

    #[test]
    fn parses_lossless_clash_yaml_full_profile_and_evaluates_in_policy_router() {
        let yaml = r#"
proxies:
  - name: "HK-Edge-01"
    type: trojan
    server: hk1.example.com
    port: 443
    password: secret
    sni: hk1.example.com
  - name: "JP-Edge-02"
    type: vless
    server: jp2.example.com
    port: 443
    uuid: 11111111-2222-3333-4444-555555555555
    tls: true
    servername: www.microsoft.com
    reality-opts:
      public-key: abcdef
      short-id: 01020304
  - name: "US-Edge-03"
    type: ss
    server: us3.example.com
    port: 8388
    cipher: aes-128-gcm
    password: pass

proxy-groups:
  - name: "MainSelect"
    type: select
    proxies:
      - "AutoFast"
      - "HK-Edge-01"
      - "DIRECT"
  - name: "AutoFast"
    type: url-test
    proxies:
      - "HK-Edge-01"
      - "JP-Edge-02"
    url: "https://cp.cloudflare.com/generate_204"
    interval: 180
    tolerance: 50
  - name: "StreamingFallback"
    type: fallback
    include-all-proxies: true
    filter: "JP|US"
    exclude-filter: "HK"
    interval: 120

rule-providers:
  yaml-domains:
    type: http
    behavior: domain
    format: yaml
    url: "https://example.test/domains.yaml"
    interval: 43200
  yaml-ipcidr:
    type: http
    behavior: ipcidr
    url: "https://example.test/ipcidr.yaml"
  yaml-classical:
    type: http
    behavior: classical
    format: yaml
    url: "https://example.test/classical.yaml"
  text-domains:
    type: http
    behavior: domain
    format: text
    url: "https://example.test/domains.txt"
  text-ipcidr:
    type: http
    behavior: ipcidr
    format: text
    url: "https://example.test/ipcidr.txt"
  text-classical:
    type: http
    behavior: classical
    format: text
    url: "https://example.test/classical.txt"
  unsupported-mrs:
    type: http
    behavior: domain
    format: mrs
    url: "https://example.test/bad.mrs"

rules:
  - DOMAIN-SUFFIX,special.cn,MainSelect
  - DOMAIN-SUFFIX,cn,DIRECT
  - DOMAIN-WILDCARD,*.stream.example.com,StreamingFallback
  - AND,((NETWORK,UDP),(DST-PORT,443)),REJECT-DROP
  - OR,((DOMAIN-SUFFIX,openai.com),(AND,((NETWORK,TCP),(DST-PORT,8443)))),US-Edge-03
  - NOT,((DOMAIN-SUFFIX,bypass.local)),MainSelect
  - SUB-RULE,(IN-TYPE,mixed),mixed-sub
  - GEOIP,PRIVATE,DIRECT
  - GEOIP,CN,DIRECT,no-resolve
  - GEOSITE,cn,DIRECT
  - RULE-SET,yaml-domains,StreamingFallback,no-resolve
  - IP-ASN,13335,DIRECT
  - MATCH,MainSelect

sub-rules:
  mixed-sub:
    - DOMAIN,admin.internal.test,REJECT
    - IN-USER,alice,JP-Edge-02
    - MATCH,DIRECT

dns:
  fake-ip-filter:
    - "*.lan"
    - "+.custom-ntp.example"
  nameserver-policy:
    "geosite:cn": "223.5.5.5"
    "+.corp.example.com": "10.0.0.53"
"#;

        let res = parse_subscription(yaml, &SubscriptionParseOptions::default()).unwrap();
        assert_eq!(res.detected_format, "clash");
        assert_eq!(res.endpoints.len(), 3);
        let hk_id = res.endpoints[0].id.clone();
        let jp_id = res.endpoints[1].id.clone();
        let us_id = res.endpoints[2].id.clone();

        // Group names are preserved verbatim (never flattened to "PROXY")
        assert_eq!(res.groups.len(), 3);
        assert_eq!(res.groups[0].name, "MainSelect");
        assert_eq!(res.groups[0].kind, PolicyGroupKind::Select);
        assert_eq!(
            res.groups[0].candidates,
            vec!["AutoFast".to_owned(), hk_id.clone(), "DIRECT".to_owned()]
        );

        assert_eq!(res.groups[1].name, "AutoFast");
        assert_eq!(res.groups[1].kind, PolicyGroupKind::UrlTest);
        assert_eq!(res.groups[1].candidates, vec![hk_id.clone(), jp_id.clone()]);
        assert_eq!(
            res.groups[1].probe_url,
            "https://cp.cloudflare.com/generate_204"
        );
        assert_eq!(res.groups[1].probe_interval_secs, 180);
        assert_eq!(res.groups[1].tolerance_ms, 50);

        assert_eq!(res.groups[2].name, "StreamingFallback");
        assert_eq!(res.groups[2].kind, PolicyGroupKind::Fallback);
        let filter = res.groups[2].filter.as_ref().expect("filter populated");
        assert_eq!(filter.include_regex.as_deref(), Some("JP|US"));
        assert_eq!(filter.exclude_regex.as_deref(), Some("HK"));

        // Rule providers: all 6 yaml/text x domain/ipcidr/classical + auto-synthesized geoip-cn & geosite-cn
        let rs_by_tag: HashMap<&str, &RuleSetSpec> =
            res.rule_sets.iter().map(|r| (r.tag.as_str(), r)).collect();
        assert_eq!(
            rs_by_tag["yaml-domains"].format,
            RuleSetFormat::ClashYamlDomain
        );
        assert_eq!(
            rs_by_tag["yaml-ipcidr"].format,
            RuleSetFormat::ClashYamlIpCidr
        );
        assert_eq!(
            rs_by_tag["yaml-classical"].format,
            RuleSetFormat::ClashYamlClassical
        );
        assert_eq!(rs_by_tag["text-domains"].format, RuleSetFormat::PlainDomain);
        assert_eq!(rs_by_tag["text-ipcidr"].format, RuleSetFormat::PlainIpCidr);
        assert_eq!(
            rs_by_tag["text-classical"].format,
            RuleSetFormat::PlainClassical
        );
        assert!(!rs_by_tag.contains_key("unsupported-mrs"));
        assert_eq!(
            rs_by_tag["geoip-cn"].url.as_deref(),
            Some("https://raw.githubusercontent.com/SagerNet/sing-geoip/rule-set/geoip-cn.srs")
        );
        assert_eq!(
            rs_by_tag["geosite-cn"].url.as_deref(),
            Some("https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-cn.srs")
        );

        // Warnings emitted for mrs provider & IP-ASN rule without crashing
        assert!(res.warnings.iter().any(|w| w.contains("mrs")));
        assert!(res.warnings.iter().any(|w| w.contains("IP-ASN")));

        // Exact rule order preserved (special.cn BEFORE cn, AND/OR/NOT/SUB-RULE/GEOIP/GEOSITE/RULE-SET)
        assert_eq!(res.final_target.as_deref(), Some("MainSelect"));
        assert_eq!(res.rules.len(), 11);
        assert_eq!(res.rules[0].matcher.domain_suffix, vec!["special.cn"]);
        assert_eq!(res.rules[0].target, "MainSelect");
        assert_eq!(res.rules[1].matcher.domain_suffix, vec!["cn"]);
        assert_eq!(res.rules[1].target, "DIRECT");
        assert_eq!(
            res.rules[2].matcher.domain_regex,
            vec![wildcard_domain_to_regex("*.stream.example.com")]
        );
        assert_eq!(res.rules[3].action, RuleAction::RejectDrop);
        assert_eq!(res.rules[3].matcher.all.len(), 2);
        assert_eq!(res.rules[4].matcher.any.len(), 2);
        assert_eq!(res.rules[4].target, us_id);
        assert!(res.rules[5].matcher.invert);
        assert_eq!(res.rules[5].matcher.domain_suffix, vec!["bypass.local"]);
        assert_eq!(res.rules[6].action, RuleAction::SubRule);
        assert_eq!(res.rules[6].sub_rule.as_deref(), Some("mixed-sub"));
        assert_eq!(res.rules[7].matcher.ip_is_private, Some(true));
        assert_eq!(res.rules[8].matcher.rule_set, vec!["geoip-cn"]);
        assert!(res.rules[8].matcher.no_resolve);
        assert_eq!(res.rules[9].matcher.rule_set, vec!["geosite-cn"]);
        assert_eq!(res.rules[10].matcher.rule_set, vec!["yaml-domains"]);
        assert!(res.rules[10].matcher.no_resolve);

        // Sub-rules parsed in order
        let mixed_sub = &res.sub_rules["mixed-sub"];
        assert_eq!(mixed_sub.len(), 3);
        assert_eq!(mixed_sub[0].action, RuleAction::Reject);
        assert_eq!(mixed_sub[1].matcher.inbound_user, vec!["alice"]);
        assert_eq!(mixed_sub[1].target, jp_id);

        // DNS fake-ip-filter & nameserver-policy
        assert_eq!(res.fake_ip_filter, vec!["*.lan", "+.custom-ntp.example"]);
        assert_eq!(res.dns_rules.len(), 2);

        // End-to-end evaluation in PolicyRouter!
        // Remove the broad `NOT(bypass.local)` rule at index 5 in a router test copy so later rules
        // (SUB-RULE, GEOIP, GEOSITE) can also be exercised directly in PolicyRouter.
        let mut eval_rules = res.rules.clone();
        eval_rules.remove(5);

        let bundle = ProxyPolicyBundle {
            enabled: true,
            mode: RoutingMode::SmartRule,
            default_group: "MainSelect".to_owned(),
            final_target: res.final_target.clone(),
            endpoints: res.endpoints.clone(),
            groups: res.groups.clone(),
            rule_sets: res.rule_sets.clone(),
            rules: eval_rules,
            sub_rules: res.sub_rules.clone(),
            ..Default::default()
        };
        let mut sets = HashMap::new();
        sets.insert(
            "geosite-cn".to_owned(),
            RuleSetData {
                domain_suffixes: vec!["baidu.com".to_owned()],
                ..Default::default()
            },
        );
        sets.insert(
            "geoip-cn".to_owned(),
            RuleSetData {
                ip_cidrs: vec!["114.114.114.0/24".parse().unwrap()],
                ..Default::default()
            },
        );
        let router = PolicyRouter::new();
        router.apply_bundle(bundle, &sets);

        // Rule 0 (`special.cn -> MainSelect`) MUST beat Rule 1 (`cn -> DIRECT`) — proving strict ordering!
        let dec_special = router.route(
            &ConnectionMeta {
                proto: 6,
                dst_port: 443,
                domain: Some("api.special.cn".to_owned()),
                ..Default::default()
            },
            None,
        );
        assert!(matches!(dec_special, PolicyDecision::Endpoint { .. }));

        // Rule 1 (`other.cn -> DIRECT`)
        let dec_cn = router.route(
            &ConnectionMeta {
                proto: 6,
                dst_port: 443,
                domain: Some("other.cn".to_owned()),
                ..Default::default()
            },
            None,
        );
        assert!(matches!(dec_cn, PolicyDecision::Direct { .. }));

        // Rule 3 (`AND(UDP, 443) -> REJECT-DROP`)
        let dec_quic = router.route(
            &ConnectionMeta {
                proto: 17,
                dst_port: 443,
                domain: Some("video.example.org".to_owned()),
                ..Default::default()
            },
            None,
        );
        assert!(matches!(dec_quic, PolicyDecision::Reject { .. }));

        // Rule 4 (`OR(openai.com, AND(TCP, 8443)) -> US-Edge-03`)
        let dec_or = router.route(
            &ConnectionMeta {
                proto: 6,
                dst_port: 8443,
                domain: Some("custom.example.org".to_owned()),
                ..Default::default()
            },
            None,
        );
        match dec_or {
            PolicyDecision::Endpoint { endpoint, .. } => assert_eq!(endpoint.id, us_id),
            other => panic!("expected US-Edge-03 endpoint, got {other:?}"),
        }

        // SUB-RULE (`IN-TYPE,mixed` -> `IN-USER,alice -> JP-Edge-02`)
        let dec_sub = router.route(
            &ConnectionMeta {
                proto: 6,
                dst_port: 443,
                domain: Some("docs.example.org".to_owned()),
                inbound: Some("mixed".to_owned()),
                inbound_user: Some("alice".to_owned()),
                ..Default::default()
            },
            None,
        );
        match dec_sub {
            PolicyDecision::Endpoint { endpoint, .. } => assert_eq!(endpoint.id, jp_id),
            other => panic!("expected JP-Edge-02 endpoint via sub-rule, got {other:?}"),
        }

        // GEOSITE,cn -> DIRECT via auto-synthesized `geosite-cn`
        let dec_baidu = router.route(
            &ConnectionMeta {
                proto: 6,
                dst_port: 443,
                domain: Some("www.baidu.com".to_owned()),
                ..Default::default()
            },
            None,
        );
        assert!(matches!(dec_baidu, PolicyDecision::Direct { .. }));
    }

    #[test]
    fn parses_lossless_singbox_112_json_profile() {
        let sb = r#"{
          "outbounds": [
            { "type": "direct", "tag": "direct-out" },
            { "type": "block", "tag": "block-out" },
            {
              "type": "vless",
              "tag": "SG-Reality-01",
              "server": "sg.example.com",
              "server_port": 443,
              "uuid": "11111111-2222-3333-4444-555555555555",
              "flow": "xtls-rprx-vision",
              "tls": {
                "enabled": true,
                "server_name": "www.microsoft.com",
                "alpn": ["h2", "http/1.1"],
                "utls": { "enabled": true, "fingerprint": "chrome" },
                "reality": { "enabled": true, "public_key": "pub123", "short_id": "abcd" }
              }
            },
            {
              "type": "urltest",
              "tag": "Auto-SG",
              "outbounds": ["SG-Reality-01"],
              "url": "https://www.gstatic.com/generate_204",
              "interval": "3m",
              "tolerance": 40
            },
            {
              "type": "selector",
              "tag": "ProxySelect",
              "outbounds": ["Auto-SG", "SG-Reality-01", "direct-out", "block-out"],
              "default": "Auto-SG"
            }
          ],
          "route": {
            "rule_set": [
              {
                "tag": "geosite-ads",
                "type": "remote",
                "format": "binary",
                "url": "https://example.test/geosite-ads.srs",
                "download_detour": "direct-out",
                "update_interval": "12h"
              }
            ],
            "rules": [
              {
                "action": "sniff",
                "timeout": "300ms",
                "override_destination": true
              },
              {
                "protocol": "dns",
                "action": "hijack-dns"
              },
              {
                "type": "logical",
                "mode": "and",
                "rules": [
                  { "network": "udp", "port": 443 },
                  {
                    "type": "logical",
                    "mode": "or",
                    "rules": [
                      { "domain_suffix": [".youtube.com", "googlevideo.com"] },
                      { "rule_set": "geosite-ads" }
                    ]
                  }
                ],
                "action": "reject",
                "method": "drop"
              },
              {
                "domain_suffix": "cn",
                "invert": true,
                "port_range": "80:443",
                "package_name": "com.example.browser",
                "user_id": 1000,
                "outbound": "ProxySelect"
              },
              {
                "geosite": "cn",
                "geoip": "cn",
                "outbound": "direct-out"
              },
              {
                "domain": "blocked.example.com",
                "outbound": "block-out"
              },
              {
                "domain": "resolve.example.com",
                "action": "resolve",
                "strategy": "prefer_ipv4"
              }
            ],
            "final": "direct-out"
          },
          "dns": {
            "rules": [
              {
                "rule_set": "geosite-ads",
                "action": "reject"
              },
              {
                "domain_suffix": ["baidu.com"],
                "query_type": ["A", "AAAA"],
                "server": "local-dns"
              }
            ]
          }
        }"#;

        let res = parse_subscription(sb, &SubscriptionParseOptions::default()).unwrap();
        assert_eq!(res.detected_format, "sing-box");
        assert_eq!(res.endpoints.len(), 1);
        let sg_id = res.endpoints[0].id.clone();
        assert_eq!(res.endpoints[0].region, "SG");

        // Groups parsed cleanly with direct/block/endpoint mapping
        assert_eq!(res.groups.len(), 2);
        assert_eq!(res.groups[0].name, "Auto-SG");
        assert_eq!(res.groups[0].kind, PolicyGroupKind::UrlTest);
        assert_eq!(res.groups[0].candidates, vec![sg_id.clone()]);
        assert_eq!(res.groups[0].probe_interval_secs, 180);
        assert_eq!(res.groups[0].tolerance_ms, 40);

        assert_eq!(res.groups[1].name, "ProxySelect");
        assert_eq!(res.groups[1].kind, PolicyGroupKind::Select);
        assert_eq!(
            res.groups[1].candidates,
            vec![
                "Auto-SG".to_owned(),
                sg_id.clone(),
                "DIRECT".to_owned(),
                "REJECT".to_owned()
            ]
        );
        assert_eq!(res.groups[1].default_target.as_deref(), Some("Auto-SG"));

        // Rule-sets: remote binary + synthesized geosite-cn & geoip-cn
        let rs_by_tag: HashMap<&str, &RuleSetSpec> =
            res.rule_sets.iter().map(|r| (r.tag.as_str(), r)).collect();
        assert_eq!(rs_by_tag["geosite-ads"].format, RuleSetFormat::SrsBinary);
        assert_eq!(
            rs_by_tag["geosite-ads"].download_detour.as_deref(),
            Some("DIRECT")
        );
        assert_eq!(rs_by_tag["geosite-ads"].update_interval_secs, 43_200);
        assert!(rs_by_tag.contains_key("geosite-cn"));
        assert!(rs_by_tag.contains_key("geoip-cn"));

        // Route rules & actions in strict order
        assert_eq!(res.rules.len(), 7);
        assert_eq!(res.rules[0].action, RuleAction::Sniff);
        assert_eq!(
            res.rules[0]
                .route_options
                .as_ref()
                .and_then(|o| o.sniff_timeout_ms),
            Some(300)
        );
        assert_eq!(
            res.rules[0]
                .route_options
                .as_ref()
                .and_then(|o| o.sniff_override_destination),
            Some(true)
        );
        assert_eq!(res.rules[1].action, RuleAction::HijackDns);
        assert_eq!(res.rules[1].matcher.sniff_protocol, vec!["dns"]);

        assert_eq!(res.rules[2].action, RuleAction::RejectDrop);
        assert_eq!(res.rules[2].target, "REJECT");
        assert_eq!(res.rules[2].matcher.all.len(), 2);
        assert_eq!(res.rules[2].matcher.all[0].network, vec!["udp"]);
        assert_eq!(res.rules[2].matcher.all[0].dst_port, vec!["443"]);
        assert_eq!(res.rules[2].matcher.all[1].any.len(), 2);
        assert_eq!(
            res.rules[2].matcher.all[1].any[0].domain_suffix,
            vec!["youtube.com", "googlevideo.com"]
        );

        assert!(res.rules[3].matcher.invert);
        assert_eq!(res.rules[3].matcher.dst_port, vec!["80:443"]);
        assert_eq!(
            res.rules[3].matcher.app_package,
            vec!["com.example.browser"]
        );
        assert_eq!(res.rules[3].matcher.uid, vec![1000]);
        assert_eq!(res.rules[3].target, "ProxySelect");

        assert_eq!(
            res.rules[4].matcher.rule_set,
            vec!["geosite-cn", "geoip-cn"]
        );
        assert_eq!(res.rules[4].target, "DIRECT");

        assert_eq!(res.rules[5].action, RuleAction::Reject);
        assert_eq!(res.rules[5].target, "REJECT");

        assert_eq!(res.rules[6].action, RuleAction::Resolve);
        assert_eq!(
            res.rules[6]
                .route_options
                .as_ref()
                .and_then(|o| o.domain_strategy.as_deref()),
            Some("prefer_ipv4")
        );

        assert_eq!(res.final_target.as_deref(), Some("DIRECT"));

        // DNS rules
        assert_eq!(res.dns_rules.len(), 2);
        assert_eq!(res.dns_rules[0].action, DnsAction::Reject);
        assert_eq!(res.dns_rules[0].rule_sets, vec!["geosite-ads"]);
        assert_eq!(res.dns_rules[1].action, DnsAction::Route);
        assert_eq!(res.dns_rules[1].domain_suffixes, vec!["baidu.com"]);
        assert_eq!(res.dns_rules[1].query_types, vec!["A", "AAAA"]);
        assert_eq!(res.dns_rules[1].server.as_deref(), Some("local-dns"));
    }

    #[test]
    fn parse_rules_text_handles_clash_lines_and_singbox_json() {
        let clash_text = r#"
rules:
  # comment line
  - 'DOMAIN-SUFFIX,google.com,PROXY'
  - "GEOIP,CN,DIRECT,no-resolve"
  - AND,((NETWORK,UDP),(DST-PORT,443)),REJECT-DROP
  - IP-ASN,15169,DIRECT
"#;
        let (clash_rules, clash_sets, clash_warnings) = parse_rules_text(clash_text);
        assert_eq!(clash_rules.len(), 3);
        assert_eq!(clash_rules[0].matcher.domain_suffix, vec!["google.com"]);
        assert_eq!(clash_rules[0].target, "PROXY");
        assert_eq!(clash_rules[1].matcher.rule_set, vec!["geoip-cn"]);
        assert!(clash_rules[1].matcher.no_resolve);
        assert_eq!(clash_rules[2].action, RuleAction::RejectDrop);
        assert_eq!(clash_sets.len(), 1);
        assert_eq!(clash_sets[0].tag, "geoip-cn");
        assert_eq!(clash_warnings.len(), 1);

        let sb_rules_json = r#"{
          "rules": [
            { "protocol": "dns", "action": "hijack-dns" },
            { "domain_suffix": ["github.com"], "outbound": "PROXY" },
            { "geosite": "cn", "outbound": "direct" }
          ]
        }"#;
        let (sb_rules, sb_sets, sb_warnings) = parse_rules_text(sb_rules_json);
        assert!(sb_warnings.is_empty());
        assert_eq!(sb_rules.len(), 3);
        assert_eq!(sb_rules[0].action, RuleAction::HijackDns);
        assert_eq!(sb_rules[1].matcher.domain_suffix, vec!["github.com"]);
        assert_eq!(sb_rules[1].target, "PROXY");
        assert_eq!(sb_rules[2].matcher.rule_set, vec!["geosite-cn"]);
        assert_eq!(sb_rules[2].target, "DIRECT");
        assert_eq!(sb_sets.len(), 1);
        assert_eq!(sb_sets[0].tag, "geosite-cn");
    }

    #[test]
    fn apply_subscription_to_bundle_supports_nodes_only_full_profile_and_clean_refresh() {
        let yaml_v1 = r#"
proxies:
  - name: "HK-01"
    type: trojan
    server: hk1.example.com
    port: 443
    password: pw1
  - name: "JP-01"
    type: trojan
    server: jp1.example.com
    port: 443
    password: pw2
proxy-groups:
  - name: "PrimarySelect"
    type: select
    proxies: ["AutoUrlTest", "HK-01", "DIRECT"]
  - name: "AutoUrlTest"
    type: url-test
    proxies: ["HK-01", "JP-01"]
rules:
  - GEOSITE,cn,DIRECT
  - MATCH,PrimarySelect
dns:
  fake-ip-filter:
    - "*.corp.local"
  nameserver-policy:
    "geosite:cn": "223.5.5.5"
"#;
        let parsed_v1 = parse_subscription(yaml_v1, &SubscriptionParseOptions::default()).unwrap();
        let v1_ids: Vec<String> = parsed_v1.endpoints.iter().map(|e| e.id.clone()).collect();

        // Prepare a bundle with a native exit, an override rule, and an existing rule.
        let native_id = "native:exit-hk".to_owned();
        let mut bundle = vela_routing::preset_bypass_cn_bundle("PROXY");
        bundle.endpoints.push(OutboundEndpointSpec {
            id: native_id.clone(),
            name: "Vela HK Exit".to_owned(),
            kind: OutboundKind::VelaNative,
            region: "HK".to_owned(),
            tags: vec!["vela-native".to_owned()],
            native_peer_ip: None,
            native_member_id: Some("exit-hk".to_owned()),
            source_network_id: None,
            source_network_name: None,
            native_l3: None,
            external: None,
            weight: 1,
            enabled: true,
        });
        let override_rule = RuleSpec::from_matcher(
            "ovr-1",
            "Always direct corp",
            RuleMatch {
                domain_suffix: vec!["internal.corp".to_owned()],
                ..Default::default()
            },
            "DIRECT",
        );
        bundle.override_rules.push(override_rule.clone());
        let orig_rules = bundle.rules.clone();
        let orig_final = bundle.final_target.clone();
        let orig_rule_sets = bundle.rule_sets.clone();

        // 1. NodesOnly mode preserves rules, override_rules, final_target, rule_sets.
        let nodes_source = SubscriptionSourceSpec {
            id: "sub-alpha".to_owned(),
            name: "Alpha".to_owned(),
            url: "https://example.test/sub.yaml".to_owned(),
            rule_mode: SubscriptionRuleMode::NodesOnly,
            ..Default::default()
        };
        apply_subscription_to_bundle(&mut bundle, &nodes_source, &parsed_v1, &[native_id.clone()]);
        assert_eq!(bundle.rules, orig_rules);
        assert_eq!(bundle.override_rules, vec![override_rule.clone()]);
        assert_eq!(bundle.final_target, orig_final);
        assert_eq!(bundle.rule_sets, orig_rule_sets);
        assert_eq!(bundle.endpoints.len(), 3); // 1 native + 2 sub-alpha
        assert!(
            bundle
                .endpoints
                .iter()
                .filter(|e| e.kind == OutboundKind::External)
                .all(|e| e.tags.contains(&"sub:sub-alpha".to_owned()))
        );
        let proxy_group = bundle.groups.iter().find(|g| g.name == "PROXY").unwrap();
        assert_eq!(proxy_group.candidates, v1_ids);

        // Re-refresh NodesOnly with a different node set cleanly removes old sub-alpha endpoints & candidates.
        let yaml_v2 = r#"
proxies:
  - name: "SG-02"
    type: trojan
    server: sg2.example.com
    port: 443
    password: pw3
"#;
        let parsed_v2 = parse_subscription(yaml_v2, &SubscriptionParseOptions::default()).unwrap();
        let sg_id = parsed_v2.endpoints[0].id.clone();
        apply_subscription_to_bundle(&mut bundle, &nodes_source, &parsed_v2, &[native_id.clone()]);
        assert_eq!(bundle.endpoints.len(), 2); // 1 native + 1 SG-02
        assert!(!bundle.endpoints.iter().any(|e| v1_ids.contains(&e.id)));
        let proxy_group = bundle.groups.iter().find(|g| g.name == "PROXY").unwrap();
        assert_eq!(proxy_group.candidates, vec![sg_id]);

        // 2. FullProfile mode preserves override_rules, replaces groups/rules, injects native exits into target groups.
        let full_source = SubscriptionSourceSpec {
            id: "sub-alpha".to_owned(),
            name: "Alpha Full".to_owned(),
            url: "https://example.test/sub.yaml".to_owned(),
            rule_mode: SubscriptionRuleMode::FullProfile,
            inject_native_exits_to_groups: vec![
                "PrimarySelect".to_owned(),
                "AutoUrlTest".to_owned(),
            ],
            ..Default::default()
        };
        apply_subscription_to_bundle(&mut bundle, &full_source, &parsed_v1, &[native_id.clone()]);
        assert_eq!(bundle.override_rules, vec![override_rule]);
        assert_eq!(bundle.mode, RoutingMode::SmartRule);
        assert_eq!(bundle.preset_mode, Some(ProxyPresetMode::Custom));
        assert_eq!(bundle.final_target.as_deref(), Some("PrimarySelect"));
        assert_eq!(bundle.rules.len(), 1);
        assert_eq!(bundle.endpoints.len(), 3); // 1 native + 2 fresh v1 nodes (SG-02 removed!)
        assert_eq!(bundle.groups.len(), 2);
        assert!(bundle.groups[0].candidates.contains(&native_id));
        assert!(bundle.groups[1].candidates.contains(&native_id));
        assert!(
            bundle
                .dns
                .fake_ip_filter
                .contains(&"*.corp.local".to_owned())
        );
        assert!(bundle.dns.rules.iter().any(|r| r.id == "clash-dns-0"));

        // 3. FullProfile with empty `inject_native_exits_to_groups` injects into primary/first Select group.
        let mut auto_inject_source = full_source.clone();
        auto_inject_source.inject_native_exits_to_groups.clear();
        apply_subscription_to_bundle(
            &mut bundle,
            &auto_inject_source,
            &parsed_v1,
            &[native_id.clone()],
        );
        assert!(bundle.groups[0].candidates.contains(&native_id));
        assert!(!bundle.groups[1].candidates.contains(&native_id));
    }

    #[test]
    fn parses_extended_clash_and_singbox_matchers_and_edge_cases() {
        let clash_yaml = r#"
proxies:
  - name: "HK-LB-1"
    type: trojan
    server: hk1.example.com
    port: 443
    password: pw
proxy-groups:
  - name: "LBGroup"
    type: load-balance
    proxies: ["HK-LB-1", "PASS", "COMPATIBLE", "REJECT-DROP"]
rules:
  - DOMAIN-REGEX,^node[0-9]{1,3}\.example\.com$,LBGroup,no-resolve
  - IP-CIDR,198.51.100.0/24,DIRECT,no-resolve
  - IP-CIDR6,2001:db8::/32,LBGroup
  - SRC-IP-CIDR,10.0.2.0/24,DIRECT
  - IP-SUFFIX,203.0.113.5/32,DIRECT
  - DST-PORT,8080-8090,LBGroup
  - SRC-PORT,50000,DIRECT
  - PROCESS-NAME,curl,DIRECT
  - PROCESS-PATH,/usr/bin/curl,DIRECT
  - UID,1000,LBGroup
  - DSCP,46,DIRECT
  - DOMAIN,compat.test,COMPATIBLE
  - DOMAIN,pass.test,PASS
  - MATCH,LBGroup
"#;
        let res = parse_subscription(clash_yaml, &SubscriptionParseOptions::default()).unwrap();
        assert!(
            res.warnings.is_empty(),
            "unexpected warnings: {:?}",
            res.warnings
        );
        assert_eq!(res.groups.len(), 1);
        assert_eq!(res.groups[0].kind, PolicyGroupKind::LoadBalance);
        assert_eq!(
            res.groups[0].candidates,
            vec![
                res.endpoints[0].id.clone(),
                "DIRECT".to_owned(),
                "REJECT".to_owned()
            ]
        );
        assert_eq!(res.rules.len(), 13);
        assert_eq!(
            res.rules[0].matcher.domain_regex,
            vec![r"^node[0-9]{1,3}\.example\.com$"]
        );
        assert!(res.rules[0].matcher.no_resolve);
        assert_eq!(res.rules[1].matcher.ip_cidr, vec!["198.51.100.0/24"]);
        assert!(res.rules[1].matcher.no_resolve);
        assert_eq!(res.rules[2].matcher.ip_cidr, vec!["2001:db8::/32"]);
        assert_eq!(res.rules[3].matcher.src_ip_cidr, vec!["10.0.2.0/24"]);
        assert_eq!(res.rules[4].matcher.ip_cidr, vec!["203.0.113.5/32"]);
        assert_eq!(res.rules[5].matcher.dst_port, vec!["8080-8090"]);
        assert_eq!(res.rules[6].matcher.src_port, vec!["50000"]);
        assert_eq!(res.rules[7].matcher.process_name, vec!["curl"]);
        assert_eq!(res.rules[8].matcher.process_path, vec!["/usr/bin/curl"]);
        assert_eq!(res.rules[9].matcher.uid, vec![1000]);
        assert_eq!(res.rules[10].matcher.dscp, vec![46]);
        assert_eq!(res.rules[11].target, "DIRECT");
        assert_eq!(res.rules[12].target, "DIRECT");
        assert_eq!(res.final_target.as_deref(), Some("LBGroup"));

        let sb_json = r#"{
          "outbounds": [
            { "type": "direct", "tag": "direct" }
          ],
          "route": {
            "rules": [
              {
                "inbound": "mixed",
                "auth_user": ["bob"],
                "source_ip_cidr": "10.0.2.0/23",
                "source_ip_is_private": true,
                "source_port": 51000,
                "source_port_range": "52000:53000",
                "process_name": "firefox",
                "process_path": "/usr/bin/firefox",
                "wifi_ssid": "HomeWiFi",
                "network_type": "wifi",
                "action": "route-options",
                "override_address": "1.1.1.1",
                "timeout": "250ms",
                "strategy": "ipv4_only",
                "udp_disable_domain_unmapping": true
              }
            ],
            "final": "direct"
          }
        }"#;
        let sb_res = parse_subscription(sb_json, &SubscriptionParseOptions::default()).unwrap();
        assert!(sb_res.warnings.is_empty());
        assert_eq!(sb_res.rules.len(), 1);
        let r = &sb_res.rules[0];
        assert_eq!(r.action, RuleAction::RouteOptions);
        assert_eq!(r.matcher.inbound, vec!["mixed"]);
        assert_eq!(r.matcher.inbound_user, vec!["bob"]);
        assert_eq!(r.matcher.src_ip_cidr, vec!["10.0.2.0/23"]);
        assert_eq!(r.matcher.src_ip_is_private, Some(true));
        assert_eq!(r.matcher.src_port, vec!["51000", "52000:53000"]);
        assert_eq!(r.matcher.process_name, vec!["firefox"]);
        assert_eq!(r.matcher.process_path, vec!["/usr/bin/firefox"]);
        assert_eq!(r.matcher.wifi_ssid, vec!["HomeWiFi"]);
        assert_eq!(r.matcher.network_type, vec!["wifi"]);
        let opts = r.route_options.as_ref().expect("route_options");
        assert_eq!(opts.sniff_override_destination, Some(true));
        assert_eq!(opts.sniff_timeout_ms, Some(250));
        assert_eq!(opts.domain_strategy.as_deref(), Some("ipv4_only"));
        assert_eq!(opts.udp_disable_domain_unmapping, Some(true));
    }

    #[test]
    fn rejects_invalid_and_overflowing_subscription_ports() {
        let sb_json = r#"{
          "outbounds": [
            { "type": "trojan", "tag": "bad-wrap", "server": "a.example", "server_port": 70000, "password": "pw" },
            { "type": "trojan", "tag": "bad-zero", "server": "a.example", "server_port": 0, "password": "pw" },
            { "type": "trojan", "tag": "bad-65536", "server": "a.example", "server_port": 65536, "password": "pw" },
            { "type": "trojan", "tag": "good", "server": "a.example", "server_port": 443, "password": "pw" }
          ]
        }"#;
        let sb = parse_subscription(sb_json, &SubscriptionParseOptions::default()).unwrap();
        assert_eq!(sb.endpoints.len(), 1);
        assert_eq!(sb.endpoints[0].name, "good");
        assert_eq!(sb.endpoints[0].external.as_ref().unwrap().port, 443);

        let clash_yaml = r#"
proxies:
  - name: bad-wrap
    type: trojan
    server: a.example
    port: 70000
    password: pw
  - name: bad-zero
    type: trojan
    server: a.example
    port: 0
    password: pw
  - name: good
    type: trojan
    server: a.example
    port: 8443
    password: pw
"#;
        let cl = parse_subscription(clash_yaml, &SubscriptionParseOptions::default()).unwrap();
        assert_eq!(cl.endpoints.len(), 1);
        assert_eq!(cl.endpoints[0].name, "good");
        assert_eq!(cl.endpoints[0].external.as_ref().unwrap().port, 8443);

        // vmess:// with overflowing port 65536 and port 0 must fail cleanly instead of truncating.
        for bad_port in [0u64, 65536, 70000] {
            let payload = serde_json::json!({
                "v": "2",
                "ps": "bad-vmess",
                "add": "v.example",
                "port": bad_port,
                "id": "11111111-1111-1111-1111-111111111111"
            });
            let uri = format!(
                "vmess://{}",
                base64::engine::general_purpose::STANDARD.encode(payload.to_string())
            );
            assert!(
                parse_single_uri(&uri).is_err(),
                "vmess port {bad_port} must be rejected"
            );
        }
    }
}
