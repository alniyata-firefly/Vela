//! Clash / Mihomo External Controller REST + RFC 6455 WebSocket API compatibility layer
//! for embedding and driving genuine upstream `Zephyruso/zashboard` directly against
//! Vela's autonomous `DeviceProxyManager`.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::net::IpAddr;
use std::path::PathBuf;
use std::time::Duration;

use base64::Engine;
use chrono::{DateTime, SecondsFormat, Utc};
use serde::Deserialize;
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_util::sync::CancellationToken;
use vela_proto::api::manage::SelectProxyGroupTargetRequest;
use vela_routing::{
    DeviceProxyHostSnapshot, LocalProxyBaseline, OutboundEndpointSpec, OutboundKind,
    PolicyGroupKind, ProtocolSpec, RoutingMode, RuleAction, RuleCondition, RuleSetFormat, RuleSpec,
};

use super::{HttpRequest, HttpResponse, ServerState, is_authenticated_with_query, unix_now_ms};

const WS_GUID: &str = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";

// ============================================================================
// Route Matching Helpers
// ============================================================================

pub(super) fn is_clash_ws_path(path: &str) -> bool {
    matches!(path, "/traffic" | "/memory" | "/connections" | "/logs")
}

pub(super) fn is_clash_api_path(path: &str) -> bool {
    matches!(
        path,
        "/version"
            | "/configs"
            | "/configs/geo"
            | "/proxies"
            | "/rules"
            | "/rules/disable"
            | "/providers/proxies"
            | "/providers/rules"
            | "/connections"
            | "/dns/query"
            | "/cache/fakeip/flush"
            | "/cache/dns/flush"
            | "/cache/smart/flush"
            | "/storage/zashboard"
            | "/group/weights"
            | "/restart"
            | "/upgrade"
            | "/upgrade/ui"
            | "/stats"
    ) || path.starts_with("/proxies/")
        || path.starts_with("/group/")
        || path.starts_with("/providers/proxies/")
        || path.starts_with("/providers/rules/")
        || path.starts_with("/rules/")
        || path.starts_with("/connections/")
}

pub(super) fn query_param(query: Option<&str>, key: &str) -> Option<String> {
    let q = query?;
    for pair in q.split('&') {
        if pair.is_empty() {
            continue;
        }
        let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
        if k == key {
            let plus_decoded = v.replace('+', " ");
            return Some(
                percent_encoding::percent_decode_str(&plus_decoded)
                    .decode_utf8_lossy()
                    .into_owned(),
            );
        }
    }
    None
}

fn decode_path_segment(raw: &str) -> String {
    percent_encoding::percent_decode_str(raw)
        .decode_utf8_lossy()
        .into_owned()
}

fn clash_error(status: u16, msg: impl Into<String>) -> HttpResponse {
    HttpResponse::json(status, &json!({ "message": msg.into() }))
}

fn iso_from_unix_ms(ms: u64) -> String {
    if ms == 0 {
        return "0001-01-01T00:00:00Z".to_owned();
    }
    DateTime::<Utc>::from_timestamp_millis(ms as i64)
        .unwrap_or_else(Utc::now)
        .to_rfc3339_opts(SecondsFormat::Millis, true)
}

fn now_iso() -> String {
    Utc::now().to_rfc3339_opts(SecondsFormat::Millis, true)
}

// ============================================================================
// Bidirectional Display-Name Directory (Vela IDs <-> Zashboard Proxy Names)
// ============================================================================

struct EndpointDirectory {
    id_to_display: HashMap<String, String>,
    display_to_id: HashMap<String, String>,
    endpoints_by_id: HashMap<String, OutboundEndpointSpec>,
    group_names: HashSet<String>,
}

impl EndpointDirectory {
    fn build(
        snap: &DeviceProxyHostSnapshot,
        runtime_eps: &[vela_routing::EndpointRuntimeSnapshot],
    ) -> Self {
        let mut group_names = HashSet::new();
        for g in &snap.effective_policy.groups {
            group_names.insert(g.name.clone());
        }
        if let Some(base) = &snap.local_baseline {
            for g in &base.policy.groups {
                group_names.insert(g.name.clone());
            }
        }

        let mut used_names: HashSet<String> = HashSet::from([
            "DIRECT".to_owned(),
            "REJECT".to_owned(),
            "REJECT-DROP".to_owned(),
            "MESH".to_owned(),
            "GLOBAL".to_owned(),
        ]);
        for g in &group_names {
            used_names.insert(g.clone());
        }

        let mut id_to_display = HashMap::new();
        let mut display_to_id = HashMap::new();
        let mut endpoints_by_id = HashMap::new();

        for builtin in ["DIRECT", "REJECT", "MESH", "GLOBAL"] {
            id_to_display.insert(builtin.to_owned(), builtin.to_owned());
            display_to_id.insert(builtin.to_owned(), builtin.to_owned());
        }
        for g in &group_names {
            id_to_display.insert(g.clone(), g.clone());
            display_to_id.insert(g.clone(), g.clone());
        }

        let mut all_eps: Vec<OutboundEndpointSpec> = Vec::new();
        let mut seen_ids = HashSet::new();
        for ep in &snap.visible_native_endpoints {
            if seen_ids.insert(ep.id.clone()) {
                all_eps.push(ep.clone());
            }
        }
        for ep in &snap.effective_policy.endpoints {
            if seen_ids.insert(ep.id.clone()) {
                all_eps.push(ep.clone());
            }
        }
        if let Some(base) = &snap.local_baseline {
            for ep in &base.policy.endpoints {
                if seen_ids.insert(ep.id.clone()) {
                    all_eps.push(ep.clone());
                }
            }
        }

        for ep in all_eps {
            let base_name = if ep.name.trim().is_empty() {
                ep.id.clone()
            } else {
                ep.name.trim().to_owned()
            };
            let display = if used_names.insert(base_name.clone()) {
                base_name
            } else {
                let candidate = format!("{base_name} ({})", ep.id);
                used_names.insert(candidate.clone());
                candidate
            };
            id_to_display.insert(ep.id.clone(), display.clone());
            display_to_id.insert(display, ep.id.clone());
            endpoints_by_id.insert(ep.id.clone(), ep);
        }

        for rt in runtime_eps {
            if id_to_display.contains_key(&rt.id) {
                continue;
            }
            let base_name = if rt.name.trim().is_empty() {
                rt.id.clone()
            } else {
                rt.name.trim().to_owned()
            };
            let display = if used_names.insert(base_name.clone()) {
                base_name
            } else {
                let candidate = format!("{base_name} ({})", rt.id);
                used_names.insert(candidate.clone());
                candidate
            };
            id_to_display.insert(rt.id.clone(), display.clone());
            display_to_id.insert(display, rt.id.clone());
        }

        Self {
            id_to_display,
            display_to_id,
            endpoints_by_id,
            group_names,
        }
    }

    fn display_for(&self, id: &str) -> String {
        self.id_to_display
            .get(id)
            .cloned()
            .unwrap_or_else(|| id.to_owned())
    }

    fn id_for(&self, display_or_id: &str) -> String {
        self.display_to_id
            .get(display_or_id)
            .cloned()
            .unwrap_or_else(|| display_or_id.to_owned())
    }
}

fn clash_mode_str(mode: RoutingMode) -> &'static str {
    match mode {
        RoutingMode::SmartRule => "rule",
        RoutingMode::GlobalProxy => "global",
        RoutingMode::MeshOnly => "direct",
    }
}

fn clash_group_type(kind: PolicyGroupKind) -> &'static str {
    match kind {
        PolicyGroupKind::Select => "Selector",
        PolicyGroupKind::UrlTest => "URLTest",
        PolicyGroupKind::Fallback => "Fallback",
        PolicyGroupKind::LoadBalance => "LoadBalance",
    }
}

fn clash_endpoint_type(
    ep: Option<&OutboundEndpointSpec>,
    kind: Option<OutboundKind>,
) -> &'static str {
    if let Some(ep) = ep {
        match ep.kind {
            OutboundKind::VelaNative => return "Vela",
            OutboundKind::Mesh => return "Direct",
            OutboundKind::Direct => return "Direct",
            OutboundKind::Reject => return "Reject",
            OutboundKind::External => {
                if let Some(ext) = &ep.external {
                    return match ext.protocol {
                        ProtocolSpec::Vless { .. } => "VLESS",
                        ProtocolSpec::Trojan { .. } => "Trojan",
                        ProtocolSpec::Shadowsocks { .. } => "Shadowsocks",
                        ProtocolSpec::Vmess { .. } => "VMess",
                        ProtocolSpec::Hysteria2 { .. } => "Hysteria2",
                        ProtocolSpec::Tuic { .. } => "TUIC",
                    };
                }
                return "External";
            }
        }
    }
    match kind {
        Some(OutboundKind::VelaNative) => "Vela",
        Some(OutboundKind::Direct) | Some(OutboundKind::Mesh) => "Direct",
        Some(OutboundKind::Reject) => "Reject",
        _ => "External",
    }
}

fn history_from_rtt(alive: bool, rtt_ms: Option<u32>, ts: &str) -> Vec<Value> {
    if alive {
        if let Some(ms) = rtt_ms {
            return vec![json!({ "time": ts, "delay": ms })];
        }
    }
    Vec::new()
}

fn build_clash_proxy_entry(
    name: &str,
    proxy_type: &str,
    udp: bool,
    history: Vec<Value>,
    all: Option<Vec<String>>,
    now: Option<String>,
    fixed: Option<String>,
    provider_name: Option<String>,
    test_url: Option<String>,
) -> Value {
    let mut obj = serde_json::Map::new();
    obj.insert("name".to_owned(), Value::String(name.to_owned()));
    obj.insert("type".to_owned(), Value::String(proxy_type.to_owned()));
    obj.insert("udp".to_owned(), Value::Bool(udp));
    obj.insert("xudp".to_owned(), Value::Bool(false));
    obj.insert("alive".to_owned(), Value::Bool(true));
    obj.insert("history".to_owned(), Value::Array(history));
    obj.insert("extra".to_owned(), Value::Object(serde_json::Map::new()));
    obj.insert("icon".to_owned(), Value::String(String::new()));
    obj.insert("now".to_owned(), Value::String(now.unwrap_or_default()));
    if let Some(all_list) = all {
        obj.insert(
            "all".to_owned(),
            Value::Array(all_list.into_iter().map(Value::String).collect()),
        );
    }
    if let Some(fix) = fixed {
        obj.insert("fixed".to_owned(), Value::String(fix));
    }
    if let Some(prov) = provider_name {
        obj.insert("provider-name".to_owned(), Value::String(prov));
    }
    if let Some(url) = test_url {
        obj.insert("testUrl".to_owned(), Value::String(url));
    }
    Value::Object(obj)
}

// ============================================================================
// Main Clash / Mihomo REST Dispatcher
// ============================================================================

pub(super) async fn dispatch_clash_api(state: &ServerState, req: HttpRequest) -> HttpResponse {
    if !is_authenticated_with_query(state, &req.headers, req.query.as_deref()) {
        return clash_error(401, "Unauthorized");
    }

    let method = req.method.as_str();
    let path = req.path.as_str();

    match (method, path) {
        ("GET", "/version") => HttpResponse::json(
            200,
            &json!({
                "version": format!("Vela {}", crate::common::constants::EASYTIER_VERSION),
                "meta": true
            }),
        ),
        ("GET", "/configs") => handle_get_configs(state).await,
        ("PATCH", "/configs") => handle_patch_configs(state, &req.body).await,
        ("PUT", "/configs") => handle_put_configs(state, &req.body).await,
        ("POST", "/configs/geo") => handle_update_geo(state).await,
        ("GET", "/proxies") => handle_get_proxies(state).await,
        ("GET", "/providers/proxies") => handle_get_proxy_providers(state).await,
        ("GET", "/rules") => handle_get_rules(state).await,
        ("PATCH", "/rules/disable") => handle_patch_rules_disable(state, &req.body).await,
        ("GET", "/providers/rules") => handle_get_rule_providers(state).await,
        ("GET", "/connections") => handle_get_connections(state).await,
        ("DELETE", "/connections") => HttpResponse::empty(204),
        ("GET", "/dns/query") => handle_dns_query(req.query.as_deref()).await,
        ("POST", "/cache/fakeip/flush")
        | ("POST", "/cache/dns/flush")
        | ("POST", "/cache/smart/flush")
        | ("POST", "/restart") => {
            let _ = state.manager.reconcile_now().await;
            HttpResponse::empty(204)
        }
        ("POST", "/upgrade") | ("POST", "/upgrade/ui") => {
            clash_error(400, "managed externally by Vela")
        }
        ("GET", "/group/weights") => {
            HttpResponse::json(200, &json!({ "message": "ok", "weights": {} }))
        }
        ("GET", "/stats") => HttpResponse::json(200, &json!({ "outbounds": [] })),
        ("GET", "/storage/zashboard") => handle_get_storage(state),
        ("PUT", "/storage/zashboard") => handle_put_storage(state, &req.body),
        ("DELETE", "/storage/zashboard") => handle_delete_storage(state),

        // Dynamic Clash REST routes:
        ("GET", p) if p.starts_with("/proxies/") && p.ends_with("/delay") => {
            let Some(raw) = p
                .strip_prefix("/proxies/")
                .and_then(|s| s.strip_suffix("/delay"))
                .filter(|s| !s.is_empty())
            else {
                return clash_error(404, "not found");
            };
            let name = decode_path_segment(raw);
            handle_proxy_delay(state, name).await
        }
        ("PUT", p) if p.starts_with("/proxies/") => {
            let name = decode_path_segment(&p["/proxies/".len()..]);
            handle_select_proxy(state, name, &req.body).await
        }
        ("DELETE", p) if p.starts_with("/proxies/") => {
            let name = decode_path_segment(&p["/proxies/".len()..]);
            handle_clear_fixed_proxy(state, name).await
        }
        ("GET", p) if p.starts_with("/group/") && p.ends_with("/delay") => {
            let Some(raw) = p
                .strip_prefix("/group/")
                .and_then(|s| s.strip_suffix("/delay"))
                .filter(|s| !s.is_empty())
            else {
                return clash_error(404, "not found");
            };
            let group_name = decode_path_segment(raw);
            handle_group_delay(state, group_name).await
        }
        ("PUT", p) if p.starts_with("/providers/proxies/") => {
            let name = decode_path_segment(&p["/providers/proxies/".len()..]);
            handle_update_proxy_provider(state, name).await
        }
        ("GET", p) if p.starts_with("/providers/proxies/") && p.ends_with("/healthcheck") => {
            let Some(middle) = p
                .strip_prefix("/providers/proxies/")
                .and_then(|s| s.strip_suffix("/healthcheck"))
                .filter(|s| !s.is_empty())
            else {
                return clash_error(404, "not found");
            };
            if let Some((prov_raw, node_raw)) = middle.split_once('/') {
                let _prov = decode_path_segment(prov_raw);
                let node = decode_path_segment(node_raw);
                handle_proxy_delay(state, node).await
            } else {
                let prov = decode_path_segment(middle);
                handle_proxy_provider_healthcheck(state, prov).await
            }
        }
        ("PUT", p) if p.starts_with("/providers/rules/") => {
            let name = decode_path_segment(&p["/providers/rules/".len()..]);
            handle_update_rule_provider(state, name).await
        }
        ("PUT", p) if p.starts_with("/rules/") => {
            let uuid = decode_path_segment(&p["/rules/".len()..]);
            handle_toggle_rule_uuid(state, uuid).await
        }
        ("DELETE", p) if p.starts_with("/connections/") => HttpResponse::empty(204),
        _ => clash_error(404, "not found"),
    }
}

// ============================================================================
// /configs Handlers
// ============================================================================

async fn handle_get_configs(state: &ServerState) -> HttpResponse {
    let snap = match state.manager.get_host_snapshot().await {
        Ok(s) => s,
        Err(err) => return clash_error(500, format!("failed to read config: {err}")),
    };
    let pol = &snap.effective_policy;
    let mixed_port = if pol.local_inbound.mixed_enabled {
        pol.local_inbound.mixed_port
    } else {
        0
    };
    HttpResponse::json(
        200,
        &json!({
            "port": 0,
            "socks-port": 0,
            "redir-port": 0,
            "tproxy-port": 0,
            "mixed-port": mixed_port,
            "allow-lan": pol.local_inbound.allow_lan,
            "bind-address": "*",
            "mode": clash_mode_str(pol.mode),
            "mode-list": ["rule", "global", "direct"],
            "modes": ["rule", "global", "direct"],
            "log-level": "info",
            "ipv6": true,
            "tun": {
                "enable": pol.tun_enabled
            }
        }),
    )
}

async fn handle_patch_configs(state: &ServerState, body: &[u8]) -> HttpResponse {
    let patch: Value = match serde_json::from_slice(body) {
        Ok(v) => v,
        Err(err) => return clash_error(400, format!("invalid JSON: {err}")),
    };
    let Some(obj) = patch.as_object() else {
        return clash_error(400, "config patch must be a JSON object");
    };

    let snap = match state.manager.get_host_snapshot().await {
        Ok(s) => s,
        Err(err) => return clash_error(500, format!("failed to read state: {err}")),
    };
    let mut baseline = snap.local_baseline.unwrap_or_else(|| LocalProxyBaseline {
        policy: snap.effective_policy,
        selected_group_targets: BTreeMap::new(),
        mode_override: None,
        source: "gui".to_owned(),
        updated_unix_ms: unix_now_ms(),
    });

    if let Some(raw_mode) = obj.get("mode").and_then(Value::as_str) {
        let Some(mode) = RoutingMode::parse(raw_mode) else {
            return clash_error(400, format!("unsupported mode '{raw_mode}'"));
        };
        baseline.policy.mode = mode;
        baseline.mode_override = None;
    }
    if let Some(allow_lan) = obj.get("allow-lan").and_then(Value::as_bool) {
        baseline.policy.local_inbound.allow_lan = allow_lan;
    }
    if let Some(port) = obj.get("mixed-port").and_then(Value::as_u64) {
        if port == 0 {
            baseline.policy.local_inbound.mixed_enabled = false;
        } else if port <= 65535 {
            baseline.policy.local_inbound.mixed_enabled = true;
            baseline.policy.local_inbound.mixed_port = port as u16;
        }
    }
    if let Some(tun_enable) = obj
        .get("tun")
        .and_then(Value::as_object)
        .and_then(|t| t.get("enable"))
        .and_then(Value::as_bool)
    {
        baseline.policy.tun_enabled = tun_enable;
        if tun_enable {
            baseline.policy.enabled = true;
        }
    }

    baseline.source = "gui".to_owned();
    baseline.updated_unix_ms = unix_now_ms();

    if let Err(err) = state.manager.save_local_baseline_value(baseline).await {
        return clash_error(500, format!("failed to save config: {err}"));
    }
    HttpResponse::empty(204)
}

#[derive(Default, Deserialize)]
struct ClashPutConfigsReq {
    #[serde(default)]
    path: String,
    #[serde(default)]
    payload: String,
}

async fn handle_put_configs(state: &ServerState, body: &[u8]) -> HttpResponse {
    let req: ClashPutConfigsReq = if body.is_empty() || body.iter().all(u8::is_ascii_whitespace) {
        ClashPutConfigsReq::default()
    } else {
        match serde_json::from_slice(body) {
            Ok(r) => r,
            Err(err) => return clash_error(400, format!("invalid config payload: {err}")),
        }
    };

    let raw_payload = if !req.payload.trim().is_empty() {
        Some(req.payload.trim().to_owned())
    } else if !req.path.trim().is_empty() {
        return clash_error(
            400,
            "loading arbitrary local file paths via HTTP PUT /configs is disabled; submit inline payload instead",
        );
    } else {
        None
    };

    let Some(content) = raw_payload else {
        let _ = state.manager.reconcile_now().await;
        return HttpResponse::empty(204);
    };

    #[cfg(not(feature = "proxy-compat"))]
    {
        let _ = content;
        clash_error(400, "proxy-compat feature is disabled")
    }

    #[cfg(feature = "proxy-compat")]
    {
        let parsed = match vela_proxy_compat::parse_subscription(
            &content,
            &vela_proxy_compat::SubscriptionParseOptions::default(),
        ) {
            Ok(p) => p,
            Err(err) => return clash_error(400, format!("failed to parse config: {err}")),
        };

        let snap = match state.manager.get_host_snapshot().await {
            Ok(s) => s,
            Err(err) => return clash_error(500, format!("failed to load state: {err}")),
        };
        let native_ids: Vec<String> = snap
            .visible_native_endpoints
            .iter()
            .map(|e| e.id.clone())
            .collect();
        let mut baseline = snap.local_baseline.unwrap_or_else(|| LocalProxyBaseline {
            policy: snap.effective_policy,
            selected_group_targets: BTreeMap::new(),
            mode_override: None,
            source: "gui".to_owned(),
            updated_unix_ms: unix_now_ms(),
        });
        let source = vela_routing::SubscriptionSourceSpec {
            id: "zashboard-upload".to_owned(),
            name: "Zashboard Config".to_owned(),
            url: String::new(),
            format: parsed.detected_format.clone(),
            rule_mode: vela_routing::SubscriptionRuleMode::FullProfile,
            enabled: true,
            ..Default::default()
        };
        vela_proxy_compat::apply_subscription_to_bundle(
            &mut baseline.policy,
            &source,
            &parsed,
            &native_ids,
        );
        baseline.source = "gui".to_owned();
        baseline.updated_unix_ms = unix_now_ms();
        if let Err(err) = state.manager.save_local_baseline_value(baseline).await {
            return clash_error(500, format!("failed to apply config: {err}"));
        }
        HttpResponse::empty(204)
    }
}

async fn handle_update_geo(state: &ServerState) -> HttpResponse {
    match state.manager.refresh_local_sources(None, None).await {
        Ok(_) => HttpResponse::empty(204),
        Err(err) => clash_error(400, err),
    }
}

// ============================================================================
// /proxies, /group, /providers/proxies Handlers
// ============================================================================

async fn handle_get_proxies(state: &ServerState) -> HttpResponse {
    let snap = match state.manager.get_host_snapshot().await {
        Ok(s) => s,
        Err(err) => return clash_error(500, format!("failed to read state: {err}")),
    };
    let rt = match state.manager.query_runtime(false).await {
        Ok(r) => r,
        Err(err) => return clash_error(500, format!("failed to query runtime: {err}")),
    };

    let dir = EndpointDirectory::build(&snap, &rt.endpoints);
    let rt_ep_by_id: HashMap<&str, &vela_routing::EndpointRuntimeSnapshot> =
        rt.endpoints.iter().map(|e| (e.id.as_str(), e)).collect();
    let rt_group_by_name: HashMap<&str, &vela_routing::GroupRuntimeSnapshot> =
        rt.groups.iter().map(|g| (g.name.as_str(), g)).collect();
    let sub_name_by_tag: HashMap<String, String> = snap
        .effective_policy
        .subscriptions
        .iter()
        .map(|s| {
            let label = if s.name.trim().is_empty() {
                s.id.clone()
            } else {
                s.name.clone()
            };
            (format!("sub:{}", s.id), label)
        })
        .collect();

    let ts = now_iso();
    let mut proxies = serde_json::Map::new();

    // Built-in terminals
    proxies.insert(
        "DIRECT".to_owned(),
        build_clash_proxy_entry(
            "DIRECT",
            "Direct",
            true,
            vec![],
            None,
            None,
            None,
            None,
            None,
        ),
    );
    proxies.insert(
        "REJECT".to_owned(),
        build_clash_proxy_entry(
            "REJECT",
            "Reject",
            true,
            vec![],
            None,
            None,
            None,
            None,
            None,
        ),
    );
    proxies.insert(
        "MESH".to_owned(),
        build_clash_proxy_entry("MESH", "Direct", true, vec![], None, None, None, None, None),
    );

    // Endpoints (Vela Native + External)
    for (ep_id, display_name) in &dir.id_to_display {
        if matches!(ep_id.as_str(), "DIRECT" | "REJECT" | "MESH" | "GLOBAL")
            || dir.group_names.contains(ep_id)
        {
            continue;
        }
        let spec = dir.endpoints_by_id.get(ep_id);
        let rt_ep = rt_ep_by_id.get(ep_id.as_str()).copied();
        let ptype = clash_endpoint_type(spec, rt_ep.map(|r| r.kind));
        let udp = spec
            .and_then(|s| s.external.as_ref().map(|e| e.udp))
            .unwrap_or(true);
        let hist = rt_ep
            .map(|r| history_from_rtt(r.alive, r.rtt_ms, &ts))
            .unwrap_or_default();
        let prov_name = spec.and_then(|s| {
            if s.kind == OutboundKind::VelaNative {
                Some(
                    s.source_network_name
                        .clone()
                        .filter(|n| !n.trim().is_empty())
                        .unwrap_or_else(|| "Vela Native".to_owned()),
                )
            } else {
                s.tags
                    .iter()
                    .find_map(|tag| sub_name_by_tag.get(tag).cloned())
            }
        });
        proxies.insert(
            display_name.clone(),
            build_clash_proxy_entry(
                display_name,
                ptype,
                udp,
                hist,
                None,
                None,
                None,
                prov_name,
                None,
            ),
        );
    }

    // Policy Groups
    let selected_targets = snap
        .local_baseline
        .as_ref()
        .map(|b| b.selected_group_targets.clone())
        .unwrap_or_default();

    let mut ordered_groups: Vec<String> = Vec::new();
    let mut seen_groups = HashSet::new();

    for g in &snap.effective_policy.groups {
        if !seen_groups.insert(g.name.clone()) {
            continue;
        }
        ordered_groups.push(g.name.clone());
        let rt_g = rt_group_by_name.get(g.name.as_str()).copied();
        let mut raw_candidates = g.candidates.clone();
        if let Some(rg) = rt_g {
            for cid in &rg.candidates {
                if !raw_candidates.contains(cid) {
                    raw_candidates.push(cid.clone());
                }
            }
        }
        let mut all_names: Vec<String> = raw_candidates
            .iter()
            .map(|cid| dir.display_for(cid))
            .collect();
        if all_names.is_empty() {
            all_names.push("DIRECT".to_owned());
        }
        let active_id = selected_targets
            .get(&g.name)
            .cloned()
            .or_else(|| rt_g.and_then(|rg| rg.manual_selection.clone()))
            .or_else(|| {
                rt_g.map(|rg| rg.active_target.clone())
                    .filter(|s| !s.is_empty())
            })
            .or_else(|| g.default_target.clone())
            .unwrap_or_else(|| "DIRECT".to_owned());
        let now_name = dir.display_for(&active_id);
        let fixed_name = selected_targets
            .get(&g.name)
            .or_else(|| rt_g.and_then(|rg| rg.manual_selection.as_ref()))
            .map(|id| dir.display_for(id));
        let hist = rt_ep_by_id
            .get(active_id.as_str())
            .map(|r| history_from_rtt(r.alive, r.rtt_ms, &ts))
            .unwrap_or_default();
        proxies.insert(
            g.name.clone(),
            build_clash_proxy_entry(
                &g.name,
                clash_group_type(g.kind),
                true,
                hist,
                Some(all_names),
                Some(now_name),
                fixed_name,
                None,
                Some(g.probe_url.clone()),
            ),
        );
    }

    for rg in &rt.groups {
        if !seen_groups.insert(rg.name.clone()) {
            continue;
        }
        ordered_groups.push(rg.name.clone());
        let mut all_names: Vec<String> = rg
            .candidates
            .iter()
            .map(|cid| dir.display_for(cid))
            .collect();
        if all_names.is_empty() {
            all_names.push("DIRECT".to_owned());
        }
        let active_id = if !rg.active_target.is_empty() {
            rg.active_target.clone()
        } else {
            "DIRECT".to_owned()
        };
        let now_name = dir.display_for(&active_id);
        let fixed_name = rg.manual_selection.as_ref().map(|id| dir.display_for(id));
        let hist = rt_ep_by_id
            .get(active_id.as_str())
            .map(|r| history_from_rtt(r.alive, r.rtt_ms, &ts))
            .unwrap_or_default();
        proxies.insert(
            rg.name.clone(),
            build_clash_proxy_entry(
                &rg.name,
                clash_group_type(rg.kind),
                true,
                hist,
                Some(all_names),
                Some(now_name),
                fixed_name,
                None,
                None,
            ),
        );
    }

    // GLOBAL selector (Zashboard uses GLOBAL.all to order group cards!)
    let mut global_all = ordered_groups.clone();
    global_all.push("DIRECT".to_owned());
    global_all.push("REJECT".to_owned());
    global_all.push("MESH".to_owned());
    let global_now = if !snap.effective_policy.default_group.is_empty()
        && proxies.contains_key(&snap.effective_policy.default_group)
    {
        snap.effective_policy.default_group.clone()
    } else {
        ordered_groups
            .first()
            .cloned()
            .unwrap_or_else(|| "DIRECT".to_owned())
    };
    proxies.insert(
        "GLOBAL".to_owned(),
        build_clash_proxy_entry(
            "GLOBAL",
            "Selector",
            true,
            vec![],
            Some(global_all),
            Some(global_now),
            None,
            None,
            None,
        ),
    );

    HttpResponse::json(200, &json!({ "proxies": proxies }))
}

#[derive(Deserialize)]
struct ClashSelectProxyReq {
    name: String,
}

async fn handle_select_proxy(state: &ServerState, group_name: String, body: &[u8]) -> HttpResponse {
    let req: ClashSelectProxyReq = match serde_json::from_slice(body) {
        Ok(r) => r,
        Err(err) => return clash_error(400, format!("invalid select payload: {err}")),
    };
    let snap = match state.manager.get_host_snapshot().await {
        Ok(s) => s,
        Err(err) => return clash_error(500, format!("failed to read state: {err}")),
    };
    let rt_eps = state
        .manager
        .query_runtime(false)
        .await
        .map(|r| r.endpoints)
        .unwrap_or_default();
    let dir = EndpointDirectory::build(&snap, &rt_eps);
    let target_id = dir.id_for(&req.name);

    if group_name == "GLOBAL" {
        let mut baseline = snap.local_baseline.unwrap_or_else(|| LocalProxyBaseline {
            policy: snap.effective_policy,
            selected_group_targets: BTreeMap::new(),
            mode_override: None,
            source: "gui".to_owned(),
            updated_unix_ms: unix_now_ms(),
        });
        baseline.policy.default_group = target_id;
        baseline.source = "gui".to_owned();
        baseline.updated_unix_ms = unix_now_ms();
        return match state.manager.save_local_baseline_value(baseline).await {
            Ok(_) => HttpResponse::empty(204),
            Err(err) => clash_error(500, format!("failed to update GLOBAL: {err}")),
        };
    }

    match state
        .manager
        .select_group_target(SelectProxyGroupTargetRequest {
            inst_id: None,
            group_name,
            target_id,
            mode_override: None,
        })
        .await
    {
        Ok(r) if r.ok => HttpResponse::empty(204),
        Ok(r) => clash_error(
            400,
            r.error_msg.unwrap_or_else(|| "select failed".to_owned()),
        ),
        Err(err) => clash_error(500, format!("select failed: {err}")),
    }
}

async fn handle_clear_fixed_proxy(state: &ServerState, group_name: String) -> HttpResponse {
    let snap = match state.manager.get_host_snapshot().await {
        Ok(s) => s,
        Err(err) => return clash_error(500, format!("failed to read state: {err}")),
    };
    let mut baseline = snap.local_baseline.unwrap_or_else(|| LocalProxyBaseline {
        policy: snap.effective_policy,
        selected_group_targets: BTreeMap::new(),
        mode_override: None,
        source: "gui".to_owned(),
        updated_unix_ms: unix_now_ms(),
    });
    baseline.selected_group_targets.remove(&group_name);
    baseline.source = "gui".to_owned();
    baseline.updated_unix_ms = unix_now_ms();
    match state.manager.save_local_baseline_value(baseline).await {
        Ok(_) => HttpResponse::empty(204),
        Err(err) => clash_error(500, format!("failed to clear selection: {err}")),
    }
}

async fn handle_proxy_delay(state: &ServerState, name: String) -> HttpResponse {
    if matches!(name.as_str(), "DIRECT" | "MESH") {
        return HttpResponse::json(200, &json!({ "delay": 1 }));
    }
    if name == "REJECT" {
        return clash_error(504, "timeout");
    }

    let snap = match state.manager.get_host_snapshot().await {
        Ok(s) => s,
        Err(err) => return clash_error(500, format!("failed to read state: {err}")),
    };
    let rt_eps = state
        .manager
        .query_runtime(false)
        .await
        .map(|r| r.endpoints)
        .unwrap_or_default();
    let dir = EndpointDirectory::build(&snap, &rt_eps);
    let target_id = dir.id_for(&name);

    let probed = if dir.group_names.contains(&target_id) {
        state
            .manager
            .trigger_probe(Some(target_id.clone()), None)
            .await
    } else {
        state
            .manager
            .trigger_probe(None, Some(target_id.clone()))
            .await
    };

    match probed {
        Ok(endpoints) => {
            if let Some(ep) = endpoints
                .iter()
                .find(|e| e.id == target_id && e.alive && e.rtt_ms.is_some())
                .or_else(|| endpoints.iter().find(|e| e.alive && e.rtt_ms.is_some()))
            {
                HttpResponse::json(200, &json!({ "delay": ep.rtt_ms.unwrap_or(1).max(1) }))
            } else {
                clash_error(504, "An error occurred in the delay test")
            }
        }
        Err(err) => clash_error(504, format!("probe failed: {err}")),
    }
}

async fn handle_group_delay(state: &ServerState, group_name: String) -> HttpResponse {
    let snap = match state.manager.get_host_snapshot().await {
        Ok(s) => s,
        Err(err) => return clash_error(500, format!("failed to read state: {err}")),
    };
    let probed = match state
        .manager
        .trigger_probe(Some(group_name.clone()), None)
        .await
    {
        Ok(eps) => eps,
        Err(err) => return clash_error(504, format!("group probe failed: {err}")),
    };
    let dir = EndpointDirectory::build(&snap, &probed);
    let mut delays = BTreeMap::<String, u32>::new();
    for ep in &probed {
        if ep.alive {
            if let Some(ms) = ep.rtt_ms {
                delays.insert(dir.display_for(&ep.id), ms.max(1));
            }
        }
    }
    HttpResponse::json(200, &delays)
}

async fn handle_get_proxy_providers(state: &ServerState) -> HttpResponse {
    let snap = match state.manager.get_host_snapshot().await {
        Ok(s) => s,
        Err(err) => return clash_error(500, format!("failed to read state: {err}")),
    };
    let rt = state.manager.query_runtime(false).await.ok();
    let rt_eps = rt.as_ref().map(|r| r.endpoints.as_slice()).unwrap_or(&[]);
    let dir = EndpointDirectory::build(&snap, rt_eps);
    let rt_by_id: HashMap<&str, &vela_routing::EndpointRuntimeSnapshot> =
        rt_eps.iter().map(|e| (e.id.as_str(), e)).collect();
    let ts = now_iso();

    let mut providers = serde_json::Map::new();

    if !snap.visible_native_endpoints.is_empty() {
        let native_proxies: Vec<Value> = snap
            .visible_native_endpoints
            .iter()
            .map(|ep| {
                let dname = dir.display_for(&ep.id);
                let hist = rt_by_id
                    .get(ep.id.as_str())
                    .map(|r| history_from_rtt(r.alive, r.rtt_ms, &ts))
                    .unwrap_or_default();
                build_clash_proxy_entry(
                    &dname,
                    "Vela",
                    true,
                    hist,
                    None,
                    None,
                    None,
                    Some("Vela Native".to_owned()),
                    None,
                )
            })
            .collect();
        providers.insert(
            "Vela Native".to_owned(),
            json!({
                "name": "Vela Native",
                "type": "Proxy",
                "vehicleType": "File",
                "testUrl": vela_routing::default_probe_url(),
                "updatedAt": ts,
                "proxies": native_proxies,
            }),
        );
    }

    for sub in &snap.effective_policy.subscriptions {
        let prov_name = if sub.name.trim().is_empty() {
            sub.id.clone()
        } else {
            sub.name.clone()
        };
        let sub_tag = format!("sub:{}", sub.id);
        let sub_proxies: Vec<Value> = snap
            .effective_policy
            .endpoints
            .iter()
            .filter(|ep| ep.tags.iter().any(|t| t == &sub_tag))
            .map(|ep| {
                let dname = dir.display_for(&ep.id);
                let hist = rt_by_id
                    .get(ep.id.as_str())
                    .map(|r| history_from_rtt(r.alive, r.rtt_ms, &ts))
                    .unwrap_or_default();
                build_clash_proxy_entry(
                    &dname,
                    clash_endpoint_type(Some(ep), None),
                    ep.external.as_ref().is_none_or(|e| e.udp),
                    hist,
                    None,
                    None,
                    None,
                    Some(prov_name.clone()),
                    None,
                )
            })
            .collect();
        providers.insert(
            prov_name.clone(),
            json!({
                "id": sub.id,
                "name": prov_name,
                "type": "Proxy",
                "vehicleType": "HTTP",
                "testUrl": vela_routing::default_probe_url(),
                "updatedAt": iso_from_unix_ms(sub.last_updated_unix_ms.unwrap_or(0)),
                "proxies": sub_proxies,
            }),
        );
    }

    HttpResponse::json(200, &json!({ "providers": providers }))
}

async fn handle_update_proxy_provider(state: &ServerState, name: String) -> HttpResponse {
    if name == "Vela Native" {
        let _ = state.manager.reconcile_now().await;
        return HttpResponse::empty(204);
    }
    let snap = match state.manager.get_host_snapshot().await {
        Ok(s) => s,
        Err(err) => return clash_error(500, format!("failed to read state: {err}")),
    };
    let sub_id = snap
        .effective_policy
        .subscriptions
        .iter()
        .find(|s| s.name == name || s.id == name)
        .map(|s| s.id.clone());
    let Some(sub_id) = sub_id else {
        return clash_error(404, format!("proxy provider '{name}' not found"));
    };
    match state
        .manager
        .refresh_local_sources(None, Some(sub_id))
        .await
    {
        Ok(_) => HttpResponse::empty(204),
        Err(err) => clash_error(400, err),
    }
}

async fn handle_proxy_provider_healthcheck(state: &ServerState, _name: String) -> HttpResponse {
    let snap = match state.manager.get_host_snapshot().await {
        Ok(s) => s,
        Err(err) => return clash_error(500, format!("failed to read state: {err}")),
    };
    match state.manager.trigger_probe(None, None).await {
        Ok(probed) => {
            let dir = EndpointDirectory::build(&snap, &probed);
            let mut delays = BTreeMap::<String, u32>::new();
            for ep in &probed {
                if ep.alive {
                    if let Some(ms) = ep.rtt_ms {
                        delays.insert(dir.display_for(&ep.id), ms.max(1));
                    }
                }
            }
            HttpResponse::json(200, &delays)
        }
        Err(err) => clash_error(504, format!("healthcheck failed: {err}")),
    }
}

// ============================================================================
// /rules & /providers/rules Handlers
// ============================================================================

fn extract_clash_rule_type_payload(rule: &RuleSpec) -> (&'static str, String, Option<String>) {
    let m = &rule.matcher;
    if !m.rule_set.is_empty() {
        let first = m.rule_set[0].clone();
        return ("RuleSet", m.rule_set.join(", "), Some(first));
    }
    if !m.domain.is_empty() {
        return ("Domain", m.domain.join(", "), None);
    }
    if !m.domain_suffix.is_empty() {
        return ("DomainSuffix", m.domain_suffix.join(", "), None);
    }
    if !m.domain_keyword.is_empty() {
        return ("DomainKeyword", m.domain_keyword.join(", "), None);
    }
    if !m.domain_regex.is_empty() {
        return ("DomainRegex", m.domain_regex.join(", "), None);
    }
    if !m.ip_cidr.is_empty() {
        return ("IPCIDR", m.ip_cidr.join(", "), None);
    }
    if !m.src_ip_cidr.is_empty() {
        return ("SrcIPCIDR", m.src_ip_cidr.join(", "), None);
    }
    if m.ip_is_private == Some(true) {
        return ("IPCIDR", "private".to_owned(), None);
    }
    if !m.dst_port.is_empty() {
        return ("DstPort", m.dst_port.join(", "), None);
    }
    if !m.process_name.is_empty() {
        return ("ProcessName", m.process_name.join(", "), None);
    }
    if !m.network.is_empty() {
        return ("Network", m.network.join(", "), None);
    }
    if let Some(cond) = &rule.condition {
        return match cond {
            RuleCondition::RuleSet { tags } => ("RuleSet", tags.join(", "), tags.first().cloned()),
            RuleCondition::Domain { values } => ("Domain", values.join(", "), None),
            RuleCondition::DomainSuffix { values } => ("DomainSuffix", values.join(", "), None),
            RuleCondition::DomainKeyword { values } => ("DomainKeyword", values.join(", "), None),
            RuleCondition::DomainRegex { pattern } => ("DomainRegex", pattern.clone(), None),
            RuleCondition::IpCidr { values } => ("IPCIDR", values.join(", "), None),
            RuleCondition::DstPort { ports } => ("DstPort", ports.join(", "), None),
            RuleCondition::Protocol { values } => ("Network", values.join(", "), None),
            RuleCondition::ProcessName { values } => ("ProcessName", values.join(", "), None),
            RuleCondition::AppPackage { values } => ("ProcessName", values.join(", "), None),
            RuleCondition::MatchAll => ("Match", String::new(), None),
        };
    }
    ("Rule", rule.name.clone(), None)
}

fn rule_proxy_label(rule: &RuleSpec, dir: &EndpointDirectory) -> String {
    match rule.action {
        RuleAction::Reject => "REJECT".to_owned(),
        RuleAction::RejectDrop => "REJECT-DROP".to_owned(),
        RuleAction::SubRule => format!("SUB:{}", rule.sub_rule.as_deref().unwrap_or("")),
        _ => {
            if rule.target.is_empty() {
                "DIRECT".to_owned()
            } else {
                dir.display_for(&rule.target)
            }
        }
    }
}

async fn handle_get_rules(state: &ServerState) -> HttpResponse {
    let snap = match state.manager.get_host_snapshot().await {
        Ok(s) => s,
        Err(err) => return clash_error(500, format!("failed to read state: {err}")),
    };
    let rt = state.manager.query_runtime(true).await.ok();
    let rt_eps = rt.as_ref().map(|r| r.endpoints.as_slice()).unwrap_or(&[]);
    let dir = EndpointDirectory::build(&snap, rt_eps);

    let cache_counts: HashMap<String, i64> = state
        .manager
        .ruleset_store()
        .list_status()
        .into_iter()
        .map(|s| {
            let total = (s.domain_count + s.ip_cidr_count + s.other_rule_count) as i64;
            (s.tag, total)
        })
        .collect();

    let mut hit_counts: HashMap<String, usize> = HashMap::new();
    if let Some(rt) = &rt {
        for c in &rt.connections {
            if !c.matched_rule.is_empty() {
                *hit_counts.entry(c.matched_rule.clone()).or_insert(0) += 1;
            }
        }
    }

    let policy = snap
        .local_baseline
        .as_ref()
        .map(|b| &b.policy)
        .unwrap_or(&snap.effective_policy);

    let mut out_rules: Vec<Value> = Vec::new();
    let mut index: usize = 0;

    for rule in policy.override_rules.iter().chain(policy.rules.iter()) {
        let (rtype, payload, rs_tag) = extract_clash_rule_type_payload(rule);
        let size = rs_tag
            .as_deref()
            .and_then(|tag| cache_counts.get(tag).copied())
            .unwrap_or(-1);
        let hits = hit_counts
            .get(&rule.id)
            .copied()
            .or_else(|| hit_counts.get(&rule.name).copied())
            .unwrap_or(0);
        let proxy = rule_proxy_label(rule, &dir);
        out_rules.push(json!({
            "type": rtype,
            "payload": payload,
            "proxy": proxy,
            "size": size,
            "uuid": rule.id,
            "disabled": !rule.enabled,
            "index": index,
            "extra": {
                "disabled": !rule.enabled,
                "hitCount": hits,
                "hitAt": if hits > 0 { now_iso() } else { "0001-01-01T00:00:00Z".to_owned() },
                "missCount": 0,
                "missAt": "0001-01-01T00:00:00Z",
            }
        }));
        index += 1;
    }

    // Synthetic FINAL / Match rule
    let final_target = policy
        .final_target
        .as_deref()
        .filter(|s| !s.is_empty())
        .or_else(|| (!policy.default_group.is_empty()).then_some(policy.default_group.as_str()))
        .unwrap_or("DIRECT");
    let final_hits = hit_counts.get("FINAL").copied().unwrap_or(0);
    out_rules.push(json!({
        "type": "Match",
        "payload": "",
        "proxy": dir.display_for(final_target),
        "size": -1,
        "uuid": "",
        "disabled": false,
        "index": index,
        "extra": {
            "disabled": false,
            "hitCount": final_hits,
            "hitAt": if final_hits > 0 { now_iso() } else { "0001-01-01T00:00:00Z".to_owned() },
            "missCount": 0,
            "missAt": "0001-01-01T00:00:00Z",
        }
    }));

    HttpResponse::json(200, &json!({ "rules": out_rules }))
}

async fn handle_patch_rules_disable(state: &ServerState, body: &[u8]) -> HttpResponse {
    let map: BTreeMap<String, bool> = match serde_json::from_slice(body) {
        Ok(m) => m,
        Err(err) => return clash_error(400, format!("invalid disable map: {err}")),
    };
    let snap = match state.manager.get_host_snapshot().await {
        Ok(s) => s,
        Err(err) => return clash_error(500, format!("failed to read state: {err}")),
    };
    let mut baseline = snap.local_baseline.unwrap_or_else(|| LocalProxyBaseline {
        policy: snap.effective_policy,
        selected_group_targets: BTreeMap::new(),
        mode_override: None,
        source: "gui".to_owned(),
        updated_unix_ms: unix_now_ms(),
    });
    let ov_len = baseline.policy.override_rules.len();
    for (idx_str, disabled) in map {
        let Ok(idx) = idx_str.parse::<usize>() else {
            continue;
        };
        if idx < ov_len {
            baseline.policy.override_rules[idx].enabled = !disabled;
        } else if let Some(rule) = baseline.policy.rules.get_mut(idx - ov_len) {
            rule.enabled = !disabled;
        }
    }
    baseline.source = "gui".to_owned();
    baseline.updated_unix_ms = unix_now_ms();
    match state.manager.save_local_baseline_value(baseline).await {
        Ok(_) => HttpResponse::empty(204),
        Err(err) => clash_error(500, format!("failed to save rule toggle: {err}")),
    }
}

async fn handle_toggle_rule_uuid(state: &ServerState, uuid: String) -> HttpResponse {
    let snap = match state.manager.get_host_snapshot().await {
        Ok(s) => s,
        Err(err) => return clash_error(500, format!("failed to read state: {err}")),
    };
    let mut baseline = snap.local_baseline.unwrap_or_else(|| LocalProxyBaseline {
        policy: snap.effective_policy,
        selected_group_targets: BTreeMap::new(),
        mode_override: None,
        source: "gui".to_owned(),
        updated_unix_ms: unix_now_ms(),
    });
    let mut found = false;
    for rule in baseline
        .policy
        .override_rules
        .iter_mut()
        .chain(baseline.policy.rules.iter_mut())
    {
        if rule.id == uuid {
            rule.enabled = !rule.enabled;
            found = true;
            break;
        }
    }
    if !found {
        return clash_error(404, format!("rule '{uuid}' not found"));
    }
    baseline.source = "gui".to_owned();
    baseline.updated_unix_ms = unix_now_ms();
    match state.manager.save_local_baseline_value(baseline).await {
        Ok(_) => HttpResponse::empty(204),
        Err(err) => clash_error(500, format!("failed to toggle rule: {err}")),
    }
}

fn ruleset_behavior_and_format(fmt: RuleSetFormat) -> (&'static str, &'static str) {
    match fmt {
        RuleSetFormat::SrsBinary => ("classical", "mrs"),
        RuleSetFormat::PlainDomain => ("domain", "text"),
        RuleSetFormat::PlainIpCidr => ("ipcidr", "text"),
        RuleSetFormat::PlainClassical => ("classical", "text"),
        RuleSetFormat::ClashYamlDomain => ("domain", "yaml"),
        RuleSetFormat::ClashYamlIpCidr => ("ipcidr", "yaml"),
        RuleSetFormat::ClashYamlClassical => ("classical", "yaml"),
    }
}

async fn handle_get_rule_providers(state: &ServerState) -> HttpResponse {
    let snap = match state.manager.get_host_snapshot().await {
        Ok(s) => s,
        Err(err) => return clash_error(500, format!("failed to read state: {err}")),
    };
    let cache_by_tag: HashMap<String, super::ruleset_store::LocalRuleSetCacheStatus> = state
        .manager
        .ruleset_store()
        .list_status()
        .into_iter()
        .map(|item| (item.tag.clone(), item))
        .collect();

    let mut providers = serde_json::Map::new();
    for rs in &snap.effective_policy.rule_sets {
        let (behavior, format) = ruleset_behavior_and_format(rs.format);
        let cache = cache_by_tag.get(&rs.tag);
        let count = cache
            .map(|c| c.domain_count + c.ip_cidr_count + c.other_rule_count)
            .unwrap_or(0);
        let updated_at = cache
            .map(|c| iso_from_unix_ms(c.updated_unix_ms))
            .unwrap_or_else(|| "0001-01-01T00:00:00Z".to_owned());
        providers.insert(
            rs.tag.clone(),
            json!({
                "name": rs.tag,
                "type": "Rule",
                "behavior": behavior,
                "format": format,
                "vehicleType": if rs.url.is_some() { "HTTP" } else { "Inline" },
                "ruleCount": count,
                "updatedAt": updated_at,
            }),
        );
    }
    HttpResponse::json(200, &json!({ "providers": providers }))
}

async fn handle_update_rule_provider(state: &ServerState, name: String) -> HttpResponse {
    let snap = match state.manager.get_host_snapshot().await {
        Ok(s) => s,
        Err(err) => return clash_error(500, format!("failed to read state: {err}")),
    };
    let Some(spec) = snap
        .effective_policy
        .rule_sets
        .iter()
        .find(|rs| rs.tag == name)
        .cloned()
    else {
        return clash_error(404, format!("rule provider '{name}' not found"));
    };
    match state
        .manager
        .ruleset_store()
        .refresh_single_spec(&spec)
        .await
    {
        Ok(_) => {
            let _ = state.manager.reconcile_now().await;
            HttpResponse::empty(204)
        }
        Err(err) => clash_error(400, err),
    }
}

// ============================================================================
// /connections, /dns/query & /storage/zashboard Handlers
// ============================================================================

fn split_addr_port(addr: &str) -> (String, String) {
    if let Some(rest) = addr.strip_prefix('[') {
        if let Some((ip, port)) = rest.split_once("]:") {
            return (ip.to_owned(), port.to_owned());
        }
    }
    if let Some((ip, port)) = addr.rsplit_once(':') {
        if !ip.contains(':') {
            return (ip.to_owned(), port.to_owned());
        }
    }
    (addr.to_owned(), String::new())
}

async fn build_clash_connections_payload(state: &ServerState) -> Result<Value, String> {
    let snap = state
        .manager
        .get_host_snapshot()
        .await
        .map_err(|e| format!("{e}"))?;
    let rt = state
        .manager
        .query_runtime(true)
        .await
        .map_err(|e| format!("{e}"))?;
    let dir = EndpointDirectory::build(&snap, &rt.endpoints);

    let mut total_rx: u64 = 0;
    let mut total_tx: u64 = 0;
    let mut list = Vec::with_capacity(rt.connections.len());
    for c in &rt.connections {
        total_rx = total_rx.saturating_add(c.rx_bytes);
        total_tx = total_tx.saturating_add(c.tx_bytes);
        let (src_ip, src_port) = split_addr_port(&c.src_addr);
        let chain_target = if c.outbound_id.is_empty() {
            c.outbound_kind.as_str().to_ascii_uppercase()
        } else {
            dir.display_for(&c.outbound_id)
        };
        let (rule_kind, rule_payload) = if let Some((k, p)) = c.matched_rule.split_once(':') {
            (k.trim().to_owned(), p.trim().to_owned())
        } else if c.matched_rule.is_empty() {
            ("Match".to_owned(), String::new())
        } else {
            ("Rule".to_owned(), c.matched_rule.clone())
        };
        list.push(json!({
            "id": c.id,
            "upload": c.tx_bytes,
            "download": c.rx_bytes,
            "start": iso_from_unix_ms(c.started_unix_ms),
            "chains": [chain_target],
            "rule": rule_kind,
            "rulePayload": rule_payload,
            "metadata": {
                "network": c.protocol.to_ascii_lowercase(),
                "type": "Vela",
                "sourceIP": src_ip,
                "sourcePort": src_port,
                "destinationIP": c.dst_ip,
                "destinationPort": c.dst_port.to_string(),
                "host": c.dst_host,
                "sniffHost": c.dst_host,
                "dnsMode": "normal",
                "process": "",
                "processPath": "",
                "remoteDestination": c.dst_ip,
                "inboundName": "vela",
                "inboundIP": "",
                "inboundPort": "",
                "inboundUser": "",
                "specialProxy": "",
                "specialRules": "",
                "sourceGeoIP": "",
                "destinationGeoIP": "",
                "sourceIPASN": "",
                "destinationIPASN": "",
                "dscp": 0,
                "uid": 0,
                "smartBlock": ""
            }
        }));
    }
    Ok(json!({
        "downloadTotal": total_rx,
        "uploadTotal": total_tx,
        "connections": list,
    }))
}

async fn handle_get_connections(state: &ServerState) -> HttpResponse {
    match build_clash_connections_payload(state).await {
        Ok(val) => HttpResponse::json(200, &val),
        Err(err) => clash_error(500, err),
    }
}

async fn handle_dns_query(query: Option<&str>) -> HttpResponse {
    let name = query_param(query, "name").unwrap_or_default();
    let qtype_str = query_param(query, "type").unwrap_or_else(|| "A".to_owned());
    let qtype_upper = qtype_str.to_ascii_uppercase();
    let qtype: u16 = match qtype_upper.as_str() {
        "AAAA" => 28,
        "CNAME" => 5,
        "TXT" => 16,
        _ => 1,
    };
    if name.trim().is_empty() {
        return clash_error(400, "missing 'name' query parameter");
    }

    let mut answers = Vec::new();
    if let Ok(addrs) = tokio::net::lookup_host((name.trim(), 0u16)).await {
        let mut seen = HashSet::new();
        for sock in addrs {
            let ip = sock.ip();
            let want = match (qtype, ip) {
                (1, IpAddr::V4(_)) => true,
                (28, IpAddr::V6(_)) => true,
                _ => false,
            };
            if want && seen.insert(ip) {
                answers.push(json!({
                    "name": format!("{}.", name.trim().trim_end_matches('.')),
                    "type": qtype,
                    "TTL": 60,
                    "data": ip.to_string(),
                }));
            }
        }
    }

    HttpResponse::json(
        200,
        &json!({
            "Status": 0,
            "TC": false,
            "RD": true,
            "RA": true,
            "AD": false,
            "CD": false,
            "Question": [{
                "Name": format!("{}.", name.trim().trim_end_matches('.')),
                "Qtype": qtype,
                "Qclass": 1
            }],
            "Answer": answers,
        }),
    )
}

fn storage_file_path(state: &ServerState) -> PathBuf {
    let base = state
        .manager
        .ruleset_store()
        .cache_dir()
        .parent()
        .map(std::path::Path::to_path_buf)
        .unwrap_or_else(|| state.manager.ruleset_store().cache_dir().to_path_buf());
    base.join("zashboard_storage.json")
}

fn handle_get_storage(state: &ServerState) -> HttpResponse {
    let path = storage_file_path(state);
    match std::fs::read(&path) {
        Ok(bytes) => match serde_json::from_slice::<Value>(&bytes) {
            Ok(val) => HttpResponse::json(200, &val),
            Err(_) => HttpResponse::json(200, &json!({})),
        },
        Err(_) => HttpResponse::json(200, &json!({})),
    }
}

fn handle_put_storage(state: &ServerState, body: &[u8]) -> HttpResponse {
    let parsed: Value = match serde_json::from_slice::<Value>(body) {
        Ok(v) if v.is_object() => v,
        Ok(_) => return clash_error(400, "storage payload must be a JSON object"),
        Err(err) => return clash_error(400, format!("invalid JSON: {err}")),
    };
    let path = storage_file_path(state);
    let parent = path.parent().unwrap_or_else(|| std::path::Path::new("."));
    let _ = std::fs::create_dir_all(parent);
    let tmp = parent.join(format!(
        "zashboard_storage.{}.{}.tmp",
        std::process::id(),
        uuid::Uuid::new_v4()
    ));
    let data = serde_json::to_vec_pretty(&parsed).unwrap_or_else(|_| b"{}".to_vec());
    if let Err(err) = std::fs::write(&tmp, &data).and_then(|_| std::fs::rename(&tmp, &path)) {
        let _ = std::fs::remove_file(&tmp);
        return clash_error(500, format!("failed to persist storage: {err}"));
    }
    HttpResponse::empty(204)
}

fn handle_delete_storage(state: &ServerState) -> HttpResponse {
    let path = storage_file_path(state);
    let _ = std::fs::remove_file(path);
    HttpResponse::empty(204)
}

// ============================================================================
// RFC 6455 WebSocket Server (/traffic, /memory, /connections, /logs)
// ============================================================================

pub(super) fn is_websocket_upgrade(req: &HttpRequest) -> bool {
    req.method == "GET"
        && is_clash_ws_path(&req.path)
        && req
            .headers
            .get("upgrade")
            .is_some_and(|v| v.eq_ignore_ascii_case("websocket"))
        && req.headers.contains_key("sec-websocket-key")
}

pub(super) async fn handle_websocket(
    mut stream: TcpStream,
    state: &ServerState,
    req: HttpRequest,
    cancel: CancellationToken,
) -> anyhow::Result<()> {
    if !is_authenticated_with_query(state, &req.headers, req.query.as_deref()) {
        let resp = clash_error(401, "Unauthorized");
        super::write_http_response(&mut stream, &resp, false, false, None).await?;
        return Ok(());
    }
    if state.secret.is_none()
        && let Some(origin) = req.headers.get("origin").map(String::as_str)
        && !super::is_allowed_browser_origin(origin)
    {
        let resp = clash_error(403, "Forbidden origin");
        super::write_http_response(&mut stream, &resp, false, false, None).await?;
        return Ok(());
    }
    let Some(ws_key) = req.headers.get("sec-websocket-key").map(String::as_str) else {
        let resp = clash_error(400, "missing Sec-WebSocket-Key");
        super::write_http_response(&mut stream, &resp, false, false, None).await?;
        return Ok(());
    };

    let accept = compute_ws_accept(ws_key.trim());
    let handshake = format!(
        "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n\r\n"
    );
    stream.write_all(handshake.as_bytes()).await?;
    stream.flush().await?;

    match req.path.as_str() {
        "/traffic" => run_ws_traffic(stream, state, cancel).await,
        "/memory" => run_ws_memory(stream, cancel).await,
        "/connections" => run_ws_connections(stream, state, cancel).await,
        "/logs" => run_ws_logs(stream, state, cancel).await,
        _ => Ok(()),
    }
}

async fn run_ws_traffic(
    mut stream: TcpStream,
    state: &ServerState,
    cancel: CancellationToken,
) -> anyhow::Result<()> {
    let mut tick = tokio::time::interval(Duration::from_secs(1));
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut prev_tx: Option<u64> = None;
    let mut prev_rx: Option<u64> = None;
    let mut in_buf = [0u8; 512];

    loop {
        tokio::select! {
            _ = cancel.cancelled() => return Ok(()),
            res = stream.read(&mut in_buf) => {
                if handle_ws_client_bytes(&mut stream, res, &in_buf).await? {
                    return Ok(());
                }
            }
            _ = tick.tick() => {
                let (total_tx, total_rx) = match state.manager.query_runtime(true).await {
                    Ok(rt) => {
                        let ep_tx: u64 = rt.endpoints.iter().map(|e| e.tx_bytes).sum();
                        let ep_rx: u64 = rt.endpoints.iter().map(|e| e.rx_bytes).sum();
                        let conn_tx: u64 = rt.connections.iter().map(|c| c.tx_bytes).sum();
                        let conn_rx: u64 = rt.connections.iter().map(|c| c.rx_bytes).sum();
                        (ep_tx.max(conn_tx), ep_rx.max(conn_rx))
                    }
                    Err(_) => (prev_tx.unwrap_or(0), prev_rx.unwrap_or(0)),
                };
                let up = prev_tx.map(|p| total_tx.saturating_sub(p)).unwrap_or(0);
                let down = prev_rx.map(|p| total_rx.saturating_sub(p)).unwrap_or(0);
                prev_tx = Some(total_tx);
                prev_rx = Some(total_rx);
                let msg = json!({
                    "up": up,
                    "down": down,
                    "upTotal": total_tx,
                    "downTotal": total_rx
                })
                .to_string();
                ws_send_text(&mut stream, &msg).await?;
            }
        }
    }
}

fn current_process_rss_bytes() -> u64 {
    #[cfg(target_os = "linux")]
    {
        if let Ok(statm) = std::fs::read_to_string("/proc/self/statm") {
            if let Some(rss_pages) = statm
                .split_whitespace()
                .nth(1)
                .and_then(|v| v.parse::<u64>().ok())
            {
                return rss_pages.saturating_mul(4096);
            }
        }
    }
    16 * 1024 * 1024
}

async fn run_ws_memory(mut stream: TcpStream, cancel: CancellationToken) -> anyhow::Result<()> {
    let mut tick = tokio::time::interval(Duration::from_secs(1));
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut in_buf = [0u8; 512];

    loop {
        tokio::select! {
            _ = cancel.cancelled() => return Ok(()),
            res = stream.read(&mut in_buf) => {
                if handle_ws_client_bytes(&mut stream, res, &in_buf).await? {
                    return Ok(());
                }
            }
            _ = tick.tick() => {
                let msg = json!({
                    "inuse": current_process_rss_bytes(),
                    "oslimit": 0
                })
                .to_string();
                ws_send_text(&mut stream, &msg).await?;
            }
        }
    }
}

async fn run_ws_connections(
    mut stream: TcpStream,
    state: &ServerState,
    cancel: CancellationToken,
) -> anyhow::Result<()> {
    let mut tick = tokio::time::interval(Duration::from_secs(1));
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut in_buf = [0u8; 512];

    loop {
        tokio::select! {
            _ = cancel.cancelled() => return Ok(()),
            res = stream.read(&mut in_buf) => {
                if handle_ws_client_bytes(&mut stream, res, &in_buf).await? {
                    return Ok(());
                }
            }
            _ = tick.tick() => {
                if let Ok(payload) = build_clash_connections_payload(state).await {
                    ws_send_text(&mut stream, &payload.to_string()).await?;
                }
            }
        }
    }
}

async fn run_ws_logs(
    mut stream: TcpStream,
    state: &ServerState,
    cancel: CancellationToken,
) -> anyhow::Result<()> {
    let initial = json!({
        "type": "info",
        "payload": format!(
            "Vela {} local proxy controller ready",
            crate::common::constants::EASYTIER_VERSION
        )
    })
    .to_string();
    ws_send_text(&mut stream, &initial).await?;

    let mut rx = state.manager.subscribe_state_changes();
    let mut in_buf = [0u8; 512];

    loop {
        tokio::select! {
            _ = cancel.cancelled() => return Ok(()),
            res = stream.read(&mut in_buf) => {
                if handle_ws_client_bytes(&mut stream, res, &in_buf).await? {
                    return Ok(());
                }
            }
            changed = rx.changed() => {
                if changed.is_err() {
                    return Ok(());
                }
                let seq = *rx.borrow();
                if let Ok(snap) = state.manager.get_host_snapshot().await {
                    let msg = json!({
                        "type": "info",
                        "payload": format!(
                            "policy state #{seq}: enabled={} mode={} state={}",
                            snap.effective_policy.enabled,
                            snap.effective_policy.mode.as_str(),
                            snap.apply_state.as_str()
                        )
                    })
                    .to_string();
                    ws_send_text(&mut stream, &msg).await?;
                }
            }
        }
    }
}

async fn handle_ws_client_bytes(
    stream: &mut TcpStream,
    read_res: std::io::Result<usize>,
    buf: &[u8],
) -> anyhow::Result<bool> {
    let n = match read_res {
        Ok(0) => return Ok(true),
        Ok(n) => n,
        Err(_) => return Ok(true),
    };
    if n >= 2 {
        let opcode = buf[0] & 0x0f;
        if opcode == 0x8 {
            // Close frame
            let _ = stream.write_all(&[0x88, 0x00]).await;
            let _ = stream.flush().await;
            return Ok(true);
        }
        if opcode == 0x9 {
            // Ping -> Pong (empty payload)
            let _ = stream.write_all(&[0x8a, 0x00]).await;
            let _ = stream.flush().await;
        }
    }
    Ok(false)
}

async fn ws_send_text(stream: &mut TcpStream, text: &str) -> std::io::Result<()> {
    let payload = text.as_bytes();
    let len = payload.len();
    let mut header = Vec::with_capacity(10);
    header.push(0x81u8); // FIN + Text frame
    if len <= 125 {
        header.push(len as u8);
    } else if len <= u16::MAX as usize {
        header.push(126u8);
        header.extend_from_slice(&(len as u16).to_be_bytes());
    } else {
        header.push(127u8);
        header.extend_from_slice(&(len as u64).to_be_bytes());
    }
    stream.write_all(&header).await?;
    stream.write_all(payload).await?;
    stream.flush().await
}

fn compute_ws_accept(client_key: &str) -> String {
    let mut input = Vec::with_capacity(client_key.len() + WS_GUID.len());
    input.extend_from_slice(client_key.as_bytes());
    input.extend_from_slice(WS_GUID.as_bytes());
    let digest = sha1_digest(&input);
    base64::engine::general_purpose::STANDARD.encode(digest)
}

/// Minimal pure-Rust RFC 3174 SHA-1 used exclusively for RFC 6455 WebSocket `Sec-WebSocket-Accept`.
fn sha1_digest(data: &[u8]) -> [u8; 20] {
    let mut h0: u32 = 0x6745_2301;
    let mut h1: u32 = 0xefcd_ab89;
    let mut h2: u32 = 0x98ba_dcfe;
    let mut h3: u32 = 0x1032_5476;
    let mut h4: u32 = 0xc3d2_e1f0;

    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut msg = data.to_vec();
    msg.push(0x80);
    while (msg.len() % 64) != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());

    for chunk in msg.chunks_exact(64) {
        let mut w = [0u32; 80];
        for (i, word) in chunk.chunks_exact(4).enumerate() {
            w[i] = u32::from_be_bytes([word[0], word[1], word[2], word[3]]);
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }

        let (mut a, mut b, mut c, mut d, mut e) = (h0, h1, h2, h3, h4);
        for (i, &wi) in w.iter().enumerate() {
            let (f, k) = match i {
                0..=19 => ((b & c) | ((!b) & d), 0x5a82_7999u32),
                20..=39 => (b ^ c ^ d, 0x6ed9_eba1u32),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8f1b_bcdc_u32),
                _ => (b ^ c ^ d, 0xca62_c1d6u32),
            };
            let temp = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(wi);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = temp;
        }
        h0 = h0.wrapping_add(a);
        h1 = h1.wrapping_add(b);
        h2 = h2.wrapping_add(c);
        h3 = h3.wrapping_add(d);
        h4 = h4.wrapping_add(e);
    }

    let mut out = [0u8; 20];
    out[0..4].copy_from_slice(&h0.to_be_bytes());
    out[4..8].copy_from_slice(&h1.to_be_bytes());
    out[8..12].copy_from_slice(&h2.to_be_bytes());
    out[12..16].copy_from_slice(&h3.to_be_bytes());
    out[16..20].copy_from_slice(&h4.to_be_bytes());
    out
}
