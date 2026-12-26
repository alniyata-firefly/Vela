//! Per-instance unified proxy routing, sing-box-style DnsRouter, FakeIP L3 NAT,
//! and optional `vela-proxy-compat` (`proxy-compat` feature) runtime bridge.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use parking_lot::Mutex;
#[cfg(feature = "proxy-compat")]
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;
use vela_core::{
    host::packet::HostPacket,
    instance::{CorePacketPlane, PacketRouteAction, PacketRouteHook, PacketRouteHookRegistration},
    packet::ZCPacket,
};
use vela_routing::{
    BuiltinBypassContext, ConnectionMeta, DnsRouter, DnsServerSpec, DnsUpstreamResolver,
    FakeIpL3Nat, FlowKey, L3RewriteAction, OutboundKind, PolicyDecision, PolicyRouter,
    ProxyPolicyBundle, RoutingMode, RuleSetData, RuleSetFormat, SniffedProtocol, sniff_ip_packet,
    verify_sha256,
};

use crate::common::{config::ConfigLoader as _, global_ctx::ArcGlobalCtx};

#[cfg(feature = "proxy-compat")]
use vela_proxy_compat::stack::{CompatNetStack, CompatOutboundTarget, CompatStackConfig};

use super::tc_nat::TcNatRuntime;

pub(super) struct ProxyPlaneRuntime {
    global_ctx: ArcGlobalCtx,
    #[allow(dead_code)]
    cancel: CancellationToken,
    tc_nat: Arc<TcNatRuntime>,
    state: Mutex<Option<ActiveProxyPlane>>,
}

struct ActiveProxyPlane {
    inst_id: uuid::Uuid,
    controller: Arc<ProxyPlaneController>,
    _hook_guard: PacketRouteHookRegistration,
}

pub(crate) struct ProxyPlaneController {
    global_ctx: ArcGlobalCtx,
    packet_plane: Arc<CorePacketPlane>,
    tc_nat: Arc<TcNatRuntime>,
    router: Arc<PolicyRouter>,
    dns: Arc<DnsRouter>,
    l3_nat: Arc<FakeIpL3Nat>,
    rule_sets: Mutex<HashMap<String, RuleSetData>>,
    #[cfg(feature = "proxy-compat")]
    compat_stack: CompatNetStack,
}

impl ProxyPlaneRuntime {
    pub(super) fn new(
        global_ctx: ArcGlobalCtx,
        cancel: CancellationToken,
        tc_nat: Arc<TcNatRuntime>,
    ) -> Self {
        Self {
            global_ctx,
            cancel,
            tc_nat,
            state: Mutex::new(None),
        }
    }

    pub(super) async fn start(&self, packet_plane: Arc<CorePacketPlane>) {
        let inst_id = self.global_ctx.get_id();
        let router = Arc::new(PolicyRouter::new());
        let dns = Arc::new(DnsRouter::new());
        dns.set_upstream_resolver(Some(Arc::new(DirectUdpDnsResolver)));
        let l3_nat = Arc::new(FakeIpL3Nat::new());

        // Populate built-in mesh & underlay anti-loop context from instance config.
        let mut mesh_cidrs = Vec::new();
        if let Some(v4) = self.global_ctx.config.get_ipv4() {
            if let Ok(c) = cidr::Ipv4Cidr::new(v4.network().first_address(), v4.network_length()) {
                mesh_cidrs.push(cidr::IpCidr::V4(c));
            }
        }
        for pc in self.global_ctx.config.get_proxy_cidrs() {
            mesh_cidrs.push(cidr::IpCidr::V4(pc.cidr));
        }
        let mut magic_dns_zones = vec!["et.net".to_owned(), "vela".to_owned()];
        #[allow(deprecated)]
        let custom_zone = self.global_ctx.get_flags().tld_dns_zone;
        if !custom_zone.is_empty() {
            magic_dns_zones.push(custom_zone);
        }
        router.update_bypass_context(BuiltinBypassContext {
            mesh_cidrs,
            underlay_ips: Vec::new(),
            underlay_domains: Vec::new(),
            magic_dns_zones,
        });

        #[cfg(feature = "proxy-compat")]
        let compat_stack = {
            let (tx_ret, mut rx_ret) = mpsc::channel::<Vec<u8>>(2048);
            let pp = packet_plane.clone();
            let cancel = self.cancel.clone();
            tokio::spawn(async move {
                loop {
                    tokio::select! {
                        _ = cancel.cancelled() => break,
                        maybe = rx_ret.recv() => {
                            let Some(raw) = maybe else { break; };
                            pp.inject_inbound_to_nic(HostPacket::copy_from_payload(&raw));
                        }
                    }
                }
            });
            CompatNetStack::spawn(CompatStackConfig::default(), dns.clone(), tx_ret)
        };

        let controller = Arc::new(ProxyPlaneController {
            global_ctx: self.global_ctx.clone(),
            packet_plane: packet_plane.clone(),
            tc_nat: self.tc_nat.clone(),
            router,
            dns,
            l3_nat,
            rule_sets: Mutex::new(HashMap::new()),
            #[cfg(feature = "proxy-compat")]
            compat_stack,
        });

        let hook_guard = packet_plane
            .install_packet_route_hook(controller.clone())
            .await;

        #[cfg(feature = "web-client")]
        vela_core::management::register_proxy_policy_handler(inst_id, controller.clone());

        *self.state.lock() = Some(ActiveProxyPlane {
            inst_id,
            controller,
            _hook_guard: hook_guard,
        });
    }

    pub(super) async fn shutdown(&self) {
        let active = self.state.lock().take();
        if let Some(active) = active {
            #[cfg(feature = "web-client")]
            vela_core::management::unregister_proxy_policy_handler(active.inst_id);
            active.controller.packet_plane.clear_packet_route_hook();
            drop(active);
        }
    }

    #[allow(dead_code)]
    pub(super) fn disallowed_applications(&self) -> Vec<String> {
        self.state
            .lock()
            .as_ref()
            .map(|a| a.controller.router.bundle_snapshot().disallowed_applications)
            .unwrap_or_default()
    }

    #[allow(dead_code)]
    pub(super) fn direct_bypass_cidrs(&self) -> Vec<String> {
        self.state
            .lock()
            .as_ref()
            .map(|a| a.controller.router.bundle_snapshot().direct_bypass_cidrs)
            .unwrap_or_default()
    }
}

#[async_trait]
impl PacketRouteHook for ProxyPlaneController {
    async fn intercept_outbound(
        &self,
        mut packet: HostPacket,
        source: IpAddr,
        destination: IpAddr,
    ) -> (Option<HostPacket>, PacketRouteAction) {
        if !self.router.is_enabled() {
            return (Some(packet), PacketRouteAction::DefaultMesh);
        }

        // Skip virtio-net GSO header offset when inspecting IP bytes.
        let vnet_offset = if packet.is_vnet_gso() { 10usize } else { 0usize };
        let payload = packet.payload();
        if payload.len() <= vnet_offset {
            return (Some(packet), PacketRouteAction::DefaultMesh);
        }
        let ip_bytes = &payload[vnet_offset..];
        let (proto, src_port, dst_port) = extract_proto_and_ports(ip_bytes);

        // 1. Optional first-packet sniffing (DNS hijack / TLS SNI / HTTP Host / QUIC Initial).
        let mut domain = self.dns.lookup_domain_by_ip(destination);
        if self.router.bundle_snapshot().sniffer_enabled && !packet.is_vnet_gso() {
            if let Some(sniffed) = sniff_ip_packet(ip_bytes) {
                if sniffed.protocol == SniffedProtocol::Dns
                    && self.router.bundle_snapshot().dns.hijack_port_53
                    && proto == 17
                {
                    if let Some(dns_query) = extract_udp_payload(ip_bytes) {
                        let dns = self.dns.clone();
                        let pp = self.packet_plane.clone();
                        let q = dns_query.to_vec();
                        tokio::spawn(async move {
                            if let Ok(resp) = dns.handle_wire_query(&q).await {
                                if let Some(reply_pkt) =
                                    build_udp_reply_ip_packet(destination, source, dst_port, src_port, &resp)
                                {
                                    pp.inject_inbound_to_nic(HostPacket::copy_from_payload(&reply_pkt));
                                }
                            }
                        });
                        return (None, PacketRouteAction::Consumed);
                    }
                }
                if domain.is_none() {
                    domain = sniffed.domain;
                }
            }
        }

        let meta = ConnectionMeta {
            proto,
            src_ip: Some(source),
            dst_ip: Some(destination),
            src_port,
            dst_port,
            domain: domain.clone(),
            process_name: None,
            app_package: None,
        };
        let flow = FlowKey {
            proto,
            src_ip: source,
            dst_ip: destination,
            src_port,
            dst_port,
        };

        match self.router.route(&meta, Some(flow)) {
            PolicyDecision::Mesh { .. } => (Some(packet), PacketRouteAction::DefaultMesh),
            PolicyDecision::Reject { .. } => (None, PacketRouteAction::Consumed),
            PolicyDecision::Direct { .. } => {
                #[cfg(feature = "proxy-compat")]
                if !packet.is_vnet_gso() && proto == 6 {
                    if self
                        .compat_stack
                        .try_feed_packet(ip_bytes.to_vec(), CompatOutboundTarget::Direct)
                    {
                        return (None, PacketRouteAction::Consumed);
                    }
                }
                (Some(packet), PacketRouteAction::DefaultMesh)
            }
            PolicyDecision::Endpoint { endpoint, .. } => match endpoint.kind {
                OutboundKind::VelaNative => {
                    // Pure-L3 native proxy_exit fast path: if packet targets FakeIP, rewrite L3 dst in-place.
                    if self
                        .dns
                        .fakeip_pool()
                        .is_some_and(|pool| pool.contains(destination))
                    {
                        let slice = &mut packet.mut_payload()[vnet_offset..];
                        match self.l3_nat.rewrite_outbound(slice, &endpoint.id) {
                            L3RewriteAction::Rewritten { .. } | L3RewriteAction::NotFakeIp => {}
                            L3RewriteAction::NeedsResolve => {
                                // Trigger async resolution so subsequent packets immediately hit cache.
                                if let Some(host) = domain {
                                    let nat = self.l3_nat.clone();
                                    let ep_id = endpoint.id.clone();
                                    tokio::spawn(async move {
                                        if let Ok(mut addrs) =
                                            tokio::net::lookup_host((host.as_str(), 443)).await
                                        {
                                            if let Some(first) = addrs.find(|a| {
                                                a.ip().is_ipv4() == destination.is_ipv4()
                                            }) {
                                                nat.insert_resolved(
                                                    destination,
                                                    &ep_id,
                                                    first.ip(),
                                                    Duration::from_secs(120),
                                                );
                                            }
                                        }
                                    });
                                }
                                return (None, PacketRouteAction::Consumed);
                            }
                        }
                    }

                    if let Some(peer_ip) = endpoint.native_peer_ip {
                        if let Some(peer_id) = self.packet_plane.resolve_peer_id_by_ip(peer_ip).await
                        {
                            self.router
                                .record_traffic(&endpoint.id, packet.payload().len() as u64, 0);
                            return (
                                Some(packet),
                                PacketRouteAction::RouteToPeer {
                                    peer_id,
                                    is_exit_node: true,
                                },
                            );
                        }
                    }
                    (Some(packet), PacketRouteAction::DefaultMesh)
                }
                OutboundKind::External => {
                    #[cfg(feature = "proxy-compat")]
                    if let Some(ext) = endpoint.external {
                        if !packet.is_vnet_gso() {
                            self.router
                                .record_traffic(&endpoint.id, ip_bytes.len() as u64, 0);
                            let _ = self.compat_stack.try_feed_packet(
                                ip_bytes.to_vec(),
                                CompatOutboundTarget::External(ext),
                            );
                            return (None, PacketRouteAction::Consumed);
                        }
                    }
                    (None, PacketRouteAction::Consumed)
                }
                OutboundKind::Mesh => (Some(packet), PacketRouteAction::DefaultMesh),
                OutboundKind::Direct => (Some(packet), PacketRouteAction::DefaultMesh),
                OutboundKind::Reject => (None, PacketRouteAction::Consumed),
            },
        }
    }

    fn rewrite_inbound(&self, packet: &mut ZCPacket) {
        if !self.router.is_enabled() {
            return;
        }
        let vnet_offset = if packet.is_vnet_gso() { 10usize } else { 0usize };
        let payload = packet.mut_payload();
        if payload.len() > vnet_offset {
            let _ = self.l3_nat.rewrite_inbound(&mut payload[vnet_offset..]);
        }
    }
}

#[cfg(feature = "web-client")]
#[async_trait]
impl vela_core::management::ProxyPolicyHandler for ProxyPlaneController {
    async fn sync_proxy_policy(
        &self,
        request: vela_proto::api::manage::SyncProxyPolicyRequest,
    ) -> anyhow::Result<vela_proto::api::manage::SyncProxyPolicyResponse> {
        let current_rev = self.router.active_revision();
        if request.check_only {
            let matches = !request.policy_revision_sha256.is_empty()
                && request.policy_revision_sha256 == current_rev;
            return Ok(vela_proto::api::manage::SyncProxyPolicyResponse {
                accepted: matches,
                need_full_payload: !matches,
                active_revision_sha256: current_rev,
                error_msg: None,
            });
        }

        let bundle: ProxyPolicyBundle = serde_json::from_slice(&request.policy_bundle_json)?;
        {
            let mut sets = self.rule_sets.lock();
            for blob in &request.rule_sets {
                if !blob.sha256.is_empty() && !verify_sha256(&blob.payload, &blob.sha256) {
                    return Ok(vela_proto::api::manage::SyncProxyPolicyResponse {
                        accepted: false,
                        need_full_payload: false,
                        active_revision_sha256: current_rev,
                        error_msg: Some(format!("ruleset '{}' sha256 mismatch", blob.tag)),
                    });
                }
                let fmt = match blob.format.as_str() {
                    "plain_domain" => RuleSetFormat::PlainDomain,
                    "plain_ip_cidr" => RuleSetFormat::PlainIpCidr,
                    _ => RuleSetFormat::SrsBinary,
                };
                if let Ok(parsed) = RuleSetData::parse_by_format(fmt, &blob.payload) {
                    sets.insert(blob.tag.clone(), parsed);
                }
            }
        }
        let rule_sets_snapshot = self.rule_sets.lock().clone();
        let mut bootstrap_domains = Vec::new();
        let mut underlay_ips = Vec::new();
        for peer in self.global_ctx.config.get_peers() {
            if let Some(host) = peer.uri.host_str() {
                if let Ok(ip) = host.parse::<IpAddr>() {
                    underlay_ips.push(ip);
                } else {
                    bootstrap_domains.push(host.to_owned());
                }
            }
        }
        for ep in &bundle.endpoints {
            if let Some(ext) = &ep.external {
                if let Ok(ip) = ext.server.parse::<IpAddr>() {
                    underlay_ips.push(ip);
                } else if !ext.server.is_empty() {
                    bootstrap_domains.push(ext.server.clone());
                }
            }
        }
        let mut mesh_cidrs = Vec::new();
        if let Some(v4) = self.global_ctx.config.get_ipv4() {
            if let Ok(c) = cidr::Ipv4Cidr::new(v4.network().first_address(), v4.network_length()) {
                mesh_cidrs.push(cidr::IpCidr::V4(c));
            }
        }
        for pc in self.global_ctx.config.get_proxy_cidrs() {
            mesh_cidrs.push(cidr::IpCidr::V4(pc.cidr));
        }
        let mut magic_dns_zones = vec!["et.net".to_owned(), "vela".to_owned()];
        #[allow(deprecated)]
        let custom_zone = self.global_ctx.get_flags().tld_dns_zone;
        if !custom_zone.is_empty() {
            magic_dns_zones.push(custom_zone);
        }
        self.router.update_bypass_context(BuiltinBypassContext {
            mesh_cidrs,
            underlay_ips,
            underlay_domains: bootstrap_domains.clone(),
            magic_dns_zones,
        });
        let bypass_cidrs = bundle.direct_bypass_cidrs.clone();
        self.dns
            .apply_config(bundle.dns.clone(), &rule_sets_snapshot, &bootstrap_domains);
        let new_rev = self.router.apply_bundle(bundle, &rule_sets_snapshot);
        if !bypass_cidrs.is_empty() {
            self.tc_nat.update_direct_bypass_cidrs(bypass_cidrs).await;
        }

        Ok(vela_proto::api::manage::SyncProxyPolicyResponse {
            accepted: true,
            need_full_payload: false,
            active_revision_sha256: new_rev,
            error_msg: None,
        })
    }

    async fn query_proxy_runtime(
        &self,
        request: vela_proto::api::manage::QueryProxyRuntimeRequest,
    ) -> anyhow::Result<vela_proto::api::manage::QueryProxyRuntimeResponse> {
        let snap = self.router.runtime_snapshot(request.include_connections);
        Ok(vela_proto::api::manage::QueryProxyRuntimeResponse {
            enabled: snap.enabled,
            mode: snap.mode.as_str().to_owned(),
            active_revision_sha256: snap.revision_sha256,
            proxy_compat_supported: cfg!(feature = "proxy-compat"),
            groups: snap
                .groups
                .into_iter()
                .map(|g| vela_proto::api::manage::ProxyGroupRuntime {
                    name: g.name,
                    kind: g.kind.as_str().to_owned(),
                    active_target: g.active_target,
                    manual_selection: g.manual_selection,
                    candidates: g.candidates,
                })
                .collect(),
            endpoints: snap
                .endpoints
                .into_iter()
                .map(|e| vela_proto::api::manage::ProxyEndpointRuntime {
                    id: e.id,
                    name: e.name,
                    kind: e.kind.as_str().to_owned(),
                    region: e.region,
                    tags: e.tags,
                    alive: e.alive,
                    rtt_ms: e.rtt_ms,
                    tx_bytes: e.tx_bytes,
                    rx_bytes: e.rx_bytes,
                })
                .collect(),
            connections: snap
                .connections
                .into_iter()
                .map(|c| vela_proto::api::manage::ProxyConnectionSummary {
                    id: c.id,
                    protocol: c.protocol,
                    src_addr: c.src_addr,
                    dst_host: c.dst_host,
                    dst_ip: c.dst_ip,
                    dst_port: u32::from(c.dst_port),
                    matched_rule: c.matched_rule,
                    outbound_id: c.outbound_id,
                    outbound_kind: c.outbound_kind.as_str().to_owned(),
                    tx_bytes: c.tx_bytes,
                    rx_bytes: c.rx_bytes,
                    started_unix_ms: c.started_unix_ms,
                })
                .collect(),
        })
    }

    async fn select_proxy_group_target(
        &self,
        request: vela_proto::api::manage::SelectProxyGroupTargetRequest,
    ) -> anyhow::Result<vela_proto::api::manage::SelectProxyGroupTargetResponse> {
        if let Some(mode_str) = &request.mode_override {
            let mode = RoutingMode::parse(mode_str);
            self.router.set_mode_override(mode);
        }
        if request.group_name.is_empty() {
            return Ok(vela_proto::api::manage::SelectProxyGroupTargetResponse {
                ok: true,
                active_target: String::new(),
                error_msg: None,
            });
        }
        match self
            .router
            .select_group_target(&request.group_name, &request.target_id)
        {
            Ok(active) => Ok(vela_proto::api::manage::SelectProxyGroupTargetResponse {
                ok: true,
                active_target: active,
                error_msg: None,
            }),
            Err(err) => Ok(vela_proto::api::manage::SelectProxyGroupTargetResponse {
                ok: false,
                active_target: String::new(),
                error_msg: Some(err),
            }),
        }
    }

    async fn trigger_proxy_probe(
        &self,
        request: vela_proto::api::manage::TriggerProxyProbeRequest,
    ) -> anyhow::Result<vela_proto::api::manage::TriggerProxyProbeResponse> {
        #[cfg(feature = "proxy-compat")]
        let endpoints = {
            let scheduler = vela_routing::ProbeScheduler::new(
                self.router.clone(),
                Arc::new(vela_proxy_compat::CompatEndpointProber),
            );
            scheduler
                .probe_now(request.group_name.as_deref(), request.endpoint_id.as_deref())
                .await
        };
        #[cfg(not(feature = "proxy-compat"))]
        let endpoints = {
            let _ = &request;
            self.router.runtime_snapshot(false).endpoints
        };

        Ok(vela_proto::api::manage::TriggerProxyProbeResponse {
            endpoints: endpoints
                .into_iter()
                .map(|e| vela_proto::api::manage::ProxyEndpointRuntime {
                    id: e.id,
                    name: e.name,
                    kind: e.kind.as_str().to_owned(),
                    region: e.region,
                    tags: e.tags,
                    alive: e.alive,
                    rtt_ms: e.rtt_ms,
                    tx_bytes: e.tx_bytes,
                    rx_bytes: e.rx_bytes,
                })
                .collect(),
        })
    }
}

struct DirectUdpDnsResolver;

#[async_trait]
impl DnsUpstreamResolver for DirectUdpDnsResolver {
    async fn exchange(
        &self,
        server: &DnsServerSpec,
        wire_query: &[u8],
        _domain_resolver: Option<&DnsServerSpec>,
    ) -> anyhow::Result<Vec<u8>> {
        let target: std::net::SocketAddr = match server {
            DnsServerSpec::Udp {
                server,
                server_port,
                ..
            } => {
                if let Ok(ip) = server.parse::<IpAddr>() {
                    std::net::SocketAddr::new(ip, *server_port)
                } else {
                    tokio::net::lookup_host((server.as_str(), *server_port))
                        .await?
                        .next()
                        .ok_or_else(|| anyhow::anyhow!("unable to resolve DNS server {server}"))?
                }
            }
            _ => std::net::SocketAddr::from(([223, 5, 5, 5], 53)),
        };
        let bind_addr = if target.is_ipv6() {
            "[::]:0"
        } else {
            "0.0.0.0:0"
        };
        let sock = tokio::net::UdpSocket::bind(bind_addr).await?;
        sock.send_to(wire_query, target).await?;
        let mut buf = vec![0u8; 4096];
        let (n, _) = tokio::time::timeout(Duration::from_secs(3), sock.recv_from(&mut buf)).await??;
        buf.truncate(n);
        Ok(buf)
    }
}

fn extract_proto_and_ports(pkt: &[u8]) -> (u8, u16, u16) {
    if pkt.is_empty() {
        return (0, 0, 0);
    }
    let (proto, l4) = match pkt[0] >> 4 {
        4 if pkt.len() >= 20 => {
            let ihl = ((pkt[0] & 0x0f) as usize) * 4;
            if ihl < 20 || pkt.len() < ihl {
                return (0, 0, 0);
            }
            (pkt[9], &pkt[ihl..])
        }
        6 if pkt.len() >= 40 => (pkt[6], &pkt[40..]),
        _ => return (0, 0, 0),
    };
    if matches!(proto, 6 | 17) && l4.len() >= 4 {
        (
            proto,
            u16::from_be_bytes([l4[0], l4[1]]),
            u16::from_be_bytes([l4[2], l4[3]]),
        )
    } else {
        (proto, 0, 0)
    }
}

fn extract_udp_payload(pkt: &[u8]) -> Option<&[u8]> {
    let l4 = match pkt.first()? >> 4 {
        4 if pkt.len() >= 20 => {
            let ihl = ((pkt[0] & 0x0f) as usize) * 4;
            pkt.get(ihl..)?
        }
        6 if pkt.len() >= 40 => pkt.get(40..)?,
        _ => return None,
    };
    l4.get(8..)
}

fn build_udp_reply_ip_packet(
    src_ip: IpAddr,
    dst_ip: IpAddr,
    src_port: u16,
    dst_port: u16,
    payload: &[u8],
) -> Option<Vec<u8>> {
    match (src_ip, dst_ip) {
        (IpAddr::V4(s), IpAddr::V4(d)) => {
            let udp_len = (8 + payload.len()) as u16;
            let total_len = 20 + udp_len;
            let mut pkt = vec![0u8; total_len as usize];
            pkt[0] = 0x45;
            pkt[2..4].copy_from_slice(&total_len.to_be_bytes());
            pkt[8] = 64;
            pkt[9] = 17;
            pkt[12..16].copy_from_slice(&s.octets());
            pkt[16..20].copy_from_slice(&d.octets());
            let ip_csum = internet_checksum(&pkt[0..20]);
            pkt[10..12].copy_from_slice(&ip_csum.to_be_bytes());
            pkt[20..22].copy_from_slice(&src_port.to_be_bytes());
            pkt[22..24].copy_from_slice(&dst_port.to_be_bytes());
            pkt[24..26].copy_from_slice(&udp_len.to_be_bytes());
            pkt[28..].copy_from_slice(payload);
            Some(pkt)
        }
        (IpAddr::V6(s), IpAddr::V6(d)) => {
            let udp_len = (8 + payload.len()) as u16;
            let mut pkt = vec![0u8; 40 + udp_len as usize];
            pkt[0] = 0x60;
            pkt[4..6].copy_from_slice(&udp_len.to_be_bytes());
            pkt[6] = 17;
            pkt[7] = 64;
            pkt[8..24].copy_from_slice(&s.octets());
            pkt[24..40].copy_from_slice(&d.octets());
            pkt[40..42].copy_from_slice(&src_port.to_be_bytes());
            pkt[42..44].copy_from_slice(&dst_port.to_be_bytes());
            pkt[44..46].copy_from_slice(&udp_len.to_be_bytes());
            pkt[48..].copy_from_slice(payload);
            // Compute required IPv6 UDP checksum
            let mut pseudo = Vec::with_capacity(40 + udp_len as usize);
            pseudo.extend_from_slice(&s.octets());
            pseudo.extend_from_slice(&d.octets());
            pseudo.extend_from_slice(&(udp_len as u32).to_be_bytes());
            pseudo.extend_from_slice(&[0, 0, 0, 17]);
            pseudo.extend_from_slice(&pkt[40..]);
            let mut csum = internet_checksum(&pseudo);
            if csum == 0 {
                csum = 0xffff;
            }
            pkt[46..48].copy_from_slice(&csum.to_be_bytes());
            Some(pkt)
        }
        _ => None,
    }
}

fn internet_checksum(data: &[u8]) -> u16 {
    let mut sum = 0u32;
    for chunk in data.chunks(2) {
        let word = if chunk.len() == 2 {
            u16::from_be_bytes([chunk[0], chunk[1]]) as u32
        } else {
            (chunk[0] as u32) << 8
        };
        sum += word;
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}
