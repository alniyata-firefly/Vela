//! Per-instance unified proxy routing, sing-box-style DnsRouter, FakeIP L3 NAT,
//! and optional `vela-proxy-compat` (`proxy-compat` feature) runtime bridge.

use std::collections::HashMap;
use std::collections::VecDeque;
use std::hash::{Hash, Hasher};
use std::net::IpAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use async_trait::async_trait;
use dashmap::DashMap;
use parking_lot::Mutex;
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;
use vela_core::{
    config::PeerId,
    host::packet::HostPacket,
    instance::{CorePacketPlane, PacketRouteAction, PacketRouteHook, PacketRouteHookRegistration},
    packet::ZCPacket,
};
use vela_routing::{
    BuiltinBypassContext, CompiledRuleSet, ConnectionMeta, DnsRouter, FakeIpL3Nat,
    FastPolicyDecision, FlowKey, L3RewriteAction, OutboundKind, PolicyRouter, SniffedProtocol,
    sniff_ip_packet,
};
#[cfg(feature = "web-client")]
use vela_routing::{ProxyPolicyBundle, RoutingMode, RuleSetData, RuleSetFormat, verify_sha256};

use crate::common::{config::ConfigLoader as _, global_ctx::ArcGlobalCtx};

#[cfg(feature = "proxy-compat")]
use vela_proxy_compat::stack::{CompatNetStack, CompatOutboundTarget, CompatStackConfig};

use super::dns_upstream::UnifiedDnsUpstreamResolver;
use super::tc_nat::TcNatRuntime;
use super::udp_direct::UdpDirectRelay;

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
    #[cfg(feature = "reality")]
    exit_accept_tasks: Vec<tokio::task::JoinHandle<()>>,
}

pub(crate) struct ProxyPlaneController {
    global_ctx: ArcGlobalCtx,
    packet_plane: Arc<CorePacketPlane>,
    tc_nat: Arc<TcNatRuntime>,
    router: Arc<PolicyRouter>,
    dns: Arc<DnsRouter>,
    l3_nat: Arc<FakeIpL3Nat>,
    udp_direct: Arc<UdpDirectRelay>,
    #[cfg(feature = "reality")]
    native_l3: Arc<vela_reality::NativeL3ClientPool>,
    #[cfg(feature = "reality")]
    native_l3_exit: Option<Arc<vela_reality::NativeL3ExitServer>>,
    rule_sets: Mutex<HashMap<String, Arc<CompiledRuleSet>>>,
    peer_id_cache: DashMap<IpAddr, (PeerId, Instant)>,
    #[cfg(feature = "proxy-compat")]
    compat_stack: CompatNetStack,
    #[cfg(feature = "proxy-compat")]
    mixed_inbound: tokio::sync::Mutex<
        Option<(
            vela_routing::LocalInboundConfig,
            vela_proxy_compat::MixedInboundServer,
        )>,
    >,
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
        #[cfg(all(feature = "magic-dns", feature = "tun"))]
        dns.set_magic_dns_upstream(Some(Arc::new(
            crate::instance::dns_server::process_bridge::ProcessMagicDnsUpstream,
        )));
        dns.set_upstream_resolver(Some(Arc::new(UnifiedDnsUpstreamResolver::new(
            router.clone(),
        ))));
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

        // Lightweight dual-stack UDP direct NAT relay so mobile/desktop 0.0.0.0/0 & ::/0 TUNs
        // forward direct UDP (QUIC, voice, games) natively without dropping.
        let (udp_tx, mut udp_rx) = mpsc::channel::<Vec<u8>>(2048);
        let udp_direct = Arc::new(UdpDirectRelay::new(udp_tx));
        {
            let pp = packet_plane.clone();
            let cancel = self.cancel.clone();
            tokio::spawn(async move {
                loop {
                    tokio::select! {
                        _ = cancel.cancelled() => break,
                        maybe = udp_rx.recv() => {
                            let Some(raw) = maybe else { break; };
                            pp.inject_inbound_to_nic(HostPacket::copy_from_payload(&raw));
                        }
                    }
                }
            });
        }

        // Pure-L3 REALITY outbound client pool (zero mesh coupling, zero second virtual subnet).
        #[cfg(feature = "reality")]
        let native_l3 = {
            let (l3_tx, mut l3_rx) = mpsc::channel::<vela_reality::L3InboundPacket>(2048);
            let pool = Arc::new(vela_reality::NativeL3ClientPool::new(l3_tx));
            let pp = packet_plane.clone();
            let nat = l3_nat.clone();
            let router_rx = router.clone();
            let cancel = self.cancel.clone();
            tokio::spawn(async move {
                loop {
                    tokio::select! {
                        _ = cancel.cancelled() => break,
                        maybe = l3_rx.recv() => {
                            let Some(in_pkt) = maybe else { break; };
                            router_rx.record_traffic(
                                &in_pkt.endpoint_id,
                                0,
                                in_pkt.payload.len() as u64,
                            );
                            let mut raw = in_pkt.payload.to_vec();
                            let vnet_offset = if in_pkt.flags.is_vnet_gso() { 10usize } else { 0usize };
                            if raw.len() > vnet_offset {
                                let _ = nat.rewrite_inbound(&mut raw[vnet_offset..]);
                            }
                            let mut host_pkt = HostPacket::copy_from_payload(&raw);
                            if in_pkt.flags.is_vnet_gso() {
                                host_pkt.set_vnet_gso(true);
                            }
                            pp.inject_inbound_to_nic(host_pkt);
                        }
                    }
                }
            });
            pool
        };

        // Pure-L3 REALITY exit server when running as a standalone `proxy_exit` with `mode=l3`.
        #[cfg(feature = "reality")]
        let (native_l3_exit, exit_accept_tasks) =
            start_native_l3_exit_server(&self.global_ctx, &packet_plane, &self.cancel).await;

        #[cfg(feature = "proxy-compat")]
        let compat_stack = {
            let (tx_ret, mut rx_ret) = mpsc::channel::<bytes::BytesMut>(1024);
            let pp = packet_plane.clone();
            let cancel = self.cancel.clone();
            tokio::spawn(async move {
                loop {
                    tokio::select! {
                        _ = cancel.cancelled() => break,
                        maybe = rx_ret.recv() => {
                            let Some(raw) = maybe else { break; };
                            if !pp.send_inbound_to_nic(HostPacket::from_nic_bytes_mut(raw)).await {
                                break;
                            }
                        }
                    }
                }
            });
            let mut stack_cfg = CompatStackConfig {
                tx_headroom: HostPacket::nic_payload_offset(),
                ..CompatStackConfig::default()
            };
            let flag_mtu = self.global_ctx.get_flags().mtu as usize;
            if (1280..=9000).contains(&flag_mtu) {
                stack_cfg.mtu = flag_mtu;
            }
            CompatNetStack::spawn_with_router(stack_cfg, dns.clone(), Some(router.clone()), tx_ret)
        };

        let controller = Arc::new(ProxyPlaneController {
            global_ctx: self.global_ctx.clone(),
            packet_plane: packet_plane.clone(),
            tc_nat: self.tc_nat.clone(),
            router,
            dns,
            l3_nat,
            udp_direct,
            #[cfg(feature = "reality")]
            native_l3,
            #[cfg(feature = "reality")]
            native_l3_exit,
            rule_sets: Mutex::new(HashMap::new()),
            peer_id_cache: DashMap::new(),
            #[cfg(feature = "proxy-compat")]
            compat_stack,
            #[cfg(feature = "proxy-compat")]
            mixed_inbound: tokio::sync::Mutex::new(None),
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
            #[cfg(feature = "reality")]
            exit_accept_tasks,
        });
    }

    pub(super) async fn shutdown(&self) {
        let active = self.state.lock().take();
        if let Some(active) = active {
            #[cfg(feature = "web-client")]
            vela_core::management::unregister_proxy_policy_handler(active.inst_id);
            #[cfg(feature = "proxy-compat")]
            if let Some((_, srv)) = active.controller.mixed_inbound.lock().await.take() {
                srv.shutdown();
            }
            #[cfg(feature = "reality")]
            {
                active.controller.native_l3.shutdown_all();
                for task in &active.exit_accept_tasks {
                    task.abort();
                }
            }
            active.controller.packet_plane.clear_packet_route_hook();
            drop(active);
        }
    }

    #[allow(dead_code)]
    pub(super) fn is_enabled(&self) -> bool {
        self.state
            .lock()
            .as_ref()
            .is_some_and(|a| a.controller.router.is_enabled())
    }

    #[allow(dead_code)]
    pub(super) fn hijack_port_53(&self) -> bool {
        self.state
            .lock()
            .as_ref()
            .is_some_and(|a| a.controller.router.hijack_port_53())
    }

    #[allow(dead_code)]
    pub(super) fn disallowed_applications(&self) -> Vec<String> {
        self.state
            .lock()
            .as_ref()
            .map(|a| {
                a.controller
                    .router
                    .bundle_snapshot()
                    .disallowed_applications
            })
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

impl ProxyPlaneController {
    #[inline]
    async fn resolve_peer_id_cached(&self, peer_ip: IpAddr) -> Option<PeerId> {
        let now = Instant::now();
        if let Some(entry) = self.peer_id_cache.get(&peer_ip) {
            if entry.1 > now {
                return Some(entry.0);
            }
        }
        let peer_id = self.packet_plane.resolve_peer_id_by_ip(peer_ip).await?;
        self.peer_id_cache
            .insert(peer_ip, (peer_id, now + Duration::from_secs(5)));
        Some(peer_id)
    }

    #[cfg(feature = "proxy-compat")]
    fn feed_compat_packet(&self, packet: HostPacket, target: CompatOutboundTarget) -> bool {
        if !packet.is_vnet_gso() {
            return self
                .compat_stack
                .try_feed_bytes(packet.into_payload_bytes(), target);
        }
        // Linux IFF_VNET_HDR GSO super-packet: split into MTU segments so external compat stack
        // never silently drops bulk TCP/UDP traffic.
        let mut segs = VecDeque::new();
        vela_core::packet::vnet::split_vnet_packet(packet.payload(), &mut segs);
        let mut ok = !segs.is_empty();
        for seg in segs {
            let t = match &target {
                CompatOutboundTarget::Direct => CompatOutboundTarget::Direct,
                CompatOutboundTarget::External(ep) => {
                    CompatOutboundTarget::External(Arc::clone(ep))
                }
            };
            if !self
                .compat_stack
                .try_feed_bytes(bytes::Bytes::copy_from_slice(seg.payload()), t)
            {
                ok = false;
            }
        }
        ok
    }

    #[cfg(feature = "proxy-compat")]
    async fn reconcile_mixed_inbound(&self) {
        let enabled = self.router.is_enabled();
        let desired = self.router.bundle_snapshot().local_inbound;
        let mut guard = self.mixed_inbound.lock().await;

        if !enabled || !desired.mixed_enabled || desired.mixed_port == 0 {
            if let Some((_, old)) = guard.take() {
                old.shutdown();
            }
            return;
        }

        if let Some((cur_cfg, _)) = guard.as_ref() {
            if *cur_cfg == desired {
                return;
            }
        }
        if let Some((_, old)) = guard.take() {
            old.shutdown();
        }
        match vela_proxy_compat::MixedInboundServer::start(
            desired.clone(),
            self.router.clone(),
            self.dns.clone(),
        )
        .await
        {
            Ok(srv) => {
                *guard = Some((desired, srv));
            }
            Err(err) => {
                tracing::warn!(
                    port = desired.mixed_port,
                    allow_lan = desired.allow_lan,
                    ?err,
                    "failed to start mixed HTTP/SOCKS5 inbound listener"
                );
            }
        }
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
        // 0. Standalone pure-L3 REALITY exit server return path:
        //    WAN -> TC-BPF DNAT -> Exit TUN (dst in 100.127.0.0/16 or fd7e:5645:4c41:e000::/64)
        //    -> restore client's original local TUN IP -> back down owning client's REALITY lane.
        #[cfg(feature = "reality")]
        if let Some(exit_srv) = &self.native_l3_exit {
            if is_native_l3_exit_slot_ip(destination) {
                let flags = if packet.is_vnet_gso() {
                    vela_reality::L3FrameFlags::VNET_GSO
                } else {
                    vela_reality::L3FrameFlags::RAW_IP
                };
                if exit_srv.dispatch_return_packet(flags, packet.payload().to_vec()) {
                    return (None, PacketRouteAction::Consumed);
                }
            }
        }

        if !self.router.is_enabled() {
            return (Some(packet), PacketRouteAction::DefaultMesh);
        }

        // Skip virtio-net GSO header offset when inspecting IP bytes.
        let vnet_offset = if packet.is_vnet_gso() {
            10usize
        } else {
            0usize
        };
        let payload = packet.payload();
        if payload.len() <= vnet_offset {
            return (Some(packet), PacketRouteAction::DefaultMesh);
        }
        let ip_bytes = &payload[vnet_offset..];
        let (proto, src_port, dst_port) = extract_proto_and_ports(ip_bytes);

        // 1. Fast-path UDP port 53 DNS hijack (zero bundle clone, zero full packet sniff).
        if proto == 17 && dst_port == 53 && !packet.is_vnet_gso() && self.router.hijack_port_53() {
            if let Some(dns_query) = extract_udp_payload(ip_bytes) {
                let dns = self.dns.clone();
                let pp = self.packet_plane.clone();
                let q = dns_query.to_vec();
                tokio::spawn(async move {
                    if let Ok(resp) = dns.handle_wire_query(&q).await {
                        if let Some(reply_pkt) = build_udp_reply_ip_packet(
                            destination,
                            source,
                            dst_port,
                            src_port,
                            &resp,
                        ) {
                            pp.inject_inbound_to_nic(HostPacket::copy_from_payload(&reply_pkt));
                        }
                    }
                });
                return (None, PacketRouteAction::Consumed);
            }
        }

        let flow = FlowKey {
            proto,
            src_ip: source,
            dst_ip: destination,
            src_port,
            dst_port,
        };

        // 2. Steady-state O(1) flow-table hit: skips DNS reverse lookup, sniffer, and rule scan.
        let decision = if let Some(cached) = self.router.lookup_flow(flow) {
            cached
        } else {
            let mut domain = self.dns.lookup_domain_by_ip(destination);
            if domain.is_none() && self.router.sniffer_enabled() && !packet.is_vnet_gso() {
                if let Some(sniffed) = sniff_ip_packet(ip_bytes) {
                    if sniffed.protocol != SniffedProtocol::Dns {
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
                domain,
                process_name: None,
                app_package: None,
            };
            self.router.route_fast(&meta, Some(flow))
        };

        match decision {
            FastPolicyDecision::Mesh => (Some(packet), PacketRouteAction::DefaultMesh),
            FastPolicyDecision::Reject => (None, PacketRouteAction::Consumed),
            FastPolicyDecision::Direct => {
                #[cfg(feature = "proxy-compat")]
                if proto == 6 {
                    let _ = self.feed_compat_packet(packet, CompatOutboundTarget::Direct);
                    return (None, PacketRouteAction::Consumed);
                }
                if proto == 17 {
                    if !packet.is_vnet_gso() {
                        if self.udp_direct.handle_outbound_ip_packet(ip_bytes) {
                            return (None, PacketRouteAction::Consumed);
                        }
                    } else {
                        let mut segs = VecDeque::new();
                        vela_core::packet::vnet::split_vnet_packet(packet.payload(), &mut segs);
                        let mut any = false;
                        for seg in segs {
                            if self.udp_direct.handle_outbound_ip_packet(seg.payload()) {
                                any = true;
                            }
                        }
                        if any {
                            return (None, PacketRouteAction::Consumed);
                        }
                    }
                }
                (Some(packet), PacketRouteAction::DefaultMesh)
            }
            FastPolicyDecision::Endpoint(endpoint) => match endpoint.kind {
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
                                // Trigger async unpolluted resolution via DnsRouter so subsequent packets hit L3 NAT cache.
                                if let Some(host) = self.dns.lookup_domain_by_ip(destination) {
                                    let dns = self.dns.clone();
                                    let nat = self.l3_nat.clone();
                                    let ep_id = endpoint.id.clone();
                                    tokio::spawn(async move {
                                        let want_v6 = destination.is_ipv6();
                                        let mut resolved =
                                            dns.resolve_real_ips(&host, want_v6).await;
                                        if resolved.is_empty() {
                                            if let Ok(addrs) =
                                                tokio::net::lookup_host((host.as_str(), 443)).await
                                            {
                                                resolved.extend(
                                                    addrs
                                                        .map(|a| a.ip())
                                                        .filter(|ip| ip.is_ipv6() == want_v6),
                                                );
                                            }
                                        }
                                        if let Some(first) = resolved.into_iter().next() {
                                            nat.insert_resolved(
                                                destination,
                                                &ep_id,
                                                first,
                                                Duration::from_secs(120),
                                            );
                                        }
                                    });
                                }
                                return (None, PacketRouteAction::Consumed);
                            }
                        }
                    }

                    // 1. Direct pure-L3 REALITY outbound fast path (standalone proxy_exit, zero mesh coupling).
                    #[cfg(feature = "reality")]
                    if self.native_l3.has_endpoint(&endpoint.id) {
                        let mut hasher = std::collections::hash_map::DefaultHasher::new();
                        flow.hash(&mut hasher);
                        let flow_hash = hasher.finish();
                        let flags = if packet.is_vnet_gso() {
                            vela_reality::L3FrameFlags::VNET_GSO
                        } else {
                            vela_reality::L3FrameFlags::RAW_IP
                        };
                        let raw_len = packet.payload().len() as u64;
                        if self.native_l3.try_send_packet(
                            &endpoint.id,
                            flow_hash,
                            flags,
                            bytes::Bytes::copy_from_slice(packet.payload()),
                        ) {
                            self.router.record_traffic(&endpoint.id, raw_len, 0);
                            return (None, PacketRouteAction::Consumed);
                        }
                    }

                    // 2. Fallback: in-mesh legacy `proxy_exit` peer route.
                    if let Some(peer_ip) = endpoint.native_peer_ip {
                        if let Some(peer_id) = self.resolve_peer_id_cached(peer_ip).await {
                            self.router.record_traffic(
                                &endpoint.id,
                                packet.payload().len() as u64,
                                0,
                            );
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
                    if endpoint.external.is_some() {
                        if proto == 6 {
                            let _ = self.feed_compat_packet(
                                packet,
                                CompatOutboundTarget::External(Arc::clone(&endpoint)),
                            );
                            return (None, PacketRouteAction::Consumed);
                        }
                        // Fast-reject QUIC (UDP/443) for TCP-only external outbounds with ICMP Port
                        // Unreachable so Chrome/OkHttp/YouTube fall back to TCP/TLS in <1ms instead
                        // of stalling 1~3s waiting for QUIC handshake timeout.
                        if proto == 17 && dst_port == 443 && !packet.is_vnet_gso() {
                            if let Some(icmp) =
                                super::udp_direct::build_icmp_port_unreachable_for_udp(ip_bytes)
                            {
                                self.packet_plane
                                    .inject_inbound_to_nic(HostPacket::copy_from_payload(&icmp));
                            }
                            return (None, PacketRouteAction::Consumed);
                        }
                    }
                    (None, PacketRouteAction::Consumed)
                }
                OutboundKind::Mesh | OutboundKind::Direct => {
                    (Some(packet), PacketRouteAction::DefaultMesh)
                }
                OutboundKind::Reject => (None, PacketRouteAction::Consumed),
            },
        }
    }

    fn rewrite_inbound(&self, packet: &mut ZCPacket) {
        if !self.router.is_enabled() {
            return;
        }
        let vnet_offset = if packet.is_vnet_gso() {
            10usize
        } else {
            0usize
        };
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
                    sets.insert(
                        blob.tag.clone(),
                        Arc::new(CompiledRuleSet::from_data(&parsed)),
                    );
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
        #[cfg(feature = "reality")]
        let mut native_l3_targets = Vec::new();
        for ep in &bundle.endpoints {
            if let Some(ext) = &ep.external {
                if let Ok(ip) = ext.server.parse::<IpAddr>() {
                    underlay_ips.push(ip);
                } else if !ext.server.is_empty() {
                    bootstrap_domains.push(ext.server.clone());
                }
            }
            if let Some(l3) = &ep.native_l3 {
                for raw_ep in &l3.public_endpoints {
                    if let Some(host) = extract_endpoint_host(raw_ep) {
                        if let Ok(ip) = host.parse::<IpAddr>() {
                            underlay_ips.push(ip);
                        } else if !host.is_empty() {
                            bootstrap_domains.push(host);
                        }
                    }
                }
                #[cfg(feature = "reality")]
                if ep.enabled && ep.kind == OutboundKind::VelaNative {
                    if let (Ok(pub_key), Ok(short_id)) = (
                        vela_reality::decode_key_32(&l3.reality_public_key, "reality_public_key"),
                        vela_reality::decode_short_id(&l3.reality_short_id),
                    ) {
                        let fp = l3
                            .fingerprint
                            .as_deref()
                            .and_then(|s| vela_reality::FingerprintProfile::parse(s).ok())
                            .unwrap_or(vela_reality::FingerprintProfile::Chrome);
                        native_l3_targets.push(vela_reality::NativeL3EndpointTarget {
                            id: ep.id.clone(),
                            public_endpoints: l3.public_endpoints.clone(),
                            reality_public_key: pub_key,
                            reality_short_id: short_id,
                            reality_sni: if l3.reality_sni.is_empty() {
                                "www.microsoft.com".to_owned()
                            } else {
                                l3.reality_sni.clone()
                            },
                            reality_listen_port: if l3.reality_listen_port == 0 {
                                443
                            } else {
                                l3.reality_listen_port
                            },
                            parallel_lanes: (l3.parallel_lanes as usize).clamp(1, 8),
                            fingerprint: fp,
                        });
                    }
                }
            }
        }
        #[cfg(feature = "reality")]
        self.native_l3.sync_endpoints(native_l3_targets);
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
        #[cfg(feature = "proxy-compat")]
        if let Some(mtu) = bundle.tun_mtu {
            if (1280..=9000).contains(&mtu) {
                self.compat_stack.set_mtu(mtu as usize);
            }
        }
        self.dns
            .apply_config_compiled(bundle.dns.clone(), &rule_sets_snapshot, &bootstrap_domains);
        let new_rev = self
            .router
            .apply_bundle_compiled(bundle, &rule_sets_snapshot);
        #[cfg(feature = "proxy-compat")]
        self.reconcile_mixed_inbound().await;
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
            match mode_str.trim().to_ascii_lowercase().as_str() {
                "enable" | "enabled" | "on" => self.router.set_enabled_override(Some(true)),
                "disable" | "disabled" | "off" => self.router.set_enabled_override(Some(false)),
                "default" | "reset" => self.router.set_enabled_override(None),
                _ => {
                    let mode = RoutingMode::parse(mode_str);
                    self.router.set_mode_override(mode);
                }
            }
            #[cfg(feature = "proxy-compat")]
            self.reconcile_mixed_inbound().await;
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
        // 1. Measure real end-to-end RTT for standalone pure-L3 VelaNative exits.
        #[cfg(feature = "reality")]
        {
            let bundle = self.router.bundle_snapshot();
            let native_ids: Vec<String> = bundle
                .endpoints
                .iter()
                .filter(|ep| {
                    ep.enabled
                        && ep.kind == OutboundKind::VelaNative
                        && self.native_l3.has_endpoint(&ep.id)
                        && request
                            .endpoint_id
                            .as_deref()
                            .is_none_or(|want| want == ep.id)
                })
                .map(|ep| ep.id.clone())
                .collect();
            for ep_id in native_ids {
                let rtt = self
                    .native_l3
                    .measure_rtt(&ep_id, Duration::from_secs(3))
                    .await;
                let rtt_ms = rtt.map(|d| d.as_millis().min(u32::MAX as u128) as u32);
                self.router
                    .update_endpoint_health(&ep_id, rtt_ms.is_some(), rtt_ms);
            }
        }

        // 2. Measure external compatible proxy endpoints (VLESS / Trojan / SS / VMess / Hy2 / TUIC).
        #[cfg(feature = "proxy-compat")]
        let endpoints = {
            let scheduler = vela_routing::ProbeScheduler::new(
                self.router.clone(),
                Arc::new(vela_proxy_compat::CompatEndpointProber),
            );
            scheduler
                .probe_now(
                    request.group_name.as_deref(),
                    request.endpoint_id.as_deref(),
                )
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

#[cfg(feature = "web-client")]
fn extract_endpoint_host(raw: &str) -> Option<String> {
    let stripped = raw
        .trim()
        .strip_prefix("reality://")
        .or_else(|| raw.trim().strip_prefix("tcp://"))
        .unwrap_or(raw.trim());
    let host_port = stripped.split('?').next().unwrap_or(stripped).trim();
    if host_port.is_empty() {
        return None;
    }
    if let Some(rest) = host_port.strip_prefix('[') {
        return rest.split(']').next().map(ToOwned::to_owned);
    }
    if host_port.matches(':').count() == 1 {
        return host_port.split(':').next().map(ToOwned::to_owned);
    }
    Some(host_port.to_owned())
}

#[cfg(feature = "reality")]
#[inline]
fn is_native_l3_exit_slot_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            o[0] == 100 && o[1] == 127
        }
        IpAddr::V6(v6) => {
            let s = v6.segments();
            s[0] == 0xfd7e && s[1] == 0x5645 && s[2] == 0x4c41 && s[3] == 0xe000
        }
    }
}

#[cfg(feature = "reality")]
async fn start_native_l3_exit_server(
    global_ctx: &ArcGlobalCtx,
    packet_plane: &Arc<CorePacketPlane>,
    cancel: &CancellationToken,
) -> (
    Option<Arc<vela_reality::NativeL3ExitServer>>,
    Vec<tokio::task::JoinHandle<()>>,
) {
    if global_ctx.get_flags().member_role != "proxy_exit" {
        return (None, Vec::new());
    }
    let Some(listeners) = global_ctx.config.get_listeners() else {
        return (None, Vec::new());
    };
    let Some(l3_url) = listeners.into_iter().find(|u| {
        u.scheme() == "reality" && u.query_pairs().any(|(k, v)| k == "mode" && v == "l3")
    }) else {
        return (None, Vec::new());
    };

    let query: HashMap<String, String> = l3_url
        .query_pairs()
        .map(|(k, v)| (k.into_owned(), v.into_owned()))
        .collect();
    let priv_raw = query
        .get("private_key")
        .or_else(|| query.get("priv"))
        .map(String::as_str)
        .unwrap_or_default();
    let sid_raw = query
        .get("short_id")
        .or_else(|| query.get("sids"))
        .map(String::as_str)
        .unwrap_or_default();
    let dest = query
        .get("dest")
        .cloned()
        .unwrap_or_else(|| "www.microsoft.com:443".to_owned());

    let Ok(private_key) = vela_reality::decode_key_32(priv_raw, "private_key") else {
        tracing::warn!("invalid private_key in reality mode=l3 listener");
        return (None, Vec::new());
    };
    let short_ids: Vec<Vec<u8>> = sid_raw
        .split(',')
        .filter(|s| !s.trim().is_empty())
        .filter_map(|s| vela_reality::decode_short_id(s.trim()).ok())
        .collect();
    if short_ids.is_empty() {
        tracing::warn!("missing short_id in reality mode=l3 listener");
        return (None, Vec::new());
    }
    let server_name = dest
        .split(':')
        .next()
        .unwrap_or("www.microsoft.com")
        .to_owned();
    let port = l3_url.port().unwrap_or(443);
    let host = l3_url.host_str().unwrap_or("0.0.0.0");
    let bind_addr = format!("{host}:{port}");

    let Ok(tcp_listener) = tokio::net::TcpListener::bind(&bind_addr).await else {
        tracing::error!(bind_addr = %bind_addr, "failed to bind standalone native L3 REALITY exit listener");
        return (None, Vec::new());
    };
    let mut accept_tasks = Vec::new();

    let (egress_tx, mut egress_rx) =
        mpsc::channel::<(vela_reality::L3FrameFlags, bytes::Bytes)>(2048);
    let cfg = vela_reality::RealityServerConfig {
        dest,
        server_names: vec![server_name],
        private_key,
        short_ids,
        max_time_diff_secs: 120,
        max_fallback_conns: 128,
        padding: false,
        ktls: true,
    };
    let srv = Arc::new(vela_reality::NativeL3ExitServer::new(cfg, egress_tx));
    accept_tasks.push(srv.spawn_accept_loop(tcp_listener));

    // Also bind IPv6 shadow listener when listening on IPv4 wildcard and IPv6 is enabled.
    if host == "0.0.0.0" && global_ctx.get_flags().enable_ipv6 {
        if let Ok(v6_sock) = socket2::Socket::new(
            socket2::Domain::IPV6,
            socket2::Type::STREAM,
            Some(socket2::Protocol::TCP),
        ) {
            let _ = v6_sock.set_only_v6(true);
            let _ = v6_sock.set_reuse_address(true);
            let _ = v6_sock.set_nonblocking(true);
            let addr6 = std::net::SocketAddrV6::new(std::net::Ipv6Addr::UNSPECIFIED, port, 0, 0);
            if v6_sock.bind(&addr6.into()).is_ok() && v6_sock.listen(1024).is_ok() {
                if let Ok(v6_listener) = tokio::net::TcpListener::from_std(v6_sock.into()) {
                    accept_tasks.push(srv.spawn_accept_loop(v6_listener));
                }
            }
        }
    }

    let pp = packet_plane.clone();
    let cancel_clone = cancel.clone();
    accept_tasks.push(tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = cancel_clone.cancelled() => break,
                maybe = egress_rx.recv() => {
                    let Some((flags, payload)) = maybe else { break; };
                    let mut pkt = HostPacket::copy_from_payload(&payload);
                    if flags.is_vnet_gso() {
                        pkt.set_vnet_gso(true);
                    }
                    pp.inject_inbound_to_nic(pkt);
                }
            }
        }
    }));

    tracing::info!(bind_addr = %bind_addr, "started standalone pure-L3 REALITY exit server");
    (Some(srv), accept_tasks)
}
