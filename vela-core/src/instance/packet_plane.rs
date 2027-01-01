use std::{collections::BTreeSet, net::IpAddr, sync::Arc};
#[cfg(feature = "proxy-smoltcp-stack")]
use std::{net::SocketAddr, time::Duration};

use arc_swap::ArcSwapOption;
use async_trait::async_trait;

use crate::{
    config::{PeerId, runtime::CoreRuntimeConfigStore},
    foundation::stats::{LabelSet, LabelType, MetricName},
    gateway::magic_dns::{MagicDnsRouteSnapshot, MagicDnsRouteSource},
    gateway::proxy::cidr_monitor::{ProxyCidrDiff, collect_proxy_cidr_diff},
    host::packet::HostPacket,
    packet::ZCPacket,
    peers::{
        PeerPacketFilter, PeerPacketFilterResult,
        peer_manager::{PeerManagerCore, PipelineRegistrationGuard},
    },
};

pub use crate::peers::route::NativeExitRouteSnapshot;

#[cfg(feature = "proxy-packet")]
use crate::gateway::magic_dns::{
    MagicDnsQueryResolver, MagicDnsResolverRegistration, MagicDnsResolverState,
    magic_dns_packet_filter,
};
#[cfg(feature = "proxy-packet")]
use crate::gateway::udp_broadcast::UdpBroadcastRelayStats;

use super::packet_io::parse_ip_packet;

/// Routing action returned by an installed `PacketRouteHook` (e.g. PolicyRouter + FakeIP L3 NAT).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PacketRouteAction {
    /// Proceed with default Vela mesh IP routing.
    DefaultMesh,
    /// Steer packet directly to a specific Vela `proxy_exit` peer on the pure-L3 fast path.
    RouteToPeer { peer_id: PeerId, is_exit_node: bool },
    /// Packet was consumed (e.g. forwarded to `vela-proxy-compat`, DIRECT, DNS, or dropped).
    Consumed,
}

#[async_trait]
pub trait PacketRouteHook: Send + Sync + 'static {
    async fn intercept_outbound(
        &self,
        packet: HostPacket,
        source: IpAddr,
        destination: IpAddr,
    ) -> (Option<HostPacket>, PacketRouteAction);

    fn rewrite_inbound(&self, _packet: &mut ZCPacket) {}
}

struct InboundHookFilter {
    hook: Arc<dyn PacketRouteHook>,
}

#[async_trait]
impl PeerPacketFilter for InboundHookFilter {
    async fn try_process_packet_from_peer(&self, mut packet: ZCPacket) -> PeerPacketFilterResult {
        self.hook.rewrite_inbound(&mut packet);
        PeerPacketFilterResult::Pass(packet)
    }
}

struct HookSlot(Arc<dyn PacketRouteHook>);

pub struct PacketRouteHookRegistration {
    _pipeline: PipelineRegistrationGuard,
}

#[cfg(feature = "proxy-smoltcp-stack")]
#[async_trait]
pub(crate) trait DataPlaneTcpConnector: Send + Sync + 'static {
    async fn connect_tcp(
        &self,
        dst_addr: SocketAddr,
        timeout: Duration,
    ) -> Result<crate::gateway::DataPlaneTcpStream, crate::gateway::DataPlaneError>;
}

/// Stable packet- and route-plane projection for platform integrations.
pub struct CorePacketPlane {
    peer_manager: Arc<PeerManagerCore>,
    runtime_config: CoreRuntimeConfigStore,
    proxy_cidr_monitor_available: bool,
    route_hook: ArcSwapOption<HookSlot>,
    #[cfg(feature = "proxy-smoltcp-stack")]
    data_plane_tcp_connector: Option<Arc<dyn DataPlaneTcpConnector>>,
}

impl CorePacketPlane {
    pub(super) fn new(
        peer_manager: Arc<PeerManagerCore>,
        runtime_config: CoreRuntimeConfigStore,
        proxy_cidr_monitor_available: bool,
        #[cfg(feature = "proxy-smoltcp-stack")] data_plane_tcp_connector: Option<
            Arc<dyn DataPlaneTcpConnector>,
        >,
    ) -> Self {
        Self {
            peer_manager,
            runtime_config,
            proxy_cidr_monitor_available,
            route_hook: ArcSwapOption::empty(),
            #[cfg(feature = "proxy-smoltcp-stack")]
            data_plane_tcp_connector,
        }
    }

    #[cfg(feature = "proxy-smoltcp-stack")]
    pub async fn data_plane_tcp_connect(
        &self,
        dst_addr: SocketAddr,
        timeout: Duration,
    ) -> Result<crate::gateway::DataPlaneTcpStream, crate::gateway::DataPlaneError> {
        let Some(connector) = self.data_plane_tcp_connector.as_ref() else {
            return Err(crate::gateway::DataPlaneError::new(
                crate::gateway::DataPlaneErrorKind::PathNotReady,
                "data-plane TCP connector is unavailable on this packet plane",
            ));
        };
        connector.connect_tcp(dst_addr, timeout).await
    }

    pub async fn install_packet_route_hook(
        &self,
        hook: Arc<dyn PacketRouteHook>,
    ) -> PacketRouteHookRegistration {
        let inbound_filter = Box::new(InboundHookFilter { hook: hook.clone() });
        let guard = self
            .peer_manager
            .add_managed_packet_process_pipeline(inbound_filter)
            .await;
        self.route_hook.store(Some(Arc::new(HookSlot(hook))));
        PacketRouteHookRegistration { _pipeline: guard }
    }

    pub fn clear_packet_route_hook(&self) {
        self.route_hook.store(None);
    }

    pub async fn resolve_peer_id_by_ip(&self, ip: IpAddr) -> Option<PeerId> {
        self.peer_manager.resolve_peer_id_by_ip(ip).await
    }

    pub fn inject_inbound_to_nic(&self, packet: HostPacket) {
        self.peer_manager.try_send_to_nic(packet);
    }

    /// Deliver an inbound packet to the host NIC with async backpressure so local
    /// TCP stacks (e.g. `CompatNetStack`) never trigger silent drops and RTO stalls.
    pub async fn send_inbound_to_nic(&self, packet: HostPacket) -> bool {
        self.peer_manager.send_to_nic(packet).await
    }

    pub async fn send_ip_packet_to_peer(
        &self,
        packet: HostPacket,
        dst_peer_id: PeerId,
        is_exit_node: bool,
    ) -> anyhow::Result<()> {
        self.peer_manager
            .send_msg_to_peer_id(packet.into_core_packet(), dst_peer_id, is_exit_node)
            .await
            .map_err(Into::into)
    }

    pub async fn send_ip_packet(&self, mut packet: HostPacket) -> anyhow::Result<()> {
        let (source, mut destination) = if packet.is_vnet_gso() {
            crate::packet::vnet::parse_vnet_ip_addrs(packet.payload())?
        } else {
            let meta = parse_ip_packet(packet.payload())?;
            (meta.source, meta.destination)
        };
        let source_is_local = self.peer_manager.is_local_virtual_ip(&source);
        if matches!(source, IpAddr::V6(ip) if ip.is_unicast_link_local()) && !source_is_local {
            return Ok(());
        }

        if let Some(slot) = self.route_hook.load_full() {
            let (maybe_pkt, action) = slot.0.intercept_outbound(packet, source, destination).await;
            match action {
                PacketRouteAction::Consumed => return Ok(()),
                PacketRouteAction::RouteToPeer {
                    peer_id,
                    is_exit_node,
                } => {
                    if let Some(pkt) = maybe_pkt {
                        return self
                            .peer_manager
                            .send_msg_to_peer_id(pkt.into_core_packet(), peer_id, is_exit_node)
                            .await
                            .map_err(Into::into);
                    }
                    return Ok(());
                }
                PacketRouteAction::DefaultMesh => {
                    let Some(pkt) = maybe_pkt else {
                        return Ok(());
                    };
                    packet = pkt;
                    // Re-read destination if hook rewrote L3 header.
                    destination = if packet.is_vnet_gso() {
                        crate::packet::vnet::parse_vnet_ip_addrs(packet.payload())?.1
                    } else {
                        parse_ip_packet(packet.payload())?.destination
                    };
                }
            }
        }

        self.peer_manager
            .send_msg_by_ip(packet.into_core_packet(), destination, source_is_local)
            .await
            .map_err(Into::into)
    }

    pub async fn send_local_ip_packet(&self, packet: HostPacket) -> anyhow::Result<()> {
        let destination = parse_ip_packet(packet.payload())?.destination;
        self.peer_manager
            .send_msg_by_ip(packet.into_core_packet(), destination, true)
            .await
            .map_err(Into::into)
    }

    pub async fn proxy_cidr_diff(
        &self,
        previous: &BTreeSet<cidr::Ipv4Cidr>,
    ) -> Option<ProxyCidrDiff> {
        if !self.proxy_cidr_monitor_available {
            return None;
        }
        Some(
            collect_proxy_cidr_diff(self.peer_manager.as_ref(), &self.runtime_config, previous)
                .await,
        )
    }

    pub async fn public_ipv6_routes(&self) -> BTreeSet<cidr::Ipv6Inet> {
        self.peer_manager.list_public_ipv6_routes().await
    }

    pub fn my_peer_id(&self) -> crate::config::PeerId {
        self.peer_manager.my_peer_id()
    }

    pub fn record_offloaded_forward_data(&self, packets: u64, bytes: u64) {
        if packets == 0 && bytes == 0 {
            return;
        }
        let network_name = self
            .runtime_config
            .snapshot()
            .peer
            .runtime
            .network_identity
            .network_name
            .clone();
        let labels = LabelSet::new().with_label_type(LabelType::NetworkName(network_name));
        let stats = self.peer_manager.stats_manager();
        if packets > 0 {
            stats
                .get_counter(MetricName::TrafficPacketsForwarded, labels.clone())
                .add(packets);
        }
        if bytes > 0 {
            stats
                .get_counter(MetricName::TrafficBytesForwarded, labels)
                .add(bytes);
        }
    }

    pub fn direct_peer_count(&self) -> usize {
        self.peer_manager.get_peer_map().list_peers().len()
    }

    pub async fn public_ipv6_addr(&self) -> Option<cidr::Ipv6Inet> {
        self.peer_manager.public_ipv6_addr().await
    }

    pub fn set_local_native_proxy_exit_ad(
        &self,
        ad: Option<vela_proto::peer_rpc::NativeProxyExitAd>,
    ) {
        self.peer_manager.set_local_native_proxy_exit_ad(ad);
    }

    pub fn set_local_withdrawn_native_exits(
        &self,
        withdrawals: Vec<vela_proto::peer_rpc::NativeProxyExitWithdrawal>,
    ) {
        self.peer_manager
            .set_local_withdrawn_native_exits(withdrawals);
    }

    pub async fn remote_native_proxy_exit_snapshot(&self) -> NativeExitRouteSnapshot {
        self.peer_manager.remote_native_proxy_exit_snapshot().await
    }

    pub fn subscribe_remote_native_proxy_exits(&self) -> Option<tokio::sync::watch::Receiver<u64>> {
        self.peer_manager.subscribe_remote_native_proxy_exits()
    }

    #[cfg(feature = "proxy-packet")]
    pub fn udp_broadcast_relay_stats(&self) -> UdpBroadcastRelayStats {
        let network_name = self
            .runtime_config
            .snapshot()
            .peer
            .runtime
            .network_identity
            .network_name
            .clone();
        let labels = LabelSet::new().with_label_type(LabelType::NetworkName(network_name));
        let stats = self.peer_manager.stats_manager();
        UdpBroadcastRelayStats::new(
            stats.get_counter(MetricName::UdpBroadcastRelayPacketsCaptured, labels.clone()),
            stats.get_counter(MetricName::UdpBroadcastRelayPacketsIgnored, labels.clone()),
            stats.get_counter(
                MetricName::UdpBroadcastRelayPacketsForwarded,
                labels.clone(),
            ),
            stats.get_counter(MetricName::UdpBroadcastRelayPacketsForwardFailed, labels),
        )
    }

    #[cfg(feature = "proxy-packet")]
    pub async fn register_magic_dns_resolver(
        &self,
        fake_ip: std::net::Ipv4Addr,
        resolver: Arc<dyn MagicDnsQueryResolver>,
    ) -> MagicDnsResolverRegistration {
        let state = MagicDnsResolverState::new(
            self.peer_manager.local_packet_sender(),
            self.peer_manager.my_peer_id(),
        );
        let pipeline = self
            .peer_manager
            .add_managed_nic_packet_process_pipeline(magic_dns_packet_filter(
                fake_ip,
                resolver,
                state.clone(),
            ))
            .await;
        MagicDnsResolverRegistration::new(pipeline, state)
    }
}

#[async_trait]
impl MagicDnsRouteSource for CorePacketPlane {
    async fn snapshot(&self) -> MagicDnsRouteSnapshot {
        MagicDnsRouteSource::snapshot(self.peer_manager.as_ref()).await
    }

    async fn revision(&self) -> quanta::Instant {
        MagicDnsRouteSource::revision(self.peer_manager.as_ref()).await
    }
}
