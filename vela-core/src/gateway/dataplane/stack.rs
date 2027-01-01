//! smoltcp stack generation and its peer-packet bridge.

use std::{
    net::IpAddr,
    sync::{Arc, Weak},
};

use smoltcp::wire::{IpAddress, IpCidr, Ipv4Packet, Ipv6Packet};
use tokio::{
    sync::{Mutex, mpsc},
    task::JoinSet,
};

use crate::{
    foundation::task::reap_joinset_background,
    gateway::smoltcp::{BufferSize, Net, NetConfig, channel_device},
    packet::ZCPacket,
    peers::peer_manager::PeerManagerCore,
};

use super::{DataPlaneErrorKind, DataPlaneIoGuard};

pub(super) struct SmoltcpPlane {
    pub(super) ipv4_addr: Option<cidr::Ipv4Inet>,
    pub(super) ipv6_addr: Option<cidr::Ipv6Inet>,
    pub(super) net: Arc<Net>,
    generation: DataPlaneIoGuard,
    _forward_tasks: Arc<std::sync::Mutex<JoinSet<()>>>,
}

impl SmoltcpPlane {
    pub(super) fn new(
        ipv4_addr: Option<cidr::Ipv4Inet>,
        ipv6_addr: Option<cidr::Ipv6Inet>,
        peer_manager: Weak<PeerManagerCore>,
        packet_recv: Arc<Mutex<mpsc::Receiver<ZCPacket>>>,
    ) -> Self {
        debug_assert!(
            ipv4_addr.is_some() || ipv6_addr.is_some(),
            "SmoltcpPlane requires at least one virtual IPv4 or IPv6 address"
        );
        let mut forward_tasks = JoinSet::new();
        let mut capabilities = smoltcp::phy::DeviceCapabilities::default();
        // Fragment offsets are expressed in eight-byte units (>= 1280 for IPv6).
        capabilities.max_transmission_unit = 1284;
        capabilities.medium = smoltcp::phy::Medium::Ip;
        let (device, stack_sink, mut stack_stream) =
            channel_device::ChannelDevice::new(capabilities);

        forward_tasks.spawn(async move {
            let mut packet_recv = packet_recv.lock().await;
            while let Some(packet) = packet_recv.recv().await {
                tracing::trace!(?packet, "deliver peer packet to smoltcp");
                if let Err(error) = stack_sink.send(Ok(packet.payload().to_vec())).await {
                    tracing::error!(?error, "deliver peer packet to smoltcp failed");
                }
            }
            tracing::debug!("peer-to-smoltcp bridge stopped");
        });

        forward_tasks.spawn(async move {
            while let Some(data) = stack_stream.recv().await {
                let destination = match data.first().map(|b| b >> 4) {
                    Some(4) => match Ipv4Packet::new_checked(&data) {
                        Ok(ipv4) => IpAddr::V4(ipv4.dst_addr()),
                        Err(_) => {
                            tracing::error!(?data, "smoltcp emitted a malformed IPv4 packet");
                            continue;
                        }
                    },
                    Some(6) => match Ipv6Packet::new_checked(&data) {
                        Ok(ipv6) => IpAddr::V6(ipv6.dst_addr()),
                        Err(_) => {
                            tracing::error!(?data, "smoltcp emitted a malformed IPv6 packet");
                            continue;
                        }
                    },
                    _ => {
                        tracing::error!(?data, "smoltcp emitted a non-IP packet");
                        continue;
                    }
                };
                let Some(peer_manager) = peer_manager.upgrade() else {
                    tracing::debug!("smoltcp-to-peer bridge lost PeerManager");
                    return;
                };
                if let Err(error) = peer_manager
                    .send_msg_by_ip(ZCPacket::new_with_payload(&data), destination, false)
                    .await
                {
                    tracing::error!(?error, "deliver smoltcp packet to peer failed");
                }
            }
            tracing::debug!("smoltcp-to-peer bridge stopped");
        });

        // A fixed seed replays IP IDs after the last consumer closes and the
        // stack is recreated, potentially reusing a remote shallow-cache route.
        let interface_config = Self::interface_config(rand::random());
        let mut ip_cidrs: Vec<IpCidr> = Vec::with_capacity(2);
        let mut gateways: Vec<IpAddress> = Vec::with_capacity(2);
        if let Some(v4) = ipv4_addr {
            ip_cidrs.push(IpCidr::new(
                IpAddress::Ipv4(v4.address()),
                v4.network_length(),
            ));
            gateways.push(IpAddress::Ipv4(v4.address()));
        }
        if let Some(v6) = ipv6_addr {
            ip_cidrs.push(IpCidr::new(
                IpAddress::Ipv6(v6.address()),
                v6.network_length(),
            ));
            gateways.push(IpAddress::Ipv6(v6.address()));
        }
        let primary_cidr = ip_cidrs.remove(0);
        let net_config = NetConfig::new(
            interface_config,
            primary_cidr,
            gateways,
            Some(BufferSize {
                tcp_rx_size: 1024 * 128,
                tcp_tx_size: 1024 * 128,
                udp_rx_size: 1024 * 128,
                udp_tx_size: 1024 * 128,
                udp_rx_meta_size: 128,
                udp_tx_meta_size: 128,
            }),
        )
        .with_extra_ip_addrs(ip_cidrs);
        let net = Net::new(device, net_config);

        let forward_tasks = Arc::new(std::sync::Mutex::new(forward_tasks));
        forward_tasks.lock().unwrap().spawn(reap_joinset_background(
            Arc::downgrade(&forward_tasks),
            "SmoltcpPlane",
        ));

        Self {
            ipv4_addr,
            ipv6_addr,
            net: Arc::new(net),
            generation: DataPlaneIoGuard::new(),
            _forward_tasks: forward_tasks,
        }
    }

    pub(super) fn interface_config(random_seed: u64) -> smoltcp::iface::Config {
        let mut config = smoltcp::iface::Config::new(smoltcp::wire::HardwareAddress::Ip);
        config.random_seed = random_seed;
        config
    }

    pub(super) fn lease(&self) -> DataPlaneIoGuard {
        self.generation.clone()
    }

    pub(super) fn close(&self, kind: DataPlaneErrorKind) {
        self.generation.close(kind);
    }
}

impl Drop for SmoltcpPlane {
    fn drop(&mut self) {
        self.close(DataPlaneErrorKind::HandleClosed);
    }
}
