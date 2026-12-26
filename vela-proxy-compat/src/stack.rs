//! On-demand `smoltcp` L3->L4 TCP terminator for external proxy outbounds (`proxy-compat` feature).
//!
//! Only receives raw IPv4/IPv6 packets whose routing decision targets an `External` (or non-Linux
//! `Direct` fallback) outbound. Restores original domains from `DnsRouter` (FakeIP / reverse map),
//! dials `ExternalOutboundDialer`, and pushes L3 return packets back via the supplied TX channel.

use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Arc;
use std::time::Duration;

use smoltcp::iface::{Config as IfaceConfig, Interface, SocketHandle, SocketSet};
use smoltcp::phy::{Device, DeviceCapabilities, Medium, RxToken, TxToken};
use smoltcp::socket::tcp::{self, State as TcpState};
use smoltcp::time::Instant as SmolInstant;
use smoltcp::wire::{HardwareAddress, IpAddress, IpCidr, IpEndpoint};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::mpsc;
use vela_routing::{DnsRouter, ExternalOutboundConfig};

use crate::outbound::{ExternalOutboundDialer, TargetAddr};

#[derive(Clone, Debug)]
pub struct CompatStackConfig {
    pub mtu: usize,
    pub max_tcp_sockets: usize,
}

impl Default for CompatStackConfig {
    fn default() -> Self {
        Self {
            mtu: 1500,
            max_tcp_sockets: 512,
        }
    }
}

pub enum CompatOutboundTarget {
    Direct,
    External(ExternalOutboundConfig),
}

struct InboundPacketJob {
    packet: Vec<u8>,
    target: CompatOutboundTarget,
}

pub struct CompatNetStack {
    tx_in: mpsc::Sender<InboundPacketJob>,
}

impl CompatNetStack {
    /// Spawn the on-demand `smoltcp` L3->L4 worker loop.
    pub fn spawn(
        cfg: CompatStackConfig,
        dns: Arc<DnsRouter>,
        tx_return_to_tun: mpsc::Sender<Vec<u8>>,
    ) -> Self {
        let (tx_in, rx_in) = mpsc::channel(2048);
        tokio::spawn(run_stack_loop(cfg, dns, rx_in, tx_return_to_tun));
        Self { tx_in }
    }

    pub fn try_feed_packet(&self, packet: Vec<u8>, target: CompatOutboundTarget) -> bool {
        self.tx_in
            .try_send(InboundPacketJob { packet, target })
            .is_ok()
    }
}

struct VirtualIpDevice {
    mtu: usize,
    rx_queue: VecDeque<Vec<u8>>,
    tx_out: mpsc::Sender<Vec<u8>>,
}

struct VecRxToken(Vec<u8>);
impl RxToken for VecRxToken {
    fn consume<R, F>(self, f: F) -> R
    where
        F: FnOnce(&[u8]) -> R,
    {
        f(&self.0)
    }
}

struct ChannelTxToken(mpsc::Sender<Vec<u8>>);
impl TxToken for ChannelTxToken {
    fn consume<R, F>(self, len: usize, f: F) -> R
    where
        F: FnOnce(&mut [u8]) -> R,
    {
        let mut buf = vec![0u8; len];
        let r = f(&mut buf);
        let _ = self.0.try_send(buf);
        r
    }
}

impl Device for VirtualIpDevice {
    type RxToken<'a> = VecRxToken where Self: 'a;
    type TxToken<'a> = ChannelTxToken where Self: 'a;

    fn receive(&mut self, _timestamp: SmolInstant) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
        let pkt = self.rx_queue.pop_front()?;
        Some((VecRxToken(pkt), ChannelTxToken(self.tx_out.clone())))
    }

    fn transmit(&mut self, _timestamp: SmolInstant) -> Option<Self::TxToken<'_>> {
        Some(ChannelTxToken(self.tx_out.clone()))
    }

    fn capabilities(&self) -> DeviceCapabilities {
        let mut caps = DeviceCapabilities::default();
        caps.medium = Medium::Ip;
        caps.max_transmission_unit = self.mtu;
        caps
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
struct TcpTuple {
    src: IpAddr,
    dst: IpAddr,
    src_port: u16,
    dst_port: u16,
}

struct ActiveTcpRelay {
    handle: SocketHandle,
    to_remote: mpsc::Sender<Vec<u8>>,
    from_remote: mpsc::Receiver<Vec<u8>>,
    pending_write: Vec<u8>,
    pending_pos: usize,
    remote_closed_at: Option<std::time::Instant>,
}

async fn run_stack_loop(
    cfg: CompatStackConfig,
    dns: Arc<DnsRouter>,
    mut rx_in: mpsc::Receiver<InboundPacketJob>,
    tx_return: mpsc::Sender<Vec<u8>>,
) {
    let mut device = VirtualIpDevice {
        mtu: cfg.mtu,
        rx_queue: VecDeque::new(),
        tx_out: tx_return,
    };
    let mut iface_cfg = IfaceConfig::new(HardwareAddress::Ip);
    iface_cfg.random_seed = rand::random();
    let mut iface = Interface::new(iface_cfg, &mut device, SmolInstant::now());
    iface.set_any_ip(true);
    iface.update_ip_addrs(|addrs| {
        let _ = addrs.push(IpCidr::new(IpAddress::v4(0, 0, 0, 1), 0));
        let _ = addrs.push(IpCidr::new(
            IpAddress::Ipv6(Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 1)),
            0,
        ));
    });
    let _ = iface.routes_mut().add_default_ipv4_route(Ipv4Addr::new(0, 0, 0, 1));
    let _ = iface
        .routes_mut()
        .add_default_ipv6_route(Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 1));

    let mut sockets = SocketSet::new(vec![]);
    let mut relays: HashMap<TcpTuple, ActiveTcpRelay> = HashMap::new();
    let mut tick = tokio::time::interval(Duration::from_millis(2));

    let handle_job = |job: InboundPacketJob,
                      device: &mut VirtualIpDevice,
                      sockets: &mut SocketSet<'_>,
                      relays: &mut HashMap<TcpTuple, ActiveTcpRelay>| {
        if let Some((tuple, is_syn)) = parse_tcp_syn(&job.packet) {
            if is_syn && !relays.contains_key(&tuple) && relays.len() < cfg.max_tcp_sockets {
                let rx_buf = tcp::SocketBuffer::new(vec![0u8; 64 * 1024]);
                let tx_buf = tcp::SocketBuffer::new(vec![0u8; 64 * 1024]);
                let mut sock = tcp::Socket::new(rx_buf, tx_buf);
                let local_ep = IpEndpoint::new(to_smol_ip(tuple.dst), tuple.dst_port);
                if sock.listen(local_ep).is_ok() {
                    let handle = sockets.add(sock);
                    let (to_remote_tx, to_remote_rx) = mpsc::channel::<Vec<u8>>(128);
                    let (from_remote_tx, from_remote_rx) = mpsc::channel::<Vec<u8>>(128);
                    let target_addr = match dns.lookup_domain_by_ip(tuple.dst) {
                        Some(domain) => TargetAddr::Domain(domain, tuple.dst_port),
                        None => TargetAddr::Ip(tuple.dst, tuple.dst_port),
                    };
                    spawn_outbound_relay(job.target, target_addr, to_remote_rx, from_remote_tx);
                    relays.insert(
                        tuple,
                        ActiveTcpRelay {
                            handle,
                            to_remote: to_remote_tx,
                            from_remote: from_remote_rx,
                            pending_write: Vec::new(),
                            pending_pos: 0,
                            remote_closed_at: None,
                        },
                    );
                }
            }
        }
        device.rx_queue.push_back(job.packet);
    };

    loop {
        tokio::select! {
            maybe_job = rx_in.recv() => {
                let Some(job) = maybe_job else { break; };
                handle_job(job, &mut device, &mut sockets, &mut relays);
                // Drain burst while preserving SYN listener registration for concurrent flows.
                while device.rx_queue.len() < 64 {
                    let Ok(more) = rx_in.try_recv() else { break; };
                    handle_job(more, &mut device, &mut sockets, &mut relays);
                }
            }
            _ = tick.tick() => {}
        }

        let now = SmolInstant::now();
        iface.poll(now, &mut device, &mut sockets);

        // Pump bidirectional data between smoltcp sockets and async outbound dialer tasks.
        let mut dead = Vec::new();
        for (&tuple, relay) in relays.iter_mut() {
            let sock = sockets.get_mut::<tcp::Socket>(relay.handle);
            if sock.can_recv() {
                let mut data = Vec::new();
                let _ = sock.recv(|chunk| {
                    data.extend_from_slice(chunk);
                    (chunk.len(), ())
                });
                if !data.is_empty() && relay.to_remote.try_send(data).is_err() {
                    sock.abort();
                }
            }
            if sock.can_send() {
                if relay.pending_pos < relay.pending_write.len() {
                    if let Ok(sent) = sock.send_slice(&relay.pending_write[relay.pending_pos..]) {
                        relay.pending_pos += sent;
                        if relay.pending_pos == relay.pending_write.len() {
                            relay.pending_write.clear();
                            relay.pending_pos = 0;
                        }
                    }
                }
                while relay.pending_write.is_empty() && sock.can_send() {
                    match relay.from_remote.try_recv() {
                        Ok(chunk) => {
                            if let Ok(sent) = sock.send_slice(&chunk) {
                                if sent < chunk.len() {
                                    relay.pending_write = chunk;
                                    relay.pending_pos = sent;
                                }
                            }
                        }
                        Err(mpsc::error::TryRecvError::Disconnected) => {
                            if relay.remote_closed_at.is_none() {
                                relay.remote_closed_at = Some(std::time::Instant::now());
                            }
                            sock.close();
                            break;
                        }
                        Err(mpsc::error::TryRecvError::Empty) => break,
                    }
                }
            }
            if matches!(sock.state(), TcpState::Closed | TcpState::TimeWait)
                || relay
                    .remote_closed_at
                    .is_some_and(|t| t.elapsed() > Duration::from_secs(15) && sock.send_queue() == 0)
            {
                dead.push(tuple);
            }
        }
        for tuple in dead {
            if let Some(relay) = relays.remove(&tuple) {
                sockets.remove(relay.handle);
            }
        }
        iface.poll(SmolInstant::now(), &mut device, &mut sockets);
    }
}

fn spawn_outbound_relay(
    outbound: CompatOutboundTarget,
    target: TargetAddr,
    mut to_remote: mpsc::Receiver<Vec<u8>>,
    from_remote: mpsc::Sender<Vec<u8>>,
) {
    tokio::spawn(async move {
        let stream = match outbound {
            CompatOutboundTarget::Direct => ExternalOutboundDialer::dial_direct(&target).await,
            CompatOutboundTarget::External(cfg) => ExternalOutboundDialer::dial_tcp(&cfg, &target).await,
        };
        let Ok(mut stream) = stream else {
            return;
        };
        let mut rbuf = vec![0u8; 16 * 1024];
        loop {
            tokio::select! {
                maybe_tx = to_remote.recv() => {
                    match maybe_tx {
                        Some(data) => {
                            if stream.write_all(&data).await.is_err() {
                                break;
                            }
                        }
                        None => {
                            let _ = stream.shutdown().await;
                            break;
                        }
                    }
                }
                rx = stream.read(&mut rbuf) => {
                    match rx {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            if from_remote.send(rbuf[..n].to_vec()).await.is_err() {
                                break;
                            }
                        }
                    }
                }
            }
        }
    });
}

fn to_smol_ip(ip: IpAddr) -> IpAddress {
    match ip {
        IpAddr::V4(v4) => IpAddress::Ipv4(v4),
        IpAddr::V6(v6) => IpAddress::Ipv6(v6),
    }
}

fn parse_tcp_syn(pkt: &[u8]) -> Option<(TcpTuple, bool)> {
    if pkt.is_empty() {
        return None;
    }
    let (src, dst, proto, l4) = match pkt[0] >> 4 {
        4 => {
            if pkt.len() < 20 {
                return None;
            }
            let ihl = ((pkt[0] & 0x0f) as usize) * 4;
            if ihl < 20 || pkt.len() < ihl + 20 {
                return None;
            }
            (
                IpAddr::V4(Ipv4Addr::new(pkt[12], pkt[13], pkt[14], pkt[15])),
                IpAddr::V4(Ipv4Addr::new(pkt[16], pkt[17], pkt[18], pkt[19])),
                pkt[9],
                &pkt[ihl..],
            )
        }
        6 => {
            if pkt.len() < 60 {
                return None;
            }
            let mut s = [0u8; 16];
            let mut d = [0u8; 16];
            s.copy_from_slice(&pkt[8..24]);
            d.copy_from_slice(&pkt[24..40]);
            (
                IpAddr::V6(Ipv6Addr::from(s)),
                IpAddr::V6(Ipv6Addr::from(d)),
                pkt[6],
                &pkt[40..],
            )
        }
        _ => return None,
    };
    if proto != 6 {
        return None;
    }
    let src_port = u16::from_be_bytes([l4[0], l4[1]]);
    let dst_port = u16::from_be_bytes([l4[2], l4[3]]);
    let flags = l4[13];
    let is_syn = (flags & 0x02) != 0 && (flags & 0x10) == 0;
    Some((
        TcpTuple {
            src,
            dst,
            src_port,
            dst_port,
        },
        is_syn,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::TcpListener;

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

    fn build_ipv4_tcp_packet(
        src: Ipv4Addr,
        dst: Ipv4Addr,
        src_port: u16,
        dst_port: u16,
        seq: u32,
        ack: u32,
        flags: u8,
        payload: &[u8],
    ) -> Vec<u8> {
        let total_len = (40 + payload.len()) as u16;
        let mut pkt = vec![0u8; total_len as usize];
        pkt[0] = 0x45;
        pkt[2..4].copy_from_slice(&total_len.to_be_bytes());
        pkt[8] = 64;
        pkt[9] = 6;
        pkt[12..16].copy_from_slice(&src.octets());
        pkt[16..20].copy_from_slice(&dst.octets());
        let ip_csum = internet_checksum(&pkt[0..20]);
        pkt[10..12].copy_from_slice(&ip_csum.to_be_bytes());
        pkt[20..22].copy_from_slice(&src_port.to_be_bytes());
        pkt[22..24].copy_from_slice(&dst_port.to_be_bytes());
        pkt[24..28].copy_from_slice(&seq.to_be_bytes());
        pkt[28..32].copy_from_slice(&ack.to_be_bytes());
        pkt[32] = 0x50;
        pkt[33] = flags;
        pkt[34..36].copy_from_slice(&65535u16.to_be_bytes());
        pkt[40..].copy_from_slice(payload);
        let tcp_len = (20 + payload.len()) as u16;
        let mut pseudo = Vec::with_capacity(12 + tcp_len as usize);
        pseudo.extend_from_slice(&src.octets());
        pseudo.extend_from_slice(&dst.octets());
        pseudo.extend_from_slice(&[0, 6]);
        pseudo.extend_from_slice(&tcp_len.to_be_bytes());
        pseudo.extend_from_slice(&pkt[20..]);
        let tcp_csum = internet_checksum(&pseudo);
        pkt[36..38].copy_from_slice(&tcp_csum.to_be_bytes());
        pkt
    }

    #[tokio::test]
    async fn compat_stack_terminates_syn_and_relays_tcp_echo_end_to_end() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            if let Ok((mut s, _)) = listener.accept().await {
                let mut buf = [0u8; 256];
                if let Ok(n) = s.read(&mut buf).await {
                    let _ = s.write_all(&buf[..n]).await;
                }
            }
        });

        let dns = Arc::new(DnsRouter::new());
        let (tx_ret, mut rx_ret) = mpsc::channel::<Vec<u8>>(64);
        let stack = CompatNetStack::spawn(CompatStackConfig::default(), dns, tx_ret);

        let client_ip = Ipv4Addr::new(10, 144, 144, 2);
        let dst_ip = Ipv4Addr::new(127, 0, 0, 1);
        let client_port = 55123u16;

        // 1. Send SYN -> expect SYN-ACK from smoltcp
        let syn = build_ipv4_tcp_packet(client_ip, dst_ip, client_port, port, 1000, 0, 0x02, &[]);
        assert!(stack.try_feed_packet(syn, CompatOutboundTarget::Direct));

        let syn_ack = tokio::time::timeout(Duration::from_secs(2), rx_ret.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(syn_ack[33] & 0x12, 0x12, "expected SYN-ACK");
        let srv_seq = u32::from_be_bytes([syn_ack[24], syn_ack[25], syn_ack[26], syn_ack[27]]);

        // 2. Send ACK + PSH payload -> expect echoed bytes back from local TCP server!
        let ack_data = build_ipv4_tcp_packet(
            client_ip,
            dst_ip,
            client_port,
            port,
            1001,
            srv_seq.wrapping_add(1),
            0x18,
            b"vela-compat-echo",
        );
        assert!(stack.try_feed_packet(ack_data, CompatOutboundTarget::Direct));

        let mut received = Vec::new();
        let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
        while tokio::time::Instant::now() < deadline {
            if let Ok(Some(pkt)) = tokio::time::timeout(Duration::from_millis(200), rx_ret.recv()).await {
                if pkt.len() > 40 {
                    received.extend_from_slice(&pkt[40..]);
                    if received == b"vela-compat-echo" {
                        break;
                    }
                }
            }
        }
        assert_eq!(received, b"vela-compat-echo");
    }
}
