//! On-demand `smoltcp` L3->L4 TCP terminator for external proxy outbounds (`proxy-compat` feature).
//!
//! Only receives raw IPv4/IPv6 packets whose routing decision targets an `External` (or non-Linux
//! `Direct` fallback) outbound. Restores original domains from `DnsRouter` (FakeIP / reverse map),
//! dials `ExternalOutboundDialer`, and pushes L3 return packets back via the supplied TX channel.

use std::collections::{HashMap, HashSet, VecDeque};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use bytes::{Bytes, BytesMut};
use dashmap::DashSet;
use smoltcp::iface::{Config as IfaceConfig, Interface, SocketHandle, SocketSet};
use smoltcp::phy::{Checksum, Device, DeviceCapabilities, Medium, RxToken, TxToken};
use smoltcp::socket::tcp::{self, State as TcpState};
use smoltcp::time::Instant as SmolInstant;
use smoltcp::wire::{HardwareAddress, IpAddress, IpCidr, IpEndpoint};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::{Notify, mpsc};
use vela_routing::sniffer::{sniff_http_host, sniff_tls_client_hello};
use vela_routing::{
    ConnectionMeta, DnsRouter, FastPolicyDecision, FlowKey, OutboundEndpointSpec, OutboundKind,
    PolicyRouter,
};

use crate::mixed_inbound::MeshStreamDialer;
use crate::outbound::{ExternalOutboundDialer, TargetAddr};

#[cfg(any(target_os = "android", target_os = "ios"))]
const DEFAULT_TCP_WINDOW_BYTES: usize = 512 * 1024;
#[cfg(not(any(target_os = "android", target_os = "ios")))]
const DEFAULT_TCP_WINDOW_BYTES: usize = 512 * 1024;

/// Maximum bytes pushed into a single TCP socket per fair-scheduling round when multiple
/// flows are active simultaneously (prevents bulk streams from starving TLS handshakes).
const FAIR_QUANTUM_BYTES: usize = 64 * 1024;
/// Flows that have transferred fewer bytes than this threshold are prioritized ahead of bulk
/// transfers (analogous to Linux `sch_fq` initial flow allowance / `mipstack` DRR).
const SHORT_FLOW_PRIORITY_BYTES: u64 = 32 * 1024;
/// Global override for the active TUN MTU (0 = use per-stack configured MTU).
static GLOBAL_TUN_MTU_OVERRIDE: AtomicUsize = AtomicUsize::new(0);

/// Update the active TUN MTU across all running `CompatNetStack` loops (e.g. switching between
/// pure-proxy MTU 9000 and dual-plane Mesh MTU <= 1300 on mobile).
pub fn set_global_tun_mtu(mtu: Option<usize>) {
    let v = mtu.map(|m| m.clamp(1280, 9000)).unwrap_or(0);
    GLOBAL_TUN_MTU_OVERRIDE.store(v, Ordering::Relaxed);
}

#[derive(Clone, Debug)]
pub struct CompatStackConfig {
    pub mtu: usize,
    pub max_tcp_sockets: usize,
    pub tcp_window_bytes: usize,
    /// Optional headroom bytes reserved before the IP packet inside returned `BytesMut` buffers
    /// so callers (e.g. `HostPacket::from_nic_bytes_mut`) can forward to TUN with zero copy.
    pub tx_headroom: usize,
}

impl Default for CompatStackConfig {
    fn default() -> Self {
        Self {
            mtu: 1500,
            max_tcp_sockets: 512,
            tcp_window_bytes: DEFAULT_TCP_WINDOW_BYTES,
            tx_headroom: 0,
        }
    }
}

#[derive(Clone)]
pub enum CompatOutboundTarget {
    Direct,
    External(Arc<OutboundEndpointSpec>),
    Native(Arc<OutboundEndpointSpec>),
    Mesh,
    LocalDns,
}

struct InboundPacketJob {
    packet: Bytes,
    target: CompatOutboundTarget,
}

/// Maximum time to wait for client-first TLS ClientHello / HTTP Host payload when sniffing a
/// domain-less TCP flow (`reverse_mapping` miss / cached OS DNS) before falling back to the
/// SYN-time routing decision (keeps server-speaks-first protocols like SSH/SMTP working cleanly).
const SNIFF_INITIAL_PAYLOAD_TIMEOUT: Duration = Duration::from_millis(100);
/// Upper bound for buffering a fragmented TLS ClientHello record during initial SNI sniff.
const SNIFF_MAX_BUFFER_BYTES: usize = 8 * 1024;

pub struct CompatNetStack {
    tx_in: mpsc::Sender<InboundPacketJob>,
    mtu: Arc<AtomicUsize>,
    active_tuples: Arc<DashSet<TcpTuple>>,
}

impl CompatNetStack {
    /// Spawn the on-demand `smoltcp` L3->L4 worker loop.
    pub fn spawn(
        cfg: CompatStackConfig,
        dns: Arc<DnsRouter>,
        tx_return_to_tun: mpsc::Sender<BytesMut>,
    ) -> Self {
        Self::spawn_with_router(cfg, dns, None, tx_return_to_tun)
    }

    /// Spawn the on-demand `smoltcp` worker loop with optional `PolicyRouter` for lock-free
    /// `tx_bytes`/`rx_bytes` and active connection tracking.
    pub fn spawn_with_router(
        cfg: CompatStackConfig,
        dns: Arc<DnsRouter>,
        router: Option<Arc<PolicyRouter>>,
        tx_return_to_tun: mpsc::Sender<BytesMut>,
    ) -> Self {
        Self::spawn_with_dialer(cfg, dns, router, None, tx_return_to_tun)
    }

    /// Spawn the on-demand `smoltcp` worker loop with optional `PolicyRouter` and in-process
    /// `MeshStreamDialer` (`dial_native` for Native v2 Inline-L4 and `dial_mesh` for Mesh targets).
    pub fn spawn_with_dialer(
        cfg: CompatStackConfig,
        dns: Arc<DnsRouter>,
        router: Option<Arc<PolicyRouter>>,
        mesh_dialer: Option<Arc<dyn MeshStreamDialer>>,
        tx_return_to_tun: mpsc::Sender<BytesMut>,
    ) -> Self {
        let (tx_in, rx_in) = mpsc::channel(4096);
        let mtu = Arc::new(AtomicUsize::new(cfg.mtu.clamp(1280, 9000)));
        let active_tuples = Arc::new(DashSet::new());
        let loop_mtu = Arc::clone(&mtu);
        let loop_active = Arc::clone(&active_tuples);
        tokio::spawn(run_stack_loop(
            cfg,
            loop_mtu,
            loop_active,
            dns,
            router,
            mesh_dialer,
            rx_in,
            tx_return_to_tun,
        ));
        Self {
            tx_in,
            mtu,
            active_tuples,
        }
    }

    /// Dynamically update the stack MTU to match the active TUN interface MTU.
    pub fn set_mtu(&self, mtu: usize) {
        self.mtu.store(mtu.clamp(1280, 9000), Ordering::Relaxed);
    }

    /// Return `true` when this `CompatNetStack` already owns an active TCP relay for the 4-tuple.
    #[inline]
    pub fn has_tcp_relay(&self, src: IpAddr, dst: IpAddr, src_port: u16, dst_port: u16) -> bool {
        self.active_tuples.contains(&TcpTuple {
            src,
            dst,
            src_port,
            dst_port,
        })
    }

    pub fn try_feed_packet(&self, packet: Vec<u8>, target: CompatOutboundTarget) -> bool {
        self.try_feed_bytes(Bytes::from(packet), target)
    }

    pub fn try_feed_bytes(&self, packet: Bytes, target: CompatOutboundTarget) -> bool {
        let inserted_syn = parse_tcp_syn(&packet)
            .and_then(|(t, is_syn)| is_syn.then_some(t))
            .filter(|t| self.active_tuples.insert(*t));
        if self
            .tx_in
            .try_send(InboundPacketJob { packet, target })
            .is_ok()
        {
            true
        } else {
            if let Some(t) = inserted_syn {
                self.active_tuples.remove(&t);
            }
            false
        }
    }
}

struct VirtualIpDevice {
    mtu: Arc<AtomicUsize>,
    headroom: usize,
    rx_queue: VecDeque<Bytes>,
    tx_overflow: Arc<parking_lot::Mutex<VecDeque<BytesMut>>>,
    tx_out: mpsc::Sender<BytesMut>,
}

struct BytesRxToken(Bytes);
impl RxToken for BytesRxToken {
    fn consume<R, F>(self, f: F) -> R
    where
        F: FnOnce(&[u8]) -> R,
    {
        f(&self.0)
    }
}

struct ChannelTxToken {
    headroom: usize,
    tx_out: mpsc::Sender<BytesMut>,
    overflow: Arc<parking_lot::Mutex<VecDeque<BytesMut>>>,
}
impl TxToken for ChannelTxToken {
    fn consume<R, F>(self, len: usize, f: F) -> R
    where
        F: FnOnce(&mut [u8]) -> R,
    {
        let total = self.headroom + len;
        let mut buf = BytesMut::with_capacity(total);
        buf.resize(total, 0);
        let r = f(&mut buf[self.headroom..total]);
        // Preserve packet ordering and avoid silent drop during bursts.
        let mut ov = self.overflow.lock();
        if ov.is_empty() {
            match self.tx_out.try_send(buf) {
                Ok(()) => {}
                Err(mpsc::error::TrySendError::Full(pkt)) => {
                    if ov.len() < 4096 {
                        ov.push_back(pkt);
                    }
                }
                Err(mpsc::error::TrySendError::Closed(_)) => {}
            }
        } else if ov.len() < 4096 {
            ov.push_back(buf);
        }
        r
    }
}

impl VirtualIpDevice {
    fn drain_tx_overflow(&self) {
        let mut ov = self.tx_overflow.lock();
        while let Some(pkt) = ov.pop_front() {
            match self.tx_out.try_send(pkt) {
                Ok(()) => {}
                Err(mpsc::error::TrySendError::Full(pkt)) => {
                    ov.push_front(pkt);
                    break;
                }
                Err(mpsc::error::TrySendError::Closed(_)) => {
                    ov.clear();
                    break;
                }
            }
        }
    }

    fn has_tx_overflow(&self) -> bool {
        !self.tx_overflow.lock().is_empty()
    }

    #[inline]
    fn effective_mtu(&self) -> usize {
        let global_mtu = GLOBAL_TUN_MTU_OVERRIDE.load(Ordering::Relaxed);
        if (1280..=9000).contains(&global_mtu) {
            global_mtu
        } else {
            self.mtu.load(Ordering::Relaxed).clamp(1280, 9000)
        }
    }
}

fn build_smoltcp_interface(device: &mut VirtualIpDevice) -> Interface {
    let mut iface_cfg = IfaceConfig::new(HardwareAddress::Ip);
    iface_cfg.random_seed = rand::random();
    let mut iface = Interface::new(iface_cfg, device, SmolInstant::now());
    iface.set_any_ip(true);
    iface.update_ip_addrs(|addrs| {
        let _ = addrs.push(IpCidr::new(IpAddress::v4(0, 0, 0, 1), 0));
        let _ = addrs.push(IpCidr::new(
            IpAddress::Ipv6(Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 1)),
            0,
        ));
    });
    let _ = iface
        .routes_mut()
        .add_default_ipv4_route(Ipv4Addr::new(0, 0, 0, 1));
    let _ = iface
        .routes_mut()
        .add_default_ipv6_route(Ipv6Addr::new(0, 0, 0, 0, 0, 0, 0, 1));
    iface
}

impl Device for VirtualIpDevice {
    type RxToken<'a>
        = BytesRxToken
    where
        Self: 'a;
    type TxToken<'a>
        = ChannelTxToken
    where
        Self: 'a;

    fn receive(
        &mut self,
        _timestamp: SmolInstant,
    ) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
        let pkt = self.rx_queue.pop_front()?;
        Some((
            BytesRxToken(pkt),
            ChannelTxToken {
                headroom: self.headroom,
                tx_out: self.tx_out.clone(),
                overflow: Arc::clone(&self.tx_overflow),
            },
        ))
    }

    fn transmit(&mut self, _timestamp: SmolInstant) -> Option<Self::TxToken<'_>> {
        // Apply true backpressure when the outbound channel to TUN is saturated so smoltcp
        // retains segments inside its TCP tx_buffer instead of overflowing and dropping packets.
        if self.tx_out.capacity() == 0 || !self.tx_overflow.lock().is_empty() {
            return None;
        }
        Some(ChannelTxToken {
            headroom: self.headroom,
            tx_out: self.tx_out.clone(),
            overflow: Arc::clone(&self.tx_overflow),
        })
    }

    fn capabilities(&self) -> DeviceCapabilities {
        let mut caps = DeviceCapabilities::default();
        caps.medium = Medium::Ip;
        caps.max_transmission_unit = self.effective_mtu();
        // Packets arrive from the local kernel TUN interface (already checksummed/validated in memory).
        // Skip redundant inbound software checksum verification while still generating outbound checksums.
        caps.checksum.ipv4 = Checksum::Tx;
        caps.checksum.tcp = Checksum::Tx;
        caps.checksum.udp = Checksum::Tx;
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

struct ReadyRelayQueue {
    tuples: parking_lot::Mutex<Vec<TcpTuple>>,
    notify: Notify,
}

impl ReadyRelayQueue {
    fn new() -> Self {
        Self {
            tuples: parking_lot::Mutex::new(Vec::with_capacity(64)),
            notify: Notify::new(),
        }
    }

    #[inline]
    fn push(&self, tuple: TcpTuple) {
        self.tuples.lock().push(tuple);
        self.notify.notify_one();
    }

    #[inline]
    fn drain_into(&self, dst: &mut Vec<TcpTuple>) {
        let mut g = self.tuples.lock();
        if !g.is_empty() {
            dst.append(&mut *g);
        }
    }
}

struct ActiveTcpRelay {
    handle: SocketHandle,
    to_remote: Option<mpsc::Sender<Bytes>>,
    from_remote: mpsc::Receiver<Bytes>,
    pending_write: Bytes,
    downlink_bytes: u64,
    remote_closed_at: Option<Instant>,
    ready_queued: Arc<AtomicBool>,
    abort_on_disconnect: Arc<AtomicBool>,
}

#[allow(clippy::too_many_arguments)]
async fn run_stack_loop(
    cfg: CompatStackConfig,
    mtu: Arc<AtomicUsize>,
    active_tuples: Arc<DashSet<TcpTuple>>,
    dns: Arc<DnsRouter>,
    router: Option<Arc<PolicyRouter>>,
    mesh_dialer: Option<Arc<dyn MeshStreamDialer>>,
    mut rx_in: mpsc::Receiver<InboundPacketJob>,
    tx_return: mpsc::Sender<BytesMut>,
) {
    let mut device = VirtualIpDevice {
        mtu,
        headroom: cfg.tx_headroom,
        rx_queue: VecDeque::new(),
        tx_overflow: Arc::new(parking_lot::Mutex::new(VecDeque::new())),
        tx_out: tx_return,
    };
    let mut active_iface_mtu = device.effective_mtu();
    let mut iface = build_smoltcp_interface(&mut device);

    let mut sockets = SocketSet::new(vec![]);
    let mut relays: HashMap<TcpTuple, ActiveTcpRelay> = HashMap::new();
    let ready_queue = Arc::new(ReadyRelayQueue::new());
    let tcp_win = cfg.tcp_window_bytes.max(64 * 1024);

    let mut dirty_set: HashSet<TcpTuple> = HashSet::with_capacity(64);
    let mut dirty_ordered: Vec<TcpTuple> = Vec::with_capacity(64);
    let mut ready_buf: Vec<TcpTuple> = Vec::with_capacity(64);
    let mut dead: Vec<TcpTuple> = Vec::with_capacity(16);
    let mut uplink_scratch = BytesMut::with_capacity(32 * 1024);
    let mut last_full_sweep = Instant::now();
    let mut more_fair_work = false;
    let mut tx_was_backpressured = false;

    let handle_job = |job: InboundPacketJob,
                      device: &mut VirtualIpDevice,
                      sockets: &mut SocketSet<'_>,
                      relays: &mut HashMap<TcpTuple, ActiveTcpRelay>,
                      dirty_set: &mut HashSet<TcpTuple>| {
        if let Some((tuple, is_syn)) = parse_tcp_syn(&job.packet) {
            if is_syn && !relays.contains_key(&tuple) && relays.len() < cfg.max_tcp_sockets {
                let rx_buf = tcp::SocketBuffer::new(vec![0u8; tcp_win]);
                let tx_buf = tcp::SocketBuffer::new(vec![0u8; tcp_win]);
                let mut sock = tcp::Socket::new(rx_buf, tx_buf);
                sock.set_nagle_enabled(false);
                // Disable smoltcp's 10ms delayed ACK on local TUN loopback so handshakes and
                // small request/response turns never stall waiting for ACK timers.
                sock.set_ack_delay(None);
                let local_ep = IpEndpoint::new(to_smol_ip(tuple.dst), tuple.dst_port);
                if sock.listen(local_ep).is_ok() {
                    let handle = sockets.add(sock);
                    let (to_remote_tx, to_remote_rx) = mpsc::channel::<Bytes>(128);
                    let (from_remote_tx, from_remote_rx) = mpsc::channel::<Bytes>(128);
                    let ready_queued = Arc::new(AtomicBool::new(false));
                    let abort_on_disconnect = Arc::new(AtomicBool::new(false));
                    let (target_addr, real_dst_ip) =
                        if matches!(job.target, CompatOutboundTarget::LocalDns) {
                            (TargetAddr::Ip(tuple.dst, tuple.dst_port), None)
                        } else {
                            let is_fakeip = dns
                                .fakeip_pool()
                                .is_some_and(|pool| pool.contains(tuple.dst));
                            let addr = match dns.lookup_domain_by_ip(tuple.dst) {
                                Some(domain) => TargetAddr::Domain(domain, tuple.dst_port),
                                None => TargetAddr::Ip(tuple.dst, tuple.dst_port),
                            };
                            (addr, (!is_fakeip).then_some(tuple.dst))
                        };
                    spawn_outbound_relay(
                        tuple,
                        job.target,
                        target_addr,
                        real_dst_ip,
                        Arc::clone(&dns),
                        router.clone(),
                        mesh_dialer.clone(),
                        to_remote_rx,
                        from_remote_tx,
                        Arc::clone(&ready_queue),
                        Arc::clone(&ready_queued),
                        Arc::clone(&abort_on_disconnect),
                    );
                    active_tuples.insert(tuple);
                    relays.insert(
                        tuple,
                        ActiveTcpRelay {
                            handle,
                            to_remote: Some(to_remote_tx),
                            from_remote: from_remote_rx,
                            pending_write: Bytes::new(),
                            downlink_bytes: 0,
                            remote_closed_at: None,
                            ready_queued,
                            abort_on_disconnect,
                        },
                    );
                } else {
                    active_tuples.remove(&tuple);
                }
            } else if is_syn && !relays.contains_key(&tuple) {
                active_tuples.remove(&tuple);
            }
            dirty_set.insert(tuple);
        }
        device.rx_queue.push_back(job.packet);
    };

    loop {
        device.drain_tx_overflow();
        let tx_backpressured = device.has_tx_overflow() || device.tx_out.capacity() == 0;
        let mut timer_fired = false;
        let mut need_egress_poll = tx_was_backpressured && !tx_backpressured;
        tx_was_backpressured = tx_backpressured;

        // Pure event-driven wait:
        // - Zero wakeups (0 Hz) when idle with no active relays.
        // - Instant wakeup via `tx_out.reserve()` when downstream TUN frees capacity (no 1ms spin).
        // - Instant O(ready) wakeup via `ready_queue` when any remote proxy produces downlink bytes.
        // - Immediate non-blocking yield when fair-scheduling quantum paused an active flow.
        if relays.is_empty() && device.rx_queue.is_empty() && !tx_backpressured {
            more_fair_work = false;
            let Some(job) = rx_in.recv().await else {
                break;
            };
            handle_job(job, &mut device, &mut sockets, &mut relays, &mut dirty_set);
            while device.rx_queue.len() < 128 {
                let Ok(more) = rx_in.try_recv() else {
                    break;
                };
                handle_job(more, &mut device, &mut sockets, &mut relays, &mut dirty_set);
            }
        } else if more_fair_work && !tx_backpressured {
            more_fair_work = false;
            tokio::task::consume_budget().await;
            while device.rx_queue.len() < 128 {
                let Ok(more) = rx_in.try_recv() else {
                    break;
                };
                handle_job(more, &mut device, &mut sockets, &mut relays, &mut dirty_set);
            }
        } else if tx_backpressured {
            let tx_wait = device.tx_out.clone();
            tokio::select! {
                biased;
                res = tx_wait.reserve() => {
                    match res {
                        Ok(permit) => {
                            drop(permit);
                            device.drain_tx_overflow();
                            need_egress_poll = true;
                        }
                        Err(_) => break,
                    }
                    while device.rx_queue.len() < 128 {
                        let Ok(more) = rx_in.try_recv() else { break; };
                        handle_job(more, &mut device, &mut sockets, &mut relays, &mut dirty_set);
                    }
                }
                maybe_job = rx_in.recv() => {
                    let Some(job) = maybe_job else { break; };
                    handle_job(job, &mut device, &mut sockets, &mut relays, &mut dirty_set);
                    while device.rx_queue.len() < 128 {
                        let Ok(more) = rx_in.try_recv() else { break; };
                        handle_job(more, &mut device, &mut sockets, &mut relays, &mut dirty_set);
                    }
                }
            }
        } else {
            let poll_wait = iface
                .poll_delay(SmolInstant::now(), &sockets)
                .map(|d| Duration::from_micros(d.total_micros()))
                .unwrap_or_else(|| Duration::from_secs(5));
            tokio::select! {
                biased;
                maybe_job = rx_in.recv() => {
                    let Some(job) = maybe_job else { break; };
                    handle_job(job, &mut device, &mut sockets, &mut relays, &mut dirty_set);
                    while device.rx_queue.len() < 128 {
                        let Ok(more) = rx_in.try_recv() else { break; };
                        handle_job(more, &mut device, &mut sockets, &mut relays, &mut dirty_set);
                    }
                }
                _ = ready_queue.notify.notified() => {
                    while device.rx_queue.len() < 128 {
                        let Ok(more) = rx_in.try_recv() else { break; };
                        handle_job(more, &mut device, &mut sockets, &mut relays, &mut dirty_set);
                    }
                }
                _ = tokio::time::sleep(poll_wait) => {
                    timer_fired = true;
                }
            }
        }

        // smoltcp caches `Device::capabilities()` inside `Interface::new()`. Rebuild the stateless
        // IP interface whenever the active TUN MTU changes (e.g. pure-proxy 9000 <-> dual-plane 1300)
        // so TCP MSS negotiation and egress segmentation match the live TUN MTU immediately.
        let desired_iface_mtu = device.effective_mtu();
        if desired_iface_mtu != active_iface_mtu {
            iface = build_smoltcp_interface(&mut device);
            active_iface_mtu = desired_iface_mtu;
        }

        let now = SmolInstant::now();
        iface.poll(now, &mut device, &mut sockets);
        device.drain_tx_overflow();

        // Collect all relays signaled by async outbound tasks in O(ready).
        ready_buf.clear();
        ready_queue.drain_into(&mut ready_buf);
        for tuple in ready_buf.drain(..) {
            dirty_set.insert(tuple);
        }

        // Periodically (or on smoltcp timer tick) include all sockets so closed/retransmit states GC promptly.
        let do_full_sweep = timer_fired || last_full_sweep.elapsed() >= Duration::from_secs(1);
        if do_full_sweep {
            last_full_sweep = Instant::now();
            dirty_set.extend(relays.keys().copied());
        }

        // Prioritize short/handshake flows ahead of bulk transfers and enforce per-round byte
        // quantum when multiple relays are active (prevents bulk streams from starving TLS/RPC).
        dirty_ordered.clear();
        dirty_ordered.extend(dirty_set.drain());
        let multi_flow = relays.len() > 1;
        if multi_flow && dirty_ordered.len() > 1 {
            dirty_ordered.sort_by_key(|t| {
                let bytes = relays.get(t).map(|r| r.downlink_bytes).unwrap_or(u64::MAX);
                (bytes >= SHORT_FLOW_PRIORITY_BYTES, bytes)
            });
        }

        // Pump ONLY dirty/ready sockets instead of linearly scanning every idle connection.
        dead.clear();
        let mut still_pending_write: Vec<TcpTuple> = Vec::new();
        for tuple in dirty_ordered.drain(..) {
            let Some(relay) = relays.get_mut(&tuple) else {
                continue;
            };
            relay.ready_queued.store(false, Ordering::Release);
            let sock = sockets.get_mut::<tcp::Socket>(relay.handle);
            // Uplink: apply natural TCP window backpressure instead of aborting on channel full.
            if relay.to_remote.is_some() {
                let mut remote_closed = false;
                if sock.can_recv() {
                    if let Some(to_remote) = relay.to_remote.as_ref() {
                        match to_remote.try_reserve() {
                            Ok(permit) => {
                                uplink_scratch.clear();
                                let _ = sock.recv(|chunk| {
                                    uplink_scratch.extend_from_slice(chunk);
                                    (chunk.len(), ())
                                });
                                if !uplink_scratch.is_empty() {
                                    permit.send(uplink_scratch.split().freeze());
                                    need_egress_poll = true;
                                }
                            }
                            Err(mpsc::error::TrySendError::Closed(())) => {
                                remote_closed = true;
                                sock.close();
                                need_egress_poll = true;
                            }
                            Err(mpsc::error::TrySendError::Full(())) => {}
                        }
                    }
                }
                // Propagate client half-close (FIN received) upstream once all buffered RX
                // bytes have been forwarded so remote servers waiting on EOF can respond.
                if remote_closed
                    || (matches!(
                        sock.state(),
                        TcpState::CloseWait
                            | TcpState::Closing
                            | TcpState::LastAck
                            | TcpState::TimeWait
                            | TcpState::Closed
                    ) && !sock.can_recv()
                        && sock.recv_queue() == 0)
                {
                    relay.to_remote = None;
                }
            }
            let quantum_limit = if multi_flow {
                FAIR_QUANTUM_BYTES
            } else {
                usize::MAX
            };
            let mut pushed_this_round = 0usize;
            if sock.can_send() {
                if !relay.pending_write.is_empty() {
                    let take = relay.pending_write.len().min(quantum_limit);
                    if let Ok(sent) = sock.send_slice(&relay.pending_write[..take]) {
                        if sent > 0 {
                            let _ = relay.pending_write.split_to(sent);
                            relay.downlink_bytes = relay.downlink_bytes.saturating_add(sent as u64);
                            pushed_this_round += sent;
                            need_egress_poll = true;
                        }
                    }
                }
                while relay.pending_write.is_empty()
                    && sock.can_send()
                    && pushed_this_round < quantum_limit
                {
                    match relay.from_remote.try_recv() {
                        Ok(mut chunk) => {
                            let budget = quantum_limit.saturating_sub(pushed_this_round);
                            let take = chunk.len().min(budget);
                            if let Ok(sent) = sock.send_slice(&chunk[..take]) {
                                if sent > 0 {
                                    relay.downlink_bytes =
                                        relay.downlink_bytes.saturating_add(sent as u64);
                                    pushed_this_round += sent;
                                    need_egress_poll = true;
                                }
                                if sent < chunk.len() {
                                    let _ = chunk.split_to(sent);
                                    relay.pending_write = chunk;
                                }
                            }
                        }
                        Err(mpsc::error::TryRecvError::Disconnected) => {
                            if relay.remote_closed_at.is_none() {
                                relay.remote_closed_at = Some(Instant::now());
                            }
                            if relay.downlink_bytes == 0
                                && relay.abort_on_disconnect.load(Ordering::Acquire)
                            {
                                sock.abort();
                            } else {
                                sock.close();
                            }
                            need_egress_poll = true;
                            break;
                        }
                        Err(mpsc::error::TryRecvError::Empty) => break,
                    }
                }
            }
            if !relay.pending_write.is_empty() {
                still_pending_write.push(tuple);
                if multi_flow && pushed_this_round >= quantum_limit && sock.can_send() {
                    more_fair_work = true;
                }
            } else if !sock.can_send() && !relay.from_remote.is_empty() {
                // Socket TX buffer is momentarily full while downlink chunks remain queued in
                // `from_remote`; retain in `dirty_set` without spinning so the next ACK or
                // backpressure wakeup drains immediately instead of waiting for the 1s sweep.
                still_pending_write.push(tuple);
            } else if multi_flow && pushed_this_round >= quantum_limit && sock.can_send() {
                still_pending_write.push(tuple);
                more_fair_work = true;
            }
            if matches!(sock.state(), TcpState::Closed | TcpState::TimeWait)
                || relay.remote_closed_at.is_some_and(|t| {
                    t.elapsed() > Duration::from_secs(15) && sock.send_queue() == 0
                })
            {
                dead.push(tuple);
            }
        }
        for tuple in still_pending_write {
            dirty_set.insert(tuple);
        }
        for tuple in dead.drain(..) {
            dirty_set.remove(&tuple);
            active_tuples.remove(&tuple);
            if let Some(relay) = relays.remove(&tuple) {
                sockets.remove(relay.handle);
            }
        }
        if need_egress_poll {
            iface.poll(SmolInstant::now(), &mut device, &mut sockets);
            device.drain_tx_overflow();
        }
        if device.has_tx_overflow() || device.tx_out.capacity() == 0 {
            tx_was_backpressured = true;
        }
    }
    active_tuples.clear();
}

fn sniff_tcp_payload(buf: &[u8]) -> Option<(String, &'static str)> {
    if let Some(sni) = sniff_tls_client_hello(buf) {
        return Some((sni, "tls"));
    }
    if let Some(host) = sniff_http_host(buf) {
        return Some((host, "http"));
    }
    None
}

fn needs_more_tls_record_bytes(buf: &[u8]) -> bool {
    if buf.len() >= SNIFF_MAX_BUFFER_BYTES || buf.len() < 5 {
        return false;
    }
    if buf[0] != 0x16 || buf[1] != 0x03 {
        return false;
    }
    let rec_len = u16::from_be_bytes([buf[3], buf[4]]) as usize;
    let total_needed = 5usize.saturating_add(rec_len);
    total_needed <= SNIFF_MAX_BUFFER_BYTES && buf.len() < total_needed
}

#[allow(clippy::too_many_arguments)]
fn spawn_outbound_relay(
    tuple: TcpTuple,
    mut outbound: CompatOutboundTarget,
    mut target: TargetAddr,
    real_dst_ip: Option<IpAddr>,
    dns: Arc<DnsRouter>,
    router: Option<Arc<PolicyRouter>>,
    mesh_dialer: Option<Arc<dyn MeshStreamDialer>>,
    mut to_remote: mpsc::Receiver<Bytes>,
    from_remote: mpsc::Sender<Bytes>,
    ready_queue: Arc<ReadyRelayQueue>,
    ready_queued: Arc<AtomicBool>,
    abort_on_disconnect: Arc<AtomicBool>,
) {
    tokio::spawn(async move {
        let signal_ready = || {
            if !ready_queued.swap(true, Ordering::AcqRel) {
                ready_queue.push(tuple);
            }
        };

        if matches!(outbound, CompatOutboundTarget::LocalDns) {
            run_local_dns_tcp_relay(dns, to_remote, from_remote, &signal_ready).await;
            signal_ready();
            return;
        }

        // Deferred first-payload SNI / HTTP-Host sniff when the SYN arrived without a known
        // domain (e.g., Android `netd` DNS cache hit before `DnsRouter` saw the query).
        // Prevents locking a domain-matched DIRECT or REJECT flow onto the SYN fallback proxy.
        let mut initial_payload = BytesMut::new();
        let mut client_eof = false;
        let should_sniff = matches!(target, TargetAddr::Ip(_, _))
            && !matches!(outbound, CompatOutboundTarget::Mesh)
            && router.as_ref().is_some_and(|r| r.sniffer_enabled());
        if should_sniff {
            let deadline = tokio::time::Instant::now() + SNIFF_INITIAL_PAYLOAD_TIMEOUT;
            let mut sniffed: Option<(String, &'static str)> = None;
            loop {
                let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
                if remaining.is_zero() {
                    break;
                }
                match tokio::time::timeout(remaining, to_remote.recv()).await {
                    Ok(Some(chunk)) => {
                        initial_payload.extend_from_slice(&chunk);
                        if let Some(hit) = sniff_tcp_payload(&initial_payload) {
                            sniffed = Some(hit);
                            break;
                        }
                        if !needs_more_tls_record_bytes(&initial_payload) {
                            break;
                        }
                    }
                    Ok(None) => {
                        client_eof = true;
                        break;
                    }
                    Err(_) => break,
                }
            }

            if client_eof && initial_payload.is_empty() {
                drop(from_remote);
                signal_ready();
                return;
            }

            if let (Some((domain, proto_name)), Some(r)) = (sniffed, router.as_ref()) {
                let flow = FlowKey {
                    proto: 6,
                    src_ip: tuple.src,
                    dst_ip: tuple.dst,
                    src_port: tuple.src_port,
                    dst_port: tuple.dst_port,
                };
                let meta = ConnectionMeta {
                    proto: 6,
                    src_ip: Some(tuple.src),
                    dst_ip: Some(tuple.dst),
                    src_port: tuple.src_port,
                    dst_port: tuple.dst_port,
                    domain: Some(domain.clone()),
                    inbound: Some("tun".to_owned()),
                    sniff_protocol: Some(proto_name.to_owned()),
                    ..Default::default()
                };
                match r.route_fast(&meta, Some(flow)) {
                    FastPolicyDecision::Direct => {
                        outbound = CompatOutboundTarget::Direct;
                    }
                    FastPolicyDecision::Mesh => {
                        outbound = CompatOutboundTarget::Mesh;
                    }
                    FastPolicyDecision::Reject => {
                        abort_on_disconnect.store(true, Ordering::Release);
                        drop(from_remote);
                        signal_ready();
                        return;
                    }
                    FastPolicyDecision::Endpoint(ep) => match ep.kind {
                        OutboundKind::Direct => outbound = CompatOutboundTarget::Direct,
                        OutboundKind::Mesh => outbound = CompatOutboundTarget::Mesh,
                        OutboundKind::Reject => {
                            abort_on_disconnect.store(true, Ordering::Release);
                            drop(from_remote);
                            signal_ready();
                            return;
                        }
                        OutboundKind::External if ep.external.is_some() => {
                            outbound = CompatOutboundTarget::External(ep);
                        }
                        OutboundKind::VelaNative if mesh_dialer.is_some() => {
                            outbound = CompatOutboundTarget::Native(ep);
                        }
                        _ => {}
                    },
                }
                target = TargetAddr::Domain(domain, tuple.dst_port);
            }
        }

        let conn_guard = router.as_ref().map(|r| {
            let (outbound_id, outbound_kind, rule) = match &outbound {
                CompatOutboundTarget::Direct => (
                    "DIRECT".to_owned(),
                    OutboundKind::Direct,
                    "TUN:DIRECT".to_owned(),
                ),
                CompatOutboundTarget::External(ep) => (
                    ep.id.clone(),
                    OutboundKind::External,
                    format!("TUN:{}", ep.name),
                ),
                CompatOutboundTarget::Native(ep) => (
                    ep.id.clone(),
                    OutboundKind::VelaNative,
                    format!("TUN:{}", ep.name),
                ),
                CompatOutboundTarget::Mesh => {
                    ("MESH".to_owned(), OutboundKind::Mesh, "TUN:MESH".to_owned())
                }
                CompatOutboundTarget::LocalDns => unreachable!(),
            };
            let dst_host = match &target {
                TargetAddr::Domain(d, _) => d.clone(),
                TargetAddr::Ip(ip, _) => ip.to_string(),
            };
            r.open_connection(
                "tcp",
                format!("{}:{}", tuple.src, tuple.src_port),
                dst_host,
                tuple.dst.to_string(),
                tuple.dst_port,
                rule,
                outbound_id,
                outbound_kind,
            )
        });

        let stream = match &outbound {
            // In RealIP mode, the client already resolved and sent packets to a concrete real IP.
            // Dial that IP directly first (zero redundant DNS RTT / CDN drift on reachable links).
            // If that fails (e.g., browser connected to AAAA over global TUN IPv6 while the
            // physical Wi-Fi is IPv4-only -> ENETUNREACH) and we know the domain via DnsRouter
            // or deferred SNI/Host sniff, fall back seamlessly to IPv4 / dual-stack domain dial
            // so the browser's already-established smoltcp TCP connection never dies with -100.
            CompatOutboundTarget::Direct => match real_dst_ip {
                Some(ip) => {
                    match ExternalOutboundDialer::dial_direct(&TargetAddr::Ip(ip, tuple.dst_port))
                        .await
                    {
                        Ok(s) => Ok(s),
                        Err(first_err) => {
                            if let TargetAddr::Domain(ref host, port) = target {
                                if ip.is_ipv6() {
                                    // Prefer already-cached domestic IPv4 from `DnsRouter` (zero extra
                                    // DNS RTT and never routes domestic domains to remote-dns DoH),
                                    // then fall back to OS local `lookup_host` via `dial_direct`.
                                    let v4_addrs: Vec<std::net::SocketAddr> = dns
                                        .lookup_cached_ips(host, false)
                                        .into_iter()
                                        .filter(|addr| addr.is_ipv4())
                                        .map(|addr| std::net::SocketAddr::new(addr, port))
                                        .collect();
                                    if !v4_addrs.is_empty() {
                                        if let Ok(s) =
                                            ExternalOutboundDialer::dial_direct_resolved(&v4_addrs)
                                                .await
                                        {
                                            Ok(s)
                                        } else {
                                            ExternalOutboundDialer::dial_direct(&target).await
                                        }
                                    } else {
                                        ExternalOutboundDialer::dial_direct(&target).await
                                    }
                                } else {
                                    ExternalOutboundDialer::dial_direct(&target).await
                                }
                            } else {
                                Err(first_err)
                            }
                        }
                    }
                }
                None => ExternalOutboundDialer::dial_direct(&target).await,
            },
            CompatOutboundTarget::External(ep) => match &ep.external {
                Some(cfg) => ExternalOutboundDialer::dial_tcp(cfg, &target).await,
                None => Err(anyhow::anyhow!("external outbound missing config")),
            },
            CompatOutboundTarget::Native(ep) => match &mesh_dialer {
                Some(dialer) => dialer.dial_native(&ep.id, &target).await,
                None => Err(anyhow::anyhow!("native L4 stream dialer not configured")),
            },
            CompatOutboundTarget::Mesh => match &mesh_dialer {
                Some(dialer) => dialer.dial_mesh(&target, real_dst_ip).await,
                None => Err(anyhow::anyhow!("mesh stream dialer not configured")),
            },
            CompatOutboundTarget::LocalDns => unreachable!(),
        };
        let Ok(stream) = stream else {
            abort_on_disconnect.store(true, Ordering::Release);
            drop(from_remote);
            signal_ready();
            return;
        };
        // Decouple uplink and downlink into concurrent futures so client half-close
        // (`shutdown()`) does not abort downlink reads and bidirectional bulk cannot deadlock.
        let (mut remote_rx, mut remote_tx) = tokio::io::split(stream);
        let conn_guard_ref = conn_guard.as_ref();

        let uplink = async {
            if !initial_payload.is_empty() {
                let len = initial_payload.len() as u64;
                if remote_tx.write_all(&initial_payload).await.is_err() {
                    let _ = remote_tx.shutdown().await;
                    return;
                }
                if let Some(g) = conn_guard_ref {
                    g.add_tx(len);
                }
            }
            if !client_eof {
                while let Some(data) = to_remote.recv().await {
                    let len = data.len() as u64;
                    if remote_tx.write_all(&data).await.is_err() {
                        break;
                    }
                    if let Some(g) = conn_guard_ref {
                        g.add_tx(len);
                    }
                }
            }
            let _ = remote_tx.shutdown().await;
        };

        let downlink = async {
            let mut rbuf = BytesMut::with_capacity(64 * 1024);
            loop {
                if rbuf.capacity() < 32 * 1024 {
                    rbuf.reserve(64 * 1024);
                }
                tokio::select! {
                    _ = from_remote.closed() => break,
                    rx = remote_rx.read_buf(&mut rbuf) => {
                        match rx {
                            Ok(0) | Err(_) => break,
                            Ok(n) => {
                                if let Some(g) = conn_guard_ref {
                                    g.add_rx(n as u64);
                                }
                                let chunk = rbuf.split().freeze();
                                if from_remote.send(chunk).await.is_err() {
                                    break;
                                }
                                signal_ready();
                            }
                        }
                    }
                }
            }
            drop(from_remote);
            signal_ready();
        };

        tokio::join!(uplink, downlink);
    });
}

async fn run_local_dns_tcp_relay(
    dns: Arc<DnsRouter>,
    mut to_remote: mpsc::Receiver<Bytes>,
    from_remote: mpsc::Sender<Bytes>,
    signal_ready: &impl Fn(),
) {
    // RFC 1035 section 4.2.2 / RFC 7766 DNS-over-TCP framing:
    // [2-byte big-endian message length][raw DNS wire message] loop.
    const MAX_DNS_TCP_MSG_LEN: usize = u16::MAX as usize;
    const IDLE_TIMEOUT: Duration = Duration::from_secs(15);
    let mut buf = BytesMut::with_capacity(1024);

    loop {
        while buf.len() >= 2 {
            let msg_len = u16::from_be_bytes([buf[0], buf[1]]) as usize;
            if msg_len == 0 {
                return;
            }
            if buf.len() < 2 + msg_len {
                break;
            }
            let _ = buf.split_to(2);
            let query = buf.split_to(msg_len);
            let resp = match dns.handle_wire_query(&query).await {
                Ok(resp) => resp,
                Err(err) => {
                    tracing::debug!(?err, "compat stack TCP/53 local DNS query failed");
                    return;
                }
            };
            let Ok(resp_len) = u16::try_from(resp.len()) else {
                return;
            };
            let mut framed = BytesMut::with_capacity(2 + resp.len());
            framed.extend_from_slice(&resp_len.to_be_bytes());
            framed.extend_from_slice(&resp);
            if from_remote.send(framed.freeze()).await.is_err() {
                return;
            }
            signal_ready();
        }

        match tokio::time::timeout(IDLE_TIMEOUT, to_remote.recv()).await {
            Ok(Some(chunk)) => {
                if buf.len().saturating_add(chunk.len()) > MAX_DNS_TCP_MSG_LEN + 2 {
                    return;
                }
                buf.extend_from_slice(&chunk);
            }
            Ok(None) | Err(_) => break,
        }
    }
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
        let (tx_ret, mut rx_ret) = mpsc::channel::<BytesMut>(64);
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
            if let Ok(Some(pkt)) =
                tokio::time::timeout(Duration::from_millis(200), rx_ret.recv()).await
            {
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

    #[tokio::test]
    async fn compat_stack_backpressure_delivers_bulk_payload_without_dropping_on_tiny_tx_channel() {
        let payload_len = 256 * 1024usize;
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            if let Ok((mut s, _)) = listener.accept().await {
                let mut req = [0u8; 32];
                let _ = s.read(&mut req).await;
                let data = vec![0xA5u8; payload_len];
                let _ = s.write_all(&data).await;
                let _ = s.shutdown().await;
            }
        });

        let dns = Arc::new(DnsRouter::new());
        // Intentionally tiny tx channel (capacity 4) to force VirtualIpDevice::transmit()
        // backpressure + tx_out.reserve() wakeup on every burst without dropping a single byte.
        let (tx_ret, mut rx_ret) = mpsc::channel::<BytesMut>(4);
        let stack = CompatNetStack::spawn(
            CompatStackConfig {
                mtu: 1400,
                max_tcp_sockets: 64,
                tcp_window_bytes: 256 * 1024,
                tx_headroom: 0,
            },
            dns,
            tx_ret,
        );

        let client_ip = Ipv4Addr::new(10, 144, 144, 2);
        let dst_ip = Ipv4Addr::new(127, 0, 0, 1);
        let client_port = 55124u16;

        let syn = build_ipv4_tcp_packet(client_ip, dst_ip, client_port, port, 1000, 0, 0x02, &[]);
        assert!(stack.try_feed_packet(syn, CompatOutboundTarget::Direct));
        let syn_ack = tokio::time::timeout(Duration::from_secs(2), rx_ret.recv())
            .await
            .unwrap()
            .unwrap();
        let mut expected_seq =
            u32::from_be_bytes([syn_ack[24], syn_ack[25], syn_ack[26], syn_ack[27]])
                .wrapping_add(1);

        let req_pkt = build_ipv4_tcp_packet(
            client_ip,
            dst_ip,
            client_port,
            port,
            1001,
            expected_seq,
            0x18,
            b"GET",
        );
        assert!(stack.try_feed_packet(req_pkt, CompatOutboundTarget::Direct));

        let mut total_rx = 0usize;
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        while total_rx < payload_len && tokio::time::Instant::now() < deadline {
            let pkt = tokio::time::timeout(Duration::from_secs(2), rx_ret.recv())
                .await
                .expect("backpressure stalled")
                .expect("channel closed");
            let ihl = ((pkt[0] & 0x0f) as usize) * 4;
            let doff = ((pkt[ihl + 12] >> 4) as usize) * 4;
            let seq = u32::from_be_bytes([pkt[ihl + 4], pkt[ihl + 5], pkt[ihl + 6], pkt[ihl + 7]]);
            let data = &pkt[ihl + doff..];
            if !data.is_empty() {
                assert_eq!(
                    seq, expected_seq,
                    "out-of-order / dropped TCP segment under backpressure"
                );
                expected_seq = expected_seq.wrapping_add(data.len() as u32);
                total_rx += data.len();
                let ack = build_ipv4_tcp_packet(
                    client_ip,
                    dst_ip,
                    client_port,
                    port,
                    1004,
                    expected_seq,
                    0x10,
                    &[],
                );
                let _ = stack.try_feed_packet(ack, CompatOutboundTarget::Direct);
            }
        }
        assert_eq!(total_rx, payload_len);
    }

    fn build_ipv4_tcp_syn_with_mss(
        src: Ipv4Addr,
        dst: Ipv4Addr,
        src_port: u16,
        dst_port: u16,
        seq: u32,
        mss: u16,
    ) -> Vec<u8> {
        let tcp_len = 24usize;
        let total = 20 + tcp_len;
        let mut pkt = vec![0u8; total];
        pkt[0] = 0x45;
        pkt[2..4].copy_from_slice(&(total as u16).to_be_bytes());
        pkt[8] = 64;
        pkt[9] = 6;
        pkt[12..16].copy_from_slice(&src.octets());
        pkt[16..20].copy_from_slice(&dst.octets());
        let ip_csum = internet_checksum(&pkt[..20]);
        pkt[10..12].copy_from_slice(&ip_csum.to_be_bytes());

        let t = &mut pkt[20..];
        t[0..2].copy_from_slice(&src_port.to_be_bytes());
        t[2..4].copy_from_slice(&dst_port.to_be_bytes());
        t[4..8].copy_from_slice(&seq.to_be_bytes());
        t[12] = 0x60; // 24-byte TCP header (20 + 4-byte MSS option)
        t[13] = 0x02; // SYN
        t[14..16].copy_from_slice(&65535u16.to_be_bytes());
        t[20] = 0x02; // MSS option kind
        t[21] = 0x04; // MSS option length
        t[22..24].copy_from_slice(&mss.to_be_bytes());

        let mut pseudo = Vec::with_capacity(12 + tcp_len);
        pseudo.extend_from_slice(&src.octets());
        pseudo.extend_from_slice(&dst.octets());
        pseudo.push(0);
        pseudo.push(6);
        pseudo.extend_from_slice(&(tcp_len as u16).to_be_bytes());
        pseudo.extend_from_slice(&pkt[20..]);
        let tcp_csum = internet_checksum(&pseudo);
        pkt[36..38].copy_from_slice(&tcp_csum.to_be_bytes());
        pkt
    }

    #[tokio::test]
    async fn compat_stack_rebuilds_interface_mtu_dynamically_9000_to_1300() {
        async fn measure_max_pkt_len(
            stack: &CompatNetStack,
            rx_ret: &mut mpsc::Receiver<BytesMut>,
            client_port: u16,
            mss: u16,
        ) -> usize {
            let payload_len = 64 * 1024usize;
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let port = listener.local_addr().unwrap().port();
            tokio::spawn(async move {
                if let Ok((mut s, _)) = listener.accept().await {
                    let mut req = [0u8; 16];
                    let _ = s.read(&mut req).await;
                    let _ = s.write_all(&vec![0x5Au8; payload_len]).await;
                    let _ = s.shutdown().await;
                }
            });

            let client_ip = Ipv4Addr::new(10, 144, 144, 9);
            let dst_ip = Ipv4Addr::new(127, 0, 0, 1);
            let syn = build_ipv4_tcp_syn_with_mss(client_ip, dst_ip, client_port, port, 2000, mss);
            assert!(stack.try_feed_packet(syn, CompatOutboundTarget::Direct));
            let syn_ack = tokio::time::timeout(Duration::from_secs(2), rx_ret.recv())
                .await
                .unwrap()
                .unwrap();
            let mut expected_seq =
                u32::from_be_bytes([syn_ack[24], syn_ack[25], syn_ack[26], syn_ack[27]])
                    .wrapping_add(1);
            let req = build_ipv4_tcp_packet(
                client_ip,
                dst_ip,
                client_port,
                port,
                2001,
                expected_seq,
                0x18,
                b"GO",
            );
            assert!(stack.try_feed_packet(req, CompatOutboundTarget::Direct));

            let mut total_rx = 0usize;
            let mut max_pkt_len = 0usize;
            let deadline = tokio::time::Instant::now() + Duration::from_secs(4);
            while total_rx < payload_len && tokio::time::Instant::now() < deadline {
                let pkt = tokio::time::timeout(Duration::from_secs(2), rx_ret.recv())
                    .await
                    .unwrap()
                    .unwrap();
                let ihl = ((pkt[0] & 0x0f) as usize) * 4;
                let doff = ((pkt[ihl + 12] >> 4) as usize) * 4;
                let seq =
                    u32::from_be_bytes([pkt[ihl + 4], pkt[ihl + 5], pkt[ihl + 6], pkt[ihl + 7]]);
                let data = &pkt[ihl + doff..];
                if !data.is_empty() {
                    max_pkt_len = max_pkt_len.max(pkt.len());
                    assert_eq!(seq, expected_seq);
                    expected_seq = expected_seq.wrapping_add(data.len() as u32);
                    total_rx += data.len();
                    let ack = build_ipv4_tcp_packet(
                        client_ip,
                        dst_ip,
                        client_port,
                        port,
                        2003,
                        expected_seq,
                        0x10,
                        &[],
                    );
                    let _ = stack.try_feed_packet(ack, CompatOutboundTarget::Direct);
                }
            }
            assert_eq!(total_rx, payload_len);
            // Drain trailing FIN/ACK so next test run starts clean.
            while let Ok(Some(_)) =
                tokio::time::timeout(Duration::from_millis(30), rx_ret.recv()).await
            {}
            max_pkt_len
        }

        let dns = Arc::new(DnsRouter::new());
        let (tx_ret, mut rx_ret) = mpsc::channel::<BytesMut>(256);
        // Spawn with legacy default MTU 1380, then dynamically raise to 9000 and shrink to 1300.
        let stack = CompatNetStack::spawn(
            CompatStackConfig {
                mtu: 1380,
                max_tcp_sockets: 64,
                tcp_window_bytes: 512 * 1024,
                tx_headroom: 0,
            },
            dns,
            tx_ret,
        );

        stack.set_mtu(9000);
        let jumbo_max = measure_max_pkt_len(&stack, &mut rx_ret, 55201, 8960).await;
        assert!(
            jumbo_max > 4000 && jumbo_max <= 9000,
            "expected MTU 9000 jumbo packets after dynamic rebuild, got max_pkt_len={jumbo_max}"
        );

        stack.set_mtu(1300);
        let mesh_max = measure_max_pkt_len(&stack, &mut rx_ret, 55202, 1260).await;
        assert!(
            mesh_max <= 1300 && mesh_max >= 1200,
            "expected MTU 1300 packets after dynamic shrink, got max_pkt_len={mesh_max}"
        );
    }

    #[tokio::test]
    async fn compat_stack_local_dns_handles_rfc1035_tcp_53_framing() {
        use std::collections::{BTreeMap, HashMap};
        use vela_routing::dns::{build_query_wire, extract_response_ips};
        use vela_routing::{DnsConfigSpec, DnsMode, DnsRuleSpec, DnsServerSpec};

        let dns = Arc::new(DnsRouter::new());
        let mut records = BTreeMap::new();
        records.insert(
            "tcp-one.example".to_owned(),
            vec!["203.0.113.11".parse::<IpAddr>().unwrap()],
        );
        records.insert(
            "tcp-two.example".to_owned(),
            vec!["2001:db8::22".parse::<IpAddr>().unwrap()],
        );
        let cfg = DnsConfigSpec {
            mode: DnsMode::RealIp,
            servers: vec![DnsServerSpec::Predefined {
                tag: "local-static".to_owned(),
                records,
            }],
            rules: Vec::<DnsRuleSpec>::new(),
            final_server: "local-static".to_owned(),
            default_domain_resolver: "local-static".to_owned(),
            ..DnsConfigSpec::default()
        };
        dns.apply_config(cfg, &HashMap::new(), &[]);

        let (tx_ret, mut rx_ret) = mpsc::channel::<BytesMut>(64);
        let stack = CompatNetStack::spawn(CompatStackConfig::default(), dns, tx_ret);

        let client_ip = Ipv4Addr::new(172, 19, 0, 1);
        let dns_ip = Ipv4Addr::new(172, 19, 0, 2);
        let client_port = 55301u16;

        let syn = build_ipv4_tcp_packet(client_ip, dns_ip, client_port, 53, 3000, 0, 0x02, &[]);
        assert!(stack.try_feed_packet(syn, CompatOutboundTarget::LocalDns));

        let syn_ack = tokio::time::timeout(Duration::from_secs(2), rx_ret.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(syn_ack[33] & 0x12, 0x12, "expected SYN-ACK for TCP/53");
        let mut srv_seq = u32::from_be_bytes([syn_ack[24], syn_ack[25], syn_ack[26], syn_ack[27]])
            .wrapping_add(1);

        let mut q1 = build_query_wire("tcp-one.example", false).unwrap();
        q1[0] = 0xAB;
        q1[1] = 0xCD;
        let mut q2 = build_query_wire("tcp-two.example", true).unwrap();
        q2[0] = 0x12;
        q2[1] = 0x34;

        let mut stream_bytes = Vec::new();
        stream_bytes.extend_from_slice(&(q1.len() as u16).to_be_bytes());
        stream_bytes.extend_from_slice(&q1);
        stream_bytes.extend_from_slice(&(q2.len() as u16).to_be_bytes());
        stream_bytes.extend_from_slice(&q2);

        // Split across two TCP segments (cutting right through the first query) to verify
        // RFC 1035 framing reassembly + pipelined multi-query loop.
        let split_at = 5usize;
        let seg1 = build_ipv4_tcp_packet(
            client_ip,
            dns_ip,
            client_port,
            53,
            3001,
            srv_seq,
            0x18,
            &stream_bytes[..split_at],
        );
        assert!(stack.try_feed_packet(seg1, CompatOutboundTarget::LocalDns));

        let seg2 = build_ipv4_tcp_packet(
            client_ip,
            dns_ip,
            client_port,
            53,
            3001 + split_at as u32,
            srv_seq,
            0x18,
            &stream_bytes[split_at..],
        );
        assert!(stack.try_feed_packet(seg2, CompatOutboundTarget::LocalDns));

        let mut received = Vec::new();
        let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
        while tokio::time::Instant::now() < deadline {
            if let Ok(Some(pkt)) =
                tokio::time::timeout(Duration::from_millis(200), rx_ret.recv()).await
            {
                let ihl = ((pkt[0] & 0x0f) as usize) * 4;
                let doff = ((pkt[ihl + 12] >> 4) as usize) * 4;
                let data = &pkt[ihl + doff..];
                if !data.is_empty() {
                    received.extend_from_slice(data);
                    srv_seq = srv_seq.wrapping_add(data.len() as u32);
                    let ack = build_ipv4_tcp_packet(
                        client_ip,
                        dns_ip,
                        client_port,
                        53,
                        3001 + stream_bytes.len() as u32,
                        srv_seq,
                        0x10,
                        &[],
                    );
                    let _ = stack.try_feed_packet(ack, CompatOutboundTarget::LocalDns);
                    // Check if both framed responses are complete.
                    if received.len() >= 2 {
                        let len1 = u16::from_be_bytes([received[0], received[1]]) as usize;
                        if received.len() >= 2 + len1 + 2 {
                            let len2 =
                                u16::from_be_bytes([received[2 + len1], received[2 + len1 + 1]])
                                    as usize;
                            if received.len() >= 2 + len1 + 2 + len2 {
                                break;
                            }
                        }
                    }
                }
            }
        }

        assert!(received.len() >= 4, "missing TCP/53 DNS responses");
        let len1 = u16::from_be_bytes([received[0], received[1]]) as usize;
        let resp1 = &received[2..2 + len1];
        assert_eq!(&resp1[0..2], &[0xAB, 0xCD]);
        assert_eq!(
            extract_response_ips(resp1),
            vec!["203.0.113.11".parse::<IpAddr>().unwrap()]
        );

        let off2 = 2 + len1;
        let len2 = u16::from_be_bytes([received[off2], received[off2 + 1]]) as usize;
        let resp2 = &received[off2 + 2..off2 + 2 + len2];
        assert_eq!(&resp2[0..2], &[0x12, 0x34]);
        assert_eq!(
            extract_response_ips(resp2),
            vec!["2001:db8::22".parse::<IpAddr>().unwrap()]
        );
    }

    #[tokio::test]
    async fn compat_stack_mesh_target_invokes_mesh_stream_dialer() {
        use crate::transport::BoxedTransport;
        use std::net::SocketAddr;
        use tokio::net::TcpStream;

        struct RecordingMeshDialer {
            echo_addr: SocketAddr,
            recorded: Arc<parking_lot::Mutex<Vec<(String, Option<IpAddr>)>>>,
        }

        #[async_trait::async_trait]
        impl MeshStreamDialer for RecordingMeshDialer {
            async fn dial_mesh(
                &self,
                target: &TargetAddr,
                resolved_ip: Option<IpAddr>,
            ) -> anyhow::Result<BoxedTransport> {
                self.recorded.lock().push((
                    format!("{}:{}", target.host_string(), target.port()),
                    resolved_ip,
                ));
                let s = TcpStream::connect(self.echo_addr).await?;
                Ok(Box::new(s))
            }
        }

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let echo_addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((mut s, _)) = listener.accept().await {
                tokio::spawn(async move {
                    let mut buf = [0u8; 256];
                    if let Ok(n) = s.read(&mut buf).await {
                        let _ = s.write_all(&buf[..n]).await;
                    }
                });
            }
        });

        let dns = Arc::new(DnsRouter::new());
        let recorded = Arc::new(parking_lot::Mutex::new(Vec::new()));
        let dialer: Arc<dyn MeshStreamDialer> = Arc::new(RecordingMeshDialer {
            echo_addr,
            recorded: Arc::clone(&recorded),
        });
        let (tx_ret, mut rx_ret) = mpsc::channel::<BytesMut>(64);
        let stack = CompatNetStack::spawn_with_dialer(
            CompatStackConfig::default(),
            dns,
            None,
            Some(dialer),
            tx_ret,
        );

        let client_ip = Ipv4Addr::new(172, 19, 0, 1);
        let mesh_dst_ip = Ipv4Addr::new(10, 126, 126, 9);
        let client_port = 55302u16;

        let syn = build_ipv4_tcp_packet(
            client_ip,
            mesh_dst_ip,
            client_port,
            8080,
            4000,
            0,
            0x02,
            &[],
        );
        assert!(stack.try_feed_packet(syn, CompatOutboundTarget::Mesh));

        let syn_ack = tokio::time::timeout(Duration::from_secs(2), rx_ret.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(syn_ack[33] & 0x12, 0x12, "expected SYN-ACK for Mesh target");
        let srv_seq = u32::from_be_bytes([syn_ack[24], syn_ack[25], syn_ack[26], syn_ack[27]]);

        let data_pkt = build_ipv4_tcp_packet(
            client_ip,
            mesh_dst_ip,
            client_port,
            8080,
            4001,
            srv_seq.wrapping_add(1),
            0x18,
            b"compat-mesh-ok",
        );
        assert!(stack.try_feed_packet(data_pkt, CompatOutboundTarget::Mesh));

        let mut received = Vec::new();
        let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
        while tokio::time::Instant::now() < deadline {
            if let Ok(Some(pkt)) =
                tokio::time::timeout(Duration::from_millis(200), rx_ret.recv()).await
            {
                let ihl = ((pkt[0] & 0x0f) as usize) * 4;
                let doff = ((pkt[ihl + 12] >> 4) as usize) * 4;
                let data = &pkt[ihl + doff..];
                if !data.is_empty() {
                    received.extend_from_slice(data);
                    if received == b"compat-mesh-ok" {
                        break;
                    }
                }
            }
        }
        assert_eq!(received, b"compat-mesh-ok");
        assert_eq!(
            *recorded.lock(),
            vec![(
                "10.126.126.9:8080".to_owned(),
                Some(IpAddr::V4(mesh_dst_ip)),
            )]
        );
    }

    #[tokio::test]
    async fn compat_stack_propagates_client_half_close_to_remote_and_delivers_response() {
        // Server reads until client EOF (`read_to_end`), then writes reply.
        // Without half-close propagation (FIN -> remote shutdown) this hangs until timeout.
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            if let Ok((mut s, _)) = listener.accept().await {
                let mut req = Vec::new();
                s.read_to_end(&mut req).await.unwrap();
                let mut reply = b"ACK:".to_vec();
                reply.extend_from_slice(&req);
                s.write_all(&reply).await.unwrap();
                let _ = s.shutdown().await;
            }
        });

        let dns = Arc::new(DnsRouter::new());
        let (tx_ret, mut rx_ret) = mpsc::channel::<BytesMut>(64);
        let stack = CompatNetStack::spawn(CompatStackConfig::default(), dns, tx_ret);

        let client_ip = Ipv4Addr::new(10, 144, 144, 3);
        let dst_ip = Ipv4Addr::new(127, 0, 0, 1);
        let client_port = 55401u16;

        let syn = build_ipv4_tcp_packet(client_ip, dst_ip, client_port, port, 5000, 0, 0x02, &[]);
        assert!(stack.try_feed_packet(syn, CompatOutboundTarget::Direct));
        let syn_ack = tokio::time::timeout(Duration::from_secs(2), rx_ret.recv())
            .await
            .unwrap()
            .unwrap();
        let srv_seq = u32::from_be_bytes([syn_ack[24], syn_ack[25], syn_ack[26], syn_ack[27]]);

        // Send payload + FIN|PSH|ACK (0x19) to half-close client write direction.
        let fin_data = build_ipv4_tcp_packet(
            client_ip,
            dst_ip,
            client_port,
            port,
            5001,
            srv_seq.wrapping_add(1),
            0x19,
            b"half-close-req",
        );
        assert!(stack.try_feed_packet(fin_data, CompatOutboundTarget::Direct));

        let mut received = Vec::new();
        let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
        while tokio::time::Instant::now() < deadline {
            if let Ok(Some(pkt)) =
                tokio::time::timeout(Duration::from_millis(300), rx_ret.recv()).await
            {
                let ihl = ((pkt[0] & 0x0f) as usize) * 4;
                let doff = ((pkt[ihl + 12] >> 4) as usize) * 4;
                let data = &pkt[ihl + doff..];
                if !data.is_empty() {
                    received.extend_from_slice(data);
                    if received == b"ACK:half-close-req" {
                        break;
                    }
                }
            }
        }
        assert_eq!(received, b"ACK:half-close-req");
    }

    #[tokio::test]
    async fn compat_stack_direct_real_ip_skips_redundant_domain_re_resolution() {
        use vela_routing::dns::build_ip_response_from_query;

        // Bind a local echo server on 127.0.0.1 and poison `DnsRouter` reverse_mapping with an
        // unresolvable `.invalid` domain pointing to 127.0.0.1. If Direct dials by domain
        // (`lookup_host`), dialing fails; if Direct dials `real_dst_ip` directly, echo succeeds.
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            if let Ok((mut s, _)) = listener.accept().await {
                let mut buf = [0u8; 64];
                if let Ok(n) = s.read(&mut buf).await {
                    let _ = s.write_all(&buf[..n]).await;
                }
            }
        });

        struct StaticUpstream;
        #[async_trait::async_trait]
        impl vela_routing::DnsUpstreamResolver for StaticUpstream {
            async fn exchange(
                &self,
                _server: &vela_routing::DnsServerSpec,
                wire_query: &[u8],
                _domain_resolver: Option<&vela_routing::DnsServerSpec>,
            ) -> anyhow::Result<Vec<u8>> {
                build_ip_response_from_query(wire_query, &[IpAddr::V4(Ipv4Addr::LOCALHOST)], 60)
            }
        }

        let dns = Arc::new(DnsRouter::new());
        dns.set_upstream_resolver(Some(Arc::new(StaticUpstream)));
        let ips = dns
            .resolve_real_ips("unresolvable.direct.invalid", false)
            .await;
        assert_eq!(ips, vec![IpAddr::V4(Ipv4Addr::LOCALHOST)]);
        assert_eq!(
            dns.lookup_domain_by_ip(IpAddr::V4(Ipv4Addr::LOCALHOST))
                .as_deref(),
            Some("unresolvable.direct.invalid")
        );

        let (tx_ret, mut rx_ret) = mpsc::channel::<BytesMut>(64);
        let stack = CompatNetStack::spawn(CompatStackConfig::default(), dns, tx_ret);

        let client_ip = Ipv4Addr::new(10, 144, 144, 9);
        let dst_ip = Ipv4Addr::LOCALHOST;
        let client_port = 55501u16;

        let syn = build_ipv4_tcp_packet(client_ip, dst_ip, client_port, port, 6000, 0, 0x02, &[]);
        assert!(stack.try_feed_packet(syn, CompatOutboundTarget::Direct));
        let syn_ack = tokio::time::timeout(Duration::from_secs(2), rx_ret.recv())
            .await
            .unwrap()
            .unwrap();
        let srv_seq = u32::from_be_bytes([syn_ack[24], syn_ack[25], syn_ack[26], syn_ack[27]]);

        let data_pkt = build_ipv4_tcp_packet(
            client_ip,
            dst_ip,
            client_port,
            port,
            6001,
            srv_seq.wrapping_add(1),
            0x18,
            b"real-ip-direct",
        );
        assert!(stack.try_feed_packet(data_pkt, CompatOutboundTarget::Direct));

        let mut received = Vec::new();
        let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
        while tokio::time::Instant::now() < deadline {
            if let Ok(Some(pkt)) =
                tokio::time::timeout(Duration::from_millis(200), rx_ret.recv()).await
            {
                let ihl = ((pkt[0] & 0x0f) as usize) * 4;
                let doff = ((pkt[ihl + 12] >> 4) as usize) * 4;
                let data = &pkt[ihl + doff..];
                if !data.is_empty() {
                    received.extend_from_slice(data);
                    if received == b"real-ip-direct" {
                        break;
                    }
                }
            }
        }
        assert_eq!(received, b"real-ip-direct");
    }

    #[tokio::test]
    async fn compat_stack_deferred_http_host_sniff_reroutes_syn_proxy_to_direct() {
        use std::sync::atomic::AtomicUsize;
        use vela_routing::{
            OutboundEndpointSpec, PolicyGroupKind, PolicyGroupSpec, ProxyPolicyBundle, RoutingMode,
            RuleSpec,
        };

        // Real direct target listening on 127.0.0.1.
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            if let Ok((mut s, _)) = listener.accept().await {
                let mut buf = [0u8; 256];
                if let Ok(n) = s.read(&mut buf).await {
                    let _ = s.write_all(b"HTTP/1.1 200 OK\r\n\r\nDIRECT-OK").await;
                    let _ = n;
                }
            }
        });

        // Native proxy dialer that must NEVER be invoked once HTTP Host sniff matches DIRECT.
        let native_dial_count = Arc::new(AtomicUsize::new(0));
        struct CountingNativeDialer(Arc<AtomicUsize>);
        #[async_trait::async_trait]
        impl MeshStreamDialer for CountingNativeDialer {
            async fn dial_mesh(
                &self,
                _target: &TargetAddr,
                _resolved_ip: Option<IpAddr>,
            ) -> anyhow::Result<crate::transport::BoxedTransport> {
                anyhow::bail!("unexpected mesh dial")
            }

            async fn dial_native(
                &self,
                _endpoint_id: &str,
                _target: &TargetAddr,
            ) -> anyhow::Result<crate::transport::BoxedTransport> {
                self.0.fetch_add(1, Ordering::SeqCst);
                anyhow::bail!("unexpected proxy dial after SNI/Host sniff matched DIRECT")
            }
        }

        let ep = OutboundEndpointSpec {
            id: "hk-exit".to_owned(),
            name: "HK-Exit".to_owned(),
            kind: OutboundKind::VelaNative,
            region: "HK".to_owned(),
            tags: Vec::new(),
            native_peer_ip: None,
            native_member_id: None,
            source_network_id: None,
            source_network_name: None,
            native_l3: None,
            external: None,
            weight: 1,
            enabled: true,
        };
        let bundle = ProxyPolicyBundle {
            enabled: true,
            mode: RoutingMode::SmartRule,
            default_group: "PROXY".to_owned(),
            endpoints: vec![ep.clone()],
            groups: vec![PolicyGroupSpec {
                name: "PROXY".to_owned(),
                kind: PolicyGroupKind::Select,
                candidates: vec!["hk-exit".to_owned()],
                filter: None,
                default_target: None,
                probe_url: vela_routing::default_probe_url(),
                probe_interval_secs: vela_routing::default_probe_interval_secs(),
                latency_threshold_ms: vela_routing::default_latency_threshold_ms(),
                tolerance_ms: 0,
                region_priority: Vec::new(),
            }],
            rules: vec![
                RuleSpec {
                    id: "cn-direct".to_owned(),
                    name: "CN Direct".to_owned(),
                    enabled: true,
                    matcher: vela_routing::RuleMatch {
                        domain_suffix: vec!["baidu.com".to_owned()],
                        ..Default::default()
                    },
                    target: "DIRECT".to_owned(),
                    ..Default::default()
                },
                RuleSpec {
                    id: "fallback".to_owned(),
                    name: "Fallback".to_owned(),
                    enabled: true,
                    condition: Some(vela_routing::RuleCondition::MatchAll),
                    target: "PROXY".to_owned(),
                    ..Default::default()
                },
            ],
            sniffer_enabled: true,
            ..Default::default()
        };
        let router = Arc::new(PolicyRouter::new());
        router.apply_bundle(bundle, &HashMap::new());
        // Mark loopback NOT bypassed so PolicyRouter evaluates our domain rule cleanly.
        router.update_bypass_context(vela_routing::BuiltinBypassContext {
            bypass_lan: Some(false),
            ..Default::default()
        });

        let dns = Arc::new(DnsRouter::new());
        let (tx_ret, mut rx_ret) = mpsc::channel::<BytesMut>(64);
        let stack = CompatNetStack::spawn_with_dialer(
            CompatStackConfig::default(),
            dns,
            Some(router),
            Some(Arc::new(CountingNativeDialer(Arc::clone(
                &native_dial_count,
            )))),
            tx_ret,
        );

        let client_ip = Ipv4Addr::new(172, 19, 0, 1);
        let dst_ip = Ipv4Addr::LOCALHOST;
        let client_port = 55601u16;

        // SYN arrives with NO reverse-DNS entry -> provisional SYN decision is `Native(hk-exit)`.
        let syn = build_ipv4_tcp_packet(client_ip, dst_ip, client_port, port, 7000, 0, 0x02, &[]);
        assert!(stack.try_feed_packet(syn, CompatOutboundTarget::Native(Arc::new(ep))));
        assert!(stack.has_tcp_relay(IpAddr::V4(client_ip), IpAddr::V4(dst_ip), client_port, port));

        let syn_ack = tokio::time::timeout(Duration::from_secs(2), rx_ret.recv())
            .await
            .unwrap()
            .unwrap();
        let srv_seq = u32::from_be_bytes([syn_ack[24], syn_ack[25], syn_ack[26], syn_ack[27]]);

        // Client sends HTTP request with `Host: www.baidu.com` -> sniffer re-routes to DIRECT!
        let http_req = b"GET / HTTP/1.1\r\nHost: www.baidu.com\r\n\r\n";
        let data_pkt = build_ipv4_tcp_packet(
            client_ip,
            dst_ip,
            client_port,
            port,
            7001,
            srv_seq.wrapping_add(1),
            0x18,
            http_req,
        );
        assert!(stack.try_feed_packet(data_pkt, CompatOutboundTarget::Direct));

        let mut received = Vec::new();
        let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
        while tokio::time::Instant::now() < deadline {
            if let Ok(Some(pkt)) =
                tokio::time::timeout(Duration::from_millis(200), rx_ret.recv()).await
            {
                let ihl = ((pkt[0] & 0x0f) as usize) * 4;
                let doff = ((pkt[ihl + 12] >> 4) as usize) * 4;
                let data = &pkt[ihl + doff..];
                if !data.is_empty() {
                    received.extend_from_slice(data);
                    if received.ends_with(b"DIRECT-OK") {
                        break;
                    }
                }
            }
        }
        assert!(
            received.ends_with(b"DIRECT-OK"),
            "expected DIRECT-OK reply, got {:?}",
            String::from_utf8_lossy(&received)
        );
        assert_eq!(
            native_dial_count.load(Ordering::SeqCst),
            0,
            "deferred SNI/Host sniff must prevent dialing HK-Exit on CN domain"
        );
    }

    fn build_ipv6_tcp_packet(
        src: Ipv6Addr,
        dst: Ipv6Addr,
        src_port: u16,
        dst_port: u16,
        seq: u32,
        ack: u32,
        flags: u8,
        payload: &[u8],
    ) -> Vec<u8> {
        let tcp_len = 20 + payload.len();
        let mut pkt = vec![0u8; 40 + tcp_len];
        pkt[0] = 0x60;
        pkt[4..6].copy_from_slice(&(tcp_len as u16).to_be_bytes());
        pkt[6] = 6;
        pkt[7] = 64;
        pkt[8..24].copy_from_slice(&src.octets());
        pkt[24..40].copy_from_slice(&dst.octets());
        pkt[40..42].copy_from_slice(&src_port.to_be_bytes());
        pkt[42..44].copy_from_slice(&dst_port.to_be_bytes());
        pkt[44..48].copy_from_slice(&seq.to_be_bytes());
        pkt[48..52].copy_from_slice(&ack.to_be_bytes());
        pkt[52] = 0x50;
        pkt[53] = flags;
        pkt[54..56].copy_from_slice(&65535u16.to_be_bytes());
        pkt[60..].copy_from_slice(payload);
        let mut pseudo = Vec::with_capacity(40 + tcp_len);
        pseudo.extend_from_slice(&src.octets());
        pseudo.extend_from_slice(&dst.octets());
        pseudo.extend_from_slice(&(tcp_len as u32).to_be_bytes());
        pseudo.extend_from_slice(&[0, 0, 0, 6]);
        pseudo.extend_from_slice(&pkt[40..]);
        let mut sum = 0u32;
        let mut chunks = pseudo.chunks_exact(2);
        for c in &mut chunks {
            sum += u16::from_be_bytes([c[0], c[1]]) as u32;
        }
        if let Some(&b) = chunks.remainder().first() {
            sum += (b as u32) << 8;
        }
        while (sum >> 16) != 0 {
            sum = (sum & 0xffff) + (sum >> 16);
        }
        let csum = !(sum as u16);
        pkt[56..58].copy_from_slice(&csum.to_be_bytes());
        pkt
    }

    #[tokio::test]
    async fn compat_stack_direct_unreachable_ipv6_falls_back_to_domain_ipv4() {
        use vela_routing::dns::build_ip_response_from_query;

        // IPv4-only local echo server on 127.0.0.1.
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            if let Ok((mut s, _)) = listener.accept().await {
                let mut buf = [0u8; 64];
                if let Ok(n) = s.read(&mut buf).await {
                    let _ = s.write_all(&buf[..n]).await;
                }
            }
        });

        // Upstream returns an unreachable IPv6 (2001:db8::52) for AAAA and 127.0.0.1 for A.
        let unreachable_v6: Ipv6Addr = "2001:db8::52".parse().unwrap();
        struct DualStackMockDns(Ipv6Addr);
        #[async_trait::async_trait]
        impl vela_routing::DnsUpstreamResolver for DualStackMockDns {
            async fn exchange(
                &self,
                _server: &vela_routing::DnsServerSpec,
                wire_query: &[u8],
                _domain_resolver: Option<&vela_routing::DnsServerSpec>,
            ) -> anyhow::Result<Vec<u8>> {
                let is_aaaa = wire_query.len() >= 4
                    && wire_query[wire_query.len() - 4..wire_query.len() - 2] == [0x00, 0x1c];
                if is_aaaa {
                    build_ip_response_from_query(wire_query, &[IpAddr::V6(self.0)], 60)
                } else {
                    build_ip_response_from_query(wire_query, &[IpAddr::V4(Ipv4Addr::LOCALHOST)], 60)
                }
            }
        }

        let dns = Arc::new(DnsRouter::new());
        dns.set_upstream_resolver(Some(Arc::new(DualStackMockDns(unreachable_v6))));
        // Populate both A (IPv4) and AAAA (unreachable IPv6) cache entries as a browser does.
        assert_eq!(
            dns.resolve_real_ips("dualstack.cn.test", false).await,
            vec![IpAddr::V4(Ipv4Addr::LOCALHOST)]
        );
        assert_eq!(
            dns.resolve_real_ips("dualstack.cn.test", true).await,
            vec![IpAddr::V6(unreachable_v6)]
        );
        assert_eq!(
            dns.lookup_domain_by_ip(IpAddr::V6(unreachable_v6))
                .as_deref(),
            Some("dualstack.cn.test")
        );

        let (tx_ret, mut rx_ret) = mpsc::channel::<BytesMut>(64);
        let stack = CompatNetStack::spawn(CompatStackConfig::default(), dns, tx_ret);

        let client_v6: Ipv6Addr = "fdfe:dcba:9876::1".parse().unwrap();
        let client_port = 55701u16;
        let syn = build_ipv6_tcp_packet(
            client_v6,
            unreachable_v6,
            client_port,
            port,
            8000,
            0,
            0x02,
            &[],
        );
        assert!(stack.try_feed_packet(syn, CompatOutboundTarget::Direct));

        let syn_ack = tokio::time::timeout(Duration::from_secs(2), rx_ret.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(syn_ack[53] & 0x12, 0x12, "expected IPv6 SYN-ACK");
        let srv_seq = u32::from_be_bytes([syn_ack[44], syn_ack[45], syn_ack[46], syn_ack[47]]);

        let data = build_ipv6_tcp_packet(
            client_v6,
            unreachable_v6,
            client_port,
            port,
            8001,
            srv_seq.wrapping_add(1),
            0x18,
            b"v6-to-v4-fallback-ok",
        );
        assert!(stack.try_feed_packet(data, CompatOutboundTarget::Direct));

        let mut received = Vec::new();
        let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
        while tokio::time::Instant::now() < deadline {
            if let Ok(Some(pkt)) =
                tokio::time::timeout(Duration::from_millis(200), rx_ret.recv()).await
            {
                let doff = ((pkt[52] >> 4) as usize) * 4;
                let payload = &pkt[40 + doff..];
                if !payload.is_empty() {
                    received.extend_from_slice(payload);
                    if received == b"v6-to-v4-fallback-ok" {
                        break;
                    }
                }
            }
        }
        assert_eq!(received, b"v6-to-v4-fallback-ok");
    }
}
