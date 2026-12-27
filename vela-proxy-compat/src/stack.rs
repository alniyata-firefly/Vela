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
use smoltcp::iface::{Config as IfaceConfig, Interface, SocketHandle, SocketSet};
use smoltcp::phy::{Checksum, Device, DeviceCapabilities, Medium, RxToken, TxToken};
use smoltcp::socket::tcp::{self, State as TcpState};
use smoltcp::time::Instant as SmolInstant;
use smoltcp::wire::{HardwareAddress, IpAddress, IpCidr, IpEndpoint};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::{Notify, mpsc};
use vela_routing::{DnsRouter, OutboundEndpointSpec, OutboundKind, PolicyRouter};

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

pub enum CompatOutboundTarget {
    Direct,
    External(Arc<OutboundEndpointSpec>),
}

struct InboundPacketJob {
    packet: Bytes,
    target: CompatOutboundTarget,
}

pub struct CompatNetStack {
    tx_in: mpsc::Sender<InboundPacketJob>,
    mtu: Arc<AtomicUsize>,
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
        let (tx_in, rx_in) = mpsc::channel(4096);
        let mtu = Arc::new(AtomicUsize::new(cfg.mtu.clamp(1280, 9000)));
        let loop_mtu = Arc::clone(&mtu);
        tokio::spawn(run_stack_loop(
            cfg,
            loop_mtu,
            dns,
            router,
            rx_in,
            tx_return_to_tun,
        ));
        Self { tx_in, mtu }
    }

    /// Dynamically update the stack MTU to match the active TUN interface MTU.
    pub fn set_mtu(&self, mtu: usize) {
        self.mtu.store(mtu.clamp(1280, 9000), Ordering::Relaxed);
    }

    pub fn try_feed_packet(&self, packet: Vec<u8>, target: CompatOutboundTarget) -> bool {
        self.try_feed_bytes(Bytes::from(packet), target)
    }

    pub fn try_feed_bytes(&self, packet: Bytes, target: CompatOutboundTarget) -> bool {
        self.tx_in
            .try_send(InboundPacketJob { packet, target })
            .is_ok()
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
    to_remote: mpsc::Sender<Bytes>,
    from_remote: mpsc::Receiver<Bytes>,
    pending_write: Bytes,
    downlink_bytes: u64,
    remote_closed_at: Option<Instant>,
    ready_queued: Arc<AtomicBool>,
}

async fn run_stack_loop(
    cfg: CompatStackConfig,
    mtu: Arc<AtomicUsize>,
    dns: Arc<DnsRouter>,
    router: Option<Arc<PolicyRouter>>,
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
                    let target_addr = match dns.lookup_domain_by_ip(tuple.dst) {
                        Some(domain) => TargetAddr::Domain(domain, tuple.dst_port),
                        None => TargetAddr::Ip(tuple.dst, tuple.dst_port),
                    };
                    spawn_outbound_relay(
                        tuple,
                        job.target,
                        target_addr,
                        router.clone(),
                        to_remote_rx,
                        from_remote_tx,
                        Arc::clone(&ready_queue),
                        Arc::clone(&ready_queued),
                    );
                    relays.insert(
                        tuple,
                        ActiveTcpRelay {
                            handle,
                            to_remote: to_remote_tx,
                            from_remote: from_remote_rx,
                            pending_write: Bytes::new(),
                            downlink_bytes: 0,
                            remote_closed_at: None,
                            ready_queued,
                        },
                    );
                }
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
            if sock.can_recv() {
                match relay.to_remote.try_reserve() {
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
                        sock.close();
                        need_egress_poll = true;
                    }
                    Err(mpsc::error::TrySendError::Full(())) => {}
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
                            sock.close();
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
}

fn spawn_outbound_relay(
    tuple: TcpTuple,
    outbound: CompatOutboundTarget,
    target: TargetAddr,
    router: Option<Arc<PolicyRouter>>,
    mut to_remote: mpsc::Receiver<Bytes>,
    from_remote: mpsc::Sender<Bytes>,
    ready_queue: Arc<ReadyRelayQueue>,
    ready_queued: Arc<AtomicBool>,
) {
    tokio::spawn(async move {
        let signal_ready = || {
            if !ready_queued.swap(true, Ordering::AcqRel) {
                ready_queue.push(tuple);
            }
        };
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
            CompatOutboundTarget::Direct => ExternalOutboundDialer::dial_direct(&target).await,
            CompatOutboundTarget::External(ep) => match &ep.external {
                Some(cfg) => ExternalOutboundDialer::dial_tcp(cfg, &target).await,
                None => Err(anyhow::anyhow!("external outbound missing config")),
            },
        };
        let Ok(mut stream) = stream else {
            drop(from_remote);
            signal_ready();
            return;
        };
        let mut rbuf = BytesMut::with_capacity(64 * 1024);
        loop {
            if rbuf.capacity() < 32 * 1024 {
                rbuf.reserve(64 * 1024);
            }
            tokio::select! {
                maybe_tx = to_remote.recv() => {
                    match maybe_tx {
                        Some(data) => {
                            let len = data.len() as u64;
                            if stream.write_all(&data).await.is_err() {
                                break;
                            }
                            if let Some(g) = &conn_guard {
                                g.add_tx(len);
                            }
                        }
                        None => {
                            let _ = stream.shutdown().await;
                            break;
                        }
                    }
                }
                rx = stream.read_buf(&mut rbuf) => {
                    match rx {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            if let Some(g) = &conn_guard {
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
}
