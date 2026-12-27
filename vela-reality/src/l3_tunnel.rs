//! Direct pure-L3 REALITY tunnel outbound (`NativeL3ClientPool`) and exit server
//! (`NativeL3ExitServer`).
//!
//! Architecture:
//! - Treats a standalone Vela native proxy exit as a first-class pure-L3 outbound protocol
//!   (no second mesh network instance, no client-side virtual IP allocation, no `prefsrc` issues).
//! - 4-byte frame header `[flags: u8, reserved: u8, payload_len_be: u16]` preserving raw IPv4/IPv6
//!   packets and Linux 64 KiB `IFF_VNET_HDR` GSO super-packets end-to-end.
//! - Uses Linux kTLS offload when available (`try_enable_ktls` + `into_inner_if_full_ktls`) and
//!   BoringSSL/`ring` assembly AES-CE / ChaCha20-Poly1305 on Android, iOS, macOS, and Windows.
//! - Exit server isolates multiple clients (even with identical local TUN IPs like `172.19.0.1`)
//!   via O(1) stateless per-session exit-local slot IP mapping (`100.127.x.y` / `fd7e:5645:4c41:e000::slot`)
//!   before injecting packets into the exit TUN -> TC-BPF Full-Cone NAT fast path.

use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::time::{Duration, Instant};

use bytes::{BufMut, Bytes, BytesMut};
use parking_lot::{Mutex, RwLock};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, oneshot};

use crate::config::{FingerprintProfile, RealityClientConfig, RealityServerConfig};
use crate::tls13::{
    RealityServerAccept, RealityServerState, accept_reality, connect_reality, run_fallback_proxy,
};

pub const L3_FLAG_RAW_IP: u8 = 0x00;
pub const L3_FLAG_VNET_GSO: u8 = 0x01;
pub const L3_FLAG_PING: u8 = 0x80;
pub const L3_FLAG_PONG: u8 = 0x81;

const EXIT_SLOT_V4_PREFIX: [u8; 2] = [100, 127];
const EXIT_SLOT_V6_PREFIX: [u16; 4] = [0xfd7e, 0x5645, 0x4c41, 0xe000];
const MAX_EXIT_SLOTS: u16 = 60_000;
const LANE_CHANNEL_CAPACITY: usize = 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct L3FrameFlags(pub u8);

impl L3FrameFlags {
    pub const RAW_IP: Self = Self(L3_FLAG_RAW_IP);
    pub const VNET_GSO: Self = Self(L3_FLAG_VNET_GSO);

    pub fn is_vnet_gso(self) -> bool {
        (self.0 & L3_FLAG_VNET_GSO) != 0
    }
}

#[derive(Clone, Debug)]
pub struct L3InboundPacket {
    pub endpoint_id: String,
    pub flags: L3FrameFlags,
    pub payload: Bytes,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NativeL3EndpointTarget {
    pub id: String,
    pub public_endpoints: Vec<String>,
    pub reality_public_key: [u8; 32],
    pub reality_short_id: Vec<u8>,
    pub reality_sni: String,
    pub reality_listen_port: u16,
    pub parallel_lanes: usize,
    pub fingerprint: FingerprintProfile,
}

impl NativeL3EndpointTarget {
    fn dial_targets(&self) -> Vec<String> {
        let default_port = if self.reality_listen_port == 0 {
            443
        } else {
            self.reality_listen_port
        };
        self.public_endpoints
            .iter()
            .filter_map(|raw| {
                let s = raw
                    .trim()
                    .strip_prefix("reality://")
                    .or_else(|| raw.trim().strip_prefix("tcp://"))
                    .unwrap_or(raw.trim());
                let host_port = s.split('?').next().unwrap_or(s).trim();
                if host_port.is_empty() {
                    return None;
                }
                if host_port.starts_with('[') && host_port.contains("]:") {
                    Some(host_port.to_owned())
                } else if host_port.matches(':').count() == 1 {
                    Some(host_port.to_owned())
                } else if host_port.contains(':') && !host_port.starts_with('[') {
                    Some(format!("[{host_port}]:{default_port}"))
                } else {
                    Some(format!("{host_port}:{default_port}"))
                }
            })
            .collect()
    }
}

struct OutboundFrame {
    flags: u8,
    payload: Bytes,
}

struct EndpointLaneGroup {
    target: NativeL3EndpointTarget,
    lanes: Vec<mpsc::Sender<OutboundFrame>>,
    pending_pings: Arc<Mutex<HashMap<u64, oneshot::Sender<Instant>>>>,
    shutdown: Arc<tokio::sync::Notify>,
}

/// Multi-endpoint, multi-lane pure-L3 REALITY outbound pool for Vela clients.
pub struct NativeL3ClientPool {
    groups: RwLock<HashMap<String, Arc<EndpointLaneGroup>>>,
    inbound_tx: mpsc::Sender<L3InboundPacket>,
    ping_seq: AtomicU64,
}

impl NativeL3ClientPool {
    pub fn new(inbound_tx: mpsc::Sender<L3InboundPacket>) -> Self {
        Self {
            groups: RwLock::new(HashMap::new()),
            inbound_tx,
            ping_seq: AtomicU64::new(1),
        }
    }

    /// Reconcile configured `VelaNative` endpoints, keeping unchanged live lanes intact.
    pub fn sync_endpoints(&self, targets: Vec<NativeL3EndpointTarget>) {
        let mut next_map = HashMap::with_capacity(targets.len());
        let mut old_groups = self.groups.write();

        for target in targets {
            if let Some(existing) = old_groups.get(&target.id) {
                if existing.target == target {
                    next_map.insert(target.id.clone(), existing.clone());
                    continue;
                }
            }
            let group = spawn_endpoint_lane_group(target.clone(), self.inbound_tx.clone());
            next_map.insert(target.id.clone(), group);
        }

        for (id, group) in old_groups.drain() {
            if !next_map.contains_key(&id) {
                group.shutdown.notify_waiters();
            }
        }
        *old_groups = next_map;
    }

    pub fn has_endpoint(&self, endpoint_id: &str) -> bool {
        self.groups.read().contains_key(endpoint_id)
    }

    /// Enqueue a raw L3 packet (or GSO super-packet) onto the endpoint's flow-hashed REALITY lane.
    /// Non-blocking hot path (`try_send`).
    pub fn try_send_packet(
        &self,
        endpoint_id: &str,
        flow_hash: u64,
        flags: L3FrameFlags,
        payload: Bytes,
    ) -> bool {
        if payload.is_empty() || payload.len() > u16::MAX as usize {
            return false;
        }
        let group = {
            let guard = self.groups.read();
            guard.get(endpoint_id).cloned()
        };
        let Some(group) = group else {
            return false;
        };
        if group.lanes.is_empty() {
            return false;
        }
        let idx = (flow_hash as usize) % group.lanes.len();
        group.lanes[idx]
            .try_send(OutboundFrame {
                flags: flags.0,
                payload,
            })
            .is_ok()
    }

    /// Measure real end-to-end REALITY-L3 RTT via `FLAG_PING` / `FLAG_PONG`.
    pub async fn measure_rtt(&self, endpoint_id: &str, timeout: Duration) -> Option<Duration> {
        let group = { self.groups.read().get(endpoint_id).cloned() }?;
        let lane = group.lanes.first()?.clone();
        let seq = self.ping_seq.fetch_add(1, Ordering::Relaxed);
        let (tx, rx) = oneshot::channel();
        group.pending_pings.lock().insert(seq, tx);
        let started = Instant::now();
        let send_ok = lane
            .send(OutboundFrame {
                flags: L3_FLAG_PING,
                payload: Bytes::copy_from_slice(&seq.to_be_bytes()),
            })
            .await
            .is_ok();
        if !send_ok {
            group.pending_pings.lock().remove(&seq);
            return None;
        }
        match tokio::time::timeout(timeout, rx).await {
            Ok(Ok(received_at)) => Some(received_at.saturating_duration_since(started)),
            _ => {
                group.pending_pings.lock().remove(&seq);
                None
            }
        }
    }

    pub fn shutdown_all(&self) {
        let mut guard = self.groups.write();
        for (_, group) in guard.drain() {
            group.shutdown.notify_waiters();
        }
    }
}

impl Drop for NativeL3ClientPool {
    fn drop(&mut self) {
        self.shutdown_all();
    }
}

fn spawn_endpoint_lane_group(
    target: NativeL3EndpointTarget,
    inbound_tx: mpsc::Sender<L3InboundPacket>,
) -> Arc<EndpointLaneGroup> {
    let lane_count = target.parallel_lanes.clamp(1, 8);
    let mut lanes = Vec::with_capacity(lane_count);
    let pending_pings: Arc<Mutex<HashMap<u64, oneshot::Sender<Instant>>>> =
        Arc::new(Mutex::new(HashMap::new()));
    let shutdown = Arc::new(tokio::sync::Notify::new());

    for lane_idx in 0..lane_count {
        let (tx, rx) = mpsc::channel::<OutboundFrame>(LANE_CHANNEL_CAPACITY);
        lanes.push(tx);
        let t = target.clone();
        let in_tx = inbound_tx.clone();
        let pings = pending_pings.clone();
        let stop = shutdown.clone();
        tokio::spawn(async move {
            run_client_lane(t, lane_idx, rx, in_tx, pings, stop).await;
        });
    }

    Arc::new(EndpointLaneGroup {
        target,
        lanes,
        pending_pings,
        shutdown,
    })
}

async fn run_client_lane(
    target: NativeL3EndpointTarget,
    lane_idx: usize,
    mut rx: mpsc::Receiver<OutboundFrame>,
    inbound_tx: mpsc::Sender<L3InboundPacket>,
    pending_pings: Arc<Mutex<HashMap<u64, oneshot::Sender<Instant>>>>,
    shutdown: Arc<tokio::sync::Notify>,
) {
    let dial_addrs = target.dial_targets();
    if dial_addrs.is_empty() {
        return;
    }
    let mut backoff = Duration::from_millis(200);
    let mut addr_cursor = lane_idx % dial_addrs.len();

    loop {
        let addr = &dial_addrs[addr_cursor % dial_addrs.len()];
        addr_cursor = addr_cursor.wrapping_add(1);

        let connected = tokio::select! {
            _ = shutdown.notified() => return,
            res = connect_client_reality_stream(addr, &target) => res,
        };

        let stream = match connected {
            Ok(s) => {
                backoff = Duration::from_millis(200);
                s
            }
            Err(err) => {
                tracing::debug!(endpoint = %target.id, lane = lane_idx, addr = %addr, ?err, "native L3 lane connect failed");
                tokio::select! {
                    _ = shutdown.notified() => return,
                    _ = tokio::time::sleep(backoff) => {}
                }
                backoff = (backoff * 2).min(Duration::from_secs(5));
                continue;
            }
        };

        // Bidirectional L3 frame pump over single REALITY/kTLS stream.
        let (mut rd, mut wr) = tokio::io::split(stream);
        let read_endpoint = target.id.clone();
        let read_inbound = inbound_tx.clone();
        let read_pings = pending_pings.clone();

        let reader = async move {
            let mut hdr = [0u8; 4];
            let mut body = BytesMut::with_capacity(65_536);
            loop {
                rd.read_exact(&mut hdr).await?;
                let flags = hdr[0];
                let len = u16::from_be_bytes([hdr[2], hdr[3]]) as usize;
                body.clear();
                body.resize(len, 0);
                if len > 0 {
                    rd.read_exact(&mut body).await?;
                }
                if flags == L3_FLAG_PONG && len == 8 {
                    let seq = u64::from_be_bytes(body[..8].try_into().unwrap());
                    if let Some(waiter) = read_pings.lock().remove(&seq) {
                        let _ = waiter.send(Instant::now());
                    }
                    continue;
                }
                if flags == L3_FLAG_PING {
                    continue;
                }
                let pkt = L3InboundPacket {
                    endpoint_id: read_endpoint.clone(),
                    flags: L3FrameFlags(flags),
                    payload: body.split().freeze(),
                };
                if read_inbound.try_send(pkt).is_err() {
                    // Drop under extreme backpressure instead of stalling reader.
                }
            }
            #[allow(unreachable_code)]
            Ok::<(), io::Error>(())
        };

        let writer = async {
            let mut batch = BytesMut::with_capacity(65_536);
            while let Some(frame) = rx.recv().await {
                write_frame_to_buf(&mut batch, frame.flags, &frame.payload);
                // Coalesce immediately available queued frames into a single syscall/TLS record.
                while batch.len() < 48 * 1024 {
                    match rx.try_recv() {
                        Ok(more) => write_frame_to_buf(&mut batch, more.flags, &more.payload),
                        Err(_) => break,
                    }
                }
                wr.write_all(&batch).await?;
                batch.clear();
            }
            Ok::<(), io::Error>(())
        };

        tokio::select! {
            _ = shutdown.notified() => return,
            r = reader => {
                tracing::debug!(endpoint = %target.id, lane = lane_idx, ?r, "native L3 lane reader ended");
            }
            w = writer => {
                tracing::debug!(endpoint = %target.id, lane = lane_idx, ?w, "native L3 lane writer ended");
                if rx.is_closed() {
                    return;
                }
            }
        }
    }
}

trait AsyncL3Stream: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> AsyncL3Stream for T {}
type BoxedL3Stream = Box<dyn AsyncL3Stream>;

async fn connect_client_reality_stream(
    addr: &str,
    target: &NativeL3EndpointTarget,
) -> io::Result<BoxedL3Stream> {
    let tcp = tokio::time::timeout(Duration::from_secs(6), TcpStream::connect(addr))
        .await
        .map_err(|_| {
            io::Error::new(io::ErrorKind::TimedOut, "native L3 TCP connect timed out")
        })??;
    let _ = tcp.set_nodelay(true);

    #[cfg(target_os = "linux")]
    let raw_fd = std::os::fd::AsRawFd::as_raw_fd(&tcp);

    let cfg = RealityClientConfig {
        server_name: target.reality_sni.clone(),
        public_key: target.reality_public_key,
        short_id: target.reality_short_id.clone(),
        fingerprint: target.fingerprint,
        padding: false,
        ktls: true,
    };
    let mut reality = tokio::time::timeout(Duration::from_secs(6), connect_reality(tcp, &cfg))
        .await
        .map_err(|_| {
            io::Error::new(
                io::ErrorKind::TimedOut,
                "native L3 REALITY handshake timed out",
            )
        })?
        .map_err(|e| io::Error::new(io::ErrorKind::PermissionDenied, e.to_string()))?;

    #[cfg(target_os = "linux")]
    {
        let _ = reality.try_enable_ktls(raw_fd);
        match reality.into_inner_if_full_ktls() {
            Ok(raw_ktls_tcp) => return Ok(Box::new(raw_ktls_tcp)),
            Err(r) => reality = r,
        }
    }
    Ok(Box::new(reality))
}

#[inline]
fn write_frame_to_buf(buf: &mut BytesMut, flags: u8, payload: &[u8]) {
    let len = payload.len().min(u16::MAX as usize) as u16;
    buf.reserve(4 + len as usize);
    buf.put_u8(flags);
    buf.put_u8(0);
    buf.put_u16(len);
    buf.extend_from_slice(&payload[..len as usize]);
}

// ============================================================================
// Server Side: Standalone Pure-L3 REALITY Exit Server with O(1) Slot Isolation
// ============================================================================

struct ExitClientSession {
    slot_v4: Ipv4Addr,
    slot_v6: Ipv6Addr,
    orig_v4: AtomicU32,
    orig_v6: RwLock<Option<Ipv6Addr>>,
    tx_return: mpsc::Sender<OutboundFrame>,
}

/// Pure-L3 REALITY exit server for standalone `proxy_exit` nodes.
///
/// Accepts authenticated REALITY-L3 clients, assigns each session a unique exit-local slot IP
/// (`100.127.x.y` / `fd7e:5645:4c41:e000::slot`), rewrites client source IP -> slot IP in-place
/// (preserving all ports, TCP/UDP/ICMP/GSO) before forwarding to the exit TUN (`vela_tc_nat.bpf.c`),
/// and reverses slot IP -> client's exact original IP on return packets.
pub struct NativeL3ExitServer {
    state: Arc<RealityServerState>,
    sessions: Arc<RwLock<HashMap<u16, Arc<ExitClientSession>>>>,
    next_slot: Arc<AtomicU32>,
    egress_to_tun: mpsc::Sender<(L3FrameFlags, Bytes)>,
}

impl NativeL3ExitServer {
    pub fn new(
        config: RealityServerConfig,
        egress_to_tun: mpsc::Sender<(L3FrameFlags, Bytes)>,
    ) -> Self {
        Self {
            state: RealityServerState::new(config),
            sessions: Arc::new(RwLock::new(HashMap::new())),
            next_slot: Arc::new(AtomicU32::new(1)),
            egress_to_tun,
        }
    }

    /// Spawn the TCP/REALITY accept loop on a bound `TcpListener` (IPv4 or IPv6).
    pub fn spawn_accept_loop(
        self: &Arc<Self>,
        listener: TcpListener,
    ) -> tokio::task::JoinHandle<()> {
        let srv = Arc::clone(self);
        tokio::spawn(async move {
            loop {
                let Ok((tcp, _peer)) = listener.accept().await else {
                    break;
                };
                let _ = tcp.set_nodelay(true);
                let s = Arc::clone(&srv);
                tokio::spawn(async move {
                    s.handle_incoming_tcp(tcp).await;
                });
            }
        })
    }

    async fn handle_incoming_tcp(&self, tcp: TcpStream) {
        #[cfg(target_os = "linux")]
        let raw_fd = std::os::fd::AsRawFd::as_raw_fd(&tcp);

        let accepted =
            match tokio::time::timeout(Duration::from_secs(8), accept_reality(tcp, &self.state))
                .await
            {
                Ok(Ok(acc)) => acc,
                _ => return,
            };

        let stream: BoxedL3Stream = match accepted {
            RealityServerAccept::Authenticated(mut reality) => {
                #[cfg(target_os = "linux")]
                {
                    let _ = reality.try_enable_ktls(raw_fd);
                    match reality.into_inner_if_full_ktls() {
                        Ok(raw_ktls_tcp) => Box::new(raw_ktls_tcp),
                        Err(r) => Box::new(r),
                    }
                }
                #[cfg(not(target_os = "linux"))]
                {
                    Box::new(reality)
                }
            }
            RealityServerAccept::Fallback {
                stream, buffered, ..
            } => {
                run_fallback_proxy(
                    stream,
                    buffered,
                    self.state.config.dest.clone(),
                    self.state.fallback_sem.clone(),
                )
                .await;
                return;
            }
        };

        let Some(slot) = self.allocate_slot() else {
            return;
        };
        let (slot_v4, slot_v6) = slot_to_addrs(slot);
        let (tx_return, mut rx_return) = mpsc::channel::<OutboundFrame>(LANE_CHANNEL_CAPACITY);
        let session = Arc::new(ExitClientSession {
            slot_v4,
            slot_v6,
            orig_v4: AtomicU32::new(0),
            orig_v6: RwLock::new(None),
            tx_return: tx_return.clone(),
        });
        self.sessions.write().insert(slot, session.clone());

        let (mut rd, mut wr) = tokio::io::split(stream);
        let egress_tx = self.egress_to_tun.clone();
        let sess_rd = session.clone();

        let reader = async move {
            let mut hdr = [0u8; 4];
            let mut body = BytesMut::with_capacity(65_536);
            loop {
                rd.read_exact(&mut hdr).await?;
                let flags = hdr[0];
                let len = u16::from_be_bytes([hdr[2], hdr[3]]) as usize;
                body.clear();
                body.resize(len, 0);
                if len > 0 {
                    rd.read_exact(&mut body).await?;
                }
                if flags == L3_FLAG_PING {
                    let _ = sess_rd.tx_return.try_send(OutboundFrame {
                        flags: L3_FLAG_PONG,
                        payload: body.split().freeze(),
                    });
                    continue;
                }
                let vnet_off = if (flags & L3_FLAG_VNET_GSO) != 0 {
                    10usize
                } else {
                    0usize
                };
                if body.len() > vnet_off {
                    let ip_slice = &mut body[vnet_off..];
                    match ip_slice[0] >> 4 {
                        4 if ip_slice.len() >= 20 => {
                            let orig = Ipv4Addr::new(
                                ip_slice[12],
                                ip_slice[13],
                                ip_slice[14],
                                ip_slice[15],
                            );
                            sess_rd.orig_v4.store(u32::from(orig), Ordering::Relaxed);
                            rewrite_l3_src_ip(ip_slice, IpAddr::V4(sess_rd.slot_v4));
                        }
                        6 if ip_slice.len() >= 40 => {
                            let mut raw = [0u8; 16];
                            raw.copy_from_slice(&ip_slice[8..24]);
                            let orig = Ipv6Addr::from(raw);
                            if *sess_rd.orig_v6.read() != Some(orig) {
                                *sess_rd.orig_v6.write() = Some(orig);
                            }
                            rewrite_l3_src_ip(ip_slice, IpAddr::V6(sess_rd.slot_v6));
                        }
                        _ => continue,
                    }
                    let _ = egress_tx.try_send((L3FrameFlags(flags), body.split().freeze()));
                }
            }
            #[allow(unreachable_code)]
            Ok::<(), io::Error>(())
        };

        let writer = async move {
            let mut batch = BytesMut::with_capacity(65_536);
            while let Some(frame) = rx_return.recv().await {
                write_frame_to_buf(&mut batch, frame.flags, &frame.payload);
                while batch.len() < 48 * 1024 {
                    match rx_return.try_recv() {
                        Ok(more) => write_frame_to_buf(&mut batch, more.flags, &more.payload),
                        Err(_) => break,
                    }
                }
                wr.write_all(&batch).await?;
                batch.clear();
            }
            Ok::<(), io::Error>(())
        };

        tokio::select! {
            _ = reader => {}
            _ = writer => {}
        }
        self.sessions.write().remove(&slot);
    }

    /// Dispatch a return L3 packet coming back from the exit TUN (after TC-BPF DNAT) to the
    /// exact owning client session, restoring the client's original local TUN IP in-place.
    pub fn dispatch_return_packet(&self, flags: L3FrameFlags, mut pkt: Vec<u8>) -> bool {
        let vnet_off = if flags.is_vnet_gso() { 10usize } else { 0usize };
        if pkt.len() <= vnet_off {
            return false;
        }
        let ip_slice = &mut pkt[vnet_off..];
        let slot = match ip_slice[0] >> 4 {
            4 if ip_slice.len() >= 20 => {
                let dst = Ipv4Addr::new(ip_slice[16], ip_slice[17], ip_slice[18], ip_slice[19]);
                addr_v4_to_slot(dst)
            }
            6 if ip_slice.len() >= 40 => {
                let mut raw = [0u8; 16];
                raw.copy_from_slice(&ip_slice[24..40]);
                addr_v6_to_slot(Ipv6Addr::from(raw))
            }
            _ => None,
        };
        let Some(slot) = slot else {
            return false;
        };
        let session = { self.sessions.read().get(&slot).cloned() };
        let Some(session) = session else {
            return false;
        };
        match ip_slice[0] >> 4 {
            4 => {
                let orig = session.orig_v4.load(Ordering::Relaxed);
                if orig == 0 {
                    return false;
                }
                rewrite_l3_dst_ip(ip_slice, IpAddr::V4(Ipv4Addr::from(orig)));
            }
            6 => {
                let Some(orig) = *session.orig_v6.read() else {
                    return false;
                };
                rewrite_l3_dst_ip(ip_slice, IpAddr::V6(orig));
            }
            _ => return false,
        }
        session
            .tx_return
            .try_send(OutboundFrame {
                flags: flags.0,
                payload: Bytes::from(pkt),
            })
            .is_ok()
    }

    fn allocate_slot(&self) -> Option<u16> {
        let guard = self.sessions.read();
        for _ in 0..MAX_EXIT_SLOTS {
            let candidate = ((self.next_slot.fetch_add(1, Ordering::Relaxed)
                % (MAX_EXIT_SLOTS as u32))
                + 1) as u16;
            if !guard.contains_key(&candidate) {
                return Some(candidate);
            }
        }
        None
    }
}

/// Map 1-based slot `1..=60000` into `100.127.{hi}.{lo}` (avoiding `.0` and `.255`) and ULA v6.
pub fn slot_to_addrs(slot: u16) -> (Ipv4Addr, Ipv6Addr) {
    let idx = slot.saturating_sub(1);
    let hi = (idx / 250) as u8 + 1;
    let lo = (idx % 250) as u8 + 1;
    let v4 = Ipv4Addr::new(EXIT_SLOT_V4_PREFIX[0], EXIT_SLOT_V4_PREFIX[1], hi, lo);
    let v6 = Ipv6Addr::new(
        EXIT_SLOT_V6_PREFIX[0],
        EXIT_SLOT_V6_PREFIX[1],
        EXIT_SLOT_V6_PREFIX[2],
        EXIT_SLOT_V6_PREFIX[3],
        0,
        0,
        0,
        slot,
    );
    (v4, v6)
}

fn addr_v4_to_slot(ip: Ipv4Addr) -> Option<u16> {
    let o = ip.octets();
    if o[0] != EXIT_SLOT_V4_PREFIX[0]
        || o[1] != EXIT_SLOT_V4_PREFIX[1]
        || o[2] == 0
        || o[3] == 0
        || o[3] > 250
    {
        return None;
    }
    let idx = ((o[2] - 1) as u32) * 250 + ((o[3] - 1) as u32) + 1;
    u16::try_from(idx).ok().filter(|&s| s <= MAX_EXIT_SLOTS)
}

fn addr_v6_to_slot(ip: Ipv6Addr) -> Option<u16> {
    let s = ip.segments();
    if s[0..4] != EXIT_SLOT_V6_PREFIX || s[4] != 0 || s[5] != 0 || s[6] != 0 || s[7] == 0 {
        return None;
    }
    Some(s[7]).filter(|&slot| slot <= MAX_EXIT_SLOTS)
}

// ============================================================================
// Stateless RFC 1624 Incremental Checksum In-Place L3 IPv4 / IPv6 Rewrite
// ============================================================================

/// Rewrite L3 source IP in-place and update IPv4/TCP/UDP/ICMPv6 checksums via RFC 1624.
pub fn rewrite_l3_src_ip(pkt: &mut [u8], new_ip: IpAddr) -> bool {
    rewrite_l3_ip(pkt, new_ip, true)
}

/// Rewrite L3 destination IP in-place and update IPv4/TCP/UDP/ICMPv6 checksums via RFC 1624.
pub fn rewrite_l3_dst_ip(pkt: &mut [u8], new_ip: IpAddr) -> bool {
    rewrite_l3_ip(pkt, new_ip, false)
}

fn rewrite_l3_ip(pkt: &mut [u8], new_ip: IpAddr, is_src: bool) -> bool {
    if pkt.is_empty() {
        return false;
    }
    match (pkt[0] >> 4, new_ip) {
        (4, IpAddr::V4(v4)) if pkt.len() >= 20 => {
            let ihl = ((pkt[0] & 0x0f) as usize) * 4;
            if ihl < 20 || pkt.len() < ihl {
                return false;
            }
            let off = if is_src { 12 } else { 16 };
            let old = [pkt[off], pkt[off + 1], pkt[off + 2], pkt[off + 3]];
            let new = v4.octets();
            if old == new {
                return true;
            }
            pkt[off..off + 4].copy_from_slice(&new);
            let old_ip_csum = u16::from_be_bytes([pkt[10], pkt[11]]);
            let new_ip_csum = rfc1624_update_words(old_ip_csum, &old, &new);
            pkt[10..12].copy_from_slice(&new_ip_csum.to_be_bytes());
            update_l4_csum(pkt, ihl, pkt[9], &old, &new, false);
            true
        }
        (6, IpAddr::V6(v6)) if pkt.len() >= 40 => {
            let off = if is_src { 8 } else { 24 };
            let mut old = [0u8; 16];
            old.copy_from_slice(&pkt[off..off + 16]);
            let new = v6.octets();
            if old == new {
                return true;
            }
            pkt[off..off + 16].copy_from_slice(&new);
            update_l4_csum(pkt, 40, pkt[6], &old, &new, true);
            true
        }
        _ => false,
    }
}

fn update_l4_csum(
    pkt: &mut [u8],
    l4_off: usize,
    proto: u8,
    old_ip: &[u8],
    new_ip: &[u8],
    is_v6: bool,
) {
    let csum_rel = match proto {
        6 => 16usize,          // TCP checksum
        17 => 6usize,          // UDP checksum
        58 if is_v6 => 2usize, // ICMPv6 checksum (includes IPv6 pseudo-header)
        _ => return,
    };
    if pkt.len() < l4_off + csum_rel + 2 {
        return;
    }
    let old_csum = u16::from_be_bytes([pkt[l4_off + csum_rel], pkt[l4_off + csum_rel + 1]]);
    if proto == 17 && !is_v6 && old_csum == 0 {
        return; // IPv4 UDP zero checksum means "no checksum"
    }
    let mut new_csum = rfc1624_update_words(old_csum, old_ip, new_ip);
    if proto == 17 && new_csum == 0 {
        new_csum = 0xffff;
    }
    pkt[l4_off + csum_rel..l4_off + csum_rel + 2].copy_from_slice(&new_csum.to_be_bytes());
}

#[inline]
fn rfc1624_update_words(old_csum: u16, old_bytes: &[u8], new_bytes: &[u8]) -> u16 {
    let mut sum = (!old_csum) as u32;
    for (o, n) in old_bytes.chunks_exact(2).zip(new_bytes.chunks_exact(2)) {
        let ow = u16::from_be_bytes([o[0], o[1]]);
        let nw = u16::from_be_bytes([n[0], n[1]]);
        sum += (!ow) as u32;
        sum += nw as u32;
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::RealityKeypair;

    fn internet_checksum(data: &[u8]) -> u16 {
        let mut sum = 0u32;
        let mut chunks = data.chunks_exact(2);
        for c in &mut chunks {
            sum += u16::from_be_bytes([c[0], c[1]]) as u32;
        }
        if let Some(&b) = chunks.remainder().first() {
            sum += (b as u32) << 8;
        }
        while (sum >> 16) != 0 {
            sum = (sum & 0xffff) + (sum >> 16);
        }
        !(sum as u16)
    }

    fn build_ipv4_tcp(
        src: Ipv4Addr,
        dst: Ipv4Addr,
        sport: u16,
        dport: u16,
        payload: &[u8],
    ) -> Vec<u8> {
        let total_len = 20 + 20 + payload.len();
        let mut pkt = vec![0u8; total_len];
        pkt[0] = 0x45;
        pkt[2..4].copy_from_slice(&(total_len as u16).to_be_bytes());
        pkt[8] = 64;
        pkt[9] = 6;
        pkt[12..16].copy_from_slice(&src.octets());
        pkt[16..20].copy_from_slice(&dst.octets());
        let ip_csum = internet_checksum(&pkt[..20]);
        pkt[10..12].copy_from_slice(&ip_csum.to_be_bytes());

        pkt[20..22].copy_from_slice(&sport.to_be_bytes());
        pkt[22..24].copy_from_slice(&dport.to_be_bytes());
        pkt[32] = 0x50;
        pkt[40..].copy_from_slice(payload);

        let mut pseudo = Vec::with_capacity(12 + 20 + payload.len());
        pseudo.extend_from_slice(&src.octets());
        pseudo.extend_from_slice(&dst.octets());
        pseudo.push(0);
        pseudo.push(6);
        pseudo.extend_from_slice(&((20 + payload.len()) as u16).to_be_bytes());
        pseudo.extend_from_slice(&pkt[20..]);
        let tcp_csum = internet_checksum(&pseudo);
        pkt[36..38].copy_from_slice(&tcp_csum.to_be_bytes());
        pkt
    }

    fn build_ipv6_udp(
        src: Ipv6Addr,
        dst: Ipv6Addr,
        sport: u16,
        dport: u16,
        payload: &[u8],
    ) -> Vec<u8> {
        let udp_len = 8 + payload.len();
        let mut pkt = vec![0u8; 40 + udp_len];
        pkt[0] = 0x60;
        pkt[4..6].copy_from_slice(&(udp_len as u16).to_be_bytes());
        pkt[6] = 17;
        pkt[7] = 64;
        pkt[8..24].copy_from_slice(&src.octets());
        pkt[24..40].copy_from_slice(&dst.octets());

        pkt[40..42].copy_from_slice(&sport.to_be_bytes());
        pkt[42..44].copy_from_slice(&dport.to_be_bytes());
        pkt[44..46].copy_from_slice(&(udp_len as u16).to_be_bytes());
        pkt[48..].copy_from_slice(payload);

        let mut pseudo = Vec::with_capacity(40 + udp_len);
        pseudo.extend_from_slice(&src.octets());
        pseudo.extend_from_slice(&dst.octets());
        pseudo.extend_from_slice(&(udp_len as u32).to_be_bytes());
        pseudo.extend_from_slice(&[0, 0, 0, 17]);
        pseudo.extend_from_slice(&pkt[40..]);
        let mut csum = internet_checksum(&pseudo);
        if csum == 0 {
            csum = 0xffff;
        }
        pkt[46..48].copy_from_slice(&csum.to_be_bytes());
        pkt
    }

    fn verify_ipv4_tcp_checksum(pkt: &[u8]) {
        assert_eq!(internet_checksum(&pkt[..20]), 0);
        let mut pseudo = Vec::new();
        pseudo.extend_from_slice(&pkt[12..16]);
        pseudo.extend_from_slice(&pkt[16..20]);
        pseudo.push(0);
        pseudo.push(6);
        pseudo.extend_from_slice(&((pkt.len() - 20) as u16).to_be_bytes());
        pseudo.extend_from_slice(&pkt[20..]);
        assert_eq!(internet_checksum(&pseudo), 0);
    }

    fn verify_ipv6_udp_checksum(pkt: &[u8]) {
        let udp_len = pkt.len() - 40;
        let mut pseudo = Vec::new();
        pseudo.extend_from_slice(&pkt[8..24]);
        pseudo.extend_from_slice(&pkt[24..40]);
        pseudo.extend_from_slice(&(udp_len as u32).to_be_bytes());
        pseudo.extend_from_slice(&[0, 0, 0, 17]);
        pseudo.extend_from_slice(&pkt[40..]);
        assert_eq!(internet_checksum(&pseudo), 0);
    }

    #[tokio::test]
    async fn native_l3_tunnel_isolates_identical_client_ips_dual_stack_and_measures_rtt() {
        let kp = RealityKeypair::generate();
        let short_id = vec![0xab, 0xcd, 0xef, 0x01];
        let server_cfg = RealityServerConfig {
            dest: "127.0.0.1:1".to_owned(),
            server_names: vec!["www.microsoft.com".to_owned()],
            private_key: kp.private_key,
            short_ids: vec![short_id.clone()],
            padding: false,
            ktls: true,
            max_time_diff_secs: 120,
            max_fallback_conns: 16,
        };

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let (egress_tx, mut egress_rx) = mpsc::channel(64);
        let exit_server = Arc::new(NativeL3ExitServer::new(server_cfg, egress_tx));
        let _accept_task = exit_server.spawn_accept_loop(listener);

        let target = NativeL3EndpointTarget {
            id: "native:exit-1".to_owned(),
            public_endpoints: vec![format!("127.0.0.1:{port}")],
            reality_public_key: kp.public_key,
            reality_short_id: short_id,
            reality_sni: "www.microsoft.com".to_owned(),
            reality_listen_port: port,
            parallel_lanes: 1,
            fingerprint: FingerprintProfile::Chrome,
        };

        // TWO distinct mobile clients using the EXACT SAME local TUN IPv4 (172.19.0.1) & IPv6!
        let (in_tx1, mut in_rx1) = mpsc::channel(32);
        let (in_tx2, mut in_rx2) = mpsc::channel(32);
        let client1 = NativeL3ClientPool::new(in_tx1);
        let client2 = NativeL3ClientPool::new(in_tx2);
        client1.sync_endpoints(vec![target.clone()]);
        client2.sync_endpoints(vec![target]);

        // Wait for handshakes via real RTT ping on both clients.
        let rtt1 = tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                if let Some(rtt) = client1
                    .measure_rtt("native:exit-1", Duration::from_secs(2))
                    .await
                {
                    return rtt;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        })
        .await
        .unwrap();
        assert!(rtt1 < Duration::from_secs(2));
        let rtt2 = tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                if let Some(rtt) = client2
                    .measure_rtt("native:exit-1", Duration::from_secs(2))
                    .await
                {
                    return rtt;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        })
        .await
        .unwrap();
        assert!(rtt2 < Duration::from_secs(2));

        let same_client_v4 = Ipv4Addr::new(172, 19, 0, 1);
        let same_client_v6: Ipv6Addr = "fdfe:dcba:9876::1".parse().unwrap();
        let remote_v4 = Ipv4Addr::new(142, 250, 190, 78);
        let remote_v6: Ipv6Addr = "2606:4700:4700::1111".parse().unwrap();

        // Client 1 sends IPv4 TCP, Client 2 sends IPv4 TCP + IPv6 UDP with IDENTICAL local source IPs.
        let pkt1_v4 = build_ipv4_tcp(same_client_v4, remote_v4, 40001, 443, b"client1-v4");
        let pkt2_v4 = build_ipv4_tcp(same_client_v4, remote_v4, 40002, 443, b"client2-v4");
        let pkt2_v6 = build_ipv6_udp(same_client_v6, remote_v6, 50002, 443, b"client2-v6");

        assert!(client1.try_send_packet(
            "native:exit-1",
            1,
            L3FrameFlags::RAW_IP,
            Bytes::from(pkt1_v4)
        ));
        assert!(client2.try_send_packet(
            "native:exit-1",
            2,
            L3FrameFlags::RAW_IP,
            Bytes::from(pkt2_v4)
        ));
        assert!(client2.try_send_packet(
            "native:exit-1",
            3,
            L3FrameFlags::RAW_IP,
            Bytes::from(pkt2_v6)
        ));

        let mut seen = Vec::new();
        for _ in 0..3 {
            let (flags, payload) = tokio::time::timeout(Duration::from_secs(3), egress_rx.recv())
                .await
                .unwrap()
                .unwrap();
            assert_eq!(flags, L3FrameFlags::RAW_IP);
            seen.push(payload);
        }

        // Verify distinct exit-local slot IPs and valid checksums, then bounce simulated internet replies!
        let mut slot1_v4 = None;
        let mut slot2_v4 = None;
        let mut slot2_v6 = None;
        for p in &seen {
            if p[0] >> 4 == 4 {
                verify_ipv4_tcp_checksum(p);
                let src = Ipv4Addr::new(p[12], p[13], p[14], p[15]);
                assert_eq!(src.octets()[0..2], [100, 127]);
                if &p[40..] == b"client1-v4" {
                    slot1_v4 = Some(src);
                } else if &p[40..] == b"client2-v4" {
                    slot2_v4 = Some(src);
                }
            } else {
                verify_ipv6_udp_checksum(p);
                let mut raw = [0u8; 16];
                raw.copy_from_slice(&p[8..24]);
                slot2_v6 = Some(Ipv6Addr::from(raw));
            }
        }
        let s1 = slot1_v4.expect("slot1_v4");
        let s2 = slot2_v4.expect("slot2_v4");
        let s2_v6 = slot2_v6.expect("slot2_v6");
        assert_ne!(
            s1, s2,
            "two clients with identical local TUN IP must get distinct exit slots"
        );

        // Simulated internet return packets addressed to each exit slot IP.
        let ret1 = build_ipv4_tcp(remote_v4, s1, 443, 40001, b"reply-to-1");
        let ret2 = build_ipv4_tcp(remote_v4, s2, 443, 40002, b"reply-to-2");
        let ret2_v6 = build_ipv6_udp(remote_v6, s2_v6, 443, 50002, b"reply-to-2-v6");
        assert!(exit_server.dispatch_return_packet(L3FrameFlags::RAW_IP, ret1));
        assert!(exit_server.dispatch_return_packet(L3FrameFlags::RAW_IP, ret2));
        assert!(exit_server.dispatch_return_packet(L3FrameFlags::RAW_IP, ret2_v6));

        // Client 1 receives ONLY reply-to-1 with original 172.19.0.1 restored & valid checksum.
        let got1 = tokio::time::timeout(Duration::from_secs(3), in_rx1.recv())
            .await
            .unwrap()
            .unwrap();
        verify_ipv4_tcp_checksum(&got1.payload);
        assert_eq!(
            Ipv4Addr::new(
                got1.payload[16],
                got1.payload[17],
                got1.payload[18],
                got1.payload[19]
            ),
            same_client_v4
        );
        assert_eq!(&got1.payload[40..], b"reply-to-1");

        // Client 2 receives BOTH IPv4 and IPv6 replies with original IPs restored & valid checksums.
        let mut c2_v4_ok = false;
        let mut c2_v6_ok = false;
        for _ in 0..2 {
            let got2 = tokio::time::timeout(Duration::from_secs(3), in_rx2.recv())
                .await
                .unwrap()
                .unwrap();
            if got2.payload[0] >> 4 == 4 {
                verify_ipv4_tcp_checksum(&got2.payload);
                assert_eq!(
                    Ipv4Addr::new(
                        got2.payload[16],
                        got2.payload[17],
                        got2.payload[18],
                        got2.payload[19]
                    ),
                    same_client_v4
                );
                assert_eq!(&got2.payload[40..], b"reply-to-2");
                c2_v4_ok = true;
            } else {
                verify_ipv6_udp_checksum(&got2.payload);
                let mut raw = [0u8; 16];
                raw.copy_from_slice(&got2.payload[24..40]);
                assert_eq!(Ipv6Addr::from(raw), same_client_v6);
                assert_eq!(&got2.payload[48..], b"reply-to-2-v6");
                c2_v6_ok = true;
            }
        }
        assert!(c2_v4_ok && c2_v6_ok);
    }
}
