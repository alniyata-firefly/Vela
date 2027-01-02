//! Vela Native Protocol v2: Hybrid Pure-L3 + Inline-L4 REALITY Tunnel (`NativeL3ClientPool`
//! and `NativeL3ExitServer`), backwards-compatible with v1 clients/servers.
//!
//! Protocol v2 upgrades over v1:
//! - Shared Exit Slot per client `session_id` via `HELLO` / `HELLO_ACK`: all parallel TCP lanes
//!   and the UDP data track share one `100.127.x.y` / `fd7e:5645:4c41:e000::slot` exit IP so
//!   multi-lane failover, ECF diversion, and TCP<->UDP switching never break inner NAT flows.
//! - Hybrid Dual-Track Data Plane: REALITY TLS 1.3 (+ Linux kTLS + BBR + `TCP_NOTSENT_LOWAT`)
//!   TCP lanes paired with an optional **AEGIS-128L + RFC 6479 + Sliding-Window RLC FEC (RFC 8681 /
//!   Tambur) + Copa delay-based CC** UDP track with 0-RTT IP/port migration.
//! - Zero-copy `write_vectored` (`writev`) TX, `BytesMut` RX, per-lane RTT/rttvar probing,
//!   ECF (CoNEXT 2017) + 4D LinUCB (Peekaboo, JSAC 2020) scheduling, CoDel sojourn AQM +
//!   RFC 6040 outer-to-inner ECN CE marking, and TCP Pure-ACK thinning under backpressure.
//! - kTLS-compatible FRONT Rayleigh front-loaded padding (USENIX Security 2020) in header byte 1
//!   (`pad_len: u8`) + zero-delay `DUMMY` frames, plus optional source-IP elision (`COMPACT_SRC`).
//! - Inline L4 Multiplexing (`L4_OPEN` / `L4_OPEN_OK` / `L4_DATA` / `L4_FIN` / `L4_RST`) allowing
//!   Android/iOS and L4 clients to dial TCP directly through the same native exit without
//!   TCP-over-TCP encapsulation overhead.

use std::collections::HashMap;
use std::io::{self, IoSlice};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU16, AtomicU32, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use bytes::{BufMut, Bytes, BytesMut};
use parking_lot::{Mutex, RwLock};
use rand::RngCore;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::{Semaphore, mpsc, oneshot, watch};

use crate::aegis128l::{
    AEGIS128L_TAG128_LEN, ReplayWindow256, decrypt_in_place_128, encrypt_in_place_128,
};
use crate::anchor_hash::AnchorHash;
use crate::config::{FingerprintProfile, RealityClientConfig, RealityServerConfig};
use crate::copa_sched::{
    CoDelAction, CoDelSojournAqm, CopaController, LaneScheduleMetrics, LinUcbPathBandit,
    mark_inner_l3_ecn_ce, select_lane_ecf,
};
use crate::front_obfs::FrontPaddingEngine;
use crate::streaming_fec::{
    GilbertElliottEstimator, RlcRepairPacket, SlidingRlcDecoder, SlidingRlcEncoder,
};
use crate::tls13::{
    RealityServerAccept, RealityServerState, accept_reality, connect_reality, run_fallback_proxy,
};

pub const NATIVE_PROTO_V2: u8 = 2;

pub const L3_FLAG_RAW_IP: u8 = 0x00;
pub const L3_FLAG_VNET_GSO: u8 = 0x01;
pub const L3_FLAG_COMPACT_SRC: u8 = 0x02;

pub const L4_FLAG_OPEN: u8 = 0x10;
pub const L4_FLAG_DATA: u8 = 0x11;
pub const L4_FLAG_FIN: u8 = 0x12;
pub const L4_FLAG_RST: u8 = 0x13;
pub const L4_FLAG_OPEN_OK: u8 = 0x14;
pub const L4_FLAG_WINDOW: u8 = 0x15;

pub const L3_FLAG_PING: u8 = 0x80;
pub const L3_FLAG_PONG: u8 = 0x81;
pub const L3_FLAG_HELLO: u8 = 0x82;
pub const L3_FLAG_HELLO_ACK: u8 = 0x83;
pub const L3_FLAG_DUMMY: u8 = 0x84;

pub const V2_CAP_SHARED_SLOT: u16 = 0x0001;
pub const V2_CAP_UDP_AEGIS_RLC: u16 = 0x0002;
pub const V2_CAP_INLINE_L4: u16 = 0x0004;
pub const V2_CAP_FRONT_PAD: u16 = 0x0008;
pub const V2_CAP_COMPACT_SRC: u16 = 0x0010;
pub const V2_CAP_ECN_CODEL: u16 = 0x0020;
pub const V2_CAP_L4_FLOW_CTRL: u16 = 0x0040;

const V2_ALL_CAPS: u16 = V2_CAP_SHARED_SLOT
    | V2_CAP_UDP_AEGIS_RLC
    | V2_CAP_INLINE_L4
    | V2_CAP_FRONT_PAD
    | V2_CAP_COMPACT_SRC
    | V2_CAP_ECN_CODEL
    | V2_CAP_L4_FLOW_CTRL;

const UDP_TYPE_L3_SRC: u8 = 0x01;
const UDP_TYPE_RLC_REPAIR: u8 = 0x02;
const UDP_TYPE_KEEPALIVE_ACK: u8 = 0x03;

const UDP_DIR_C2S: u8 = 0x01;
const UDP_DIR_S2C: u8 = 0x02;

const EXIT_SLOT_V4_PREFIX: [u8; 2] = [100, 127];
const EXIT_SLOT_V6_PREFIX: [u16; 4] = [0xfd7e, 0x5645, 0x4c41, 0xe000];
const MAX_EXIT_SLOTS: u16 = 60_000;
const LANE_CHANNEL_CAPACITY: usize = 512;
const LANE_CTRL_CHANNEL_CAP: usize = 256;
const L4_INIT_WINDOW_BYTES: usize = 256 * 1024;
const L4_MAX_WINDOW_BYTES: usize = 2 * 1024 * 1024;
const L4_HARD_RX_QUEUE_BYTES: usize = 4 * 1024 * 1024;
const L4_GROW_FAST_BPS: u64 = 1_500_000;
const L4_GROW_MIN_BUDGET_US: u64 = 600_000;
const L4_GROW_MAX_BUDGET_US: u64 = 2_500_000;
const L4_HALF_CLOSE_GRACE: Duration = Duration::from_secs(15);
const LANE_HEARTBEAT_INTERVAL: Duration = Duration::from_secs(12);
const LANE_HEARTBEAT_TIMEOUT: Duration = Duration::from_secs(6);
const LANE_THROTTLE_ROTATE_BYTES: u64 = 2 * 1024 * 1024;
const LANE_THROTTLE_MIN_BPS: u64 = 250 * 1024;
/// Safe inner L3 packet cap for the UDP AEGIS-128L + RLC track (wire overhead = 30 B + L3/UDP):
/// - Outer IPv4 (`20 + 8 + 30 = 58 B`): `1360 B` -> `1418 B` outer (safe under PPPoE `1492` & Android `1300` TUN).
/// - Outer IPv6 (`40 + 8 + 30 = 78 B`): `1200 B` -> `1278 B` outer (safe under RFC 8200 `1280 B` IPv6 min PMTU).
/// Larger non-GSO packets seamlessly route over the kTLS TCP lane instead of hitting outer PMTU blackholes.
const UDP_SAFE_INNER_MTU_V4: usize = 1360;
const UDP_SAFE_INNER_MTU_V6: usize = 1200;
const UDP_TRACK_SWITCH_HYSTERESIS_US: u64 = 15_000;
const LANE_SIBLING_MIGRATE_MIN_AGE: Duration = Duration::from_secs(6);
const LANE_SIBLING_MIGRATE_DELTA_US: u64 = 60_000;
const DIAL_ADDR_REPROBE_INTERVAL: Duration = Duration::from_secs(300);
/// If no authenticated UDP keepalive/data arrives within 3s (12x the 250ms keepalive interval),
/// both client and exit server immediately treat the UDP track as dead and fail over Pure-L3
/// datagrams onto the healthy kTLS TCP lane instead of blackholing on a UDP-blocked path.
const UDP_LIVENESS_TIMEOUT: Duration = Duration::from_secs(3);
/// Maximum safe 32-bit UDP AEGIS-128L wire counter before forcing a session rekey
/// (leaves headroom below `u32::MAX` so the wire counter can never wrap or reuse a nonce).
const UDP_MAX_TX_COUNTER: u64 = (u32::MAX as u64) - 16;
/// Minimum duration a connected lane must survive after `HELLO_ACK` before resetting reconnect backoff.
const LANE_HEALTHY_SESSION_MIN_AGE: Duration = Duration::from_secs(5);
/// Maximum concurrent unauthenticated pre-auth REALITY handshakes on the exit server.
const MAX_CONCURRENT_PRE_AUTH_HANDSHAKES: usize = 256;

const L4_STATE_OPEN: u8 = 0;
const L4_STATE_RESET: u8 = 1;
const L4_STATE_SHUTDOWN: u8 = 2;

#[inline]
fn l4_state_to_io_error(state: u8) -> io::Error {
    match state {
        L4_STATE_SHUTDOWN => {
            io::Error::new(io::ErrorKind::BrokenPipe, "native L4 tunnel shut down")
        }
        _ => io::Error::new(io::ErrorKind::ConnectionReset, "native L4 stream reset"),
    }
}

#[inline]
fn alloc_udp_tx_counter(counter: &mut u64) -> Option<u32> {
    let cur = *counter;
    if cur == 0 || cur > UDP_MAX_TX_COUNTER {
        return None;
    }
    *counter = cur + 1;
    Some(cur as u32)
}

#[inline]
fn safe_udp_inner_mtu(outer_is_v6: bool) -> usize {
    if outer_is_v6 {
        UDP_SAFE_INNER_MTU_V6
    } else {
        UDP_SAFE_INNER_MTU_V4
    }
}

static ANDROID_PRIMARY_NETWORK_HANDLE: AtomicU64 = AtomicU64::new(0);
static UNDERLAY_NETWORK_EPOCH: OnceLock<watch::Sender<u64>> = OnceLock::new();

fn underlay_network_epoch_tx() -> &'static watch::Sender<u64> {
    UNDERLAY_NETWORK_EPOCH.get_or_init(|| watch::channel(0u64).0)
}

fn subscribe_underlay_network_changed() -> watch::Receiver<u64> {
    underlay_network_epoch_tx().subscribe()
}

/// Record the current Android winning physical `Network.getNetworkHandle()` so Native v2
/// outbound TCP lanes and UDP AEGIS-RLC sockets bind via NDK `android_setsocknetwork`.
pub fn set_android_primary_network_handle(handle: Option<u64>) {
    ANDROID_PRIMARY_NETWORK_HANDLE.store(handle.unwrap_or(0), Ordering::Release);
}

pub fn android_primary_network_handle() -> Option<u64> {
    let raw = ANDROID_PRIMARY_NETWORK_HANDLE.load(Ordering::Acquire);
    (raw != 0).then_some(raw)
}

/// Notify all live Native v2 client pools that the underlying physical network changed
/// (e.g. Android Wi-Fi <-> 5G handoff), triggering immediate 0-RTT UDP socket rebind and
/// TCP lane reconnect onto the active physical interface.
pub fn notify_underlay_network_changed() {
    let tx = underlay_network_epoch_tx();
    let next = tx.borrow().wrapping_add(1);
    let _ = tx.send(next);
}

#[cfg(target_os = "android")]
#[link(name = "android")]
unsafe extern "C" {
    fn android_setsocknetwork(network: u64, fd: libc::c_int) -> libc::c_int;
}

#[cfg(target_os = "android")]
fn bind_fd_to_android_primary_network(fd: libc::c_int, remote_ip: IpAddr) {
    if remote_ip.is_loopback() {
        return;
    }
    if let Some(handle) = android_primary_network_handle() {
        let rc = unsafe { android_setsocknetwork(handle, fd) };
        if rc != 0 {
            tracing::debug!(
                network_handle = handle,
                error = ?io::Error::last_os_error(),
                "best-effort android_setsocknetwork failed on native v2 socket"
            );
        }
    }
}
const L4_MAX_CHUNK: usize = 16 * 1024;
const DEFAULT_RTT_US: u64 = 20_000;
const DEFAULT_CWND_BYTES: usize = 128 * 1024;

#[cfg(any(target_os = "linux", target_os = "android"))]
const LINUX_TCP_NOTSENT_LOWAT: libc::c_int = 25;
#[cfg(any(target_os = "linux", target_os = "android"))]
const LINUX_TCP_CONGESTION: libc::c_int = 13;
#[cfg(any(target_os = "linux", target_os = "android"))]
const NATIVE_TCP_NOTSENT_LOWAT_BYTES: libc::c_int = 128 * 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct L3FrameFlags(pub u8);

impl L3FrameFlags {
    pub const RAW_IP: Self = Self(L3_FLAG_RAW_IP);
    pub const VNET_GSO: Self = Self(L3_FLAG_VNET_GSO);

    pub fn is_vnet_gso(self) -> bool {
        (self.0 & L3_FLAG_VNET_GSO) != 0
    }

    pub fn is_compact_src(self) -> bool {
        (self.0 & L3_FLAG_COMPACT_SRC) != 0
    }
}

#[derive(Clone, Debug)]
pub struct L3InboundPacket {
    pub endpoint_id: String,
    pub flags: L3FrameFlags,
    pub payload: BytesMut,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum NativeL4Target {
    Ip(SocketAddr),
    Domain(String, u16),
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

/// Live telemetry snapshot of a Native v2 client endpoint for observability and benchmarks.
#[derive(Debug, Clone, Default)]
pub struct NativeV2EndpointStats {
    pub session_id: u64,
    pub negotiated_slot: u16,
    pub udp_active: bool,
    pub udp_tx_source: u64,
    pub udp_tx_repair: u64,
    pub udp_rx_source: u64,
    pub udp_rx_recovered: u64,
    pub tcp_tx_frames: u64,
    pub tcp_rx_frames: u64,
    pub ecn_ce_marked: u64,
    pub pure_acks_thinned: u64,
    pub lane_srtt_us: Vec<u64>,
}

struct OutboundFrame {
    flags: u8,
    payload: Bytes,
    enqueued_at: Instant,
    /// Optional per-stream cancel flag (set only on abnormal L4 reset/cancellation, never on clean EOF).
    cancelled: Option<Arc<AtomicBool>>,
}

impl OutboundFrame {
    #[inline]
    fn new(flags: u8, payload: Bytes) -> Self {
        Self {
            flags,
            payload,
            enqueued_at: Instant::now(),
            cancelled: None,
        }
    }

    #[inline]
    fn with_cancel(flags: u8, payload: Bytes, cancelled: Arc<AtomicBool>) -> Self {
        Self {
            flags,
            payload,
            enqueued_at: Instant::now(),
            cancelled: Some(cancelled),
        }
    }
}

struct LaneTelemetry {
    alive: AtomicBool,
    srtt_us: AtomicU64,
    rttvar_us: AtomicU64,
    min_srtt_us: AtomicU64,
    queued_bytes: AtomicUsize,
    active_l4_streams: AtomicUsize,
    in_flight_l4_bytes: AtomicUsize,
    conn_rx_bytes: AtomicU64,
    recent_rx_bps: AtomicU64,
    connected_addr_idx: AtomicUsize,
    udp_port: AtomicU16,
    peer_ip: RwLock<Option<IpAddr>>,
}

impl LaneTelemetry {
    fn new() -> Self {
        Self {
            alive: AtomicBool::new(false),
            srtt_us: AtomicU64::new(0),
            rttvar_us: AtomicU64::new(0),
            min_srtt_us: AtomicU64::new(0),
            queued_bytes: AtomicUsize::new(0),
            active_l4_streams: AtomicUsize::new(0),
            in_flight_l4_bytes: AtomicUsize::new(0),
            conn_rx_bytes: AtomicU64::new(0),
            recent_rx_bps: AtomicU64::new(0),
            connected_addr_idx: AtomicUsize::new(usize::MAX),
            udp_port: AtomicU16::new(0),
            peer_ip: RwLock::new(None),
        }
    }

    fn reset_connection_metrics(&self) {
        self.srtt_us.store(0, Ordering::Relaxed);
        self.rttvar_us.store(0, Ordering::Relaxed);
        self.min_srtt_us.store(0, Ordering::Relaxed);
        self.in_flight_l4_bytes.store(0, Ordering::Relaxed);
        self.conn_rx_bytes.store(0, Ordering::Relaxed);
        self.recent_rx_bps.store(0, Ordering::Relaxed);
        self.udp_port.store(0, Ordering::Relaxed);
        *self.peer_ip.write() = None;
    }

    fn record_rtt_us(&self, sample: u64) {
        let sample = sample.max(100);
        let prev = self.srtt_us.load(Ordering::Relaxed);
        if prev == 0 {
            self.srtt_us.store(sample, Ordering::Relaxed);
            self.rttvar_us.store(sample / 2, Ordering::Relaxed);
            self.min_srtt_us.store(sample, Ordering::Relaxed);
        } else {
            let diff = prev.abs_diff(sample);
            let prev_var = self.rttvar_us.load(Ordering::Relaxed);
            let next_var = (prev_var * 3 + diff + 2) / 4;
            let next_srtt = (prev * 7 + sample + 4) / 8;
            self.srtt_us.store(next_srtt, Ordering::Relaxed);
            self.rttvar_us.store(next_var, Ordering::Relaxed);
            let _ = self
                .min_srtt_us
                .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |cur| {
                    if cur == 0 || sample < cur {
                        Some(sample)
                    } else {
                        None
                    }
                });
        }
    }
}

#[derive(Clone, Debug, Default)]
struct DialAddrTelemetry {
    srtt_us: u64,
    consecutive_fails: u32,
    last_probe_at: Option<Instant>,
}

#[derive(Clone, Debug)]
struct UdpHandshakeParams {
    remote_addr: SocketAddr,
    conn_id: u32,
    aegis_key: [u8; 16],
    owner_lane: usize,
    owner_rtt_us: u64,
}

struct ClientUdpTrack {
    tx: mpsc::Sender<OutboundFrame>,
    active: AtomicBool,
    remote_is_v6: AtomicBool,
    srtt_us: AtomicU64,
    loss_permille: AtomicU32,
    tx_source: AtomicU64,
    tx_repair: AtomicU64,
    rx_source: AtomicU64,
    rx_recovered: AtomicU64,
    /// Optional forced FEC redundancy interval (e.g., for testing / high-loss tuning).
    forced_fec_interval: AtomicUsize,
    params: RwLock<Option<UdpHandshakeParams>>,
    rebind_notify: tokio::sync::Notify,
}

struct ClientL4StreamEntry {
    lane_idx: usize,
    open_waiter: Option<oneshot::Sender<io::Result<()>>>,
    rx_tx: Option<mpsc::UnboundedSender<Bytes>>,
    rx_queued_bytes: Arc<AtomicUsize>,
    reset_tx: watch::Sender<u8>,
    pending_window_credit: Arc<AtomicU32>,
}

const SHUTDOWN_GRACE_TIMEOUT: Duration = Duration::from_millis(1500);

struct TaskCountGuard {
    counter: Arc<AtomicUsize>,
}

impl TaskCountGuard {
    fn new(counter: Arc<AtomicUsize>) -> Self {
        counter.fetch_add(1, Ordering::AcqRel);
        Self { counter }
    }
}

impl Drop for TaskCountGuard {
    fn drop(&mut self) {
        self.counter.fetch_sub(1, Ordering::AcqRel);
    }
}

struct AbortOnDropHandles(Vec<tokio::task::JoinHandle<()>>);

impl Drop for AbortOnDropHandles {
    fn drop(&mut self) {
        for handle in &self.0 {
            if !handle.is_finished() {
                handle.abort();
            }
        }
    }
}

struct ExternalTaskHandle {
    abort: tokio::task::AbortHandle,
    done_rx: oneshot::Receiver<()>,
}

struct AbortOnDropExternalHandles(Vec<ExternalTaskHandle>);

impl Drop for AbortOnDropExternalHandles {
    fn drop(&mut self) {
        for ext in &self.0 {
            if !ext.abort.is_finished() {
                ext.abort.abort();
            }
        }
    }
}

async fn wait_for_shutdown(rx: &mut watch::Receiver<bool>) {
    let _ = rx.wait_for(|&closed| closed).await;
}

async fn run_with_task_guard<F: std::future::Future<Output = ()>>(
    fut: F,
    guard: TaskCountGuard,
    done_tx: Option<oneshot::Sender<()>>,
) {
    fut.await;
    drop(guard);
    drop(done_tx);
}

async fn await_or_abort_handles_until(
    handles: Vec<tokio::task::JoinHandle<()>>,
    deadline: tokio::time::Instant,
) {
    let mut remaining = AbortOnDropHandles(handles);
    let mut pending = AbortOnDropHandles(Vec::new());
    while let Some(handle) = remaining.0.last_mut() {
        if handle.is_finished() {
            let h = remaining.0.pop().unwrap();
            let _ = h.await;
            continue;
        }
        let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
        if rem.is_zero() {
            let h = remaining.0.pop().unwrap();
            h.abort();
            pending.0.push(h);
        } else {
            match tokio::time::timeout(rem, handle).await {
                Ok(_) => {
                    let _ = remaining.0.pop();
                }
                Err(_) => {
                    let h = remaining.0.pop().unwrap();
                    h.abort();
                    pending.0.push(h);
                }
            }
        }
    }
    while let Some(handle) = pending.0.pop() {
        let _ = handle.await;
    }
}

async fn await_or_abort_external_until(
    handles: Vec<ExternalTaskHandle>,
    deadline: tokio::time::Instant,
) {
    let mut remaining = AbortOnDropExternalHandles(handles);
    let mut pending = AbortOnDropExternalHandles(Vec::new());
    while let Some(ext) = remaining.0.last_mut() {
        if ext.abort.is_finished() {
            let e = remaining.0.pop().unwrap();
            let _ = e.done_rx.await;
            continue;
        }
        let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
        if rem.is_zero() {
            let e = remaining.0.pop().unwrap();
            e.abort.abort();
            pending.0.push(e);
        } else {
            match tokio::time::timeout(rem, &mut ext.done_rx).await {
                Ok(_) => {
                    let _ = remaining.0.pop();
                }
                Err(_) => {
                    let e = remaining.0.pop().unwrap();
                    e.abort.abort();
                    pending.0.push(e);
                }
            }
        }
    }
    while let Some(ext) = pending.0.pop() {
        let _ = ext.done_rx.await;
    }
}

struct EndpointLaneGroup {
    target: NativeL3EndpointTarget,
    session_id: AtomicU64,
    negotiated_slot: AtomicU16,
    server_l4_flow_ctrl: AtomicBool,
    lanes: Vec<mpsc::Sender<OutboundFrame>>,
    lane_ctrls: Vec<mpsc::Sender<OutboundFrame>>,
    lane_has_pending_window: Vec<AtomicBool>,
    lane_window_notifies: Vec<Arc<tokio::sync::Notify>>,
    lane_stats: Vec<Arc<LaneTelemetry>>,
    addr_stats: Mutex<Vec<DialAddrTelemetry>>,
    lane_router: Arc<RwLock<AnchorHash>>,
    pending_pings: Arc<Mutex<HashMap<u64, (usize, oneshot::Sender<Instant>)>>>,
    internal_ping_seq: AtomicU64,
    l4_streams: Arc<Mutex<HashMap<u32, ClientL4StreamEntry>>>,
    next_l4_stream_id: AtomicU32,
    udp_track: Arc<ClientUdpTrack>,
    path_bandit: Mutex<LinUcbPathBandit>,
    tcp_tx_frames: AtomicU64,
    tcp_rx_frames: AtomicU64,
    ecn_ce_marked: AtomicU64,
    pure_acks_thinned: AtomicU64,
    front_padding_enabled: AtomicBool,
    rekey_tx: watch::Sender<u64>,
    shutdown_tx: watch::Sender<bool>,
    tasks: Mutex<Vec<tokio::task::JoinHandle<()>>>,
    active_tasks: Arc<AtomicUsize>,
}

impl EndpointLaneGroup {
    fn subscribe_shutdown(&self) -> watch::Receiver<bool> {
        self.shutdown_tx.subscribe()
    }

    fn subscribe_rekey(&self) -> watch::Receiver<u64> {
        self.rekey_tx.subscribe()
    }

    fn trigger_udp_rekey(&self) {
        self.udp_track.active.store(false, Ordering::Relaxed);
        *self.udp_track.params.write() = None;
        let old = self.session_id.load(Ordering::Relaxed);
        let mut sid_bytes = [0u8; 8];
        let mut next = old;
        while next == old || next == 0 {
            rand::rngs::OsRng.fill_bytes(&mut sid_bytes);
            next = u64::from_be_bytes(sid_bytes).max(1);
        }
        self.session_id.store(next, Ordering::Release);
        self.rekey_tx.send_modify(|v| *v = v.wrapping_add(1));
    }

    fn is_shutting_down(&self) -> bool {
        *self.shutdown_tx.borrow()
    }

    fn signal_shutdown(&self) {
        self.shutdown_tx.send_replace(true);
        self.udp_track.active.store(false, Ordering::Relaxed);
        for st in &self.lane_stats {
            st.alive.store(false, Ordering::Relaxed);
        }
        for (_, mut entry) in self.l4_streams.lock().drain() {
            entry.reset_tx.send_replace(L4_STATE_SHUTDOWN);
            if let Some(w) = entry.open_waiter.take() {
                let _ = w.send(Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "native endpoint shutting down",
                )));
            }
        }
        self.pending_pings.lock().clear();
    }

    fn take_tasks(&self) -> Vec<tokio::task::JoinHandle<()>> {
        let mut guard = self.tasks.lock();
        std::mem::take(&mut *guard)
    }

    fn abort_tasks(&self) {
        for handle in self.take_tasks() {
            if !handle.is_finished() {
                handle.abort();
            }
        }
    }

    async fn shutdown_and_wait(&self) {
        self.signal_shutdown();
        let handles = self.take_tasks();
        let deadline = tokio::time::Instant::now() + SHUTDOWN_GRACE_TIMEOUT;
        await_or_abort_handles_until(handles, deadline).await;
    }
}

/// Special sentinel for `set_udp_fec_interval` to explicitly disable automatic Gilbert-Elliott FEC
/// (useful for clean A/B benchmarking against Sliding-Window RLC).
pub const UDP_FEC_DISABLED: usize = usize::MAX;

type LanePermitFuture =
    Pin<Box<dyn std::future::Future<Output = io::Result<mpsc::OwnedPermit<OutboundFrame>>> + Send>>;

/// Full-duplex inline L4 TCP stream multiplexed over a Native Protocol v2 REALITY/kTLS tunnel.
pub struct NativeL4Stream {
    stream_id: u32,
    pinned_lane: usize,
    group: Arc<EndpointLaneGroup>,
    rx: mpsc::UnboundedReceiver<Bytes>,
    rx_queued_bytes: Arc<AtomicUsize>,
    reset_rx: watch::Receiver<u8>,
    pending_window_credit: Arc<AtomicU32>,
    tx_reserve: Option<LanePermitFuture>,
    read_buf: Bytes,
    read_eof: bool,
    fin_sent: bool,
    current_window: usize,
    unacked_consumed: usize,
    rate_window_start: Instant,
    rate_window_bytes: usize,
    grow_window_start: Instant,
    grow_window_bytes: usize,
}

#[inline]
fn maybe_grow_l4_window(
    current_window: usize,
    elapsed_us: u64,
    bps: u64,
    srtt_us: u64,
    rx_queued: usize,
) -> Option<usize> {
    if current_window >= L4_MAX_WINDOW_BYTES {
        return None;
    }
    // Only grow when the local consumer is keeping up (not HoL-stalled).
    if rx_queued > current_window / 2 {
        return None;
    }
    // Avoid high-RTT Catch-22 deadlock: at RTT >= 175ms a 256 KiB window cannot physically reach
    // 1.5 MB/s, so also treat draining a full `current_window` within 3*SRTT (clamped 600ms..2.5s)
    // as window-bound and double toward `L4_MAX_WINDOW_BYTES`.
    let window_bound_budget_us = srtt_us
        .saturating_mul(3)
        .clamp(L4_GROW_MIN_BUDGET_US, L4_GROW_MAX_BUDGET_US);
    if bps >= L4_GROW_FAST_BPS || elapsed_us <= window_bound_budget_us {
        Some((current_window * 2).min(L4_MAX_WINDOW_BYTES))
    } else {
        None
    }
}

impl NativeL4Stream {
    fn send_control(&self, flag: u8) {
        if flag == L4_FLAG_RST {
            send_l4_rst_for_sid(&self.group, self.pinned_lane, self.stream_id);
        } else {
            let mut payload = BytesMut::with_capacity(4);
            payload.put_u32(self.stream_id);
            let _ = enqueue_lane_frame(&self.group, self.pinned_lane, flag, payload.freeze());
        }
    }

    fn check_write_open(&self) -> io::Result<()> {
        let state = *self.reset_rx.borrow();
        if state != L4_STATE_OPEN {
            return Err(l4_state_to_io_error(state));
        }
        if self.group.is_shutting_down()
            || self
                .group
                .lanes
                .get(self.pinned_lane)
                .is_none_or(|tx| tx.is_closed())
        {
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "native L4 tunnel closed",
            ));
        }
        Ok(())
    }

    fn poll_lane_permit(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<io::Result<mpsc::OwnedPermit<OutboundFrame>>> {
        if let Err(err) = self.check_write_open() {
            self.tx_reserve = None;
            return Poll::Ready(Err(err));
        }
        if self.tx_reserve.is_none() {
            let Some(tx) = self.group.lanes.get(self.pinned_lane) else {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "native L4 tunnel closed",
                )));
            };
            match tx.clone().try_reserve_owned() {
                Ok(permit) => return Poll::Ready(Ok(permit)),
                Err(mpsc::error::TrySendError::Closed(_)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        "native L4 tunnel closed",
                    )));
                }
                Err(mpsc::error::TrySendError::Full(_)) => {
                    let tx_owned = tx.clone();
                    let mut reset_rx = self.reset_rx.clone();
                    let mut shutdown_rx = self.group.subscribe_shutdown();
                    self.tx_reserve = Some(Box::pin(async move {
                        tokio::select! {
                            biased;
                            _ = wait_for_shutdown(&mut shutdown_rx) => Err(io::Error::new(
                                io::ErrorKind::BrokenPipe,
                                "native L4 tunnel shut down",
                            )),
                            res = reset_rx.wait_for(|&s| s != L4_STATE_OPEN) => {
                                let s = res.map(|r| *r).unwrap_or(L4_STATE_RESET);
                                Err(l4_state_to_io_error(s))
                            }
                            res = tx_owned.reserve_owned() => res.map_err(|_| io::Error::new(
                                io::ErrorKind::BrokenPipe,
                                "native L4 tunnel closed",
                            )),
                        }
                    }));
                }
            }
        }
        let fut = self.tx_reserve.as_mut().unwrap();
        match fut.as_mut().poll(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(res) => {
                self.tx_reserve = None;
                match res {
                    Ok(permit) => {
                        if let Err(err) = self.check_write_open() {
                            Poll::Ready(Err(err))
                        } else {
                            Poll::Ready(Ok(permit))
                        }
                    }
                    Err(err) => Poll::Ready(Err(err)),
                }
            }
        }
    }

    fn on_bytes_consumed(&mut self, n: usize) {
        if n == 0 {
            return;
        }
        let _ = self
            .rx_queued_bytes
            .fetch_update(Ordering::AcqRel, Ordering::Relaxed, |v| {
                Some(v.saturating_sub(n))
            });
        if let Some(st) = self.group.lane_stats.get(self.pinned_lane) {
            let _ = st
                .in_flight_l4_bytes
                .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |v| {
                    Some(v.saturating_sub(n))
                });
        }

        self.unacked_consumed = self.unacked_consumed.saturating_add(n);
        self.rate_window_bytes = self.rate_window_bytes.saturating_add(n);
        self.grow_window_bytes = self.grow_window_bytes.saturating_add(n);

        if self.rate_window_bytes >= L4_INIT_WINDOW_BYTES {
            let elapsed_us = self.rate_window_start.elapsed().as_micros().max(1) as u64;
            let bps = (self.rate_window_bytes as u64)
                .saturating_mul(1_000_000)
                .saturating_div(elapsed_us);
            if let Some(st) = self.group.lane_stats.get(self.pinned_lane) {
                st.recent_rx_bps.store(bps, Ordering::Relaxed);
            }
            self.rate_window_start = Instant::now();
            self.rate_window_bytes = 0;
        }

        if self.grow_window_bytes >= self.current_window {
            let elapsed_us = self.grow_window_start.elapsed().as_micros().max(1) as u64;
            let bps = (self.grow_window_bytes as u64)
                .saturating_mul(1_000_000)
                .saturating_div(elapsed_us);
            let srtt_us = self
                .group
                .lane_stats
                .get(self.pinned_lane)
                .map(|st| st.srtt_us.load(Ordering::Relaxed))
                .unwrap_or(0);
            let rx_queued = self.rx_queued_bytes.load(Ordering::Relaxed);
            if let Some(next_win) =
                maybe_grow_l4_window(self.current_window, elapsed_us, bps, srtt_us, rx_queued)
            {
                self.unacked_consumed = self
                    .unacked_consumed
                    .saturating_add(next_win - self.current_window);
                self.current_window = next_win;
            }
            self.grow_window_start = Instant::now();
            self.grow_window_bytes = 0;
        }

        let threshold = (self.current_window / 4).clamp(32 * 1024, 256 * 1024);
        if self.unacked_consumed >= threshold
            && self.group.server_l4_flow_ctrl.load(Ordering::Acquire)
        {
            let carried = self.pending_window_credit.swap(0, Ordering::AcqRel) as usize;
            let credit = self
                .unacked_consumed
                .saturating_add(carried)
                .min(u32::MAX as usize) as u32;
            let mut payload = BytesMut::with_capacity(8);
            payload.put_u32(self.stream_id);
            payload.put_u32(credit);
            if enqueue_lane_ctrl_frame(
                &self.group,
                self.pinned_lane,
                L4_FLAG_WINDOW,
                payload.freeze(),
            ) {
                self.unacked_consumed = 0;
            } else {
                // Control channel is currently full: stash credit into the per-stream atomic
                // and wake the lane writer so it flushes L4_FLAG_WINDOW directly without waiting
                // for another poll_read().
                let _ = self.pending_window_credit.fetch_update(
                    Ordering::AcqRel,
                    Ordering::Relaxed,
                    |cur| Some(cur.saturating_add(credit)),
                );
                self.unacked_consumed = 0;
                if let Some(flag) = self.group.lane_has_pending_window.get(self.pinned_lane) {
                    flag.store(true, Ordering::Release);
                }
                if let Some(notify) = self.group.lane_window_notifies.get(self.pinned_lane) {
                    notify.notify_one();
                }
            }
        }
    }
}

impl Drop for NativeL4Stream {
    fn drop(&mut self) {
        if self.rate_window_bytes >= 64 * 1024 {
            let elapsed_us = self.rate_window_start.elapsed().as_micros() as u64;
            if elapsed_us >= 500_000 {
                let bps = (self.rate_window_bytes as u64)
                    .saturating_mul(1_000_000)
                    .saturating_div(elapsed_us);
                if let Some(st) = self.group.lane_stats.get(self.pinned_lane) {
                    st.recent_rx_bps.store(bps, Ordering::Relaxed);
                }
            }
        }
        let leftover = self
            .rx_queued_bytes
            .swap(0, Ordering::AcqRel)
            .saturating_add(self.read_buf.len());
        if leftover > 0 {
            if let Some(st) = self.group.lane_stats.get(self.pinned_lane) {
                let _ =
                    st.in_flight_l4_bytes
                        .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |v| {
                            Some(v.saturating_sub(leftover))
                        });
            }
        }
        if *self.reset_rx.borrow() == L4_STATE_OPEN {
            if !self.read_eof {
                // Client dropped stream before remote EOF: send L4_RST so the exit immediately aborts
                // upstream reads and purges any stale queued L4_DATA frames from the lane writer.
                self.send_control(L4_FLAG_RST);
            } else if !self.fin_sent {
                self.send_control(L4_FLAG_FIN);
            }
        }
        if let Some(st) = self.group.lane_stats.get(self.pinned_lane) {
            let _ = st
                .active_l4_streams
                .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |v| {
                    Some(v.saturating_sub(1))
                });
        }
        self.group.l4_streams.lock().remove(&self.stream_id);
    }
}

impl AsyncRead for NativeL4Stream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if !self.read_buf.is_empty() {
            let n = buf.remaining().min(self.read_buf.len());
            buf.put_slice(&self.read_buf.split_to(n));
            self.on_bytes_consumed(n);
            return Poll::Ready(Ok(()));
        }
        if self.read_eof {
            return Poll::Ready(Ok(()));
        }
        match self.rx.poll_recv(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(None) => {
                self.read_eof = true;
                let state = *self.reset_rx.borrow();
                if state != L4_STATE_OPEN {
                    Poll::Ready(Err(l4_state_to_io_error(state)))
                } else {
                    Poll::Ready(Ok(()))
                }
            }
            Poll::Ready(Some(chunk)) => {
                if chunk.is_empty() {
                    self.read_eof = true;
                    return Poll::Ready(Ok(()));
                }
                let n = buf.remaining().min(chunk.len());
                buf.put_slice(&chunk[..n]);
                if n < chunk.len() {
                    self.read_buf = chunk.slice(n..);
                }
                self.on_bytes_consumed(n);
                Poll::Ready(Ok(()))
            }
        }
    }
}

impl AsyncWrite for NativeL4Stream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if buf.is_empty() {
            return match self.check_write_open() {
                Ok(()) => Poll::Ready(Ok(0)),
                Err(err) => Poll::Ready(Err(err)),
            };
        }
        let permit = match self.poll_lane_permit(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
            Poll::Ready(Ok(permit)) => permit,
        };
        let take = buf.len().min(L4_MAX_CHUNK);
        let mut payload = BytesMut::with_capacity(4 + take);
        payload.put_u32(self.stream_id);
        payload.extend_from_slice(&buf[..take]);
        send_via_lane_permit(
            &self.group,
            self.pinned_lane,
            permit,
            L4_FLAG_DATA,
            payload.freeze(),
        );
        Poll::Ready(Ok(take))
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.fin_sent {
            return Poll::Ready(Ok(()));
        }
        let permit = match self.poll_lane_permit(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
            Poll::Ready(Ok(permit)) => permit,
        };
        let mut payload = BytesMut::with_capacity(4);
        payload.put_u32(self.stream_id);
        send_via_lane_permit(
            &self.group,
            self.pinned_lane,
            permit,
            L4_FLAG_FIN,
            payload.freeze(),
        );
        self.fin_sent = true;
        Poll::Ready(Ok(()))
    }
}

#[inline]
fn send_via_lane_permit(
    group: &EndpointLaneGroup,
    idx: usize,
    permit: mpsc::OwnedPermit<OutboundFrame>,
    flags: u8,
    payload: Bytes,
) {
    let len = payload.len();
    permit.send(OutboundFrame::new(flags, payload));
    if let Some(st) = group.lane_stats.get(idx) {
        st.queued_bytes.fetch_add(len, Ordering::Relaxed);
    }
    group.tcp_tx_frames.fetch_add(1, Ordering::Relaxed);
}

#[inline]
fn send_l4_rst_for_sid(group: &EndpointLaneGroup, idx: usize, sid: u32) {
    let mut payload = BytesMut::with_capacity(4);
    payload.put_u32(sid);
    let bytes = payload.freeze();
    if !enqueue_lane_ctrl_frame(group, idx, L4_FLAG_RST, bytes.clone()) {
        let _ = enqueue_lane_frame(group, idx, L4_FLAG_RST, bytes);
    }
}

#[inline]
fn enqueue_lane_frame(group: &EndpointLaneGroup, idx: usize, flags: u8, payload: Bytes) -> bool {
    let Some(tx) = group.lanes.get(idx) else {
        return false;
    };
    let len = payload.len();
    if tx.try_send(OutboundFrame::new(flags, payload)).is_ok() {
        if let Some(st) = group.lane_stats.get(idx) {
            st.queued_bytes.fetch_add(len, Ordering::Relaxed);
        }
        group.tcp_tx_frames.fetch_add(1, Ordering::Relaxed);
        true
    } else {
        false
    }
}

#[inline]
fn enqueue_lane_ctrl_frame(
    group: &EndpointLaneGroup,
    idx: usize,
    flags: u8,
    payload: Bytes,
) -> bool {
    let Some(tx) = group.lane_ctrls.get(idx) else {
        return false;
    };
    if tx.try_send(OutboundFrame::new(flags, payload)).is_ok() {
        group.tcp_tx_frames.fetch_add(1, Ordering::Relaxed);
        true
    } else {
        false
    }
}

fn select_best_tcp_lane(group: &EndpointLaneGroup, flow_hash: u64) -> usize {
    if group.lanes.len() <= 1 {
        return 0;
    }
    let primary = group
        .lane_router
        .read()
        .get_bucket(flow_hash)
        .unwrap_or((flow_hash as usize) % group.lanes.len());
    let mut metrics = [LaneScheduleMetrics {
        alive: false,
        srtt_us: DEFAULT_RTT_US,
        rttvar_us: 2_000,
        queued_bytes: 0,
        cwnd_bytes: DEFAULT_CWND_BYTES,
        queue_full: false,
    }; 8];
    let n = group.lanes.len().min(8);
    for i in 0..n {
        let st = &group.lane_stats[i];
        let srtt = st.srtt_us.load(Ordering::Relaxed);
        metrics[i] = LaneScheduleMetrics {
            alive: st.alive.load(Ordering::Relaxed) && !group.lanes[i].is_closed(),
            srtt_us: if srtt > 0 { srtt } else { DEFAULT_RTT_US },
            rttvar_us: st.rttvar_us.load(Ordering::Relaxed),
            queued_bytes: st.queued_bytes.load(Ordering::Relaxed),
            cwnd_bytes: DEFAULT_CWND_BYTES,
            queue_full: group.lanes[i].capacity() == 0,
        };
    }
    select_lane_ecf(primary, &metrics[..n])
}

/// Select the lowest-latency / least-loaded alive TCP lane for a brand-new Inline L4 stream.
/// Prefers the lowest measured `srtt_us` lane for interactive traffic while naturally spreading
/// concurrent multi-stream bulk transfers across all alive lanes via an active-stream penalty.
fn select_best_l4_lane(group: &EndpointLaneGroup, stream_id: u64) -> usize {
    let n = group.lanes.len();
    if n <= 1 {
        return 0;
    }
    let mut best_score = u64::MAX;
    let mut scores = [u64::MAX; 8];
    let limit = n.min(8);
    for i in 0..limit {
        let st = &group.lane_stats[i];
        let alive = st.alive.load(Ordering::Relaxed) && !group.lanes[i].is_closed();
        if !alive || group.lanes[i].capacity() == 0 {
            continue;
        }
        let srtt = st.srtt_us.load(Ordering::Relaxed);
        let rtt_us = if srtt > 0 { srtt } else { DEFAULT_RTT_US };
        let active = st.active_l4_streams.load(Ordering::Relaxed) as u64;
        let inflight = st.in_flight_l4_bytes.load(Ordering::Relaxed) as u64;
        // Combine measured end-to-end RTT, active stream count, and unread backlog so new
        // interactive / DoH requests steer clear of congested or throttled bulk lanes.
        let score = rtt_us
            .saturating_add(active.saturating_mul(40_000))
            .saturating_add(inflight / 4);
        scores[i] = score;
        if score < best_score {
            best_score = score;
        }
    }
    if best_score == u64::MAX {
        return (stream_id as usize) % n;
    }
    let threshold = best_score.saturating_mul(5) / 4; // 25% tie-breaking band for equal-RTT lanes
    let mut cands = [0usize; 8];
    let mut count = 0usize;
    for i in 0..limit {
        if scores[i] <= threshold {
            cands[count] = i;
            count += 1;
        }
    }
    cands[(stream_id as usize) % count]
}

/// Inspect whether an inner L3 packet is UDP/ICMP (zero-HoL ideal for the UDP AEGIS-RLC track).
#[inline]
fn is_realtime_datagram_l3(payload: &[u8], flags: L3FrameFlags) -> bool {
    let off = if flags.is_vnet_gso() { 10 } else { 0 };
    if payload.len() <= off {
        return false;
    }
    let ip = &payload[off..];
    match ip[0] >> 4 {
        4 if ip.len() >= 20 => matches!(ip[9], 1 | 17), // ICMP or UDP
        6 if ip.len() >= 40 => matches!(ip[6], 17 | 58), // UDP or ICMPv6
        _ => false,
    }
}

/// Multi-endpoint, multi-lane hybrid L3/L4 REALITY v2 outbound pool for Vela clients.
pub struct NativeL3ClientPool {
    groups: RwLock<HashMap<String, Arc<EndpointLaneGroup>>>,
    retired_cleanups: Mutex<Vec<tokio::task::JoinHandle<()>>>,
    inbound_tx: mpsc::Sender<L3InboundPacket>,
    ping_seq: AtomicU64,
}

impl NativeL3ClientPool {
    pub fn new(inbound_tx: mpsc::Sender<L3InboundPacket>) -> Self {
        Self {
            groups: RwLock::new(HashMap::new()),
            retired_cleanups: Mutex::new(Vec::new()),
            inbound_tx,
            ping_seq: AtomicU64::new(1),
        }
    }

    fn retire_groups(&self, retired: Vec<Arc<EndpointLaneGroup>>) {
        if retired.is_empty() {
            return;
        }
        if let Ok(rt) = tokio::runtime::Handle::try_current() {
            let mut cleanups = self.retired_cleanups.lock();
            cleanups.retain(|h| !h.is_finished());
            for group in retired {
                cleanups.push(rt.spawn(async move {
                    group.shutdown_and_wait().await;
                }));
            }
        } else {
            for group in retired {
                group.abort_tasks();
            }
        }
    }

    /// Reconcile configured `VelaNative` endpoints, keeping unchanged live lanes intact.
    pub fn sync_endpoints(&self, targets: Vec<NativeL3EndpointTarget>) {
        let mut next_map: HashMap<String, Arc<EndpointLaneGroup>> =
            HashMap::with_capacity(targets.len());
        let mut retired = Vec::new();
        {
            let mut old_groups = self.groups.write();

            for target in targets {
                let group = match old_groups.get(&target.id) {
                    Some(existing) if existing.target == target => Arc::clone(existing),
                    _ => spawn_endpoint_lane_group(target.clone(), self.inbound_tx.clone()),
                };
                if let Some(prev) = next_map.insert(target.id.clone(), group)
                    && !old_groups
                        .get(&target.id)
                        .is_some_and(|old| Arc::ptr_eq(old, &prev))
                {
                    prev.signal_shutdown();
                    retired.push(prev);
                }
            }

            for (id, group) in old_groups.drain() {
                if !next_map
                    .get(&id)
                    .is_some_and(|next| Arc::ptr_eq(next, &group))
                {
                    group.signal_shutdown();
                    retired.push(group);
                }
            }
            *old_groups = next_map;
        }
        self.retire_groups(retired);
    }

    pub fn has_endpoint(&self, endpoint_id: &str) -> bool {
        self.groups.read().contains_key(endpoint_id)
    }

    /// Read live v2 telemetry snapshot for an endpoint (slot, UDP AEGIS-RLC counters, lane RTTs).
    pub fn endpoint_stats(&self, endpoint_id: &str) -> Option<NativeV2EndpointStats> {
        let g = self.groups.read().get(endpoint_id).cloned()?;
        Some(NativeV2EndpointStats {
            session_id: g.session_id.load(Ordering::Relaxed),
            negotiated_slot: g.negotiated_slot.load(Ordering::Relaxed),
            udp_active: g.udp_track.active.load(Ordering::Relaxed),
            udp_tx_source: g.udp_track.tx_source.load(Ordering::Relaxed),
            udp_tx_repair: g.udp_track.tx_repair.load(Ordering::Relaxed),
            udp_rx_source: g.udp_track.rx_source.load(Ordering::Relaxed),
            udp_rx_recovered: g.udp_track.rx_recovered.load(Ordering::Relaxed),
            tcp_tx_frames: g.tcp_tx_frames.load(Ordering::Relaxed),
            tcp_rx_frames: g.tcp_rx_frames.load(Ordering::Relaxed),
            ecn_ce_marked: g.ecn_ce_marked.load(Ordering::Relaxed),
            pure_acks_thinned: g.pure_acks_thinned.load(Ordering::Relaxed),
            lane_srtt_us: g
                .lane_stats
                .iter()
                .map(|s| s.srtt_us.load(Ordering::Relaxed))
                .collect(),
        })
    }

    /// Configure forced sliding-window RLC repair interval (`0` = automatic Gilbert-Elliott).
    pub fn set_udp_fec_interval(&self, endpoint_id: &str, every_n_source: usize) {
        if let Some(g) = self.groups.read().get(endpoint_id) {
            g.udp_track
                .forced_fec_interval
                .store(every_n_source, Ordering::Relaxed);
        }
    }

    /// Force a 0-RTT UDP local socket rebind (simulating Wi-Fi <-> 5G port/IP roam).
    pub fn trigger_udp_rebind(&self, endpoint_id: &str) {
        if let Some(g) = self.groups.read().get(endpoint_id) {
            g.udp_track.rebind_notify.notify_one();
        }
    }

    /// Enable or disable FRONT Rayleigh front-loaded padding on an endpoint.
    pub fn set_front_padding(&self, endpoint_id: &str, enabled: bool) {
        if let Some(g) = self.groups.read().get(endpoint_id) {
            g.front_padding_enabled.store(enabled, Ordering::Relaxed);
        }
    }

    /// Enqueue a raw L3 packet (or GSO super-packet). Automatically routes real-time UDP/ICMP
    /// (and LinUCB-preferred small packets) onto the UDP AEGIS-128L + Sliding-Window RLC track
    /// when active, falling back seamlessly to ECF-scheduled REALITY+kTLS TCP lanes sharing the
    /// exact same Exit Slot IP.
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
        let group = { self.groups.read().get(endpoint_id).cloned() };
        let Some(group) = group else {
            return false;
        };
        if group.is_shutting_down() || group.lanes.is_empty() {
            return false;
        }

        // Route non-GSO real-time UDP/ICMP datagrams onto the zero-HoL UDP AEGIS-RLC track when
        // active and preferred by the 4D LinUCB bandit; keep ordered L3 TCP on ECF-scheduled kTLS
        // TCP lanes so inner TCP never sees unordered-UDP spurious duplicate ACKs.
        let max_udp_inner =
            safe_udp_inner_mtu(group.udp_track.remote_is_v6.load(Ordering::Relaxed));
        let udp_eligible = !flags.is_vnet_gso()
            && payload.len() <= max_udp_inner
            && is_realtime_datagram_l3(&payload, flags)
            && group.udp_track.active.load(Ordering::Relaxed);
        if udp_eligible {
            let tcp_idx = select_best_tcp_lane(&group, flow_hash);
            let tcp_rtt = group.lane_stats[tcp_idx]
                .srtt_us
                .load(Ordering::Relaxed)
                .max(DEFAULT_RTT_US);
            let tcp_q = group.lane_stats[tcp_idx]
                .queued_bytes
                .load(Ordering::Relaxed);
            let udp_rtt = group
                .udp_track
                .srtt_us
                .load(Ordering::Relaxed)
                .max(DEFAULT_RTT_US);
            let udp_loss = (group.udp_track.loss_permille.load(Ordering::Relaxed) as f64) / 1000.0;
            let tcp_ctx = LinUcbPathBandit::context(tcp_rtt, (tcp_q as u64) * 8, 0.0);
            let udp_ctx = LinUcbPathBandit::context(udp_rtt, 0, udp_loss);
            let prefer_udp = udp_loss < 0.35
                || group
                    .path_bandit
                    .lock()
                    .select(&[(0, tcp_ctx), (1, udp_ctx)])
                    == Some(1);
            if prefer_udp
                && group
                    .udp_track
                    .tx
                    .try_send(OutboundFrame::new(flags.0, payload.clone()))
                    .is_ok()
            {
                return true;
            }
        }

        let idx = select_best_tcp_lane(&group, flow_hash);
        enqueue_lane_frame(&group, idx, flags.0, payload)
    }

    /// Force sending an L3 packet strictly over the UDP AEGIS-128L + Sliding-Window RLC track.
    pub fn try_send_packet_udp_only(
        &self,
        endpoint_id: &str,
        flags: L3FrameFlags,
        payload: Bytes,
    ) -> bool {
        let group = { self.groups.read().get(endpoint_id).cloned() };
        let Some(group) = group else {
            return false;
        };
        if group.is_shutting_down() || !group.udp_track.active.load(Ordering::Relaxed) {
            return false;
        }
        group
            .udp_track
            .tx
            .try_send(OutboundFrame::new(flags.0, payload))
            .is_ok()
    }

    /// Open a direct inline-L4 TCP stream multiplexed over the Native v2 REALITY/kTLS tunnel
    /// (zero TCP-over-TCP encapsulation, suitable for Android/iOS and L4 fallback).
    pub async fn open_l4_stream(
        &self,
        endpoint_id: &str,
        target: NativeL4Target,
        timeout: Duration,
    ) -> io::Result<NativeL4Stream> {
        let group = { self.groups.read().get(endpoint_id).cloned() }
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "native endpoint not found"))?;
        if group.is_shutting_down() {
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "native endpoint shutting down",
            ));
        }
        struct OpenL4Guard {
            group: Arc<EndpointLaneGroup>,
            stream_id: u32,
            pinned_lane: usize,
            open_sent: bool,
            armed: bool,
        }

        impl Drop for OpenL4Guard {
            fn drop(&mut self) {
                if !self.armed {
                    return;
                }
                if let Some(st) = self.group.lane_stats.get(self.pinned_lane) {
                    let _ = st.active_l4_streams.fetch_update(
                        Ordering::Relaxed,
                        Ordering::Relaxed,
                        |v| Some(v.saturating_sub(1)),
                    );
                }
                self.group.l4_streams.lock().remove(&self.stream_id);
                if self.open_sent {
                    send_l4_rst_for_sid(&self.group, self.pinned_lane, self.stream_id);
                }
            }
        }

        let stream_id = group.next_l4_stream_id.fetch_add(1, Ordering::Relaxed);
        let mut payload = BytesMut::with_capacity(64);
        payload.put_u32(stream_id);
        match target {
            NativeL4Target::Ip(SocketAddr::V4(v4)) => {
                payload.put_u8(1);
                payload.extend_from_slice(&v4.ip().octets());
                payload.put_u16(v4.port());
            }
            NativeL4Target::Ip(SocketAddr::V6(v6)) => {
                payload.put_u8(4);
                payload.extend_from_slice(&v6.ip().octets());
                payload.put_u16(v6.port());
            }
            NativeL4Target::Domain(host, port) => {
                let b = host.as_bytes();
                if b.len() > 255 {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "domain exceeds 255 bytes",
                    ));
                }
                payload.put_u8(3);
                payload.put_u8(b.len() as u8);
                payload.extend_from_slice(b);
                payload.put_u16(port);
            }
        }

        let (open_tx, open_rx) = oneshot::channel();
        let (data_tx, data_rx) = mpsc::unbounded_channel();
        let (reset_tx, reset_rx) = watch::channel(L4_STATE_OPEN);
        let rx_queued_bytes = Arc::new(AtomicUsize::new(0));
        let pending_window_credit = Arc::new(AtomicU32::new(0));
        let pinned_lane = select_best_l4_lane(&group, stream_id as u64);
        group.l4_streams.lock().insert(
            stream_id,
            ClientL4StreamEntry {
                lane_idx: pinned_lane,
                open_waiter: Some(open_tx),
                rx_tx: Some(data_tx),
                rx_queued_bytes: Arc::clone(&rx_queued_bytes),
                reset_tx,
                pending_window_credit: Arc::clone(&pending_window_credit),
            },
        );
        if let Some(st) = group.lane_stats.get(pinned_lane) {
            st.active_l4_streams.fetch_add(1, Ordering::Relaxed);
        }
        let mut open_guard = OpenL4Guard {
            group: Arc::clone(&group),
            stream_id,
            pinned_lane,
            open_sent: false,
            armed: true,
        };

        let open_started = Instant::now();
        let open_payload = payload.freeze();
        let open_sent =
            enqueue_lane_ctrl_frame(&group, pinned_lane, L4_FLAG_OPEN, open_payload.clone())
                || enqueue_lane_frame(&group, pinned_lane, L4_FLAG_OPEN, open_payload);
        if !open_sent {
            return Err(io::Error::new(
                io::ErrorKind::WouldBlock,
                "native L4 lane queue full",
            ));
        }
        open_guard.open_sent = true;

        match tokio::time::timeout(timeout, open_rx).await {
            Ok(Ok(Ok(()))) => {
                open_guard.armed = false;
                if let Some(st) = group.lane_stats.get(pinned_lane) {
                    let rtt_us = (open_started.elapsed().as_micros() as u64).max(100);
                    st.record_rtt_us(rtt_us);
                }
                Ok(NativeL4Stream {
                    stream_id,
                    pinned_lane,
                    group,
                    rx: data_rx,
                    rx_queued_bytes,
                    reset_rx,
                    pending_window_credit,
                    tx_reserve: None,
                    read_buf: Bytes::new(),
                    read_eof: false,
                    fin_sent: false,
                    current_window: L4_INIT_WINDOW_BYTES,
                    unacked_consumed: 0,
                    rate_window_start: Instant::now(),
                    rate_window_bytes: 0,
                    grow_window_start: Instant::now(),
                    grow_window_bytes: 0,
                })
            }
            Ok(Ok(Err(e))) => {
                open_guard.open_sent = false;
                Err(e)
            }
            _ => Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "native L4 stream open timed out",
            )),
        }
    }

    /// Measure end-to-end REALITY v2 RTT across ALL live lanes (updating every lane's EWMA
    /// `srtt_us` and `rttvar_us` so ECF has accurate multipath visibility).
    pub async fn measure_rtt(&self, endpoint_id: &str, timeout: Duration) -> Option<Duration> {
        let group = { self.groups.read().get(endpoint_id).cloned() }?;
        let any_alive = group
            .lane_stats
            .iter()
            .any(|st| st.alive.load(Ordering::Relaxed));
        let mut join_set = tokio::task::JoinSet::new();
        let mut pending_seqs = Vec::with_capacity(group.lanes.len());

        for (lane_idx, lane) in group.lane_ctrls.iter().enumerate() {
            if any_alive && !group.lane_stats[lane_idx].alive.load(Ordering::Relaxed) {
                continue;
            }
            let seq = self.ping_seq.fetch_add(1, Ordering::Relaxed);
            let (tx, rx) = oneshot::channel();
            group.pending_pings.lock().insert(seq, (lane_idx, tx));
            let started = Instant::now();
            if lane
                .try_send(OutboundFrame::new(
                    L3_FLAG_PING,
                    Bytes::copy_from_slice(&seq.to_be_bytes()),
                ))
                .is_ok()
            {
                pending_seqs.push(seq);
                join_set.spawn(async move {
                    rx.await.ok().map(|received_at| {
                        (
                            lane_idx,
                            seq,
                            received_at.saturating_duration_since(started),
                        )
                    })
                });
            } else {
                group.pending_pings.lock().remove(&seq);
            }
        }
        if pending_seqs.is_empty() {
            return None;
        }

        let mut best_rtt: Option<Duration> = None;
        let mut deadline = tokio::time::Instant::now() + timeout;
        while !join_set.is_empty() {
            let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
            if rem.is_zero() {
                break;
            }
            match tokio::time::timeout(rem, join_set.join_next()).await {
                Ok(Some(Ok(Some((lane_idx, seq, rtt))))) => {
                    pending_seqs.retain(|&s| s != seq);
                    let us = (rtt.as_micros() as u64).max(100);
                    if let Some(st) = group.lane_stats.get(lane_idx) {
                        st.record_rtt_us(us);
                    }
                    if best_rtt.is_none() {
                        // Once the fastest lane answers, allow a short tail window for slower
                        // sibling lanes to refresh their srtt_us without stalling the caller.
                        let short_tail = tokio::time::Instant::now() + Duration::from_millis(350);
                        if short_tail < deadline {
                            deadline = short_tail;
                        }
                    }
                    best_rtt = Some(match best_rtt {
                        Some(cur) => cur.min(rtt),
                        None => rtt,
                    });
                }
                Ok(Some(_)) => {}
                _ => break,
            }
        }
        join_set.abort_all();
        if !pending_seqs.is_empty() {
            let mut guard = group.pending_pings.lock();
            for seq in pending_seqs {
                guard.remove(&seq);
            }
        }
        best_rtt
    }

    pub fn shutdown_all(&self) {
        let retired: Vec<Arc<EndpointLaneGroup>> = {
            let mut guard = self.groups.write();
            guard.drain().map(|(_, group)| group).collect()
        };
        for group in &retired {
            group.signal_shutdown();
        }
        self.retire_groups(retired);
    }

    /// Shut down all active and previously replaced endpoint lane groups and wait until
    /// every lane and UDP task exits (aborting stragglers after the grace timeout).
    pub async fn shutdown_and_wait(&self) {
        let active_groups: Vec<Arc<EndpointLaneGroup>> = {
            let mut guard = self.groups.write();
            guard.drain().map(|(_, group)| group).collect()
        };
        let mut handles = Vec::new();
        for group in active_groups {
            group.signal_shutdown();
            handles.extend(group.take_tasks());
        }
        let deadline = tokio::time::Instant::now() + SHUTDOWN_GRACE_TIMEOUT;
        await_or_abort_handles_until(handles, deadline).await;

        let cleanups = {
            let mut guard = self.retired_cleanups.lock();
            std::mem::take(&mut *guard)
        };
        if !cleanups.is_empty() {
            // Allow already-running retired group cleanup tasks to finish their own grace period
            // and abort their inner handles cleanly before applying a fallback abort.
            let cleanup_deadline =
                tokio::time::Instant::now() + SHUTDOWN_GRACE_TIMEOUT + Duration::from_millis(500);
            await_or_abort_handles_until(cleanups, cleanup_deadline).await;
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
    let mut lane_rxs = Vec::with_capacity(lane_count);
    let mut lane_ctrls = Vec::with_capacity(lane_count);
    let mut lane_ctrl_rxs = Vec::with_capacity(lane_count);
    let mut lane_has_pending_window = Vec::with_capacity(lane_count);
    let mut lane_window_notifies = Vec::with_capacity(lane_count);
    let mut lane_stats = Vec::with_capacity(lane_count);
    let lane_router = Arc::new(RwLock::new(AnchorHash::new(lane_count)));
    let pending_pings = Arc::new(Mutex::new(HashMap::new()));
    let l4_streams = Arc::new(Mutex::new(HashMap::new()));
    let (rekey_tx, _) = watch::channel(0u64);
    let (shutdown_tx, _) = watch::channel(false);
    let active_tasks = Arc::new(AtomicUsize::new(0));

    let mut sid_bytes = [0u8; 8];
    rand::rngs::OsRng.fill_bytes(&mut sid_bytes);
    let session_id = u64::from_be_bytes(sid_bytes).max(1);

    for _ in 0..lane_count {
        let (tx, rx) = mpsc::channel::<OutboundFrame>(LANE_CHANNEL_CAPACITY);
        let (ctrl_tx, ctrl_rx) = mpsc::channel::<OutboundFrame>(LANE_CTRL_CHANNEL_CAP);
        lanes.push(tx);
        lane_rxs.push(rx);
        lane_ctrls.push(ctrl_tx);
        lane_ctrl_rxs.push(ctrl_rx);
        lane_has_pending_window.push(AtomicBool::new(false));
        lane_window_notifies.push(Arc::new(tokio::sync::Notify::new()));
        lane_stats.push(Arc::new(LaneTelemetry::new()));
    }

    let dial_count = target.dial_targets().len().max(1);
    let (udp_tx, udp_rx) = mpsc::channel::<OutboundFrame>(LANE_CHANNEL_CAPACITY);
    let udp_track = Arc::new(ClientUdpTrack {
        tx: udp_tx,
        active: AtomicBool::new(false),
        remote_is_v6: AtomicBool::new(false),
        srtt_us: AtomicU64::new(0),
        loss_permille: AtomicU32::new(0),
        tx_source: AtomicU64::new(0),
        tx_repair: AtomicU64::new(0),
        rx_source: AtomicU64::new(0),
        rx_recovered: AtomicU64::new(0),
        forced_fec_interval: AtomicUsize::new(0),
        params: RwLock::new(None),
        rebind_notify: tokio::sync::Notify::new(),
    });

    let group = Arc::new(EndpointLaneGroup {
        target,
        session_id: AtomicU64::new(session_id),
        negotiated_slot: AtomicU16::new(0),
        server_l4_flow_ctrl: AtomicBool::new(false),
        lanes,
        lane_ctrls,
        lane_has_pending_window,
        lane_window_notifies,
        lane_stats,
        addr_stats: Mutex::new(vec![DialAddrTelemetry::default(); dial_count]),
        lane_router,
        pending_pings,
        internal_ping_seq: AtomicU64::new(1u64 << 62),
        l4_streams,
        next_l4_stream_id: AtomicU32::new(1),
        udp_track,
        path_bandit: Mutex::new(LinUcbPathBandit::new(2, 0.25)),
        tcp_tx_frames: AtomicU64::new(0),
        tcp_rx_frames: AtomicU64::new(0),
        ecn_ce_marked: AtomicU64::new(0),
        pure_acks_thinned: AtomicU64::new(0),
        front_padding_enabled: AtomicBool::new(true),
        rekey_tx,
        shutdown_tx,
        tasks: Mutex::new(Vec::with_capacity(lane_count + 1)),
        active_tasks,
    });

    let mut handles = Vec::with_capacity(lane_count + 1);
    for (lane_idx, (rx, ctrl_rx)) in lane_rxs
        .into_iter()
        .zip(lane_ctrl_rxs.into_iter())
        .enumerate()
    {
        let g = Arc::clone(&group);
        let in_tx = inbound_tx.clone();
        let guard = TaskCountGuard::new(Arc::clone(&group.active_tasks));
        handles.push(tokio::spawn(run_with_task_guard(
            run_client_lane(g, lane_idx, rx, ctrl_rx, in_tx),
            guard,
            None,
        )));
    }

    {
        let g = Arc::clone(&group);
        let in_tx = inbound_tx;
        let guard = TaskCountGuard::new(Arc::clone(&group.active_tasks));
        handles.push(tokio::spawn(run_with_task_guard(
            run_client_udp_track(g, udp_rx, in_tx),
            guard,
            None,
        )));
    }

    *group.tasks.lock() = handles;
    group
}

// ============================================================================
// Socket Tuning, Pure-ACK Thinning, and Zero-Copy Vectored Frame Writer
// ============================================================================

fn tune_native_tcp_socket(tcp: &TcpStream) {
    let _ = tcp.set_nodelay(true);
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        use std::os::fd::AsRawFd;
        let fd = tcp.as_raw_fd();
        let lowat = NATIVE_TCP_NOTSENT_LOWAT_BYTES;
        unsafe {
            let _ = libc::setsockopt(
                fd,
                libc::IPPROTO_TCP,
                LINUX_TCP_NOTSENT_LOWAT,
                (&lowat as *const libc::c_int).cast(),
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            );
            let bbr = b"bbr\0";
            let _ = libc::setsockopt(
                fd,
                libc::IPPROTO_TCP,
                LINUX_TCP_CONGESTION,
                bbr.as_ptr().cast(),
                (bbr.len() - 1) as libc::socklen_t,
            );
        }
    }
}

/// Identify a TCP Pure ACK (`payload_len == 0`, `ACK` set, no `SYN`/`FIN`/`RST`) and extract its
/// 5-tuple hash for queue-pressure ACK thinning.
fn tcp_pure_ack_flow_key(flags: u8, payload: &[u8]) -> Option<u64> {
    if (flags & L3_FLAG_VNET_GSO) != 0 || (flags & 0xf0) != 0 {
        return None;
    }
    if payload.len() < 40 {
        return None;
    }
    match payload[0] >> 4 {
        4 => {
            let ihl = ((payload[0] & 0x0f) as usize) * 4;
            if ihl < 20 || payload[9] != 6 || payload.len() < ihl + 20 {
                return None;
            }
            let total_len = u16::from_be_bytes([payload[2], payload[3]]) as usize;
            let tcp_hdr_len = ((payload[ihl + 12] >> 4) as usize) * 4;
            let tcp_flags = payload[ihl + 13];
            // Pure ACK only: ACK=0x10 set, SYN/FIN/RST/PSH/URG clear, zero TCP payload.
            if tcp_flags == 0x10 && total_len == ihl + tcp_hdr_len {
                let mut h = u64::from_be_bytes([
                    payload[12],
                    payload[13],
                    payload[14],
                    payload[15],
                    payload[16],
                    payload[17],
                    payload[18],
                    payload[19],
                ]);
                let ports = u32::from_be_bytes([
                    payload[ihl],
                    payload[ihl + 1],
                    payload[ihl + 2],
                    payload[ihl + 3],
                ]);
                h ^= (ports as u64).wrapping_mul(0x9e37_79b9_7f4a_7c15);
                Some(h)
            } else {
                None
            }
        }
        6 if payload.len() >= 60 && payload[6] == 6 => {
            let plen = u16::from_be_bytes([payload[4], payload[5]]) as usize;
            let tcp_hdr_len = ((payload[52] >> 4) as usize) * 4;
            let tcp_flags = payload[53];
            if tcp_flags == 0x10 && plen == tcp_hdr_len {
                let mut h = u64::from_be_bytes(payload[8..16].try_into().unwrap())
                    ^ u64::from_be_bytes(payload[24..32].try_into().unwrap());
                let ports = u32::from_be_bytes(payload[40..44].try_into().unwrap());
                h ^= (ports as u64).wrapping_mul(0x9e37_79b9_7f4a_7c15);
                Some(h)
            } else {
                None
            }
        }
        _ => None,
    }
}

/// Write a batch of `(flags, pad_len, payload)` frames using `write_vectored` (`writev`) without
/// copying payloads into an intermediate staging buffer.
async fn write_frames_vectored<W: AsyncWrite + Unpin>(
    wr: &mut W,
    frames: &[(u8, u8, Bytes)],
    pad_pool: &[u8; 256],
) -> io::Result<()> {
    const MAX_BATCH: usize = 16;
    for chunk in frames.chunks(MAX_BATCH) {
        let mut hdrs = [[0u8; 4]; MAX_BATCH];
        for (i, (flags, pad_len, payload)) in chunk.iter().enumerate() {
            let len = payload.len().min(u16::MAX as usize) as u16;
            hdrs[i] = [*flags, *pad_len, (len >> 8) as u8, (len & 0xff) as u8];
        }
        let mut slices: Vec<IoSlice<'_>> = Vec::with_capacity(chunk.len() * 3);
        let mut total = 0usize;

        for (i, (_flags, pad_len, payload)) in chunk.iter().enumerate() {
            let len = payload.len().min(u16::MAX as usize);
            slices.push(IoSlice::new(&hdrs[i]));
            total += 4;
            if len > 0 {
                slices.push(IoSlice::new(&payload[..len]));
                total += len;
            }
            if *pad_len > 0 {
                slices.push(IoSlice::new(&pad_pool[..*pad_len as usize]));
                total += *pad_len as usize;
            }
        }

        let mut written = 0usize;
        let mut slice_idx = 0usize;
        let mut slice_off = 0usize;
        while written < total {
            // Advance past fully consumed slices.
            while slice_idx < slices.len() && slice_off >= slices[slice_idx].len() {
                slice_off -= slices[slice_idx].len();
                slice_idx += 1;
            }
            if slice_idx >= slices.len() {
                break;
            }
            let n = if slice_off == 0 {
                wr.write_vectored(&slices[slice_idx..]).await?
            } else {
                // Rare partial-slice boundary: finish current slice then resume vectored writes.
                wr.write(&slices[slice_idx][slice_off..]).await?
            };
            if n == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "native v2 vectored write returned 0",
                ));
            }
            written += n;
            slice_off += n;
        }
    }
    wr.flush().await?;
    Ok(())
}

// ============================================================================
// Client TCP Lane Task (Shared Slot HELLO + ECF + CoDel-ECN + FRONT + Inline L4)
// ============================================================================

fn choose_best_dial_addr_idx(
    stats: &[DialAddrTelemetry],
    lane_idx: usize,
    dial_len: usize,
    fallback_cursor: usize,
    now: Instant,
) -> usize {
    if dial_len <= 1 || stats.len() < dial_len {
        return 0;
    }
    // Cold-start exploration: let each lane probe its own candidate once so both IPv4 & IPv6
    // paths get real RTT measurements on startup (and after any underlay network change).
    let init_idx = lane_idx % dial_len;
    if stats[init_idx].last_probe_at.is_none() && stats[init_idx].consecutive_fails == 0 {
        return init_idx;
    }
    // Periodic stale re-probe (every 5 min) only on secondary lanes so recovered paths are rediscovered.
    if lane_idx > 0 {
        for (i, st) in stats.iter().take(dial_len).enumerate() {
            if st.consecutive_fails == 0
                && st
                    .last_probe_at
                    .is_some_and(|t| now.saturating_duration_since(t) >= DIAL_ADDR_REPROBE_INTERVAL)
            {
                return i;
            }
        }
    }
    // Prefer healthy candidates whose measured RTT is within 1.5x + 15ms of the fastest candidate.
    let best_rtt = stats
        .iter()
        .take(dial_len)
        .filter(|s| s.consecutive_fails == 0 && s.srtt_us > 0)
        .map(|s| s.srtt_us)
        .min();
    if let Some(best) = best_rtt {
        let cutoff = best.saturating_mul(3) / 2 + 15_000;
        let eligible: Vec<usize> = stats
            .iter()
            .take(dial_len)
            .enumerate()
            .filter_map(|(i, s)| {
                (s.consecutive_fails == 0 && (s.srtt_us == 0 || s.srtt_us <= cutoff)).then_some(i)
            })
            .collect();
        if !eligible.is_empty() {
            return eligible[fallback_cursor % eligible.len()];
        }
    }
    // Fallback: pick among candidates with the fewest consecutive failures.
    let min_fails = stats
        .iter()
        .take(dial_len)
        .map(|s| s.consecutive_fails)
        .min()
        .unwrap_or(0);
    let healthy: Vec<usize> = stats
        .iter()
        .take(dial_len)
        .enumerate()
        .filter_map(|(i, s)| (s.consecutive_fails == min_fails).then_some(i))
        .collect();
    if healthy.is_empty() {
        fallback_cursor % dial_len
    } else {
        healthy[fallback_cursor % healthy.len()]
    }
}

fn maybe_update_udp_track(
    group: &EndpointLaneGroup,
    lane_idx: usize,
    remote_udp: SocketAddr,
    conn_id: u32,
    aegis_key: [u8; 16],
    lane_rtt_us: u64,
) {
    let mut p = group.udp_track.params.write();
    let should_replace = match p.as_mut() {
        None => true,
        Some(cur) => {
            let owner_alive = group
                .lane_stats
                .get(cur.owner_lane)
                .is_some_and(|st| st.alive.load(Ordering::Relaxed));
            if cur.conn_id != conn_id || !owner_alive {
                true
            } else if cur.owner_lane == lane_idx {
                if lane_rtt_us > 0 {
                    cur.owner_rtt_us = lane_rtt_us;
                }
                cur.remote_addr != remote_udp
            } else {
                // Only migrate an active UDP track across sibling lanes if this lane is strictly
                // faster by > 15 ms (hysteresis prevents slower IPv6/detoured lanes from hijacking).
                let cur_rtt = group
                    .lane_stats
                    .get(cur.owner_lane)
                    .map(|st| st.srtt_us.load(Ordering::Relaxed))
                    .filter(|&r| r > 0)
                    .unwrap_or(cur.owner_rtt_us);
                lane_rtt_us > 0
                    && cur_rtt > 0
                    && lane_rtt_us.saturating_add(UDP_TRACK_SWITCH_HYSTERESIS_US) < cur_rtt
            }
        }
    };
    if should_replace {
        *p = Some(UdpHandshakeParams {
            remote_addr: remote_udp,
            conn_id,
            aegis_key,
            owner_lane: lane_idx,
            owner_rtt_us: lane_rtt_us,
        });
        group
            .udp_track
            .remote_is_v6
            .store(remote_udp.is_ipv6(), Ordering::Relaxed);
        // Immediately mark UDP inactive while migrating to a new remote address so Pure-L3
        // UDP/ICMP traffic rides the healthy kTLS TCP lane until the new UDP path actually
        // proves liveness with an authenticated reply (prevents blackhole if UDP is blocked).
        group.udp_track.active.store(false, Ordering::Relaxed);
        drop(p);
        group.udp_track.rebind_notify.notify_one();
    }
}

async fn run_client_lane(
    group: Arc<EndpointLaneGroup>,
    lane_idx: usize,
    mut rx: mpsc::Receiver<OutboundFrame>,
    mut ctrl_rx: mpsc::Receiver<OutboundFrame>,
    inbound_tx: mpsc::Sender<L3InboundPacket>,
) {
    let mut shutdown_rx = group.subscribe_shutdown();
    if *shutdown_rx.borrow() {
        return;
    }
    let dial_addrs = group.target.dial_targets();
    if dial_addrs.is_empty() {
        return;
    }
    let mut backoff = Duration::from_millis(200);
    let mut addr_cursor = lane_idx % dial_addrs.len();
    let mut net_rx = subscribe_underlay_network_changed();
    let mut rekey_rx = group.subscribe_rekey();

    loop {
        if *shutdown_rx.borrow() {
            return;
        }
        let chosen_idx = {
            let mut stats = group.addr_stats.lock();
            if stats.len() < dial_addrs.len() {
                stats.resize_with(dial_addrs.len(), DialAddrTelemetry::default);
            }
            let now = Instant::now();
            let idx =
                choose_best_dial_addr_idx(&stats, lane_idx, dial_addrs.len(), addr_cursor, now);
            stats[idx].last_probe_at = Some(now);
            idx
        };
        let addr = &dial_addrs[chosen_idx];
        addr_cursor = addr_cursor.wrapping_add(1);
        let _ = *net_rx.borrow_and_update();
        let _ = *rekey_rx.borrow_and_update();

        let connected = tokio::select! {
            biased;
            _ = wait_for_shutdown(&mut shutdown_rx) => return,
            Ok(()) = net_rx.changed() => {
                for st in group.addr_stats.lock().iter_mut() {
                    *st = DialAddrTelemetry::default();
                }
                backoff = Duration::from_millis(100);
                continue;
            }
            Ok(()) = rekey_rx.changed() => {
                backoff = Duration::from_millis(100);
                continue;
            }
            res = connect_client_reality_stream(addr, &group.target) => res,
        };

        let (stream, peer_addr) = match connected {
            Ok(pair) => {
                group.lane_stats[lane_idx].reset_connection_metrics();
                group.lane_stats[lane_idx]
                    .connected_addr_idx
                    .store(chosen_idx, Ordering::Relaxed);
                *group.lane_stats[lane_idx].peer_ip.write() = Some(pair.1.ip());
                group.lane_stats[lane_idx]
                    .alive
                    .store(true, Ordering::Relaxed);
                group.lane_router.write().restore_bucket(lane_idx);
                if let Some(ast) = group.addr_stats.lock().get_mut(chosen_idx) {
                    ast.consecutive_fails = 0;
                }
                pair
            }
            Err(err) => {
                group.lane_stats[lane_idx]
                    .alive
                    .store(false, Ordering::Relaxed);
                group.lane_stats[lane_idx]
                    .connected_addr_idx
                    .store(usize::MAX, Ordering::Relaxed);
                group.lane_router.write().remove_bucket(lane_idx);
                if let Some(ast) = group.addr_stats.lock().get_mut(chosen_idx) {
                    ast.consecutive_fails = ast.consecutive_fails.saturating_add(1);
                }
                tracing::debug!(endpoint = %group.target.id, lane = lane_idx, addr = %addr, ?err, "native v2 lane connect failed");
                tokio::select! {
                    biased;
                    _ = wait_for_shutdown(&mut shutdown_rx) => return,
                    Ok(()) = net_rx.changed() => {
                        for st in group.addr_stats.lock().iter_mut() {
                            *st = DialAddrTelemetry::default();
                        }
                        backoff = Duration::from_millis(100);
                    }
                    Ok(()) = rekey_rx.changed() => {
                        backoff = Duration::from_millis(100);
                    }
                    _ = tokio::time::sleep(backoff) => {}
                }
                backoff = (backoff * 2).min(Duration::from_secs(5));
                continue;
            }
        };
        let connected_at = Instant::now();
        let hello_acked = Arc::new(AtomicBool::new(false));

        let (mut rd, mut wr) = tokio::io::split(stream);

        // Immediately send v2 HELLO so all parallel lanes bind to one shared Exit Slot IP and
        // receive the AEGIS-128L UDP track key + port over the REALITY-authenticated channel.
        let mut hello = BytesMut::with_capacity(12);
        hello.put_u8(NATIVE_PROTO_V2);
        hello.put_u8(lane_idx as u8);
        hello.put_u16(V2_ALL_CAPS);
        hello.put_u64(group.session_id.load(Ordering::Acquire));
        let mut pad_pool = [0u8; 256];
        rand::rngs::OsRng.fill_bytes(&mut pad_pool);
        let mut front = FrontPaddingEngine::new(
            group.front_padding_enabled.load(Ordering::Relaxed),
            Instant::now(),
        );
        let hello_pad = front.choose_pad_len(hello.len(), true, Instant::now());
        let hello_sent_at = Instant::now();
        let hello_frames = [(L3_FLAG_HELLO, hello_pad, hello.freeze())];
        let hello_res = tokio::select! {
            biased;
            _ = wait_for_shutdown(&mut shutdown_rx) => {
                group.lane_stats[lane_idx]
                    .alive
                    .store(false, Ordering::Relaxed);
                group.lane_router.write().remove_bucket(lane_idx);
                return;
            }
            res = write_frames_vectored(&mut wr, &hello_frames, &pad_pool) => res,
        };
        if hello_res.is_err() {
            group.lane_stats[lane_idx]
                .alive
                .store(false, Ordering::Relaxed);
            group.lane_stats[lane_idx]
                .connected_addr_idx
                .store(usize::MAX, Ordering::Relaxed);
            group.lane_router.write().remove_bucket(lane_idx);
            tokio::select! {
                biased;
                _ = wait_for_shutdown(&mut shutdown_rx) => return,
                Ok(()) = net_rx.changed() => {
                    for st in group.addr_stats.lock().iter_mut() {
                        *st = DialAddrTelemetry::default();
                    }
                    backoff = Duration::from_millis(100);
                    continue;
                }
                Ok(()) = rekey_rx.changed() => {
                    backoff = Duration::from_millis(100);
                    continue;
                }
                _ = tokio::time::sleep(backoff) => {}
            }
            backoff = (backoff * 2).min(Duration::from_secs(5));
            continue;
        }

        // Emit 1 zero-delay FRONT Rayleigh dummy obfuscation frame right after HELLO if enabled.
        if let Some(dlen) = front.take_front_dummy_len(Instant::now()) {
            let mut dummy = vec![0u8; dlen];
            rand::rngs::OsRng.fill_bytes(&mut dummy);
            let dummy_frames = [(L3_FLAG_DUMMY, 0, Bytes::from(dummy))];
            tokio::select! {
                biased;
                _ = wait_for_shutdown(&mut shutdown_rx) => {
                    group.lane_stats[lane_idx]
                        .alive
                        .store(false, Ordering::Relaxed);
                    group.lane_router.write().remove_bucket(lane_idx);
                    return;
                }
                _ = write_frames_vectored(&mut wr, &dummy_frames, &pad_pool) => {}
            }
        }

        let read_group = Arc::clone(&group);
        let read_inbound = inbound_tx.clone();
        let read_hello_acked = Arc::clone(&hello_acked);
        let reader = async move {
            const READ_BUF_CAP: usize = 256 * 1024;
            let mut recv_buf = BytesMut::with_capacity(READ_BUF_CAP);
            let mut hello_rtt_recorded = false;
            loop {
                if recv_buf.capacity() - recv_buf.len() < 4096 {
                    recv_buf.reserve(READ_BUF_CAP);
                }
                let n = rd.read_buf(&mut recv_buf).await?;
                if n == 0 {
                    break;
                }
                read_group.lane_stats[lane_idx]
                    .conn_rx_bytes
                    .fetch_add(n as u64, Ordering::Relaxed);
                while recv_buf.len() >= 4 {
                    let flags = recv_buf[0];
                    let pad_len = recv_buf[1] as usize;
                    let len = u16::from_be_bytes([recv_buf[2], recv_buf[3]]) as usize;
                    let total_frame = 4 + len + pad_len;
                    if recv_buf.len() < total_frame {
                        break;
                    }
                    let _ = recv_buf.split_to(4);
                    let payload = recv_buf.split_to(len);
                    if pad_len > 0 {
                        let _ = recv_buf.split_to(pad_len);
                    }
                    read_group.tcp_rx_frames.fetch_add(1, Ordering::Relaxed);

                    match flags {
                        L3_FLAG_DUMMY | L3_FLAG_PING => continue,
                        L3_FLAG_PONG if len == 8 => {
                            let seq = u64::from_be_bytes(payload[..8].try_into().unwrap());
                            if let Some((_lidx, waiter)) =
                                read_group.pending_pings.lock().remove(&seq)
                            {
                                let _ = waiter.send(Instant::now());
                            }
                            continue;
                        }
                        L3_FLAG_HELLO_ACK if len >= 28 => {
                            read_hello_acked.store(true, Ordering::Release);
                            let hello_rtt_us = if !hello_rtt_recorded {
                                hello_rtt_recorded = true;
                                let rtt_us = (hello_sent_at.elapsed().as_micros() as u64).max(100);
                                read_group.lane_stats[lane_idx].record_rtt_us(rtt_us);
                                if let Some(ast) = read_group.addr_stats.lock().get_mut(chosen_idx)
                                {
                                    ast.srtt_us = if ast.srtt_us == 0 {
                                        rtt_us
                                    } else {
                                        (ast.srtt_us * 3 + rtt_us) / 4
                                    };
                                    ast.consecutive_fails = 0;
                                    ast.last_probe_at = Some(Instant::now());
                                }
                                rtt_us
                            } else {
                                read_group.lane_stats[lane_idx]
                                    .srtt_us
                                    .load(Ordering::Relaxed)
                            };
                            let slot = u16::from_be_bytes([payload[2], payload[3]]);
                            let udp_port = u16::from_be_bytes([payload[4], payload[5]]);
                            let server_caps = u16::from_be_bytes([payload[6], payload[7]]);
                            let conn_id = u32::from_be_bytes(payload[8..12].try_into().unwrap());
                            let mut aegis_key = [0u8; 16];
                            aegis_key.copy_from_slice(&payload[12..28]);
                            read_group.negotiated_slot.store(slot, Ordering::Relaxed);
                            if (server_caps & V2_CAP_L4_FLOW_CTRL) != 0 {
                                read_group
                                    .server_l4_flow_ctrl
                                    .store(true, Ordering::Release);
                            }
                            if (server_caps & V2_CAP_UDP_AEGIS_RLC) != 0
                                && udp_port > 0
                                && conn_id != 0
                            {
                                read_group.lane_stats[lane_idx]
                                    .udp_port
                                    .store(udp_port, Ordering::Relaxed);
                                let remote_udp = SocketAddr::new(peer_addr.ip(), udp_port);
                                maybe_update_udp_track(
                                    &read_group,
                                    lane_idx,
                                    remote_udp,
                                    conn_id,
                                    aegis_key,
                                    hello_rtt_us,
                                );
                            }
                            continue;
                        }
                        L4_FLAG_OPEN_OK if len >= 4 => {
                            let sid = u32::from_be_bytes(payload[0..4].try_into().unwrap());
                            let known = {
                                let mut map = read_group.l4_streams.lock();
                                if let Some(entry) = map.get_mut(&sid) {
                                    if let Some(w) = entry.open_waiter.take() {
                                        let _ = w.send(Ok(()));
                                    }
                                    true
                                } else {
                                    false
                                }
                            };
                            if !known {
                                // Open timed out or was cancelled locally; tell the exit to tear
                                // down the late-connected upstream socket immediately.
                                send_l4_rst_for_sid(&read_group, lane_idx, sid);
                            }
                            continue;
                        }
                        L4_FLAG_RST if len >= 4 => {
                            let sid = u32::from_be_bytes(payload[0..4].try_into().unwrap());
                            if let Some(mut entry) = read_group.l4_streams.lock().remove(&sid) {
                                entry.reset_tx.send_replace(L4_STATE_RESET);
                                if let Some(w) = entry.open_waiter.take() {
                                    let _ = w.send(Err(io::Error::new(
                                        io::ErrorKind::ConnectionRefused,
                                        "native exit L4 target reset",
                                    )));
                                }
                            }
                            continue;
                        }
                        L4_FLAG_FIN if len >= 4 => {
                            let sid = u32::from_be_bytes(payload[0..4].try_into().unwrap());
                            if let Some(entry) = read_group.l4_streams.lock().get_mut(&sid) {
                                if let Some(tx) = entry.rx_tx.take() {
                                    let _ = tx.send(Bytes::new());
                                }
                            }
                            continue;
                        }
                        L4_FLAG_DATA if len >= 4 => {
                            let sid = u32::from_be_bytes(payload[0..4].try_into().unwrap());
                            let data = payload.freeze().slice(4..);
                            let dlen = data.len();
                            enum DataDelivery {
                                Ready(mpsc::UnboundedSender<Bytes>),
                                AlreadyFin,
                                Overflow,
                                UnknownSid,
                            }
                            let delivery = {
                                let mut map = read_group.l4_streams.lock();
                                if let Some(entry) = map.get(&sid) {
                                    if let Some(tx) = entry.rx_tx.as_ref() {
                                        let prev =
                                            entry.rx_queued_bytes.fetch_add(dlen, Ordering::AcqRel);
                                        if prev.saturating_add(dlen) > L4_HARD_RX_QUEUE_BYTES {
                                            let _ = entry.rx_queued_bytes.fetch_update(
                                                Ordering::AcqRel,
                                                Ordering::Relaxed,
                                                |v| Some(v.saturating_sub(dlen)),
                                            );
                                            if let Some(removed) = map.remove(&sid) {
                                                removed.reset_tx.send_replace(L4_STATE_RESET);
                                            }
                                            DataDelivery::Overflow
                                        } else {
                                            DataDelivery::Ready(tx.clone())
                                        }
                                    } else {
                                        DataDelivery::AlreadyFin
                                    }
                                } else {
                                    DataDelivery::UnknownSid
                                }
                            };
                            match delivery {
                                DataDelivery::Ready(tx) => {
                                    // Increment in_flight_l4_bytes BEFORE sending so a concurrent
                                    // reader thread cannot saturating_sub before fetch_add runs.
                                    read_group.lane_stats[lane_idx]
                                        .in_flight_l4_bytes
                                        .fetch_add(dlen, Ordering::AcqRel);
                                    if tx.send(data).is_err() {
                                        let _ = read_group.lane_stats[lane_idx]
                                            .in_flight_l4_bytes
                                            .fetch_update(
                                                Ordering::AcqRel,
                                                Ordering::Relaxed,
                                                |v| Some(v.saturating_sub(dlen)),
                                            );
                                        if let Some(entry) =
                                            read_group.l4_streams.lock().remove(&sid)
                                        {
                                            let _ = entry.rx_queued_bytes.fetch_update(
                                                Ordering::AcqRel,
                                                Ordering::Relaxed,
                                                |v| Some(v.saturating_sub(dlen)),
                                            );
                                        }
                                        send_l4_rst_for_sid(&read_group, lane_idx, sid);
                                    }
                                }
                                DataDelivery::Overflow | DataDelivery::UnknownSid => {
                                    send_l4_rst_for_sid(&read_group, lane_idx, sid);
                                }
                                DataDelivery::AlreadyFin => {}
                            }
                            continue;
                        }
                        _ => {}
                    }

                    let pkt = L3InboundPacket {
                        endpoint_id: read_group.target.id.clone(),
                        flags: L3FrameFlags(flags),
                        payload,
                    };
                    if read_inbound.send(pkt).await.is_err() {
                        break;
                    }
                }
            }
            Ok::<(), io::Error>(())
        };

        let write_group = Arc::clone(&group);
        let writer = async {
            let mut codel = CoDelSojournAqm::default();
            let mut pending: Vec<OutboundFrame> = Vec::with_capacity(32);
            let mut out_batch: Vec<(u8, u8, Bytes)> = Vec::with_capacity(32);
            let window_notify = Arc::clone(&write_group.lane_window_notifies[lane_idx]);

            let flush_pending_windows =
                |front: &mut FrontPaddingEngine, out_batch: &mut Vec<(u8, u8, Bytes)>| {
                    if write_group.lane_has_pending_window[lane_idx].swap(false, Ordering::AcqRel) {
                        let now = Instant::now();
                        let l4 = write_group.l4_streams.lock();
                        for (&sid, entry) in l4.iter() {
                            if entry.lane_idx != lane_idx {
                                continue;
                            }
                            let credit = entry.pending_window_credit.swap(0, Ordering::AcqRel);
                            if credit > 0 {
                                let mut p = BytesMut::with_capacity(8);
                                p.put_u32(sid);
                                p.put_u32(credit);
                                let pad = front.choose_pad_len(8, true, now);
                                out_batch.push((L4_FLAG_WINDOW, pad, p.freeze()));
                            }
                        }
                    }
                };

            loop {
                pending.clear();
                out_batch.clear();
                let mut dequeued_bytes = 0usize;
                flush_pending_windows(&mut front, &mut out_batch);
                if out_batch.is_empty() {
                    let win_notified = window_notify.notified();
                    tokio::pin!(win_notified);
                    win_notified.as_mut().enable();
                    if write_group.lane_has_pending_window[lane_idx].load(Ordering::Acquire) {
                        flush_pending_windows(&mut front, &mut out_batch);
                    } else {
                        let first_opt = tokio::select! {
                            biased;
                            _ = win_notified => None,
                            c = ctrl_rx.recv() => match c {
                                Some(f) => Some((f, true)),
                                None => break,
                            },
                            d = rx.recv() => match d {
                                Some(f) => Some((f, false)),
                                None => break,
                            },
                        };
                        flush_pending_windows(&mut front, &mut out_batch);
                        if let Some((first, first_is_ctrl)) = first_opt {
                            if first_is_ctrl {
                                let pad =
                                    front.choose_pad_len(first.payload.len(), true, Instant::now());
                                out_batch.push((first.flags, pad, first.payload));
                            } else {
                                dequeued_bytes += first.payload.len();
                                pending.push(first);
                            }
                        }
                    }
                }
                // Always prioritize control frames (L4_OPEN/L4_WINDOW/L4_RST/PING) ahead of data.
                while out_batch.len() < 32 {
                    match ctrl_rx.try_recv() {
                        Ok(c) => {
                            let pad = front.choose_pad_len(c.payload.len(), true, Instant::now());
                            out_batch.push((c.flags, pad, c.payload));
                        }
                        Err(_) => break,
                    }
                }
                while pending.len() + out_batch.len() < 32 && dequeued_bytes < 256 * 1024 {
                    match rx.try_recv() {
                        Ok(more) => {
                            dequeued_bytes += more.payload.len();
                            pending.push(more);
                        }
                        Err(_) => break,
                    }
                }
                flush_pending_windows(&mut front, &mut out_batch);
                if dequeued_bytes > 0 {
                    write_group.lane_stats[lane_idx].queued_bytes.fetch_sub(
                        dequeued_bytes.min(
                            write_group.lane_stats[lane_idx]
                                .queued_bytes
                                .load(Ordering::Relaxed),
                        ),
                        Ordering::Relaxed,
                    );
                }

                let now = Instant::now();
                // Pure-ACK thinning under queue pressure (>4 frames coalesced).
                let thin_acks = pending.len() > 4;
                let mut latest_ack_idx: HashMap<u64, usize> = HashMap::new();
                if thin_acks {
                    for (i, f) in pending.iter().enumerate() {
                        if let Some(k) = tcp_pure_ack_flow_key(f.flags, &f.payload) {
                            if latest_ack_idx.insert(k, i).is_some() {
                                write_group
                                    .pure_acks_thinned
                                    .fetch_add(1, Ordering::Relaxed);
                            }
                        }
                    }
                }

                for (i, mut f) in pending.drain(..).enumerate() {
                    if thin_acks {
                        if let Some(k) = tcp_pure_ack_flow_key(f.flags, &f.payload) {
                            if latest_ack_idx.get(&k).copied() != Some(i) {
                                continue;
                            }
                        }
                    }
                    let is_ctrl = (f.flags & 0x80) != 0;
                    if !is_ctrl
                        && (f.flags & 0xf0) == 0
                        && codel.evaluate(f.enqueued_at, now) == CoDelAction::MarkEcnOrDrop
                    {
                        let vnet_off = if (f.flags & L3_FLAG_VNET_GSO) != 0 {
                            10
                        } else {
                            0
                        };
                        if f.payload.len() > vnet_off {
                            let mut owned = f.payload.to_vec();
                            if mark_inner_l3_ecn_ce(&mut owned[vnet_off..]) {
                                f.payload = Bytes::from(owned);
                                write_group.ecn_ce_marked.fetch_add(1, Ordering::Relaxed);
                            }
                        }
                    }
                    let pad = front.choose_pad_len(f.payload.len(), is_ctrl, now);
                    out_batch.push((f.flags, pad, f.payload));
                }

                if !out_batch.is_empty() {
                    write_frames_vectored(&mut wr, &out_batch, &pad_pool).await?;
                }
            }
            Ok::<(), io::Error>(())
        };

        let health_group = Arc::clone(&group);
        let health_monitor = async move {
            let mut hb_tick = tokio::time::interval(LANE_HEARTBEAT_INTERVAL);
            hb_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            hb_tick.tick().await;
            let mut rotate_tick = tokio::time::interval(Duration::from_secs(3));
            rotate_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            rotate_tick.tick().await;
            loop {
                tokio::select! {
                    _ = rotate_tick.tick() => {
                        let st = &health_group.lane_stats[lane_idx];
                        let active = st.active_l4_streams.load(Ordering::Relaxed);
                        let rx_bytes = st.conn_rx_bytes.load(Ordering::Relaxed);
                        let srtt = st.srtt_us.load(Ordering::Relaxed);
                        if active == 0 && rx_bytes >= LANE_THROTTLE_ROTATE_BYTES {
                            let recent_bps = st.recent_rx_bps.load(Ordering::Relaxed);
                            let min_srtt = st.min_srtt_us.load(Ordering::Relaxed);
                            let speed_throttled =
                                recent_bps > 0 && recent_bps < LANE_THROTTLE_MIN_BPS;
                            let rtt_bloated = min_srtt > 0
                                && srtt > min_srtt.saturating_mul(3).max(200_000);
                            if speed_throttled || rtt_bloated {
                                tracing::debug!(
                                    endpoint = %health_group.target.id,
                                    lane = lane_idx,
                                    rx_bytes,
                                    recent_bps,
                                    srtt_us = srtt,
                                    min_srtt_us = min_srtt,
                                    "rotating idle throttled/bloated native v2 TCP lane"
                                );
                                break;
                            }
                        }
                        // Dual-stack detoured-path migration: if this idle lane is on a different
                        // endpoint address that is persistently >2x and >=60ms slower than a live
                        // sibling lane (e.g. detoured 200ms IPv6 vs 45ms IPv4), gracefully migrate
                        // it onto the faster address family.
                        if active == 0
                            && srtt > 0
                            && connected_at.elapsed() >= LANE_SIBLING_MIGRATE_MIN_AGE
                        {
                            let my_addr = st.connected_addr_idx.load(Ordering::Relaxed);
                            let faster_sibling = health_group
                                .lane_stats
                                .iter()
                                .enumerate()
                                .any(|(other_idx, ost)| {
                                    if other_idx == lane_idx
                                        || !ost.alive.load(Ordering::Relaxed)
                                    {
                                        return false;
                                    }
                                    let other_addr =
                                        ost.connected_addr_idx.load(Ordering::Relaxed);
                                    if other_addr == usize::MAX || other_addr == my_addr {
                                        return false;
                                    }
                                    let other_rtt = ost.srtt_us.load(Ordering::Relaxed);
                                    other_rtt > 0
                                        && other_rtt.saturating_mul(2) < srtt
                                        && srtt.saturating_sub(other_rtt)
                                            >= LANE_SIBLING_MIGRATE_DELTA_US
                                });
                            if faster_sibling {
                                tracing::debug!(
                                    endpoint = %health_group.target.id,
                                    lane = lane_idx,
                                    srtt_us = srtt,
                                    "migrating idle detoured dual-stack lane onto faster sibling endpoint"
                                );
                                break;
                            }
                        }
                    }
                    _ = hb_tick.tick() => {
                        let st = &health_group.lane_stats[lane_idx];
                        let has_activity = st.active_l4_streams.load(Ordering::Relaxed) > 0
                            || st.conn_rx_bytes.load(Ordering::Relaxed) > 0;
                        if !has_activity {
                            continue;
                        }
                        let seq = health_group
                            .internal_ping_seq
                            .fetch_add(1, Ordering::Relaxed);
                        let (tx, rx_pong) = oneshot::channel();
                        health_group.pending_pings.lock().insert(seq, (lane_idx, tx));
                        let started = Instant::now();
                        if !enqueue_lane_ctrl_frame(
                            &health_group,
                            lane_idx,
                            L3_FLAG_PING,
                            Bytes::copy_from_slice(&seq.to_be_bytes()),
                        ) {
                            health_group.pending_pings.lock().remove(&seq);
                            continue;
                        }
                        match tokio::time::timeout(LANE_HEARTBEAT_TIMEOUT, rx_pong).await {
                            Ok(Ok(received_at)) => {
                                let rtt_us = (received_at
                                    .saturating_duration_since(started)
                                    .as_micros() as u64)
                                    .max(100);
                                st.record_rtt_us(rtt_us);
                                if let Some(ast) =
                                    health_group.addr_stats.lock().get_mut(chosen_idx)
                                {
                                    ast.srtt_us = if ast.srtt_us == 0 {
                                        rtt_us
                                    } else {
                                        (ast.srtt_us * 3 + rtt_us) / 4
                                    };
                                    ast.last_probe_at = Some(Instant::now());
                                }
                                let uport = st.udp_port.load(Ordering::Relaxed);
                                if uport > 0 {
                                    if let Some(ip) = *st.peer_ip.read() {
                                        let cur_cred = health_group
                                            .udp_track
                                            .params
                                            .read()
                                            .as_ref()
                                            .map(|p| (p.conn_id, p.aegis_key));
                                        if let Some((cid, key)) = cur_cred {
                                            maybe_update_udp_track(
                                                &health_group,
                                                lane_idx,
                                                SocketAddr::new(ip, uport),
                                                cid,
                                                key,
                                                st.srtt_us.load(Ordering::Relaxed),
                                            );
                                        }
                                    }
                                }
                            }
                            _ => {
                                health_group.pending_pings.lock().remove(&seq);
                                tracing::debug!(
                                    endpoint = %health_group.target.id,
                                    lane = lane_idx,
                                    "native v2 lane heartbeat PING timed out; reconnecting"
                                );
                                break;
                            }
                        }
                    }
                }
            }
        };

        let mut shutting_down = false;
        let mut fast_reconnect = false;
        tokio::select! {
            biased;
            _ = wait_for_shutdown(&mut shutdown_rx) => {
                shutting_down = true;
            }
            Ok(()) = net_rx.changed() => {
                fast_reconnect = true;
                for st in group.addr_stats.lock().iter_mut() {
                    *st = DialAddrTelemetry::default();
                }
                tracing::debug!(endpoint = %group.target.id, lane = lane_idx, "native v2 lane reconnecting after underlay network change");
            }
            Ok(()) = rekey_rx.changed() => {
                fast_reconnect = true;
                tracing::info!(endpoint = %group.target.id, lane = lane_idx, "native v2 lane reconnecting for UDP AEGIS rekey");
            }
            r = reader => {
                tracing::debug!(endpoint = %group.target.id, lane = lane_idx, ?r, "native v2 lane reader ended");
            }
            w = writer => {
                tracing::debug!(endpoint = %group.target.id, lane = lane_idx, ?w, "native v2 lane writer ended");
                if rx.is_closed() || ctrl_rx.is_closed() {
                    shutting_down = true;
                }
            }
            _ = health_monitor => {
                // Intentional idle rotation/migration on a healthy lane.
                if hello_acked.load(Ordering::Acquire)
                    && connected_at.elapsed() >= LANE_HEALTHY_SESSION_MIN_AGE
                {
                    fast_reconnect = true;
                }
            }
        }
        drop(wr);
        group.lane_stats[lane_idx]
            .alive
            .store(false, Ordering::Relaxed);
        group.lane_stats[lane_idx]
            .connected_addr_idx
            .store(usize::MAX, Ordering::Relaxed);
        group.lane_router.write().remove_bucket(lane_idx);
        // If this departing lane owned the active UDP track, immediately fail over UDP to the
        // fastest remaining alive sibling lane so real-time UDP/ICMP suffers zero blackhole.
        {
            let need_failover = group
                .udp_track
                .params
                .read()
                .as_ref()
                .filter(|p| p.owner_lane == lane_idx)
                .map(|p| (p.conn_id, p.aegis_key));
            if let Some((cid, key)) = need_failover {
                let best_sibling = group
                    .lane_stats
                    .iter()
                    .enumerate()
                    .filter(|(i, ost)| *i != lane_idx && ost.alive.load(Ordering::Relaxed))
                    .filter_map(|(i, ost)| {
                        let uport = ost.udp_port.load(Ordering::Relaxed);
                        let ip = (*ost.peer_ip.read())?;
                        if uport == 0 {
                            return None;
                        }
                        let rtt = ost.srtt_us.load(Ordering::Relaxed);
                        let rank = if rtt > 0 { rtt } else { u64::MAX };
                        Some((rank, i, SocketAddr::new(ip, uport), rtt))
                    })
                    .min_by_key(|t| t.0);
                if let Some((_, best_i, remote_udp, rtt)) = best_sibling {
                    maybe_update_udp_track(&group, best_i, remote_udp, cid, key, rtt);
                }
            }
        }
        // Fail any pending/active inline-L4 streams pinned to this dead lane immediately so apps
        // see a clean ConnectionReset/BrokenPipe instead of silent EOF or writing to a dead sid.
        {
            let reset_code = if shutting_down {
                L4_STATE_SHUTDOWN
            } else {
                L4_STATE_RESET
            };
            let mut l4 = group.l4_streams.lock();
            let dead_ids: Vec<u32> = l4
                .iter()
                .filter_map(|(&sid, entry)| (entry.lane_idx == lane_idx).then_some(sid))
                .collect();
            for sid in dead_ids {
                if let Some(mut entry) = l4.remove(&sid) {
                    entry.reset_tx.send_replace(reset_code);
                    if let Some(w) = entry.open_waiter.take() {
                        let _ = w.send(Err(io::Error::new(
                            io::ErrorKind::BrokenPipe,
                            if shutting_down {
                                "native v2 lane shut down"
                            } else {
                                "native v2 lane reconnecting"
                            },
                        )));
                    }
                }
            }
        }
        if shutting_down || *shutdown_rx.borrow() {
            return;
        }
        if fast_reconnect {
            backoff = Duration::from_millis(100);
        } else if hello_acked.load(Ordering::Acquire)
            && connected_at.elapsed() >= LANE_HEALTHY_SESSION_MIN_AGE
        {
            backoff = Duration::from_millis(200);
        } else {
            tokio::select! {
                biased;
                _ = wait_for_shutdown(&mut shutdown_rx) => return,
                Ok(()) = net_rx.changed() => {
                    for st in group.addr_stats.lock().iter_mut() {
                        *st = DialAddrTelemetry::default();
                    }
                    backoff = Duration::from_millis(100);
                    continue;
                }
                Ok(()) = rekey_rx.changed() => {
                    backoff = Duration::from_millis(100);
                    continue;
                }
                _ = tokio::time::sleep(backoff) => {}
            }
            backoff = (backoff * 2).min(Duration::from_secs(5));
        }
    }
}

// ============================================================================
// Client UDP Data Plane (AEGIS-128L + RFC 6479 + Sliding-Window RLC + Copa + 0-RTT Roam)
// ============================================================================

#[inline]
fn build_udp_aegis_nonce(conn_id: u32, dir: u8, counter: u32) -> [u8; 16] {
    let mut nonce = [0u8; 16];
    nonce[0..4].copy_from_slice(&conn_id.to_be_bytes());
    nonce[4] = dir;
    nonce[8..16].copy_from_slice(&(counter as u64).to_be_bytes());
    nonce
}

fn seal_udp_datagram(
    key: &[u8; 16],
    conn_id: u32,
    dir: u8,
    counter: u32,
    plaintext: &[u8],
) -> Vec<u8> {
    let mut out = Vec::with_capacity(8 + plaintext.len() + AEGIS128L_TAG128_LEN);
    out.extend_from_slice(&conn_id.to_be_bytes());
    out.extend_from_slice(&counter.to_be_bytes());
    let ad = [
        out[0], out[1], out[2], out[3], out[4], out[5], out[6], out[7],
    ];
    let pt_start = out.len();
    out.extend_from_slice(plaintext);
    let nonce = build_udp_aegis_nonce(conn_id, dir, counter);
    let tag = encrypt_in_place_128(key, &nonce, &ad, &mut out[pt_start..]);
    out.extend_from_slice(&tag);
    out
}

fn open_udp_datagram(key: &[u8; 16], dir: u8, raw: &mut [u8]) -> Option<(u32, u32, usize)> {
    if raw.len() < 8 + 1 + AEGIS128L_TAG128_LEN {
        return None;
    }
    let conn_id = u32::from_be_bytes(raw[0..4].try_into().unwrap());
    let counter = u32::from_be_bytes(raw[4..8].try_into().unwrap());
    let ad = [
        raw[0], raw[1], raw[2], raw[3], raw[4], raw[5], raw[6], raw[7],
    ];
    let tag_off = raw.len() - AEGIS128L_TAG128_LEN;
    let tag: [u8; 16] = raw[tag_off..].try_into().ok()?;
    let nonce = build_udp_aegis_nonce(conn_id, dir, counter);
    decrypt_in_place_128(key, &nonce, &ad, &mut raw[8..tag_off], &tag).ok()?;
    Some((conn_id, counter, tag_off))
}

struct UdpConnCryptoState {
    tx_counter: u64,
    replay: ReplayWindow256,
}

async fn run_client_udp_track(
    group: Arc<EndpointLaneGroup>,
    mut rx: mpsc::Receiver<OutboundFrame>,
    inbound_tx: mpsc::Sender<L3InboundPacket>,
) {
    let mut shutdown_rx = group.subscribe_shutdown();
    if *shutdown_rx.borrow() {
        return;
    }
    let mut tx_counter: u64 = 1;
    let mut conn_states: HashMap<u32, UdpConnCryptoState> = HashMap::new();
    let mut rlc_enc = SlidingRlcEncoder::new(16);
    let mut rlc_dec = SlidingRlcDecoder::new(128);
    let mut ge_rx = GilbertElliottEstimator::new();
    let mut replay = ReplayWindow256::new();
    let mut copa = CopaController::new(Instant::now());
    let mut last_rx_rlc_seq: Option<u32> = None;
    let mut src_since_repair: usize = 0;
    let mut peer_fec_interval: Option<usize> = None;
    let mut acked_rx_bytes: u32 = 0;
    let mut rx_since_ack: u32 = 0;
    let epoch = Instant::now();
    let mut net_rx = subscribe_underlay_network_changed();
    let mut active_conn_id: u32 = 0;
    let mut active_remote_addr: Option<SocketAddr> = None;
    let mut last_udp_rx: Option<Instant> = None;

    loop {
        if *shutdown_rx.borrow() {
            group.udp_track.active.store(false, Ordering::Relaxed);
            return;
        }
        let params = { group.udp_track.params.read().clone() };
        let Some(params) = params else {
            tokio::select! {
                biased;
                _ = wait_for_shutdown(&mut shutdown_rx) => {
                    group.udp_track.active.store(false, Ordering::Relaxed);
                    return;
                }
                _ = group.udp_track.rebind_notify.notified() => continue,
                Ok(()) = net_rx.changed() => continue,
            }
        };

        // Preserve monotonic TX counters and replay windows per `conn_id` across path/target
        // switches so switching A -> B -> A can NEVER reset `tx_counter` to 1 and reuse an
        // AEGIS-128L nonce under the same key.
        if params.conn_id != active_conn_id {
            if active_conn_id != 0 {
                conn_states.insert(
                    active_conn_id,
                    UdpConnCryptoState {
                        tx_counter,
                        replay: std::mem::replace(&mut replay, ReplayWindow256::new()),
                    },
                );
            }
            active_conn_id = params.conn_id;
            active_remote_addr = Some(params.remote_addr);
            last_udp_rx = None;
            if let Some(prev) = conn_states.remove(&params.conn_id) {
                tx_counter = prev.tx_counter;
                replay = prev.replay;
            } else {
                tx_counter = 1;
                replay = ReplayWindow256::new();
            }
            rlc_enc = SlidingRlcEncoder::new(16);
            rlc_dec = SlidingRlcDecoder::new(128);
            ge_rx = GilbertElliottEstimator::new();
            copa = CopaController::new(Instant::now());
            last_rx_rlc_seq = None;
            src_since_repair = 0;
            peer_fec_interval = None;
            acked_rx_bytes = 0;
            rx_since_ack = 0;
            group.udp_track.active.store(false, Ordering::Relaxed);
        } else if active_remote_addr != Some(params.remote_addr) {
            // Remote UDP endpoint changed (e.g. IPv6 -> IPv4 dual-stack migration): require fresh
            // authenticated reply on the new path before marking UDP active again.
            active_remote_addr = Some(params.remote_addr);
            last_udp_rx = None;
            group.udp_track.active.store(false, Ordering::Relaxed);
        }

        if tx_counter > UDP_MAX_TX_COUNTER {
            tracing::warn!(
                endpoint = %group.target.id,
                conn_id = active_conn_id,
                "UDP AEGIS-128L counter exhausted; stopping UDP track and triggering session rekey"
            );
            conn_states.insert(
                active_conn_id,
                UdpConnCryptoState {
                    tx_counter,
                    replay: std::mem::replace(&mut replay, ReplayWindow256::new()),
                },
            );
            active_conn_id = 0;
            group.trigger_udp_rekey();
            continue;
        }

        let _ = *net_rx.borrow_and_update();
        let bind_addr: SocketAddr = if params.remote_addr.is_ipv6() {
            SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0)
        } else {
            SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0)
        };
        let Ok(sock) = bind_client_udp_socket(bind_addr, params.remote_addr.ip()) else {
            tokio::select! {
                biased;
                _ = wait_for_shutdown(&mut shutdown_rx) => {
                    group.udp_track.active.store(false, Ordering::Relaxed);
                    return;
                }
                Ok(()) = net_rx.changed() => continue,
                _ = tokio::time::sleep(Duration::from_secs(1)) => continue,
            }
        };

        // Send an immediate authenticated keepalive probe so the server learns our UDP peer addr
        // (and on rebind, migrates the session's return UDP address in 0 RTT!).
        let Some(probe_counter) = alloc_udp_tx_counter(&mut tx_counter) else {
            conn_states.insert(
                active_conn_id,
                UdpConnCryptoState {
                    tx_counter,
                    replay: std::mem::replace(&mut replay, ReplayWindow256::new()),
                },
            );
            active_conn_id = 0;
            group.trigger_udp_rekey();
            continue;
        };
        let now_us = epoch.elapsed().as_micros() as u64;
        let mut ka = Vec::with_capacity(18);
        ka.push(UDP_TYPE_KEEPALIVE_ACK);
        ka.extend_from_slice(&now_us.to_be_bytes());
        ka.extend_from_slice(&0u32.to_be_bytes());
        ka.extend_from_slice(&0u16.to_be_bytes());
        ka.push(10);
        ka.extend_from_slice(&0u16.to_be_bytes());
        let wire = seal_udp_datagram(
            &params.aegis_key,
            params.conn_id,
            UDP_DIR_C2S,
            probe_counter,
            &ka,
        );
        tokio::select! {
            biased;
            _ = wait_for_shutdown(&mut shutdown_rx) => {
                group.udp_track.active.store(false, Ordering::Relaxed);
                return;
            }
            _ = sock.send_to(&wire, params.remote_addr) => {}
        }

        let mut recv_buf = vec![0u8; 4096];
        let mut ka_tick = tokio::time::interval(Duration::from_millis(250));
        ka_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        let mut next_tx_at = tokio::time::Instant::now();

        loop {
            if *shutdown_rx.borrow() {
                group.udp_track.active.store(false, Ordering::Relaxed);
                return;
            }
            let can_tx = tokio::time::Instant::now() >= next_tx_at;
            tokio::select! {
                biased;
                _ = wait_for_shutdown(&mut shutdown_rx) => {
                    group.udp_track.active.store(false, Ordering::Relaxed);
                    return;
                }
                _ = group.udp_track.rebind_notify.notified() => {
                    // Break inner loop to rebind fresh ephemeral UDP port (0-RTT migration).
                    break;
                }
                Ok(()) = net_rx.changed() => {
                    // Physical network changed (e.g. Wi-Fi <-> 5G): rebind onto the new
                    // Android physical network handle and verify UDP liveness before re-enabling.
                    last_udp_rx = None;
                    group.udp_track.active.store(false, Ordering::Relaxed);
                    break;
                }
                recv_res = sock.recv_from(&mut recv_buf) => {
                    // Prioritize non-blocking RX and drain all immediately queued datagrams so
                    // TX pacing never stalls incoming packets or RLC recovery.
                    let Ok((mut n, _from)) = recv_res else { continue; };
                    loop {
                        if let Some((cid, counter, pt_end)) =
                            open_udp_datagram(&params.aegis_key, UDP_DIR_S2C, &mut recv_buf[..n])
                        {
                            if cid == params.conn_id && replay.accept(counter as u64) {
                                last_udp_rx = Some(Instant::now());
                                group.udp_track.active.store(true, Ordering::Relaxed);
                                let pt = &recv_buf[8..pt_end];
                                if !pt.is_empty() {
                                    match pt[0] {
                                        UDP_TYPE_KEEPALIVE_ACK if pt.len() >= 18 => {
                                            let echoed_us = u64::from_be_bytes(pt[1..9].try_into().unwrap());
                                            let ack_bytes = u32::from_be_bytes(pt[9..13].try_into().unwrap()) as usize;
                                            let peer_loss_pm = u16::from_be_bytes(pt[13..15].try_into().unwrap());
                                            let peer_burst_x10 = pt[15].max(10) as f64 / 10.0;
                                            let now_us = epoch.elapsed().as_micros() as u64;
                                            if echoed_us > 0 && now_us >= echoed_us {
                                                let rtt_us = (now_us - echoed_us).max(100);
                                                group.udp_track.srtt_us.store(rtt_us, Ordering::Relaxed);
                                                group.udp_track.loss_permille.store(peer_loss_pm as u32, Ordering::Relaxed);
                                                copa.on_ack(ack_bytes.max(1280), rtt_us, Instant::now());
                                                let udp_ctx = LinUcbPathBandit::context(
                                                    rtt_us,
                                                    copa.queuing_delay_us(),
                                                    (peer_loss_pm as f64) / 1000.0,
                                                );
                                                let reward = (1.0 / (1.0 + (rtt_us as f64 / 100_000.0)))
                                                    * (1.0 - (peer_loss_pm as f64 / 1000.0)).max(0.1);
                                                group.path_bandit.lock().observe_reward(1, &udp_ctx, reward);
                                            }
                                            let loss = (peer_loss_pm as f64) / 1000.0;
                                            if loss >= 0.008 {
                                                let win = ((peer_burst_x10 * 4.0).ceil() as usize).clamp(8, 24);
                                                rlc_enc.set_max_window(win);
                                                let ratio = (loss * 2.2 + 0.06 * (peer_burst_x10 - 1.0).max(0.0)).clamp(0.10, 0.50);
                                                peer_fec_interval = Some((1.0 / ratio).round().clamp(2.0, 10.0) as usize);
                                            } else {
                                                peer_fec_interval = None;
                                            }
                                        }
                                        UDP_TYPE_L3_SRC if pt.len() >= 6 => {
                                            let rlc_seq = u32::from_be_bytes(pt[1..5].try_into().unwrap());
                                            match last_rx_rlc_seq {
                                                None => {
                                                    ge_rx.observe(false);
                                                    last_rx_rlc_seq = Some(rlc_seq);
                                                }
                                                Some(prev) => {
                                                    let diff = rlc_seq.wrapping_sub(prev);
                                                    if diff > 0 && diff < 0x8000_0000 {
                                                        if diff > 1 && diff < 64 {
                                                            for _ in 0..(diff - 1) {
                                                                ge_rx.observe(true);
                                                            }
                                                        }
                                                        ge_rx.observe(false);
                                                        last_rx_rlc_seq = Some(rlc_seq);
                                                    }
                                                }
                                            }
                                            let inner = &pt[5..];
                                            acked_rx_bytes = acked_rx_bytes.saturating_add(inner.len() as u32);
                                            rx_since_ack += 1;

                                            if !rlc_dec.has_seen(rlc_seq) {
                                                group.udp_track.rx_source.fetch_add(1, Ordering::Relaxed);
                                                if inner.len() >= 2 {
                                                    let pkt = L3InboundPacket {
                                                        endpoint_id: group.target.id.clone(),
                                                        flags: L3FrameFlags(inner[0]),
                                                        payload: BytesMut::from(&inner[1..]),
                                                    };
                                                    let _ = inbound_tx.try_send(pkt);
                                                }
                                                for (_rseq, rbuf) in rlc_dec.on_source(rlc_seq, inner) {
                                                    group.udp_track.rx_recovered.fetch_add(1, Ordering::Relaxed);
                                                    if rbuf.len() >= 2 {
                                                        let _ = inbound_tx.try_send(L3InboundPacket {
                                                            endpoint_id: group.target.id.clone(),
                                                            flags: L3FrameFlags(rbuf[0]),
                                                            payload: BytesMut::from(&rbuf[1..]),
                                                        });
                                                    }
                                                }
                                            }
                                        }
                                        UDP_TYPE_RLC_REPAIR if pt.len() >= 10 => {
                                            let rep = RlcRepairPacket {
                                                base_seq: u32::from_be_bytes(pt[1..5].try_into().unwrap()),
                                                win_len: pt[5],
                                                seed: u16::from_be_bytes([pt[6], pt[7]]),
                                                coded_payload: pt[8..].to_vec(),
                                            };
                                            for (_rseq, rbuf) in rlc_dec.on_repair(&rep) {
                                                group.udp_track.rx_recovered.fetch_add(1, Ordering::Relaxed);
                                                if rbuf.len() >= 2 {
                                                    let _ = inbound_tx.try_send(L3InboundPacket {
                                                        endpoint_id: group.target.id.clone(),
                                                        flags: L3FrameFlags(rbuf[0]),
                                                        payload: BytesMut::from(&rbuf[1..]),
                                                    });
                                                }
                                            }
                                        }
                                        _ => {}
                                    }
                                }
                            }
                        }
                        match sock.try_recv_from(&mut recv_buf) {
                            Ok((next_n, _)) => n = next_n,
                            Err(_) => break,
                        }
                    }

                    if rx_since_ack >= 8 {
                        let Some(c) = alloc_udp_tx_counter(&mut tx_counter) else {
                            conn_states.insert(
                                active_conn_id,
                                UdpConnCryptoState {
                                    tx_counter,
                                    replay: std::mem::replace(&mut replay, ReplayWindow256::new()),
                                },
                            );
                            active_conn_id = 0;
                            group.trigger_udp_rekey();
                            break;
                        };
                        let now_us = epoch.elapsed().as_micros() as u64;
                        let loss_pm = (ge_rx.steady_loss_rate() * 1000.0).round().clamp(0.0, 1000.0) as u16;
                        let burst_x10 = (ge_rx.mean_burst_len() * 10.0).round().clamp(10.0, 250.0) as u8;
                        let mut ka = Vec::with_capacity(18);
                        ka.push(UDP_TYPE_KEEPALIVE_ACK);
                        ka.extend_from_slice(&now_us.to_be_bytes());
                        ka.extend_from_slice(&acked_rx_bytes.to_be_bytes());
                        ka.extend_from_slice(&loss_pm.to_be_bytes());
                        ka.push(burst_x10);
                        ka.extend_from_slice(&(rlc_dec.recovered_count.min(u16::MAX as u64) as u16).to_be_bytes());
                        acked_rx_bytes = 0;
                        rx_since_ack = 0;
                        let wire = seal_udp_datagram(&params.aegis_key, params.conn_id, UDP_DIR_C2S, c, &ka);
                        let _ = sock.send_to(&wire, params.remote_addr).await;
                    }
                }
                _ = ka_tick.tick() => {
                    if group.udp_track.active.load(Ordering::Relaxed)
                        && last_udp_rx.is_none_or(|t| t.elapsed() > UDP_LIVENESS_TIMEOUT)
                    {
                        group.udp_track.active.store(false, Ordering::Relaxed);
                    }
                    let Some(c) = alloc_udp_tx_counter(&mut tx_counter) else {
                        conn_states.insert(
                            active_conn_id,
                            UdpConnCryptoState {
                                tx_counter,
                                replay: std::mem::replace(&mut replay, ReplayWindow256::new()),
                            },
                        );
                        active_conn_id = 0;
                        group.trigger_udp_rekey();
                        break;
                    };
                    let now_us = epoch.elapsed().as_micros() as u64;
                    let loss_pm = (ge_rx.steady_loss_rate() * 1000.0).round().clamp(0.0, 1000.0) as u16;
                    let burst_x10 = (ge_rx.mean_burst_len() * 10.0).round().clamp(10.0, 250.0) as u8;
                    let mut ka = Vec::with_capacity(18);
                    ka.push(UDP_TYPE_KEEPALIVE_ACK);
                    ka.extend_from_slice(&now_us.to_be_bytes());
                    ka.extend_from_slice(&acked_rx_bytes.to_be_bytes());
                    ka.extend_from_slice(&loss_pm.to_be_bytes());
                    ka.push(burst_x10);
                    ka.extend_from_slice(&(rlc_dec.recovered_count.min(u16::MAX as u64) as u16).to_be_bytes());
                    acked_rx_bytes = 0;
                    rx_since_ack = 0;
                    let wire = seal_udp_datagram(&params.aegis_key, params.conn_id, UDP_DIR_C2S, c, &ka);
                    let _ = sock.send_to(&wire, params.remote_addr).await;
                }
                _ = tokio::time::sleep_until(next_tx_at), if !can_tx => {
                    // Non-blocking Copa pacing wakeup; RX remained active during the entire wait.
                }
                maybe_frame = rx.recv(), if can_tx => {
                    let Some(frame) = maybe_frame else { return; };
                    let Some(c_src) = alloc_udp_tx_counter(&mut tx_counter) else {
                        conn_states.insert(
                            active_conn_id,
                            UdpConnCryptoState {
                                tx_counter,
                                replay: std::mem::replace(&mut replay, ReplayWindow256::new()),
                            },
                        );
                        active_conn_id = 0;
                        group.trigger_udp_rekey();
                        break;
                    };
                    let pace = copa.pacing_interval(frame.payload.len()).min(Duration::from_millis(2));
                    if pace >= Duration::from_micros(200) {
                        next_tx_at = tokio::time::Instant::now() + pace;
                    }
                    let mut inner = Vec::with_capacity(1 + frame.payload.len());
                    inner.push(frame.flags);
                    inner.extend_from_slice(&frame.payload);
                    let rlc_seq = rlc_enc.push_source(&inner);

                    let mut pt = Vec::with_capacity(5 + inner.len());
                    pt.push(UDP_TYPE_L3_SRC);
                    pt.extend_from_slice(&rlc_seq.to_be_bytes());
                    pt.extend_from_slice(&inner);
                    let wire = seal_udp_datagram(&params.aegis_key, params.conn_id, UDP_DIR_C2S, c_src, &pt);
                    if sock.send_to(&wire, params.remote_addr).await.is_ok() {
                        group.udp_track.tx_source.fetch_add(1, Ordering::Relaxed);
                    }

                    // Adaptive Sliding-Window RLC repair generation (disabled / forced / Gilbert-Elliott).
                    let forced = group.udp_track.forced_fec_interval.load(Ordering::Relaxed);
                    let active_interval = if forced == UDP_FEC_DISABLED {
                        None
                    } else if forced > 0 {
                        Some(forced)
                    } else {
                        peer_fec_interval
                    };
                    if let Some(interval) = active_interval {
                        src_since_repair += 1;
                        if src_since_repair >= interval {
                            src_since_repair = 0;
                            if let Some(rep) = rlc_enc.generate_repair() {
                                let Some(c_rep) = alloc_udp_tx_counter(&mut tx_counter) else {
                                    conn_states.insert(
                                        active_conn_id,
                                        UdpConnCryptoState {
                                            tx_counter,
                                            replay: std::mem::replace(&mut replay, ReplayWindow256::new()),
                                        },
                                    );
                                    active_conn_id = 0;
                                    group.trigger_udp_rekey();
                                    break;
                                };
                                let mut rpt = Vec::with_capacity(8 + rep.coded_payload.len());
                                rpt.push(UDP_TYPE_RLC_REPAIR);
                                rpt.extend_from_slice(&rep.base_seq.to_be_bytes());
                                rpt.push(rep.win_len);
                                rpt.extend_from_slice(&rep.seed.to_be_bytes());
                                rpt.extend_from_slice(&rep.coded_payload);
                                let rwire = seal_udp_datagram(&params.aegis_key, params.conn_id, UDP_DIR_C2S, c_rep, &rpt);
                                if sock.send_to(&rwire, params.remote_addr).await.is_ok() {
                                    group.udp_track.tx_repair.fetch_add(1, Ordering::Relaxed);
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}

trait AsyncL3Stream: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> AsyncL3Stream for T {}
type BoxedL3Stream = Box<dyn AsyncL3Stream>;

fn bind_client_udp_socket(bind_addr: SocketAddr, remote_ip: IpAddr) -> io::Result<UdpSocket> {
    let std_sock = std::net::UdpSocket::bind(bind_addr)?;
    std_sock.set_nonblocking(true)?;
    #[cfg(target_os = "android")]
    {
        use std::os::fd::AsRawFd;
        bind_fd_to_android_primary_network(std_sock.as_raw_fd(), remote_ip);
    }
    #[cfg(not(target_os = "android"))]
    let _ = remote_ip;
    UdpSocket::from_std(std_sock)
}

async fn connect_client_tcp_socket(addr: &str) -> io::Result<TcpStream> {
    let resolved: Vec<SocketAddr> =
        tokio::time::timeout(Duration::from_secs(4), tokio::net::lookup_host(addr))
            .await
            .map_err(|_| {
                io::Error::new(io::ErrorKind::TimedOut, "native L3 DNS resolve timed out")
            })??
            .collect();
    if resolved.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::AddrNotAvailable,
            format!("native L3 address resolved to no endpoints: {addr}"),
        ));
    }
    let mut last_err = None;
    for remote in resolved {
        let sock = if remote.is_ipv6() {
            tokio::net::TcpSocket::new_v6()?
        } else {
            tokio::net::TcpSocket::new_v4()?
        };
        #[cfg(target_os = "android")]
        {
            use std::os::fd::AsRawFd;
            bind_fd_to_android_primary_network(sock.as_raw_fd(), remote.ip());
        }
        match tokio::time::timeout(Duration::from_secs(6), sock.connect(remote)).await {
            Ok(Ok(tcp)) => return Ok(tcp),
            Ok(Err(e)) => last_err = Some(e),
            Err(_) => {
                last_err = Some(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "native L3 TCP connect timed out",
                ));
            }
        }
    }
    Err(last_err.unwrap_or_else(|| io::Error::other("native L3 TCP connect failed")))
}

async fn connect_client_reality_stream(
    addr: &str,
    target: &NativeL3EndpointTarget,
) -> io::Result<(BoxedL3Stream, SocketAddr)> {
    let tcp = connect_client_tcp_socket(addr).await?;
    let peer_addr = tcp.peer_addr()?;
    tune_native_tcp_socket(&tcp);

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
    #[cfg_attr(not(target_os = "linux"), allow(unused_mut))]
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
            Ok(raw_ktls_tcp) => return Ok((Box::new(raw_ktls_tcp), peer_addr)),
            Err(r) => reality = r,
        }
    }
    Ok((Box::new(reality), peer_addr))
}

// ============================================================================
// Server Side: Shared-Slot Exit Server + UDP AEGIS-128L/RLC + Inline L4 Relay
// ============================================================================

struct ServerUdpSessionState {
    peer_addr: Option<SocketAddr>,
    last_rx_at: Option<Instant>,
    tx_counter: u64,
    replay: ReplayWindow256,
    rlc_enc: SlidingRlcEncoder,
    rlc_dec: SlidingRlcDecoder,
    ge_rx: GilbertElliottEstimator,
    last_rx_rlc_seq: Option<u32>,
    src_since_repair: usize,
    peer_fec_interval: Option<usize>,
    forced_fec_interval: usize,
    acked_rx_bytes: u32,
}

struct ServerL4StreamEntry {
    tx_from_client: Option<mpsc::UnboundedSender<Bytes>>,
    tx_queued_bytes: Arc<AtomicUsize>,
    send_credit: Arc<AtomicUsize>,
    credit_notify: Arc<tokio::sync::Notify>,
    cancelled: Arc<AtomicBool>,
    cancel_tx: watch::Sender<bool>,
}

impl ServerL4StreamEntry {
    #[inline]
    fn cancel(&self) {
        self.cancelled.store(true, Ordering::Release);
        self.cancel_tx.send_replace(true);
    }
}

struct SessionTcpLanes {
    lanes: Vec<(u64, mpsc::Sender<OutboundFrame>)>,
    closed: bool,
}

struct ExitClientSession {
    slot: u16,
    client_session_id: Option<u64>,
    client_l4_flow_ctrl: AtomicBool,
    slot_v4: Ipv4Addr,
    slot_v6: Ipv6Addr,
    orig_v4: AtomicU32,
    orig_v6: RwLock<Option<Ipv6Addr>>,
    /// All active TCP lanes attached to this shared slot (`lane_token -> tx_return`) + closed flag.
    tcp_lanes: RwLock<SessionTcpLanes>,
    udp_conn_id: u32,
    aegis_key: [u8; 16],
    udp_peer_is_v6: AtomicBool,
    udp_state: Mutex<ServerUdpSessionState>,
    l4_streams: Mutex<HashMap<u32, ServerL4StreamEntry>>,
}

/// Deterministic SplitMix64 hash of an inner IPv4/IPv6 5-tuple so every packet of the same inner
/// TCP flow stays strictly ordered on one outer kTLS lane instead of reordering across lanes.
#[inline]
fn l3_flow_hash(pkt: &[u8], flags: L3FrameFlags) -> u64 {
    let off = if flags.is_vnet_gso() { 10usize } else { 0usize };
    if pkt.len() <= off {
        return 0;
    }
    let ip = &pkt[off..];
    let mut h = match ip[0] >> 4 {
        4 if ip.len() >= 20 => {
            let ihl = ((ip[0] & 0x0f) as usize) * 4;
            let proto = ip[9] as u64;
            let frag_off = u16::from_be_bytes([ip[6], ip[7]]) & 0x1fff;
            let addrs = u64::from_be_bytes([
                ip[12], ip[13], ip[14], ip[15], ip[16], ip[17], ip[18], ip[19],
            ]);
            let ports =
                if frag_off == 0 && matches!(proto, 6 | 17) && ihl >= 20 && ip.len() >= ihl + 4 {
                    u32::from_be_bytes([ip[ihl], ip[ihl + 1], ip[ihl + 2], ip[ihl + 3]]) as u64
                } else {
                    0
                };
            addrs ^ (ports << 16) ^ (proto << 56)
        }
        6 if ip.len() >= 40 => {
            let s0 = u64::from_be_bytes(ip[8..16].try_into().unwrap());
            let s1 = u64::from_be_bytes(ip[16..24].try_into().unwrap());
            let d0 = u64::from_be_bytes(ip[24..32].try_into().unwrap());
            let d1 = u64::from_be_bytes(ip[32..40].try_into().unwrap());
            let (proto, ports) = match find_ipv6_l4_header(ip) {
                Some((l4_off, p)) if matches!(p, 6 | 17) && ip.len() >= l4_off + 4 => {
                    let ps = u32::from_be_bytes([
                        ip[l4_off],
                        ip[l4_off + 1],
                        ip[l4_off + 2],
                        ip[l4_off + 3],
                    ]) as u64;
                    (p as u64, ps)
                }
                Some((_, p)) => (p as u64, 0),
                None => (ip[6] as u64, 0),
            };
            s0 ^ s1.rotate_left(13)
                ^ d0.rotate_left(27)
                ^ d1.rotate_left(41)
                ^ (ports << 16)
                ^ (proto << 56)
        }
        _ => 0,
    };
    h = (h ^ (h >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    h = (h ^ (h >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    h ^ (h >> 31)
}

impl ExitClientSession {
    fn send_tcp_frame(&self, flow_hash: u64, mut frame: OutboundFrame) -> bool {
        let state = self.tcp_lanes.read();
        if state.closed || state.lanes.is_empty() {
            return false;
        }
        let primary = (flow_hash as usize) % state.lanes.len();
        match state.lanes[primary].1.try_send(frame) {
            Ok(()) => return true,
            Err(mpsc::error::TrySendError::Full(_)) => return false,
            Err(mpsc::error::TrySendError::Closed(returned)) => {
                frame = returned;
            }
        }
        for offset in 1..state.lanes.len() {
            let idx = (primary + offset) % state.lanes.len();
            match state.lanes[idx].1.try_send(frame) {
                Ok(()) => return true,
                Err(mpsc::error::TrySendError::Full(_)) => return false,
                Err(mpsc::error::TrySendError::Closed(returned)) => {
                    frame = returned;
                }
            }
        }
        false
    }
}

/// Pure-L3 + Inline-L4 REALITY v2 exit server with shared-slot multi-lane isolation and
/// optional companion UDP AEGIS-128L + Sliding-Window RLC data plane.
pub struct NativeL3ExitServer {
    state: Arc<RealityServerState>,
    sessions: Arc<RwLock<HashMap<u16, Arc<ExitClientSession>>>>,
    sessions_by_client_id: Arc<RwLock<HashMap<u64, u16>>>,
    sessions_by_udp_conn: Arc<RwLock<HashMap<u32, u16>>>,
    next_slot: Arc<AtomicU32>,
    next_lane_token: Arc<AtomicU64>,
    egress_to_tun: mpsc::Sender<(L3FrameFlags, Bytes)>,
    udp_port: AtomicU16,
    udp_socket_v4: RwLock<Option<Arc<UdpSocket>>>,
    udp_socket_v6: RwLock<Option<Arc<UdpSocket>>>,
    forced_udp_fec_interval: AtomicUsize,
    pre_auth_sem: Arc<Semaphore>,
    shutdown_tx: watch::Sender<bool>,
    tasks: Mutex<Vec<tokio::task::JoinHandle<()>>>,
    external_tasks: Mutex<Vec<ExternalTaskHandle>>,
    active_tasks: Arc<AtomicUsize>,
}

impl NativeL3ExitServer {
    pub fn new(
        config: RealityServerConfig,
        egress_to_tun: mpsc::Sender<(L3FrameFlags, Bytes)>,
    ) -> Self {
        let (shutdown_tx, _) = watch::channel(false);
        Self {
            state: RealityServerState::new(config),
            sessions: Arc::new(RwLock::new(HashMap::new())),
            sessions_by_client_id: Arc::new(RwLock::new(HashMap::new())),
            sessions_by_udp_conn: Arc::new(RwLock::new(HashMap::new())),
            next_slot: Arc::new(AtomicU32::new(1)),
            next_lane_token: Arc::new(AtomicU64::new(1)),
            egress_to_tun,
            udp_port: AtomicU16::new(0),
            udp_socket_v4: RwLock::new(None),
            udp_socket_v6: RwLock::new(None),
            forced_udp_fec_interval: AtomicUsize::new(0),
            pre_auth_sem: Arc::new(Semaphore::new(MAX_CONCURRENT_PRE_AUTH_HANDSHAKES)),
            shutdown_tx,
            tasks: Mutex::new(Vec::new()),
            external_tasks: Mutex::new(Vec::new()),
            active_tasks: Arc::new(AtomicUsize::new(0)),
        }
    }

    pub fn set_forced_udp_fec_interval(&self, every_n_source: usize) {
        self.forced_udp_fec_interval
            .store(every_n_source, Ordering::Relaxed);
    }

    pub fn active_session_count(&self) -> usize {
        self.sessions.read().len()
    }

    pub fn active_task_count(&self) -> usize {
        self.active_tasks.load(Ordering::Acquire)
    }

    fn subscribe_shutdown(&self) -> watch::Receiver<bool> {
        self.shutdown_tx.subscribe()
    }

    fn is_shutting_down(&self) -> bool {
        *self.shutdown_tx.borrow()
    }

    fn register_task(&self, handle: tokio::task::JoinHandle<()>) {
        let mut tasks = self.tasks.lock();
        tasks.retain(|h| !h.is_finished());
        if self.is_shutting_down() {
            handle.abort();
        }
        tasks.push(handle);
    }

    fn register_external_task(
        &self,
        abort: tokio::task::AbortHandle,
        done_rx: oneshot::Receiver<()>,
    ) {
        let mut ext = self.external_tasks.lock();
        ext.retain(|t| !t.abort.is_finished());
        if self.is_shutting_down() {
            abort.abort();
        }
        ext.push(ExternalTaskHandle { abort, done_rx });
    }

    fn clear_runtime_state(&self) {
        self.udp_port.store(0, Ordering::Relaxed);
        *self.udp_socket_v4.write() = None;
        *self.udp_socket_v6.write() = None;
        let drained_sessions: Vec<Arc<ExitClientSession>> = {
            let mut by_csid = self.sessions_by_client_id.write();
            let mut sessions = self.sessions.write();
            let mut by_udp = self.sessions_by_udp_conn.write();
            by_csid.clear();
            by_udp.clear();
            sessions.drain().map(|(_, sess)| sess).collect()
        };
        for sess in drained_sessions {
            {
                let mut lanes = sess.tcp_lanes.write();
                lanes.closed = true;
                lanes.lanes.clear();
            }
            for (_, entry) in sess.l4_streams.lock().drain() {
                entry.cancel();
            }
        }
    }

    /// Permanently shut down the exit server, severing all active REALITY TCP lanes,
    /// inline L4 forwarders, and UDP sessions, releasing all sockets, and waiting until
    /// every tracked task has exited (aborting stragglers after the grace timeout).
    pub async fn shutdown_and_wait(&self) {
        self.shutdown_tx.send_replace(true);
        self.clear_runtime_state();

        let deadline = tokio::time::Instant::now() + SHUTDOWN_GRACE_TIMEOUT;
        loop {
            let external = {
                let mut guard = self.external_tasks.lock();
                std::mem::take(&mut *guard)
            };
            let internal = {
                let mut guard = self.tasks.lock();
                std::mem::take(&mut *guard)
            };
            if external.is_empty() && internal.is_empty() {
                break;
            }
            await_or_abort_external_until(external, deadline).await;
            await_or_abort_handles_until(internal, deadline).await;
        }

        // Final sweep in case a concurrently exiting task touched session or socket state.
        self.clear_runtime_state();
    }

    /// Spawn the TCP/REALITY accept loop on a bound `TcpListener` (IPv4 or IPv6).
    pub fn spawn_accept_loop(
        self: &Arc<Self>,
        listener: TcpListener,
    ) -> tokio::task::JoinHandle<()> {
        if self.is_shutting_down() {
            drop(listener);
            return tokio::spawn(async {});
        }
        let (done_tx, done_rx) = oneshot::channel();
        let guard = TaskCountGuard::new(Arc::clone(&self.active_tasks));
        let srv = Arc::clone(self);
        let handle = tokio::spawn(run_with_task_guard(
            srv.run_accept_loop(listener),
            guard,
            Some(done_tx),
        ));
        self.register_external_task(handle.abort_handle(), done_rx);
        handle
    }

    async fn run_accept_loop(self: Arc<Self>, listener: TcpListener) {
        let mut shutdown_rx = self.subscribe_shutdown();
        loop {
            if *shutdown_rx.borrow() {
                break;
            }
            let accepted = tokio::select! {
                biased;
                _ = wait_for_shutdown(&mut shutdown_rx) => break,
                res = listener.accept() => res,
            };
            let (tcp, _peer) = match accepted {
                Ok(pair) => pair,
                Err(err) => {
                    #[cfg(any(target_os = "linux", target_os = "android"))]
                    if err.raw_os_error() == Some(libc::EBADF) {
                        break;
                    }
                    #[cfg(all(unix, not(any(target_os = "linux", target_os = "android"))))]
                    if err.raw_os_error() == Some(9) {
                        break;
                    }
                    tracing::warn!(?err, "native v2 TCP accept error; backing off");
                    tokio::select! {
                        biased;
                        _ = wait_for_shutdown(&mut shutdown_rx) => break,
                        _ = tokio::time::sleep(Duration::from_millis(50)) => continue,
                    }
                }
            };
            if *shutdown_rx.borrow() {
                drop(tcp);
                break;
            }
            let Ok(pre_auth_permit) = Arc::clone(&self.pre_auth_sem).try_acquire_owned() else {
                tracing::debug!("native v2 pre-auth handshake limit reached; dropping connection");
                drop(tcp);
                continue;
            };
            tune_native_tcp_socket(&tcp);
            let s = Arc::clone(&self);
            let guard = TaskCountGuard::new(Arc::clone(&self.active_tasks));
            let handle = tokio::spawn(run_with_task_guard(
                async move {
                    s.handle_incoming_tcp(tcp, pre_auth_permit).await;
                },
                guard,
                None,
            ));
            self.register_task(handle);
        }
    }

    /// Spawn the companion UDP AEGIS-128L + Sliding-Window RLC + 0-RTT migration data plane loop.
    pub fn spawn_udp_loop(self: &Arc<Self>, socket: UdpSocket) -> tokio::task::JoinHandle<()> {
        if self.is_shutting_down() {
            drop(socket);
            return tokio::spawn(async {});
        }
        let local = socket.local_addr().ok();
        let port = local.map(|a| a.port()).unwrap_or(0);
        let is_v6 = local.is_some_and(|a| a.is_ipv6());
        let sock = Arc::new(socket);
        self.udp_port.store(port, Ordering::Relaxed);
        if is_v6 {
            *self.udp_socket_v6.write() = Some(Arc::clone(&sock));
        } else {
            *self.udp_socket_v4.write() = Some(Arc::clone(&sock));
        }
        if self.is_shutting_down() {
            self.udp_port.store(0, Ordering::Relaxed);
            *self.udp_socket_v4.write() = None;
            *self.udp_socket_v6.write() = None;
            drop(sock);
            return tokio::spawn(async {});
        }

        let (done_tx, done_rx) = oneshot::channel();
        let guard = TaskCountGuard::new(Arc::clone(&self.active_tasks));
        let srv = Arc::clone(self);
        let handle = tokio::spawn(run_with_task_guard(
            srv.run_udp_loop(sock),
            guard,
            Some(done_tx),
        ));
        self.register_external_task(handle.abort_handle(), done_rx);
        handle
    }

    async fn run_udp_loop(self: Arc<Self>, sock: Arc<UdpSocket>) {
        let mut shutdown_rx = self.subscribe_shutdown();
        let mut buf = vec![0u8; 4096];
        loop {
            if *shutdown_rx.borrow() {
                break;
            }
            let recv_res = tokio::select! {
                biased;
                _ = wait_for_shutdown(&mut shutdown_rx) => break,
                res = sock.recv_from(&mut buf) => res,
            };
            let (n, peer) = match recv_res {
                Ok(pair) => pair,
                Err(err) => {
                    #[cfg(any(target_os = "linux", target_os = "android"))]
                    if err.raw_os_error() == Some(libc::EBADF) {
                        break;
                    }
                    #[cfg(all(unix, not(any(target_os = "linux", target_os = "android"))))]
                    if err.raw_os_error() == Some(9) {
                        break;
                    }
                    tracing::warn!(?err, "native v2 UDP recv error; backing off");
                    tokio::select! {
                        biased;
                        _ = wait_for_shutdown(&mut shutdown_rx) => break,
                        _ = tokio::time::sleep(Duration::from_millis(50)) => continue,
                    }
                }
            };
            if *shutdown_rx.borrow() {
                break;
            }
            if n < 8 + 1 + AEGIS128L_TAG128_LEN {
                continue;
            }
            let conn_id = u32::from_be_bytes(buf[0..4].try_into().unwrap());
            let session = {
                let slot = self.sessions_by_udp_conn.read().get(&conn_id).copied();
                slot.and_then(|s| self.sessions.read().get(&s).cloned())
            };
            let Some(session) = session else {
                continue;
            };
            let Some((_cid, counter, pt_end)) =
                open_udp_datagram(&session.aegis_key, UDP_DIR_C2S, &mut buf[..n])
            else {
                continue;
            };
            let pt = &buf[8..pt_end];
            if pt.is_empty() {
                continue;
            }

            let mut reply_wire: Option<Vec<u8>> = None;
            let mut forward_packets: Vec<(L3FrameFlags, Vec<u8>)> = Vec::new();
            {
                let mut st = session.udp_state.lock();
                if !st.replay.accept(counter as u64) {
                    continue;
                }
                // 0-RTT connection migration: update client's live UDP address on any valid auth!
                st.peer_addr = Some(peer);
                st.last_rx_at = Some(Instant::now());
                session
                    .udp_peer_is_v6
                    .store(peer.is_ipv6(), Ordering::Relaxed);
                st.forced_fec_interval = self.forced_udp_fec_interval.load(Ordering::Relaxed);

                match pt[0] {
                    UDP_TYPE_KEEPALIVE_ACK if pt.len() >= 18 => {
                        let echoed_us = u64::from_be_bytes(pt[1..9].try_into().unwrap());
                        let peer_loss_pm = u16::from_be_bytes(pt[13..15].try_into().unwrap());
                        let peer_burst_x10 = pt[15].max(10) as f64 / 10.0;
                        let loss = (peer_loss_pm as f64) / 1000.0;
                        if loss >= 0.008 {
                            let win = ((peer_burst_x10 * 4.0).ceil() as usize).clamp(8, 24);
                            st.rlc_enc.set_max_window(win);
                            let ratio = (loss * 2.2 + 0.06 * (peer_burst_x10 - 1.0).max(0.0))
                                .clamp(0.10, 0.50);
                            st.peer_fec_interval =
                                Some((1.0 / ratio).round().clamp(2.0, 10.0) as usize);
                        } else {
                            st.peer_fec_interval = None;
                        }

                        let our_loss_pm = (st.ge_rx.steady_loss_rate() * 1000.0)
                            .round()
                            .clamp(0.0, 1000.0) as u16;
                        let our_burst_x10 = (st.ge_rx.mean_burst_len() * 10.0)
                            .round()
                            .clamp(10.0, 250.0) as u8;
                        let mut ack = Vec::with_capacity(18);
                        ack.push(UDP_TYPE_KEEPALIVE_ACK);
                        ack.extend_from_slice(&echoed_us.to_be_bytes());
                        ack.extend_from_slice(&st.acked_rx_bytes.to_be_bytes());
                        ack.extend_from_slice(&our_loss_pm.to_be_bytes());
                        ack.push(our_burst_x10);
                        ack.extend_from_slice(
                            &(st.rlc_dec.recovered_count.min(u16::MAX as u64) as u16).to_be_bytes(),
                        );
                        st.acked_rx_bytes = 0;
                        if let Some(c) = alloc_udp_tx_counter(&mut st.tx_counter) {
                            reply_wire = Some(seal_udp_datagram(
                                &session.aegis_key,
                                session.udp_conn_id,
                                UDP_DIR_S2C,
                                c,
                                &ack,
                            ));
                        } else {
                            // Counter exhausted: stop sending UDP so we never reuse an AEGIS nonce.
                            st.peer_addr = None;
                        }
                    }
                    UDP_TYPE_L3_SRC if pt.len() >= 6 => {
                        let rlc_seq = u32::from_be_bytes(pt[1..5].try_into().unwrap());
                        match st.last_rx_rlc_seq {
                            None => {
                                st.ge_rx.observe(false);
                                st.last_rx_rlc_seq = Some(rlc_seq);
                            }
                            Some(prev) => {
                                let diff = rlc_seq.wrapping_sub(prev);
                                if diff > 0 && diff < 0x8000_0000 {
                                    if diff > 1 && diff < 64 {
                                        for _ in 0..(diff - 1) {
                                            st.ge_rx.observe(true);
                                        }
                                    }
                                    st.ge_rx.observe(false);
                                    st.last_rx_rlc_seq = Some(rlc_seq);
                                }
                            }
                        }
                        let inner = &pt[5..];
                        st.acked_rx_bytes = st.acked_rx_bytes.saturating_add(inner.len() as u32);
                        if !st.rlc_dec.has_seen(rlc_seq) {
                            if inner.len() >= 2 {
                                forward_packets.push((L3FrameFlags(inner[0]), inner[1..].to_vec()));
                            }
                            for (_rseq, rbuf) in st.rlc_dec.on_source(rlc_seq, inner) {
                                if rbuf.len() >= 2 {
                                    forward_packets
                                        .push((L3FrameFlags(rbuf[0]), rbuf[1..].to_vec()));
                                }
                            }
                        }
                    }
                    UDP_TYPE_RLC_REPAIR if pt.len() >= 10 => {
                        let rep = RlcRepairPacket {
                            base_seq: u32::from_be_bytes(pt[1..5].try_into().unwrap()),
                            win_len: pt[5],
                            seed: u16::from_be_bytes([pt[6], pt[7]]),
                            coded_payload: pt[8..].to_vec(),
                        };
                        for (_rseq, rbuf) in st.rlc_dec.on_repair(&rep) {
                            if rbuf.len() >= 2 {
                                forward_packets.push((L3FrameFlags(rbuf[0]), rbuf[1..].to_vec()));
                            }
                        }
                    }
                    _ => {}
                }
            }

            if let Some(wire) = reply_wire {
                tokio::select! {
                    biased;
                    _ = wait_for_shutdown(&mut shutdown_rx) => break,
                    _ = sock.send_to(&wire, peer) => {}
                }
            }
            for (flags, mut raw_l3) in forward_packets {
                if *shutdown_rx.borrow() {
                    return;
                }
                if rewrite_client_ingress_to_slot(&session, flags, &mut raw_l3) {
                    let _ = self.egress_to_tun.try_send((flags, Bytes::from(raw_l3)));
                }
            }
        }
    }

    fn get_or_create_session(
        &self,
        client_session_id: Option<u64>,
        lane_token: u64,
        tx_return: mpsc::Sender<OutboundFrame>,
    ) -> Option<Arc<ExitClientSession>> {
        if self.is_shutting_down() {
            return None;
        }
        // Global lock order: sessions_by_client_id -> sessions -> sessions_by_udp_conn -> tcp_lanes.
        let mut by_csid = self.sessions_by_client_id.write();
        if self.is_shutting_down() {
            return None;
        }
        if let Some(csid) = client_session_id {
            if let Some(&existing_slot) = by_csid.get(&csid) {
                let existing = self.sessions.read().get(&existing_slot).cloned();
                if let Some(sess) = existing {
                    let attached = {
                        let mut state = sess.tcp_lanes.write();
                        if !state.closed {
                            state.lanes.push((lane_token, tx_return.clone()));
                            true
                        } else {
                            false
                        }
                    };
                    if attached {
                        return Some(sess);
                    }
                }
            }
        }

        let mut sessions = self.sessions.write();
        if self.is_shutting_down() {
            return None;
        }
        let slot = self.allocate_slot_locked(&sessions)?;
        let (slot_v4, slot_v6) = slot_to_addrs(slot);
        let mut by_udp = self.sessions_by_udp_conn.write();
        let (udp_conn_id, aegis_key) = loop {
            let mut rng_buf = [0u8; 20];
            rand::rngs::OsRng.fill_bytes(&mut rng_buf);
            let cid = u32::from_be_bytes(rng_buf[0..4].try_into().unwrap()).max(1);
            if !by_udp.contains_key(&cid) {
                let mut key = [0u8; 16];
                key.copy_from_slice(&rng_buf[4..20]);
                break (cid, key);
            }
        };

        let session = Arc::new(ExitClientSession {
            slot,
            client_session_id,
            client_l4_flow_ctrl: AtomicBool::new(false),
            slot_v4,
            slot_v6,
            orig_v4: AtomicU32::new(0),
            orig_v6: RwLock::new(None),
            tcp_lanes: RwLock::new(SessionTcpLanes {
                lanes: vec![(lane_token, tx_return)],
                closed: false,
            }),
            udp_conn_id,
            aegis_key,
            udp_peer_is_v6: AtomicBool::new(false),
            udp_state: Mutex::new(ServerUdpSessionState {
                peer_addr: None,
                last_rx_at: None,
                tx_counter: 1,
                replay: ReplayWindow256::new(),
                rlc_enc: SlidingRlcEncoder::new(16),
                rlc_dec: SlidingRlcDecoder::new(128),
                ge_rx: GilbertElliottEstimator::new(),
                last_rx_rlc_seq: None,
                src_since_repair: 0,
                peer_fec_interval: None,
                forced_fec_interval: self.forced_udp_fec_interval.load(Ordering::Relaxed),
                acked_rx_bytes: 0,
            }),
            l4_streams: Mutex::new(HashMap::new()),
        });

        sessions.insert(slot, Arc::clone(&session));
        if let Some(csid) = client_session_id {
            by_csid.insert(csid, slot);
        }
        by_udp.insert(udp_conn_id, slot);
        Some(session)
    }

    fn detach_lane(&self, session: &Arc<ExitClientSession>, lane_token: u64) {
        let should_close = {
            let mut state = session.tcp_lanes.write();
            state.lanes.retain(|(tok, _)| *tok != lane_token);
            if state.lanes.is_empty() && !state.closed {
                state.closed = true;
                true
            } else {
                false
            }
        };
        if should_close {
            for (_, entry) in session.l4_streams.lock().drain() {
                entry.cancel();
            }
            let mut by_csid = self.sessions_by_client_id.write();
            let mut sessions = self.sessions.write();
            let mut by_udp = self.sessions_by_udp_conn.write();
            let owns_slot = sessions
                .get(&session.slot)
                .is_some_and(|cur| Arc::ptr_eq(cur, session));
            if owns_slot {
                if let Some(csid) = session.client_session_id {
                    if by_csid.get(&csid).copied() == Some(session.slot) {
                        by_csid.remove(&csid);
                    }
                }
                sessions.remove(&session.slot);
                if by_udp.get(&session.udp_conn_id).copied() == Some(session.slot) {
                    by_udp.remove(&session.udp_conn_id);
                }
            }
        }
    }

    async fn handle_incoming_tcp(
        self: &Arc<Self>,
        tcp: TcpStream,
        pre_auth_permit: tokio::sync::OwnedSemaphorePermit,
    ) {
        let mut shutdown_rx = self.subscribe_shutdown();
        if *shutdown_rx.borrow() {
            return;
        }

        #[cfg(target_os = "linux")]
        let raw_fd = std::os::fd::AsRawFd::as_raw_fd(&tcp);

        let accepted = tokio::select! {
            biased;
            _ = wait_for_shutdown(&mut shutdown_rx) => return,
            res = tokio::time::timeout(Duration::from_secs(8), accept_reality(tcp, &self.state)) => {
                match res {
                    Ok(Ok(acc)) => acc,
                    _ => return,
                }
            }
        };
        drop(pre_auth_permit);

        let stream: BoxedL3Stream = match accepted {
            #[cfg_attr(not(target_os = "linux"), allow(unused_mut))]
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
                tokio::select! {
                    biased;
                    _ = wait_for_shutdown(&mut shutdown_rx) => {}
                    _ = run_fallback_proxy(
                        stream,
                        buffered,
                        self.state.config.dest.clone(),
                        self.state.fallback_sem.clone(),
                    ) => {}
                }
                return;
            }
        };

        if *shutdown_rx.borrow() {
            return;
        }

        let lane_token = self.next_lane_token.fetch_add(1, Ordering::Relaxed);
        let (tx_return, mut rx_return) = mpsc::channel::<OutboundFrame>(LANE_CHANNEL_CAPACITY);
        let (tx_ctrl, mut rx_ctrl) = mpsc::channel::<OutboundFrame>(LANE_CTRL_CHANNEL_CAP);
        let session_cell: Arc<RwLock<Option<Arc<ExitClientSession>>>> = Arc::new(RwLock::new(None));

        let (mut rd, mut wr) = tokio::io::split(stream);
        let srv_rd = Arc::clone(self);
        let sess_cell_rd = Arc::clone(&session_cell);
        let tx_ret_rd = tx_return.clone();
        let tx_ctrl_rd = tx_ctrl.clone();

        let reader = async move {
            const READ_BUF_CAP: usize = 256 * 1024;
            let mut recv_buf = BytesMut::with_capacity(READ_BUF_CAP);
            loop {
                if srv_rd.is_shutting_down() {
                    break;
                }
                if recv_buf.capacity() - recv_buf.len() < 4096 {
                    recv_buf.reserve(READ_BUF_CAP);
                }
                let n = rd.read_buf(&mut recv_buf).await?;
                if n == 0 {
                    break;
                }
                while recv_buf.len() >= 4 {
                    let flags = recv_buf[0];
                    let pad_len = recv_buf[1] as usize;
                    let len = u16::from_be_bytes([recv_buf[2], recv_buf[3]]) as usize;
                    if recv_buf.len() < 4 + len + pad_len {
                        break;
                    }
                    let _ = recv_buf.split_to(4);
                    let body = recv_buf.split_to(len);
                    if pad_len > 0 {
                        let _ = recv_buf.split_to(pad_len);
                    }

                    if flags == L3_FLAG_DUMMY {
                        continue;
                    }
                    if flags == L3_FLAG_PING {
                        let _ =
                            tx_ctrl_rd.try_send(OutboundFrame::new(L3_FLAG_PONG, body.freeze()));
                        continue;
                    }
                    if flags == L3_FLAG_HELLO && body.len() >= 12 {
                        let client_caps = u16::from_be_bytes([body[2], body[3]]);
                        let csid = u64::from_be_bytes(body[4..12].try_into().unwrap());
                        let sess = {
                            let existing = sess_cell_rd.read().clone();
                            match existing {
                                Some(s) => Some(s),
                                None => {
                                    let s = srv_rd.get_or_create_session(
                                        Some(csid),
                                        lane_token,
                                        tx_ret_rd.clone(),
                                    );
                                    if let Some(ref created) = s {
                                        *sess_cell_rd.write() = Some(Arc::clone(created));
                                    }
                                    s
                                }
                            }
                        };
                        if let Some(sess) = sess {
                            if (client_caps & V2_CAP_L4_FLOW_CTRL) != 0 {
                                sess.client_l4_flow_ctrl.store(true, Ordering::Release);
                            }
                            let udp_port = srv_rd.udp_port.load(Ordering::Relaxed);
                            let mut scaps = V2_ALL_CAPS;
                            if udp_port == 0 {
                                scaps &= !V2_CAP_UDP_AEGIS_RLC;
                            }
                            let mut ack = BytesMut::with_capacity(28);
                            ack.put_u8(NATIVE_PROTO_V2);
                            ack.put_u8(0);
                            ack.put_u16(sess.slot);
                            ack.put_u16(udp_port);
                            ack.put_u16(scaps);
                            ack.put_u32(sess.udp_conn_id);
                            ack.extend_from_slice(&sess.aegis_key);
                            let _ = tx_ctrl_rd
                                .try_send(OutboundFrame::new(L3_FLAG_HELLO_ACK, ack.freeze()));
                        }
                        continue;
                    }

                    // Ensure a session exists (backwards-compatible lazy slot for v1 clients).
                    let sess = {
                        let existing = sess_cell_rd.read().clone();
                        match existing {
                            Some(s) => s,
                            None => {
                                let Some(s) = srv_rd.get_or_create_session(
                                    None,
                                    lane_token,
                                    tx_ret_rd.clone(),
                                ) else {
                                    return Ok(());
                                };
                                *sess_cell_rd.write() = Some(Arc::clone(&s));
                                s
                            }
                        }
                    };

                    // Inline L4 multiplexed stream frames (pinned to the originating TCP lane for
                    // strict FIFO ordering of L4_DATA before L4_FIN across parallel lanes).
                    match flags {
                        L4_FLAG_OPEN if body.len() >= 7 => {
                            srv_rd.spawn_server_l4_stream(
                                Arc::clone(&sess),
                                tx_ret_rd.clone(),
                                tx_ctrl_rd.clone(),
                                body.freeze(),
                            );
                            continue;
                        }
                        L4_FLAG_WINDOW if body.len() >= 8 => {
                            let sid = u32::from_be_bytes(body[0..4].try_into().unwrap());
                            let delta = u32::from_be_bytes(body[4..8].try_into().unwrap()) as usize;
                            if delta > 0 {
                                if let Some(entry) = sess.l4_streams.lock().get(&sid) {
                                    let _ = entry.send_credit.fetch_update(
                                        Ordering::AcqRel,
                                        Ordering::Acquire,
                                        |cur| {
                                            Some(
                                                cur.saturating_add(delta)
                                                    .min(L4_HARD_RX_QUEUE_BYTES),
                                            )
                                        },
                                    );
                                    entry.credit_notify.notify_one();
                                }
                            }
                            continue;
                        }
                        L4_FLAG_DATA if body.len() >= 4 => {
                            let sid = u32::from_be_bytes(body[0..4].try_into().unwrap());
                            let data = body.freeze().slice(4..);
                            let dlen = data.len();
                            let delivery = {
                                let mut map = sess.l4_streams.lock();
                                if let Some(entry) = map.get(&sid) {
                                    let prev =
                                        entry.tx_queued_bytes.fetch_add(dlen, Ordering::AcqRel);
                                    if prev.saturating_add(dlen) > L4_HARD_RX_QUEUE_BYTES {
                                        let _ = entry.tx_queued_bytes.fetch_update(
                                            Ordering::AcqRel,
                                            Ordering::Relaxed,
                                            |v| Some(v.saturating_sub(dlen)),
                                        );
                                        if let Some(removed) = map.remove(&sid) {
                                            removed.cancel();
                                        }
                                        Err(true)
                                    } else {
                                        Ok(entry.tx_from_client.clone())
                                    }
                                } else {
                                    Err(false)
                                }
                            };
                            match delivery {
                                Ok(Some(tx)) => {
                                    let _ = tx.send(data);
                                }
                                Err(true) => {
                                    let mut p = BytesMut::with_capacity(4);
                                    p.put_u32(sid);
                                    let _ = tx_ctrl_rd
                                        .try_send(OutboundFrame::new(L4_FLAG_RST, p.freeze()));
                                }
                                _ => {}
                            }
                            continue;
                        }
                        L4_FLAG_FIN if body.len() >= 4 => {
                            let sid = u32::from_be_bytes(body[0..4].try_into().unwrap());
                            if let Some(entry) = sess.l4_streams.lock().get_mut(&sid) {
                                entry.tx_from_client.take();
                            }
                            continue;
                        }
                        L4_FLAG_RST if body.len() >= 4 => {
                            let sid = u32::from_be_bytes(body[0..4].try_into().unwrap());
                            if let Some(entry) = sess.l4_streams.lock().remove(&sid) {
                                entry.cancel();
                            }
                            continue;
                        }
                        _ => {}
                    }

                    let mut raw_l3 = body.to_vec();
                    if rewrite_client_ingress_to_slot(&sess, L3FrameFlags(flags), &mut raw_l3) {
                        if srv_rd
                            .egress_to_tun
                            .send((L3FrameFlags(flags), Bytes::from(raw_l3)))
                            .await
                            .is_err()
                        {
                            break;
                        }
                    }
                }
            }
            Ok::<(), io::Error>(())
        };

        let writer = async move {
            let mut pad_pool = [0u8; 256];
            rand::rngs::OsRng.fill_bytes(&mut pad_pool);
            let mut front = FrontPaddingEngine::new(true, Instant::now());
            let mut out_batch: Vec<(u8, u8, Bytes)> = Vec::with_capacity(32);

            // Drop queued L4_DATA only when that stream was explicitly cancelled/reset, never on
            // normal stream completion where queued tail L4_DATA must still flush before L4_FIN.
            let should_drop_stale = |frame: &OutboundFrame| -> bool {
                frame
                    .cancelled
                    .as_ref()
                    .is_some_and(|c| c.load(Ordering::Acquire))
            };

            loop {
                out_batch.clear();
                let first = tokio::select! {
                    biased;
                    c = rx_ctrl.recv() => match c {
                        Some(f) => f,
                        None => break,
                    },
                    d = rx_return.recv() => match d {
                        Some(f) => f,
                        None => break,
                    },
                };
                let now = Instant::now();
                let mut total_bytes = 0usize;
                if !should_drop_stale(&first) {
                    total_bytes += first.payload.len();
                    let p0 =
                        front.choose_pad_len(first.payload.len(), (first.flags & 0x80) != 0, now);
                    out_batch.push((first.flags, p0, first.payload));
                }
                // Always drain priority control frames first so L4_OPEN_OK/PONG/RST never suffer
                // HoL blocking behind bulk downloads on asymmetric mobile links.
                while out_batch.len() < 32 {
                    match rx_ctrl.try_recv() {
                        Ok(c) => {
                            total_bytes += c.payload.len();
                            let p =
                                front.choose_pad_len(c.payload.len(), (c.flags & 0x80) != 0, now);
                            out_batch.push((c.flags, p, c.payload));
                        }
                        Err(_) => break,
                    }
                }
                while out_batch.len() < 32 && total_bytes < 256 * 1024 {
                    match rx_return.try_recv() {
                        Ok(more) => {
                            if should_drop_stale(&more) {
                                continue;
                            }
                            total_bytes += more.payload.len();
                            let p = front.choose_pad_len(
                                more.payload.len(),
                                (more.flags & 0x80) != 0,
                                now,
                            );
                            out_batch.push((more.flags, p, more.payload));
                        }
                        Err(_) => break,
                    }
                }
                if !out_batch.is_empty() {
                    write_frames_vectored(&mut wr, &out_batch, &pad_pool).await?;
                }
            }
            Ok::<(), io::Error>(())
        };

        tokio::select! {
            biased;
            _ = wait_for_shutdown(&mut shutdown_rx) => {}
            _ = reader => {}
            _ = writer => {}
        }
        if let Some(sess) = session_cell.read().clone() {
            self.detach_lane(&sess, lane_token);
        }
    }

    fn prepare_return_packet(
        &self,
        flags: L3FrameFlags,
        pkt: &mut [u8],
    ) -> Option<(Arc<ExitClientSession>, u64)> {
        if self.is_shutting_down() {
            return None;
        }
        let vnet_off = if flags.is_vnet_gso() { 10usize } else { 0usize };
        if pkt.len() <= vnet_off {
            return None;
        }
        let partial_l4_csum = flags.is_vnet_gso() && (pkt[0] & 0x01) != 0;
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
        }?;
        let session = self.sessions.read().get(&slot).cloned()?;
        match ip_slice[0] >> 4 {
            4 => {
                let orig = session.orig_v4.load(Ordering::Relaxed);
                if orig == 0 {
                    return None;
                }
                rewrite_l3_ip_with_csum_mode(
                    ip_slice,
                    IpAddr::V4(Ipv4Addr::from(orig)),
                    false,
                    partial_l4_csum,
                );
            }
            6 => {
                let orig = (*session.orig_v6.read())?;
                rewrite_l3_ip_with_csum_mode(ip_slice, IpAddr::V6(orig), false, partial_l4_csum);
            }
            _ => return None,
        }
        let flow_hash = l3_flow_hash(pkt, flags);
        Some((session, flow_hash))
    }

    /// Dispatch a return L3 packet coming back from the exit TUN (after TC-BPF DNAT) to the
    /// owning client session (restoring the client's original local TUN IP in place).
    /// Prefers the UDP AEGIS-128L + Sliding-Window RLC track for non-GSO real-time UDP/ICMP
    /// when a live authenticated UDP peer address exists, otherwise uses a flow-pinned TCP lane.
    pub fn dispatch_return_packet(&self, flags: L3FrameFlags, mut pkt: Vec<u8>) -> bool {
        let Some((session, flow_hash)) = self.prepare_return_packet(flags, &mut pkt) else {
            return false;
        };

        // Fast zero-HoL UDP AEGIS-128L + Sliding-Window RLC return path for non-GSO datagrams.
        let max_udp_inner = safe_udp_inner_mtu(session.udp_peer_is_v6.load(Ordering::Relaxed));
        if !flags.is_vnet_gso()
            && pkt.len() <= max_udp_inner
            && is_realtime_datagram_l3(&pkt, flags)
            && self.try_send_return_udp(&session, flags, &pkt)
        {
            return true;
        }

        session.send_tcp_frame(flow_hash, OutboundFrame::new(flags.0, Bytes::from(pkt)))
    }

    /// Async variant of `dispatch_return_packet` used by the Linux exit TUN read loop.
    /// Always non-blocking (`try_send` + tail-drop when a single client's lane queue is saturated)
    /// so one slow/stalled client can never head-of-line block the shared exit TUN reader.
    pub async fn dispatch_return_packet_async(&self, flags: L3FrameFlags, pkt: Vec<u8>) -> bool {
        self.dispatch_return_packet(flags, pkt)
    }

    fn try_send_return_udp(
        &self,
        session: &Arc<ExitClientSession>,
        flags: L3FrameFlags,
        pkt: &[u8],
    ) -> bool {
        let (peer, src_wire, rep_wire) = {
            let mut st = session.udp_state.lock();
            let Some(peer) = st.peer_addr else {
                return false;
            };
            if st
                .last_rx_at
                .is_none_or(|t| t.elapsed() > UDP_LIVENESS_TIMEOUT)
            {
                return false;
            }
            let Some(c1) = alloc_udp_tx_counter(&mut st.tx_counter) else {
                // Counter exhausted: disable UDP return path so we never reuse an AEGIS nonce;
                // callers seamlessly fall back to kTLS TCP lanes.
                st.peer_addr = None;
                return false;
            };
            let mut inner = Vec::with_capacity(1 + pkt.len());
            inner.push(flags.0);
            inner.extend_from_slice(pkt);
            let rlc_seq = st.rlc_enc.push_source(&inner);
            let mut pt = Vec::with_capacity(5 + inner.len());
            pt.push(UDP_TYPE_L3_SRC);
            pt.extend_from_slice(&rlc_seq.to_be_bytes());
            pt.extend_from_slice(&inner);
            let src_wire = seal_udp_datagram(
                &session.aegis_key,
                session.udp_conn_id,
                UDP_DIR_S2C,
                c1,
                &pt,
            );

            let forced = self.forced_udp_fec_interval.load(Ordering::Relaxed);
            let active_interval = if forced == UDP_FEC_DISABLED {
                None
            } else if forced > 0 {
                Some(forced)
            } else {
                st.peer_fec_interval
            };
            let mut rep_wire = None;
            if let Some(interval) = active_interval {
                st.src_since_repair += 1;
                if st.src_since_repair >= interval {
                    st.src_since_repair = 0;
                    if let Some(rep) = st.rlc_enc.generate_repair() {
                        if let Some(c2) = alloc_udp_tx_counter(&mut st.tx_counter) {
                            let mut rpt = Vec::with_capacity(8 + rep.coded_payload.len());
                            rpt.push(UDP_TYPE_RLC_REPAIR);
                            rpt.extend_from_slice(&rep.base_seq.to_be_bytes());
                            rpt.push(rep.win_len);
                            rpt.extend_from_slice(&rep.seed.to_be_bytes());
                            rpt.extend_from_slice(&rep.coded_payload);
                            rep_wire = Some(seal_udp_datagram(
                                &session.aegis_key,
                                session.udp_conn_id,
                                UDP_DIR_S2C,
                                c2,
                                &rpt,
                            ));
                        } else {
                            st.peer_addr = None;
                        }
                    }
                }
            }
            (peer, src_wire, rep_wire)
        };

        let sock = if peer.is_ipv6() {
            self.udp_socket_v6
                .read()
                .clone()
                .or_else(|| self.udp_socket_v4.read().clone())
        } else {
            self.udp_socket_v4
                .read()
                .clone()
                .or_else(|| self.udp_socket_v6.read().clone())
        };
        let Some(sock) = sock else {
            return false;
        };

        let ok = sock.try_send_to(&src_wire, peer).is_ok();
        if let Some(rw) = rep_wire {
            let _ = sock.try_send_to(&rw, peer);
        }
        ok
    }

    fn allocate_slot_locked(&self, sessions: &HashMap<u16, Arc<ExitClientSession>>) -> Option<u16> {
        for _ in 0..MAX_EXIT_SLOTS {
            let candidate = ((self.next_slot.fetch_add(1, Ordering::Relaxed)
                % (MAX_EXIT_SLOTS as u32))
                + 1) as u16;
            if !sessions.contains_key(&candidate) {
                return Some(candidate);
            }
        }
        None
    }

    fn spawn_server_l4_stream(
        self: &Arc<Self>,
        session: Arc<ExitClientSession>,
        pinned_lane_tx: mpsc::Sender<OutboundFrame>,
        pinned_ctrl_tx: mpsc::Sender<OutboundFrame>,
        open_payload: Bytes,
    ) {
        if self.is_shutting_down() {
            return;
        }
        let stream_id = u32::from_be_bytes(open_payload[0..4].try_into().unwrap());
        let addr_type = open_payload[4];
        let target_str = match addr_type {
            1 if open_payload.len() >= 11 => {
                let ip = Ipv4Addr::new(
                    open_payload[5],
                    open_payload[6],
                    open_payload[7],
                    open_payload[8],
                );
                let port = u16::from_be_bytes([open_payload[9], open_payload[10]]);
                Some(format!("{ip}:{port}"))
            }
            4 if open_payload.len() >= 23 => {
                let mut raw = [0u8; 16];
                raw.copy_from_slice(&open_payload[5..21]);
                let ip = Ipv6Addr::from(raw);
                let port = u16::from_be_bytes([open_payload[21], open_payload[22]]);
                Some(format!("[{ip}]:{port}"))
            }
            3 if open_payload.len() >= 8 => {
                let dlen = open_payload[5] as usize;
                if open_payload.len() >= 6 + dlen + 2 {
                    let host = std::str::from_utf8(&open_payload[6..6 + dlen]).ok();
                    let port = u16::from_be_bytes([open_payload[6 + dlen], open_payload[7 + dlen]]);
                    host.map(|h| format!("{h}:{port}"))
                } else {
                    None
                }
            }
            _ => None,
        };

        let Some(target_addr) = target_str else {
            let mut p = BytesMut::with_capacity(4);
            p.put_u32(stream_id);
            let _ = pinned_ctrl_tx.try_send(OutboundFrame::new(L4_FLAG_RST, p.freeze()));
            return;
        };

        let (tx_from_client, mut rx_from_client) = mpsc::unbounded_channel::<Bytes>();
        let tx_queued_bytes = Arc::new(AtomicUsize::new(0));
        let send_credit = Arc::new(AtomicUsize::new(L4_INIT_WINDOW_BYTES));
        let credit_notify = Arc::new(tokio::sync::Notify::new());
        let cancelled = Arc::new(AtomicBool::new(false));
        let cancelled_dn = Arc::clone(&cancelled);
        let (cancel_tx, mut cancel_rx) = watch::channel(false);
        let cancel_tx_for_dn = cancel_tx.clone();
        let mut shutdown_rx = self.subscribe_shutdown();
        if let Some(prev) = session.l4_streams.lock().insert(
            stream_id,
            ServerL4StreamEntry {
                tx_from_client: Some(tx_from_client),
                tx_queued_bytes: Arc::clone(&tx_queued_bytes),
                send_credit: Arc::clone(&send_credit),
                credit_notify: Arc::clone(&credit_notify),
                cancelled,
                cancel_tx,
            },
        ) {
            prev.cancel();
        }
        if self.is_shutting_down() {
            if let Some(entry) = session.l4_streams.lock().remove(&stream_id) {
                entry.cancel();
            }
            return;
        }

        let guard = TaskCountGuard::new(Arc::clone(&self.active_tasks));
        let handle = tokio::spawn(run_with_task_guard(
            async move {
                if *shutdown_rx.borrow() || *cancel_rx.borrow() {
                    session.l4_streams.lock().remove(&stream_id);
                    return;
                }
                let tcp = tokio::select! {
                    biased;
                    _ = wait_for_shutdown(&mut shutdown_rx) => {
                        session.l4_streams.lock().remove(&stream_id);
                        return;
                    }
                    _ = wait_for_shutdown(&mut cancel_rx) => {
                        session.l4_streams.lock().remove(&stream_id);
                        return;
                    }
                    res = tokio::time::timeout(Duration::from_secs(6), TcpStream::connect(&target_addr)) => {
                        match res {
                            Ok(Ok(s)) => s,
                            _ => {
                                session.l4_streams.lock().remove(&stream_id);
                                let mut p = BytesMut::with_capacity(4);
                                p.put_u32(stream_id);
                                let _ = tokio::select! {
                                    biased;
                                    _ = wait_for_shutdown(&mut shutdown_rx) => (),
                                    _ = wait_for_shutdown(&mut cancel_rx) => (),
                                    _ = pinned_ctrl_tx.send(OutboundFrame::new(L4_FLAG_RST, p.freeze())) => (),
                                };
                                return;
                            }
                        }
                    }
                };
                tune_native_tcp_socket(&tcp);
                {
                    let mut ok_p = BytesMut::with_capacity(4);
                    ok_p.put_u32(stream_id);
                    let sent = tokio::select! {
                        biased;
                        _ = wait_for_shutdown(&mut shutdown_rx) => false,
                        _ = wait_for_shutdown(&mut cancel_rx) => false,
                        res = pinned_ctrl_tx.send(OutboundFrame::new(L4_FLAG_OPEN_OK, ok_p.freeze())) => res.is_ok(),
                    };
                    if !sent {
                        session.l4_streams.lock().remove(&stream_id);
                        return;
                    }
                }

                let (mut trd, mut twr) = tcp.into_split();
                let (downstream_eof_tx, mut downstream_eof_rx) = watch::channel(false);
                let mut shutdown_up = shutdown_rx.clone();
                let mut cancel_up = cancel_rx.clone();
                let tx_queued_up = Arc::clone(&tx_queued_bytes);
                let upstream_writer = async move {
                    let mut clean_eof = false;
                    loop {
                        if *shutdown_up.borrow() || *cancel_up.borrow() {
                            break;
                        }
                        let maybe = if *downstream_eof_rx.borrow() {
                            // Remote peer already closed its write half (`CLOSE-WAIT`): allow a
                            // bounded grace period for any final half-closed client writes, then
                            // reclaim the upstream socket cleanly so idle pooled connections never
                            // leak `CLOSE-WAIT` descriptors.
                            tokio::select! {
                                biased;
                                _ = wait_for_shutdown(&mut shutdown_up) => break,
                                _ = wait_for_shutdown(&mut cancel_up) => break,
                                res = tokio::time::timeout(L4_HALF_CLOSE_GRACE, rx_from_client.recv()) => {
                                    match res {
                                        Ok(m) => m,
                                        Err(_) => break,
                                    }
                                }
                            }
                        } else {
                            tokio::select! {
                                biased;
                                _ = wait_for_shutdown(&mut shutdown_up) => break,
                                _ = wait_for_shutdown(&mut cancel_up) => break,
                                _ = downstream_eof_rx.changed() => continue,
                                m = rx_from_client.recv() => m,
                            }
                        };
                        let Some(chunk) = maybe else {
                            clean_eof = true;
                            break;
                        };
                        let clen = chunk.len();
                        let _ =
                            tx_queued_up.fetch_update(Ordering::AcqRel, Ordering::Relaxed, |v| {
                                Some(v.saturating_sub(clen))
                            });
                        let write_ok = tokio::select! {
                            biased;
                            _ = wait_for_shutdown(&mut shutdown_up) => false,
                            _ = wait_for_shutdown(&mut cancel_up) => false,
                            res = twr.write_all(&chunk) => res.is_ok(),
                        };
                        if !write_ok {
                            break;
                        }
                    }
                    if clean_eof && !*shutdown_up.borrow() && !*cancel_up.borrow() {
                        let _ = twr.shutdown().await;
                    }
                };

                let lane_dn = pinned_lane_tx;
                let ctrl_dn = pinned_ctrl_tx;
                let mut shutdown_dn = shutdown_rx;
                let mut cancel_dn = cancel_rx;
                let flow_ctrl_enabled = session.client_l4_flow_ctrl.load(Ordering::Acquire);
                let downstream_reader = async move {
                    let mut buf = vec![0u8; L4_MAX_CHUNK];
                    loop {
                        if *shutdown_dn.borrow() || *cancel_dn.borrow() {
                            break;
                        }
                        let mut reserved_grant = 0usize;
                        let read_cap = if flow_ctrl_enabled {
                            loop {
                                if *shutdown_dn.borrow() || *cancel_dn.borrow() {
                                    break 0;
                                }
                                let mut taken = 0usize;
                                let _ = send_credit.fetch_update(
                                    Ordering::AcqRel,
                                    Ordering::Acquire,
                                    |cur| {
                                        if cur == 0 {
                                            None
                                        } else {
                                            let take = cur.min(L4_MAX_CHUNK);
                                            taken = take;
                                            Some(cur - take)
                                        }
                                    },
                                );
                                if taken > 0 {
                                    reserved_grant = taken;
                                    break taken;
                                }
                                let notified = credit_notify.notified();
                                tokio::pin!(notified);
                                notified.as_mut().enable();
                                if send_credit.load(Ordering::Acquire) > 0 {
                                    continue;
                                }
                                tokio::select! {
                                    biased;
                                    _ = wait_for_shutdown(&mut shutdown_dn) => break 0,
                                    _ = wait_for_shutdown(&mut cancel_dn) => break 0,
                                    _ = notified => {}
                                }
                            }
                        } else {
                            L4_MAX_CHUNK
                        };
                        if read_cap == 0 {
                            break;
                        }
                        let read_res = tokio::select! {
                            biased;
                            _ = wait_for_shutdown(&mut shutdown_dn) => break,
                            _ = wait_for_shutdown(&mut cancel_dn) => break,
                            r = trd.read(&mut buf[..read_cap]) => r,
                        };
                        match read_res {
                            Ok(0) => {
                                if reserved_grant > 0 {
                                    send_credit.fetch_add(reserved_grant, Ordering::AcqRel);
                                }
                                let mut fin = BytesMut::with_capacity(4);
                                fin.put_u32(stream_id);
                                let _ = tokio::select! {
                                    biased;
                                    _ = wait_for_shutdown(&mut shutdown_dn) => (),
                                    _ = wait_for_shutdown(&mut cancel_dn) => (),
                                    _ = lane_dn.send(OutboundFrame::new(L4_FLAG_FIN, fin.freeze())) => (),
                                };
                                downstream_eof_tx.send_replace(true);
                                break;
                            }
                            Ok(n) => {
                                if reserved_grant > n {
                                    send_credit.fetch_add(reserved_grant - n, Ordering::AcqRel);
                                }
                                let mut frame = BytesMut::with_capacity(4 + n);
                                frame.put_u32(stream_id);
                                frame.extend_from_slice(&buf[..n]);
                                let send_ok = tokio::select! {
                                    biased;
                                    _ = wait_for_shutdown(&mut shutdown_dn) => false,
                                    _ = wait_for_shutdown(&mut cancel_dn) => false,
                                    res = lane_dn.send(OutboundFrame::with_cancel(
                                        L4_FLAG_DATA,
                                        frame.freeze(),
                                        Arc::clone(&cancelled_dn),
                                    )) => res.is_ok(),
                                };
                                if !send_ok {
                                    break;
                                }
                            }
                            Err(_) => {
                                cancelled_dn.store(true, Ordering::Release);
                                let mut rst = BytesMut::with_capacity(4);
                                rst.put_u32(stream_id);
                                let _ =
                                    ctrl_dn.try_send(OutboundFrame::new(L4_FLAG_RST, rst.freeze()));
                                cancel_tx_for_dn.send_replace(true);
                                break;
                            }
                        }
                    }
                };

                tokio::join!(upstream_writer, downstream_reader);
                session.l4_streams.lock().remove(&stream_id);
            },
            guard,
            None,
        ));
        self.register_task(handle);
    }
}

impl Drop for NativeL3ExitServer {
    fn drop(&mut self) {
        self.shutdown_tx.send_replace(true);
        self.clear_runtime_state();
        for ext in self.external_tasks.lock().drain(..) {
            if !ext.abort.is_finished() {
                ext.abort.abort();
            }
        }
        for handle in self.tasks.lock().drain(..) {
            if !handle.is_finished() {
                handle.abort();
            }
        }
    }
}

fn rewrite_client_ingress_to_slot(
    sess: &ExitClientSession,
    flags: L3FrameFlags,
    body: &mut [u8],
) -> bool {
    let vnet_off = if flags.is_vnet_gso() { 10usize } else { 0usize };
    if body.len() <= vnet_off {
        return false;
    }
    let partial_l4_csum = flags.is_vnet_gso() && (body[0] & 0x01) != 0;
    let ip_slice = &mut body[vnet_off..];
    match ip_slice[0] >> 4 {
        4 if ip_slice.len() >= 20 => {
            let orig = Ipv4Addr::new(ip_slice[12], ip_slice[13], ip_slice[14], ip_slice[15]);
            sess.orig_v4.store(u32::from(orig), Ordering::Relaxed);
            rewrite_l3_ip_with_csum_mode(ip_slice, IpAddr::V4(sess.slot_v4), true, partial_l4_csum)
        }
        6 if ip_slice.len() >= 40 => {
            let mut raw = [0u8; 16];
            raw.copy_from_slice(&ip_slice[8..24]);
            let orig = Ipv6Addr::from(raw);
            if *sess.orig_v6.read() != Some(orig) {
                *sess.orig_v6.write() = Some(orig);
            }
            rewrite_l3_ip_with_csum_mode(ip_slice, IpAddr::V6(sess.slot_v6), true, partial_l4_csum)
        }
        _ => false,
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
    rewrite_l3_ip_with_csum_mode(pkt, new_ip, true, false)
}

/// Rewrite L3 destination IP in-place and update IPv4/TCP/UDP/ICMPv6 checksums via RFC 1624.
pub fn rewrite_l3_dst_ip(pkt: &mut [u8], new_ip: IpAddr) -> bool {
    rewrite_l3_ip_with_csum_mode(pkt, new_ip, false, false)
}

/// Walk IPv6 extension headers (RFC 8200 / RFC 4302) to locate the upper-layer protocol header.
/// Returns `None` for non-first fragments (`Fragment` header with `frag_offset != 0`), `No Next
/// Header` (`59`), truncated extension headers, or chains deeper than 16 headers.
fn find_ipv6_l4_header(pkt: &[u8]) -> Option<(usize, u8)> {
    if pkt.len() < 40 {
        return None;
    }
    let mut off = 40usize;
    let mut next_hdr = pkt[6];
    for _ in 0..16 {
        match next_hdr {
            // Hop-by-Hop Options (0), Routing (43), Destination Options (60)
            0 | 43 | 60 => {
                if pkt.len() < off + 2 {
                    return None;
                }
                let nh = pkt[off];
                let hdr_len = ((pkt[off + 1] as usize) + 1) * 8;
                let next_off = off.checked_add(hdr_len)?;
                if next_off > pkt.len() {
                    return None;
                }
                off = next_off;
                next_hdr = nh;
            }
            // Fragment Header (44): fixed 8 bytes; offset is top 13 bits of bytes 2..4.
            44 => {
                if pkt.len() < off + 8 {
                    return None;
                }
                let nh = pkt[off];
                let frag_off = u16::from_be_bytes([pkt[off + 2], pkt[off + 3]]) >> 3;
                if frag_off != 0 {
                    return None;
                }
                off += 8;
                next_hdr = nh;
            }
            // Authentication Header (51, RFC 4302): length is (hdr_ext_len + 2) * 4 bytes.
            51 => {
                if pkt.len() < off + 2 {
                    return None;
                }
                let nh = pkt[off];
                let hdr_len = ((pkt[off + 1] as usize) + 2) * 4;
                let next_off = off.checked_add(hdr_len)?;
                if next_off > pkt.len() {
                    return None;
                }
                off = next_off;
                next_hdr = nh;
            }
            // No Next Header
            59 => return None,
            proto => return Some((off, proto)),
        }
    }
    None
}

fn rewrite_l3_ip_with_csum_mode(
    pkt: &mut [u8],
    new_ip: IpAddr,
    is_src: bool,
    partial_l4_csum: bool,
) -> bool {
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
            // Only rewrite L4 checksum on unfragmented packets or the first fragment (offset == 0);
            // non-first fragments contain raw payload bytes rather than an L4 header.
            let frag_off = u16::from_be_bytes([pkt[6], pkt[7]]) & 0x1fff;
            if frag_off == 0 {
                update_l4_csum(pkt, ihl, pkt[9], &old, &new, false, partial_l4_csum);
            }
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
            if let Some((l4_off, proto)) = find_ipv6_l4_header(pkt) {
                update_l4_csum(pkt, l4_off, proto, &old, &new, true, partial_l4_csum);
            }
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
    partial_l4_csum: bool,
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
    if partial_l4_csum {
        // Linux VIRTIO_NET_HDR_F_NEEDS_CSUM stores the UNCOMPLEMENTED partial pseudo-header sum
        // (`+sum(pseudo)` instead of `~sum(pseudo+payload)`), so the incremental update sign is
        // inverted relative to a finalized RFC 1624 checksum.
        let new_partial = !rfc1624_update_words(!old_csum, old_ip, new_ip);
        pkt[l4_off + csum_rel..l4_off + csum_rel + 2].copy_from_slice(&new_partial.to_be_bytes());
        return;
    }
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

    fn underlay_test_lock() -> &'static tokio::sync::RwLock<()> {
        static LOCK: OnceLock<tokio::sync::RwLock<()>> = OnceLock::new();
        LOCK.get_or_init(|| tokio::sync::RwLock::new(()))
    }

    #[tokio::test]
    async fn native_l3_tunnel_isolates_identical_client_ips_dual_stack_and_measures_rtt() {
        let _guard = underlay_test_lock().read().await;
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

        let (in_tx1, mut in_rx1) = mpsc::channel(32);
        let (in_tx2, mut in_rx2) = mpsc::channel(32);
        let client1 = NativeL3ClientPool::new(in_tx1);
        let client2 = NativeL3ClientPool::new(in_tx2);
        client1.sync_endpoints(vec![target.clone()]);
        client2.sync_endpoints(vec![target]);

        for client in [&client1, &client2] {
            let rtt = tokio::time::timeout(Duration::from_secs(5), async {
                loop {
                    if let Some(rtt) = client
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
            assert!(rtt < Duration::from_secs(2));
        }

        let same_client_v4 = Ipv4Addr::new(172, 19, 0, 1);
        let same_client_v6: Ipv6Addr = "fdfe:dcba:9876::1".parse().unwrap();
        let remote_v4 = Ipv4Addr::new(142, 250, 190, 78);
        let remote_v6: Ipv6Addr = "2606:4700:4700::1111".parse().unwrap();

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
        assert_ne!(s1, s2);

        let ret1 = build_ipv4_tcp(remote_v4, s1, 443, 40001, b"reply-to-1");
        let ret2 = build_ipv4_tcp(remote_v4, s2, 443, 40002, b"reply-to-2");
        let ret2_v6 = build_ipv6_udp(remote_v6, s2_v6, 443, 50002, b"reply-to-2-v6");
        assert!(exit_server.dispatch_return_packet(L3FrameFlags::RAW_IP, ret1));
        assert!(exit_server.dispatch_return_packet(L3FrameFlags::RAW_IP, ret2));
        assert!(exit_server.dispatch_return_packet(L3FrameFlags::RAW_IP, ret2_v6));

        let got1 = tokio::time::timeout(Duration::from_secs(3), in_rx1.recv())
            .await
            .unwrap()
            .unwrap();
        verify_ipv4_tcp_checksum(&got1.payload);
        assert_eq!(&got1.payload[40..], b"reply-to-1");

        let mut c2_v4_ok = false;
        let mut c2_v6_ok = false;
        for _ in 0..2 {
            let got2 = tokio::time::timeout(Duration::from_secs(3), in_rx2.recv())
                .await
                .unwrap()
                .unwrap();
            if got2.payload[0] >> 4 == 4 {
                verify_ipv4_tcp_checksum(&got2.payload);
                assert_eq!(&got2.payload[40..], b"reply-to-2");
                c2_v4_ok = true;
            } else {
                verify_ipv6_udp_checksum(&got2.payload);
                assert_eq!(&got2.payload[48..], b"reply-to-2-v6");
                c2_v6_ok = true;
            }
        }
        assert!(c2_v4_ok && c2_v6_ok);
    }

    #[tokio::test]
    async fn native_v2_shared_slot_multi_lane_udp_aegis_rlc_and_inline_l4_end_to_end() {
        let _guard = underlay_test_lock().read().await;
        let kp = RealityKeypair::generate();
        let short_id = vec![0x11, 0x22, 0x33, 0x44];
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

        let tcp_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = tcp_listener.local_addr().unwrap().port();
        let udp_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let (egress_tx, mut egress_rx) = mpsc::channel(128);
        let exit_server = Arc::new(NativeL3ExitServer::new(server_cfg, egress_tx));
        let _accept_task = exit_server.spawn_accept_loop(tcp_listener);
        let _udp_task = exit_server.spawn_udp_loop(udp_sock);

        // Echo target server for Inline L4 multiplexed TCP stream verification (IPv4 + IPv6!).
        let echo_v4 = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let echo_v4_addr = echo_v4.local_addr().unwrap();
        tokio::spawn(async move {
            if let Ok((mut s, _)) = echo_v4.accept().await {
                let mut buf = [0u8; 4096];
                while let Ok(n) = s.read(&mut buf).await {
                    if n == 0 {
                        break;
                    }
                    let _ = s.write_all(&buf[..n]).await;
                }
            }
        });

        let target = NativeL3EndpointTarget {
            id: "native:v2-exit".to_owned(),
            public_endpoints: vec![format!("127.0.0.1:{port}")],
            reality_public_key: kp.public_key,
            reality_short_id: short_id,
            reality_sni: "www.microsoft.com".to_owned(),
            reality_listen_port: port,
            parallel_lanes: 4, // 4 parallel TCP lanes MUST share ONE Exit Slot IP!
            fingerprint: FingerprintProfile::Chrome,
        };

        let (in_tx, mut in_rx) = mpsc::channel(64);
        let client = NativeL3ClientPool::new(in_tx);
        client.sync_endpoints(vec![target]);

        // Wait until all 4 TCP lanes + UDP AEGIS-128L track are live.
        tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                let _ = client
                    .measure_rtt("native:v2-exit", Duration::from_secs(1))
                    .await;
                if let Some(st) = client.endpoint_stats("native:v2-exit") {
                    if st.negotiated_slot > 0
                        && st.udp_active
                        && st.lane_srtt_us.iter().all(|&r| r > 0)
                    {
                        break;
                    }
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        })
        .await
        .expect("v2 handshake, 4-lane RTT, and UDP AEGIS track should become ready");

        // All 4 lanes of this client MUST collapse into exactly ONE shared exit session!
        assert_eq!(exit_server.active_session_count(), 1);

        // Send 8 TCP flows across different flow hashes (hitting all 4 lanes) -> ALL must carry
        // the EXACT same exit Slot IP!
        let local_v4 = Ipv4Addr::new(172, 19, 0, 1);
        let remote_v4 = Ipv4Addr::new(1, 1, 1, 1);
        for f in 0u64..8 {
            let pkt = build_ipv4_tcp(local_v4, remote_v4, 41000 + f as u16, 443, b"multi-lane");
            assert!(client.try_send_packet(
                "native:v2-exit",
                f * 7919,
                L3FrameFlags::RAW_IP,
                Bytes::from(pkt),
            ));
        }
        let mut observed_slot_v4 = None;
        for _ in 0..8 {
            let (_flags, pkt) = tokio::time::timeout(Duration::from_secs(3), egress_rx.recv())
                .await
                .unwrap()
                .unwrap();
            verify_ipv4_tcp_checksum(&pkt);
            let src = Ipv4Addr::new(pkt[12], pkt[13], pkt[14], pkt[15]);
            if let Some(prev) = observed_slot_v4 {
                assert_eq!(
                    src, prev,
                    "all 4 lanes of one client must share one exit slot IP"
                );
            } else {
                observed_slot_v4 = Some(src);
            }
        }

        // Send IPv6 UDP datagram over the UDP AEGIS-128L + Sliding-Window RLC track AND verify
        // 0-RTT port migration after rebind!
        client.set_udp_fec_interval("native:v2-exit", 2);
        let local_v6: Ipv6Addr = "fdfe:dcba:9876::1".parse().unwrap();
        let remote_v6: Ipv6Addr = "2606:4700:4700::1111".parse().unwrap();
        let udp_pkt = build_ipv6_udp(local_v6, remote_v6, 51000, 443, b"udp-aegis-v6");
        assert!(client.try_send_packet_udp_only(
            "native:v2-exit",
            L3FrameFlags::RAW_IP,
            Bytes::from(udp_pkt),
        ));
        let (_flags, got_egress_v6) =
            tokio::time::timeout(Duration::from_secs(3), egress_rx.recv())
                .await
                .unwrap()
                .unwrap();
        verify_ipv6_udp_checksum(&got_egress_v6);
        let mut s6_raw = [0u8; 16];
        s6_raw.copy_from_slice(&got_egress_v6[8..24]);
        let slot_v6 = Ipv6Addr::from(s6_raw);

        // Trigger 0-RTT UDP client port migration and send another datagram + return reply.
        client.trigger_udp_rebind("native:v2-exit");
        tokio::time::sleep(Duration::from_millis(80)).await;
        let udp_pkt2 = build_ipv6_udp(local_v6, remote_v6, 51001, 443, b"after-0rtt-roam");
        assert!(client.try_send_packet_udp_only(
            "native:v2-exit",
            L3FrameFlags::RAW_IP,
            Bytes::from(udp_pkt2),
        ));
        let (_flags, got_egress_v6_2) =
            tokio::time::timeout(Duration::from_secs(3), egress_rx.recv())
                .await
                .unwrap()
                .unwrap();
        assert_eq!(&got_egress_v6_2[48..], b"after-0rtt-roam");

        let ret_v6 = build_ipv6_udp(remote_v6, slot_v6, 443, 51001, b"udp-return-ok");
        assert!(exit_server.dispatch_return_packet(L3FrameFlags::RAW_IP, ret_v6));
        let got_ret = tokio::time::timeout(Duration::from_secs(3), in_rx.recv())
            .await
            .unwrap()
            .unwrap();
        verify_ipv6_udp_checksum(&got_ret.payload);
        assert_eq!(&got_ret.payload[48..], b"udp-return-ok");

        // Inline L4 multiplexed TCP stream over the SAME tunnel (zero TCP-over-TCP!).
        let mut l4 = client
            .open_l4_stream(
                "native:v2-exit",
                NativeL4Target::Ip(echo_v4_addr),
                Duration::from_secs(3),
            )
            .await
            .expect("inline L4 stream should open");
        let payload = vec![0x7au8; 32 * 1024];
        l4.write_all(&payload).await.unwrap();
        let mut echoed = vec![0u8; payload.len()];
        l4.read_exact(&mut echoed).await.unwrap();
        assert_eq!(echoed, payload);
        l4.shutdown().await.unwrap();
    }

    #[test]
    fn vnet_needs_csum_partial_pseudo_header_rewrite_is_exact_for_v4_and_v6() {
        fn partial_pseudo_v4(src: Ipv4Addr, dst: Ipv4Addr, proto: u8, l4_len: u16) -> u16 {
            let mut pseudo = Vec::with_capacity(12);
            pseudo.extend_from_slice(&src.octets());
            pseudo.extend_from_slice(&dst.octets());
            pseudo.push(0);
            pseudo.push(proto);
            pseudo.extend_from_slice(&l4_len.to_be_bytes());
            !internet_checksum(&pseudo)
        }

        fn partial_pseudo_v6(src: Ipv6Addr, dst: Ipv6Addr, proto: u8, l4_len: u32) -> u16 {
            let mut pseudo = Vec::with_capacity(40);
            pseudo.extend_from_slice(&src.octets());
            pseudo.extend_from_slice(&dst.octets());
            pseudo.extend_from_slice(&l4_len.to_be_bytes());
            pseudo.extend_from_slice(&[0, 0, 0, proto]);
            !internet_checksum(&pseudo)
        }

        // IPv4 UDP packet carrying VIRTIO_NET_HDR_F_NEEDS_CSUM partial pseudo-header sum
        let src4 = Ipv4Addr::new(100, 89, 0, 1);
        let dst4 = Ipv4Addr::new(1, 1, 1, 1);
        let slot4 = Ipv4Addr::new(100, 127, 1, 2);
        let mut ip4 = build_ipv4_tcp(src4, dst4, 41234, 443, b"hello-vnet-v4");
        let l4_len4 = (ip4.len() - 20) as u16;
        let orig_partial4 = partial_pseudo_v4(src4, dst4, 6, l4_len4);
        ip4[36..38].copy_from_slice(&orig_partial4.to_be_bytes());
        assert!(rewrite_l3_ip_with_csum_mode(
            &mut ip4,
            IpAddr::V4(slot4),
            true,
            true
        ));
        let got_partial4 = u16::from_be_bytes([ip4[36], ip4[37]]);
        let expect_partial4 = partial_pseudo_v4(slot4, dst4, 6, l4_len4);
        assert_eq!(got_partial4, expect_partial4);

        // IPv6 UDP packet carrying VIRTIO_NET_HDR_F_NEEDS_CSUM partial pseudo-header sum
        let src6: Ipv6Addr = "fd89::1".parse().unwrap();
        let dst6: Ipv6Addr = "2606:4700:4700::1111".parse().unwrap();
        let slot6: Ipv6Addr = "fd7e:5645:4c41:e000::2".parse().unwrap();
        let mut ip6 = build_ipv6_udp(src6, dst6, 53001, 53, b"dns-query-payload");
        let l4_len6 = (ip6.len() - 40) as u32;
        let orig_partial6 = partial_pseudo_v6(src6, dst6, 17, l4_len6);
        ip6[46..48].copy_from_slice(&orig_partial6.to_be_bytes());
        assert!(rewrite_l3_ip_with_csum_mode(
            &mut ip6,
            IpAddr::V6(slot6),
            true,
            true
        ));
        let got_partial6 = u16::from_be_bytes([ip6[46], ip6[47]]);
        let expect_partial6 = partial_pseudo_v6(slot6, dst6, 17, l4_len6);
        assert_eq!(got_partial6, expect_partial6);
    }

    #[tokio::test]
    async fn underlay_network_change_rebinds_udp_and_recovers_inline_l4_streams() {
        let _guard = underlay_test_lock().write().await;
        set_android_primary_network_handle(Some(0x1234_5678));
        assert_eq!(android_primary_network_handle(), Some(0x1234_5678));
        set_android_primary_network_handle(None);
        assert_eq!(android_primary_network_handle(), None);

        let kp = crate::RealityKeypair::generate();
        let short_id = vec![0xab, 0xcd, 0xef, 0x12];
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let exit_addr = listener.local_addr().unwrap();
        let udp_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let udp_port = udp_sock.local_addr().unwrap().port();

        let (egress_tx, mut egress_rx) = mpsc::channel(64);
        let server_cfg = RealityServerConfig {
            private_key: kp.private_key,
            short_ids: vec![short_id.clone()],
            server_names: vec!["www.microsoft.com".to_owned()],
            dest: "127.0.0.1:1".to_owned(),
            padding: false,
            ktls: true,
            max_time_diff_secs: 60,
            max_fallback_conns: 16,
        };
        let exit = Arc::new(NativeL3ExitServer::new(server_cfg, egress_tx));
        let accept_task = exit.spawn_accept_loop(listener);
        let udp_task = exit.spawn_udp_loop(udp_sock);

        // Reflect any L3 IPv6 UDP packet sent through the exit back to the client slot so we test
        // full round-trip UDP AEGIS-RLC delivery before AND after underlay network handoff.
        let exit_echo = Arc::clone(&exit);
        let l3_reflect_task = tokio::spawn(async move {
            while let Some((flags, pkt)) = egress_rx.recv().await {
                if pkt.len() >= 40 && (pkt[0] >> 4) == 6 {
                    let mut reply = pkt.to_vec();
                    let mut src = [0u8; 16];
                    let mut dst = [0u8; 16];
                    src.copy_from_slice(&reply[8..24]);
                    dst.copy_from_slice(&reply[24..40]);
                    reply[8..24].copy_from_slice(&dst);
                    reply[24..40].copy_from_slice(&src);
                    let _ = exit_echo.dispatch_return_packet(flags, reply);
                }
            }
        });

        let echo_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let echo_addr = echo_listener.local_addr().unwrap();
        let echo_task = tokio::spawn(async move {
            loop {
                let Ok((mut s, _)) = echo_listener.accept().await else {
                    break;
                };
                tokio::spawn(async move {
                    let mut buf = [0u8; 1024];
                    while let Ok(n) = s.read(&mut buf).await {
                        if n == 0 || s.write_all(&buf[..n]).await.is_err() {
                            break;
                        }
                    }
                });
            }
        });

        let (in_tx, mut in_rx) = mpsc::channel(64);
        let pool = NativeL3ClientPool::new(in_tx);
        pool.sync_endpoints(vec![NativeL3EndpointTarget {
            id: "ep-roam".to_owned(),
            public_endpoints: vec![exit_addr.to_string()],
            reality_public_key: kp.public_key,
            reality_short_id: short_id,
            reality_sni: "www.microsoft.com".to_owned(),
            reality_listen_port: exit_addr.port(),
            parallel_lanes: 2,
            fingerprint: FingerprintProfile::Chrome,
        }]);

        let mut ready = false;
        for _ in 0..50 {
            if let Some(st) = pool.endpoint_stats("ep-roam") {
                if st.negotiated_slot > 0 && st.udp_active && udp_port > 0 {
                    ready = true;
                    break;
                }
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(ready, "v2 lanes and UDP track should become ready");

        // Send L3 UDP packets before network switch to advance both client & server counters.
        let udp_pkt = build_ipv6_udp(
            "fdfe:dcba:9876::1".parse().unwrap(),
            "2606:4700:4700::1111".parse().unwrap(),
            40001,
            53,
            b"udp-before-roam",
        );
        for seq in 0..5u64 {
            assert!(pool.try_send_packet(
                "ep-roam",
                seq + 1,
                L3FrameFlags::RAW_IP,
                Bytes::from(udp_pkt.clone()),
            ));
            let got = tokio::time::timeout(Duration::from_secs(2), in_rx.recv())
                .await
                .expect("pre-roam UDP AEGIS packet must return")
                .unwrap();
            assert!(got.payload.ends_with(b"udp-before-roam"));
        }

        // Open an inline-L4 stream before network switch, then trigger handoff.
        let mut s1 = pool
            .open_l4_stream(
                "ep-roam",
                NativeL4Target::Ip(echo_addr),
                Duration::from_secs(3),
            )
            .await
            .unwrap();
        s1.write_all(b"before-roam").await.unwrap();
        let mut b1 = [0u8; 11];
        s1.read_exact(&mut b1).await.unwrap();
        assert_eq!(&b1, b"before-roam");

        // Trigger underlay network handoff (Wi-Fi <-> 5G).
        notify_underlay_network_changed();

        // In-flight stream on the old lane should observe ConnectionReset promptly rather than
        // hanging or misreporting a clean EOF (P1 #3).
        let mut eof_buf = [0u8; 16];
        let reset_err = tokio::time::timeout(Duration::from_secs(2), s1.read(&mut eof_buf))
            .await
            .expect("stale lane stream must not hang after underlay switch")
            .expect_err("underlay teardown must report ConnectionReset, not clean EOF");
        assert_eq!(reset_err.kind(), io::ErrorKind::ConnectionReset);

        // Wait briefly for lanes & UDP track to reconnect on the new underlay and verify BOTH
        // a fresh inline-L4 stream AND fresh UDP AEGIS-RLC round-trip succeed with new conn_id!
        let mut recovered = false;
        for _ in 0..50 {
            if let Ok(mut s2) = pool
                .open_l4_stream(
                    "ep-roam",
                    NativeL4Target::Ip(echo_addr),
                    Duration::from_secs(2),
                )
                .await
            {
                s2.write_all(b"after-roam").await.unwrap();
                let mut b2 = [0u8; 10];
                if s2.read_exact(&mut b2).await.is_ok() && &b2 == b"after-roam" {
                    recovered = true;
                    break;
                }
            }
            tokio::time::sleep(Duration::from_millis(40)).await;
        }
        assert!(
            recovered,
            "fresh inline-L4 stream must succeed after underlay switch"
        );

        let udp_after = build_ipv6_udp(
            "fdfe:dcba:9876::1".parse().unwrap(),
            "2606:4700:4700::1111".parse().unwrap(),
            40002,
            53,
            b"udp-after-roam",
        );
        let mut udp_recovered = false;
        for attempt in 0..25u64 {
            let _ = pool.try_send_packet(
                "ep-roam",
                100 + attempt,
                L3FrameFlags::RAW_IP,
                Bytes::from(udp_after.clone()),
            );
            if let Ok(Some(got)) =
                tokio::time::timeout(Duration::from_millis(120), in_rx.recv()).await
            {
                if got.payload.ends_with(b"udp-after-roam") {
                    udp_recovered = true;
                    break;
                }
            }
        }
        assert!(
            udp_recovered,
            "UDP AEGIS-RLC must deliver packets cleanly after underlay switch & conn_id rotation"
        );

        pool.shutdown_all();
        accept_task.abort();
        udp_task.abort();
        l3_reflect_task.abort();
        echo_task.abort();
    }

    #[tokio::test]
    async fn sync_endpoints_same_id_replacement_shuts_down_old_tasks_immediately_even_before_poll()
    {
        let stall_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let stall_addr = stall_listener.local_addr().unwrap();
        let held_conns = Arc::new(Mutex::new(Vec::<TcpStream>::new()));
        let held_clone = Arc::clone(&held_conns);
        let stall_task = tokio::spawn(async move {
            while let Ok((sock, _)) = stall_listener.accept().await {
                held_clone.lock().push(sock);
            }
        });

        let kp = RealityKeypair::generate();
        let make_target = |tag: u8| NativeL3EndpointTarget {
            id: "ep-replace".to_owned(),
            public_endpoints: vec![stall_addr.to_string()],
            reality_public_key: kp.public_key,
            reality_short_id: vec![tag, 0xaa, 0xbb, 0xcc],
            reality_sni: "www.microsoft.com".to_owned(),
            reality_listen_port: stall_addr.port(),
            parallel_lanes: 3,
            fingerprint: FingerprintProfile::Chrome,
        };

        let (in_tx, _in_rx) = mpsc::channel(32);
        let pool = NativeL3ClientPool::new(in_tx);

        // Immediate same-ID replacements WITHOUT yielding so newly spawned lane/UDP tasks
        // can receive the shutdown signal before their very first poll.
        pool.sync_endpoints(vec![make_target(1)]);
        let group1 = pool.groups.read().get("ep-replace").unwrap().clone();
        assert_eq!(group1.active_tasks.load(Ordering::Acquire), 4);

        pool.sync_endpoints(vec![make_target(2)]);
        let group2 = pool.groups.read().get("ep-replace").unwrap().clone();
        assert!(!Arc::ptr_eq(&group1, &group2));
        assert!(group1.is_shutting_down());
        assert_eq!(group2.active_tasks.load(Ordering::Acquire), 4);

        pool.sync_endpoints(vec![make_target(3)]);
        let group3 = pool.groups.read().get("ep-replace").unwrap().clone();
        assert!(!Arc::ptr_eq(&group2, &group3));
        assert!(group2.is_shutting_down());

        // Let group3's lanes enter connect_reality against the stalling peer, then replace again.
        tokio::time::sleep(Duration::from_millis(30)).await;
        pool.sync_endpoints(vec![make_target(4)]);
        let group4 = pool.groups.read().get("ep-replace").unwrap().clone();
        assert!(!Arc::ptr_eq(&group3, &group4));
        assert!(group3.is_shutting_down());

        pool.sync_endpoints(vec![make_target(5)]);
        let group5 = pool.groups.read().get("ep-replace").unwrap().clone();
        assert!(!Arc::ptr_eq(&group4, &group5));
        assert!(group4.is_shutting_down());

        // Every replaced EndpointLaneGroup must terminate all lane + UDP tasks promptly.
        let old_groups = [group1, group2, group3, group4];
        tokio::time::timeout(Duration::from_secs(1), async {
            loop {
                if old_groups
                    .iter()
                    .all(|g| g.active_tasks.load(Ordering::Acquire) == 0)
                {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("all replaced same-ID EndpointLaneGroup tasks must exit cleanly");

        // The latest group remains active until pool.shutdown_and_wait().
        assert!(pool.has_endpoint("ep-replace"));
        assert!(!group5.is_shutting_down());
        assert_eq!(group5.active_tasks.load(Ordering::Acquire), 4);

        tokio::time::timeout(Duration::from_secs(2), pool.shutdown_and_wait())
            .await
            .expect("pool.shutdown_and_wait must complete promptly");
        assert!(!pool.has_endpoint("ep-replace"));
        assert_eq!(group5.active_tasks.load(Ordering::Acquire), 0);
        assert!(pool.retired_cleanups.lock().is_empty());

        stall_task.abort();
        drop(held_conns);
    }

    #[tokio::test]
    async fn exit_server_shutdown_and_wait_severs_active_tcp_l4_and_udp_sessions() {
        let _guard = underlay_test_lock().read().await;
        let kp = RealityKeypair::generate();
        let old_short_id = vec![0xaa, 0xbb, 0xcc, 0xdd];
        let new_short_id = vec![0x11, 0x22, 0x33, 0x44];

        let old_server_cfg = RealityServerConfig {
            dest: "127.0.0.1:1".to_owned(),
            server_names: vec!["www.microsoft.com".to_owned()],
            private_key: kp.private_key,
            short_ids: vec![old_short_id.clone()],
            padding: false,
            ktls: true,
            max_time_diff_secs: 120,
            max_fallback_conns: 16,
        };

        let tcp_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let tcp_addr = tcp_listener.local_addr().unwrap();
        let udp_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let udp_addr = udp_sock.local_addr().unwrap();

        let (egress_tx, mut egress_rx) = mpsc::channel(128);
        let exit_server = Arc::new(NativeL3ExitServer::new(old_server_cfg, egress_tx));
        let accept_task = exit_server.spawn_accept_loop(tcp_listener);
        let udp_task = exit_server.spawn_udp_loop(udp_sock);

        // Upstream echo target that also notifies when the exit server drops its upstream socket.
        let echo_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let echo_addr = echo_listener.local_addr().unwrap();
        let (upstream_eof_tx, upstream_eof_rx) = oneshot::channel::<()>();
        let echo_task = tokio::spawn(async move {
            if let Ok((mut s, _)) = echo_listener.accept().await {
                let mut buf = [0u8; 4096];
                while let Ok(n) = s.read(&mut buf).await {
                    if n == 0 || s.write_all(&buf[..n]).await.is_err() {
                        break;
                    }
                }
                let _ = upstream_eof_tx.send(());
            }
        });

        let (in_tx, mut in_rx) = mpsc::channel(64);
        let client = NativeL3ClientPool::new(in_tx);
        client.sync_endpoints(vec![NativeL3EndpointTarget {
            id: "ep-revoke".to_owned(),
            public_endpoints: vec![tcp_addr.to_string()],
            reality_public_key: kp.public_key,
            reality_short_id: old_short_id.clone(),
            reality_sni: "www.microsoft.com".to_owned(),
            reality_listen_port: tcp_addr.port(),
            parallel_lanes: 2,
            fingerprint: FingerprintProfile::Chrome,
        }]);

        // Wait for pooled TCP lanes + UDP AEGIS-RLC track to become active.
        tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                if let Some(st) = client.endpoint_stats("ep-revoke") {
                    if st.negotiated_slot > 0 && st.udp_active {
                        break;
                    }
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("pooled TCP lanes and UDP AEGIS-RLC session should become ready");

        // Verify UDP AEGIS-RLC session traffic round-trip before shutdown.
        let local_v6: Ipv6Addr = "fdfe:dcba:9876::1".parse().unwrap();
        let remote_v6: Ipv6Addr = "2606:4700:4700::1111".parse().unwrap();
        let udp_pkt = build_ipv6_udp(local_v6, remote_v6, 52001, 443, b"udp-before-shutdown");
        assert!(client.try_send_packet_udp_only(
            "ep-revoke",
            L3FrameFlags::RAW_IP,
            Bytes::from(udp_pkt),
        ));
        let (_flags, egress_v6) = tokio::time::timeout(Duration::from_secs(3), egress_rx.recv())
            .await
            .unwrap()
            .unwrap();
        let mut slot_v6_raw = [0u8; 16];
        slot_v6_raw.copy_from_slice(&egress_v6[8..24]);
        let slot_v6 = Ipv6Addr::from(slot_v6_raw);
        let ret_v6 = build_ipv6_udp(remote_v6, slot_v6, 443, 52001, b"udp-reply-before-shutdown");
        assert!(exit_server.dispatch_return_packet(L3FrameFlags::RAW_IP, ret_v6));
        let got_udp = tokio::time::timeout(Duration::from_secs(3), in_rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&got_udp.payload[48..], b"udp-reply-before-shutdown");

        // Establish an active inline L4 echo stream and verify bidirectional flow.
        let mut l4_stream = client
            .open_l4_stream(
                "ep-revoke",
                NativeL4Target::Ip(echo_addr),
                Duration::from_secs(3),
            )
            .await
            .expect("inline L4 stream should open");
        l4_stream.write_all(b"l4-before-shutdown").await.unwrap();
        let mut l4_echo = [0u8; 18];
        l4_stream.read_exact(&mut l4_echo).await.unwrap();
        assert_eq!(&l4_echo, b"l4-before-shutdown");

        // Also establish a direct raw REALITY TCP lane so we can observe direct TCP EOF.
        let old_client_cfg = RealityClientConfig {
            server_name: "www.microsoft.com".to_owned(),
            public_key: kp.public_key,
            short_id: old_short_id.clone(),
            fingerprint: FingerprintProfile::Chrome,
            padding: false,
            ktls: false,
        };
        let raw_tcp = TcpStream::connect(tcp_addr).await.unwrap();
        let mut raw_stream = connect_reality(raw_tcp, &old_client_cfg)
            .await
            .expect("raw REALITY client with old short_id should authenticate before shutdown");
        let mut hello = BytesMut::with_capacity(16);
        hello.put_u8(L3_FLAG_HELLO);
        hello.put_u8(0);
        hello.put_u16(12);
        hello.put_u8(NATIVE_PROTO_V2);
        hello.put_u8(0);
        hello.put_u16(V2_ALL_CAPS);
        hello.put_u64(0xfeed_beef_0000_0001);
        raw_stream.write_all(&hello).await.unwrap();
        raw_stream.flush().await.unwrap();
        let mut ack_hdr = [0u8; 4];
        tokio::time::timeout(Duration::from_secs(2), raw_stream.read_exact(&mut ack_hdr))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(ack_hdr[0], L3_FLAG_HELLO_ACK);
        let ack_pad = ack_hdr[1] as usize;
        let ack_len = u16::from_be_bytes([ack_hdr[2], ack_hdr[3]]) as usize;
        let mut ack_body = vec![0u8; ack_len + ack_pad];
        raw_stream.read_exact(&mut ack_body).await.unwrap();

        assert_eq!(exit_server.active_session_count(), 2);
        assert!(exit_server.active_task_count() >= 5);

        // Shut down the exit server without aborting accept_task or udp_task manually.
        tokio::time::timeout(Duration::from_secs(2), exit_server.shutdown_and_wait())
            .await
            .expect("exit_server.shutdown_and_wait must complete promptly");

        assert_eq!(exit_server.active_session_count(), 0);
        assert_eq!(exit_server.active_task_count(), 0);
        assert!(accept_task.is_finished());
        assert!(udp_task.is_finished());

        // Active raw TCP lane, active inline L4 stream, and upstream echo peer must all see EOF/err immediately.
        let mut raw_buf = [0u8; 64];
        let raw_read = tokio::time::timeout(Duration::from_secs(1), raw_stream.read(&mut raw_buf))
            .await
            .expect("raw REALITY TCP lane must observe EOF/error immediately");
        assert!(
            matches!(raw_read, Ok(0) | Err(_)),
            "expected EOF or error on raw TCP lane, got {raw_read:?}"
        );

        let mut l4_buf = [0u8; 64];
        let l4_read = tokio::time::timeout(Duration::from_secs(1), l4_stream.read(&mut l4_buf))
            .await
            .expect("inline L4 stream must observe EOF/error immediately");
        assert!(
            matches!(l4_read, Ok(0) | Err(_)),
            "expected EOF or error on inline L4 stream, got {l4_read:?}"
        );

        tokio::time::timeout(Duration::from_secs(1), upstream_eof_rx)
            .await
            .expect("upstream echo target must observe EOF immediately when exit stops")
            .expect("echo task should signal EOF");

        let stale_ret = build_ipv6_udp(remote_v6, slot_v6, 443, 52001, b"udp-after-shutdown");
        assert!(!exit_server.dispatch_return_packet(L3FrameFlags::RAW_IP, stale_ret));

        // Exact bound TCP and UDP ports must be immediately re-bindable with a rotated short_id.
        let rebound_tcp = TcpListener::bind(tcp_addr)
            .await
            .expect("TCP port must be immediately re-bindable after shutdown_and_wait");
        let rebound_udp = UdpSocket::bind(udp_addr)
            .await
            .expect("UDP port must be immediately re-bindable after shutdown_and_wait");

        let new_server_cfg = RealityServerConfig {
            dest: "127.0.0.1:1".to_owned(),
            server_names: vec!["www.microsoft.com".to_owned()],
            private_key: kp.private_key,
            short_ids: vec![new_short_id.clone()],
            padding: false,
            ktls: true,
            max_time_diff_secs: 120,
            max_fallback_conns: 16,
        };
        let (new_egress_tx, _new_egress_rx) = mpsc::channel(32);
        let new_exit_server = Arc::new(NativeL3ExitServer::new(new_server_cfg, new_egress_tx));
        let new_accept_task = new_exit_server.spawn_accept_loop(rebound_tcp);
        let new_udp_task = new_exit_server.spawn_udp_loop(rebound_udp);

        // Old short_id must now be rejected.
        let old_retry_tcp = TcpStream::connect(tcp_addr).await.unwrap();
        let old_retry_res = tokio::time::timeout(
            Duration::from_secs(2),
            connect_reality(old_retry_tcp, &old_client_cfg),
        )
        .await
        .expect("old short_id handshake attempt should fail promptly");
        assert!(
            old_retry_res.is_err(),
            "old short_id must be rejected after rotation"
        );
        assert_eq!(new_exit_server.active_session_count(), 0);

        // Rotated new short_id must authenticate and serve frames cleanly.
        let new_client_cfg = RealityClientConfig {
            server_name: "www.microsoft.com".to_owned(),
            public_key: kp.public_key,
            short_id: new_short_id,
            fingerprint: FingerprintProfile::Chrome,
            padding: false,
            ktls: false,
        };
        let new_tcp = TcpStream::connect(tcp_addr).await.unwrap();
        let mut new_stream = tokio::time::timeout(
            Duration::from_secs(2),
            connect_reality(new_tcp, &new_client_cfg),
        )
        .await
        .expect("new short_id handshake should complete")
        .expect("new short_id must authenticate on rotated exit server");

        let mut ping = BytesMut::with_capacity(12);
        ping.put_u8(L3_FLAG_PING);
        ping.put_u8(0);
        ping.put_u16(8);
        ping.put_u64(0x1234_5678_9abc_def0);
        new_stream.write_all(&ping).await.unwrap();
        new_stream.flush().await.unwrap();

        let mut pong_hdr = [0u8; 4];
        tokio::time::timeout(Duration::from_secs(2), new_stream.read_exact(&mut pong_hdr))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(pong_hdr[0], L3_FLAG_PONG);
        let pong_pad = pong_hdr[1] as usize;
        let pong_len = u16::from_be_bytes([pong_hdr[2], pong_hdr[3]]) as usize;
        assert_eq!(pong_len, 8);
        let mut pong_body = vec![0u8; pong_len + pong_pad];
        new_stream.read_exact(&mut pong_body).await.unwrap();
        assert_eq!(&pong_body[..8], &0x1234_5678_9abc_def0u64.to_be_bytes());

        client.shutdown_and_wait().await;
        new_exit_server.shutdown_and_wait().await;
        assert_eq!(new_exit_server.active_session_count(), 0);
        assert_eq!(new_exit_server.active_task_count(), 0);
        assert!(new_accept_task.is_finished());
        assert!(new_udp_task.is_finished());
        echo_task.abort();
    }

    #[tokio::test]
    async fn inline_l4_flow_control_prevents_hol_blocking_and_streams_multi_megabyte() {
        let _guard = underlay_test_lock().read().await;
        let kp = RealityKeypair::generate();
        let short_id = vec![0x42, 0x24, 0x99, 0x01];
        let server_cfg = RealityServerConfig {
            dest: "127.0.0.1:1".to_owned(),
            server_names: vec!["www.cloudflare.com".to_owned()],
            private_key: kp.private_key,
            short_ids: vec![short_id.clone()],
            padding: false,
            ktls: false,
            max_time_diff_secs: 120,
            max_fallback_conns: 8,
        };

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let srv_addr = listener.local_addr().unwrap();
        let (egress_tx, _egress_rx) = mpsc::channel(32);
        let exit_server = Arc::new(NativeL3ExitServer::new(server_cfg, egress_tx));
        let _accept_task = exit_server.spawn_accept_loop(listener);

        // Bulk sender (3 MiB) and fast echo target on loopback.
        const BULK_LEN: usize = 3 * 1024 * 1024;
        let bulk_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let bulk_addr = bulk_listener.local_addr().unwrap();
        let bulk_task = tokio::spawn(async move {
            if let Ok((mut s, _)) = bulk_listener.accept().await {
                let chunk = vec![0x5Au8; 64 * 1024];
                let mut rem = BULK_LEN;
                while rem > 0 {
                    let take = rem.min(chunk.len());
                    if s.write_all(&chunk[..take]).await.is_err() {
                        break;
                    }
                    rem -= take;
                }
                let _ = s.shutdown().await;
            }
        });

        let echo_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let echo_addr = echo_listener.local_addr().unwrap();
        let echo_task = tokio::spawn(async move {
            if let Ok((mut s, _)) = echo_listener.accept().await {
                let mut buf = [0u8; 256];
                if let Ok(n) = s.read(&mut buf).await {
                    let _ = s.write_all(&buf[..n]).await;
                }
                let _ = s.shutdown().await;
            }
        });

        let (in_tx, _in_rx) = mpsc::channel(32);
        let client = NativeL3ClientPool::new(in_tx);
        client.sync_endpoints(vec![NativeL3EndpointTarget {
            id: "ep-fc".to_owned(),
            public_endpoints: vec![srv_addr.to_string()],
            reality_public_key: kp.public_key,
            reality_short_id: short_id,
            reality_sni: "www.cloudflare.com".to_owned(),
            reality_listen_port: srv_addr.port(),
            parallel_lanes: 1, // Force BOTH streams onto one single TCP lane!
            fingerprint: FingerprintProfile::Chrome,
        }]);

        tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                if let Some(st) = client.endpoint_stats("ep-fc") {
                    if st.negotiated_slot > 0 {
                        break;
                    }
                }
                tokio::time::sleep(Duration::from_millis(15)).await;
            }
        })
        .await
        .expect("single REALITY lane should negotiate slot & V2_CAP_L4_FLOW_CTRL");

        // 1. Open stalled bulk stream A and DO NOT read from it yet.
        let mut stream_a = client
            .open_l4_stream(
                "ep-fc",
                NativeL4Target::Ip(bulk_addr),
                Duration::from_secs(3),
            )
            .await
            .expect("stream A open");
        tokio::time::sleep(Duration::from_millis(120)).await;

        // Verify server respected initial flow-control window (did NOT dump all 3 MiB into the lane).
        let queued_a = stream_a.rx_queued_bytes.load(Ordering::Acquire);
        assert!(
            queued_a <= L4_INIT_WINDOW_BYTES + L4_MAX_CHUNK,
            "flow control must bound unread queue to ~{} B, got {} B",
            L4_INIT_WINDOW_BYTES,
            queued_a
        );

        // 2. Open interactive stream B on the EXACT SAME single TCP lane while stream A is stalled.
        let mut stream_b = tokio::time::timeout(
            Duration::from_secs(2),
            client.open_l4_stream(
                "ep-fc",
                NativeL4Target::Ip(echo_addr),
                Duration::from_secs(2),
            ),
        )
        .await
        .expect("stream B must not suffer HoL blocking behind stalled stream A")
        .expect("stream B open");
        stream_b.write_all(b"ping-no-hol").await.unwrap();
        let mut reply = [0u8; 11];
        tokio::time::timeout(Duration::from_secs(2), stream_b.read_exact(&mut reply))
            .await
            .expect("stream B echo must not stall behind paused stream A")
            .unwrap();
        assert_eq!(&reply, b"ping-no-hol");
        drop(stream_b);

        // 3. Now drain stream A completely: adaptive L4_FLAG_WINDOW must deliver all 3 MiB cleanly.
        let mut total_a = 0usize;
        let mut rbuf = vec![0u8; 32 * 1024];
        tokio::time::timeout(Duration::from_secs(8), async {
            loop {
                let n = stream_a.read(&mut rbuf).await.unwrap();
                if n == 0 {
                    break;
                }
                assert!(rbuf[..n].iter().all(|&b| b == 0x5A));
                total_a += n;
            }
        })
        .await
        .expect("stream A must finish draining 3 MiB via L4_FLAG_WINDOW replenishment");
        assert_eq!(total_a, BULK_LEN);
        drop(stream_a);

        client.shutdown_and_wait().await;
        exit_server.shutdown_and_wait().await;
        bulk_task.abort();
        echo_task.abort();
    }

    #[test]
    fn dual_stack_dial_picker_and_udp_track_hysteresis_avoid_detoured_family() {
        let now = Instant::now();
        // 1. Cold start explores distinct endpoints per lane.
        let cold = vec![DialAddrTelemetry::default(); 2];
        assert_eq!(choose_best_dial_addr_idx(&cold, 0, 2, 0, now), 0);
        assert_eq!(choose_best_dial_addr_idx(&cold, 1, 2, 1, now), 1);

        // 2. Detoured IPv6 (200ms) vs direct IPv4 (45ms): both lanes converge onto IPv4 (idx 0).
        let detoured = vec![
            DialAddrTelemetry {
                srtt_us: 45_000,
                consecutive_fails: 0,
                last_probe_at: Some(now),
            },
            DialAddrTelemetry {
                srtt_us: 200_000,
                consecutive_fails: 0,
                last_probe_at: Some(now),
            },
        ];
        assert_eq!(choose_best_dial_addr_idx(&detoured, 0, 2, 0, now), 0);
        assert_eq!(choose_best_dial_addr_idx(&detoured, 1, 2, 1, now), 0);

        // 3. Comparable dual-stack (45ms vs 55ms): both families stay eligible.
        let comparable = vec![
            DialAddrTelemetry {
                srtt_us: 45_000,
                consecutive_fails: 0,
                last_probe_at: Some(now),
            },
            DialAddrTelemetry {
                srtt_us: 55_000,
                consecutive_fails: 0,
                last_probe_at: Some(now),
            },
        ];
        assert_eq!(choose_best_dial_addr_idx(&comparable, 0, 2, 0, now), 0);
        assert_eq!(choose_best_dial_addr_idx(&comparable, 1, 2, 1, now), 1);

        // 4. Failover when fast family fails: immediately picks healthy secondary (idx 1).
        let failover = vec![
            DialAddrTelemetry {
                srtt_us: 45_000,
                consecutive_fails: 1,
                last_probe_at: Some(now),
            },
            DialAddrTelemetry {
                srtt_us: 200_000,
                consecutive_fails: 0,
                last_probe_at: Some(now),
            },
        ];
        assert_eq!(choose_best_dial_addr_idx(&failover, 0, 2, 0, now), 1);

        // 5. Outer address-family safe UDP inner MTU caps.
        assert_eq!(safe_udp_inner_mtu(false), 1360);
        assert_eq!(safe_udp_inner_mtu(true), 1200);
    }

    #[tokio::test]
    async fn udp_track_owner_prevents_slower_lane_hijack_and_fails_over_on_death() {
        let (in_tx, _in_rx) = mpsc::channel(8);
        let group = spawn_endpoint_lane_group(
            NativeL3EndpointTarget {
                id: "ep-dual".to_owned(),
                public_endpoints: vec![],
                reality_public_key: [1u8; 32],
                reality_short_id: vec![1, 2, 3, 4],
                reality_sni: "example.com".to_owned(),
                reality_listen_port: 8443,
                parallel_lanes: 2,
                fingerprint: FingerprintProfile::Chrome,
            },
            in_tx,
        );
        group.lane_stats[0].alive.store(true, Ordering::Relaxed);
        group.lane_stats[0].record_rtt_us(45_000);
        group.lane_stats[1].alive.store(true, Ordering::Relaxed);
        group.lane_stats[1].record_rtt_us(200_000);

        let v4_udp: SocketAddr = "68.64.176.146:8443".parse().unwrap();
        let v6_udp: SocketAddr = "[2001:df1:7880:3::c4d]:8443".parse().unwrap();
        let key = [7u8; 16];

        // Fast IPv4 lane 0 establishes UDP track first.
        maybe_update_udp_track(&group, 0, v4_udp, 99, key, 45_000);
        assert_eq!(
            group.udp_track.params.read().as_ref().unwrap().remote_addr,
            v4_udp
        );
        assert!(!group.udp_track.remote_is_v6.load(Ordering::Relaxed));

        // Slow IPv6 lane 1 completes HELLO_ACK later: MUST NOT hijack UDP track!
        maybe_update_udp_track(&group, 1, v6_udp, 99, key, 200_000);
        assert_eq!(
            group.udp_track.params.read().as_ref().unwrap().remote_addr,
            v4_udp
        );
        assert!(!group.udp_track.remote_is_v6.load(Ordering::Relaxed));

        // If lane 0 dies, lane 1 immediately takes over UDP track and flips remote_is_v6 = true.
        group.lane_stats[0].alive.store(false, Ordering::Relaxed);
        maybe_update_udp_track(&group, 1, v6_udp, 99, key, 200_000);
        assert_eq!(
            group.udp_track.params.read().as_ref().unwrap().remote_addr,
            v6_udp
        );
        assert!(group.udp_track.remote_is_v6.load(Ordering::Relaxed));

        group.shutdown_and_wait().await;
    }

    #[test]
    fn udp_tx_counter_stops_before_wrap_and_never_reuses_nonce() {
        let mut c = UDP_MAX_TX_COUNTER - 1;
        assert_eq!(
            alloc_udp_tx_counter(&mut c),
            Some((UDP_MAX_TX_COUNTER - 1) as u32)
        );
        assert_eq!(
            alloc_udp_tx_counter(&mut c),
            Some(UDP_MAX_TX_COUNTER as u32)
        );
        assert_eq!(alloc_udp_tx_counter(&mut c), None);
        assert_eq!(alloc_udp_tx_counter(&mut c), None);
        assert_eq!(c, UDP_MAX_TX_COUNTER + 1);

        // Zero is also rejected as invalid.
        let mut zero = 0u64;
        assert_eq!(alloc_udp_tx_counter(&mut zero), None);
    }

    #[tokio::test]
    async fn exit_server_udp_exhausted_counter_disables_udp_instead_of_wrapping() {
        let kp = RealityKeypair::generate();
        let (egress_tx, _egress_rx) = mpsc::channel(8);
        let srv = Arc::new(NativeL3ExitServer::new(
            RealityServerConfig {
                dest: "127.0.0.1:443".to_owned(),
                server_names: vec!["example.com".to_owned()],
                private_key: kp.private_key,
                short_ids: vec![vec![1, 2, 3, 4]],
                max_time_diff_secs: 120,
                ktls: false,
                padding: false,
                max_fallback_conns: 16,
            },
            egress_tx,
        ));
        let udp_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        *srv.udp_socket_v4.write() = Some(Arc::new(udp_sock));

        let (lane_tx, _lane_rx) = mpsc::channel(8);
        let sess = srv.get_or_create_session(Some(77), 1, lane_tx).unwrap();
        {
            let mut st = sess.udp_state.lock();
            st.peer_addr = Some("127.0.0.1:12345".parse().unwrap());
            st.last_rx_at = Some(Instant::now());
            st.tx_counter = UDP_MAX_TX_COUNTER + 1;
        }
        let pkt = build_ipv4_tcp(
            Ipv4Addr::new(10, 0, 0, 1),
            Ipv4Addr::new(1, 1, 1, 1),
            5000,
            53,
            b"hi",
        );
        assert!(!srv.try_send_return_udp(&sess, L3FrameFlags::RAW_IP, &pkt));
        assert!(sess.udp_state.lock().peer_addr.is_none());
        srv.shutdown_and_wait().await;
    }

    #[tokio::test]
    async fn exit_session_attach_and_detach_are_atomic_and_prevent_cross_session_clobber() {
        let kp = RealityKeypair::generate();
        let (egress_tx, _egress_rx) = mpsc::channel(8);
        let srv = Arc::new(NativeL3ExitServer::new(
            RealityServerConfig {
                dest: "127.0.0.1:443".to_owned(),
                server_names: vec!["example.com".to_owned()],
                private_key: kp.private_key,
                short_ids: vec![vec![1, 2, 3, 4]],
                max_time_diff_secs: 120,
                ktls: false,
                padding: false,
                max_fallback_conns: 16,
            },
            egress_tx,
        ));

        // Concurrent attaches for the same client_session_id must converge onto ONE slot.
        let mut handles = Vec::new();
        for tok in 1u64..=8 {
            let s = Arc::clone(&srv);
            handles.push(std::thread::spawn(move || {
                let (tx, _rx) = mpsc::channel(8);
                s.get_or_create_session(Some(0xABCD_1234), tok, tx).unwrap()
            }));
        }
        let sessions: Vec<Arc<ExitClientSession>> =
            handles.into_iter().map(|h| h.join().unwrap()).collect();
        let slot0 = sessions[0].slot;
        for sess in &sessions {
            assert_eq!(sess.slot, slot0);
            assert!(Arc::ptr_eq(sess, &sessions[0]));
        }
        assert_eq!(srv.active_session_count(), 1);
        assert_eq!(sessions[0].tcp_lanes.read().lanes.len(), 8);

        // Detach all 8 lanes; session closes and maps clear.
        for tok in 1u64..=8 {
            srv.detach_lane(&sessions[0], tok);
        }
        assert!(sessions[0].tcp_lanes.read().closed);
        assert_eq!(srv.active_session_count(), 0);

        // Re-attaching with the same csid creates a fresh session; duplicate detach on the old
        // session must never remove the new session's mappings.
        let (tx_new, _rx_new) = mpsc::channel(8);
        let fresh = srv
            .get_or_create_session(Some(0xABCD_1234), 99, tx_new)
            .unwrap();
        assert!(!Arc::ptr_eq(&fresh, &sessions[0]));
        srv.detach_lane(&sessions[0], 1);
        assert_eq!(srv.active_session_count(), 1);
        assert_eq!(
            srv.sessions_by_client_id.read().get(&0xABCD_1234).copied(),
            Some(fresh.slot)
        );
        srv.shutdown_and_wait().await;
    }

    #[tokio::test]
    async fn dispatch_return_packet_async_never_stalls_when_client_lane_is_full() {
        let kp = RealityKeypair::generate();
        let (egress_tx, _egress_rx) = mpsc::channel(8);
        let srv = Arc::new(NativeL3ExitServer::new(
            RealityServerConfig {
                dest: "127.0.0.1:443".to_owned(),
                server_names: vec!["example.com".to_owned()],
                private_key: kp.private_key,
                short_ids: vec![vec![1, 2, 3, 4]],
                max_time_diff_secs: 120,
                ktls: false,
                padding: false,
                max_fallback_conns: 16,
            },
            egress_tx,
        ));
        let (lane_tx, _lane_rx) = mpsc::channel(2);
        let sess = srv
            .get_or_create_session(Some(555), 1, lane_tx.clone())
            .unwrap();
        sess.orig_v4
            .store(u32::from(Ipv4Addr::new(10, 0, 0, 2)), Ordering::Relaxed);
        lane_tx
            .try_send(OutboundFrame::new(L3_FLAG_RAW_IP, Bytes::from_static(b"1")))
            .unwrap();
        lane_tx
            .try_send(OutboundFrame::new(L3_FLAG_RAW_IP, Bytes::from_static(b"2")))
            .unwrap();

        let ret = build_ipv4_tcp(
            Ipv4Addr::new(1, 1, 1, 1),
            sess.slot_v4,
            443,
            51000,
            b"payload",
        );
        let started = Instant::now();
        let sent = srv
            .dispatch_return_packet_async(L3FrameFlags::RAW_IP, ret)
            .await;
        assert!(
            !sent,
            "full client lane must tail-drop rather than stall TUN"
        );
        assert!(
            started.elapsed() < Duration::from_millis(25),
            "dispatch_return_packet_async stalled {:?}",
            started.elapsed()
        );
        srv.shutdown_and_wait().await;
    }

    #[tokio::test]
    async fn l4_stream_full_queue_fin_reset_error_and_pending_window_credit() {
        let (tx, mut rx) = mpsc::channel::<OutboundFrame>(2);
        let (ctrl_tx, mut ctrl_rx) = mpsc::channel::<OutboundFrame>(1);
        let (rekey_tx, _) = watch::channel(0u64);
        let (shutdown_tx, _) = watch::channel(false);
        let (udp_tx, _udp_rx) = mpsc::channel(2);
        let group = Arc::new(EndpointLaneGroup {
            target: NativeL3EndpointTarget {
                id: "ep-unit".to_owned(),
                public_endpoints: vec![],
                reality_public_key: [1u8; 32],
                reality_short_id: vec![1, 2, 3, 4],
                reality_sni: "example.com".to_owned(),
                reality_listen_port: 8443,
                parallel_lanes: 1,
                fingerprint: FingerprintProfile::Chrome,
            },
            session_id: AtomicU64::new(1),
            negotiated_slot: AtomicU16::new(1),
            server_l4_flow_ctrl: AtomicBool::new(true),
            lanes: vec![tx.clone()],
            lane_ctrls: vec![ctrl_tx.clone()],
            lane_has_pending_window: vec![AtomicBool::new(false)],
            lane_window_notifies: vec![Arc::new(tokio::sync::Notify::new())],
            lane_stats: vec![Arc::new(LaneTelemetry::new())],
            addr_stats: Mutex::new(vec![DialAddrTelemetry::default()]),
            lane_router: Arc::new(RwLock::new(AnchorHash::new(1))),
            pending_pings: Arc::new(Mutex::new(HashMap::new())),
            internal_ping_seq: AtomicU64::new(1),
            l4_streams: Arc::new(Mutex::new(HashMap::new())),
            next_l4_stream_id: AtomicU32::new(1),
            udp_track: Arc::new(ClientUdpTrack {
                tx: udp_tx,
                active: AtomicBool::new(false),
                remote_is_v6: AtomicBool::new(false),
                srtt_us: AtomicU64::new(0),
                loss_permille: AtomicU32::new(0),
                tx_source: AtomicU64::new(0),
                tx_repair: AtomicU64::new(0),
                rx_source: AtomicU64::new(0),
                rx_recovered: AtomicU64::new(0),
                forced_fec_interval: AtomicUsize::new(0),
                params: RwLock::new(None),
                rebind_notify: tokio::sync::Notify::new(),
            }),
            path_bandit: Mutex::new(LinUcbPathBandit::new(2, 0.25)),
            tcp_tx_frames: AtomicU64::new(0),
            tcp_rx_frames: AtomicU64::new(0),
            ecn_ce_marked: AtomicU64::new(0),
            pure_acks_thinned: AtomicU64::new(0),
            front_padding_enabled: AtomicBool::new(false),
            rekey_tx,
            shutdown_tx,
            tasks: Mutex::new(Vec::new()),
            active_tasks: Arc::new(AtomicUsize::new(0)),
        });

        let (data_tx, data_rx) = mpsc::unbounded_channel();
        let (reset_tx, reset_rx) = watch::channel(L4_STATE_OPEN);
        let rx_queued_bytes = Arc::new(AtomicUsize::new(0));
        let pending_window_credit = Arc::new(AtomicU32::new(0));
        group.l4_streams.lock().insert(
            42,
            ClientL4StreamEntry {
                lane_idx: 0,
                open_waiter: None,
                rx_tx: Some(data_tx.clone()),
                rx_queued_bytes: Arc::clone(&rx_queued_bytes),
                reset_tx: reset_tx.clone(),
                pending_window_credit: Arc::clone(&pending_window_credit),
            },
        );
        group.lane_stats[0]
            .active_l4_streams
            .fetch_add(1, Ordering::Relaxed);

        let mut stream = NativeL4Stream {
            stream_id: 42,
            pinned_lane: 0,
            group: Arc::clone(&group),
            rx: data_rx,
            rx_queued_bytes: Arc::clone(&rx_queued_bytes),
            reset_rx,
            pending_window_credit: Arc::clone(&pending_window_credit),
            tx_reserve: None,
            read_buf: Bytes::new(),
            read_eof: false,
            fin_sent: false,
            current_window: L4_INIT_WINDOW_BYTES,
            unacked_consumed: 0,
            rate_window_start: Instant::now(),
            rate_window_bytes: 0,
            grow_window_start: Instant::now(),
            grow_window_bytes: 0,
        };

        // 1. P1 #7: Saturate ctrl channel, consume 64 KiB, verify pending credit is stashed & flagged.
        ctrl_tx
            .try_send(OutboundFrame::new(L3_FLAG_DUMMY, Bytes::from_static(b"x")))
            .unwrap();
        let big = Bytes::from(vec![0xABu8; 64 * 1024]);
        rx_queued_bytes.fetch_add(big.len(), Ordering::AcqRel);
        data_tx.send(big).unwrap();
        let mut sink = vec![0u8; 64 * 1024];
        stream.read_exact(&mut sink).await.unwrap();
        assert_eq!(pending_window_credit.load(Ordering::Acquire), 64 * 1024);
        assert!(group.lane_has_pending_window[0].load(Ordering::Acquire));
        let _ = ctrl_rx.try_recv();

        // 2. P1 #5: Fill data queue completely, call shutdown(); FIN must wait and not be dropped.
        tx.try_send(OutboundFrame::new(L3_FLAG_DUMMY, Bytes::from_static(b"a")))
            .unwrap();
        tx.try_send(OutboundFrame::new(L3_FLAG_DUMMY, Bytes::from_static(b"b")))
            .unwrap();
        let drain = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(20)).await;
            let mut flags = Vec::new();
            while let Some(f) = rx.recv().await {
                flags.push(f.flags);
                if f.flags == L4_FLAG_FIN {
                    break;
                }
            }
            flags
        });
        stream.shutdown().await.unwrap();
        let got_flags = drain.await.unwrap();
        assert_eq!(got_flags, vec![L3_FLAG_DUMMY, L3_FLAG_DUMMY, L4_FLAG_FIN]);

        // 3. P1 #3: Abnormal reset must return ConnectionReset on read AND write (not clean EOF).
        reset_tx.send_replace(L4_STATE_RESET);
        drop(data_tx);
        group.l4_streams.lock().remove(&42);
        let mut small = [0u8; 16];
        let rd_err = stream.read(&mut small).await.unwrap_err();
        assert_eq!(rd_err.kind(), io::ErrorKind::ConnectionReset);
        let wr_err = stream.write(b"after-reset").await.unwrap_err();
        assert_eq!(wr_err.kind(), io::ErrorKind::ConnectionReset);
        drop(stream);
        assert_eq!(
            group.lane_stats[0]
                .active_l4_streams
                .load(Ordering::Relaxed),
            0
        );
    }

    #[tokio::test]
    async fn open_l4_stream_cancel_and_timeout_release_counter_and_send_rst() {
        let (in_tx, _in_rx) = mpsc::channel(8);
        let pool = NativeL3ClientPool::new(in_tx);
        let (tx, _rx) = mpsc::channel::<OutboundFrame>(16);
        let (ctrl_tx, mut ctrl_rx) = mpsc::channel::<OutboundFrame>(16);
        let (rekey_tx, _) = watch::channel(0u64);
        let (shutdown_tx, _) = watch::channel(false);
        let (udp_tx, _udp_rx) = mpsc::channel(2);
        let group = Arc::new(EndpointLaneGroup {
            target: NativeL3EndpointTarget {
                id: "ep-open".to_owned(),
                public_endpoints: vec![],
                reality_public_key: [1u8; 32],
                reality_short_id: vec![1, 2, 3, 4],
                reality_sni: "example.com".to_owned(),
                reality_listen_port: 8443,
                parallel_lanes: 1,
                fingerprint: FingerprintProfile::Chrome,
            },
            session_id: AtomicU64::new(1),
            negotiated_slot: AtomicU16::new(1),
            server_l4_flow_ctrl: AtomicBool::new(true),
            lanes: vec![tx],
            lane_ctrls: vec![ctrl_tx],
            lane_has_pending_window: vec![AtomicBool::new(false)],
            lane_window_notifies: vec![Arc::new(tokio::sync::Notify::new())],
            lane_stats: vec![Arc::new(LaneTelemetry::new())],
            addr_stats: Mutex::new(vec![DialAddrTelemetry::default()]),
            lane_router: Arc::new(RwLock::new(AnchorHash::new(1))),
            pending_pings: Arc::new(Mutex::new(HashMap::new())),
            internal_ping_seq: AtomicU64::new(1),
            l4_streams: Arc::new(Mutex::new(HashMap::new())),
            next_l4_stream_id: AtomicU32::new(1),
            udp_track: Arc::new(ClientUdpTrack {
                tx: udp_tx,
                active: AtomicBool::new(false),
                remote_is_v6: AtomicBool::new(false),
                srtt_us: AtomicU64::new(0),
                loss_permille: AtomicU32::new(0),
                tx_source: AtomicU64::new(0),
                tx_repair: AtomicU64::new(0),
                rx_source: AtomicU64::new(0),
                rx_recovered: AtomicU64::new(0),
                forced_fec_interval: AtomicUsize::new(0),
                params: RwLock::new(None),
                rebind_notify: tokio::sync::Notify::new(),
            }),
            path_bandit: Mutex::new(LinUcbPathBandit::new(2, 0.25)),
            tcp_tx_frames: AtomicU64::new(0),
            tcp_rx_frames: AtomicU64::new(0),
            ecn_ce_marked: AtomicU64::new(0),
            pure_acks_thinned: AtomicU64::new(0),
            front_padding_enabled: AtomicBool::new(false),
            rekey_tx,
            shutdown_tx,
            tasks: Mutex::new(Vec::new()),
            active_tasks: Arc::new(AtomicUsize::new(0)),
        });
        pool.groups
            .write()
            .insert("ep-open".to_owned(), Arc::clone(&group));

        // 1. Timeout path sends L4_OPEN then L4_RST and leaves active_l4_streams == 0.
        let err = pool
            .open_l4_stream(
                "ep-open",
                NativeL4Target::Ip("1.1.1.1:443".parse().unwrap()),
                Duration::from_millis(20),
            )
            .await
            .err()
            .expect("should time out");
        assert_eq!(err.kind(), io::ErrorKind::TimedOut);
        assert_eq!(
            group.lane_stats[0]
                .active_l4_streams
                .load(Ordering::Relaxed),
            0
        );
        assert!(group.l4_streams.lock().is_empty());
        assert_eq!(ctrl_rx.try_recv().unwrap().flags, L4_FLAG_OPEN);
        assert_eq!(ctrl_rx.try_recv().unwrap().flags, L4_FLAG_RST);

        // 2. Outer future cancellation (drop while awaiting) also cleans up and sends L4_RST.
        let _ = tokio::time::timeout(
            Duration::from_millis(15),
            pool.open_l4_stream(
                "ep-open",
                NativeL4Target::Ip("1.1.1.1:443".parse().unwrap()),
                Duration::from_secs(30),
            ),
        )
        .await;
        assert_eq!(
            group.lane_stats[0]
                .active_l4_streams
                .load(Ordering::Relaxed),
            0
        );
        assert!(group.l4_streams.lock().is_empty());
        assert_eq!(ctrl_rx.try_recv().unwrap().flags, L4_FLAG_OPEN);
        assert_eq!(ctrl_rx.try_recv().unwrap().flags, L4_FLAG_RST);
    }

    #[test]
    fn nat_rewrite_skips_ipv4_non_first_fragment_l4_and_walks_ipv6_ext_headers() {
        // 1. IPv4 non-first fragment (frag_off = 185, proto = UDP): payload MUST NOT be corrupted.
        let mut frag = vec![0u8; 40];
        let frag_len = frag.len() as u16;
        frag[0] = 0x45;
        frag[2..4].copy_from_slice(&frag_len.to_be_bytes());
        frag[6..8].copy_from_slice(&185u16.to_be_bytes()); // frag_offset = 185 (non-zero)
        frag[8] = 64;
        frag[9] = 17; // UDP
        frag[12..16].copy_from_slice(&Ipv4Addr::new(10, 0, 0, 1).octets());
        frag[16..20].copy_from_slice(&Ipv4Addr::new(8, 8, 8, 8).octets());
        let ip_csum = internet_checksum(&frag[..20]);
        frag[10..12].copy_from_slice(&ip_csum.to_be_bytes());
        let sentinel_payload: Vec<u8> = (0..20u8).map(|i| 0xA0 + i).collect();
        frag[20..40].copy_from_slice(&sentinel_payload);

        assert!(rewrite_l3_src_ip(
            &mut frag,
            IpAddr::V4(Ipv4Addr::new(100, 127, 1, 1))
        ));
        assert_eq!(
            internet_checksum(&frag[..20]),
            0,
            "IPv4 header checksum valid"
        );
        assert_eq!(
            &frag[20..40],
            sentinel_payload.as_slice(),
            "non-first IPv4 fragment payload must not be treated as L4 checksum"
        );

        // 2. IPv6 with Destination Options (60, 8 bytes) + first Fragment (44, 8 bytes, offset=0) + UDP.
        let old_src = Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 1);
        let new_src = Ipv6Addr::new(0xfd7e, 0x5645, 0x4c41, 0xe000, 0, 0, 0, 7);
        let dst = Ipv6Addr::new(0x2606, 0x4700, 0x4700, 0, 0, 0, 0, 0x1111);
        let udp_payload = b"edns-frag-0";
        let udp_len = (8 + udp_payload.len()) as u16;
        let ext_len = 8 + 8; // DestOpts + Fragment
        let mut v6 = vec![0u8; 40 + ext_len + udp_len as usize];
        v6[0] = 0x60;
        v6[4..6].copy_from_slice(&((ext_len as u16) + udp_len).to_be_bytes());
        v6[6] = 60; // Destination Options
        v6[7] = 64;
        v6[8..24].copy_from_slice(&old_src.octets());
        v6[24..40].copy_from_slice(&dst.octets());
        // Destination Options (8 bytes): Next Header = 44 (Fragment), Hdr Ext Len = 0 -> 8 bytes.
        v6[40] = 44;
        v6[41] = 0;
        // Fragment Header (8 bytes): Next Header = 17 (UDP), Frag Offset = 0, M = 1.
        v6[48] = 17;
        v6[50..52].copy_from_slice(&0x0001u16.to_be_bytes());
        let udp_off = 56;
        v6[udp_off..udp_off + 2].copy_from_slice(&53000u16.to_be_bytes());
        v6[udp_off + 2..udp_off + 4].copy_from_slice(&53u16.to_be_bytes());
        v6[udp_off + 4..udp_off + 6].copy_from_slice(&udp_len.to_be_bytes());
        v6[udp_off + 8..].copy_from_slice(udp_payload);
        // Compute initial IPv6 UDP checksum.
        let mut pseudo = Vec::new();
        pseudo.extend_from_slice(&old_src.octets());
        pseudo.extend_from_slice(&dst.octets());
        pseudo.extend_from_slice(&(udp_len as u32).to_be_bytes());
        pseudo.extend_from_slice(&[0, 0, 0, 17]);
        pseudo.extend_from_slice(&v6[udp_off..]);
        let init_csum = internet_checksum(&pseudo);
        v6[udp_off + 6..udp_off + 8].copy_from_slice(&init_csum.to_be_bytes());

        assert!(rewrite_l3_src_ip(&mut v6, IpAddr::V6(new_src)));
        let mut pseudo_after = Vec::new();
        pseudo_after.extend_from_slice(&new_src.octets());
        pseudo_after.extend_from_slice(&dst.octets());
        pseudo_after.extend_from_slice(&(udp_len as u32).to_be_bytes());
        pseudo_after.extend_from_slice(&[0, 0, 0, 17]);
        pseudo_after.extend_from_slice(&v6[udp_off..]);
        assert_eq!(
            internet_checksum(&pseudo_after),
            0,
            "IPv6 UDP checksum behind extension headers must remain valid"
        );

        // 3. IPv6 non-first fragment (offset = 1, i.e. raw field 0x0008): payload untouched.
        let mut v6_frag2 = v6.clone();
        v6_frag2[50..52].copy_from_slice(&0x0008u16.to_be_bytes());
        let saved_tail = v6_frag2[udp_off..].to_vec();
        assert!(rewrite_l3_src_ip(&mut v6_frag2, IpAddr::V6(old_src)));
        assert_eq!(&v6_frag2[udp_off..], saved_tail.as_slice());
    }

    #[tokio::test]
    async fn server_l4_half_close_and_tail_download_are_not_truncated() {
        let _lock = underlay_test_lock().read().await;
        let kp = RealityKeypair::generate();
        let short_id = vec![0xaa, 0xbb, 0xcc, 0xdd];
        let (egress_tx, _egress_rx) = mpsc::channel(16);
        let exit_server = Arc::new(NativeL3ExitServer::new(
            RealityServerConfig {
                dest: "127.0.0.1:443".to_owned(),
                server_names: vec!["example.com".to_owned()],
                private_key: kp.private_key,
                short_ids: vec![short_id.clone()],
                max_time_diff_secs: 120,
                ktls: false,
                padding: false,
                max_fallback_conns: 16,
            },
            egress_tx,
        ));
        let exit_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let exit_addr = exit_listener.local_addr().unwrap();
        let _accept_handle = exit_server.spawn_accept_loop(exit_listener);

        // Upstream server: waits for client half-close (EOF), then sends 128 KiB and closes.
        let upstream_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let upstream_addr = upstream_listener.local_addr().unwrap();
        let expected_reply: Vec<u8> = (0..(128 * 1024)).map(|i| (i % 251) as u8).collect();
        let expected_clone = expected_reply.clone();
        let upstream_task = tokio::spawn(async move {
            let (mut s, _) = upstream_listener.accept().await.unwrap();
            let mut req = Vec::new();
            s.read_to_end(&mut req).await.unwrap();
            assert_eq!(req, b"half-close-request");
            s.write_all(&expected_clone).await.unwrap();
            s.shutdown().await.unwrap();
        });

        let (in_tx, _in_rx) = mpsc::channel(16);
        let pool = NativeL3ClientPool::new(in_tx);
        pool.sync_endpoints(vec![NativeL3EndpointTarget {
            id: "ep-l4-tail".to_owned(),
            public_endpoints: vec![exit_addr.to_string()],
            reality_public_key: kp.public_key,
            reality_short_id: short_id,
            reality_sni: "example.com".to_owned(),
            reality_listen_port: exit_addr.port(),
            parallel_lanes: 1,
            fingerprint: FingerprintProfile::Chrome,
        }]);

        // Wait for lane HELLO_ACK.
        let mut connected = false;
        for _ in 0..50 {
            if pool
                .endpoint_stats("ep-l4-tail")
                .is_some_and(|s| s.negotiated_slot > 0)
            {
                connected = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert!(connected, "native v2 lane should connect");

        let mut stream = pool
            .open_l4_stream(
                "ep-l4-tail",
                NativeL4Target::Ip(upstream_addr),
                Duration::from_secs(5),
            )
            .await
            .unwrap();
        stream.write_all(b"half-close-request").await.unwrap();
        stream.shutdown().await.unwrap();

        let mut got = Vec::new();
        stream.read_to_end(&mut got).await.unwrap();
        assert_eq!(got.len(), expected_reply.len());
        assert_eq!(got, expected_reply);

        upstream_task.await.unwrap();
        pool.shutdown_and_wait().await;
        exit_server.shutdown_and_wait().await;
    }

    #[test]
    fn l4_window_scales_on_high_rtt_without_bloating_stalled_consumers() {
        // High-RTT (~211ms) window-bound stream: 256 KiB drained in 350ms (~749 KB/s < 1.5 MB/s)
        // must still scale 256 KiB -> 512 KiB -> 1 MiB -> 2 MiB when local rx_queued is low.
        let mut win = L4_INIT_WINDOW_BYTES;
        let srtt_us = 211_000;
        for (elapsed_us, expected) in [
            (350_000u64, 512 * 1024),
            (480_000u64, 1024 * 1024),
            (600_000u64, 2 * 1024 * 1024),
        ] {
            let bps = (win as u64) * 1_000_000 / elapsed_us;
            let next = maybe_grow_l4_window(win, elapsed_us, bps, srtt_us, 16 * 1024);
            assert_eq!(next, Some(expected));
            win = expected;
        }
        // Already at max window -> None.
        assert_eq!(
            maybe_grow_l4_window(L4_MAX_WINDOW_BYTES, 100_000, 20_000_000, srtt_us, 0),
            None
        );

        // Stalled consumer (rx_queued > current_window / 2) must NEVER grow window (preserves HoL).
        assert_eq!(
            maybe_grow_l4_window(
                L4_INIT_WINDOW_BYTES,
                50_000,
                5_000_000,
                40_000,
                L4_INIT_WINDOW_BYTES / 2 + 1
            ),
            None
        );

        // Slow trickle stream (~100 KiB/s on 45ms RTT: 256 KiB took 2.56s > 600ms budget) stays at 256 KiB.
        assert_eq!(
            maybe_grow_l4_window(L4_INIT_WINDOW_BYTES, 2_560_000, 102_400, 45_000, 0),
            None
        );
    }
}
