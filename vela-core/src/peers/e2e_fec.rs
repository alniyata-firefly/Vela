//! 端到端 UDP 擦除恢复（E2E FEC，采用 `FEC-then-Encrypt` 分层）：
//! - 在 `PeerManager` 端到端层（`A <-> B`）对源包执行滑动窗口 RLC 编码，外层保留标准 16B `PeerManagerHeader`；
//! - 所有 `FecSource(23)` / `FecRepair(24)` / `FecFeedback(25)` 均由现有外层 AEAD / Noise_IK `PeerSession` 加密鉴权；
//! - 中继节点无需解密或拆包，原生 XDP / TC-BPF 可直接零拷贝转发，且自动旁路旧版逐跳 `PeerConnFec`。

use std::sync::{
    Arc,
    atomic::{AtomicU64, Ordering},
};

use dashmap::DashMap;
use parking_lot::Mutex;
use tokio::sync::Notify;

use crate::{
    config::PeerId,
    foundation::{
        small_map_shard_amount,
        stats::StatsManager,
        time::{Duration, Instant},
    },
    packet::{PEER_MANAGER_HEADER_SIZE, PacketType, UDP_TUNNEL_HEADER_SIZE, ZCPacket},
    peers::{
        conn::fec::{
            DeliveryWindow, LossTracker, PeerConnFecMetrics,
            codec::{self, Decoder},
            send::Tx,
            wire::FecFeedback,
        },
        util::shrink_dashmap,
    },
    proto::common::Flags,
    socket::udp::MAX_UDP_SESSION_DATAGRAM_SIZE,
};

/// 内层元数据：`[0] inner_type: u8`, `[1] inner_flags: u8`, `[2..4] inner_len: u16 (LE)`。
pub(crate) const E2E_INNER_META_SIZE: usize = 4;
/// `FecSource(23)` 载荷头：`[0..8] id: u64 (LE)` + `[8..12] inner_meta`。
pub(crate) const E2E_SOURCE_HEADER_SIZE: usize = 8 + E2E_INNER_META_SIZE;
/// `FecRepair(24)` 载荷头：`[0..8] first_id: u64 (LE)` + `[8] count: u8` + `[9] reserved: u8` + `[10..14] repair_idx: u32 (LE)`。
pub(crate) const E2E_REPAIR_HEADER_SIZE: usize = 14;
/// `FecFeedback(25)` 载荷体：`[0..8] acked_highest: u64 (LE)` + `[8..10] loss_permille: u16 (LE)` + `[10] max_burst: u8` + `[11] sample_count: u8`。
pub(crate) const E2E_FEEDBACK_SIZE: usize = 12;

/// `FecRepair` 相对普通 `Data` 的最大线缆开销：`14(repair hdr) + 2(symbol body_len) + 4(inner_meta) = 20B`，
/// 加上实际 28B AEAD 尾部合计 48B，恰好与 `PmtudConfig::data_wire_overhead` 预留的 `32 + 16 = 48B` 严格一致。
pub(crate) const E2E_FEC_MAX_REPAIR_OVERHEAD: usize =
    E2E_REPAIR_HEADER_SIZE + 2 + E2E_INNER_META_SIZE;
const _: () = assert!(E2E_FEC_MAX_REPAIR_OVERHEAD + 28 == 32 + crate::packet::FEC_MAX_OVERHEAD);

const MAX_E2E_SYMBOL_SIZE: usize = MAX_UDP_SESSION_DATAGRAM_SIZE
    - UDP_TUNNEL_HEADER_SIZE
    - PEER_MANAGER_HEADER_SIZE
    - E2E_REPAIR_HEADER_SIZE
    - 32;

const PEER_IDLE_TIMEOUT: Duration = Duration::from_secs(60);
const ENCRYPTED_FLAG_BIT: u8 = 0x01;

#[inline]
pub(crate) fn is_e2e_fec_packet_type(packet_type: u8) -> bool {
    packet_type == PacketType::FecSource as u8
        || packet_type == PacketType::FecRepair as u8
        || packet_type == PacketType::FecFeedback as u8
}

#[inline]
fn e2e_eligible_inner(body: &[u8]) -> bool {
    if body.len() < E2E_INNER_META_SIZE {
        return false;
    }
    let inner_type = body[0];
    let inner_flags = body[1];
    (inner_flags & ENCRYPTED_FLAG_BIT) == 0
        && (inner_type == PacketType::Data as u8
            || inner_type == PacketType::KcpSrc as u8
            || inner_type == PacketType::KcpDst as u8
            || inner_type == PacketType::QuicSrc as u8
            || inner_type == PacketType::QuicDst as u8)
}

fn wrap_e2e_source(
    from_peer_id: PeerId,
    to_peer_id: PeerId,
    latency_first: bool,
    id: u64,
    body: &[u8],
) -> ZCPacket {
    let mut payload = Vec::with_capacity(8 + body.len());
    payload.extend_from_slice(&id.to_le_bytes());
    payload.extend_from_slice(body);
    let mut pkt = ZCPacket::new_with_payload(&payload);
    pkt.fill_peer_manager_hdr(from_peer_id, to_peer_id, PacketType::FecSource as u8);
    pkt.mut_peer_manager_header()
        .unwrap()
        .set_latency_first(latency_first);
    pkt
}

fn wrap_e2e_repair(
    from_peer_id: PeerId,
    to_peer_id: PeerId,
    latency_first: bool,
    first_id: u64,
    count: usize,
    repair_idx: u32,
    symbol: &[u8],
) -> ZCPacket {
    let mut payload = Vec::with_capacity(E2E_REPAIR_HEADER_SIZE + symbol.len());
    payload.extend_from_slice(&first_id.to_le_bytes());
    payload.push(count as u8);
    payload.push(0);
    payload.extend_from_slice(&repair_idx.to_le_bytes());
    payload.extend_from_slice(symbol);
    let mut pkt = ZCPacket::new_with_payload(&payload);
    pkt.fill_peer_manager_hdr(from_peer_id, to_peer_id, PacketType::FecRepair as u8);
    pkt.mut_peer_manager_header()
        .unwrap()
        .set_latency_first(latency_first);
    pkt
}

fn wrap_e2e_feedback(
    from_peer_id: PeerId,
    to_peer_id: PeerId,
    latency_first: bool,
    fb: FecFeedback,
) -> ZCPacket {
    let mut payload = [0u8; E2E_FEEDBACK_SIZE];
    payload[..8].copy_from_slice(&fb.acked_highest.to_le_bytes());
    payload[8..10].copy_from_slice(&fb.loss_permille.min(1000).to_le_bytes());
    payload[10] = fb.max_burst;
    payload[11] = fb.sample_count;
    let mut pkt = ZCPacket::new_with_payload(&payload);
    pkt.fill_peer_manager_hdr(from_peer_id, to_peer_id, PacketType::FecFeedback as u8);
    pkt.mut_peer_manager_header()
        .unwrap()
        .set_latency_first(latency_first);
    pkt
}

fn parse_e2e_feedback(payload: &[u8]) -> Option<FecFeedback> {
    if payload.len() != E2E_FEEDBACK_SIZE {
        return None;
    }
    let acked_highest = u64::from_le_bytes(payload[..8].try_into().ok()?);
    let loss_permille = u16::from_le_bytes(payload[8..10].try_into().ok()?);
    if loss_permille > 1000 {
        return None;
    }
    Some(FecFeedback {
        acked_highest,
        loss_permille,
        max_burst: payload[10],
        sample_count: payload[11],
    })
}

fn restore_inner_packet(
    from_peer_id: PeerId,
    to_peer_id: PeerId,
    forward_counter: u8,
    body: &[u8],
) -> Option<ZCPacket> {
    if !e2e_eligible_inner(body) {
        return None;
    }
    let inner_type = body[0];
    let inner_flags = body[1] & !ENCRYPTED_FLAG_BIT;
    let inner_len = u16::from_le_bytes([body[2], body[3]]) as u32;
    let inner_payload = &body[E2E_INNER_META_SIZE..];
    let mut pkt = ZCPacket::new_with_payload(inner_payload);
    pkt.fill_peer_manager_hdr(from_peer_id, to_peer_id, inner_type);
    let hdr = pkt.mut_peer_manager_header()?;
    hdr.flags = inner_flags;
    hdr.forward_counter = forward_counter;
    hdr.len.set(inner_len);
    Some(pkt)
}

struct PeerE2eRx {
    decoder: Decoder,
    delivered: DeliveryWindow,
    loss_tracker: LossTracker,
    last_activity: Option<Instant>,
}

impl PeerE2eRx {
    fn new() -> Self {
        Self {
            decoder: Decoder::with_validator(
                MAX_E2E_SYMBOL_SIZE,
                E2E_INNER_META_SIZE,
                e2e_eligible_inner,
            ),
            delivered: DeliveryWindow::new(),
            loss_tracker: LossTracker::default(),
            last_activity: None,
        }
    }
}

struct PeerE2eState {
    tx: Option<Tx>,
    rx: Option<PeerE2eRx>,
    last_latency_first: bool,
    last_activity: Instant,
}

impl PeerE2eState {
    fn new(now: Instant) -> Self {
        Self {
            tx: None,
            rx: None,
            last_latency_first: false,
            last_activity: now,
        }
    }
}

#[derive(Default)]
struct E2eFecAtomicStats {
    tx_sources: AtomicU64,
    tx_repairs: AtomicU64,
    rx_sources: AtomicU64,
    rx_repairs: AtomicU64,
    recovered: AtomicU64,
    duplicates: AtomicU64,
    invalid_packets: AtomicU64,
    feedback_tx: AtomicU64,
    feedback_rx: AtomicU64,
}

#[cfg(test)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct E2eFecStatsSnapshot {
    pub tx_sources: u64,
    pub tx_repairs: u64,
    pub rx_sources: u64,
    pub rx_repairs: u64,
    pub recovered: u64,
    pub duplicates: u64,
    pub invalid_packets: u64,
    pub feedback_tx: u64,
    pub feedback_rx: u64,
}

pub(crate) struct E2eRxOutcome {
    pub delivered: Vec<ZCPacket>,
    pub feedback: Option<ZCPacket>,
}

impl E2eRxOutcome {
    fn empty() -> Self {
        Self {
            delivered: Vec::new(),
            feedback: None,
        }
    }
}

pub(crate) struct E2eFecManager {
    my_peer_id: PeerId,
    enabled: bool,
    encode_kcp: bool,
    encode_quic: bool,
    peers: DashMap<PeerId, Arc<Mutex<PeerE2eState>>>,
    metrics: Option<PeerConnFecMetrics>,
    stats: E2eFecAtomicStats,
    tx_wake: Notify,
    #[cfg(test)]
    allow_non_udp_for_test: std::sync::atomic::AtomicBool,
}

impl E2eFecManager {
    pub(crate) fn new(
        my_peer_id: PeerId,
        flags: &Flags,
        stats_manager: Option<&StatsManager>,
        network_name: String,
    ) -> Self {
        let metrics = stats_manager.map(|sm| PeerConnFecMetrics::new(sm, network_name));
        Self {
            my_peer_id,
            enabled: flags.enable_udp_fec,
            encode_kcp: flags.enable_udp_fec_kcp,
            encode_quic: flags.enable_udp_fec_quic,
            peers: DashMap::with_shard_amount(small_map_shard_amount()),
            metrics,
            stats: E2eFecAtomicStats::default(),
            tx_wake: Notify::new(),
            #[cfg(test)]
            allow_non_udp_for_test: std::sync::atomic::AtomicBool::new(false),
        }
    }

    #[cfg(test)]
    pub(crate) fn set_allow_non_udp_for_test(&self, allow: bool) {
        self.allow_non_udp_for_test.store(allow, Ordering::Relaxed);
    }

    #[cfg(test)]
    pub(crate) fn allows_non_udp_for_test(&self) -> bool {
        self.allow_non_udp_for_test.load(Ordering::Relaxed)
    }

    pub(crate) fn wake_notifier(&self) -> &Notify {
        &self.tx_wake
    }

    #[cfg(test)]
    pub(crate) fn stats_snapshot(&self) -> E2eFecStatsSnapshot {
        E2eFecStatsSnapshot {
            tx_sources: self.stats.tx_sources.load(Ordering::Relaxed),
            tx_repairs: self.stats.tx_repairs.load(Ordering::Relaxed),
            rx_sources: self.stats.rx_sources.load(Ordering::Relaxed),
            rx_repairs: self.stats.rx_repairs.load(Ordering::Relaxed),
            recovered: self.stats.recovered.load(Ordering::Relaxed),
            duplicates: self.stats.duplicates.load(Ordering::Relaxed),
            invalid_packets: self.stats.invalid_packets.load(Ordering::Relaxed),
            feedback_tx: self.stats.feedback_tx.load(Ordering::Relaxed),
            feedback_rx: self.stats.feedback_rx.load(Ordering::Relaxed),
        }
    }

    #[cfg(test)]
    pub(crate) fn peer_state_count(&self) -> usize {
        self.peers.len()
    }

    pub(crate) fn remove_peer(&self, peer_id: PeerId) {
        if self.peers.remove(&peer_id).is_some() {
            shrink_dashmap(&self.peers, None);
        }
    }

    pub(crate) fn can_encode(&self, packet: &ZCPacket) -> bool {
        if !self.enabled {
            return false;
        }
        let Some(hdr) = packet.peer_manager_header() else {
            return false;
        };
        if hdr.is_encrypted() {
            return false;
        }
        let kind = hdr.packet_type;
        let eligible_kind = kind == PacketType::Data as u8
            || (self.encode_kcp
                && (kind == PacketType::KcpSrc as u8 || kind == PacketType::KcpDst as u8))
            || (self.encode_quic
                && (kind == PacketType::QuicSrc as u8 || kind == PacketType::QuicDst as u8));
        if !eligible_kind {
            return false;
        }
        let inner_len = hdr.len.get();
        let body_len = E2E_INNER_META_SIZE + packet.payload().len();
        inner_len <= u16::MAX as u32
            && body_len <= u16::MAX as usize
            && body_len + 2 <= MAX_E2E_SYMBOL_SIZE
    }

    fn get_or_create_peer(&self, peer_id: PeerId, now: Instant) -> Arc<Mutex<PeerE2eState>> {
        if let Some(entry) = self.peers.get(&peer_id) {
            return entry.value().clone();
        }
        self.peers
            .entry(peer_id)
            .or_insert_with(|| Arc::new(Mutex::new(PeerE2eState::new(now))))
            .value()
            .clone()
    }

    /// 对已完成压缩且尚未加密的内层包执行端到端 FEC 封装，返回 `[FecSource, ...即时 FecRepair]`。
    /// 若不可编码返回 `None`，调用方直接按普通包发送。
    pub(crate) fn encode_tx(
        &self,
        dst_peer_id: PeerId,
        packet: &ZCPacket,
        now: Instant,
    ) -> Option<Vec<ZCPacket>> {
        if dst_peer_id == self.my_peer_id || !self.can_encode(packet) {
            return None;
        }
        let hdr = packet.peer_manager_header()?;
        let inner_type = hdr.packet_type;
        let inner_flags = hdr.flags & !ENCRYPTED_FLAG_BIT;
        let inner_len = hdr.len.get() as u16;
        let latency_first = hdr.is_latency_first();
        let payload = packet.payload();

        let mut body = Vec::with_capacity(E2E_INNER_META_SIZE + payload.len());
        body.push(inner_type);
        body.push(inner_flags);
        body.extend_from_slice(&inner_len.to_le_bytes());
        body.extend_from_slice(payload);

        let peer_state = self.get_or_create_peer(dst_peer_id, now);
        let (source_pkt, repairs, should_wake) = {
            let mut state = peer_state.lock();
            state.last_activity = now;
            state.last_latency_first = latency_first;
            let tx = state.tx.get_or_insert_with(|| Tx::new(MAX_E2E_SYMBOL_SIZE));
            let prev_deadline = tx.deadline();
            let id = tx.next_source_id(body.len())?;
            let source_pkt =
                wrap_e2e_source(self.my_peer_id, dst_peer_id, latency_first, id, &body);
            tx.accepted(id, &body, now);
            let raw_repairs = tx.take_raw_repairs(now);
            let next_deadline = tx.deadline();
            let should_wake = match (prev_deadline, next_deadline) {
                (None, Some(_)) => true,
                (Some(prev), Some(next)) if next < prev => true,
                _ => false,
            };
            (source_pkt, raw_repairs, should_wake)
        };

        if should_wake {
            self.tx_wake.notify_one();
        }

        self.stats.tx_sources.fetch_add(1, Ordering::Relaxed);
        if let Some(metrics) = &self.metrics {
            metrics.tx_sources.inc();
            metrics.tx_source_bytes.add(source_pkt.payload_len() as u64);
        }

        let mut out = Vec::with_capacity(1 + repairs.len());
        out.push(source_pkt);
        for repair in repairs {
            let repair_pkt = wrap_e2e_repair(
                self.my_peer_id,
                dst_peer_id,
                latency_first,
                repair.first_id,
                repair.count,
                repair.repair_idx,
                &repair.symbol,
            );
            self.stats.tx_repairs.fetch_add(1, Ordering::Relaxed);
            if let Some(metrics) = &self.metrics {
                metrics.tx_repairs.inc();
                metrics.tx_repair_bytes.add(repair_pkt.payload_len() as u64);
            }
            out.push(repair_pkt);
        }
        Some(out)
    }

    /// 扫描所有活跃对端，吐出到期的尾包修复帧，并顺带清理空闲超时对端状态。
    pub(crate) fn take_due_repairs(
        &self,
        now: Instant,
    ) -> (Vec<(PeerId, ZCPacket)>, Option<Instant>) {
        let mut due_repairs = Vec::new();
        let mut earliest: Option<Instant> = None;
        let mut stale_peers = Vec::new();

        for entry in self.peers.iter() {
            let peer_id = *entry.key();
            let peer_state = entry.value().clone();
            let mut state = peer_state.lock();
            let latency_first = state.last_latency_first;

            let mut active = false;
            if let Some(tx) = state.tx.as_mut() {
                let raw_repairs = tx.take_raw_repairs(now);
                for repair in raw_repairs {
                    let repair_pkt = wrap_e2e_repair(
                        self.my_peer_id,
                        peer_id,
                        latency_first,
                        repair.first_id,
                        repair.count,
                        repair.repair_idx,
                        &repair.symbol,
                    );
                    self.stats.tx_repairs.fetch_add(1, Ordering::Relaxed);
                    if let Some(metrics) = &self.metrics {
                        metrics.tx_repairs.inc();
                        metrics.tx_repair_bytes.add(repair_pkt.payload_len() as u64);
                    }
                    due_repairs.push((peer_id, repair_pkt));
                }
                if let Some(dl) = tx.deadline() {
                    active = true;
                    earliest = Some(earliest.map_or(dl, |cur| cur.min(dl)));
                }
            }
            if let Some(rx) = state.rx.as_mut() {
                rx.decoder.expire(now);
                if let Some(dl) = rx.decoder.deadline() {
                    active = true;
                    earliest = Some(earliest.map_or(dl, |cur| cur.min(dl)));
                }
            }
            if !active && now.saturating_duration_since(state.last_activity) >= PEER_IDLE_TIMEOUT {
                stale_peers.push(peer_id);
            }
        }

        if !stale_peers.is_empty() {
            for peer_id in stale_peers {
                self.peers.remove_if(&peer_id, |_, st| {
                    let guard = st.lock();
                    let tx_idle = guard.tx.as_ref().and_then(Tx::deadline).is_none();
                    let rx_idle = guard
                        .rx
                        .as_ref()
                        .and_then(|rx| rx.decoder.deadline())
                        .is_none();
                    tx_idle
                        && rx_idle
                        && now.saturating_duration_since(guard.last_activity) >= PEER_IDLE_TIMEOUT
                });
            }
            shrink_dashmap(&self.peers, None);
        }

        (due_repairs, earliest)
    }

    /// 接收端在外层 AEAD 解密完成后处理 `FecSource(23)` / `FecRepair(24)` / `FecFeedback(25)`。
    pub(crate) fn on_rx(
        &self,
        from_peer_id: PeerId,
        packet: ZCPacket,
        now: Instant,
    ) -> E2eRxOutcome {
        let Some(hdr) = packet.peer_manager_header() else {
            self.stats.invalid_packets.fetch_add(1, Ordering::Relaxed);
            return E2eRxOutcome::empty();
        };
        let packet_type = hdr.packet_type;
        let forward_counter = hdr.forward_counter;
        let latency_first = hdr.is_latency_first();
        let payload = packet.payload();

        if packet_type == PacketType::FecFeedback as u8 {
            let Some(fb) = parse_e2e_feedback(payload) else {
                self.stats.invalid_packets.fetch_add(1, Ordering::Relaxed);
                return E2eRxOutcome::empty();
            };
            if let Some(entry) = self.peers.get(&from_peer_id) {
                let mut state = entry.value().lock();
                if let Some(tx) = state.tx.as_mut() {
                    tx.update_feedback(fb, now);
                    state.last_activity = now;
                }
            }
            self.stats.feedback_rx.fetch_add(1, Ordering::Relaxed);
            return E2eRxOutcome::empty();
        }

        let mut outcome = E2eRxOutcome::empty();

        if packet_type == PacketType::FecSource as u8 {
            if payload.len() < E2E_SOURCE_HEADER_SIZE {
                self.stats.invalid_packets.fetch_add(1, Ordering::Relaxed);
                return outcome;
            }
            let id = u64::from_le_bytes(payload[..8].try_into().unwrap());
            let body = &payload[8..];
            if id == u64::MAX || body.len() + 2 > MAX_E2E_SYMBOL_SIZE || !e2e_eligible_inner(body) {
                self.stats.invalid_packets.fetch_add(1, Ordering::Relaxed);
                return outcome;
            }

            self.stats.rx_sources.fetch_add(1, Ordering::Relaxed);
            if let Some(metrics) = &self.metrics {
                metrics.rx_sources.inc();
                metrics.rx_source_bytes.add(payload.len() as u64);
            }

            let peer_state = self.get_or_create_peer(from_peer_id, now);
            let mut state = peer_state.lock();
            let PeerE2eState {
                rx: rx_slot,
                last_activity,
                ..
            } = &mut *state;
            let rx = rx_slot.get_or_insert_with(PeerE2eRx::new);
            rx.decoder.expire(now);

            if rx.delivered.is_below_window(id)
                && rx.last_activity.is_some_and(|last| {
                    now.saturating_duration_since(last) > codec::RECOVERY_LIFETIME
                })
            {
                *rx = PeerE2eRx::new();
            }

            if rx.delivered.contains(id) {
                self.stats.duplicates.fetch_add(1, Ordering::Relaxed);
                return outcome;
            }
            *last_activity = now;
            rx.last_activity = Some(now);
            rx.delivered.insert(id);
            if let Some(restored) =
                restore_inner_packet(from_peer_id, self.my_peer_id, forward_counter, body)
            {
                outcome.delivered.push(restored);
            }
            rx.decoder.source(id, body, now);
            while let Some((rec_id, rec_body, _)) = rx.decoder.take_recovered() {
                if rx.delivered.insert(rec_id)
                    && let Some(restored) = restore_inner_packet(
                        from_peer_id,
                        self.my_peer_id,
                        forward_counter,
                        rec_body,
                    )
                {
                    self.stats.recovered.fetch_add(1, Ordering::Relaxed);
                    if let Some(metrics) = &self.metrics {
                        metrics.recovered.inc();
                    }
                    outcome.delivered.push(restored);
                }
            }
            if let Some(fb) = rx.loss_tracker.record(id, now) {
                outcome.feedback = Some(wrap_e2e_feedback(
                    self.my_peer_id,
                    from_peer_id,
                    latency_first,
                    fb,
                ));
                self.stats.feedback_tx.fetch_add(1, Ordering::Relaxed);
            }
            return outcome;
        }

        if packet_type == PacketType::FecRepair as u8 {
            if payload.len() < E2E_REPAIR_HEADER_SIZE + E2E_INNER_META_SIZE + 2 {
                self.stats.invalid_packets.fetch_add(1, Ordering::Relaxed);
                return outcome;
            }
            let first_id = u64::from_le_bytes(payload[..8].try_into().unwrap());
            let count = usize::from(payload[8]);
            let reserved = payload[9];
            let repair_idx = u32::from_le_bytes(payload[10..14].try_into().unwrap());
            let symbol = &payload[E2E_REPAIR_HEADER_SIZE..];
            if reserved != 0
                || !(1..=codec::WINDOW).contains(&count)
                || first_id.checked_add(count as u64).is_none()
                || symbol.len() > MAX_E2E_SYMBOL_SIZE
            {
                self.stats.invalid_packets.fetch_add(1, Ordering::Relaxed);
                return outcome;
            }

            self.stats.rx_repairs.fetch_add(1, Ordering::Relaxed);
            if let Some(metrics) = &self.metrics {
                metrics.rx_repairs.inc();
                metrics.rx_repair_bytes.add(payload.len() as u64);
            }

            let peer_state = self.get_or_create_peer(from_peer_id, now);
            let mut state = peer_state.lock();
            let PeerE2eState {
                rx: rx_slot,
                last_activity,
                ..
            } = &mut *state;
            let rx = rx_slot.get_or_insert_with(PeerE2eRx::new);
            rx.decoder.expire(now);

            let last_id = first_id + (count - 1) as u64;
            if (first_id..=last_id).all(|id| rx.delivered.contains(id)) {
                return outcome;
            }

            rx.decoder.repair(first_id, count, repair_idx, symbol, now);
            while let Some((rec_id, rec_body, _)) = rx.decoder.take_recovered() {
                if rx.delivered.insert(rec_id)
                    && let Some(restored) = restore_inner_packet(
                        from_peer_id,
                        self.my_peer_id,
                        forward_counter,
                        rec_body,
                    )
                {
                    self.stats.recovered.fetch_add(1, Ordering::Relaxed);
                    if let Some(metrics) = &self.metrics {
                        metrics.recovered.inc();
                    }
                    outcome.delivered.push(restored);
                }
            }
            if !outcome.delivered.is_empty() || rx.decoder.deadline().is_some() {
                *last_activity = now;
                rx.last_activity = Some(now);
            }
            return outcome;
        }

        self.stats.invalid_packets.fetch_add(1, Ordering::Relaxed);
        outcome
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn enabled_flags() -> Flags {
        Flags {
            enable_udp_fec: true,
            ..Default::default()
        }
    }

    fn make_data_packet(
        from: PeerId,
        to: PeerId,
        payload: &[u8],
        compressed: bool,
        orig_len: u32,
    ) -> ZCPacket {
        let mut pkt = ZCPacket::new_with_payload(payload);
        pkt.fill_peer_manager_hdr(from, to, PacketType::Data as u8);
        let hdr = pkt.mut_peer_manager_header().unwrap();
        hdr.set_compressed(compressed);
        hdr.set_exit_node(true);
        hdr.len.set(orig_len);
        pkt
    }

    #[test]
    fn roundtrip_and_erasure_recovery_preserves_compressed_metadata() {
        let tx_mgr = E2eFecManager::new(100, &enabled_flags(), None, "net".to_owned());
        let rx_mgr = E2eFecManager::new(200, &enabled_flags(), None, "net".to_owned());
        let start = Instant::now();

        let mut sent_payloads = Vec::new();
        let mut wire_packets = Vec::new();
        for i in 0..10u8 {
            let payload = vec![i.wrapping_mul(17).wrapping_add(3); 80 + usize::from(i) * 5];
            let orig_len = (payload.len() as u32) + 40;
            let pkt = make_data_packet(100, 200, &payload, i % 2 == 0, orig_len);
            sent_payloads.push((payload, i % 2 == 0, orig_len));
            let encoded = tx_mgr
                .encode_tx(200, &pkt, start + Duration::from_millis(u64::from(i)))
                .unwrap();
            wire_packets.extend(encoded);
        }
        let (tail_repairs, _) = tx_mgr.take_due_repairs(start + Duration::from_millis(50));
        for (_, rp) in tail_repairs {
            wire_packets.push(rp);
        }

        // Drop source packets #2 and #7 (20% loss inside 10-packet window) and verify 100% recovery.
        let mut source_idx = 0usize;
        let mut delivered = Vec::new();
        for pkt in wire_packets {
            let ptype = pkt.peer_manager_header().unwrap().packet_type;
            if ptype == PacketType::FecSource as u8 {
                let idx = source_idx;
                source_idx += 1;
                if idx == 2 || idx == 7 {
                    continue;
                }
            }
            let outcome = rx_mgr.on_rx(100, pkt, start + Duration::from_millis(60));
            delivered.extend(outcome.delivered);
        }

        assert_eq!(delivered.len(), 10);
        let stats = rx_mgr.stats_snapshot();
        assert_eq!(stats.recovered, 2);
        assert_eq!(stats.invalid_packets, 0);

        for (expected_payload, expected_comp, expected_orig_len) in &sent_payloads {
            let found = delivered
                .iter()
                .find(|pkt| pkt.payload() == expected_payload.as_slice());
            let pkt = found.expect("missing recovered or delivered packet");
            let hdr = pkt.peer_manager_header().unwrap();
            assert_eq!(hdr.from_peer_id.get(), 100);
            assert_eq!(hdr.to_peer_id.get(), 200);
            assert_eq!(hdr.packet_type, PacketType::Data as u8);
            assert_eq!(hdr.is_compressed(), *expected_comp);
            assert!(hdr.is_exit_node());
            assert_eq!(hdr.len.get(), *expected_orig_len);
        }
    }

    #[test]
    fn adaptive_feedback_roundtrip_and_idle_eviction() {
        let tx_mgr = E2eFecManager::new(100, &enabled_flags(), None, "net".to_owned());
        let rx_mgr = E2eFecManager::new(200, &enabled_flags(), None, "net".to_owned());
        let start = Instant::now();

        let mut feedback_sent = 0usize;
        for i in 0..40u64 {
            let now = start + Duration::from_millis(i * 4);
            let pkt = make_data_packet(100, 200, &[i as u8; 64], false, 64);
            let frames = tx_mgr.encode_tx(200, &pkt, now).unwrap();
            for frame in frames {
                // Simulate 10% loss on source packets
                if frame.peer_manager_header().unwrap().packet_type == PacketType::FecSource as u8
                    && i % 10 == 5
                {
                    continue;
                }
                let out = rx_mgr.on_rx(100, frame, now);
                if let Some(fb) = out.feedback {
                    assert_eq!(
                        fb.peer_manager_header().unwrap().packet_type,
                        PacketType::FecFeedback as u8
                    );
                    feedback_sent += 1;
                    let _ = tx_mgr.on_rx(200, fb, now);
                }
            }
        }
        assert!(feedback_sent > 0);
        assert_eq!(tx_mgr.stats_snapshot().feedback_rx as usize, feedback_sent);
        assert_eq!(tx_mgr.peer_state_count(), 1);

        // Flush remaining repairs & expire beyond idle timeout -> peer state evicted cleanly.
        let _ = tx_mgr.take_due_repairs(start + Duration::from_secs(2));
        let _ = tx_mgr.take_due_repairs(start + Duration::from_secs(70));
        assert_eq!(tx_mgr.peer_state_count(), 0);
    }

    #[test]
    fn duplicate_and_malformed_frames_are_safely_ignored() {
        let tx_mgr = E2eFecManager::new(100, &enabled_flags(), None, "net".to_owned());
        let rx_mgr = E2eFecManager::new(200, &enabled_flags(), None, "net".to_owned());
        let now = Instant::now();

        let pkt = make_data_packet(100, 200, b"hello e2e fec", false, 13);
        let frames = tx_mgr.encode_tx(200, &pkt, now).unwrap();
        let src = frames[0].clone();

        let first = rx_mgr.on_rx(100, src.clone(), now);
        assert_eq!(first.delivered.len(), 1);
        let dup = rx_mgr.on_rx(100, src, now);
        assert!(dup.delivered.is_empty());
        assert_eq!(rx_mgr.stats_snapshot().duplicates, 1);

        // Malformed short source/repair/feedback
        let mut bad = ZCPacket::new_with_payload(&[1, 2, 3]);
        bad.fill_peer_manager_hdr(100, 200, PacketType::FecSource as u8);
        assert!(rx_mgr.on_rx(100, bad, now).delivered.is_empty());
        assert_eq!(rx_mgr.stats_snapshot().invalid_packets, 1);
    }

    #[test]
    fn e2e_fec_resets_rx_after_sender_seq_reset_and_idle() {
        let tx_mgr = E2eFecManager::new(100, &enabled_flags(), None, "net".to_owned());
        let rx_mgr = E2eFecManager::new(200, &enabled_flags(), None, "net".to_owned());
        let start = Instant::now();

        // Advance receiver delivery window past 1024 so sequence 0 falls below window.
        let mut first_src = None;
        for i in 0..1100u64 {
            let now = start + Duration::from_micros(i * 100);
            let pkt = make_data_packet(100, 200, &(i as u32).to_le_bytes(), false, 4);
            let frames = tx_mgr.encode_tx(200, &pkt, now).unwrap();
            if i == 0 {
                first_src = Some(frames[0].clone());
            }
            let out = rx_mgr.on_rx(100, frames[0].clone(), now);
            assert_eq!(out.delivered.len(), 1);
        }
        let t_last_rx = start + Duration::from_micros(1099 * 100);

        // Stale packet below window within RECOVERY_LIFETIME must still be dropped as duplicate.
        let stale = rx_mgr.on_rx(
            100,
            first_src.unwrap(),
            t_last_rx + Duration::from_millis(50),
        );
        assert!(stale.delivered.is_empty());
        assert_eq!(rx_mgr.stats_snapshot().duplicates, 1);

        // Reverse-direction TX on rx_mgr must not mask RX idle for seq-reset detection.
        let outbound = make_data_packet(200, 100, b"reverse-tx", false, 10);
        let _ = rx_mgr.encode_tx(100, &outbound, t_last_rx + Duration::from_millis(200));

        // Peer 100 restarts (TX seq resets to 0) after RX idle > RECOVERY_LIFETIME.
        let restarted_tx = E2eFecManager::new(100, &enabled_flags(), None, "net".to_owned());
        let t_resume = t_last_rx + codec::RECOVERY_LIFETIME + Duration::from_millis(50);
        let mut wire_packets = Vec::new();
        for i in 0..10u8 {
            let payload = vec![0xA0 + i; 48];
            let pkt = make_data_packet(100, 200, &payload, false, 48);
            wire_packets.extend(
                restarted_tx
                    .encode_tx(200, &pkt, t_resume + Duration::from_millis(u64::from(i)))
                    .unwrap(),
            );
        }
        let (tail_repairs, _) = restarted_tx.take_due_repairs(t_resume + Duration::from_millis(50));
        for (_, rp) in tail_repairs {
            wire_packets.push(rp);
        }

        // Drop restarted source #3 to verify both immediate delivery and fresh FEC recovery.
        let mut src_idx = 0usize;
        let mut resumed_delivered = Vec::new();
        for frame in wire_packets {
            if frame.peer_manager_header().unwrap().packet_type == PacketType::FecSource as u8 {
                let idx = src_idx;
                src_idx += 1;
                if idx == 3 {
                    continue;
                }
            }
            let out = rx_mgr.on_rx(100, frame, t_resume + Duration::from_millis(60));
            resumed_delivered.extend(out.delivered);
        }
        assert_eq!(resumed_delivered.len(), 10);
        assert_eq!(rx_mgr.stats_snapshot().recovered, 1);
    }

    #[test]
    fn dropped_duplicate_and_stale_frames_do_not_refresh_last_activity() {
        let tx_mgr = E2eFecManager::new(100, &enabled_flags(), None, "net".to_owned());
        let rx_mgr = E2eFecManager::new(200, &enabled_flags(), None, "net".to_owned());
        let t0 = Instant::now();

        let pkt = make_data_packet(100, 200, b"initial-packet", false, 14);
        let frames = tx_mgr.encode_tx(200, &pkt, t0).unwrap();
        let src = frames[0].clone();
        let (tail_repairs, _) = tx_mgr.take_due_repairs(t0 + Duration::from_millis(30));
        let repair = tail_repairs[0].1.clone();

        let first = rx_mgr.on_rx(100, src.clone(), t0);
        assert_eq!(first.delivered.len(), 1);
        assert_eq!(rx_mgr.peer_state_count(), 1);

        // Expire decoder slot first so only last_activity governs idle eviction.
        let _ = rx_mgr.take_due_repairs(t0 + Duration::from_secs(1));
        assert_eq!(rx_mgr.peer_state_count(), 1);

        // Replayed duplicates and already-delivered repairs must not extend last_activity.
        let dup1 = rx_mgr.on_rx(100, src.clone(), t0 + Duration::from_secs(25));
        assert!(dup1.delivered.is_empty());
        let dup2 = rx_mgr.on_rx(100, src, t0 + Duration::from_secs(45));
        assert!(dup2.delivered.is_empty());
        let stale_rep = rx_mgr.on_rx(100, repair, t0 + Duration::from_secs(50));
        assert!(stale_rep.delivered.is_empty());
        assert_eq!(rx_mgr.stats_snapshot().duplicates, 2);

        // At t0 + PEER_IDLE_TIMEOUT, idle sweep must evict the peer state cleanly.
        let _ = rx_mgr.take_due_repairs(t0 + PEER_IDLE_TIMEOUT);
        assert_eq!(rx_mgr.peer_state_count(), 0);
    }
}
