use std::{
    net::Ipv6Addr,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};

use arc_swap::ArcSwapOption;
use crossbeam_utils::atomic::AtomicCell;
use dashmap::{DashMap, DashSet};
use parking_lot::{Mutex, RwLock};

use tokio::{select, sync::mpsc};

use tracing::Instrument;

use super::{
    peer_conn::{PeerConn, PeerConnId},
    peer_flow::FlowBindings,
};
use crate::peers::{
    PacketRecvChan,
    context::{ArcPeerContext, PeerEvent},
    util::shrink_dashmap,
};
use crate::{
    config::PeerId,
    foundation::small_map_shard_amount,
    packet::{FlowHash, ZCPacket},
    peers::error::Error,
    proto::{core_peer::peer::PeerConnInfo, peer_rpc::PeerIdentityType},
};
use tokio_util::task::AbortOnDropHandle;

type ArcPeerConn = Arc<PeerConn>;
type ConnMap = Arc<DashMap<PeerConnId, ArcPeerConn>>;

const PATH_SWITCH_MIN_HYSTERESIS_US: u64 = 5_000;

/// 综合路径代价（微秒），同时考虑 RTT、EWMA 抖动（2 倍权重）以及线性+二次丢包惩罚。
/// 当 `jitter_us == 0 && loss_rate_pct == 0` 时退化为纯 `latency_us`。
pub(crate) fn effective_path_cost_us(latency_us: u64, jitter_us: u64, loss_rate_pct: u32) -> u64 {
    let loss = u64::from(loss_rate_pct.min(100));
    let loss_penalty_us = loss
        .saturating_mul(5_000)
        .saturating_add(loss.saturating_mul(loss).saturating_mul(250));
    let jitter_penalty_us = jitter_us.saturating_mul(2);
    latency_us
        .saturating_add(jitter_penalty_us)
        .saturating_add(loss_penalty_us)
}

fn conn_selection_key(conn: &PeerConn) -> (u8, u64) {
    let latency = conn.get_stats().latency_us;
    let cost = if latency > 0 {
        effective_path_cost_us(
            latency,
            u64::from(conn.get_jitter_us()),
            conn.get_loss_rate_pct(),
        )
    } else {
        0
    };
    (
        if latency > 0 {
            0
        } else if conn.is_hole_punched() {
            // 打洞连接在测得 RTT 前优先选择常规连接。
            2
        } else {
            1
        },
        cost,
    )
}

pub(crate) fn is_on_link_ula(remote: Ipv6Addr, local_prefixes: &[(Ipv6Addr, u8)]) -> bool {
    if !remote.is_unique_local() {
        return false;
    }
    let remote_bits = u128::from(remote);
    local_prefixes.iter().any(|&(prefix_ip, prefix_len)| {
        if !prefix_ip.is_unique_local() || !(1..=128).contains(&prefix_len) {
            return false;
        }
        let shift = 128 - u32::from(prefix_len);
        (remote_bits >> shift) == (u128::from(prefix_ip) >> shift)
    })
}

#[cfg(test)]
fn preferred_conn_sort_key(
    latency_us: u64,
    is_hole_punched: bool,
    is_ipv6: bool,
    confirmed: bool,
) -> (u8, u64) {
    preferred_conn_sort_key_with_scope(latency_us, is_hole_punched, is_ipv6, false, confirmed)
}

fn preferred_conn_sort_key_with_scope(
    latency_us: u64,
    is_hole_punched: bool,
    is_ipv6: bool,
    is_ula: bool,
    confirmed: bool,
) -> (u8, u64) {
    let rank = match (confirmed, is_ipv6, is_ula, is_hole_punched) {
        (true, true, false, _) => 0,
        (true, true, true, _) => 1,
        (true, false, _, _) => 2,
        (false, _, _, false) => 3,
        (false, _, _, true) => 4,
    };
    (rank, latency_us)
}

fn preferred_key(conn: &PeerConn) -> (u8, u64) {
    let cost = effective_path_cost_us(
        conn.get_stats().latency_us,
        u64::from(conn.get_jitter_us()),
        conn.get_loss_rate_pct(),
    );
    let remote_v6 = conn.remote_ipv6_addr();
    preferred_conn_sort_key_with_scope(
        cost,
        conn.is_hole_punched(),
        remote_v6.is_some(),
        remote_v6.is_some_and(|ip| ip.is_unique_local()),
        conn.has_confirmed_liveness(),
    )
}

fn compute_live_conn_flags(conns: &ConnMap) -> (bool, bool) {
    let mut has_live = false;
    let mut all_gso = true;
    let mut all_cleartext_tls = true;
    for entry in conns.iter() {
        let conn = entry.value();
        if conn.is_closed() {
            continue;
        }
        has_live = true;
        if !conn.supports_tunnel_gso() {
            all_gso = false;
        }
        if !conn.supports_cleartext_on_tls() {
            all_cleartext_tls = false;
        }
        if !all_gso && !all_cleartext_tls {
            break;
        }
    }
    (has_live && all_gso, has_live && all_cleartext_tls)
}

pub struct Peer {
    pub peer_node_id: PeerId,
    conns: ConnMap,
    context: ArcPeerContext,

    packet_recv_chan: PacketRecvChan,

    close_event_sender: mpsc::Sender<PeerConnId>,
    #[allow(dead_code)]
    close_event_listener: AbortOnDropHandle<()>,

    shutdown_notifier: Arc<tokio::sync::Notify>,

    default_conn: Arc<ArcSwapOption<PeerConn>>,
    default_conn_update_lock: Arc<Mutex<()>>,
    flow_bindings: Mutex<FlowBindings>,
    data_active: Arc<AtomicBool>,
    supports_header_comp: AtomicBool,
    supports_tunnel_gso: Arc<AtomicBool>,
    supports_cleartext_on_tls: Arc<AtomicBool>,
    peer_identity_type: Arc<AtomicCell<Option<PeerIdentityType>>>,
    connection_binding: Arc<RwLock<Option<Vec<u8>>>>,
    #[allow(dead_code)]
    default_conn_clear_task: AbortOnDropHandle<()>,
}

impl Peer {
    pub(crate) fn new(
        peer_node_id: PeerId,
        packet_recv_chan: PacketRecvChan,
        context: ArcPeerContext,
    ) -> Self {
        let conns: ConnMap = Arc::new(DashMap::with_shard_amount(small_map_shard_amount()));
        let (close_event_sender, mut close_event_receiver) = mpsc::channel(10);
        let shutdown_notifier = Arc::new(tokio::sync::Notify::new());
        let peer_identity_type = Arc::new(AtomicCell::new(None));
        let peer_identity_type_copy = peer_identity_type.clone();
        let connection_binding = Arc::new(RwLock::new(None));
        let connection_binding_copy = connection_binding.clone();
        let default_conn = Arc::new(ArcSwapOption::empty());
        let default_conn_update_lock = Arc::new(Mutex::new(()));
        let data_active = Arc::new(AtomicBool::new(false));
        let supports_tunnel_gso = Arc::new(AtomicBool::new(false));
        let supports_tunnel_gso_copy = supports_tunnel_gso.clone();
        let supports_cleartext_on_tls = Arc::new(AtomicBool::new(false));
        let supports_cleartext_on_tls_copy = supports_cleartext_on_tls.clone();
        let flow_bindings = Mutex::new(FlowBindings::default());

        let conns_copy = conns.clone();
        let shutdown_notifier_copy = shutdown_notifier.clone();
        let context_copy = context.clone();
        let default_conn_copy = default_conn.clone();
        let default_conn_update_lock_copy = default_conn_update_lock.clone();
        let close_event_listener = AbortOnDropHandle::new(tokio::spawn(
            async move {
                loop {
                    select! {
                        ret = close_event_receiver.recv() => {
                            if ret.is_none() {
                                break;
                            }
                            let ret = ret.unwrap();
                            tracing::warn!(
                                ?peer_node_id,
                                ?ret,
                                "notified that peer conn is closed",
                            );

                            let removed_conn = {
                                let _update_guard = default_conn_update_lock_copy.lock();
                                let removed_conn = conns_copy.remove(&ret);
                                if let Some((_, conn)) = removed_conn.as_ref() {
                                    let cached_conn = default_conn_copy.load();
                                    if cached_conn
                                        .as_ref()
                                        .is_some_and(|cached| Arc::ptr_eq(cached, conn))
                                    {
                                        default_conn_copy.store(None);
                                    }
                                }
                                let (gso_ok, cleartext_tls_ok) =
                                    compute_live_conn_flags(&conns_copy);
                                supports_tunnel_gso_copy.store(gso_ok, Ordering::Release);
                                supports_cleartext_on_tls_copy
                                    .store(cleartext_tls_ok, Ordering::Release);
                                removed_conn
                            };

                            if let Some((_, conn)) = removed_conn {
                                context_copy.issue_event(PeerEvent::PeerConnRemoved(
                                    conn.get_conn_info(),
                                ));
                                shrink_dashmap(&conns_copy, Some(4));
                                if conns_copy.is_empty() {
                                    peer_identity_type_copy.store(None);
                                    *connection_binding_copy.write() = None;
                                }
                            }
                        }

                        _ = shutdown_notifier_copy.notified() => {
                            close_event_receiver.close();
                            tracing::warn!(?peer_node_id, "peer close event listener notified");
                        }
                    }
                }
                tracing::info!("peer {} close event listener exit", peer_node_id);
            }
            .instrument(tracing::info_span!(
                "peer_close_event_listener",
                ?peer_node_id,
            )),
        ));

        let conns_copy = conns.clone();
        let default_conn_copy = default_conn.clone();
        let context_copy = context.clone();
        let default_conn_update_lock_copy = default_conn_update_lock.clone();
        let data_active_copy = data_active.clone();
        let default_conn_clear_task = AbortOnDropHandle::new(tokio::spawn(async move {
            loop {
                crate::foundation::time::sleep(Duration::from_secs(5)).await;
                if conns_copy.len() > 1 {
                    let flags = context_copy.flags();
                    if flags.enable_ipv6 && flags.prefer_ipv6 {
                        let _update_guard = default_conn_update_lock_copy.lock();
                        if let Some(current) = default_conn_copy.load_full() {
                            let current_rank = preferred_key(&current).0;
                            if current.is_closed()
                                || conns_copy.iter().any(|entry| {
                                    !entry.value().is_closed()
                                        && preferred_key(entry.value()).0 < current_rank
                                })
                            {
                                default_conn_copy.store(None);
                            }
                        }
                    } else {
                        let _update_guard = default_conn_update_lock_copy.lock();
                        if let Some(current) = default_conn_copy.load_full() {
                            let current_key = conn_selection_key(&current);
                            let hysteresis = (current_key.1 / 6).max(PATH_SWITCH_MIN_HYSTERESIS_US);
                            let should_switch = current.is_closed()
                                || conns_copy.iter().any(|entry| {
                                    let cand = entry.value();
                                    if cand.is_closed() || Arc::ptr_eq(cand, &current) {
                                        return false;
                                    }
                                    let cand_key = conn_selection_key(cand);
                                    cand_key.0 < current_key.0
                                        || (cand_key.0 == current_key.0
                                            && cand_key.1.saturating_add(hysteresis)
                                                < current_key.1)
                                });
                            if should_switch {
                                default_conn_copy.store(None);
                            }
                        }
                    }
                }
                let active = data_active_copy.swap(false, Ordering::Relaxed);
                let fast_ping = conns_copy.len() > 1 && active;
                for conn in conns_copy.iter() {
                    conn.fast_ping.store(fast_ping, Ordering::Relaxed);
                }
            }
        }));

        Peer {
            peer_node_id,
            conns,
            packet_recv_chan,
            context,

            close_event_sender,
            close_event_listener,

            shutdown_notifier,
            default_conn,
            default_conn_update_lock,
            flow_bindings,
            data_active,
            supports_header_comp: AtomicBool::new(false),
            supports_tunnel_gso,
            supports_cleartext_on_tls,
            peer_identity_type,
            connection_binding,
            default_conn_clear_task,
        }
    }

    pub async fn add_peer_conn(&self, mut conn: PeerConn) -> Result<(), Error> {
        let conn_identity_type = conn.get_peer_identity_type();
        let close_notifier = conn.get_close_notifier();
        let conn_info = conn.get_conn_info();
        let conn_pubkey = conn_info.noise_remote_static_pubkey.clone();
        {
            let mut binding = self.connection_binding.write();
            if let Some(peer_identity_type) = self.peer_identity_type.load()
                && peer_identity_type != conn_identity_type
                && !(peer_identity_type == PeerIdentityType::SharedNode
                    && conn_identity_type == PeerIdentityType::Admin
                    && conn_info.network_name == self.context.network_name()
                    && !conn_pubkey.is_empty())
            {
                return Err(Error::SecretKeyError(format!(
                    "peer identity type mismatch. peer: {:?}, conn: {:?}",
                    peer_identity_type, conn_identity_type
                )));
            }
            if let Some(existing) = binding.as_ref()
                && *existing != conn_pubkey
            {
                return Err(Error::SecretKeyError(format!(
                    "peer public key mismatch. peer_id: {}, existing_len: {}, new_len: {}",
                    self.peer_node_id,
                    existing.len(),
                    conn_pubkey.len()
                )));
            }
            conn.commit_session(&self.context)?;
            self.peer_identity_type.store(Some(conn_identity_type));
            *binding = Some(conn_pubkey);
        }

        conn.start_recv_loop(self.packet_recv_chan.clone()).await;
        conn.start_pingpong();
        if conn_info
            .features
            .iter()
            .any(|f| f == crate::packet::header_comp::HEADER_COMP_FEATURE)
        {
            self.supports_header_comp.store(true, Ordering::Release);
        }
        let conn = Arc::new(conn);
        let conn_gso = conn.supports_tunnel_gso();
        self.conns.insert(conn.get_conn_id(), conn);
        let (all_gso, all_cleartext_tls) = compute_live_conn_flags(&self.conns);
        self.supports_tunnel_gso.store(all_gso, Ordering::Release);
        self.supports_cleartext_on_tls
            .store(all_cleartext_tls, Ordering::Release);
        if conn_gso {
            tracing::info!(
                peer_id = self.peer_node_id,
                all_conns_gso = all_gso,
                "negotiated end-to-end 64 KiB tunnel-gso-v1 on stream connection"
            );
        }

        let close_event_sender = self.close_event_sender.clone();
        tokio::spawn(async move {
            let conn_id = close_notifier.get_conn_id();
            if let Some(mut waiter) = close_notifier.get_waiter().await {
                let _ = waiter.recv().await;
            }
            if let Err(e) = close_event_sender.send(conn_id).await {
                tracing::warn!(?conn_id, "failed to send close event: {}", e);
            }
        });

        self.context
            .issue_event(PeerEvent::PeerConnAdded(conn_info));
        Ok(())
    }

    fn select_conn(&self) -> Option<ArcPeerConn> {
        let _update_guard = self.default_conn_update_lock.lock();
        let flags = self.context.flags();
        if flags.enable_ipv6 && flags.prefer_ipv6 {
            let selected = self
                .conns
                .iter()
                .filter(|conn| !conn.value().is_closed())
                .min_by_key(|conn| (preferred_key(conn.value()), conn.key().as_u128()))
                .map(|conn| conn.value().clone());
            if let Some(current) = self.default_conn.load_full()
                && !current.is_closed()
                && selected
                    .as_ref()
                    .is_none_or(|next| preferred_key(&current).0 <= preferred_key(next).0)
            {
                // 保持同地址族内的健康连接，避免因轻微 RTT 波动或另一条 IPv6 连接引起流迁移。
                return Some(current);
            }
            self.default_conn.store(selected.clone());
            return selected;
        }
        if let Some(conn) = self.default_conn.load_full()
            && !conn.is_closed()
        {
            return Some(conn);
        }

        // 尚未测得 RTT 的路径可用于启动与恢复，但不能因为延迟初始为 0 而优先于已测量路径。
        let selected = self
            .conns
            .iter()
            .filter(|conn| !conn.is_closed())
            .min_by_key(|conn| conn_selection_key(conn.value()))
            .map(|conn| conn.value().clone());

        if let Some(conn) = selected.as_ref() {
            self.default_conn.store(Some(conn.clone()));
        }
        selected
    }

    /// Stripes distinct TCP/UDP flows across healthy same-tier parallel `reality://` connections
    /// so multiple kTLS sockets scale across CPU cores without single-socket `sk_lock` contention.
    fn select_parallel_reality_lane(&self, bucket: usize) -> Option<ArcPeerConn> {
        let flags = self.context.flags();
        let prefer_v6 = flags.enable_ipv6 && flags.prefer_ipv6;
        let overall_best = self
            .conns
            .iter()
            .filter(|entry| !entry.value().is_closed())
            .min_by_key(|entry| {
                let c = entry.value();
                if prefer_v6 {
                    (preferred_key(c), c.get_conn_id().as_u128())
                } else {
                    (conn_selection_key(c), c.get_conn_id().as_u128())
                }
            })?
            .value()
            .clone();
        if overall_best.tunnel_type() != Some("reality") {
            return None;
        }

        let mut candidates: Vec<ArcPeerConn> = self
            .conns
            .iter()
            .filter_map(|entry| {
                let conn = entry.value();
                (!conn.is_closed() && conn.tunnel_type() == Some("reality")).then(|| conn.clone())
            })
            .collect();
        if candidates.len() < 2 {
            return None;
        }

        let best = overall_best;
        let best_v6 = best.uses_ipv6_underlay();
        let best_loss = best.get_loss_rate_pct();
        let best_cost = conn_selection_key(&best).1;

        const PARALLEL_LANE_MAX_COST_DELTA_US: u64 = 50_000;
        candidates.retain(|c| {
            if prefer_v6 && c.uses_ipv6_underlay() != best_v6 {
                return false;
            }
            if c.get_loss_rate_pct() > best_loss.saturating_add(5) {
                return false;
            }
            let c_cost = conn_selection_key(c).1;
            if best_cost > 0
                && c_cost > 0
                && c_cost > best_cost.saturating_add(PARALLEL_LANE_MAX_COST_DELTA_US)
            {
                return false;
            }
            true
        });
        if candidates.len() < 2 {
            return None;
        }
        candidates.sort_unstable_by_key(|c| c.get_conn_id().as_u128());
        Some(candidates[bucket % candidates.len()].clone())
    }

    fn select_flow_conn(&self, flow_hash: FlowHash) -> Option<ArcPeerConn> {
        let mut flows = self.flow_bindings.lock();
        let bucket = flows.bucket(flow_hash);
        if let Some(binding) = flows.buckets.get_mut(&bucket)
            && binding.last_active.elapsed() < FlowBindings::IDLE_TIMEOUT
        {
            let bound = self
                .conns
                .get(&binding.conn_id)
                .map(|conn| conn.value().clone());
            if let Some(conn) = bound.filter(|conn| !conn.is_closed()) {
                binding.last_active = Instant::now();
                drop(flows);
                tracing::trace!(target: "vela_core::flow", ?flow_hash, peer_id = self.peer_node_id,
                    bucket, conn_id = ?conn.get_conn_id(), "reused flow binding");
                return Some(conn);
            }
        }
        let Some(conn) = self
            .select_parallel_reality_lane(bucket)
            .or_else(|| self.select_conn())
        else {
            drop(flows);
            tracing::trace!(target: "vela_core::flow", ?flow_hash, peer_id = self.peer_node_id,
                bucket, "no usable flow connection");
            return None;
        };
        // 哈希碰撞时复用该桶现有活跃绑定而非淘汰已有流，兼顾内存有界与负载下不迁移流。
        flows.bind(bucket, conn.get_conn_id(), Instant::now());
        drop(flows);
        tracing::trace!(target: "vela_core::flow", ?flow_hash, peer_id = self.peer_node_id,
            bucket, conn_id = ?conn.get_conn_id(), "created flow binding");
        Some(conn)
    }

    pub async fn send_msg(&self, msg: ZCPacket) -> Result<(), Error> {
        match self.try_send_msg(msg).await? {
            None => Ok(()),
            Some(_) => Err(Error::PeerNoConnectionError(self.peer_node_id)),
        }
    }

    pub(crate) fn pick_direct_conn_for_msg(&self, msg: &ZCPacket) -> Option<ArcPeerConn> {
        if let Some(key) = msg.flow_hash
            && self.conns.len() > 1
        {
            return self.select_flow_conn(key);
        }
        let default_conn = self.default_conn.load();
        if let Some(conn) = default_conn.as_ref()
            && !conn.is_closed()
        {
            return Some(conn.clone());
        }
        drop(default_conn);
        self.select_conn()
    }

    pub(crate) async fn send_msg_on_conn(
        &self,
        conn: &ArcPeerConn,
        msg: ZCPacket,
    ) -> Result<(), Error> {
        if crate::peers::traffic_metrics::data_packet_payload_len(&msg).is_some() {
            self.data_active.store(true, Ordering::Relaxed);
        }
        conn.send_msg(msg).await
    }

    /// 仅当没有可选的可用连接时返回未发送的原始报文。
    pub(crate) async fn try_send_msg(&self, msg: ZCPacket) -> Result<Option<ZCPacket>, Error> {
        let Some(conn) = self.pick_direct_conn_for_msg(&msg) else {
            return Ok(Some(msg));
        };
        self.send_msg_on_conn(&conn, msg).await?;
        Ok(None)
    }

    pub fn has_no_conns(&self) -> bool {
        self.conns.is_empty()
    }

    pub(crate) fn supports_header_comp(&self) -> bool {
        self.supports_header_comp.load(Ordering::Acquire)
    }

    pub(crate) fn supports_tunnel_gso(&self) -> bool {
        self.supports_tunnel_gso.load(Ordering::Acquire)
    }

    pub(crate) fn supports_cleartext_on_tls(&self) -> bool {
        self.supports_cleartext_on_tls.load(Ordering::Acquire)
    }

    pub(crate) fn conn_supports_cleartext_on_tls(&self, conn_id: PeerConnId) -> bool {
        self.conns
            .get(&conn_id)
            .is_some_and(|conn| conn.value().supports_cleartext_on_tls())
    }

    pub async fn close_peer_conn(&self, conn_id: &PeerConnId) -> Result<(), Error> {
        let has_key = self.conns.contains_key(conn_id);
        if !has_key {
            return Err(Error::NotFound);
        }
        let _ = self.close_event_sender.send(*conn_id).await;
        Ok(())
    }

    pub async fn list_peer_conns(&self) -> Vec<PeerConnInfo> {
        let mut conns = vec![];
        for conn in self.conns.iter() {
            // 先复制 Arc 再在迭代外读取连接信息，避免 DashMap 分片锁死锁。
            conns.push(conn.clone());
        }

        let mut ret = Vec::new();
        for conn in conns {
            let info = conn.get_conn_info();
            if !info.is_closed {
                ret.push(info);
            } else {
                let conn_id = info.conn_id.parse().unwrap();
                let _ = self.close_peer_conn(&conn_id).await;
            }
        }
        ret
    }

    pub fn has_live_conns(&self) -> bool {
        if self
            .default_conn
            .load()
            .as_ref()
            .is_some_and(|conn| !conn.is_closed())
        {
            return true;
        }
        self.conns.iter().any(|entry| !entry.value().is_closed())
    }

    pub fn has_directly_connected_conn(&self) -> bool {
        self.conns
            .iter()
            .any(|entry| !entry.value().is_closed() && !entry.value().is_hole_punched())
    }

    pub(crate) fn has_live_ipv6_connection(&self) -> bool {
        self.conns
            .iter()
            .any(|entry| !entry.value().is_closed() && entry.value().uses_ipv6_underlay())
    }

    pub fn has_preferred_ipv6_connection(&self, local_ula_prefixes: &[(Ipv6Addr, u8)]) -> bool {
        self.conns.iter().any(|entry| {
            let conn = entry.value();
            !conn.is_closed()
                && conn.remote_ipv6_addr().is_some_and(|ip| {
                    !ip.is_unique_local() || is_on_link_ula(ip, local_ula_prefixes)
                })
        })
    }

    pub(crate) fn active_conn_effective_pmtu(&self) -> Option<u16> {
        if let Some(conn) = self.default_conn.load().as_ref()
            && !conn.is_closed()
            && let Some(mtu) = conn.effective_pmtu()
        {
            return Some(mtu);
        }
        self.conns
            .iter()
            .filter(|entry| !entry.value().is_closed())
            .filter_map(|entry| entry.value().effective_pmtu())
            .min()
    }

    pub(crate) fn default_conn_is_udp(&self) -> bool {
        if let Some(conn) = self.default_conn.load().as_ref()
            && !conn.is_closed()
        {
            return conn.is_udp_tunnel();
        }
        self.conns
            .iter()
            .any(|entry| !entry.value().is_closed() && entry.value().is_udp_tunnel())
    }

    #[cfg(test)]
    pub(crate) fn set_test_default_conn_effective_pmtu(&self, mtu: u16) {
        if let Some(conn) = self.default_conn.load().as_ref() {
            conn.set_test_effective_pmtu(mtu);
        }
    }

    pub(crate) fn has_direct_attached_conn(&self) -> bool {
        self.conns.iter().any(|entry| {
            let conn = entry.value();
            !conn.is_closed() && !conn.is_hole_punched() && conn.is_attached()
        })
    }

    pub fn get_directly_connections(&self) -> DashSet<uuid::Uuid> {
        self.conns
            .iter()
            .filter(|entry| !(entry.value()).is_hole_punched())
            .map(|entry| (entry.value()).get_conn_id())
            .collect()
    }

    pub fn get_default_conn_id(&self) -> PeerConnId {
        self.default_conn
            .load()
            .as_ref()
            .map(|conn| conn.get_conn_id())
            .unwrap_or_default()
    }

    pub fn get_peer_identity_type(&self) -> Option<PeerIdentityType> {
        self.peer_identity_type.load()
    }

    pub fn get_peer_public_key(&self) -> Option<Vec<u8>> {
        self.connection_binding.read().clone()
    }
}

impl Drop for Peer {
    fn drop(&mut self) {
        self.conns.retain(|_, conn| {
            self.context
                .issue_event(PeerEvent::PeerConnRemoved(conn.get_conn_info()));
            false
        });
        self.shutdown_notifier.notify_one();
        tracing::info!("peer {} drop", self.peer_node_id);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        packet::PacketType,
        peers::{PeerConnectionOrigin, recv_packet_envelope_from_chan},
    };
    use crate::{
        peers::{
            conn::peer_session::PeerSessionStore, create_packet_recv_chan,
            test_support::NoopPeerContext,
        },
        proto::common::{Flags, TunnelInfo},
        tunnel::{SplitTunnel, Tunnel, ring::create_ring_tunnel_pair},
    };

    struct AddressedTunnel {
        inner: Box<dyn Tunnel>,
        info: TunnelInfo,
    }

    impl Tunnel for AddressedTunnel {
        fn split(&self) -> SplitTunnel {
            self.inner.split()
        }
        fn info(&self) -> Option<TunnelInfo> {
            Some(self.info.clone())
        }
    }

    async fn connection_pair(context: ArcPeerContext, endpoint: &str) -> (PeerConn, PeerConn) {
        let (client, server) = create_ring_tunnel_pair();
        let sessions = Arc::new(PeerSessionStore::new());
        let mut client = PeerConn::new(
            1,
            context.clone(),
            Box::new(AddressedTunnel {
                inner: client,
                info: TunnelInfo {
                    remote_addr: Some(endpoint.parse::<url::Url>().unwrap().into()),
                    ..Default::default()
                },
            }),
            sessions.clone(),
        );
        let mut server = PeerConn::new(2, context, server, sessions);
        let (a, b) = tokio::join!(
            client.do_handshake_as_client(),
            server.do_handshake_as_server_ext(|_, _| Ok(())),
        );
        a.unwrap();
        b.unwrap();
        (client, server)
    }

    #[tokio::test]
    async fn preferred_cache_upgrades_verified_ipv6_and_falls_back_without_removing_ipv4() {
        let context: ArcPeerContext = Arc::new(NoopPeerContext::default().with_flags(Flags {
            enable_ipv6: true,
            prefer_ipv6: true,
            ..Default::default()
        }));
        let (client_tx, _client_rx) = create_packet_recv_chan();
        let (server_tx, _server_rx) = create_packet_recv_chan();
        let client = Peer::new(2, client_tx, context.clone());
        let server = Peer::new(1, server_tx, context.clone());

        let (v4, remote_v4) = connection_pair(context.clone(), "tcp://192.0.2.1:22020").await;
        let v4_id = v4.get_conn_id();
        v4.record_test_latency(10);
        client.add_peer_conn(v4).await.unwrap();
        server.add_peer_conn(remote_v4).await.unwrap();
        assert_eq!(client.select_conn().unwrap().get_conn_id(), v4_id);

        let (v6, remote_v6) = connection_pair(context.clone(), "tcp://[2001:db8::1]:22020").await;
        let v6_id = v6.get_conn_id();
        client.add_peer_conn(v6).await.unwrap();
        server.add_peer_conn(remote_v6).await.unwrap();
        assert_eq!(
            client.select_conn().unwrap().get_conn_id(),
            v4_id,
            "unverified IPv6 must not steal an established IPv4 flow"
        );
        // A measured zero is valid. Readiness must use the sample count, not
        // assume that zero microseconds means the ping loop has never succeeded.
        client.conns.get(&v6_id).unwrap().record_test_latency(0);
        assert_eq!(client.select_conn().unwrap().get_conn_id(), v6_id);
        client
            .conns
            .get(&v6_id)
            .unwrap()
            .record_test_latency(60_000);

        let (faster_v6, remote_faster_v6) =
            connection_pair(context, "tcp://[2001:db8::2]:22020").await;
        let faster_id = faster_v6.get_conn_id();
        faster_v6.record_test_latency(1);
        client.add_peer_conn(faster_v6).await.unwrap();
        server.add_peer_conn(remote_faster_v6).await.unwrap();
        assert_eq!(
            client.select_conn().unwrap().get_conn_id(),
            v6_id,
            "a lower-latency path within the same family must not churn the cache"
        );

        for (removed, expected) in [(v6_id, faster_id), (faster_id, v4_id)] {
            client.close_peer_conn(&removed).await.unwrap();
            tokio::time::timeout(std::time::Duration::from_secs(2), async {
                while client.conns.contains_key(&removed) {
                    tokio::task::yield_now().await;
                }
            })
            .await
            .unwrap();
            assert_eq!(client.select_conn().unwrap().get_conn_id(), expected);
        }
        assert!(client.conns.contains_key(&v4_id));
    }

    #[test]
    fn verified_ipv6_precedes_lower_latency_ipv4_only_when_preferred() {
        assert!(
            preferred_conn_sort_key(90_000, false, true, true)
                < preferred_conn_sort_key(10, false, false, true)
        );
        assert!(
            preferred_conn_sort_key(10, false, false, true)
                < preferred_conn_sort_key(90_000, false, false, true)
        );
        assert!(
            preferred_conn_sort_key(10, false, false, true)
                < preferred_conn_sort_key(0, false, true, false)
        );
    }

    fn flow(port: u16) -> FlowHash {
        crate::packet::FlowKey {
            src: ([10, 0, 0, 1], port).into(),
            dst: ([10, 0, 0, 2], 5000).into(),
            protocol: 17,
        }
        .into()
    }

    async fn add_connection(
        peer: &Peer,
        recv: PacketRecvChan,
        rtt: Option<u32>,
    ) -> (PeerConnId, PeerConn) {
        let (left, right) = create_ring_tunnel_pair();
        let sessions = Arc::new(PeerSessionStore::new());
        let context = Arc::new(NoopPeerContext::default());
        let mut client = PeerConn::new(1, context.clone(), left, sessions.clone());
        let mut server = PeerConn::new(2, context, right, sessions);
        let (left, right) = tokio::join!(
            client.do_handshake_as_client(),
            server.do_handshake_as_server_ext(|_, _| Ok(())),
        );
        left.unwrap();
        right.unwrap();
        server.start_recv_loop(recv).await;
        if let Some(rtt) = rtt {
            client.record_latency_for_test(rtt);
        }
        let id = client.get_conn_id();
        peer.add_peer_conn(client).await.unwrap();
        (id, server)
    }

    fn new_peer() -> Peer {
        let (sender, _receiver) = create_packet_recv_chan();
        Peer::new(2, sender, Arc::new(NoopPeerContext::default()))
    }

    #[tokio::test]
    async fn retired_root_cannot_keep_a_cached_or_flow_bound_tunnel_live() {
        use crate::peers::{conn::peer_session::SessionKey, tests::admin_context};
        let peer = new_peer();
        peer.close_event_listener.abort();
        let mut servers = Vec::new();
        let mut ids = Vec::new();
        let sessions = Arc::new(PeerSessionStore::new());
        let key = SessionKey::new("net".into(), 2);
        for _ in 0..2 {
            let (left, right) = create_ring_tunnel_pair();
            let mut client = PeerConn::new(1, admin_context(1), left, sessions.clone());
            let mut server = PeerConn::new(
                2,
                admin_context(2),
                right,
                Arc::new(PeerSessionStore::new()),
            );
            let (sent, received) = tokio::join!(
                client.do_handshake_as_client(),
                server.do_handshake_as_server_ext(|_, _| Ok(()))
            );
            sent.unwrap();
            received.unwrap();
            ids.push(client.get_conn_id());
            peer.add_peer_conn(client).await.unwrap();
            servers.push(server);
            assert_eq!(
                peer.select_flow_conn(flow(101)).unwrap().get_conn_id(),
                *ids.last().unwrap()
            );
            assert!(sessions.get(&key).unwrap().is_valid());
        }
        assert!(peer.conns.get(&ids[0]).unwrap().is_closed());
        assert_eq!(peer.select_conn().unwrap().get_conn_id(), ids[1]);
    }

    #[tokio::test]
    async fn cached_live_connection_does_not_scan_connection_map() {
        let peer = Arc::new(new_peer());
        assert!(!peer.has_live_conns());
        let (sender, _receiver) = create_packet_recv_chan();
        let (conn_id, _server) = add_connection(&peer, sender, Some(1_000)).await;
        assert!(peer.has_live_conns());
        peer.select_conn().unwrap();

        // Cached availability must not wait for the connection map's shard lock.
        let conn_guard = peer.conns.get_mut(&conn_id).unwrap();
        let check_peer = peer.clone();
        let check = tokio::task::spawn_blocking(move || check_peer.has_live_conns());
        let result = crate::foundation::time::timeout(Duration::from_secs(1), check).await;
        drop(conn_guard);
        assert!(result.unwrap().unwrap());
    }

    #[tokio::test]
    async fn send_failure_marks_connection_closed_without_waiting_for_ping() {
        let (left, right) = create_ring_tunnel_pair();
        let (stream, _sink) = right.split();
        drop(stream);
        let conn = PeerConn::new(
            1,
            Arc::new(NoopPeerContext::default()),
            left,
            Arc::new(PeerSessionStore::new()),
        );
        crate::foundation::time::timeout(Duration::from_secs(1), async {
            loop {
                let mut packet = ZCPacket::new_with_payload(b"closed sink");
                packet.fill_peer_manager_hdr(1, 2, PacketType::Data as u8);
                if conn.send_msg(packet).await.is_err() {
                    break;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        assert!(conn.is_closed());
    }

    async fn packet_skips_failed_connection_before_cache_cleanup(flow_key: Option<FlowHash>) {
        let peer = new_peer();
        let (sender, mut receiver) = create_packet_recv_chan();
        let (old, old_server) = add_connection(&peer, sender.clone(), Some(20_000)).await;
        let (_, new_server) = add_connection(&peer, sender, Some(1_000)).await;
        let old_conn = peer.conns.get(&old).unwrap().value().clone();
        peer.default_conn.store(Some(old_conn.clone()));
        if let Some(key) = flow_key {
            assert_eq!(peer.select_flow_conn(key).unwrap().get_conn_id(), old);
        }
        // Keep the stale cache entry so the result cannot depend on task ordering.
        peer.close_event_listener.abort();
        drop(old_server);
        crate::foundation::time::timeout(Duration::from_secs(1), async {
            loop {
                let mut packet = ZCPacket::new_with_payload(b"closed sink");
                packet.fill_peer_manager_hdr(1, 2, PacketType::Data as u8);
                if old_conn.send_msg(packet).await.is_err() {
                    break;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        assert!(old_conn.is_closed());
        assert!(peer.has_live_conns());
        assert_eq!(peer.get_default_conn_id(), old);

        let mut packet = ZCPacket::new_with_payload(b"packet after failure");
        packet.fill_peer_manager_hdr(1, 2, PacketType::Data as u8);
        packet.flow_hash = flow_key;
        peer.send_msg(packet).await.unwrap();
        let envelope = crate::foundation::time::timeout(
            Duration::from_secs(1),
            recv_packet_envelope_from_chan(&mut receiver),
        )
        .await
        .unwrap()
        .unwrap();
        let (packet, ingress) = envelope.into_parts();
        assert_eq!(packet.payload(), b"packet after failure");
        assert_eq!(
            ingress.peer_connection().unwrap().1,
            new_server.get_conn_id()
        );
    }

    #[tokio::test]
    async fn unkeyed_packet_skips_failed_connection_before_cache_cleanup() {
        packet_skips_failed_connection_before_cache_cleanup(None).await;
    }

    #[tokio::test]
    async fn active_flow_skips_failed_connection_before_cache_cleanup() {
        packet_skips_failed_connection_before_cache_cleanup(Some(flow(1234))).await;
    }

    #[tokio::test]
    async fn unmeasured_regular_connection_precedes_unverified_hole_punch() {
        let (tunnel, _remote) = create_ring_tunnel_pair();
        let regular = PeerConn::new(
            1,
            Arc::new(NoopPeerContext::default()),
            tunnel,
            Arc::new(PeerSessionStore::new()),
        );
        for origin in [
            PeerConnectionOrigin::TcpHolePunch,
            PeerConnectionOrigin::UdpHolePunch,
        ] {
            let (tunnel, _remote) = create_ring_tunnel_pair();
            let hole_punched = PeerConn::new_with_peer_id_hint_and_origin(
                1,
                Arc::new(NoopPeerContext::default()),
                tunnel,
                None,
                Arc::new(PeerSessionStore::new()),
                origin,
            );
            assert!(conn_selection_key(&regular) < conn_selection_key(&hole_punched));
            hole_punched.record_latency_for_test(1_000);
            assert!(conn_selection_key(&hole_punched) < conn_selection_key(&regular));
        }
    }

    fn distinct_flow(peer: &Peer, existing: FlowHash) -> FlowHash {
        let flows = peer.flow_bindings.lock();
        (1..=u16::MAX)
            .map(flow)
            .find(|key| flows.bucket(*key) != flows.bucket(existing))
            .unwrap()
    }

    #[tokio::test]
    async fn active_flow_survives_new_connection_and_periodic_reselection() {
        let peer = new_peer();
        let (sender, mut receiver) = create_packet_recv_chan();
        let (old, old_server) = add_connection(&peer, sender.clone(), Some(20_000)).await;
        let key = flow(1234);
        assert_eq!(peer.select_flow_conn(key).unwrap().get_conn_id(), old);
        let (new, new_server) = add_connection(&peer, sender, Some(1_000)).await;
        // A slow but open connection must keep its existing flow.
        for _ in 0..15 {
            peer.conns
                .get(&old)
                .unwrap()
                .record_latency_for_test(500_000);
        }
        peer.default_conn.store(None);
        assert_eq!(peer.select_flow_conn(key).unwrap().get_conn_id(), old);
        let new_key = distinct_flow(&peer, key);
        assert_eq!(peer.select_flow_conn(new_key).unwrap().get_conn_id(), new);

        for (key, expected) in [
            (key, old_server.get_conn_id()),
            (new_key, new_server.get_conn_id()),
        ] {
            let mut packet = ZCPacket::new_with_payload(b"business data");
            packet.fill_peer_manager_hdr(1, 2, PacketType::Data as u8);
            packet.flow_hash = Some(key);
            peer.send_msg(packet).await.unwrap();
            let envelope = crate::foundation::time::timeout(
                Duration::from_secs(1),
                recv_packet_envelope_from_chan(&mut receiver),
            )
            .await
            .unwrap()
            .unwrap();
            let (packet, ingress) = envelope.into_parts();
            assert_eq!(packet.payload(), b"business data");
            assert_eq!(ingress.peer_connection().unwrap().1, expected);
        }
    }

    #[tokio::test]
    async fn idle_flow_can_rebind_and_closed_connection_cannot_trap_active_flow() {
        let peer = new_peer();
        let (sender, _receiver) = create_packet_recv_chan();
        let (old, _old_server) = add_connection(&peer, sender.clone(), Some(20_000)).await;
        let key = flow(1234);
        assert_eq!(peer.select_flow_conn(key).unwrap().get_conn_id(), old);
        let (new, _new_server) = add_connection(&peer, sender, Some(1_000)).await;
        peer.default_conn.store(None);
        // Activity renews the idle timeout even across repeated intervals.
        for _ in 0..2 {
            {
                let mut flows = peer.flow_bindings.lock();
                let bucket = flows.bucket(key);
                flows.buckets.get_mut(&bucket).unwrap().last_active -=
                    FlowBindings::IDLE_TIMEOUT - Duration::from_secs(1);
            }
            assert_eq!(peer.select_flow_conn(key).unwrap().get_conn_id(), old);
        }
        {
            let mut flows = peer.flow_bindings.lock();
            let bucket = flows.bucket(key);
            flows.buckets.get_mut(&bucket).unwrap().last_active -= FlowBindings::IDLE_TIMEOUT;
        }
        assert_eq!(peer.select_flow_conn(key).unwrap().get_conn_id(), new);
        peer.close_peer_conn(&new).await.unwrap();
        crate::foundation::time::timeout(Duration::from_secs(1), async {
            while peer.conns.contains_key(&new) {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        assert_eq!(peer.select_flow_conn(key).unwrap().get_conn_id(), old);
    }

    #[tokio::test]
    async fn bucket_collisions_and_capacity_never_evict_an_active_binding() {
        let peer = new_peer();
        let (sender, _receiver) = create_packet_recv_chan();
        let (old, _old_server) = add_connection(&peer, sender.clone(), Some(20_000)).await;
        for port in 1..=u16::MAX {
            assert_eq!(
                peer.select_flow_conn(flow(port)).unwrap().get_conn_id(),
                old
            );
        }
        assert!(peer.flow_bindings.lock().buckets.len() <= FlowBindings::BUCKETS);
        let (_new, _new_server) = add_connection(&peer, sender, Some(1_000)).await;
        peer.default_conn.store(None);
        for port in 1..=u16::MAX {
            assert_eq!(
                peer.select_flow_conn(flow(port)).unwrap().get_conn_id(),
                old
            );
        }
    }

    #[tokio::test]
    async fn loss_and_jitter_penalize_degraded_path_selection() {
        assert_eq!(effective_path_cost_us(20_000, 0, 0), 20_000);
        // 20ms RTT with 15% loss should cost much more than a clean 40ms path.
        assert!(effective_path_cost_us(20_000, 0, 15) > effective_path_cost_us(40_000, 0, 0));
        // 20ms RTT with 25ms jitter should cost more than a clean 40ms path.
        assert!(effective_path_cost_us(20_000, 25_000, 0) > effective_path_cost_us(40_000, 0, 0));

        let (t1, _r1) = create_ring_tunnel_pair();
        let lossy = PeerConn::new(
            1,
            Arc::new(NoopPeerContext::default()),
            t1,
            Arc::new(PeerSessionStore::new()),
        );
        lossy.record_latency_for_test(20_000);
        lossy.set_test_loss_rate_pct(15);

        let (t2, _r2) = create_ring_tunnel_pair();
        let clean = PeerConn::new(
            1,
            Arc::new(NoopPeerContext::default()),
            t2,
            Arc::new(PeerSessionStore::new()),
        );
        clean.record_latency_for_test(40_000);

        assert!(conn_selection_key(&clean) < conn_selection_key(&lossy));
    }

    #[tokio::test]
    async fn parallel_reality_connections_stripe_distinct_flows_with_stickiness() {
        let context: ArcPeerContext = Arc::new(NoopPeerContext::default());
        let (sender, _receiver) = create_packet_recv_chan();
        let peer = Peer::new(2, sender, context.clone());

        let mut reality_ids = Vec::new();
        for lane in 0..2 {
            let (client_t, server_t) = create_ring_tunnel_pair();
            let sessions = Arc::new(PeerSessionStore::new());
            let mut client = PeerConn::new(
                1,
                context.clone(),
                Box::new(AddressedTunnel {
                    inner: client_t,
                    info: TunnelInfo {
                        tunnel_type: "reality".to_owned(),
                        remote_addr: Some(
                            format!("reality://198.51.100.1:8443/?lane={lane}")
                                .parse::<url::Url>()
                                .unwrap()
                                .into(),
                        ),
                        ..Default::default()
                    },
                }),
                sessions.clone(),
            );
            let mut server = PeerConn::new(2, context.clone(), server_t, sessions);
            let (a, b) = tokio::join!(
                client.do_handshake_as_client(),
                server.do_handshake_as_server_ext(|_, _| Ok(())),
            );
            a.unwrap();
            b.unwrap();
            client.record_latency_for_test(48_000 + lane * 1_000);
            let id = client.get_conn_id();
            peer.add_peer_conn(client).await.unwrap();
            reality_ids.push((id, server));
        }

        let mut lane0_flows = 0usize;
        let mut lane1_flows = 0usize;
        let mut pinned = Vec::new();
        for port in 1..=64u16 {
            let key = flow(port);
            let chosen = peer.select_flow_conn(key).unwrap().get_conn_id();
            if chosen == reality_ids[0].0 {
                lane0_flows += 1;
            } else if chosen == reality_ids[1].0 {
                lane1_flows += 1;
            } else {
                panic!("unexpected conn id");
            }
            pinned.push((key, chosen));
        }
        assert!(
            lane0_flows > 0 && lane1_flows > 0,
            "expected traffic across both lanes: {lane0_flows} vs {lane1_flows}"
        );

        // Existing flows remain strictly pinned to their bound lane.
        for (key, expected) in pinned {
            assert_eq!(peer.select_flow_conn(key).unwrap().get_conn_id(), expected);
        }

        // Degrading lane 1 (high loss) stops new flows from binding to it.
        peer.conns
            .get(&reality_ids[1].0)
            .unwrap()
            .set_test_loss_rate_pct(20);
        peer.flow_bindings.lock().buckets.clear();
        for port in 1000..1032u16 {
            assert_eq!(
                peer.select_flow_conn(flow(port)).unwrap().get_conn_id(),
                reality_ids[0].0
            );
        }

        // Adding a faster direct udp:// connection must override parallel reality striping.
        let (udp_client, _udp_server) =
            connection_pair(context.clone(), "udp://198.51.100.2:11010").await;
        let udp_id = udp_client.get_conn_id();
        udp_client.record_latency_for_test(5_000);
        peer.add_peer_conn(udp_client).await.unwrap();
        peer.default_conn.store(None);
        peer.flow_bindings.lock().buckets.clear();
        for port in 2000..2032u16 {
            assert_eq!(
                peer.select_flow_conn(flow(port)).unwrap().get_conn_id(),
                udp_id,
                "faster non-reality udp:// conn must not be overridden by reality lanes"
            );
        }
    }

    #[tokio::test]
    async fn closed_only_conns_never_vacuously_enable_gso_or_cleartext_on_tls() {
        let context: ArcPeerContext = Arc::new(NoopPeerContext::default().with_flags(Flags {
            disable_inner_encryption_on_tls: true,
            ..Default::default()
        }));
        let (sender, _receiver) = create_packet_recv_chan();
        let peer = Peer::new(2, sender, context.clone());

        let (udp_conn, _udp_server) =
            connection_pair(context.clone(), "udp://198.51.100.10:11010").await;
        let udp_id = udp_conn.get_conn_id();
        peer.add_peer_conn(udp_conn).await.unwrap();
        assert!(!peer.supports_tunnel_gso());
        assert!(!peer.supports_cleartext_on_tls());

        // Mark the only connection closed while it is still present in `conns`.
        peer.conns.get(&udp_id).unwrap().close_for_test();
        let (all_gso, all_cleartext_tls) = compute_live_conn_flags(&peer.conns);
        assert!(!all_gso, "closed-only conns must not vacuously enable GSO");
        assert!(
            !all_cleartext_tls,
            "closed-only conns must not vacuously enable cleartext-on-TLS"
        );
    }

    #[tokio::test]
    async fn preferred_ipv6_connection_distinguishes_gua_on_link_ula_and_off_link_ula() {
        let context: ArcPeerContext = Arc::new(NoopPeerContext::default().with_flags(Flags {
            enable_ipv6: true,
            prefer_ipv6: true,
            ..Default::default()
        }));
        let (client_tx, _client_rx) = create_packet_recv_chan();
        let (server_tx, _server_rx) = create_packet_recv_chan();
        let client = Peer::new(2, client_tx, context.clone());
        let server = Peer::new(1, server_tx, context.clone());

        let local_prefixes = vec![("fd00:2:2::1".parse::<Ipv6Addr>().unwrap(), 64u8)];

        // Off-link ULA counts as a live IPv6 connection, but NOT as preferred IPv6.
        let (off_link, remote_off_link) =
            connection_pair(context.clone(), "udp://[fd00:3:1::1]:11010").await;
        let off_link_id = off_link.get_conn_id();
        off_link.record_test_latency(5_000);
        client.add_peer_conn(off_link).await.unwrap();
        server.add_peer_conn(remote_off_link).await.unwrap();
        assert!(client.has_live_ipv6_connection());
        assert!(!client.has_preferred_ipv6_connection(&local_prefixes));
        assert_eq!(client.select_conn().unwrap().get_conn_id(), off_link_id);

        // Once a GUA connection is added and confirmed, it satisfies preferred IPv6 and upgrades default_conn.
        let (gua, remote_gua) =
            connection_pair(context.clone(), "udp://[2408:8207::1]:11010").await;
        let gua_id = gua.get_conn_id();
        client.add_peer_conn(gua).await.unwrap();
        server.add_peer_conn(remote_gua).await.unwrap();
        assert!(client.has_preferred_ipv6_connection(&local_prefixes));
        assert_eq!(
            client.select_conn().unwrap().get_conn_id(),
            off_link_id,
            "unconfirmed GUA must not steal active traffic from confirmed ULA"
        );
        client
            .conns
            .get(&gua_id)
            .unwrap()
            .record_test_latency(20_000);
        assert_eq!(
            client.select_conn().unwrap().get_conn_id(),
            gua_id,
            "confirmed GUA must upgrade over confirmed ULA"
        );

        // On-link ULA matches local prefix and counts as preferred IPv6.
        let on_link_prefixes = vec![("fd00:3:1::2".parse::<Ipv6Addr>().unwrap(), 64u8)];
        let (client2_tx, _client2_rx) = create_packet_recv_chan();
        let (server2_tx, _server2_rx) = create_packet_recv_chan();
        let client2 = Peer::new(2, client2_tx, context.clone());
        let server2 = Peer::new(1, server2_tx, context.clone());
        let (on_link, remote_on_link) = connection_pair(context, "udp://[fd00:3:1::9]:11010").await;
        client2.add_peer_conn(on_link).await.unwrap();
        server2.add_peer_conn(remote_on_link).await.unwrap();
        assert!(client2.has_preferred_ipv6_connection(&on_link_prefixes));
        assert!(!client2.has_preferred_ipv6_connection(&local_prefixes));
    }

    #[tokio::test]
    async fn active_conn_effective_pmtu_prefers_default_and_falls_back_to_min_live() {
        let context: ArcPeerContext = Arc::new(NoopPeerContext::default());
        let (client_tx, _client_rx) = create_packet_recv_chan();
        let (server_tx, _server_rx) = create_packet_recv_chan();
        let client = Peer::new(2, client_tx, context.clone());
        let server = Peer::new(1, server_tx, context.clone());

        assert_eq!(client.active_conn_effective_pmtu(), None);

        let (c1, s1) = connection_pair(context.clone(), "udp://198.51.100.1:11010").await;
        let c1_id = c1.get_conn_id();
        c1.record_test_latency(10_000);
        client.add_peer_conn(c1).await.unwrap();
        server.add_peer_conn(s1).await.unwrap();

        let (c2, s2) = connection_pair(context, "udp://198.51.100.2:11010").await;
        let c2_id = c2.get_conn_id();
        c2.record_test_latency(50_000);
        client.add_peer_conn(c2).await.unwrap();
        server.add_peer_conn(s2).await.unwrap();

        assert_eq!(client.active_conn_effective_pmtu(), None);

        // No default_conn selected yet: picks minimum non-zero among live conns.
        client
            .conns
            .get(&c1_id)
            .unwrap()
            .set_test_effective_pmtu(1380);
        client
            .conns
            .get(&c2_id)
            .unwrap()
            .set_test_effective_pmtu(1298);
        assert_eq!(client.active_conn_effective_pmtu(), Some(1298));

        // Once default_conn (c1, lower latency) is selected, prefers default_conn's PMTU.
        assert_eq!(client.select_conn().unwrap().get_conn_id(), c1_id);
        assert_eq!(client.active_conn_effective_pmtu(), Some(1380));

        // If default_conn has 0 (unprobed), falls back to minimum non-zero live conn.
        client.conns.get(&c1_id).unwrap().set_test_effective_pmtu(0);
        assert_eq!(client.active_conn_effective_pmtu(), Some(1298));
    }
}
