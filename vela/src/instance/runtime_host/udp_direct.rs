//! Lightweight dual-stack (IPv4 + IPv6) UDP Direct NAT relay for `FastPolicyDecision::Direct`.
//!
//! Ensures mobile (Android / iOS) and desktop clients capturing `0.0.0.0/0` + `::/0` into a single
//! TUN never drop domestic direct UDP traffic (QUIC, voice, games, local UDP) when not excluded via
//! `disallowed_applications` or kernel bypass.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use dashmap::DashMap;
use parking_lot::Mutex as SyncMutex;
use tokio::net::UdpSocket;
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

const MAX_UDP_DIRECT_SESSIONS: usize = 512;
const MAX_PENDING_UDP_BURST: usize = 16;
const UDP_DIRECT_IDLE_SECS: u64 = 60;
const MAX_ICMP_DIRECT_SESSIONS: usize = 64;
const MAX_PENDING_ICMP_BURST: usize = 8;
const ICMP_DIRECT_IDLE_SECS: u64 = 30;
#[cfg(any(target_os = "android", target_os = "ios"))]
const UDP_DIRECT_RECV_BUF_BYTES: usize = 4096;
#[cfg(not(any(target_os = "android", target_os = "ios")))]
const UDP_DIRECT_RECV_BUF_BYTES: usize = 16 * 1024;

/// Dynamic underlying physical interface MTU reported by the mobile OS (0 = unknown / unset).
static UNDERLYING_PHYSICAL_MTU: AtomicUsize = AtomicUsize::new(0);

pub(crate) fn set_underlying_physical_mtu(mtu: Option<u32>) {
    let clamped = mtu
        .filter(|&v| (1280..=9000).contains(&v))
        .map(|v| v as usize)
        .unwrap_or(0);
    UNDERLYING_PHYSICAL_MTU.store(clamped, Ordering::Release);
}

#[inline]
fn is_emsgsize(err: &std::io::Error) -> bool {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    if err.raw_os_error() == Some(90) {
        return true;
    }
    #[cfg(any(target_os = "macos", target_os = "ios", target_os = "freebsd"))]
    if err.raw_os_error() == Some(40) {
        return true;
    }
    #[cfg(windows)]
    if err.raw_os_error() == Some(10040) {
        return true;
    }
    false
}

#[inline]
fn is_net_or_host_unreach(err: &std::io::Error) -> bool {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    if matches!(err.raw_os_error(), Some(99 | 101 | 113)) {
        return true;
    }
    #[cfg(any(target_os = "macos", target_os = "ios", target_os = "freebsd"))]
    if matches!(err.raw_os_error(), Some(49 | 51 | 65)) {
        return true;
    }
    #[cfg(windows)]
    if matches!(err.raw_os_error(), Some(10049 | 10051 | 10065)) {
        return true;
    }
    false
}

#[inline]
fn effective_pmtud_next_hop(ip_pkt_len: usize) -> u16 {
    let phys = UNDERLYING_PHYSICAL_MTU.load(Ordering::Acquire);
    if phys >= 1280 && phys < ip_pkt_len {
        return phys.min(u16::MAX as usize) as u16;
    }
    ip_pkt_len.saturating_sub(64).clamp(1280, 1400) as u16
}

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
struct UdpDirectKey {
    src_ip: IpAddr,
    src_port: u16,
    dst_is_v6: bool,
}

struct PendingUdpDatagram {
    data: Vec<u8>,
    target: SocketAddr,
    orig_hdr: Vec<u8>,
    orig_len: usize,
}

enum UdpDirectSlotState {
    Pending(Arc<SyncMutex<Vec<PendingUdpDatagram>>>),
    Active {
        socket: Arc<UdpSocket>,
        last_active_secs: Arc<AtomicU64>,
    },
}

struct UdpDirectSession {
    id: u64,
    created_secs: u64,
    state: UdpDirectSlotState,
}

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
struct IcmpDirectKey {
    src_ip: IpAddr,
    orig_id: u16,
    dst_is_v6: bool,
}

struct PendingIcmpEcho {
    icmp_bytes: Vec<u8>,
    target: SocketAddr,
    orig_hdr: Vec<u8>,
}

enum IcmpDirectSlotState {
    Pending(Arc<SyncMutex<Vec<PendingIcmpEcho>>>),
    Active {
        socket: Arc<UdpSocket>,
        last_active_secs: Arc<AtomicU64>,
    },
}

struct IcmpDirectSession {
    id: u64,
    created_secs: u64,
    state: IcmpDirectSlotState,
}

pub(crate) struct UdpDirectRelay {
    sessions: Arc<DashMap<UdpDirectKey, UdpDirectSession>>,
    icmp_sessions: Arc<DashMap<IcmpDirectKey, IcmpDirectSession>>,
    next_session_id: AtomicU64,
    return_tx: mpsc::Sender<Vec<u8>>,
    cancel: CancellationToken,
    epoch: Instant,
}

impl UdpDirectRelay {
    #[allow(dead_code)]
    pub(crate) fn new(return_tx: mpsc::Sender<Vec<u8>>) -> Self {
        Self::new_with_cancel(return_tx, CancellationToken::new())
    }

    pub(crate) fn new_with_cancel(
        return_tx: mpsc::Sender<Vec<u8>>,
        cancel: CancellationToken,
    ) -> Self {
        Self {
            sessions: Arc::new(DashMap::new()),
            icmp_sessions: Arc::new(DashMap::new()),
            next_session_id: AtomicU64::new(1),
            return_tx,
            cancel,
            epoch: Instant::now(),
        }
    }

    fn now_secs(&self) -> u64 {
        self.epoch.elapsed().as_secs()
    }

    /// Forward an outbound raw IPv4/IPv6 ICMP Echo Request directly out of a host DGRAM ping socket.
    /// Returns `true` if accepted by the relay.
    pub(crate) fn handle_outbound_icmp_packet(&self, ip_pkt: &[u8]) -> bool {
        if self.cancel.is_cancelled() {
            return false;
        }
        let Some((src_ip, dst_ip, orig_id, icmp_payload)) = parse_icmp_echo_request(ip_pkt) else {
            return false;
        };

        let key = IcmpDirectKey {
            src_ip,
            orig_id,
            dst_is_v6: dst_ip.is_ipv6(),
        };
        let target = SocketAddr::new(dst_ip, 0);
        let now = self.now_secs();

        if let Some(entry) = self.icmp_sessions.get(&key) {
            match &entry.state {
                IcmpDirectSlotState::Active {
                    socket,
                    last_active_secs,
                } => {
                    last_active_secs.store(now, Ordering::Relaxed);
                    if let Err(err) = socket.try_send_to(icmp_payload, target) {
                        if is_net_or_host_unreach(&err) {
                            if let Some(icmp) = build_icmp_net_unreachable_for_ip(ip_pkt) {
                                let _ = self.return_tx.try_send(icmp);
                            }
                        } else if err.kind() == std::io::ErrorKind::WouldBlock {
                            let socket = socket.clone();
                            let data = icmp_payload.to_vec();
                            let orig_hdr = ip_pkt[..ip_pkt.len().min(512)].to_vec();
                            let return_tx = self.return_tx.clone();
                            tokio::spawn(async move {
                                if let Err(send_err) = socket.send_to(&data, target).await
                                    && is_net_or_host_unreach(&send_err)
                                    && let Some(icmp) = build_icmp_net_unreachable_for_ip(&orig_hdr)
                                {
                                    let _ = return_tx.try_send(icmp);
                                }
                            });
                        }
                    }
                    return true;
                }
                IcmpDirectSlotState::Pending(q) => {
                    let mut guard = q.lock();
                    if guard.len() < MAX_PENDING_ICMP_BURST {
                        guard.push(PendingIcmpEcho {
                            icmp_bytes: icmp_payload.to_vec(),
                            target,
                            orig_hdr: ip_pkt[..ip_pkt.len().min(512)].to_vec(),
                        });
                    }
                    return true;
                }
            }
        }

        if self.icmp_sessions.len() >= MAX_ICMP_DIRECT_SESSIONS {
            let mut oldest: Option<(IcmpDirectKey, u64)> = None;
            for item in self.icmp_sessions.iter() {
                let ts = match &item.value().state {
                    IcmpDirectSlotState::Active {
                        last_active_secs, ..
                    } => last_active_secs.load(Ordering::Relaxed),
                    IcmpDirectSlotState::Pending(_) => item.value().created_secs,
                };
                if oldest.is_none_or(|(_, old_ts)| ts < old_ts) {
                    oldest = Some((*item.key(), ts));
                }
            }
            if let Some((evict_key, _)) = oldest {
                self.icmp_sessions.remove(&evict_key);
            }
        }

        let session_id = self.next_session_id.fetch_add(1, Ordering::Relaxed);
        let pending_queue = Arc::new(SyncMutex::new(vec![PendingIcmpEcho {
            icmp_bytes: icmp_payload.to_vec(),
            target,
            orig_hdr: ip_pkt[..ip_pkt.len().min(512)].to_vec(),
        }]));
        match self.icmp_sessions.entry(key) {
            dashmap::mapref::entry::Entry::Vacant(vac) => {
                vac.insert(IcmpDirectSession {
                    id: session_id,
                    created_secs: now,
                    state: IcmpDirectSlotState::Pending(pending_queue.clone()),
                });
            }
            dashmap::mapref::entry::Entry::Occupied(occ) => {
                match &occ.get().state {
                    IcmpDirectSlotState::Pending(q) => {
                        let mut guard = q.lock();
                        if guard.len() < MAX_PENDING_ICMP_BURST {
                            guard.push(PendingIcmpEcho {
                                icmp_bytes: icmp_payload.to_vec(),
                                target,
                                orig_hdr: ip_pkt[..ip_pkt.len().min(512)].to_vec(),
                            });
                        }
                    }
                    IcmpDirectSlotState::Active {
                        socket,
                        last_active_secs,
                    } => {
                        last_active_secs.store(now, Ordering::Relaxed);
                        let _ = socket.try_send_to(icmp_payload, target);
                    }
                }
                return true;
            }
        }

        let icmp_sessions = self.icmp_sessions.clone();
        let return_tx = self.return_tx.clone();
        let cancel = self.cancel.clone();
        let epoch = self.epoch;
        tokio::spawn(async move {
            struct IcmpSessionGuard {
                sessions: Arc<DashMap<IcmpDirectKey, IcmpDirectSession>>,
                key: IcmpDirectKey,
                session_id: u64,
            }
            impl Drop for IcmpSessionGuard {
                fn drop(&mut self) {
                    self.sessions
                        .remove_if(&self.key, |_, v| v.id == self.session_id);
                }
            }
            let _guard = IcmpSessionGuard {
                sessions: icmp_sessions.clone(),
                key,
                session_id,
            };

            let Ok(sock) = super::tc_nat::bind_icmp_dgram_with_linux_bypass(key.dst_is_v6) else {
                return;
            };
            #[cfg(all(target_os = "android", feature = "proxy-compat"))]
            {
                use std::os::fd::AsRawFd;
                let non_loopback = if key.dst_is_v6 {
                    IpAddr::V6(Ipv6Addr::new(0x2001, 0x4860, 0x4860, 0, 0, 0, 0, 0x8888))
                } else {
                    IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1))
                };
                vela_proxy_compat::transport::apply_outbound_bypass_mark(
                    sock.as_raw_fd(),
                    Some(non_loopback),
                );
            }
            let sock = Arc::new(sock);
            let last_active = Arc::new(AtomicU64::new(epoch.elapsed().as_secs()));
            let queued = {
                let mut inserted = false;
                if let Some(mut entry) = icmp_sessions.get_mut(&key)
                    && entry.id == session_id
                {
                    entry.state = IcmpDirectSlotState::Active {
                        socket: sock.clone(),
                        last_active_secs: last_active.clone(),
                    };
                    inserted = true;
                }
                if !inserted {
                    return;
                }
                std::mem::take(&mut *pending_queue.lock())
            };

            for pkt in queued {
                if let Err(err) = sock.send_to(&pkt.icmp_bytes, pkt.target).await
                    && is_net_or_host_unreach(&err)
                    && let Some(icmp) = build_icmp_net_unreachable_for_ip(&pkt.orig_hdr)
                {
                    if matches!(
                        return_tx.try_send(icmp),
                        Err(mpsc::error::TrySendError::Closed(_))
                    ) {
                        return;
                    }
                }
            }

            let mut buf = vec![0u8; 2048];
            let idle_dur = Duration::from_secs(ICMP_DIRECT_IDLE_SECS);
            loop {
                let recv_res = tokio::select! {
                    biased;
                    _ = cancel.cancelled() => break,
                    res = tokio::time::timeout(idle_dur, sock.recv_from(&mut buf)) => res,
                };
                match recv_res {
                    Ok(Ok((n, peer))) => {
                        let now_s = epoch.elapsed().as_secs();
                        last_active.store(now_s, Ordering::Relaxed);
                        if let Some(reply_pkt) = build_icmp_echo_reply_ip_packet(
                            peer.ip(),
                            key.src_ip,
                            key.orig_id,
                            &buf[..n],
                        ) {
                            if matches!(
                                return_tx.try_send(reply_pkt),
                                Err(mpsc::error::TrySendError::Closed(_))
                            ) {
                                break;
                            }
                        }
                    }
                    Ok(Err(_)) => break,
                    Err(_) => {
                        let elapsed = epoch
                            .elapsed()
                            .as_secs()
                            .saturating_sub(last_active.load(Ordering::Relaxed));
                        if elapsed >= ICMP_DIRECT_IDLE_SECS {
                            break;
                        }
                    }
                }
            }
        });
        true
    }

    /// Forward an outbound raw IPv4/IPv6 UDP packet directly out of a host socket.
    /// Returns `true` if accepted by the relay.
    pub(crate) fn handle_outbound_ip_packet(&self, ip_pkt: &[u8]) -> bool {
        if self.cancel.is_cancelled() {
            return false;
        }
        let Some((src_ip, dst_ip, src_port, dst_port, payload)) = parse_udp_ip_packet(ip_pkt)
        else {
            return false;
        };

        // Proactive PMTUD for mobile 5G / 464XLAT links: if the underlying physical interface
        // reports a smaller MTU than an outbound non-fragmentable UDP packet, immediately reply
        // with ICMP Fragmentation Needed (IPv4 DF) or ICMPv6 Packet Too Big so the app shrinks
        // its datagram size in <1ms instead of hitting silent carrier drops.
        let phys_mtu = UNDERLYING_PHYSICAL_MTU.load(Ordering::Acquire);
        if phys_mtu >= 1280 && ip_pkt.len() > phys_mtu {
            let dont_fragment = match ip_pkt[0] >> 4 {
                4 => (ip_pkt[6] & 0x40) != 0,
                6 => true,
                _ => false,
            };
            if dont_fragment {
                if let Some(icmp) = build_icmp_packet_too_big_for_udp(
                    ip_pkt,
                    phys_mtu.min(u16::MAX as usize) as u16,
                ) {
                    let _ = self.return_tx.try_send(icmp);
                }
                return true;
            }
        }

        let key = UdpDirectKey {
            src_ip,
            src_port,
            dst_is_v6: dst_ip.is_ipv6(),
        };
        let target = SocketAddr::new(dst_ip, dst_port);
        let now = self.now_secs();

        if let Some(existing) = self.sessions.get(&key) {
            match &existing.state {
                UdpDirectSlotState::Active {
                    socket,
                    last_active_secs,
                } => {
                    last_active_secs.store(now, Ordering::Relaxed);
                    match socket.try_send_to(payload, target) {
                        Ok(_) => return true,
                        Err(e) if is_emsgsize(&e) => {
                            if let Some(icmp) = build_icmp_packet_too_big_for_udp(
                                ip_pkt,
                                effective_pmtud_next_hop(ip_pkt.len()),
                            ) {
                                let _ = self.return_tx.try_send(icmp);
                            }
                            return true;
                        }
                        Err(e) if is_net_or_host_unreach(&e) => {
                            if let Some(icmp) = build_icmp_net_unreachable_for_udp(ip_pkt) {
                                let _ = self.return_tx.try_send(icmp);
                            }
                            return true;
                        }
                        Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                            let sock = socket.clone();
                            let data = payload.to_vec();
                            let orig_hdr = ip_pkt[..ip_pkt.len().min(512)].to_vec();
                            let orig_len = ip_pkt.len();
                            let return_tx = self.return_tx.clone();
                            tokio::spawn(async move {
                                if let Err(err) = sock.send_to(&data, target).await {
                                    if is_emsgsize(&err) {
                                        if let Some(icmp) = build_icmp_packet_too_big_for_udp(
                                            &orig_hdr,
                                            effective_pmtud_next_hop(orig_len),
                                        ) {
                                            let _ = return_tx.try_send(icmp);
                                        }
                                    } else if is_net_or_host_unreach(&err) {
                                        if let Some(icmp) =
                                            build_icmp_net_unreachable_for_udp(&orig_hdr)
                                        {
                                            let _ = return_tx.try_send(icmp);
                                        }
                                    }
                                }
                            });
                            return true;
                        }
                        Err(_) => return true,
                    }
                }
                UdpDirectSlotState::Pending(queue) => {
                    let mut q = queue.lock();
                    if q.len() < MAX_PENDING_UDP_BURST {
                        q.push(PendingUdpDatagram {
                            data: payload.to_vec(),
                            target,
                            orig_hdr: ip_pkt[..ip_pkt.len().min(512)].to_vec(),
                            orig_len: ip_pkt.len(),
                        });
                    }
                    return true;
                }
            }
        }

        if self.sessions.len() >= MAX_UDP_DIRECT_SESSIONS {
            self.sessions.retain(|_, v| match &v.state {
                UdpDirectSlotState::Active {
                    last_active_secs, ..
                } => {
                    now.saturating_sub(last_active_secs.load(Ordering::Relaxed))
                        < UDP_DIRECT_IDLE_SECS
                }
                UdpDirectSlotState::Pending(_) => {
                    now.saturating_sub(v.created_secs) < UDP_DIRECT_IDLE_SECS
                }
            });
            if self.sessions.len() >= MAX_UDP_DIRECT_SESSIONS {
                return false;
            }
        }

        let session_id = self.next_session_id.fetch_add(1, Ordering::Relaxed);
        let pending_queue = Arc::new(SyncMutex::new(vec![PendingUdpDatagram {
            data: payload.to_vec(),
            target,
            orig_hdr: ip_pkt[..ip_pkt.len().min(512)].to_vec(),
            orig_len: ip_pkt.len(),
        }]));
        // Synchronously reserve the slot before spawning so concurrent bursts for the same flow
        // share a single socket/port and bursts across flows respect MAX_UDP_DIRECT_SESSIONS.
        match self.sessions.entry(key) {
            dashmap::mapref::entry::Entry::Vacant(vac) => {
                vac.insert(UdpDirectSession {
                    id: session_id,
                    created_secs: now,
                    state: UdpDirectSlotState::Pending(pending_queue.clone()),
                });
            }
            dashmap::mapref::entry::Entry::Occupied(occ) => {
                match &occ.get().state {
                    UdpDirectSlotState::Pending(q) => {
                        let mut guard = q.lock();
                        if guard.len() < MAX_PENDING_UDP_BURST {
                            guard.push(PendingUdpDatagram {
                                data: payload.to_vec(),
                                target,
                                orig_hdr: ip_pkt[..ip_pkt.len().min(512)].to_vec(),
                                orig_len: ip_pkt.len(),
                            });
                        }
                    }
                    UdpDirectSlotState::Active {
                        socket,
                        last_active_secs,
                    } => {
                        last_active_secs.store(now, Ordering::Relaxed);
                        let _ = socket.try_send_to(payload, target);
                    }
                }
                return true;
            }
        }

        let sessions = self.sessions.clone();
        let return_tx = self.return_tx.clone();
        let cancel = self.cancel.clone();
        let epoch = self.epoch;
        tokio::spawn(async move {
            struct SessionGuard {
                sessions: Arc<DashMap<UdpDirectKey, UdpDirectSession>>,
                key: UdpDirectKey,
                session_id: u64,
            }
            impl Drop for SessionGuard {
                fn drop(&mut self) {
                    self.sessions
                        .remove_if(&self.key, |_, v| v.id == self.session_id);
                }
            }
            let _guard = SessionGuard {
                sessions: sessions.clone(),
                key,
                session_id,
            };

            let bind_addr = if key.dst_is_v6 { "[::]:0" } else { "0.0.0.0:0" };
            let Ok(sock) = super::tc_nat::bind_udp_with_linux_bypass(bind_addr).await else {
                return;
            };
            #[cfg(all(target_os = "android", feature = "proxy-compat"))]
            {
                use std::os::fd::AsRawFd;
                let non_loopback = if key.dst_is_v6 {
                    IpAddr::V6(Ipv6Addr::new(0x2001, 0x4860, 0x4860, 0, 0, 0, 0, 0x8888))
                } else {
                    IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1))
                };
                vela_proxy_compat::transport::apply_outbound_bypass_mark(
                    sock.as_raw_fd(),
                    Some(non_loopback),
                );
            }
            let sock = Arc::new(sock);
            let last_active = Arc::new(AtomicU64::new(epoch.elapsed().as_secs()));
            let queued = {
                let mut inserted = false;
                if let Some(mut entry) = sessions.get_mut(&key)
                    && entry.id == session_id
                {
                    entry.state = UdpDirectSlotState::Active {
                        socket: sock.clone(),
                        last_active_secs: last_active.clone(),
                    };
                    inserted = true;
                }
                if !inserted {
                    return;
                }
                std::mem::take(&mut *pending_queue.lock())
            };

            for pkt in queued {
                if let Err(err) = sock.send_to(&pkt.data, pkt.target).await {
                    if is_emsgsize(&err) {
                        if let Some(icmp) = build_icmp_packet_too_big_for_udp(
                            &pkt.orig_hdr,
                            effective_pmtud_next_hop(pkt.orig_len),
                        ) {
                            if matches!(
                                return_tx.try_send(icmp),
                                Err(mpsc::error::TrySendError::Closed(_))
                            ) {
                                return;
                            }
                        }
                    } else if is_net_or_host_unreach(&err) {
                        if let Some(icmp) = build_icmp_net_unreachable_for_udp(&pkt.orig_hdr) {
                            if matches!(
                                return_tx.try_send(icmp),
                                Err(mpsc::error::TrySendError::Closed(_))
                            ) {
                                return;
                            }
                        }
                    }
                }
            }

            #[cfg(all(
                any(target_os = "linux", target_os = "android"),
                not(target_env = "ohos")
            ))]
            {
                let mut batch_bufs: Vec<Vec<u8>> = (0..16)
                    .map(|_| vec![0u8; UDP_DIRECT_RECV_BUF_BYTES])
                    .collect();
                let mut results: Vec<(usize, usize, SocketAddr)> = Vec::with_capacity(16);
                loop {
                    results.clear();
                    let recv_res = tokio::select! {
                        _ = cancel.cancelled() => break,
                        res = tokio::time::timeout(
                            Duration::from_secs(UDP_DIRECT_IDLE_SECS),
                            recv_udp_direct_batch(&sock, &mut batch_bufs, &mut results),
                        ) => res,
                    };
                    match recv_res {
                        Ok(Ok(count)) if count > 0 => {
                            last_active.store(epoch.elapsed().as_secs(), Ordering::Relaxed);
                            let mut closed = false;
                            for &(buf_idx, n, from) in &results {
                                if let Some(reply_pkt) = build_udp_ip_packet(
                                    from.ip(),
                                    key.src_ip,
                                    from.port(),
                                    key.src_port,
                                    &batch_bufs[buf_idx][..n],
                                ) {
                                    if matches!(
                                        return_tx.try_send(reply_pkt),
                                        Err(mpsc::error::TrySendError::Closed(_))
                                    ) {
                                        closed = true;
                                        break;
                                    }
                                }
                            }
                            if closed {
                                break;
                            }
                        }
                        _ => break,
                    }
                }
            }
            #[cfg(not(all(
                any(target_os = "linux", target_os = "android"),
                not(target_env = "ohos")
            )))]
            {
                let mut buf = vec![0u8; UDP_DIRECT_RECV_BUF_BYTES];
                loop {
                    let recv_res = tokio::select! {
                        _ = cancel.cancelled() => break,
                        res = tokio::time::timeout(
                            Duration::from_secs(UDP_DIRECT_IDLE_SECS),
                            sock.recv_from(&mut buf),
                        ) => res,
                    };
                    match recv_res {
                        Ok(Ok((n, from))) => {
                            last_active.store(epoch.elapsed().as_secs(), Ordering::Relaxed);
                            if let Some(reply_pkt) = build_udp_ip_packet(
                                from.ip(),
                                key.src_ip,
                                from.port(),
                                key.src_port,
                                &buf[..n],
                            ) {
                                if matches!(
                                    return_tx.try_send(reply_pkt),
                                    Err(mpsc::error::TrySendError::Closed(_))
                                ) {
                                    break;
                                }
                            }
                        }
                        _ => break,
                    }
                }
            }
        });
        true
    }
}

#[cfg(all(
    any(target_os = "linux", target_os = "android"),
    not(target_env = "ohos")
))]
async fn recv_udp_direct_batch(
    sock: &UdpSocket,
    bufs: &mut [Vec<u8>],
    out: &mut Vec<(usize, usize, SocketAddr)>,
) -> std::io::Result<usize> {
    use nix::libc;
    use std::os::fd::AsRawFd;
    const MAX_BATCH: usize = 16;
    let count = bufs.len().min(MAX_BATCH);
    sock.async_io(tokio::io::Interest::READABLE, || {
        let mut iovs: [libc::iovec; MAX_BATCH] = unsafe { std::mem::zeroed() };
        let mut addrs: [libc::sockaddr_storage; MAX_BATCH] = unsafe { std::mem::zeroed() };
        let mut msgs: [libc::mmsghdr; MAX_BATCH] = unsafe { std::mem::zeroed() };
        for i in 0..count {
            iovs[i].iov_base = bufs[i].as_mut_ptr() as *mut libc::c_void;
            iovs[i].iov_len = bufs[i].len();
            msgs[i].msg_hdr.msg_name =
                (&mut addrs[i] as *mut libc::sockaddr_storage) as *mut libc::c_void;
            msgs[i].msg_hdr.msg_namelen =
                std::mem::size_of::<libc::sockaddr_storage>() as libc::socklen_t;
            msgs[i].msg_hdr.msg_iov = &mut iovs[i] as *mut libc::iovec;
            msgs[i].msg_hdr.msg_iovlen = 1;
        }
        let n = unsafe {
            libc::recvmmsg(
                sock.as_raw_fd(),
                msgs.as_mut_ptr(),
                count as libc::c_uint,
                libc::MSG_DONTWAIT as _,
                std::ptr::null_mut(),
            )
        };
        if n < 0 {
            return Err(std::io::Error::last_os_error());
        }
        let received = n as usize;
        for i in 0..received {
            let len = msgs[i].msg_len as usize;
            if let Some(addr) = sockaddr_storage_to_socket_addr(&addrs[i]) {
                out.push((i, len.min(bufs[i].len()), addr));
            }
        }
        Ok(out.len())
    })
    .await
}

#[cfg(all(
    any(target_os = "linux", target_os = "android"),
    not(target_env = "ohos")
))]
fn sockaddr_storage_to_socket_addr(storage: &nix::libc::sockaddr_storage) -> Option<SocketAddr> {
    use nix::libc;
    match storage.ss_family as libc::c_int {
        libc::AF_INET => {
            let sin =
                unsafe { &*(storage as *const libc::sockaddr_storage as *const libc::sockaddr_in) };
            let ip = Ipv4Addr::from(u32::from_be(sin.sin_addr.s_addr));
            let port = u16::from_be(sin.sin_port);
            Some(SocketAddr::new(IpAddr::V4(ip), port))
        }
        libc::AF_INET6 => {
            let sin6 = unsafe {
                &*(storage as *const libc::sockaddr_storage as *const libc::sockaddr_in6)
            };
            let ip = Ipv6Addr::from(sin6.sin6_addr.s6_addr);
            let port = u16::from_be(sin6.sin6_port);
            Some(SocketAddr::new(IpAddr::V6(ip), port))
        }
        _ => None,
    }
}

fn parse_udp_ip_packet(pkt: &[u8]) -> Option<(IpAddr, IpAddr, u16, u16, &[u8])> {
    if pkt.is_empty() {
        return None;
    }
    match pkt[0] >> 4 {
        4 if pkt.len() >= 28 => {
            let ihl = ((pkt[0] & 0x0f) as usize) * 4;
            if ihl < 20 || pkt.len() < ihl + 8 || pkt[9] != 17 {
                return None;
            }
            let src = IpAddr::V4(Ipv4Addr::new(pkt[12], pkt[13], pkt[14], pkt[15]));
            let dst = IpAddr::V4(Ipv4Addr::new(pkt[16], pkt[17], pkt[18], pkt[19]));
            let udp = &pkt[ihl..];
            let sport = u16::from_be_bytes([udp[0], udp[1]]);
            let dport = u16::from_be_bytes([udp[2], udp[3]]);
            let ulen = u16::from_be_bytes([udp[4], udp[5]]) as usize;
            if ulen < 8 || udp.len() < ulen {
                return None;
            }
            Some((src, dst, sport, dport, &udp[8..ulen]))
        }
        6 if pkt.len() >= 48 => {
            if pkt[6] != 17 {
                return None;
            }
            let mut s = [0u8; 16];
            let mut d = [0u8; 16];
            s.copy_from_slice(&pkt[8..24]);
            d.copy_from_slice(&pkt[24..40]);
            let udp = &pkt[40..];
            let sport = u16::from_be_bytes([udp[0], udp[1]]);
            let dport = u16::from_be_bytes([udp[2], udp[3]]);
            let ulen = u16::from_be_bytes([udp[4], udp[5]]) as usize;
            if ulen < 8 || udp.len() < ulen {
                return None;
            }
            Some((
                IpAddr::V6(Ipv6Addr::from(s)),
                IpAddr::V6(Ipv6Addr::from(d)),
                sport,
                dport,
                &udp[8..ulen],
            ))
        }
        _ => None,
    }
}

pub(crate) fn build_udp_ip_packet(
    src_ip: IpAddr,
    dst_ip: IpAddr,
    src_port: u16,
    dst_port: u16,
    payload: &[u8],
) -> Option<Vec<u8>> {
    match (src_ip, dst_ip) {
        (IpAddr::V4(s), IpAddr::V4(d)) => {
            let udp_len = 8usize.checked_add(payload.len())?;
            let total_len = 20usize.checked_add(udp_len)?;
            if total_len > u16::MAX as usize {
                return None;
            }
            let mut pkt = vec![0u8; total_len];
            pkt[0] = 0x45;
            pkt[2..4].copy_from_slice(&(total_len as u16).to_be_bytes());
            pkt[8] = 64;
            pkt[9] = 17;
            pkt[12..16].copy_from_slice(&s.octets());
            pkt[16..20].copy_from_slice(&d.octets());
            let ip_csum = checksum(&pkt[..20]);
            pkt[10..12].copy_from_slice(&ip_csum.to_be_bytes());

            pkt[20..22].copy_from_slice(&src_port.to_be_bytes());
            pkt[22..24].copy_from_slice(&dst_port.to_be_bytes());
            pkt[24..26].copy_from_slice(&(udp_len as u16).to_be_bytes());
            pkt[28..].copy_from_slice(payload);

            let mut pseudo = Vec::with_capacity(12 + udp_len);
            pseudo.extend_from_slice(&s.octets());
            pseudo.extend_from_slice(&d.octets());
            pseudo.push(0);
            pseudo.push(17);
            pseudo.extend_from_slice(&(udp_len as u16).to_be_bytes());
            pseudo.extend_from_slice(&pkt[20..]);
            let mut ucsum = checksum(&pseudo);
            if ucsum == 0 {
                ucsum = 0xffff;
            }
            pkt[26..28].copy_from_slice(&ucsum.to_be_bytes());
            Some(pkt)
        }
        (IpAddr::V6(s), IpAddr::V6(d)) => {
            let udp_len = 8usize.checked_add(payload.len())?;
            if udp_len > u16::MAX as usize {
                return None;
            }
            let mut pkt = vec![0u8; 40 + udp_len];
            pkt[0] = 0x60;
            pkt[4..6].copy_from_slice(&(udp_len as u16).to_be_bytes());
            pkt[6] = 17;
            pkt[7] = 64;
            pkt[8..24].copy_from_slice(&s.octets());
            pkt[24..40].copy_from_slice(&d.octets());

            pkt[40..42].copy_from_slice(&src_port.to_be_bytes());
            pkt[42..44].copy_from_slice(&dst_port.to_be_bytes());
            pkt[44..46].copy_from_slice(&(udp_len as u16).to_be_bytes());
            pkt[48..].copy_from_slice(payload);

            let mut pseudo = Vec::with_capacity(40 + udp_len);
            pseudo.extend_from_slice(&s.octets());
            pseudo.extend_from_slice(&d.octets());
            pseudo.extend_from_slice(&(udp_len as u32).to_be_bytes());
            pseudo.extend_from_slice(&[0, 0, 0, 17]);
            pseudo.extend_from_slice(&pkt[40..]);
            let mut ucsum = checksum(&pseudo);
            if ucsum == 0 {
                ucsum = 0xffff;
            }
            pkt[46..48].copy_from_slice(&ucsum.to_be_bytes());
            Some(pkt)
        }
        _ => None,
    }
}

fn checksum(data: &[u8]) -> u16 {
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

/// Build an RFC 792 ICMPv4 Destination Unreachable (Port Unreachable, type=3 code=3)
/// or RFC 4443 ICMPv6 Destination Unreachable (Port Unreachable, type=1 code=4)
/// response for an outbound UDP packet (e.g. QUIC UDP/443 fast-fallback to TCP/HTTPS).
pub(crate) fn build_icmp_port_unreachable_for_udp(orig_ip_pkt: &[u8]) -> Option<Vec<u8>> {
    build_icmp_dest_unreachable_for_udp(orig_ip_pkt, 3, 4)
}

/// Build an RFC 792 ICMPv4 Net Unreachable (type=3, code=0) or RFC 4443 ICMPv6 No Route to
/// Destination (type=1, code=0) response when outbound direct UDP fails with `ENETUNREACH`
/// / `EHOSTUNREACH` (e.g., IPv6 QUIC over dual-stack TUN when physical Wi-Fi is IPv4-only).
pub(crate) fn build_icmp_net_unreachable_for_udp(orig_ip_pkt: &[u8]) -> Option<Vec<u8>> {
    build_icmp_dest_unreachable_for_proto(orig_ip_pkt, 0, 0, true)
}

fn build_icmp_net_unreachable_for_ip(orig_ip_pkt: &[u8]) -> Option<Vec<u8>> {
    build_icmp_dest_unreachable_for_proto(orig_ip_pkt, 0, 0, false)
}

fn build_icmp_dest_unreachable_for_udp(
    orig_ip_pkt: &[u8],
    v4_code: u8,
    v6_code: u8,
) -> Option<Vec<u8>> {
    build_icmp_dest_unreachable_for_proto(orig_ip_pkt, v4_code, v6_code, true)
}

fn build_icmp_dest_unreachable_for_proto(
    orig_ip_pkt: &[u8],
    v4_code: u8,
    v6_code: u8,
    udp_only: bool,
) -> Option<Vec<u8>> {
    if orig_ip_pkt.is_empty() {
        return None;
    }
    match orig_ip_pkt[0] >> 4 {
        4 if orig_ip_pkt.len() >= 28 => {
            let ihl = ((orig_ip_pkt[0] & 0x0f) as usize) * 4;
            let proto = orig_ip_pkt[9];
            let proto_ok = if udp_only {
                proto == 17
            } else {
                proto == 17 || proto == 1
            };
            if ihl < 20 || orig_ip_pkt.len() < ihl + 8 || !proto_ok {
                return None;
            }
            // Quote original IP header + first 8 bytes of UDP header per RFC 792.
            let quoted_len = (ihl + 8).min(orig_ip_pkt.len());
            let icmp_len = 8 + quoted_len;
            let total_len = 20 + icmp_len;
            let mut pkt = vec![0u8; total_len];
            pkt[0] = 0x45;
            pkt[2..4].copy_from_slice(&(total_len as u16).to_be_bytes());
            pkt[8] = 64;
            pkt[9] = 1; // ICMPv4
            // Swap src/dst: reply comes from the unreachable dst back to local src.
            pkt[12..16].copy_from_slice(&orig_ip_pkt[16..20]);
            pkt[16..20].copy_from_slice(&orig_ip_pkt[12..16]);
            let ip_csum = checksum(&pkt[..20]);
            pkt[10..12].copy_from_slice(&ip_csum.to_be_bytes());

            // ICMP header: type=3 (Dest Unreachable), code=v4_code, unused=0
            pkt[20] = 3;
            pkt[21] = v4_code;
            pkt[28..28 + quoted_len].copy_from_slice(&orig_ip_pkt[..quoted_len]);
            let icmp_csum = checksum(&pkt[20..]);
            pkt[22..24].copy_from_slice(&icmp_csum.to_be_bytes());
            Some(pkt)
        }
        6 if orig_ip_pkt.len() >= 48 => {
            let nh = orig_ip_pkt[6];
            let proto_ok = if udp_only {
                nh == 17
            } else {
                nh == 17 || nh == 58
            };
            if !proto_ok {
                return None;
            }
            // Quote up to 512 bytes of original IPv6 packet (safely below 1280 min IPv6 MTU).
            let quoted_len = orig_ip_pkt.len().min(512);
            let icmp_len = 8 + quoted_len;
            let mut pkt = vec![0u8; 40 + icmp_len];
            pkt[0] = 0x60;
            pkt[4..6].copy_from_slice(&(icmp_len as u16).to_be_bytes());
            pkt[6] = 58; // ICMPv6
            pkt[7] = 64;
            pkt[8..24].copy_from_slice(&orig_ip_pkt[24..40]);
            pkt[24..40].copy_from_slice(&orig_ip_pkt[8..24]);

            // ICMPv6 header: type=1 (Dest Unreachable), code=v6_code, unused=0
            pkt[40] = 1;
            pkt[41] = v6_code;
            pkt[48..48 + quoted_len].copy_from_slice(&orig_ip_pkt[..quoted_len]);

            let mut pseudo = Vec::with_capacity(40 + icmp_len);
            pseudo.extend_from_slice(&pkt[8..24]);
            pseudo.extend_from_slice(&pkt[24..40]);
            pseudo.extend_from_slice(&(icmp_len as u32).to_be_bytes());
            pseudo.extend_from_slice(&[0, 0, 0, 58]);
            pseudo.extend_from_slice(&pkt[40..]);
            let icmp_csum = checksum(&pseudo);
            pkt[42..44].copy_from_slice(&icmp_csum.to_be_bytes());
            Some(pkt)
        }
        _ => None,
    }
}

/// Build an RFC 1191 ICMPv4 Fragmentation Needed (type=3, code=4, next-hop MTU) or
/// RFC 8201 / RFC 4443 ICMPv6 Packet Too Big (type=2, code=0, MTU) response for PMTUD.
pub(crate) fn build_icmp_packet_too_big_for_udp(
    orig_ip_pkt: &[u8],
    next_hop_mtu: u16,
) -> Option<Vec<u8>> {
    if orig_ip_pkt.is_empty() {
        return None;
    }
    let mtu = next_hop_mtu.max(1280);
    match orig_ip_pkt[0] >> 4 {
        4 if orig_ip_pkt.len() >= 28 => {
            let ihl = ((orig_ip_pkt[0] & 0x0f) as usize) * 4;
            if ihl < 20 || orig_ip_pkt.len() < ihl + 8 || orig_ip_pkt[9] != 17 {
                return None;
            }
            let quoted_len = (ihl + 8).min(orig_ip_pkt.len());
            let icmp_len = 8 + quoted_len;
            let total_len = 20 + icmp_len;
            let mut pkt = vec![0u8; total_len];
            pkt[0] = 0x45;
            pkt[2..4].copy_from_slice(&(total_len as u16).to_be_bytes());
            pkt[8] = 64;
            pkt[9] = 1; // ICMPv4
            pkt[12..16].copy_from_slice(&orig_ip_pkt[16..20]);
            pkt[16..20].copy_from_slice(&orig_ip_pkt[12..16]);
            let ip_csum = checksum(&pkt[..20]);
            pkt[10..12].copy_from_slice(&ip_csum.to_be_bytes());

            // ICMPv4 type=3, code=4 (Frag Needed), bytes 6..8 = next-hop MTU (RFC 1191)
            pkt[20] = 3;
            pkt[21] = 4;
            pkt[26..28].copy_from_slice(&mtu.to_be_bytes());
            pkt[28..28 + quoted_len].copy_from_slice(&orig_ip_pkt[..quoted_len]);
            let icmp_csum = checksum(&pkt[20..]);
            pkt[22..24].copy_from_slice(&icmp_csum.to_be_bytes());
            Some(pkt)
        }
        6 if orig_ip_pkt.len() >= 48 => {
            if orig_ip_pkt[6] != 17 {
                return None;
            }
            let quoted_len = orig_ip_pkt.len().min(512);
            let icmp_len = 8 + quoted_len;
            let mut pkt = vec![0u8; 40 + icmp_len];
            pkt[0] = 0x60;
            pkt[4..6].copy_from_slice(&(icmp_len as u16).to_be_bytes());
            pkt[6] = 58; // ICMPv6
            pkt[7] = 64;
            pkt[8..24].copy_from_slice(&orig_ip_pkt[24..40]);
            pkt[24..40].copy_from_slice(&orig_ip_pkt[8..24]);

            // ICMPv6 type=2 (Packet Too Big), code=0, bytes 4..8 = 32-bit MTU (RFC 4443)
            pkt[40] = 2;
            pkt[41] = 0;
            pkt[44..48].copy_from_slice(&(mtu as u32).to_be_bytes());
            pkt[48..48 + quoted_len].copy_from_slice(&orig_ip_pkt[..quoted_len]);

            let mut pseudo = Vec::with_capacity(40 + icmp_len);
            pseudo.extend_from_slice(&pkt[8..24]);
            pseudo.extend_from_slice(&pkt[24..40]);
            pseudo.extend_from_slice(&(icmp_len as u32).to_be_bytes());
            pseudo.extend_from_slice(&[0, 0, 0, 58]);
            pseudo.extend_from_slice(&pkt[40..]);
            let icmp_csum = checksum(&pseudo);
            pkt[42..44].copy_from_slice(&icmp_csum.to_be_bytes());
            Some(pkt)
        }
        _ => None,
    }
}

fn parse_icmp_echo_request(ip_pkt: &[u8]) -> Option<(IpAddr, IpAddr, u16, &[u8])> {
    if ip_pkt.is_empty() {
        return None;
    }
    match ip_pkt[0] >> 4 {
        4 => {
            if ip_pkt.len() < 28 {
                return None;
            }
            let ihl = ((ip_pkt[0] & 0x0f) as usize) * 4;
            if ihl < 20 || ip_pkt.len() < ihl + 8 || ip_pkt[9] != 1 {
                return None;
            }
            let total_len = u16::from_be_bytes([ip_pkt[2], ip_pkt[3]]) as usize;
            if total_len < ihl + 8 || total_len > ip_pkt.len() {
                return None;
            }
            let icmp = &ip_pkt[ihl..total_len];
            // ICMPv4 Echo Request: type=8, code=0
            if icmp[0] != 8 || icmp[1] != 0 {
                return None;
            }
            let src = IpAddr::V4(Ipv4Addr::new(
                ip_pkt[12], ip_pkt[13], ip_pkt[14], ip_pkt[15],
            ));
            let dst = IpAddr::V4(Ipv4Addr::new(
                ip_pkt[16], ip_pkt[17], ip_pkt[18], ip_pkt[19],
            ));
            let orig_id = u16::from_be_bytes([icmp[4], icmp[5]]);
            Some((src, dst, orig_id, icmp))
        }
        6 => {
            if ip_pkt.len() < 48 || ip_pkt[6] != 58 {
                return None;
            }
            let payload_len = u16::from_be_bytes([ip_pkt[4], ip_pkt[5]]) as usize;
            if payload_len < 8 || 40 + payload_len > ip_pkt.len() {
                return None;
            }
            let icmp = &ip_pkt[40..40 + payload_len];
            // ICMPv6 Echo Request: type=128, code=0
            if icmp[0] != 128 || icmp[1] != 0 {
                return None;
            }
            let mut s = [0u8; 16];
            let mut d = [0u8; 16];
            s.copy_from_slice(&ip_pkt[8..24]);
            d.copy_from_slice(&ip_pkt[24..40]);
            let orig_id = u16::from_be_bytes([icmp[4], icmp[5]]);
            Some((
                IpAddr::V6(Ipv6Addr::from(s)),
                IpAddr::V6(Ipv6Addr::from(d)),
                orig_id,
                icmp,
            ))
        }
        _ => None,
    }
}

fn build_icmp_echo_reply_ip_packet(
    src_peer: IpAddr,
    dst_client: IpAddr,
    orig_id: u16,
    icmp_reply: &[u8],
) -> Option<Vec<u8>> {
    if icmp_reply.len() < 8 {
        return None;
    }
    match (src_peer, dst_client) {
        (IpAddr::V4(s), IpAddr::V4(d)) => {
            // ICMPv4 Echo Reply: type=0, code=0
            if icmp_reply[0] != 0 || icmp_reply[1] != 0 {
                return None;
            }
            let total_len = 20 + icmp_reply.len();
            if total_len > u16::MAX as usize {
                return None;
            }
            let mut pkt = vec![0u8; total_len];
            pkt[0] = 0x45;
            pkt[2..4].copy_from_slice(&(total_len as u16).to_be_bytes());
            pkt[8] = 64;
            pkt[9] = 1;
            pkt[12..16].copy_from_slice(&s.octets());
            pkt[16..20].copy_from_slice(&d.octets());
            let ip_csum = checksum(&pkt[..20]);
            pkt[10..12].copy_from_slice(&ip_csum.to_be_bytes());

            pkt[20..].copy_from_slice(icmp_reply);
            // Restore original client Echo ID (kernel DGRAM ping socket overwrites id with local port).
            pkt[24..26].copy_from_slice(&orig_id.to_be_bytes());
            pkt[22..24].fill(0);
            let icmp_csum = checksum(&pkt[20..]);
            pkt[22..24].copy_from_slice(&icmp_csum.to_be_bytes());
            Some(pkt)
        }
        (IpAddr::V6(s), IpAddr::V6(d)) => {
            // ICMPv6 Echo Reply: type=129, code=0
            if icmp_reply[0] != 129 || icmp_reply[1] != 0 {
                return None;
            }
            let icmp_len = icmp_reply.len();
            if icmp_len > u16::MAX as usize {
                return None;
            }
            let mut pkt = vec![0u8; 40 + icmp_len];
            pkt[0] = 0x60;
            pkt[4..6].copy_from_slice(&(icmp_len as u16).to_be_bytes());
            pkt[6] = 58;
            pkt[7] = 64;
            pkt[8..24].copy_from_slice(&s.octets());
            pkt[24..40].copy_from_slice(&d.octets());

            pkt[40..].copy_from_slice(icmp_reply);
            pkt[44..46].copy_from_slice(&orig_id.to_be_bytes());
            pkt[42..44].fill(0);

            let mut pseudo = Vec::with_capacity(40 + icmp_len);
            pseudo.extend_from_slice(&pkt[8..24]);
            pseudo.extend_from_slice(&pkt[24..40]);
            pseudo.extend_from_slice(&(icmp_len as u32).to_be_bytes());
            pseudo.extend_from_slice(&[0, 0, 0, 58]);
            pseudo.extend_from_slice(&pkt[40..]);
            let icmp_csum = checksum(&pseudo);
            pkt[42..44].copy_from_slice(&icmp_csum.to_be_bytes());
            Some(pkt)
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn udp_direct_relay_echoes_dual_stack_ipv4_and_ipv6() {
        let srv_v4 = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let port_v4 = srv_v4.local_addr().unwrap().port();
        tokio::spawn(async move {
            let mut buf = [0u8; 2048];
            if let Ok((n, from)) = srv_v4.recv_from(&mut buf).await {
                let _ = srv_v4.send_to(&buf[..n], from).await;
            }
        });

        let srv_v6 = UdpSocket::bind("[::1]:0").await.unwrap();
        let port_v6 = srv_v6.local_addr().unwrap().port();
        tokio::spawn(async move {
            let mut buf = [0u8; 2048];
            if let Ok((n, from)) = srv_v6.recv_from(&mut buf).await {
                let _ = srv_v6.send_to(&buf[..n], from).await;
            }
        });

        let (ret_tx, mut ret_rx) = mpsc::channel(16);
        let relay = UdpDirectRelay::new(ret_tx);

        let pkt_v4 = build_udp_ip_packet(
            IpAddr::V4(Ipv4Addr::new(172, 19, 0, 1)),
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            51111,
            port_v4,
            b"direct-v4-udp",
        )
        .unwrap();
        assert!(relay.handle_outbound_ip_packet(&pkt_v4));

        let pkt_v6 = build_udp_ip_packet(
            IpAddr::V6("fdfe:dcba:9876::1".parse().unwrap()),
            IpAddr::V6(Ipv6Addr::LOCALHOST),
            52222,
            port_v6,
            b"direct-v6-udp",
        )
        .unwrap();
        assert!(relay.handle_outbound_ip_packet(&pkt_v6));

        let mut got_v4 = false;
        let mut got_v6 = false;
        for _ in 0..2 {
            let reply = tokio::time::timeout(Duration::from_secs(3), ret_rx.recv())
                .await
                .unwrap()
                .unwrap();
            let (s, d, sp, dp, payload) = parse_udp_ip_packet(&reply).unwrap();
            if s.is_ipv4() {
                assert_eq!(d, IpAddr::V4(Ipv4Addr::new(172, 19, 0, 1)));
                assert_eq!(sp, port_v4);
                assert_eq!(dp, 51111);
                assert_eq!(payload, b"direct-v4-udp");
                got_v4 = true;
            } else {
                assert_eq!(d, IpAddr::V6("fdfe:dcba:9876::1".parse().unwrap()));
                assert_eq!(sp, port_v6);
                assert_eq!(dp, 52222);
                assert_eq!(payload, b"direct-v6-udp");
                got_v6 = true;
            }
        }
        assert!(got_v4 && got_v6);
    }

    #[test]
    fn icmp_port_unreachable_builds_valid_ipv4_and_ipv6_packets() {
        let quic_v4 = build_udp_ip_packet(
            IpAddr::V4(Ipv4Addr::new(172, 19, 0, 1)),
            IpAddr::V4(Ipv4Addr::new(142, 250, 1, 1)),
            53100,
            443,
            b"quic-initial",
        )
        .unwrap();
        let icmp4 = build_icmp_port_unreachable_for_udp(&quic_v4).expect("icmpv4");
        assert_eq!(icmp4[0] >> 4, 4);
        assert_eq!(icmp4[9], 1); // ICMPv4
        assert_eq!(&icmp4[12..16], &[142, 250, 1, 1]);
        assert_eq!(&icmp4[16..20], &[172, 19, 0, 1]);
        assert_eq!(icmp4[20], 3); // Dest Unreachable
        assert_eq!(icmp4[21], 3); // Port Unreachable
        assert_eq!(checksum(&icmp4[..20]), 0);
        assert_eq!(checksum(&icmp4[20..]), 0);

        let quic_v6 = build_udp_ip_packet(
            IpAddr::V6("fdfe:dcba:9876::1".parse().unwrap()),
            IpAddr::V6("2404:6800:4005:800::200e".parse().unwrap()),
            53200,
            443,
            b"quic-v6-initial",
        )
        .unwrap();
        let icmp6 = build_icmp_port_unreachable_for_udp(&quic_v6).expect("icmpv6");
        assert_eq!(icmp6[0] >> 4, 6);
        assert_eq!(icmp6[6], 58); // ICMPv6
        assert_eq!(icmp6[40], 1); // Dest Unreachable
        assert_eq!(icmp6[41], 4); // Port Unreachable
        assert_eq!(&icmp6[8..24], &quic_v6[24..40]);
        assert_eq!(&icmp6[24..40], &quic_v6[8..24]);
    }

    #[test]
    fn icmp_packet_too_big_builds_valid_ipv4_and_ipv6_pmtud_packets() {
        let mut udp_v4 = build_udp_ip_packet(
            IpAddr::V4(Ipv4Addr::new(172, 19, 0, 1)),
            IpAddr::V4(Ipv4Addr::new(223, 5, 5, 5)),
            54000,
            443,
            &[0xab; 1450],
        )
        .unwrap();
        // Set IPv4 DF bit
        udp_v4[6] |= 0x40;
        let ptb4 = build_icmp_packet_too_big_for_udp(&udp_v4, 1400).expect("icmpv4 ptb");
        assert_eq!(ptb4[20], 3);
        assert_eq!(ptb4[21], 4);
        assert_eq!(u16::from_be_bytes([ptb4[26], ptb4[27]]), 1400);
        assert_eq!(checksum(&ptb4[..20]), 0);
        assert_eq!(checksum(&ptb4[20..]), 0);

        let udp_v6 = build_udp_ip_packet(
            IpAddr::V6("fdfe:dcba:9876::1".parse().unwrap()),
            IpAddr::V6("2400:3200::1".parse().unwrap()),
            54001,
            443,
            &[0xcd; 1430],
        )
        .unwrap();
        let ptb6 = build_icmp_packet_too_big_for_udp(&udp_v6, 1380).expect("icmpv6 ptb");
        assert_eq!(ptb6[40], 2);
        assert_eq!(ptb6[41], 0);
        assert_eq!(
            u32::from_be_bytes([ptb6[44], ptb6[45], ptb6[46], ptb6[47]]),
            1380
        );

        // Proactive check via UdpDirectRelay returns ICMP PTB immediately when physical MTU < pkt.len()
        set_underlying_physical_mtu(Some(1400));
        let (tx, mut rx) = mpsc::channel(4);
        let relay = UdpDirectRelay::new(tx);
        assert!(relay.handle_outbound_ip_packet(&udp_v4));
        let got = rx.try_recv().expect("proactive IPv4 ICMP Frag Needed");
        assert_eq!(got[20], 3);
        assert_eq!(got[21], 4);
        assert_eq!(u16::from_be_bytes([got[26], got[27]]), 1400);
        set_underlying_physical_mtu(None);
    }

    #[tokio::test]
    async fn udp_direct_burst_reserves_single_session_and_cancels_cleanly() {
        let cancel = CancellationToken::new();
        let (tx, _rx) = mpsc::channel(16);
        let relay = UdpDirectRelay::new_with_cancel(tx, cancel.clone());
        let pkt = build_udp_ip_packet(
            IpAddr::V4(Ipv4Addr::new(172, 19, 0, 1)),
            IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)),
            55123,
            9,
            b"burst",
        )
        .unwrap();

        for _ in 0..8 {
            assert!(relay.handle_outbound_ip_packet(&pkt));
        }
        assert_eq!(
            relay.sessions.len(),
            1,
            "burst for one flow must reserve exactly one session slot"
        );

        cancel.cancel();
        tokio::time::timeout(Duration::from_secs(2), async {
            while !relay.sessions.is_empty() {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("cancelled UDP direct relay task should exit and clean up its session");
        assert!(!relay.handle_outbound_ip_packet(&pkt));
    }

    #[tokio::test]
    async fn icmp_direct_echo_roundtrip_ipv4_and_ipv6() {
        let cancel = CancellationToken::new();
        let (tx, mut rx) = mpsc::channel(16);
        let relay = UdpDirectRelay::new_with_cancel(tx, cancel.clone());

        // 1. IPv4 Echo Request to 127.0.0.1 with orig_id=0x4242, seq=7
        let mut req_v4 = vec![0u8; 20 + 12];
        req_v4[0] = 0x45;
        let req_v4_len = req_v4.len() as u16;
        req_v4[2..4].copy_from_slice(&req_v4_len.to_be_bytes());
        req_v4[8] = 64;
        req_v4[9] = 1;
        req_v4[12..16].copy_from_slice(&[172, 19, 0, 1]);
        req_v4[16..20].copy_from_slice(&[127, 0, 0, 1]);
        let csum = checksum(&req_v4[..20]);
        req_v4[10..12].copy_from_slice(&csum.to_be_bytes());
        req_v4[20] = 8; // Echo Request
        req_v4[24..26].copy_from_slice(&0x4242u16.to_be_bytes());
        req_v4[26..28].copy_from_slice(&7u16.to_be_bytes());
        req_v4[28..32].copy_from_slice(b"vela");
        let icsum = checksum(&req_v4[20..]);
        req_v4[22..24].copy_from_slice(&icsum.to_be_bytes());

        assert!(relay.handle_outbound_icmp_packet(&req_v4));
        let rep_v4 = tokio::time::timeout(Duration::from_secs(2), rx.recv())
            .await
            .expect("ipv4 icmp reply timeout")
            .expect("channel open");
        assert_eq!(rep_v4[0] >> 4, 4);
        assert_eq!(rep_v4[9], 1);
        assert_eq!(&rep_v4[12..16], &[127, 0, 0, 1]);
        assert_eq!(&rep_v4[16..20], &[172, 19, 0, 1]);
        assert_eq!(checksum(&rep_v4[..20]), 0);
        assert_eq!(rep_v4[20], 0); // Echo Reply
        assert_eq!(u16::from_be_bytes([rep_v4[24], rep_v4[25]]), 0x4242);
        assert_eq!(u16::from_be_bytes([rep_v4[26], rep_v4[27]]), 7);
        assert_eq!(&rep_v4[28..32], b"vela");
        assert_eq!(checksum(&rep_v4[20..]), 0);

        // 2. IPv6 Echo Request to ::1 with orig_id=0x6464, seq=9
        let mut req_v6 = vec![0u8; 40 + 12];
        req_v6[0] = 0x60;
        req_v6[4..6].copy_from_slice(&12u16.to_be_bytes());
        req_v6[6] = 58;
        req_v6[7] = 64;
        let src_v6: Ipv6Addr = "fdfe:dcba:9876::1".parse().unwrap();
        let dst_v6 = Ipv6Addr::LOCALHOST;
        req_v6[8..24].copy_from_slice(&src_v6.octets());
        req_v6[24..40].copy_from_slice(&dst_v6.octets());
        req_v6[40] = 128; // Echo Request
        req_v6[44..46].copy_from_slice(&0x6464u16.to_be_bytes());
        req_v6[46..48].copy_from_slice(&9u16.to_be_bytes());
        req_v6[48..52].copy_from_slice(b"v6ok");

        assert!(relay.handle_outbound_icmp_packet(&req_v6));
        let rep_v6 = tokio::time::timeout(Duration::from_secs(2), rx.recv())
            .await
            .expect("ipv6 icmp reply timeout")
            .expect("channel open");
        assert_eq!(rep_v6[0] >> 4, 6);
        assert_eq!(rep_v6[6], 58);
        assert_eq!(&rep_v6[8..24], &dst_v6.octets());
        assert_eq!(&rep_v6[24..40], &src_v6.octets());
        assert_eq!(rep_v6[40], 129); // Echo Reply
        assert_eq!(u16::from_be_bytes([rep_v6[44], rep_v6[45]]), 0x6464);
        assert_eq!(u16::from_be_bytes([rep_v6[46], rep_v6[47]]), 9);
        assert_eq!(&rep_v6[48..52], b"v6ok");

        let mut pseudo = Vec::with_capacity(40 + 12);
        pseudo.extend_from_slice(&rep_v6[8..24]);
        pseudo.extend_from_slice(&rep_v6[24..40]);
        pseudo.extend_from_slice(&12u32.to_be_bytes());
        pseudo.extend_from_slice(&[0, 0, 0, 58]);
        pseudo.extend_from_slice(&rep_v6[40..]);
        assert_eq!(checksum(&pseudo), 0);

        cancel.cancel();
        tokio::time::timeout(Duration::from_secs(2), async {
            while !relay.icmp_sessions.is_empty() {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("cancelled ICMP direct sessions should clean up");
    }
}
