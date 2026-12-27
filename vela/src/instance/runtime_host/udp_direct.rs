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
use tokio::net::UdpSocket;
use tokio::sync::mpsc;

const MAX_UDP_DIRECT_SESSIONS: usize = 512;
const UDP_DIRECT_IDLE_SECS: u64 = 60;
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

struct UdpDirectSession {
    socket: Arc<UdpSocket>,
    last_active_secs: Arc<AtomicU64>,
}

pub(crate) struct UdpDirectRelay {
    sessions: Arc<DashMap<UdpDirectKey, UdpDirectSession>>,
    return_tx: mpsc::Sender<Vec<u8>>,
    epoch: Instant,
}

impl UdpDirectRelay {
    pub(crate) fn new(return_tx: mpsc::Sender<Vec<u8>>) -> Self {
        Self {
            sessions: Arc::new(DashMap::new()),
            return_tx,
            epoch: Instant::now(),
        }
    }

    fn now_secs(&self) -> u64 {
        self.epoch.elapsed().as_secs()
    }

    /// Forward an outbound raw IPv4/IPv6 UDP packet directly out of a host socket.
    /// Returns `true` if accepted by the relay.
    pub(crate) fn handle_outbound_ip_packet(&self, ip_pkt: &[u8]) -> bool {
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
            existing.last_active_secs.store(now, Ordering::Relaxed);
            match existing.socket.try_send_to(payload, target) {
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
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    let sock = existing.socket.clone();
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
                            }
                        }
                    });
                    return true;
                }
                Err(_) => return true,
            }
        }

        if self.sessions.len() >= MAX_UDP_DIRECT_SESSIONS {
            self.sessions.retain(|_, v| {
                now.saturating_sub(v.last_active_secs.load(Ordering::Relaxed))
                    < UDP_DIRECT_IDLE_SECS
            });
            if self.sessions.len() >= MAX_UDP_DIRECT_SESSIONS {
                return false;
            }
        }

        let sessions = self.sessions.clone();
        let return_tx = self.return_tx.clone();
        let epoch = self.epoch;
        let data = payload.to_vec();
        let orig_hdr = ip_pkt[..ip_pkt.len().min(512)].to_vec();
        let orig_len = ip_pkt.len();
        tokio::spawn(async move {
            let bind_addr = if key.dst_is_v6 { "[::]:0" } else { "0.0.0.0:0" };
            let Ok(sock) = UdpSocket::bind(bind_addr).await else {
                return;
            };
            let sock = Arc::new(sock);
            let last_active = Arc::new(AtomicU64::new(epoch.elapsed().as_secs()));
            sessions.insert(
                key,
                UdpDirectSession {
                    socket: sock.clone(),
                    last_active_secs: last_active.clone(),
                },
            );
            if let Err(err) = sock.send_to(&data, target).await {
                if is_emsgsize(&err) {
                    if let Some(icmp) = build_icmp_packet_too_big_for_udp(
                        &orig_hdr,
                        effective_pmtud_next_hop(orig_len),
                    ) {
                        let _ = return_tx.try_send(icmp);
                    }
                }
            }

            let mut buf = vec![0u8; UDP_DIRECT_RECV_BUF_BYTES];
            loop {
                match tokio::time::timeout(
                    Duration::from_secs(UDP_DIRECT_IDLE_SECS),
                    sock.recv_from(&mut buf),
                )
                .await
                {
                    Ok(Ok((n, from))) => {
                        last_active.store(epoch.elapsed().as_secs(), Ordering::Relaxed);
                        if let Some(reply_pkt) = build_udp_ip_packet(
                            from.ip(),
                            key.src_ip,
                            from.port(),
                            key.src_port,
                            &buf[..n],
                        ) {
                            let _ = return_tx.try_send(reply_pkt);
                        }
                    }
                    _ => break,
                }
            }
            sessions.remove(&key);
        });
        true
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
    if orig_ip_pkt.is_empty() {
        return None;
    }
    match orig_ip_pkt[0] >> 4 {
        4 if orig_ip_pkt.len() >= 28 => {
            let ihl = ((orig_ip_pkt[0] & 0x0f) as usize) * 4;
            if ihl < 20 || orig_ip_pkt.len() < ihl + 8 || orig_ip_pkt[9] != 17 {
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

            // ICMP header: type=3 (Dest Unreachable), code=3 (Port Unreachable), unused=0
            pkt[20] = 3;
            pkt[21] = 3;
            pkt[28..28 + quoted_len].copy_from_slice(&orig_ip_pkt[..quoted_len]);
            let icmp_csum = checksum(&pkt[20..]);
            pkt[22..24].copy_from_slice(&icmp_csum.to_be_bytes());
            Some(pkt)
        }
        6 if orig_ip_pkt.len() >= 48 => {
            if orig_ip_pkt[6] != 17 {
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

            // ICMPv6 header: type=1 (Dest Unreachable), code=4 (Port Unreachable), unused=0
            pkt[40] = 1;
            pkt[41] = 4;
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
}
