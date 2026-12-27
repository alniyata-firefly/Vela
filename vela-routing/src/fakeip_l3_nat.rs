//! Client-side pure-L3 FakeIP <-> RealIP header rewriter for Vela native `proxy_exit` nodes.
//!
//! Avoids pushing native `proxy_exit` traffic through `smoltcp` when FakeIP is enabled:
//! - Outbound (`TUN -> DataVnet`): rewrites `dst_ip: fake_ip -> real_ip` and updates IPv4/TCP/UDP/ICMPv6 checksums incrementally (RFC 1624).
//! - Inbound (`DataVnet -> TUN`): rewrites `src_ip: real_ip -> fake_ip` using the per-flow reverse table.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use dashmap::DashMap;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
struct ReverseKey {
    proto: u8,
    real_remote: IpAddr,
    remote_port: u16,
    local_port: u16,
}

struct ReverseEntry {
    fake_remote: IpAddr,
    last_seen_secs: AtomicU64,
}

#[derive(Clone, Debug)]
struct ResolvedEntry {
    endpoint_id: String,
    real_ip: IpAddr,
    expires_at_secs: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum L3RewriteAction {
    /// Packet was not targeting a FakeIP (untouched).
    NotFakeIp,
    /// Packet header rewritten in-place to `real_ip` and ready for pure-L3 `DataVnet`.
    Rewritten { real_ip: IpAddr },
    /// FakeIP has no cached `real_ip` yet; caller should resolve domain via `proxy_exit` and retry.
    NeedsResolve,
}

pub struct FakeIpL3Nat {
    epoch: Instant,
    /// fake_ip -> resolved real IP entries per endpoint (typically 1 element; zero-alloc lookup by IpAddr)
    resolved: DashMap<IpAddr, Vec<ResolvedEntry>>,
    /// reverse lookup for inbound return packets from `proxy_exit`
    reverse: DashMap<ReverseKey, ReverseEntry>,
}

impl Default for FakeIpL3Nat {
    fn default() -> Self {
        Self::new()
    }
}

impl FakeIpL3Nat {
    pub fn new() -> Self {
        Self {
            epoch: Instant::now(),
            resolved: DashMap::new(),
            reverse: DashMap::new(),
        }
    }

    #[inline]
    fn now_secs(&self) -> u64 {
        self.epoch.elapsed().as_secs()
    }

    pub fn insert_resolved(
        &self,
        fake_ip: IpAddr,
        endpoint_id: &str,
        real_ip: IpAddr,
        ttl: Duration,
    ) {
        let expires_at_secs = self.now_secs().saturating_add(ttl.as_secs().max(10));
        let mut entry = self.resolved.entry(fake_ip).or_default();
        if let Some(existing) = entry.iter_mut().find(|e| e.endpoint_id == endpoint_id) {
            existing.real_ip = real_ip;
            existing.expires_at_secs = expires_at_secs;
        } else {
            entry.push(ResolvedEntry {
                endpoint_id: endpoint_id.to_owned(),
                real_ip,
                expires_at_secs,
            });
        }
    }

    #[inline]
    pub fn lookup_resolved(&self, fake_ip: IpAddr, endpoint_id: &str) -> Option<IpAddr> {
        let now = self.now_secs();
        let guard = self.resolved.get(&fake_ip)?;
        guard
            .iter()
            .find(|e| e.endpoint_id == endpoint_id && e.expires_at_secs > now)
            .map(|e| e.real_ip)
    }

    /// Rewrite outbound L3 packet `dst_ip: fake_ip -> real_ip` in-place and record reverse mapping.
    pub fn rewrite_outbound(&self, packet: &mut [u8], endpoint_id: &str) -> L3RewriteAction {
        let Some((proto, _src_ip, dst_ip, src_port, dst_port)) = parse_l3_l4_tuple(packet) else {
            return L3RewriteAction::NotFakeIp;
        };
        let Some(real_ip) = self.lookup_resolved(dst_ip, endpoint_id) else {
            return L3RewriteAction::NeedsResolve;
        };
        if !rewrite_ip_addr_in_place(packet, false, dst_ip, real_ip) {
            return L3RewriteAction::NotFakeIp;
        }
        let key = ReverseKey {
            proto,
            real_remote: real_ip,
            remote_port: dst_port,
            local_port: src_port,
        };
        let now = self.now_secs();
        // Fast path: read-only DashMap lookup for established flows (zero shard write-lock contention).
        if let Some(existing) = self.reverse.get(&key) {
            if existing.fake_remote == dst_ip {
                if existing.last_seen_secs.load(Ordering::Relaxed) != now {
                    existing.last_seen_secs.store(now, Ordering::Relaxed);
                }
                return L3RewriteAction::Rewritten { real_ip };
            }
        }
        if self.reverse.len() >= 32_768 {
            self.gc_expired(Duration::from_secs(180));
        }
        self.reverse.insert(
            key,
            ReverseEntry {
                fake_remote: dst_ip,
                last_seen_secs: AtomicU64::new(now),
            },
        );
        L3RewriteAction::Rewritten { real_ip }
    }

    /// Rewrite inbound return packet from `proxy_exit` (`src_ip: real_ip -> fake_ip`) in-place.
    pub fn rewrite_inbound(&self, packet: &mut [u8]) -> bool {
        let Some((proto, src_ip, _dst_ip, src_port, dst_port)) = parse_l3_l4_tuple(packet) else {
            return false;
        };
        let key = ReverseKey {
            proto,
            real_remote: src_ip,
            remote_port: src_port,
            local_port: dst_port,
        };
        let Some(entry) = self.reverse.get(&key) else {
            return false;
        };
        let fake_ip = entry.fake_remote;
        let now = self.now_secs();
        if entry.last_seen_secs.load(Ordering::Relaxed) != now {
            entry.last_seen_secs.store(now, Ordering::Relaxed);
        }
        drop(entry);
        rewrite_ip_addr_in_place(packet, true, src_ip, fake_ip)
    }

    pub fn gc_expired(&self, idle_timeout: Duration) {
        let now = self.now_secs();
        let idle_secs = idle_timeout.as_secs();
        self.reverse.retain(|_, v| {
            now.saturating_sub(v.last_seen_secs.load(Ordering::Relaxed)) < idle_secs
        });
        self.resolved.retain(|_, list| {
            list.retain(|e| e.expires_at_secs > now);
            !list.is_empty()
        });
    }
}

fn parse_l3_l4_tuple(pkt: &[u8]) -> Option<(u8, IpAddr, IpAddr, u16, u16)> {
    if pkt.is_empty() {
        return None;
    }
    match pkt[0] >> 4 {
        4 => {
            if pkt.len() < 20 {
                return None;
            }
            let ihl = ((pkt[0] & 0x0f) as usize) * 4;
            if ihl < 20 || pkt.len() < ihl {
                return None;
            }
            let proto = pkt[9];
            let src = IpAddr::V4(Ipv4Addr::new(pkt[12], pkt[13], pkt[14], pkt[15]));
            let dst = IpAddr::V4(Ipv4Addr::new(pkt[16], pkt[17], pkt[18], pkt[19]));
            let (sp, dp) = parse_ports(proto, &pkt[ihl..]);
            Some((proto, src, dst, sp, dp))
        }
        6 => {
            if pkt.len() < 40 {
                return None;
            }
            let proto = pkt[6];
            let mut s = [0u8; 16];
            let mut d = [0u8; 16];
            s.copy_from_slice(&pkt[8..24]);
            d.copy_from_slice(&pkt[24..40]);
            let (sp, dp) = parse_ports(proto, &pkt[40..]);
            Some((
                proto,
                IpAddr::V6(Ipv6Addr::from(s)),
                IpAddr::V6(Ipv6Addr::from(d)),
                sp,
                dp,
            ))
        }
        _ => None,
    }
}

fn parse_ports(proto: u8, l4: &[u8]) -> (u16, u16) {
    match proto {
        6 | 17 if l4.len() >= 4 => (
            u16::from_be_bytes([l4[0], l4[1]]),
            u16::from_be_bytes([l4[2], l4[3]]),
        ),
        1 | 58 if l4.len() >= 6 => {
            // ICMP / ICMPv6 Echo ID for symmetric NAT matching
            let id = u16::from_be_bytes([l4[4], l4[5]]);
            (id, id)
        }
        _ => (0, 0),
    }
}

fn rewrite_ip_addr_in_place(pkt: &mut [u8], is_src: bool, old_ip: IpAddr, new_ip: IpAddr) -> bool {
    match (old_ip, new_ip) {
        (IpAddr::V4(old), IpAddr::V4(new)) => {
            if pkt.len() < 20 || (pkt[0] >> 4) != 4 {
                return false;
            }
            let ihl = ((pkt[0] & 0x0f) as usize) * 4;
            if ihl < 20 || pkt.len() < ihl {
                return false;
            }
            let proto = pkt[9];
            let off = if is_src { 12 } else { 16 };
            let old_bytes = old.octets();
            let new_bytes = new.octets();
            pkt[off..off + 4].copy_from_slice(&new_bytes);
            // Update IPv4 header checksum
            let ip_csum = u16::from_be_bytes([pkt[10], pkt[11]]);
            let ip_csum = csum_replace_bytes(ip_csum, &old_bytes, &new_bytes);
            pkt[10..12].copy_from_slice(&ip_csum.to_be_bytes());
            // Update L4 pseudo-header checksum
            update_l4_csum(&mut pkt[ihl..], proto, &old_bytes, &new_bytes, false);
            true
        }
        (IpAddr::V6(old), IpAddr::V6(new)) => {
            if pkt.len() < 40 || (pkt[0] >> 4) != 6 {
                return false;
            }
            let proto = pkt[6];
            let off = if is_src { 8 } else { 24 };
            let old_bytes = old.octets();
            let new_bytes = new.octets();
            pkt[off..off + 16].copy_from_slice(&new_bytes);
            update_l4_csum(&mut pkt[40..], proto, &old_bytes, &new_bytes, true);
            true
        }
        _ => false,
    }
}

fn update_l4_csum(l4: &mut [u8], proto: u8, old: &[u8], new: &[u8], is_v6: bool) {
    match proto {
        6 if l4.len() >= 18 => {
            let csum = u16::from_be_bytes([l4[16], l4[17]]);
            let updated = csum_replace_bytes(csum, old, new);
            l4[16..18].copy_from_slice(&updated.to_be_bytes());
        }
        17 if l4.len() >= 8 => {
            let csum = u16::from_be_bytes([l4[6], l4[7]]);
            if csum != 0 || is_v6 {
                let mut updated = csum_replace_bytes(csum, old, new);
                if updated == 0 {
                    updated = 0xffff;
                }
                l4[6..8].copy_from_slice(&updated.to_be_bytes());
            }
        }
        58 if l4.len() >= 4 => {
            let csum = u16::from_be_bytes([l4[2], l4[3]]);
            let updated = csum_replace_bytes(csum, old, new);
            l4[2..4].copy_from_slice(&updated.to_be_bytes());
        }
        _ => {}
    }
}

/// RFC 1624 incremental 16-bit one's complement checksum update.
fn csum_replace_bytes(mut csum: u16, old: &[u8], new: &[u8]) -> u16 {
    debug_assert_eq!(old.len(), new.len());
    debug_assert_eq!(old.len() % 2, 0);
    let mut sum = (!csum) as u32;
    for chunk in old.chunks_exact(2).zip(new.chunks_exact(2)) {
        let o = u16::from_be_bytes([chunk.0[0], chunk.0[1]]) as u32;
        let n = u16::from_be_bytes([chunk.1[0], chunk.1[1]]) as u32;
        sum += (!o & 0xffff) + n;
        sum = (sum & 0xffff) + (sum >> 16);
    }
    sum = (sum & 0xffff) + (sum >> 16);
    csum = !(sum as u16);
    csum
}

#[cfg(test)]
mod tests {
    use super::*;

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

    #[test]
    fn rewrites_ipv4_tcp_outbound_and_inbound_with_valid_checksums() {
        let nat = FakeIpL3Nat::new();
        let fake_ip: IpAddr = "198.18.0.42".parse().unwrap();
        let real_ip: IpAddr = "142.250.190.4".parse().unwrap();
        nat.insert_resolved(fake_ip, "tw-exit", real_ip, Duration::from_secs(60));

        // Build valid IPv4 + TCP SYN packet
        let mut pkt = vec![0u8; 40];
        pkt[0] = 0x45;
        pkt[2..4].copy_from_slice(&40u16.to_be_bytes());
        pkt[8] = 64;
        pkt[9] = 6; // TCP
        pkt[12..16].copy_from_slice(&[10, 144, 144, 2]);
        pkt[16..20].copy_from_slice(&[198, 18, 0, 42]);
        let ip_csum = internet_checksum(&pkt[0..20]);
        pkt[10..12].copy_from_slice(&ip_csum.to_be_bytes());
        // TCP src=50000 dst=443
        pkt[20..22].copy_from_slice(&50000u16.to_be_bytes());
        pkt[22..24].copy_from_slice(&443u16.to_be_bytes());
        pkt[32] = 0x50;
        let mut pseudo = Vec::new();
        pseudo.extend_from_slice(&pkt[12..20]);
        pseudo.extend_from_slice(&[0, 6, 0, 20]);
        pseudo.extend_from_slice(&pkt[20..40]);
        let tcp_csum = internet_checksum(&pseudo);
        pkt[36..38].copy_from_slice(&tcp_csum.to_be_bytes());

        assert_eq!(
            nat.rewrite_outbound(&mut pkt, "tw-exit"),
            L3RewriteAction::Rewritten { real_ip }
        );
        assert_eq!(&pkt[16..20], &[142, 250, 190, 4]);
        assert_eq!(internet_checksum(&pkt[0..20]), 0);

        // Verify TCP checksum over rewritten packet
        let mut pseudo_after = Vec::new();
        pseudo_after.extend_from_slice(&pkt[12..20]);
        pseudo_after.extend_from_slice(&[0, 6, 0, 20]);
        pseudo_after.extend_from_slice(&pkt[20..40]);
        assert_eq!(internet_checksum(&pseudo_after), 0);

        // Build return packet (real_ip:443 -> 10.144.144.2:50000) and verify inbound rewrite back to fake_ip
        let mut ret = pkt.clone();
        ret[12..16].copy_from_slice(&[142, 250, 190, 4]);
        ret[16..20].copy_from_slice(&[10, 144, 144, 2]);
        ret[10..12].copy_from_slice(&[0, 0]);
        let rcsum = internet_checksum(&ret[0..20]);
        ret[10..12].copy_from_slice(&rcsum.to_be_bytes());
        ret[20..22].copy_from_slice(&443u16.to_be_bytes());
        ret[22..24].copy_from_slice(&50000u16.to_be_bytes());

        assert!(nat.rewrite_inbound(&mut ret));
        assert_eq!(&ret[12..16], &[198, 18, 0, 42]);
        assert_eq!(internet_checksum(&ret[0..20]), 0);
    }

    #[test]
    fn rewrites_ipv6_tcp_outbound_and_inbound_with_valid_checksums() {
        let nat = FakeIpL3Nat::new();
        let src_v6: Ipv6Addr = "fd00:144::2".parse().unwrap();
        let fake_v6: Ipv6Addr = "fc00::42".parse().unwrap();
        let real_v6: Ipv6Addr = "2606:4700:4700::1111".parse().unwrap();
        nat.insert_resolved(
            IpAddr::V6(fake_v6),
            "tw-exit",
            IpAddr::V6(real_v6),
            Duration::from_secs(60),
        );

        let tcp_checksum_v6 = |s: Ipv6Addr, d: Ipv6Addr, tcp: &[u8]| -> u16 {
            let mut pseudo = Vec::with_capacity(40 + tcp.len());
            pseudo.extend_from_slice(&s.octets());
            pseudo.extend_from_slice(&d.octets());
            pseudo.extend_from_slice(&(tcp.len() as u32).to_be_bytes());
            pseudo.extend_from_slice(&[0, 0, 0, 6]);
            pseudo.extend_from_slice(tcp);
            internet_checksum(&pseudo)
        };

        let mut pkt = vec![0u8; 60];
        pkt[0] = 0x60;
        pkt[4..6].copy_from_slice(&20u16.to_be_bytes());
        pkt[6] = 6; // TCP
        pkt[7] = 64;
        pkt[8..24].copy_from_slice(&src_v6.octets());
        pkt[24..40].copy_from_slice(&fake_v6.octets());
        pkt[40..42].copy_from_slice(&51234u16.to_be_bytes());
        pkt[42..44].copy_from_slice(&443u16.to_be_bytes());
        pkt[52] = 0x50;
        let csum = tcp_checksum_v6(src_v6, fake_v6, &pkt[40..60]);
        pkt[56..58].copy_from_slice(&csum.to_be_bytes());

        assert_eq!(
            nat.rewrite_outbound(&mut pkt, "tw-exit"),
            L3RewriteAction::Rewritten {
                real_ip: IpAddr::V6(real_v6)
            }
        );
        assert_eq!(&pkt[24..40], &real_v6.octets());
        assert_eq!(tcp_checksum_v6(src_v6, real_v6, &pkt[40..60]), 0);

        // Return packet: real_v6:443 -> src_v6:51234
        let mut ret = vec![0u8; 60];
        ret[0] = 0x60;
        ret[4..6].copy_from_slice(&20u16.to_be_bytes());
        ret[6] = 6;
        ret[7] = 64;
        ret[8..24].copy_from_slice(&real_v6.octets());
        ret[24..40].copy_from_slice(&src_v6.octets());
        ret[40..42].copy_from_slice(&443u16.to_be_bytes());
        ret[42..44].copy_from_slice(&51234u16.to_be_bytes());
        ret[52] = 0x50;
        let rcsum = tcp_checksum_v6(real_v6, src_v6, &ret[40..60]);
        ret[56..58].copy_from_slice(&rcsum.to_be_bytes());

        assert!(nat.rewrite_inbound(&mut ret));
        assert_eq!(&ret[8..24], &fake_v6.octets());
        assert_eq!(tcp_checksum_v6(fake_v6, src_v6, &ret[40..60]), 0);
    }
}
