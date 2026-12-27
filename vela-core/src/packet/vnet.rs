//! Virtio-net GSO/USO super-packet helpers shared between `vela-core` and native Linux TUN.
//!
//! Wire format for `PacketType::DataVnet`:
//! `[10-byte little-endian VirtioNetHdr][IPv4/IPv6 packet or GSO/USO super-packet]`
//!
//! Negotiated per-connection via `TUNNEL_GSO_FEATURE` (`"tunnel-gso-v1"`) on reliable stream
//! tunnels (`reality://`, `tcp://`). When the destination peer or tunnel does not support
//! `tunnel-gso-v1`, `split_vnet_packet` transparently segments the super-packet into
//! RFC-compliant MTU `PacketType::Data` packets with verified IPv4/TCP/UDP checksums.

use std::{
    collections::VecDeque,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
};

use bytes::{BufMut, BytesMut};

use crate::packet::{TAIL_RESERVED_SIZE, ZCPacket, ZCPacketType};

pub const TUNNEL_GSO_FEATURE: &str = "tunnel-gso-v1";

pub const VIRTIO_NET_HDR_LEN: usize = 10;
pub const VIRTIO_NET_HDR_F_NEEDS_CSUM: u8 = 1;
pub const VIRTIO_NET_HDR_GSO_NONE: u8 = 0;
pub const VIRTIO_NET_HDR_GSO_TCPV4: u8 = 1;
pub const VIRTIO_NET_HDR_GSO_TCPV6: u8 = 4;
pub const VIRTIO_NET_HDR_GSO_UDP_L4: u8 = 5;
pub const VIRTIO_NET_HDR_GSO_ECN: u8 = 0x80;

const IPPROTO_TCP: u8 = 6;
const IPPROTO_UDP: u8 = 17;

const TCP_FLAG_FIN: u8 = 0x01;
const TCP_FLAG_PSH: u8 = 0x08;
const TCP_FLAG_CWR: u8 = 0x80;

#[repr(C)]
#[derive(Clone, Copy, Default, Debug, PartialEq, Eq)]
pub struct VirtioNetHdr {
    pub flags: u8,
    pub gso_type: u8,
    pub hdr_len: u16,
    pub gso_size: u16,
    pub csum_start: u16,
    pub csum_offset: u16,
}

impl VirtioNetHdr {
    #[inline]
    pub fn from_le_bytes(b: &[u8]) -> Self {
        Self {
            flags: b[0],
            gso_type: b[1],
            hdr_len: u16::from_le_bytes([b[2], b[3]]),
            gso_size: u16::from_le_bytes([b[4], b[5]]),
            csum_start: u16::from_le_bytes([b[6], b[7]]),
            csum_offset: u16::from_le_bytes([b[8], b[9]]),
        }
    }

    #[inline]
    pub fn to_le_bytes(self) -> [u8; VIRTIO_NET_HDR_LEN] {
        let mut out = [0u8; VIRTIO_NET_HDR_LEN];
        out[0] = self.flags;
        out[1] = self.gso_type;
        out[2..4].copy_from_slice(&self.hdr_len.to_le_bytes());
        out[4..6].copy_from_slice(&self.gso_size.to_le_bytes());
        out[6..8].copy_from_slice(&self.csum_start.to_le_bytes());
        out[8..10].copy_from_slice(&self.csum_offset.to_le_bytes());
        out
    }

    #[inline]
    pub fn is_plain(&self) -> bool {
        (self.gso_type & !VIRTIO_NET_HDR_GSO_ECN) == VIRTIO_NET_HDR_GSO_NONE
            && (self.flags & VIRTIO_NET_HDR_F_NEEDS_CSUM) == 0
    }
}

/// Extracts IPv4/IPv6 `(source, destination)` addresses from a `DataVnet` payload
/// (`[10-byte VirtioNetHdr][IP packet or GSO super-packet]`).
pub fn parse_vnet_ip_addrs(vnet_payload: &[u8]) -> anyhow::Result<(IpAddr, IpAddr)> {
    if vnet_payload.len() <= VIRTIO_NET_HDR_LEN {
        anyhow::bail!("vnet packet too short");
    }
    let pkt = &vnet_payload[VIRTIO_NET_HDR_LEN..];
    match pkt[0] >> 4 {
        4 => {
            if pkt.len() < 20 {
                anyhow::bail!("vnet IPv4 packet shorter than 20 bytes");
            }
            let ihl = usize::from(pkt[0] & 0x0f) * 4;
            let total_len = usize::from(u16::from_be_bytes([pkt[2], pkt[3]]));
            if ihl < 20 || pkt.len() < ihl || (total_len != 0 && total_len != pkt.len()) {
                anyhow::bail!("invalid vnet IPv4 header or length");
            }
            Ok((
                IpAddr::V4(Ipv4Addr::new(pkt[12], pkt[13], pkt[14], pkt[15])),
                IpAddr::V4(Ipv4Addr::new(pkt[16], pkt[17], pkt[18], pkt[19])),
            ))
        }
        6 => {
            if pkt.len() < 40 {
                anyhow::bail!("vnet IPv6 packet shorter than 40 bytes");
            }
            let plen = usize::from(u16::from_be_bytes([pkt[4], pkt[5]]));
            if plen != 0 && 40 + plen != pkt.len() {
                anyhow::bail!("invalid vnet IPv6 payload length");
            }
            Ok((
                IpAddr::V6(Ipv6Addr::from(
                    <[u8; 16]>::try_from(&pkt[8..24]).expect("checked IPv6 header length"),
                )),
                IpAddr::V6(Ipv6Addr::from(
                    <[u8; 16]>::try_from(&pkt[24..40]).expect("checked IPv6 header length"),
                )),
            ))
        }
        v => anyhow::bail!("unsupported vnet IP version: {v}"),
    }
}

// ---------------------------------------------------------------------------
// Internet Checksum Helpers (RFC 1071 / RFC 791 / RFC 8200)
// ---------------------------------------------------------------------------

#[inline]
pub fn checksum_add_slice(mut sum: u32, data: &[u8]) -> u32 {
    let mut chunks = data.chunks_exact(2);
    for pair in &mut chunks {
        sum += u16::from_be_bytes([pair[0], pair[1]]) as u32;
    }
    if let Some(&rem) = chunks.remainder().first() {
        sum += (rem as u32) << 8;
    }
    sum
}

#[inline]
pub fn checksum_fold(mut sum: u32) -> u16 {
    while (sum >> 16) != 0 {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    sum as u16
}

#[inline]
pub fn ipv4_header_checksum(hdr: &[u8]) -> u16 {
    let mut sum = checksum_add_slice(0, &hdr[..10]);
    sum = checksum_add_slice(sum, &hdr[12..]);
    !checksum_fold(sum)
}

#[inline]
pub fn ipv4_pseudo_sum(pkt: &[u8], proto: u8, l4_len: u16) -> u32 {
    let mut sum = checksum_add_slice(0, &pkt[12..20]);
    sum += proto as u32;
    sum += l4_len as u32;
    sum
}

#[inline]
pub fn ipv6_pseudo_sum(pkt: &[u8], proto: u8, l4_len: u32) -> u32 {
    let mut sum = checksum_add_slice(0, &pkt[8..40]);
    sum += (l4_len >> 16) + (l4_len & 0xFFFF);
    sum += proto as u32;
    sum
}

/// Completes a `VIRTIO_NET_HDR_F_NEEDS_CSUM` partial checksum in-place (equivalent to Linux
/// `skb_checksum_help()`). Works for any protocol (TCPv4/6, UDPv4/6, ICMPv6, etc.).
pub fn complete_partial_checksum(pkt: &mut [u8], csum_start: usize, csum_offset: usize) -> bool {
    let csum_pos = match csum_start.checked_add(csum_offset) {
        Some(p) if p + 2 <= pkt.len() => p,
        _ => return false,
    };
    let sum = checksum_add_slice(0, &pkt[csum_start..]);
    let mut csum = !checksum_fold(sum);
    // RFC 768 / RFC 8200: UDP checksum 0x0000 is transmitted as 0xFFFF.
    if csum == 0 && csum_offset == 6 {
        csum = 0xFFFF;
    }
    pkt[csum_pos..csum_pos + 2].copy_from_slice(&csum.to_be_bytes());
    true
}

fn alloc_nic_zcpacket(payload_len: usize) -> (BytesMut, usize) {
    let offset = ZCPacketType::NIC.get_packet_offsets().payload_offset;
    let mut buf = BytesMut::with_capacity(offset + payload_len + TAIL_RESERVED_SIZE);
    buf.put_bytes(0, offset);
    (buf, offset)
}

fn finish_nic_zcpacket(buf: BytesMut) -> ZCPacket {
    ZCPacket::new_from_buf(buf, ZCPacketType::NIC)
}

/// Decodes one `[VirtioNetHdr][IP packet or GSO/USO super-packet]` buffer into one or more
/// RFC-compliant MTU `ZCPacket`s appended to `out`.
pub fn split_vnet_packet(raw: &[u8], out: &mut VecDeque<ZCPacket>) {
    if raw.len() <= VIRTIO_NET_HDR_LEN {
        return;
    }
    let hdr = VirtioNetHdr::from_le_bytes(&raw[..VIRTIO_NET_HDR_LEN]);
    let pkt = &raw[VIRTIO_NET_HDR_LEN..];
    let gso_type = hdr.gso_type & !VIRTIO_NET_HDR_GSO_ECN;
    let gso_size = hdr.gso_size as usize;

    if gso_type == VIRTIO_NET_HDR_GSO_NONE || gso_size == 0 {
        let (mut buf, offset) = alloc_nic_zcpacket(pkt.len());
        buf.extend_from_slice(pkt);
        if (hdr.flags & VIRTIO_NET_HDR_F_NEEDS_CSUM) != 0 {
            let _ = complete_partial_checksum(
                &mut buf[offset..],
                hdr.csum_start as usize,
                hdr.csum_offset as usize,
            );
        }
        out.push_back(finish_nic_zcpacket(buf));
        return;
    }

    match gso_type {
        VIRTIO_NET_HDR_GSO_TCPV4 | VIRTIO_NET_HDR_GSO_TCPV6 => {
            if !split_tcp_gso(pkt, &hdr, gso_type == VIRTIO_NET_HDR_GSO_TCPV6, out) {
                emit_fallback(pkt, &hdr, out);
            }
        }
        VIRTIO_NET_HDR_GSO_UDP_L4 => {
            if !split_udp_gso(pkt, &hdr, out) {
                emit_fallback(pkt, &hdr, out);
            }
        }
        _ => emit_fallback(pkt, &hdr, out),
    }
}

fn emit_fallback(pkt: &[u8], hdr: &VirtioNetHdr, out: &mut VecDeque<ZCPacket>) {
    let (mut buf, offset) = alloc_nic_zcpacket(pkt.len());
    buf.extend_from_slice(pkt);
    if (hdr.flags & VIRTIO_NET_HDR_F_NEEDS_CSUM) != 0 {
        let _ = complete_partial_checksum(
            &mut buf[offset..],
            hdr.csum_start as usize,
            hdr.csum_offset as usize,
        );
    }
    out.push_back(finish_nic_zcpacket(buf));
}

fn split_tcp_gso(
    pkt: &[u8],
    hdr: &VirtioNetHdr,
    is_v6: bool,
    out: &mut VecDeque<ZCPacket>,
) -> bool {
    let ip_hdr_len = if hdr.csum_start > 0 {
        hdr.csum_start as usize
    } else if is_v6 {
        40
    } else {
        if pkt.is_empty() {
            return false;
        }
        ((pkt[0] & 0x0F) as usize) * 4
    };
    if pkt.len() < ip_hdr_len + 20 {
        return false;
    }
    if is_v6 && (pkt[0] >> 4 != 6 || ip_hdr_len < 40) {
        return false;
    }
    if !is_v6 && (pkt[0] >> 4 != 4 || ip_hdr_len < 20) {
        return false;
    }
    let tcp_hdr_len = ((pkt[ip_hdr_len + 12] >> 4) as usize) * 4;
    if tcp_hdr_len < 20 || pkt.len() < ip_hdr_len + tcp_hdr_len {
        return false;
    }
    let full_hdr_len = ip_hdr_len + tcp_hdr_len;
    let payload = &pkt[full_hdr_len..];
    let gso_size = hdr.gso_size as usize;
    if payload.is_empty() || gso_size == 0 {
        return false;
    }

    let base_seq = u32::from_be_bytes([
        pkt[ip_hdr_len + 4],
        pkt[ip_hdr_len + 5],
        pkt[ip_hdr_len + 6],
        pkt[ip_hdr_len + 7],
    ]);
    let orig_flags = pkt[ip_hdr_len + 13];
    let base_ip_id = if !is_v6 {
        u16::from_be_bytes([pkt[4], pkt[5]])
    } else {
        0
    };

    let mut off = 0usize;
    let mut seg_idx = 0u16;
    while off < payload.len() {
        let chunk_len = (payload.len() - off).min(gso_size);
        let is_first = off == 0;
        let is_last = off + chunk_len == payload.len();
        let seg_len = full_hdr_len + chunk_len;

        let (mut buf, offset) = alloc_nic_zcpacket(seg_len);
        buf.extend_from_slice(&pkt[..full_hdr_len]);
        buf.extend_from_slice(&payload[off..off + chunk_len]);
        let seg = &mut buf[offset..];

        let l4_len = tcp_hdr_len + chunk_len;
        if is_v6 {
            let v6_plen = (seg_len - 40) as u16;
            seg[4..6].copy_from_slice(&v6_plen.to_be_bytes());
        } else {
            let total_len = seg_len as u16;
            seg[2..4].copy_from_slice(&total_len.to_be_bytes());
            seg[4..6].copy_from_slice(&base_ip_id.wrapping_add(seg_idx).to_be_bytes());
            let ip_csum = ipv4_header_checksum(&seg[..ip_hdr_len]);
            seg[10..12].copy_from_slice(&ip_csum.to_be_bytes());
        }

        let seg_seq = base_seq.wrapping_add(off as u32);
        seg[ip_hdr_len + 4..ip_hdr_len + 8].copy_from_slice(&seg_seq.to_be_bytes());
        let mut flags = orig_flags;
        if !is_first {
            flags &= !TCP_FLAG_CWR;
        }
        if !is_last {
            flags &= !(TCP_FLAG_FIN | TCP_FLAG_PSH);
        }
        seg[ip_hdr_len + 13] = flags;
        seg[ip_hdr_len + 16..ip_hdr_len + 18].copy_from_slice(&[0, 0]);

        let pseudo = if is_v6 {
            ipv6_pseudo_sum(seg, IPPROTO_TCP, l4_len as u32)
        } else {
            ipv4_pseudo_sum(seg, IPPROTO_TCP, l4_len as u16)
        };
        let tcp_csum = !checksum_fold(checksum_add_slice(pseudo, &seg[ip_hdr_len..]));
        seg[ip_hdr_len + 16..ip_hdr_len + 18].copy_from_slice(&tcp_csum.to_be_bytes());

        out.push_back(finish_nic_zcpacket(buf));
        off += chunk_len;
        seg_idx = seg_idx.wrapping_add(1);
    }
    true
}

fn split_udp_gso(pkt: &[u8], hdr: &VirtioNetHdr, out: &mut VecDeque<ZCPacket>) -> bool {
    if pkt.is_empty() {
        return false;
    }
    let is_v6 = (pkt[0] >> 4) == 6;
    let ip_hdr_len = if hdr.csum_start > 0 {
        hdr.csum_start as usize
    } else if is_v6 {
        40
    } else {
        ((pkt[0] & 0x0F) as usize) * 4
    };
    if pkt.len() < ip_hdr_len + 8 {
        return false;
    }
    let full_hdr_len = ip_hdr_len + 8;
    let payload = &pkt[full_hdr_len..];
    let gso_size = hdr.gso_size as usize;
    if payload.is_empty() || gso_size == 0 {
        return false;
    }
    let base_ip_id = if !is_v6 {
        u16::from_be_bytes([pkt[4], pkt[5]])
    } else {
        0
    };

    let mut off = 0usize;
    let mut seg_idx = 0u16;
    while off < payload.len() {
        let chunk_len = (payload.len() - off).min(gso_size);
        let seg_len = full_hdr_len + chunk_len;
        let udp_len = (8 + chunk_len) as u16;

        let (mut buf, offset) = alloc_nic_zcpacket(seg_len);
        buf.extend_from_slice(&pkt[..full_hdr_len]);
        buf.extend_from_slice(&payload[off..off + chunk_len]);
        let seg = &mut buf[offset..];

        if is_v6 {
            let v6_plen = (seg_len - 40) as u16;
            seg[4..6].copy_from_slice(&v6_plen.to_be_bytes());
        } else {
            let total_len = seg_len as u16;
            seg[2..4].copy_from_slice(&total_len.to_be_bytes());
            seg[4..6].copy_from_slice(&base_ip_id.wrapping_add(seg_idx).to_be_bytes());
            let ip_csum = ipv4_header_checksum(&seg[..ip_hdr_len]);
            seg[10..12].copy_from_slice(&ip_csum.to_be_bytes());
        }

        seg[ip_hdr_len + 4..ip_hdr_len + 6].copy_from_slice(&udp_len.to_be_bytes());
        seg[ip_hdr_len + 6..ip_hdr_len + 8].copy_from_slice(&[0, 0]);
        let pseudo = if is_v6 {
            ipv6_pseudo_sum(seg, IPPROTO_UDP, udp_len as u32)
        } else {
            ipv4_pseudo_sum(seg, IPPROTO_UDP, udp_len)
        };
        let mut udp_csum = !checksum_fold(checksum_add_slice(pseudo, &seg[ip_hdr_len..]));
        if udp_csum == 0 {
            udp_csum = 0xFFFF;
        }
        seg[ip_hdr_len + 6..ip_hdr_len + 8].copy_from_slice(&udp_csum.to_be_bytes());

        out.push_back(finish_nic_zcpacket(buf));
        off += chunk_len;
        seg_idx = seg_idx.wrapping_add(1);
    }
    true
}

// ---------------------------------------------------------------------------
// RFC-Safe Pure Cumulative TCP ACK Coalescing (CAKE ack-filter semantics)
// ---------------------------------------------------------------------------

/// Upper bound for IPv4/IPv6 pure TCP ACK packets with standard options (40B IPv6 + 52B TCP).
pub const MAX_PURE_TCP_ACK_BYTES: usize = 96;

const TCP_FLAG_ACK: u8 = 0x10;

/// Metadata of a zero-payload, ACK-only TCP segment eligible for cumulative ACK coalescing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PureTcpAck {
    is_v6: bool,
    ecn: u8,
    src_ip: [u8; 16],
    dst_ip: [u8; 16],
    src_port: u16,
    dst_port: u16,
    seq: u32,
    ack: u32,
    window: u16,
}

impl PureTcpAck {
    /// Returns `true` if `later` strictly supersedes `self` on the same TCP 5-tuple without
    /// altering DupACKs, SACKs, ECN markings, sequence progression, or receive-window shrinks.
    #[inline]
    pub fn is_superseded_by(&self, later: &Self) -> bool {
        if self.is_v6 != later.is_v6
            || self.ecn != later.ecn
            || self.src_port != later.src_port
            || self.dst_port != later.dst_port
            || self.src_ip != later.src_ip
            || self.dst_ip != later.dst_ip
            || self.seq != later.seq
            || later.window < self.window
        {
            return false;
        }
        let ack_diff = later.ack.wrapping_sub(self.ack);
        ack_diff > 0 && ack_diff < 0x8000_0000
    }
}

/// Parses an unfragmented IPv4/IPv6 zero-payload pure cumulative TCP ACK.
///
/// Rejects any segment carrying payload, non-ACK TCP flags (SYN/FIN/RST/PSH/URG/ECE/CWR/NS),
/// or TCP options other than EOL(0), NOP(1), and Timestamps(8) so SACK/MSS/WScale/TFO are
/// never dropped.
pub fn parse_pure_tcp_ack(pkt: &[u8]) -> Option<PureTcpAck> {
    if pkt.len() < 40 || pkt.len() > MAX_PURE_TCP_ACK_BYTES {
        return None;
    }
    let mut src_ip = [0u8; 16];
    let mut dst_ip = [0u8; 16];
    let (is_v6, ecn, ip_hdr_len) = match pkt[0] >> 4 {
        4 => {
            let ihl = usize::from(pkt[0] & 0x0F) * 4;
            if ihl < 20 || pkt.len() < ihl + 20 || pkt[9] != IPPROTO_TCP {
                return None;
            }
            let frag = u16::from_be_bytes([pkt[6], pkt[7]]);
            if (frag & 0x3FFF) != 0 {
                return None;
            }
            let total_len = usize::from(u16::from_be_bytes([pkt[2], pkt[3]]));
            if total_len != pkt.len() {
                return None;
            }
            src_ip[..4].copy_from_slice(&pkt[12..16]);
            dst_ip[..4].copy_from_slice(&pkt[16..20]);
            (false, pkt[1] & 0x03, ihl)
        }
        6 => {
            if pkt.len() < 60 || pkt[6] != IPPROTO_TCP {
                return None;
            }
            let plen = usize::from(u16::from_be_bytes([pkt[4], pkt[5]]));
            if 40 + plen != pkt.len() {
                return None;
            }
            src_ip.copy_from_slice(&pkt[8..24]);
            dst_ip.copy_from_slice(&pkt[24..40]);
            let tc = ((pkt[0] & 0x0F) << 4) | (pkt[1] >> 4);
            (true, tc & 0x03, 40)
        }
        _ => return None,
    };

    let data_off_byte = pkt[ip_hdr_len + 12];
    // Preserve RFC 3540 NS flag if present.
    if (data_off_byte & 0x01) != 0 {
        return None;
    }
    let tcp_hdr_len = usize::from(data_off_byte >> 4) * 4;
    // Must be zero-payload exact match.
    if tcp_hdr_len < 20 || pkt.len() != ip_hdr_len + tcp_hdr_len {
        return None;
    }
    // Strictly ACK-only (no SYN/FIN/RST/PSH/URG/ECE/CWR).
    if pkt[ip_hdr_len + 13] != TCP_FLAG_ACK {
        return None;
    }

    // Validate TCP options: allow only EOL(0), NOP(1), and Timestamps(8, len 10).
    let opts = &pkt[ip_hdr_len + 20..ip_hdr_len + tcp_hdr_len];
    let mut i = 0;
    while i < opts.len() {
        match opts[i] {
            0 => break,
            1 => i += 1,
            8 => {
                if i + 1 >= opts.len() || opts[i + 1] != 10 || i + 10 > opts.len() {
                    return None;
                }
                i += 10;
            }
            _ => return None,
        }
    }

    Some(PureTcpAck {
        is_v6,
        ecn,
        src_ip,
        dst_ip,
        src_port: u16::from_be_bytes([pkt[ip_hdr_len], pkt[ip_hdr_len + 1]]),
        dst_port: u16::from_be_bytes([pkt[ip_hdr_len + 2], pkt[ip_hdr_len + 3]]),
        seq: u32::from_be_bytes([
            pkt[ip_hdr_len + 4],
            pkt[ip_hdr_len + 5],
            pkt[ip_hdr_len + 6],
            pkt[ip_hdr_len + 7],
        ]),
        ack: u32::from_be_bytes([
            pkt[ip_hdr_len + 8],
            pkt[ip_hdr_len + 9],
            pkt[ip_hdr_len + 10],
            pkt[ip_hdr_len + 11],
        ]),
        window: u16::from_be_bytes([pkt[ip_hdr_len + 14], pkt[ip_hdr_len + 15]]),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_v4_ack(
        seq: u32,
        ack: u32,
        win: u16,
        flags: u8,
        opts: &[u8],
        payload: &[u8],
    ) -> Vec<u8> {
        let tcp_len = 20 + opts.len();
        assert_eq!(tcp_len % 4, 0);
        let total = 20 + tcp_len + payload.len();
        let mut p = vec![0u8; total];
        p[0] = 0x45;
        p[2..4].copy_from_slice(&(total as u16).to_be_bytes());
        p[9] = IPPROTO_TCP;
        p[12..16].copy_from_slice(&[100, 89, 0, 1]);
        p[16..20].copy_from_slice(&[1, 1, 1, 1]);
        p[20..22].copy_from_slice(&45000u16.to_be_bytes());
        p[22..24].copy_from_slice(&443u16.to_be_bytes());
        p[24..28].copy_from_slice(&seq.to_be_bytes());
        p[28..32].copy_from_slice(&ack.to_be_bytes());
        p[32] = ((tcp_len / 4) as u8) << 4;
        p[33] = flags;
        p[34..36].copy_from_slice(&win.to_be_bytes());
        p[40..40 + opts.len()].copy_from_slice(opts);
        p[40 + opts.len()..].copy_from_slice(payload);
        p
    }

    fn make_v6_ack(seq: u32, ack: u32, win: u16, opts: &[u8]) -> Vec<u8> {
        let tcp_len = 20 + opts.len();
        let mut p = vec![0u8; 40 + tcp_len];
        p[0] = 0x60;
        p[4..6].copy_from_slice(&(tcp_len as u16).to_be_bytes());
        p[6] = IPPROTO_TCP;
        p[8..24].copy_from_slice(&[0xfd, 0x89, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
        p[24..40].copy_from_slice(&[0x26, 0x06, 0x47, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
        p[40..42].copy_from_slice(&45001u16.to_be_bytes());
        p[42..44].copy_from_slice(&443u16.to_be_bytes());
        p[44..48].copy_from_slice(&seq.to_be_bytes());
        p[48..52].copy_from_slice(&ack.to_be_bytes());
        p[52] = ((tcp_len / 4) as u8) << 4;
        p[53] = TCP_FLAG_ACK;
        p[54..56].copy_from_slice(&win.to_be_bytes());
        p[60..60 + opts.len()].copy_from_slice(opts);
        p
    }

    #[test]
    fn pure_tcp_ack_supersedes_cumulative_but_preserves_dupack_sack_and_shrink() {
        let ts_opts = [1, 1, 8, 10, 0, 0, 0, 1, 0, 0, 0, 2];
        let a1 =
            parse_pure_tcp_ack(&make_v4_ack(10, 1000, 500, TCP_FLAG_ACK, &ts_opts, &[])).unwrap();
        let a2 =
            parse_pure_tcp_ack(&make_v4_ack(10, 2400, 500, TCP_FLAG_ACK, &ts_opts, &[])).unwrap();
        let dup =
            parse_pure_tcp_ack(&make_v4_ack(10, 1000, 500, TCP_FLAG_ACK, &ts_opts, &[])).unwrap();
        let shrink =
            parse_pure_tcp_ack(&make_v4_ack(10, 2400, 400, TCP_FLAG_ACK, &ts_opts, &[])).unwrap();
        let seq_adv =
            parse_pure_tcp_ack(&make_v4_ack(11, 2400, 500, TCP_FLAG_ACK, &ts_opts, &[])).unwrap();
        let wrap_a =
            parse_pure_tcp_ack(&make_v4_ack(10, u32::MAX - 10, 500, TCP_FLAG_ACK, &[], &[]))
                .unwrap();
        let wrap_b =
            parse_pure_tcp_ack(&make_v4_ack(10, 100, 500, TCP_FLAG_ACK, &[], &[])).unwrap();

        assert!(a1.is_superseded_by(&a2));
        assert!(!a2.is_superseded_by(&a1));
        assert!(!a1.is_superseded_by(&dup));
        assert!(!a1.is_superseded_by(&shrink));
        assert!(!a1.is_superseded_by(&seq_adv));
        assert!(wrap_a.is_superseded_by(&wrap_b));

        // SACK option (kind 5), payload, PSH, ECE must never parse as droppable pure ACK.
        let sack_opts = [1, 1, 5, 10, 0, 0, 0, 1, 0, 0, 0, 2];
        assert!(
            parse_pure_tcp_ack(&make_v4_ack(10, 1000, 500, TCP_FLAG_ACK, &sack_opts, &[]))
                .is_none()
        );
        assert!(parse_pure_tcp_ack(&make_v4_ack(10, 1000, 500, TCP_FLAG_ACK, &[], b"x")).is_none());
        assert!(
            parse_pure_tcp_ack(&make_v4_ack(
                10,
                1000,
                500,
                TCP_FLAG_ACK | TCP_FLAG_PSH,
                &[],
                &[]
            ))
            .is_none()
        );
        assert!(
            parse_pure_tcp_ack(&make_v4_ack(10, 1000, 500, TCP_FLAG_ACK | 0x40, &[], &[]))
                .is_none()
        );

        // IPv6 cumulative ACK coalescing.
        let v6_1 = parse_pure_tcp_ack(&make_v6_ack(20, 5000, 1024, &ts_opts)).unwrap();
        let v6_2 = parse_pure_tcp_ack(&make_v6_ack(20, 8000, 1024, &ts_opts)).unwrap();
        assert!(v6_1.is_superseded_by(&v6_2));
        assert!(!a1.is_superseded_by(&v6_2));
    }
}
