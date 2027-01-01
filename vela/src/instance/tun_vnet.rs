//! Linux TUN `IFF_VNET_HDR` GSO/GRO offload with zero-copy end-to-end Tunnel-GSO & lock-free `AsyncFd`.
//!
//! Enables `IFF_VNET_HDR` + `TUNSETOFFLOAD` (`TUN_F_CSUM | TUN_F_TSO4 | TUN_F_TSO6 | TUN_F_USO4 | TUN_F_USO6`)
//! on Linux TUN devices so that:
//! - Outbound reads (`VnetTunStream`) read up to 64 KiB GSO/USO super-packets directly into a
//!   headroom-reserved `BytesMut` slab (zero payload memcpy, zero software checksum, zero split)
//!   and emit `ZCPacket` with `vnet_gso = true` for end-to-end `PacketType::DataVnet` pass-through.
//!   Non-GSO peers transparently split in `PeerManager` via `vela_core::packet::vnet::split_vnet_packet`.
//! - Inbound writes (`VnetTunSink`) write `DataVnet` super-packets directly in a single zero-copy
//!   `write()` syscall into kernel TUN (with automatic `EINVAL` split fallback), and coalesce
//!   batched non-GSO TCPv4/TCPv6 segments into `VIRTIO_NET_HDR_GSO_TCPV4`/`TCPV6` super-packets.
//! - Both directions share an `Arc<AsyncFd<OwnedFd>>` with zero `BiLock` mutex contention.

use std::{
    collections::VecDeque,
    ffi::CString,
    io::{self, IoSlice},
    os::fd::{AsRawFd, FromRawFd, OwnedFd},
    pin::Pin,
    sync::Arc,
    task::{Context, Poll, ready},
};

use bytes::BytesMut;
use futures::{Sink, Stream};
use nix::libc;
use tokio::io::unix::AsyncFd;
use vela_core::{
    packet::{
        TAIL_RESERVED_SIZE, ZCPacket, ZCPacketType,
        vnet::{
            MAX_PURE_TCP_ACK_BYTES, VIRTIO_NET_HDR_F_NEEDS_CSUM, VIRTIO_NET_HDR_GSO_TCPV4,
            VIRTIO_NET_HDR_GSO_TCPV6, VIRTIO_NET_HDR_LEN, VirtioNetHdr, checksum_fold,
            ipv4_header_checksum, ipv4_pseudo_sum, ipv6_pseudo_sum, parse_pure_tcp_ack,
            split_vnet_packet,
        },
    },
    tunnel::{SinkError, SinkItem, StreamItem, TunnelError},
};

// Linux UAPI constants verified against <linux/if_tun.h> and <linux/virtio_net.h>.
const IFF_TUN: libc::c_short = 0x0001;
const IFF_MULTI_QUEUE: libc::c_short = 0x0100;
const IFF_NO_PI: libc::c_short = 0x1000;
const IFF_VNET_HDR: libc::c_short = 0x4000;

const TUNSETIFF: libc::c_ulong = 0x4004_54ca; // _IOW('T', 202, int)
const TUNSETOFFLOAD: libc::c_ulong = 0x4004_54d0; // _IOW('T', 208, unsigned int)

const TUN_F_CSUM: libc::c_ulong = 0x01;
const TUN_F_TSO4: libc::c_ulong = 0x02;
const TUN_F_TSO6: libc::c_ulong = 0x04;
const TUN_F_TSO_ECN: libc::c_ulong = 0x08;
const TUN_F_USO4: libc::c_ulong = 0x20;
const TUN_F_USO6: libc::c_ulong = 0x40;

const IPPROTO_TCP: u8 = 6;

const TCP_FLAG_FIN: u8 = 0x01;
const TCP_FLAG_SYN: u8 = 0x02;
const TCP_FLAG_RST: u8 = 0x04;
const TCP_FLAG_PSH: u8 = 0x08;
const TCP_FLAG_URG: u8 = 0x20;
const TCP_FLAG_ECE: u8 = 0x40;
const TCP_FLAG_CWR: u8 = 0x80;

const MAX_GSO_READ_BUF: usize = VIRTIO_NET_HDR_LEN + 65536 + 64;
const READ_SLAB_BYTES: usize = 256 * 1024;
const MAX_GRO_PACKET_BYTES: usize = 65535;
const ZERO_VNET_HDR: [u8; VIRTIO_NET_HDR_LEN] = [0u8; VIRTIO_NET_HDR_LEN];

#[repr(C)]
struct IfReq {
    ifr_name: [libc::c_char; libc::IFNAMSIZ],
    ifr_flags: libc::c_short,
    _pad: [u8; 22],
}

fn open_tun_fd_with_ifr(ifr: &mut IfReq) -> io::Result<OwnedFd> {
    let path = CString::new("/dev/net/tun").unwrap();
    let raw_fd = unsafe {
        libc::open(
            path.as_ptr(),
            libc::O_RDWR | libc::O_NONBLOCK | libc::O_CLOEXEC,
        )
    };
    if raw_fd < 0 {
        return Err(io::Error::last_os_error());
    }
    let fd = unsafe { OwnedFd::from_raw_fd(raw_fd) };

    let rc = unsafe { libc::ioctl(fd.as_raw_fd(), TUNSETIFF as _, ifr) };
    if rc < 0 {
        return Err(io::Error::last_os_error());
    }

    // Enable full TSO4/TSO6/USO4/USO6 offload; fall back to TSO4/TSO6 on kernels < 6.2.
    let full_offload =
        TUN_F_CSUM | TUN_F_TSO4 | TUN_F_TSO6 | TUN_F_TSO_ECN | TUN_F_USO4 | TUN_F_USO6;
    let basic_offload = TUN_F_CSUM | TUN_F_TSO4 | TUN_F_TSO6 | TUN_F_TSO_ECN;
    let rc_off = unsafe { libc::ioctl(fd.as_raw_fd(), TUNSETOFFLOAD as _, full_offload) };
    if rc_off < 0 {
        let rc_basic = unsafe { libc::ioctl(fd.as_raw_fd(), TUNSETOFFLOAD as _, basic_offload) };
        if rc_basic < 0 {
            return Err(io::Error::last_os_error());
        }
    }

    Ok(fd)
}

fn make_ifr(dev_name: &str, flags: libc::c_short) -> io::Result<IfReq> {
    let mut ifr = IfReq {
        ifr_name: [0; libc::IFNAMSIZ],
        ifr_flags: flags,
        _pad: [0; 22],
    };
    if !dev_name.is_empty() {
        let bytes = dev_name.as_bytes();
        if bytes.len() >= libc::IFNAMSIZ {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("TUN interface name too long: {dev_name}"),
            ));
        }
        for (i, &b) in bytes.iter().enumerate() {
            ifr.ifr_name[i] = b as libc::c_char;
        }
    }
    Ok(ifr)
}

fn ifr_name_to_string(ifr_name: &[libc::c_char; libc::IFNAMSIZ]) -> io::Result<String> {
    let name_bytes: Vec<u8> = ifr_name
        .iter()
        .take_while(|&&c| c != 0)
        .map(|&c| c as u8)
        .collect();
    String::from_utf8(name_bytes)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "non-UTF8 TUN ifname"))
}

/// Opens a Linux TUN device with `IFF_VNET_HDR` and kernel GSO/USO offload enabled.
pub(crate) fn open_linux_vnet_tun(dev_name: &str) -> io::Result<(OwnedFd, String)> {
    let mut ifr = make_ifr(dev_name, IFF_TUN | IFF_NO_PI | IFF_VNET_HDR)?;
    let fd = open_tun_fd_with_ifr(&mut ifr)?;
    let ifname = ifr_name_to_string(&ifr.ifr_name)?;
    bring_interface_up(&ifr.ifr_name)?;
    Ok((fd, ifname))
}

/// Opens a Linux TUN device with `IFF_VNET_HDR | IFF_MULTI_QUEUE` (up to `queues` fds).
/// Automatically falls back to single-queue `open_linux_vnet_tun` if multi-queue is unavailable.
pub(crate) fn open_linux_vnet_tun_multi(
    dev_name: &str,
    queues: usize,
) -> io::Result<(Vec<OwnedFd>, String)> {
    if queues <= 1 {
        let (fd, ifname) = open_linux_vnet_tun(dev_name)?;
        return Ok((vec![fd], ifname));
    }

    let mut ifr = make_ifr(
        dev_name,
        IFF_TUN | IFF_NO_PI | IFF_VNET_HDR | IFF_MULTI_QUEUE,
    )?;
    let first_fd = match open_tun_fd_with_ifr(&mut ifr) {
        Ok(fd) => fd,
        Err(err) => {
            tracing::debug!(
                ?err,
                "IFF_MULTI_QUEUE unavailable; falling back to single-queue TUN"
            );
            let (fd, ifname) = open_linux_vnet_tun(dev_name)?;
            return Ok((vec![fd], ifname));
        }
    };

    let ifname = ifr_name_to_string(&ifr.ifr_name)?;
    let mut fds = Vec::with_capacity(queues);
    fds.push(first_fd);
    for q in 1..queues {
        let mut q_ifr = IfReq {
            ifr_name: ifr.ifr_name,
            ifr_flags: IFF_TUN | IFF_NO_PI | IFF_VNET_HDR | IFF_MULTI_QUEUE,
            _pad: [0; 22],
        };
        match open_tun_fd_with_ifr(&mut q_ifr) {
            Ok(fd) => fds.push(fd),
            Err(err) => {
                tracing::debug!(?err, queue = q, %ifname, "stopping extra TUN queue attachment");
                break;
            }
        }
    }

    bring_interface_up(&ifr.ifr_name)?;
    Ok((fds, ifname))
}

fn bring_interface_up(ifr_name: &[libc::c_char; libc::IFNAMSIZ]) -> io::Result<()> {
    let sock = unsafe { libc::socket(libc::AF_INET, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0) };
    if sock < 0 {
        return Err(io::Error::last_os_error());
    }
    let sock = unsafe { OwnedFd::from_raw_fd(sock) };
    let mut ifr = IfReq {
        ifr_name: *ifr_name,
        ifr_flags: 0,
        _pad: [0; 22],
    };
    if unsafe { libc::ioctl(sock.as_raw_fd(), libc::SIOCGIFFLAGS as _, &mut ifr) } < 0 {
        return Err(io::Error::last_os_error());
    }
    ifr.ifr_flags |= (libc::IFF_UP | libc::IFF_RUNNING) as libc::c_short;
    if unsafe { libc::ioctl(sock.as_raw_fd(), libc::SIOCSIFFLAGS as _, &mut ifr) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// TCP GRO Coalescing Helper (Non-GSO Vela Data -> Kernel TUN)
// ---------------------------------------------------------------------------

struct GroTcpMeta {
    is_v6: bool,
    ip_hdr_len: usize,
    tcp_hdr_len: usize,
    payload_len: usize,
    seq: u32,
    ack: u32,
    window: u16,
    flags: u8,
}

fn parse_gro_candidate(pkt: &[u8]) -> Option<GroTcpMeta> {
    if pkt.len() < 40 {
        return None;
    }
    let ver = pkt[0] >> 4;
    let (is_v6, ip_hdr_len) = match ver {
        4 => {
            let ihl = ((pkt[0] & 0x0F) as usize) * 4;
            if ihl < 20 || pkt.len() < ihl + 20 {
                return None;
            }
            if pkt[9] != IPPROTO_TCP {
                return None;
            }
            let frag = u16::from_be_bytes([pkt[6], pkt[7]]);
            if (frag & 0x3FFF) != 0 {
                return None;
            }
            let total_len = u16::from_be_bytes([pkt[2], pkt[3]]) as usize;
            if total_len != pkt.len() {
                return None;
            }
            (false, ihl)
        }
        6 => {
            if pkt.len() < 60 || pkt[6] != IPPROTO_TCP {
                return None;
            }
            let plen = u16::from_be_bytes([pkt[4], pkt[5]]) as usize;
            if 40 + plen != pkt.len() {
                return None;
            }
            (true, 40)
        }
        _ => return None,
    };

    let tcp_hdr_len = ((pkt[ip_hdr_len + 12] >> 4) as usize) * 4;
    if tcp_hdr_len < 20 || pkt.len() <= ip_hdr_len + tcp_hdr_len {
        return None;
    }
    let flags = pkt[ip_hdr_len + 13];
    if (flags
        & (TCP_FLAG_SYN | TCP_FLAG_FIN | TCP_FLAG_RST | TCP_FLAG_URG | TCP_FLAG_ECE | TCP_FLAG_CWR))
        != 0
    {
        return None;
    }
    let payload_len = pkt.len() - ip_hdr_len - tcp_hdr_len;
    let seq = u32::from_be_bytes([
        pkt[ip_hdr_len + 4],
        pkt[ip_hdr_len + 5],
        pkt[ip_hdr_len + 6],
        pkt[ip_hdr_len + 7],
    ]);
    let ack = u32::from_be_bytes([
        pkt[ip_hdr_len + 8],
        pkt[ip_hdr_len + 9],
        pkt[ip_hdr_len + 10],
        pkt[ip_hdr_len + 11],
    ]);
    let window = u16::from_be_bytes([pkt[ip_hdr_len + 14], pkt[ip_hdr_len + 15]]);
    Some(GroTcpMeta {
        is_v6,
        ip_hdr_len,
        tcp_hdr_len,
        payload_len,
        seq,
        ack,
        window,
        flags,
    })
}

fn gro_can_append(
    first_pkt: &[u8],
    first: &GroTcpMeta,
    next_pkt: &[u8],
    next: &GroTcpMeta,
    expected_seq: u32,
    cur_total_len: usize,
) -> bool {
    if first.is_v6 != next.is_v6
        || first.ip_hdr_len != next.ip_hdr_len
        || first.tcp_hdr_len != next.tcp_hdr_len
        || next.seq != expected_seq
        || next.ack != first.ack
        || next.window != first.window
        || next.payload_len > first.payload_len
        || cur_total_len + next.payload_len > MAX_GRO_PACKET_BYTES
    {
        return false;
    }
    if first.is_v6 {
        if first_pkt[0..4] != next_pkt[0..4] || first_pkt[7..40] != next_pkt[7..40] {
            return false;
        }
    } else if first_pkt[0..2] != next_pkt[0..2]
        || first_pkt[8..10] != next_pkt[8..10]
        || first_pkt[12..20] != next_pkt[12..20]
    {
        return false;
    }
    if first_pkt[first.ip_hdr_len..first.ip_hdr_len + 4]
        != next_pkt[next.ip_hdr_len..next.ip_hdr_len + 4]
    {
        return false;
    }
    if first.tcp_hdr_len > 20
        && first_pkt[first.ip_hdr_len + 20..first.ip_hdr_len + first.tcp_hdr_len]
            != next_pkt[next.ip_hdr_len + 20..next.ip_hdr_len + next.tcp_hdr_len]
    {
        return false;
    }
    true
}

/// Attempts to coalesce `first` with consecutive matching TCP segments at the front of `queue`
/// into `out` (`[VirtioNetHdr][Coalesced IP+TCP super-packet]`).
pub(crate) fn try_coalesce_tcp_gro(
    first: &ZCPacket,
    queue: &mut VecDeque<ZCPacket>,
    out: &mut Vec<u8>,
) -> bool {
    if first.is_vnet_gso() {
        return false;
    }
    let first_pkt = first.payload();
    let Some(meta) = parse_gro_candidate(first_pkt) else {
        return false;
    };
    if (meta.flags & TCP_FLAG_PSH) != 0 {
        return false;
    }
    let Some(second) = queue.front() else {
        return false;
    };
    if second.is_vnet_gso() {
        return false;
    }
    let second_pkt = second.payload();
    let Some(second_meta) = parse_gro_candidate(second_pkt) else {
        return false;
    };
    let mut expected_seq = meta.seq.wrapping_add(meta.payload_len as u32);
    if !gro_can_append(
        first_pkt,
        &meta,
        second_pkt,
        &second_meta,
        expected_seq,
        first_pkt.len(),
    ) {
        return false;
    }

    out.clear();
    let hdr_len = meta.ip_hdr_len + meta.tcp_hdr_len;
    let vnet = VirtioNetHdr {
        flags: VIRTIO_NET_HDR_F_NEEDS_CSUM,
        gso_type: if meta.is_v6 {
            VIRTIO_NET_HDR_GSO_TCPV6
        } else {
            VIRTIO_NET_HDR_GSO_TCPV4
        },
        hdr_len: hdr_len as u16,
        gso_size: meta.payload_len as u16,
        csum_start: meta.ip_hdr_len as u16,
        csum_offset: 16,
    };
    out.extend_from_slice(&vnet.to_le_bytes());
    out.extend_from_slice(first_pkt);

    let mut combined_flags = meta.flags;
    while let Some(next) = queue.front() {
        if next.is_vnet_gso() {
            break;
        }
        let next_pkt = next.payload();
        let Some(next_meta) = parse_gro_candidate(next_pkt) else {
            break;
        };
        let cur_ip_len = out.len() - VIRTIO_NET_HDR_LEN;
        if !gro_can_append(
            first_pkt,
            &meta,
            next_pkt,
            &next_meta,
            expected_seq,
            cur_ip_len,
        ) {
            break;
        }
        let next_pkt_owned = queue.pop_front().unwrap();
        let slice = next_pkt_owned.payload();
        out.extend_from_slice(&slice[hdr_len..]);
        expected_seq = expected_seq.wrapping_add(next_meta.payload_len as u32);
        combined_flags |= next_meta.flags;
        if next_meta.payload_len < meta.payload_len || (next_meta.flags & TCP_FLAG_PSH) != 0 {
            break;
        }
    }

    let ip_pkt = &mut out[VIRTIO_NET_HDR_LEN..];
    let total_ip_len = ip_pkt.len();
    if meta.is_v6 {
        let plen = (total_ip_len - 40) as u16;
        ip_pkt[4..6].copy_from_slice(&plen.to_be_bytes());
    } else {
        ip_pkt[2..4].copy_from_slice(&(total_ip_len as u16).to_be_bytes());
        let ip_csum = ipv4_header_checksum(&ip_pkt[..meta.ip_hdr_len]);
        ip_pkt[10..12].copy_from_slice(&ip_csum.to_be_bytes());
    }
    ip_pkt[meta.ip_hdr_len + 13] = combined_flags;
    // Per OASIS Virtio 1.2 §5.1.6.2 & Linux tcp_v4_gso_csum_prep(), GSO TCPv4/TCPv6 with
    // VIRTIO_NET_HDR_F_NEEDS_CSUM carries the un-complemented pseudo-header sum with length = 0.
    let pseudo = if meta.is_v6 {
        ipv6_pseudo_sum(ip_pkt, IPPROTO_TCP, 0)
    } else {
        ipv4_pseudo_sum(ip_pkt, IPPROTO_TCP, 0)
    };
    let partial = checksum_fold(pseudo);
    ip_pkt[meta.ip_hdr_len + 16..meta.ip_hdr_len + 18].copy_from_slice(&partial.to_be_bytes());
    true
}

// ---------------------------------------------------------------------------
// Zero-Copy Lock-Free AsyncFd Stream & Sink
// ---------------------------------------------------------------------------

pub(crate) struct VnetTunStream {
    fd: Arc<AsyncFd<OwnedFd>>,
    slab: BytesMut,
    payload_offset: usize,
}

impl VnetTunStream {
    pub(crate) fn new(fd: Arc<AsyncFd<OwnedFd>>) -> Self {
        let payload_offset = ZCPacketType::NIC.get_packet_offsets().payload_offset;
        Self {
            fd,
            slab: BytesMut::with_capacity(READ_SLAB_BYTES),
            payload_offset,
        }
    }
}

impl Stream for VnetTunStream {
    type Item = StreamItem;

    fn poll_next(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        let this = self.get_mut();
        let offset = this.payload_offset;
        let min_slab = offset + MAX_GSO_READ_BUF + TAIL_RESERVED_SIZE;

        loop {
            let mut guard = ready!(this.fd.poll_read_ready(cx)).map_err(TunnelError::IOError)?;
            if this.slab.capacity() < min_slab {
                this.slab = BytesMut::with_capacity(READ_SLAB_BYTES.max(min_slab));
            }
            this.slab.clear();
            // Zero only headroom; read TUN packet directly into [offset..offset+MAX_GSO_READ_BUF].
            let spare = this.slab.spare_capacity_mut();
            let rc = unsafe {
                let base = spare.as_mut_ptr().cast::<u8>();
                std::ptr::write_bytes(base, 0, offset);
                libc::read(
                    this.fd.as_raw_fd(),
                    base.add(offset).cast::<libc::c_void>(),
                    MAX_GSO_READ_BUF,
                )
            };
            if rc < 0 {
                let err = io::Error::last_os_error();
                if err.kind() == io::ErrorKind::WouldBlock {
                    guard.clear_ready();
                    continue;
                }
                if err.kind() == io::ErrorKind::Interrupted
                    || err.raw_os_error() == Some(libc::ENOBUFS)
                {
                    continue;
                }
                tracing::error!(?err, "vnet tun read error");
                return Poll::Ready(None);
            }
            let n = rc as usize;
            if n <= VIRTIO_NET_HDR_LEN {
                if n == 0 {
                    return Poll::Ready(None);
                }
                continue;
            }
            unsafe { this.slab.set_len(offset + n) };
            let mut pkt_buf = this.slab.split_to(offset + n);

            let hdr = VirtioNetHdr::from_le_bytes(&pkt_buf[offset..offset + VIRTIO_NET_HDR_LEN]);
            if !hdr.is_plain() {
                // Zero-copy GSO / NEEDS_CSUM super-packet: payload keeps [10B VirtioNetHdr][IP].
                let mut zc = ZCPacket::new_from_buf(pkt_buf, ZCPacketType::NIC);
                zc.set_vnet_gso(true);
                return Poll::Ready(Some(Ok(zc)));
            }

            // Plain single packet (ICMP/DNS/SYN/ACK): strip 10-byte zero VirtioNetHdr in-place.
            pkt_buf.copy_within(offset + VIRTIO_NET_HDR_LEN..offset + n, offset);
            pkt_buf.truncate(offset + n - VIRTIO_NET_HDR_LEN);
            return Poll::Ready(Some(Ok(ZCPacket::new_from_buf(pkt_buf, ZCPacketType::NIC))));
        }
    }
}

pub(crate) struct VnetTunSink {
    fd: Arc<AsyncFd<OwnedFd>>,
    queue: VecDeque<ZCPacket>,
    gro_buf: Vec<u8>,
    pending_gro: bool,
}

impl VnetTunSink {
    pub(crate) fn new(fd: Arc<AsyncFd<OwnedFd>>) -> Self {
        Self {
            fd,
            queue: VecDeque::with_capacity(64),
            gro_buf: Vec::with_capacity(MAX_GSO_READ_BUF),
            pending_gro: false,
        }
    }

    fn write_raw(fd: i32, buf: &[u8]) -> io::Result<usize> {
        let rc = unsafe { libc::write(fd, buf.as_ptr().cast::<libc::c_void>(), buf.len()) };
        if rc < 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(rc as usize)
        }
    }

    fn write_raw_slices(fd: i32, slices: &[IoSlice<'_>]) -> io::Result<usize> {
        let rc = unsafe {
            libc::writev(
                fd,
                slices.as_ptr().cast::<libc::iovec>(),
                slices.len() as libc::c_int,
            )
        };
        if rc < 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(rc as usize)
        }
    }
}

impl Sink<SinkItem> for VnetTunSink {
    type Error = SinkError;

    fn poll_ready(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        if self.queue.len() >= 64 {
            self.as_mut().poll_flush(cx)
        } else {
            Poll::Ready(Ok(()))
        }
    }

    fn start_send(self: Pin<&mut Self>, item: SinkItem) -> Result<(), Self::Error> {
        self.get_mut().queue.push_back(item);
        Ok(())
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        let this = self.get_mut();
        while this.pending_gro || !this.queue.is_empty() {
            let mut guard = ready!(this.fd.poll_write_ready(cx)).map_err(TunnelError::IOError)?;
            if this.pending_gro {
                match Self::write_raw(this.fd.as_raw_fd(), &this.gro_buf) {
                    Ok(_) => {
                        this.pending_gro = false;
                        continue;
                    }
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                        guard.clear_ready();
                        continue;
                    }
                    Err(e) if e.raw_os_error() == Some(libc::EINVAL) => {
                        this.pending_gro = false;
                        let mut segs = VecDeque::new();
                        split_vnet_packet(&this.gro_buf, &mut segs);
                        while let Some(seg) = segs.pop_back() {
                            this.queue.push_front(seg);
                        }
                        continue;
                    }
                    Err(e) => return Poll::Ready(Err(TunnelError::IOError(e))),
                }
            }

            let first = this.queue.pop_front().unwrap();
            if first.is_vnet_gso() {
                let payload = first.payload();
                if payload.len() <= VIRTIO_NET_HDR_LEN {
                    continue;
                }
                match Self::write_raw(this.fd.as_raw_fd(), payload) {
                    Ok(_) => continue,
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                        this.queue.push_front(first);
                        guard.clear_ready();
                        continue;
                    }
                    Err(e) if e.raw_os_error() == Some(libc::EINVAL) => {
                        // Fallback if receiver kernel lacks an offload type (e.g. USO on < 6.2):
                        // segment locally into standard MTU packets and retry cleanly.
                        let mut segs = VecDeque::new();
                        split_vnet_packet(payload, &mut segs);
                        while let Some(seg) = segs.pop_back() {
                            this.queue.push_front(seg);
                        }
                        continue;
                    }
                    Err(e) => return Poll::Ready(Err(TunnelError::IOError(e))),
                }
            }

            // Drop pure cumulative TCP ACKs already superseded by a later ACK in this batch.
            if !this.queue.is_empty()
                && first.payload().len() <= MAX_PURE_TCP_ACK_BYTES
                && let Some(ack_meta) = parse_pure_tcp_ack(first.payload())
                && this.queue.iter().any(|later| {
                    !later.is_vnet_gso()
                        && later.payload().len() <= MAX_PURE_TCP_ACK_BYTES
                        && parse_pure_tcp_ack(later.payload())
                            .is_some_and(|later_meta| ack_meta.is_superseded_by(&later_meta))
                })
            {
                continue;
            }

            if try_coalesce_tcp_gro(&first, &mut this.queue, &mut this.gro_buf) {
                match Self::write_raw(this.fd.as_raw_fd(), &this.gro_buf) {
                    Ok(_) => continue,
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                        this.pending_gro = true;
                        guard.clear_ready();
                        continue;
                    }
                    Err(e) if e.raw_os_error() == Some(libc::EINVAL) => {
                        let mut segs = VecDeque::new();
                        split_vnet_packet(&this.gro_buf, &mut segs);
                        while let Some(seg) = segs.pop_back() {
                            this.queue.push_front(seg);
                        }
                        continue;
                    }
                    Err(e) => return Poll::Ready(Err(TunnelError::IOError(e))),
                }
            }

            let payload = first.payload();
            if payload.is_empty() {
                continue;
            }
            let slices = [IoSlice::new(&ZERO_VNET_HDR), IoSlice::new(payload)];
            match Self::write_raw_slices(this.fd.as_raw_fd(), &slices) {
                Ok(_) => {}
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    this.queue.push_front(first);
                    guard.clear_ready();
                    continue;
                }
                Err(e) if e.raw_os_error() == Some(libc::EINVAL) => {
                    tracing::debug!(
                        ?e,
                        len = payload.len(),
                        "dropping invalid plain packet on vnet tun write"
                    );
                }
                Err(e) => return Poll::Ready(Err(TunnelError::IOError(e))),
            }
        }
        Poll::Ready(Ok(()))
    }

    fn poll_close(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.poll_flush(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use vela_core::packet::vnet::{
        VIRTIO_NET_HDR_GSO_NONE, checksum_add_slice, parse_vnet_ip_addrs,
    };

    const IPPROTO_UDP: u8 = 17;

    fn build_ipv4_tcp_gso(payload: &[u8], mss: u16, orig_flags: u8) -> Vec<u8> {
        let total_len = (20 + 20 + payload.len()) as u16;
        let mut pkt = vec![0u8; 40 + payload.len()];
        pkt[0] = 0x45;
        pkt[2..4].copy_from_slice(&total_len.to_be_bytes());
        pkt[4..6].copy_from_slice(&0x1234u16.to_be_bytes());
        pkt[6..8].copy_from_slice(&0x4000u16.to_be_bytes());
        pkt[8] = 64;
        pkt[9] = IPPROTO_TCP;
        pkt[12..16].copy_from_slice(&[100, 89, 0, 1]);
        pkt[16..20].copy_from_slice(&[1, 1, 1, 1]);
        let ip_csum = ipv4_header_checksum(&pkt[..20]);
        pkt[10..12].copy_from_slice(&ip_csum.to_be_bytes());

        pkt[20..22].copy_from_slice(&45000u16.to_be_bytes());
        pkt[22..24].copy_from_slice(&443u16.to_be_bytes());
        pkt[24..28].copy_from_slice(&1000u32.to_be_bytes());
        pkt[28..32].copy_from_slice(&5000u32.to_be_bytes());
        pkt[32] = 0x50;
        pkt[33] = orig_flags;
        pkt[34..36].copy_from_slice(&65535u16.to_be_bytes());
        let pseudo = ipv4_pseudo_sum(&pkt, IPPROTO_TCP, 0);
        pkt[36..38].copy_from_slice(&checksum_fold(pseudo).to_be_bytes());
        pkt[40..].copy_from_slice(payload);

        let vnet = VirtioNetHdr {
            flags: VIRTIO_NET_HDR_F_NEEDS_CSUM,
            gso_type: VIRTIO_NET_HDR_GSO_TCPV4,
            hdr_len: 40,
            gso_size: mss,
            csum_start: 20,
            csum_offset: 16,
        };
        let mut raw = Vec::with_capacity(VIRTIO_NET_HDR_LEN + pkt.len());
        raw.extend_from_slice(&vnet.to_le_bytes());
        raw.extend_from_slice(&pkt);
        raw
    }

    fn build_ipv6_tcp_gso(payload: &[u8], mss: u16, orig_flags: u8) -> Vec<u8> {
        let plen = (20 + payload.len()) as u16;
        let mut pkt = vec![0u8; 60 + payload.len()];
        pkt[0] = 0x60;
        pkt[4..6].copy_from_slice(&plen.to_be_bytes());
        pkt[6] = IPPROTO_TCP;
        pkt[7] = 64;
        pkt[8..24].copy_from_slice(&[0xfd, 0x89, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
        pkt[24..40].copy_from_slice(&[
            0x26, 0x06, 0x47, 0, 0x47, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x11, 0x11,
        ]);

        pkt[40..42].copy_from_slice(&45001u16.to_be_bytes());
        pkt[42..44].copy_from_slice(&443u16.to_be_bytes());
        pkt[44..48].copy_from_slice(&2000u32.to_be_bytes());
        pkt[48..52].copy_from_slice(&8000u32.to_be_bytes());
        pkt[52] = 0x50;
        pkt[53] = orig_flags;
        pkt[54..56].copy_from_slice(&65535u16.to_be_bytes());
        let pseudo = ipv6_pseudo_sum(&pkt, IPPROTO_TCP, 0);
        pkt[56..58].copy_from_slice(&checksum_fold(pseudo).to_be_bytes());
        pkt[60..].copy_from_slice(payload);

        let vnet = VirtioNetHdr {
            flags: VIRTIO_NET_HDR_F_NEEDS_CSUM,
            gso_type: VIRTIO_NET_HDR_GSO_TCPV6,
            hdr_len: 60,
            gso_size: mss,
            csum_start: 40,
            csum_offset: 16,
        };
        let mut raw = Vec::with_capacity(VIRTIO_NET_HDR_LEN + pkt.len());
        raw.extend_from_slice(&vnet.to_le_bytes());
        raw.extend_from_slice(&pkt);
        raw
    }

    #[test]
    fn ipv4_and_ipv6_tcp_gso_split_and_gro_coalesce_roundtrip() {
        let data: Vec<u8> = (0..5000).map(|i| (i % 251) as u8).collect();

        let raw_v4 = build_ipv4_tcp_gso(&data, 1400, 0x18);
        let (src4, dst4) = parse_vnet_ip_addrs(&raw_v4).unwrap();
        assert_eq!(src4.to_string(), "100.89.0.1");
        assert_eq!(dst4.to_string(), "1.1.1.1");

        let mut q4 = VecDeque::new();
        split_vnet_packet(&raw_v4, &mut q4);
        assert_eq!(q4.len(), 4);
        for (i, p) in q4.iter().enumerate() {
            let b = p.payload();
            assert_eq!(checksum_fold(checksum_add_slice(0, &b[..20])), 0xFFFF);
            let l4_len = (b.len() - 20) as u16;
            let pseudo = ipv4_pseudo_sum(b, IPPROTO_TCP, l4_len);
            assert_eq!(checksum_fold(checksum_add_slice(pseudo, &b[20..])), 0xFFFF);
            assert_eq!(
                u32::from_be_bytes(b[24..28].try_into().unwrap()),
                1000 + (i as u32) * 1400
            );
            assert_eq!((b[33] & TCP_FLAG_PSH) != 0, i == 3);
        }
        let first4 = q4.pop_front().unwrap();
        let mut gro4 = Vec::new();
        assert!(try_coalesce_tcp_gro(&first4, &mut q4, &mut gro4));
        assert!(q4.is_empty());
        assert_eq!(&gro4[VIRTIO_NET_HDR_LEN + 40..], &data[..]);
        let vh4 = VirtioNetHdr::from_le_bytes(&gro4[..VIRTIO_NET_HDR_LEN]);
        assert_eq!(vh4.gso_type, VIRTIO_NET_HDR_GSO_TCPV4);
        assert_eq!(vh4.gso_size, 1400);

        let raw_v6 = build_ipv6_tcp_gso(&data, 1380, 0x18);
        let (src6, dst6) = parse_vnet_ip_addrs(&raw_v6).unwrap();
        assert_eq!(src6.to_string(), "fd89::1");
        assert_eq!(dst6.to_string(), "2606:4700:4700::1111");

        let mut q6 = VecDeque::new();
        split_vnet_packet(&raw_v6, &mut q6);
        assert_eq!(q6.len(), 4);
        for (i, p) in q6.iter().enumerate() {
            let b = p.payload();
            let l4_len = (b.len() - 40) as u32;
            let pseudo = ipv6_pseudo_sum(b, IPPROTO_TCP, l4_len);
            assert_eq!(checksum_fold(checksum_add_slice(pseudo, &b[40..])), 0xFFFF);
            assert_eq!(
                u32::from_be_bytes(b[44..48].try_into().unwrap()),
                2000 + (i as u32) * 1380
            );
            assert_eq!((b[53] & TCP_FLAG_PSH) != 0, i == 3);
        }
        let first6 = q6.pop_front().unwrap();
        let mut gro6 = Vec::new();
        assert!(try_coalesce_tcp_gro(&first6, &mut q6, &mut gro6));
        assert!(q6.is_empty());
        assert_eq!(&gro6[VIRTIO_NET_HDR_LEN + 60..], &data[..]);
        let vh6 = VirtioNetHdr::from_le_bytes(&gro6[..VIRTIO_NET_HDR_LEN]);
        assert_eq!(vh6.gso_type, VIRTIO_NET_HDR_GSO_TCPV6);
        assert_eq!(vh6.gso_size, 1380);
    }

    #[test]
    fn needs_csum_single_udp_packet_completes_valid_checksum() {
        let payload = b"hello_vnet_udp_csum";
        let udp_len = (8 + payload.len()) as u16;
        let total_len = 20 + udp_len;
        let mut pkt = vec![0u8; total_len as usize];
        pkt[0] = 0x45;
        pkt[2..4].copy_from_slice(&total_len.to_be_bytes());
        pkt[8] = 64;
        pkt[9] = IPPROTO_UDP;
        pkt[12..16].copy_from_slice(&[100, 89, 0, 1]);
        pkt[16..20].copy_from_slice(&[8, 8, 8, 8]);
        let ip_csum = ipv4_header_checksum(&pkt[..20]);
        pkt[10..12].copy_from_slice(&ip_csum.to_be_bytes());
        pkt[20..22].copy_from_slice(&53000u16.to_be_bytes());
        pkt[22..24].copy_from_slice(&53u16.to_be_bytes());
        pkt[24..26].copy_from_slice(&udp_len.to_be_bytes());
        let pseudo = ipv4_pseudo_sum(&pkt, IPPROTO_UDP, udp_len);
        pkt[26..28].copy_from_slice(&checksum_fold(pseudo).to_be_bytes());
        pkt[28..].copy_from_slice(payload);

        let vnet = VirtioNetHdr {
            flags: VIRTIO_NET_HDR_F_NEEDS_CSUM,
            gso_type: VIRTIO_NET_HDR_GSO_NONE,
            hdr_len: 28,
            gso_size: 0,
            csum_start: 20,
            csum_offset: 6,
        };
        let mut raw = Vec::new();
        raw.extend_from_slice(&vnet.to_le_bytes());
        raw.extend_from_slice(&pkt);

        let mut q = VecDeque::new();
        split_vnet_packet(&raw, &mut q);
        assert_eq!(q.len(), 1);
        let out = q.pop_front().unwrap();
        let b = out.payload();
        assert_eq!(checksum_fold(checksum_add_slice(pseudo, &b[20..])), 0xFFFF);
    }
}
