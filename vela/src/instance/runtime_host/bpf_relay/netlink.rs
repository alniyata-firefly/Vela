//! Pure-Rust Linux RTNETLINK client for attaching/detaching L1 Native XDP and L2 TC-BPF (`clsact`).
//!
//! Zero `libbpf` / `tc` CLI dependency; uses `AF_NETLINK` (`NETLINK_ROUTE`) directly inside the
//! active network namespace and preserves exact kernel errno codes (e.g. `-EOPNOTSUPP`, `-EEXIST`).

use std::{
    io,
    os::fd::{AsRawFd, FromRawFd, OwnedFd},
};

use nix::libc;

/* RTNETLINK message types & flags */
const RTM_SETLINK: u16 = 19;
const RTM_NEWROUTE: u16 = 24;
const RTM_GETROUTE: u16 = 26;
const RTM_NEWQDISC: u16 = 36;
const RTM_NEWTFILTER: u16 = 44;
const RTM_DELTFILTER: u16 = 45;

const NLMSG_ERROR: u16 = 2;
const NLMSG_DONE: u16 = 3;
const NLM_F_REQUEST: u16 = 0x01;
const NLM_F_ACK: u16 = 0x04;
const NLM_F_REPLACE: u16 = 0x100;
const NLM_F_EXCL: u16 = 0x200;
const NLM_F_DUMP: u16 = 0x300;
const NLM_F_CREATE: u16 = 0x400;
const NLA_F_NESTED: u16 = 1 << 15;
const NLA_TYPE_MASK: u16 = 0x3fff;

/* IPv6 routing constants (linux/rtnetlink.h) */
const RT_TABLE_MAIN: u8 = 254;
const RTN_UNICAST: u8 = 1;
const RTPROT_RA: u8 = 9;
const RTA_OIF: u16 = 4;
const RTA_METRICS: u16 = 8;
const RTAX_MTU: u16 = 2;
const IPV6_MIN_LINK_MTU: u32 = 1280;

/* XDP link attributes (linux/if_link.h) */
const IFLA_XDP: u16 = 43;
const IFLA_XDP_FD: u16 = 1;
const IFLA_XDP_FLAGS: u16 = 3;
const XDP_FLAGS_UPDATE_IF_NOEXIST: u32 = 1 << 0;
const XDP_FLAGS_DRV_MODE: u32 = 1 << 2;

/* TC clsact / cls_bpf constants (linux/pkt_sched.h & linux/pkt_cls.h) */
const TC_H_ROOT: u32 = 0xffff_ffff;
const TC_H_CLSACT: u32 = 0xffff_fff1;
const TC_H_CLSACT_HANDLE: u32 = 0xffff_0000;
const TC_H_CLSACT_INGRESS: u32 = 0xffff_fff2;
const TC_H_CLSACT_EGRESS: u32 = 0xffff_fff3;
const TCA_KIND: u16 = 1;
const TCA_OPTIONS: u16 = 2;
const TCA_BPF_FD: u16 = 6;
const TCA_BPF_NAME: u16 = 7;
const TCA_BPF_FLAGS: u16 = 8;
const TCA_BPF_FLAG_ACT_DIRECT: u32 = 1 << 0;
const ETH_P_ALL: u16 = 0x0003;

fn align4(len: usize) -> usize {
    (len + 3) & !3
}

struct NlMsgBuf {
    buf: Vec<u8>,
}

impl NlMsgBuf {
    fn new(msg_type: u16, flags: u16, seq: u32) -> Self {
        let mut buf = Vec::with_capacity(256);
        buf.extend_from_slice(&0u32.to_ne_bytes()); // nlmsg_len (patched on finish)
        buf.extend_from_slice(&msg_type.to_ne_bytes());
        buf.extend_from_slice(&flags.to_ne_bytes());
        buf.extend_from_slice(&seq.to_ne_bytes());
        buf.extend_from_slice(&0u32.to_ne_bytes()); // nlmsg_pid
        Self { buf }
    }

    fn push_bytes(&mut self, bytes: &[u8]) {
        self.buf.extend_from_slice(bytes);
    }

    fn push_nla(&mut self, attr_type: u16, payload: &[u8]) {
        let nla_len = (4 + payload.len()) as u16;
        self.buf.extend_from_slice(&nla_len.to_ne_bytes());
        self.buf.extend_from_slice(&attr_type.to_ne_bytes());
        self.buf.extend_from_slice(payload);
        let pad = align4(payload.len()) - payload.len();
        self.buf.resize(self.buf.len() + pad, 0);
    }

    fn start_nested(&mut self, attr_type: u16) -> usize {
        let start = self.buf.len();
        self.buf.extend_from_slice(&0u16.to_ne_bytes());
        self.buf
            .extend_from_slice(&(attr_type | NLA_F_NESTED).to_ne_bytes());
        start
    }

    fn end_nested(&mut self, start: usize) {
        let len = (self.buf.len() - start) as u16;
        self.buf[start..start + 2].copy_from_slice(&len.to_ne_bytes());
    }

    fn finish(mut self) -> Vec<u8> {
        let total = self.buf.len() as u32;
        self.buf[0..4].copy_from_slice(&total.to_ne_bytes());
        self.buf
    }
}

fn open_rtnetlink() -> io::Result<OwnedFd> {
    let raw = unsafe {
        libc::socket(
            libc::AF_NETLINK,
            libc::SOCK_RAW | libc::SOCK_CLOEXEC,
            libc::NETLINK_ROUTE,
        )
    };
    if raw < 0 {
        return Err(io::Error::last_os_error());
    }
    let fd = unsafe { OwnedFd::from_raw_fd(raw) };

    let mut sa: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
    sa.nl_family = libc::AF_NETLINK as u16;
    let rc = unsafe {
        libc::bind(
            fd.as_raw_fd(),
            (&sa as *const libc::sockaddr_nl).cast::<libc::sockaddr>(),
            std::mem::size_of::<libc::sockaddr_nl>() as libc::socklen_t,
        )
    };
    if rc < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(fd)
}

fn netlink_exchange(msg: &[u8]) -> io::Result<()> {
    let fd = open_rtnetlink()?;
    let mut dst: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
    dst.nl_family = libc::AF_NETLINK as u16;

    let sent = unsafe {
        libc::sendto(
            fd.as_raw_fd(),
            msg.as_ptr().cast(),
            msg.len(),
            0,
            (&dst as *const libc::sockaddr_nl).cast::<libc::sockaddr>(),
            std::mem::size_of::<libc::sockaddr_nl>() as libc::socklen_t,
        )
    };
    if sent < 0 {
        return Err(io::Error::last_os_error());
    }

    let mut rx = [0u8; 4096];
    let n = unsafe { libc::recv(fd.as_raw_fd(), rx.as_mut_ptr().cast(), rx.len(), 0) };
    if n < 0 {
        return Err(io::Error::last_os_error());
    }
    let n = n as usize;
    if n < 20 {
        return Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "short netlink reply",
        ));
    }

    let msg_type = u16::from_ne_bytes(rx[4..6].try_into().unwrap());
    if msg_type == NLMSG_ERROR {
        let err = i32::from_ne_bytes(rx[16..20].try_into().unwrap());
        if err == 0 {
            return Ok(());
        }
        return Err(io::Error::from_raw_os_error(-err));
    }
    Ok(())
}

fn push_ifinfomsg(nl: &mut NlMsgBuf, ifindex: i32) {
    // struct ifinfomsg (16 bytes)
    let mut hdr = [0u8; 16];
    hdr[4..8].copy_from_slice(&ifindex.to_ne_bytes());
    nl.push_bytes(&hdr);
}

fn push_tcmsg(nl: &mut NlMsgBuf, ifindex: i32, handle: u32, parent: u32, info: u32) {
    // struct tcmsg (20 bytes): family(1), pad1(1), pad2(2), ifindex(4), handle(4), parent(4), info(4)
    let mut hdr = [0u8; 20];
    hdr[4..8].copy_from_slice(&ifindex.to_ne_bytes());
    hdr[8..12].copy_from_slice(&handle.to_ne_bytes());
    hdr[12..16].copy_from_slice(&parent.to_ne_bytes());
    hdr[16..20].copy_from_slice(&info.to_ne_bytes());
    nl.push_bytes(&hdr);
}

fn tc_filter_info(prio: u16) -> u32 {
    ((prio as u32) << 16) | (ETH_P_ALL.to_be() as u32)
}

/// Attaches a native XDP (`XDP_FLAGS_DRV_MODE | XDP_FLAGS_UPDATE_IF_NOEXIST`) program to `ifindex`.
pub(crate) fn xdp_attach_drv(ifindex: i32, prog_fd: i32) -> io::Result<()> {
    let mut nl = NlMsgBuf::new(RTM_SETLINK, NLM_F_REQUEST | NLM_F_ACK, 1);
    push_ifinfomsg(&mut nl, ifindex);
    let nest = nl.start_nested(IFLA_XDP);
    nl.push_nla(IFLA_XDP_FD, &prog_fd.to_ne_bytes());
    let flags = XDP_FLAGS_DRV_MODE | XDP_FLAGS_UPDATE_IF_NOEXIST;
    nl.push_nla(IFLA_XDP_FLAGS, &flags.to_ne_bytes());
    nl.end_nested(nest);
    netlink_exchange(&nl.finish())
}

/// Detaches a native XDP (`XDP_FLAGS_DRV_MODE`) program from `ifindex`.
pub(crate) fn xdp_detach_drv(ifindex: i32) -> io::Result<()> {
    let mut nl = NlMsgBuf::new(RTM_SETLINK, NLM_F_REQUEST | NLM_F_ACK, 2);
    push_ifinfomsg(&mut nl, ifindex);
    let nest = nl.start_nested(IFLA_XDP);
    nl.push_nla(IFLA_XDP_FD, &(-1i32).to_ne_bytes());
    nl.push_nla(IFLA_XDP_FLAGS, &XDP_FLAGS_DRV_MODE.to_ne_bytes());
    nl.end_nested(nest);
    netlink_exchange(&nl.finish())
}

/// Ensures the `clsact` qdisc exists on `ifindex` (ignores `EEXIST`).
pub(crate) fn tc_ensure_clsact(ifindex: i32) -> io::Result<()> {
    let mut nl = NlMsgBuf::new(
        RTM_NEWQDISC,
        NLM_F_REQUEST | NLM_F_ACK | NLM_F_EXCL | NLM_F_CREATE,
        3,
    );
    push_tcmsg(&mut nl, ifindex, TC_H_CLSACT_HANDLE, TC_H_CLSACT, 0);
    nl.push_nla(TCA_KIND, b"clsact\0");
    match netlink_exchange(&nl.finish()) {
        Ok(()) => Ok(()),
        Err(err) if err.raw_os_error() == Some(libc::EEXIST) => Ok(()),
        Err(err) => Err(err),
    }
}

/// Attaches a `cls_bpf` direct-action ingress filter to `clsact` on `ifindex`.
pub(crate) fn tc_attach_ingress_bpf(
    ifindex: i32,
    prog_fd: i32,
    prio: u16,
    handle: u32,
    name: &str,
) -> io::Result<()> {
    tc_ensure_clsact(ifindex)?;
    let mut nl = NlMsgBuf::new(
        RTM_NEWTFILTER,
        NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_REPLACE,
        4,
    );
    push_tcmsg(
        &mut nl,
        ifindex,
        handle,
        TC_H_CLSACT_INGRESS,
        tc_filter_info(prio),
    );
    nl.push_nla(TCA_KIND, b"bpf\0");
    let opts = nl.start_nested(TCA_OPTIONS);
    nl.push_nla(TCA_BPF_FD, &prog_fd.to_ne_bytes());
    let mut cname = name.as_bytes().to_vec();
    cname.push(0);
    nl.push_nla(TCA_BPF_NAME, &cname);
    nl.push_nla(TCA_BPF_FLAGS, &TCA_BPF_FLAG_ACT_DIRECT.to_ne_bytes());
    nl.end_nested(opts);
    netlink_exchange(&nl.finish())
}

/// Removes ONLY EasyTier's own `(prio, handle)` ingress filter (leaves `clsact` intact for other tools).
pub(crate) fn tc_detach_ingress_bpf(ifindex: i32, prio: u16, handle: u32) -> io::Result<()> {
    let mut nl = NlMsgBuf::new(RTM_DELTFILTER, NLM_F_REQUEST | NLM_F_ACK, 5);
    push_tcmsg(
        &mut nl,
        ifindex,
        handle,
        TC_H_CLSACT_INGRESS,
        tc_filter_info(prio),
    );
    nl.push_nla(TCA_KIND, b"bpf\0");
    match netlink_exchange(&nl.finish()) {
        Ok(()) => Ok(()),
        Err(err)
            if matches!(
                err.raw_os_error(),
                Some(libc::ENOENT) | Some(libc::EINVAL) | Some(libc::ENODEV)
            ) =>
        {
            Ok(())
        }
        Err(err) => Err(err),
    }
}

/// Attaches a `cls_bpf` direct-action egress filter to `clsact` on `ifindex` (used for EDT pacing).
pub(crate) fn tc_attach_egress_bpf(
    ifindex: i32,
    prog_fd: i32,
    prio: u16,
    handle: u32,
    name: &str,
) -> io::Result<()> {
    tc_ensure_clsact(ifindex)?;
    let mut nl = NlMsgBuf::new(
        RTM_NEWTFILTER,
        NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_REPLACE,
        6,
    );
    push_tcmsg(
        &mut nl,
        ifindex,
        handle,
        TC_H_CLSACT_EGRESS,
        tc_filter_info(prio),
    );
    nl.push_nla(TCA_KIND, b"bpf\0");
    let opts = nl.start_nested(TCA_OPTIONS);
    nl.push_nla(TCA_BPF_FD, &prog_fd.to_ne_bytes());
    let mut cname = name.as_bytes().to_vec();
    cname.push(0);
    nl.push_nla(TCA_BPF_NAME, &cname);
    nl.push_nla(TCA_BPF_FLAGS, &TCA_BPF_FLAG_ACT_DIRECT.to_ne_bytes());
    nl.end_nested(opts);
    netlink_exchange(&nl.finish())
}

/// Removes ONLY Vela's own `(prio, handle)` egress filter.
pub(crate) fn tc_detach_egress_bpf(ifindex: i32, prio: u16, handle: u32) -> io::Result<()> {
    let mut nl = NlMsgBuf::new(RTM_DELTFILTER, NLM_F_REQUEST | NLM_F_ACK, 7);
    push_tcmsg(
        &mut nl,
        ifindex,
        handle,
        TC_H_CLSACT_EGRESS,
        tc_filter_info(prio),
    );
    nl.push_nla(TCA_KIND, b"bpf\0");
    match netlink_exchange(&nl.finish()) {
        Ok(()) => Ok(()),
        Err(err)
            if matches!(
                err.raw_os_error(),
                Some(libc::ENOENT) | Some(libc::EINVAL) | Some(libc::ENODEV)
            ) =>
        {
            Ok(())
        }
        Err(err) => Err(err),
    }
}

/// Replaces the root qdisc on `ifindex` with `fq` (required for EDT `bpf_skb_set_tstamp` pacing).
pub(crate) fn tc_ensure_root_fq(ifindex: i32) -> io::Result<()> {
    let mut nl = NlMsgBuf::new(
        RTM_NEWQDISC,
        NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_REPLACE,
        8,
    );
    push_tcmsg(&mut nl, ifindex, 0, TC_H_ROOT, 0);
    nl.push_nla(TCA_KIND, b"fq\0");
    netlink_exchange(&nl.finish())
}

fn parse_rtax_mtu(metrics_payload: &[u8]) -> Option<u32> {
    let mut off = 0usize;
    while off + 4 <= metrics_payload.len() {
        let len = u16::from_ne_bytes(metrics_payload[off..off + 2].try_into().ok()?) as usize;
        let kind =
            u16::from_ne_bytes(metrics_payload[off + 2..off + 4].try_into().ok()?) & NLA_TYPE_MASK;
        if len < 4 || off + len > metrics_payload.len() {
            break;
        }
        if kind == RTAX_MTU && len >= 8 {
            let mtu = u32::from_ne_bytes(metrics_payload[off + 4..off + 8].try_into().ok()?);
            if mtu >= IPV6_MIN_LINK_MTU {
                return Some(mtu);
            }
        }
        off += align4(len);
    }
    None
}

/// Queries the kernel IPv6 main routing table via RTNETLINK (`RTM_GETROUTE` dump) and returns
/// the minimum explicit `RTAX_MTU` (`>= 1280`) across default or RA routes bound to `ifindices`.
pub(crate) fn query_ipv6_route_min_mtu(ifindices: &[i32]) -> io::Result<Option<u32>> {
    if ifindices.is_empty() {
        return Ok(None);
    }

    let mut nl = NlMsgBuf::new(RTM_GETROUTE, NLM_F_REQUEST | NLM_F_DUMP, 9);
    // struct rtmsg (12 bytes): family=AF_INET6, rest 0 (dump all IPv6 routes, filter in parser).
    let mut rtmsg = [0u8; 12];
    rtmsg[0] = libc::AF_INET6 as u8;
    nl.push_bytes(&rtmsg);
    let req = nl.finish();

    let fd = open_rtnetlink()?;
    let mut dst: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
    dst.nl_family = libc::AF_NETLINK as u16;
    let sent = unsafe {
        libc::sendto(
            fd.as_raw_fd(),
            req.as_ptr().cast(),
            req.len(),
            0,
            (&dst as *const libc::sockaddr_nl).cast::<libc::sockaddr>(),
            std::mem::size_of::<libc::sockaddr_nl>() as libc::socklen_t,
        )
    };
    if sent < 0 {
        return Err(io::Error::last_os_error());
    }

    let mut min_mtu: Option<u32> = None;
    let mut rx = vec![0u8; 16384];
    loop {
        let n = unsafe { libc::recv(fd.as_raw_fd(), rx.as_mut_ptr().cast(), rx.len(), 0) };
        if n < 0 {
            return Err(io::Error::last_os_error());
        }
        let n = n as usize;
        if n == 0 {
            break;
        }
        let mut off = 0usize;
        let mut done = false;
        while off + 16 <= n {
            let msg_len = u32::from_ne_bytes(rx[off..off + 4].try_into().unwrap()) as usize;
            let msg_type = u16::from_ne_bytes(rx[off + 4..off + 6].try_into().unwrap());
            if msg_len < 16 || off + msg_len > n {
                break;
            }
            if msg_type == NLMSG_DONE {
                done = true;
                break;
            }
            if msg_type == NLMSG_ERROR {
                if msg_len >= 20 {
                    let err = i32::from_ne_bytes(rx[off + 16..off + 20].try_into().unwrap());
                    if err != 0 {
                        return Err(io::Error::from_raw_os_error(-err));
                    }
                }
                done = true;
                break;
            }
            if msg_type == RTM_NEWROUTE && msg_len >= 28 {
                let rtm = &rx[off + 16..off + 28];
                let family = rtm[0];
                let dst_len = rtm[1];
                let table = rtm[4];
                let protocol = rtm[5];
                let rtype = rtm[7];

                if family == libc::AF_INET6 as u8
                    && table == RT_TABLE_MAIN
                    && rtype == RTN_UNICAST
                    && (dst_len == 0 || protocol == RTPROT_RA)
                {
                    let attrs = &rx[off + 28..off + msg_len];
                    let mut aoff = 0usize;
                    let mut route_oif: Option<i32> = None;
                    let mut route_mtu: Option<u32> = None;
                    while aoff + 4 <= attrs.len() {
                        let alen =
                            u16::from_ne_bytes(attrs[aoff..aoff + 2].try_into().unwrap()) as usize;
                        let akind =
                            u16::from_ne_bytes(attrs[aoff + 2..aoff + 4].try_into().unwrap())
                                & NLA_TYPE_MASK;
                        if alen < 4 || aoff + alen > attrs.len() {
                            break;
                        }
                        let payload = &attrs[aoff + 4..aoff + alen];
                        if akind == RTA_OIF && payload.len() >= 4 {
                            route_oif = Some(i32::from_ne_bytes(payload[0..4].try_into().unwrap()));
                        } else if akind == RTA_METRICS {
                            route_mtu = parse_rtax_mtu(payload);
                        }
                        aoff += align4(alen);
                    }
                    if let (Some(oif), Some(mtu)) = (route_oif, route_mtu)
                        && ifindices.contains(&oif)
                    {
                        min_mtu = Some(min_mtu.map_or(mtu, |cur| cur.min(mtu)));
                    }
                }
            }
            off += align4(msg_len);
        }
        if done {
            break;
        }
    }
    Ok(min_mtu)
}
