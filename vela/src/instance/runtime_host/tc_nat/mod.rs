//! Exit-Node TC-BPF Full-Cone NAT Fast-Path Runtime (Linux non-mobile, dual-stack IPv4 + IPv6).
//!
//! Automatically activates on pure L3 Exit Nodes (`enable_exit_node = true`,
//! `proxy_forward_by_system = true`, `no_tun = false`, `bpf_relay_mode != off`):
//! - Event-driven on `GlobalCtxEvent::TunDeviceReady(tun_name)` (zero hardcoded NIC names).
//! - Auto-discovers default WAN interface, IPv4/IPv6 addresses, subnets, and gateways from
//!   `/proc/net/route`, `/proc/net/ipv6_route`, and `getifaddrs`.
//! - Attaches `vela_tc_nat_tun` on `tun_name` TC ingress and `vela_tc_nat_wan` on `wan_name`
//!   TC ingress via pure-Rust `SYS_bpf` + RTNETLINK (zero libbpf / zero iptables / zero nf_conntrack).
//! - Preserves 64 KiB GSO/GRO super-packets end-to-end between WAN NIC and `IFF_VNET_HDR` TUN.
//! - Cleanly detaches both TC-BPF filters on shutdown; falls back silently to kernel forwarding if
//!   unprivileged or unsupported.

#[cfg(all(target_os = "linux", not(mobile), target_endian = "little", feature = "tun"))]
mod linux_impl {
    use std::{
        collections::HashMap,
        mem::size_of,
        net::{Ipv4Addr, Ipv6Addr},
        os::fd::{AsRawFd, OwnedFd},
        sync::Arc,
        time::Duration,
    };

    use anyhow::{Context, Result, bail};
    use nix::libc;
    use tokio::{sync::Mutex, task::JoinHandle};
    use tokio_util::sync::CancellationToken;

    use crate::{
        common::{
            config::ConfigLoader as _,
            global_ctx::{ArcGlobalCtx, GlobalCtxEvent},
        },
        instance::runtime_host::bpf_relay::{
            loader::{
                BPF_F_NO_PREALLOC, BPF_MAP_TYPE_ARRAY, BPF_MAP_TYPE_LPM_TRIE,
                BPF_MAP_TYPE_LRU_HASH, BPF_MAP_TYPE_PERCPU_ARRAY, BPF_PROG_TYPE_SCHED_CLS,
                BPF_PSEUDO_MAP_FD, bpf_map_create, bpf_map_create_with_flags,
                bpf_map_lookup_percpu_elem, bpf_map_update_elem, bpf_prog_load_with_license,
                num_possible_cpus, parse_bpf_elf,
            },
            netlink::{
                tc_attach_ingress_bpf, tc_detach_ingress_bpf, tc_ensure_clsact,
            },
        },
    };

    const TC_NAT_BPF_ELF: &[u8] = include_bytes!("../../../../bpf/vela_tc_nat.bpfel.o");
    const TC_NAT_PRIO: u16 = 49140;
    const TC_NAT_HANDLE: u32 = 1;
    const NAT_MAX_ENTRIES: u32 = 65536;
    const BYPASS_MAX_ENTRIES: u32 = 16384;
    const NAT_PORT_MIN: u16 = 10000;
    const NAT_PORT_RANGE: u16 = 20000;
    const TC_NAT_MODE_EXIT: u8 = 1;
    const TC_NAT_MODE_CLIENT_GW: u8 = 2;

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum TcNatMode {
        ExitNode,
        ClientGateway,
    }

    impl TcNatMode {
        fn as_u8(self) -> u8 {
            match self {
                Self::ExitNode => TC_NAT_MODE_EXIT,
                Self::ClientGateway => TC_NAT_MODE_CLIENT_GW,
            }
        }

        fn label(self) -> &'static str {
            match self {
                Self::ExitNode => "Exit-Node",
                Self::ClientGateway => "Client-Gateway",
            }
        }
    }

    #[repr(C)]
    #[derive(Clone, Copy, Debug, Default)]
    struct TcNatCfg {
        enabled: u32,
        tun_ifindex: u32,
        wan_ifindex: u32,
        wan_ipv4: u32,
        tun_ipv4: u32,
        gw_ipv4: u32,
        wan_net_v4: u32,
        wan_mask_v4: u32,
        wan_ipv6: [u32; 4],
        tun_ipv6: [u32; 4],
        gw_ipv6: [u32; 4],
        wan_net_v6: [u32; 4],
        wan_mask_v6: [u32; 4],
        port_min: u16,
        port_range: u16,
        tun_mtu: u16,
        mode: u8,
        has_v4: u8,
        has_v6: u8,
        _pad: [u8; 3],
    }

    #[repr(C)]
    #[derive(Clone, Copy, Default)]
    struct Nat4EgressKey {
        src_ip: u32,
        src_port: u16,
        proto: u8,
        _pad: u8,
    }

    #[repr(C)]
    #[derive(Clone, Copy, Default)]
    struct Nat4EgressVal {
        nat_port: u16,
        _pad: u16,
        _pad2: u32,
        last_seen_ns: u64,
    }

    #[repr(C)]
    #[derive(Clone, Copy, Default)]
    struct NatIngressKey {
        nat_port: u16,
        proto: u8,
        _pad: u8,
    }

    #[repr(C)]
    #[derive(Clone, Copy, Default)]
    struct Nat4IngressVal {
        orig_ip: u32,
        orig_port: u16,
        closing: u8,
        _pad: u8,
        last_seen_ns: u64,
    }

    #[repr(C)]
    #[derive(Clone, Copy, Default)]
    struct Nat6EgressKey {
        src_ip: [u32; 4],
        src_port: u16,
        proto: u8,
        _pad: u8,
    }

    #[repr(C)]
    #[derive(Clone, Copy, Default)]
    struct Nat6EgressVal {
        nat_port: u16,
        _pad: u16,
        _pad2: u32,
        last_seen_ns: u64,
    }

    #[repr(C)]
    #[derive(Clone, Copy, Default)]
    struct Nat6IngressVal {
        orig_ip: [u32; 4],
        orig_port: u16,
        closing: u8,
        _pad: u8,
        last_seen_ns: u64,
    }

    #[repr(C)]
    #[derive(Clone, Copy, Default)]
    struct LpmKeyV4 {
        prefixlen: u32,
        addr: u32,
    }

    #[repr(C)]
    #[derive(Clone, Copy, Default)]
    struct LpmKeyV6 {
        prefixlen: u32,
        addr: [u32; 4],
    }

    #[repr(C)]
    #[derive(Clone, Copy, Debug, Default)]
    pub(crate) struct TcNatStats {
        pub egress_v4_pkts: u64,
        pub egress_v4_bytes: u64,
        pub ingress_v4_pkts: u64,
        pub ingress_v4_bytes: u64,
        pub egress_v6_pkts: u64,
        pub egress_v6_bytes: u64,
        pub ingress_v6_pkts: u64,
        pub ingress_v6_bytes: u64,
        pub pass_host_pkts: u64,
        pub alloc_fail_pkts: u64,
        pub icmp_err_pkts: u64,
        pub mss_clamped_pkts: u64,
        pub direct_bypass_pkts: u64,
    }

    impl TcNatStats {
        fn accumulate(&mut self, other: &Self) {
            self.egress_v4_pkts += other.egress_v4_pkts;
            self.egress_v4_bytes += other.egress_v4_bytes;
            self.ingress_v4_pkts += other.ingress_v4_pkts;
            self.ingress_v4_bytes += other.ingress_v4_bytes;
            self.egress_v6_pkts += other.egress_v6_pkts;
            self.egress_v6_bytes += other.egress_v6_bytes;
            self.ingress_v6_pkts += other.ingress_v6_pkts;
            self.ingress_v6_bytes += other.ingress_v6_bytes;
            self.pass_host_pkts += other.pass_host_pkts;
            self.alloc_fail_pkts += other.alloc_fail_pkts;
            self.icmp_err_pkts += other.icmp_err_pkts;
            self.mss_clamped_pkts += other.mss_clamped_pkts;
            self.direct_bypass_pkts += other.direct_bypass_pkts;
        }
    }

    struct LoadedTcNat {
        mode: TcNatMode,
        tun_prog_fd: OwnedFd,
        wan_prog_fd: OwnedFd,
        cfg_map_fd: OwnedFd,
        _nat4_egress_fd: OwnedFd,
        _nat4_ingress_fd: OwnedFd,
        _nat6_egress_fd: OwnedFd,
        _nat6_ingress_fd: OwnedFd,
        direct_bypass_v4_fd: OwnedFd,
        direct_bypass_v6_fd: OwnedFd,
        stats_map_fd: OwnedFd,
        possible_cpus: usize,
        tun_ifindex: i32,
        wan_ifindex: i32,
    }

    impl LoadedTcNat {
        fn upsert_bypass_cidrs(&self, cidrs: &[String]) {
            let one: u8 = 1;
            for raw in cidrs {
                match raw.trim().parse::<cidr::IpCidr>() {
                    Ok(cidr::IpCidr::V4(c)) => {
                        let key = LpmKeyV4 {
                            prefixlen: u32::from(c.network_length()),
                            addr: u32::from_ne_bytes(c.first_address().octets()),
                        };
                        let _ = bpf_map_update_elem(&self.direct_bypass_v4_fd, &key, &one);
                    }
                    Ok(cidr::IpCidr::V6(c)) => {
                        let key = LpmKeyV6 {
                            prefixlen: u32::from(c.network_length()),
                            addr: ipv6_to_words(c.first_address()),
                        };
                        let _ = bpf_map_update_elem(&self.direct_bypass_v6_fd, &key, &one);
                    }
                    Err(_) => {}
                }
            }
        }

        fn load_and_attach(mode: TcNatMode, cfg: TcNatCfg) -> Result<Self> {
            let cfg_map_fd = bpf_map_create(
                BPF_MAP_TYPE_ARRAY,
                size_of::<u32>() as u32,
                size_of::<TcNatCfg>() as u32,
                1,
                "vela_nat_cfg",
            )
            .context("create nat_cfg_map")?;

            let nat4_egress_fd = bpf_map_create(
                BPF_MAP_TYPE_LRU_HASH,
                size_of::<Nat4EgressKey>() as u32,
                size_of::<Nat4EgressVal>() as u32,
                NAT_MAX_ENTRIES,
                "vela_nat4_eg",
            )
            .context("create nat4_egress_map")?;

            let nat4_ingress_fd = bpf_map_create(
                BPF_MAP_TYPE_LRU_HASH,
                size_of::<NatIngressKey>() as u32,
                size_of::<Nat4IngressVal>() as u32,
                NAT_MAX_ENTRIES,
                "vela_nat4_in",
            )
            .context("create nat4_ingress_map")?;

            let nat6_egress_fd = bpf_map_create(
                BPF_MAP_TYPE_LRU_HASH,
                size_of::<Nat6EgressKey>() as u32,
                size_of::<Nat6EgressVal>() as u32,
                NAT_MAX_ENTRIES,
                "vela_nat6_eg",
            )
            .context("create nat6_egress_map")?;

            let nat6_ingress_fd = bpf_map_create(
                BPF_MAP_TYPE_LRU_HASH,
                size_of::<NatIngressKey>() as u32,
                size_of::<Nat6IngressVal>() as u32,
                NAT_MAX_ENTRIES,
                "vela_nat6_in",
            )
            .context("create nat6_ingress_map")?;

            let stats_map_fd = bpf_map_create(
                BPF_MAP_TYPE_PERCPU_ARRAY,
                size_of::<u32>() as u32,
                size_of::<TcNatStats>() as u32,
                1,
                "vela_nat_stat",
            )
            .context("create nat_stats_map")?;

            let direct_bypass_v4_fd = bpf_map_create_with_flags(
                BPF_MAP_TYPE_LPM_TRIE,
                size_of::<LpmKeyV4>() as u32,
                size_of::<u8>() as u32,
                BYPASS_MAX_ENTRIES,
                BPF_F_NO_PREALLOC,
                "vela_byp_v4",
            )
            .context("create direct_bypass_v4")?;

            let direct_bypass_v6_fd = bpf_map_create_with_flags(
                BPF_MAP_TYPE_LPM_TRIE,
                size_of::<LpmKeyV6>() as u32,
                size_of::<u8>() as u32,
                BYPASS_MAX_ENTRIES,
                BPF_F_NO_PREALLOC,
                "vela_byp_v6",
            )
            .context("create direct_bypass_v6")?;

            let mut map_fds: HashMap<&str, i32> = HashMap::new();
            map_fds.insert("nat_cfg_map", cfg_map_fd.as_raw_fd());
            map_fds.insert("nat4_egress_map", nat4_egress_fd.as_raw_fd());
            map_fds.insert("nat4_ingress_map", nat4_ingress_fd.as_raw_fd());
            map_fds.insert("nat6_egress_map", nat6_egress_fd.as_raw_fd());
            map_fds.insert("nat6_ingress_map", nat6_ingress_fd.as_raw_fd());
            map_fds.insert("nat_stats_map", stats_map_fd.as_raw_fd());
            map_fds.insert("direct_bypass_v4", direct_bypass_v4_fd.as_raw_fd());
            map_fds.insert("direct_bypass_v6", direct_bypass_v6_fd.as_raw_fd());

            let load_prog = |sec: &str, func: &str| -> Result<OwnedFd> {
                let mut parsed = parse_bpf_elf(TC_NAT_BPF_ELF, sec, func)?;
                for rel in &parsed.relocs {
                    let Some(&fd) = map_fds.get(rel.symbol.as_str()) else {
                        bail!("unexpected BPF map symbol '{}' in {func}", rel.symbol);
                    };
                    let off = rel.insn_byte_offset;
                    if off + 16 > parsed.insns.len() {
                        bail!("relocation offset out of bounds in {func}");
                    }
                    parsed.insns[off + 1] =
                        (parsed.insns[off + 1] & 0x0f) | (BPF_PSEUDO_MAP_FD << 4);
                    parsed.insns[off + 4..off + 8].copy_from_slice(&fd.to_le_bytes());
                }
                bpf_prog_load_with_license(
                    BPF_PROG_TYPE_SCHED_CLS,
                    &parsed.insns,
                    func,
                    b"GPL\0",
                )
            };

            let tun_prog_fd = load_prog("classifier/tun", "vela_tc_nat_tun")?;
            let wan_prog_fd = load_prog("classifier/wan", "vela_tc_nat_wan")?;

            let key0: u32 = 0;
            bpf_map_update_elem(&cfg_map_fd, &key0, &cfg).context("populate nat_cfg_map")?;

            let tun_ifindex = cfg.tun_ifindex as i32;
            let wan_ifindex = cfg.wan_ifindex as i32;

            tc_ensure_clsact(tun_ifindex).context("clsact on tun")?;
            tc_ensure_clsact(wan_ifindex).context("clsact on wan")?;
            let _ = tc_detach_ingress_bpf(tun_ifindex, TC_NAT_PRIO, TC_NAT_HANDLE);
            let _ = tc_detach_ingress_bpf(wan_ifindex, TC_NAT_PRIO, TC_NAT_HANDLE);

            tc_attach_ingress_bpf(
                tun_ifindex,
                tun_prog_fd.as_raw_fd(),
                TC_NAT_PRIO,
                TC_NAT_HANDLE,
                "vela_tc_nat_tun",
            )
            .context("attach vela_tc_nat_tun")?;

            if let Err(err) = tc_attach_ingress_bpf(
                wan_ifindex,
                wan_prog_fd.as_raw_fd(),
                TC_NAT_PRIO,
                TC_NAT_HANDLE,
                "vela_tc_nat_wan",
            ) {
                let _ = tc_detach_ingress_bpf(tun_ifindex, TC_NAT_PRIO, TC_NAT_HANDLE);
                return Err(err).context("attach vela_tc_nat_wan");
            }

            Ok(Self {
                mode,
                tun_prog_fd,
                wan_prog_fd,
                cfg_map_fd,
                _nat4_egress_fd: nat4_egress_fd,
                _nat4_ingress_fd: nat4_ingress_fd,
                _nat6_egress_fd: nat6_egress_fd,
                _nat6_ingress_fd: nat6_ingress_fd,
                direct_bypass_v4_fd,
                direct_bypass_v6_fd,
                stats_map_fd,
                possible_cpus: num_possible_cpus(),
                tun_ifindex,
                wan_ifindex,
            })
        }

        fn read_stats(&self) -> TcNatStats {
            let mut total = TcNatStats::default();
            if let Ok(percpu) =
                bpf_map_lookup_percpu_elem::<TcNatStats>(&self.stats_map_fd, self.possible_cpus)
            {
                for s in &percpu {
                    total.accumulate(s);
                }
            }
            total
        }

        fn detach(&self) {
            let _ = &self.tun_prog_fd;
            let _ = &self.wan_prog_fd;
            let _ = &self.cfg_map_fd;
            let _ = tc_detach_ingress_bpf(self.tun_ifindex, TC_NAT_PRIO, TC_NAT_HANDLE);
            let _ = tc_detach_ingress_bpf(self.wan_ifindex, TC_NAT_PRIO, TC_NAT_HANDLE);
        }
    }

    fn ifname_to_index(name: &str) -> Option<u32> {
        std::fs::read_to_string(format!("/sys/class/net/{name}/ifindex"))
            .ok()
            .and_then(|s| s.trim().parse::<u32>().ok())
            .filter(|&i| i > 0)
    }

    fn ipv4_to_be32(ip: Ipv4Addr) -> u32 {
        u32::from_ne_bytes(ip.octets())
    }

    fn ipv6_to_words(ip: Ipv6Addr) -> [u32; 4] {
        let o = ip.octets();
        [
            u32::from_ne_bytes([o[0], o[1], o[2], o[3]]),
            u32::from_ne_bytes([o[4], o[5], o[6], o[7]]),
            u32::from_ne_bytes([o[8], o[9], o[10], o[11]]),
            u32::from_ne_bytes([o[12], o[13], o[14], o[15]]),
        ]
    }

    pub(super) fn parse_default_route_v4(content: &str, exclude_iface: &str) -> Option<(String, Ipv4Addr)> {
        let mut best: Option<(u32, String, Ipv4Addr)> = None;
        for line in content.lines().skip(1) {
            let cols: Vec<&str> = line.split_whitespace().collect();
            if cols.len() < 8 {
                continue;
            }
            let iface = cols[0];
            if iface == exclude_iface || iface == "lo" {
                continue;
            }
            let Ok(dst) = u32::from_str_radix(cols[1], 16) else {
                continue;
            };
            let Ok(gw) = u32::from_str_radix(cols[2], 16) else {
                continue;
            };
            let Ok(flags) = u32::from_str_radix(cols[3], 16) else {
                continue;
            };
            let metric = cols[6].parse::<u32>().unwrap_or(u32::MAX);
            let Ok(mask) = u32::from_str_radix(cols[7], 16) else {
                continue;
            };
            // RTF_UP (0x1) | RTF_GATEWAY (0x2)
            if dst == 0 && mask == 0 && (flags & 0x3) == 0x3 && gw != 0 {
                let gw_ip = Ipv4Addr::from(gw.to_ne_bytes());
                if best.as_ref().is_none_or(|(m, _, _)| metric < *m) {
                    best = Some((metric, iface.to_owned(), gw_ip));
                }
            }
        }
        best.map(|(_, iface, gw)| (iface, gw))
    }

    fn parse_hex_v6(hex: &str) -> Option<Ipv6Addr> {
        if hex.len() != 32 {
            return None;
        }
        let mut bytes = [0u8; 16];
        for i in 0..16 {
            bytes[i] = u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16).ok()?;
        }
        Some(Ipv6Addr::from(bytes))
    }

    pub(super) fn parse_default_route_v6(
        content: &str,
        prefer_iface: Option<&str>,
        exclude_iface: &str,
    ) -> Option<(String, Ipv6Addr)> {
        let mut best: Option<(bool, u32, String, Ipv6Addr)> = None;
        for line in content.lines() {
            let cols: Vec<&str> = line.split_whitespace().collect();
            if cols.len() < 10 {
                continue;
            }
            let iface = cols[9];
            if iface == exclude_iface || iface == "lo" {
                continue;
            }
            let Ok(plen) = u8::from_str_radix(cols[1], 16) else {
                continue;
            };
            let Ok(metric) = u32::from_str_radix(cols[5], 16) else {
                continue;
            };
            let Ok(flags) = u32::from_str_radix(cols[8], 16) else {
                continue;
            };
            // RTF_UP (0x1) | RTF_GATEWAY (0x2), reject RTF_REJECT (0x200)
            if plen != 0 || (flags & 0x3) != 0x3 || (flags & 0x200) != 0 {
                continue;
            }
            let Some(dst) = parse_hex_v6(cols[0]) else {
                continue;
            };
            if !dst.is_unspecified() {
                continue;
            }
            let Some(gw) = parse_hex_v6(cols[4]) else {
                continue;
            };
            if gw.is_unspecified() {
                continue;
            }
            let matches_pref = prefer_iface.is_some_and(|p| p == iface);
            let better = match &best {
                None => true,
                Some((bm, bmetric, _, _)) => {
                    (matches_pref && !*bm) || (matches_pref == *bm && metric < *bmetric)
                }
            };
            if better {
                best = Some((matches_pref, metric, iface.to_owned(), gw));
            }
        }
        best.map(|(_, _, iface, gw)| (iface, gw))
    }

    fn ifname_to_mtu(name: &str) -> Option<u16> {
        std::fs::read_to_string(format!("/sys/class/net/{name}/mtu"))
            .ok()
            .and_then(|s| s.trim().parse::<u16>().ok())
            .filter(|&m| m >= 576)
    }

    fn iface_addrs(
        target_iface: &str,
        allow_ula_v6: bool,
    ) -> (Option<(Ipv4Addr, Ipv4Addr)>, Option<(Ipv6Addr, Ipv6Addr)>) {
        let mut v4: Option<(Ipv4Addr, Ipv4Addr)> = None;
        let mut v6_gua: Option<(Ipv6Addr, Ipv6Addr)> = None;
        let mut v6_ula: Option<(Ipv6Addr, Ipv6Addr)> = None;
        let mut ifap: *mut libc::ifaddrs = std::ptr::null_mut();
        if unsafe { libc::getifaddrs(&mut ifap) } != 0 || ifap.is_null() {
            return (None, None);
        }
        let mut cur = ifap;
        while !cur.is_null() {
            let ifa = unsafe { &*cur };
            cur = ifa.ifa_next;
            if ifa.ifa_name.is_null() || ifa.ifa_addr.is_null() {
                continue;
            }
            let name = unsafe { std::ffi::CStr::from_ptr(ifa.ifa_name) }.to_string_lossy();
            if name != target_iface {
                continue;
            }
            let family = unsafe { (*ifa.ifa_addr).sa_family as i32 };
            if family == libc::AF_INET && v4.is_none() {
                let sa = unsafe { &*(ifa.ifa_addr.cast::<libc::sockaddr_in>()) };
                let ip = Ipv4Addr::from(u32::from_be(sa.sin_addr.s_addr));
                let mask = if !ifa.ifa_netmask.is_null() {
                    let nm = unsafe { &*(ifa.ifa_netmask.cast::<libc::sockaddr_in>()) };
                    Ipv4Addr::from(u32::from_be(nm.sin_addr.s_addr))
                } else {
                    Ipv4Addr::new(255, 255, 255, 255)
                };
                if !ip.is_loopback() && !ip.is_link_local() {
                    v4 = Some((ip, mask));
                }
            } else if family == libc::AF_INET6 {
                let sa = unsafe { &*(ifa.ifa_addr.cast::<libc::sockaddr_in6>()) };
                let ip = Ipv6Addr::from(sa.sin6_addr.s6_addr);
                let mask = if !ifa.ifa_netmask.is_null() {
                    let nm = unsafe { &*(ifa.ifa_netmask.cast::<libc::sockaddr_in6>()) };
                    Ipv6Addr::from(nm.sin6_addr.s6_addr)
                } else {
                    Ipv6Addr::from([0xff; 16])
                };
                let s0 = ip.segments()[0];
                if ip.is_loopback() || (s0 & 0xffc0) == 0xfe80 {
                    continue;
                }
                if (s0 & 0xfe00) == 0xfc00 {
                    if allow_ula_v6 && v6_ula.is_none() {
                        v6_ula = Some((ip, mask));
                    }
                } else if v6_gua.is_none() {
                    v6_gua = Some((ip, mask));
                }
            }
        }
        unsafe { libc::freeifaddrs(ifap) };
        (v4, v6_gua.or(v6_ula))
    }

    fn discover_tc_nat_config(
        global_ctx: &ArcGlobalCtx,
        tun_name: &str,
        mode: TcNatMode,
    ) -> Result<(String, TcNatCfg)> {
        let tun_ifindex = ifname_to_index(tun_name)
            .with_context(|| format!("TUN interface '{tun_name}' has no ifindex"))?;

        let route_v4 = std::fs::read_to_string("/proc/net/route").unwrap_or_default();
        let route_v6 = std::fs::read_to_string("/proc/net/ipv6_route").unwrap_or_default();

        let def_v4 = parse_default_route_v4(&route_v4, tun_name);
        let pref_wan = def_v4.as_ref().map(|(i, _)| i.as_str());
        let def_v6 = parse_default_route_v6(&route_v6, pref_wan, tun_name);

        let wan_name = def_v4
            .as_ref()
            .map(|(i, _)| i.clone())
            .or_else(|| def_v6.as_ref().map(|(i, _)| i.clone()))
            .context("no default uplink/LAN route found for TC-BPF NAT")?;
        let wan_ifindex = ifname_to_index(&wan_name)
            .with_context(|| format!("interface '{wan_name}' has no ifindex"))?;

        let (wan_v4_addr, wan_v6_addr) =
            iface_addrs(&wan_name, mode == TcNatMode::ClientGateway);
        let tun_ipv4 = global_ctx
            .get_ipv4()
            .map(|inet| ipv4_to_be32(inet.address()))
            .unwrap_or(0);
        let tun_ipv6 = global_ctx
            .get_ipv6()
            .map(|inet| ipv6_to_words(inet.address()))
            .unwrap_or([0; 4]);
        let tun_mtu = ifname_to_mtu(tun_name)
            .unwrap_or_else(|| (global_ctx.get_flags().mtu as u16).clamp(576, 65535));

        let mut cfg = TcNatCfg {
            enabled: 1,
            tun_ifindex,
            wan_ifindex,
            tun_ipv4,
            tun_ipv6,
            port_min: NAT_PORT_MIN,
            port_range: NAT_PORT_RANGE,
            tun_mtu,
            mode: mode.as_u8(),
            ..Default::default()
        };

        let has_tun_v4 = tun_ipv4 != 0;
        let has_tun_v6 = tun_ipv6 != [0; 4];

        if let (Some((w_iface, gw4)), Some((ip4, mask4))) = (&def_v4, wan_v4_addr)
            && w_iface == &wan_name
            && (mode == TcNatMode::ExitNode || has_tun_v4)
        {
            let ip_be = ipv4_to_be32(ip4);
            let mask_be = ipv4_to_be32(mask4);
            cfg.wan_ipv4 = ip_be;
            cfg.gw_ipv4 = ipv4_to_be32(*gw4);
            // /32 cloud point-to-point WAN (e.g. GCP) has mask 255.255.255.255 -> never on-link for remotes.
            cfg.wan_mask_v4 = if mask4 == Ipv4Addr::new(255, 255, 255, 255) {
                0
            } else {
                mask_be
            };
            cfg.wan_net_v4 = ip_be & cfg.wan_mask_v4;
            cfg.has_v4 = 1;
        }

        if let (Some((w_iface, gw6)), Some((ip6, mask6))) = (&def_v6, wan_v6_addr)
            && w_iface == &wan_name
            && (mode == TcNatMode::ExitNode || has_tun_v6)
        {
            let ip_w = ipv6_to_words(ip6);
            let mask_w = ipv6_to_words(mask6);
            cfg.wan_ipv6 = ip_w;
            cfg.gw_ipv6 = ipv6_to_words(*gw6);
            let is_128 = mask6 == Ipv6Addr::from([0xff; 16]);
            cfg.wan_mask_v6 = if is_128 { [0; 4] } else { mask_w };
            cfg.wan_net_v6 = [
                ip_w[0] & cfg.wan_mask_v6[0],
                ip_w[1] & cfg.wan_mask_v6[1],
                ip_w[2] & cfg.wan_mask_v6[2],
                ip_w[3] & cfg.wan_mask_v6[3],
            ];
            cfg.has_v6 = 1;
        }

        if cfg.has_v4 == 0 && cfg.has_v6 == 0 {
            bail!(
                "interface '{wan_name}' has neither eligible IPv4 nor IPv6 for {} TC-BPF NAT",
                mode.label()
            );
        }

        Ok((wan_name, cfg))
    }

    struct Inner {
        loaded: Option<LoadedTcNat>,
        task: Option<JoinHandle<()>>,
        pending_bypass_cidrs: Vec<String>,
    }

    pub(crate) struct TcNatRuntime {
        global_ctx: ArcGlobalCtx,
        cancel: CancellationToken,
        inner: Arc<Mutex<Inner>>,
    }

    impl TcNatRuntime {
        pub(crate) fn new(global_ctx: ArcGlobalCtx, cancel: CancellationToken) -> Self {
            Self {
                global_ctx,
                cancel,
                inner: Arc::new(Mutex::new(Inner {
                    loaded: None,
                    task: None,
                    pending_bypass_cidrs: Vec::new(),
                })),
            }
        }

        pub(crate) async fn update_direct_bypass_cidrs(&self, cidrs: Vec<String>) {
            let mut guard = self.inner.lock().await;
            if let Some(loaded) = guard.loaded.as_ref() {
                loaded.upsert_bypass_cidrs(&cidrs);
            }
            guard.pending_bypass_cidrs = cidrs;
        }

        pub(crate) async fn start(&self) {
            let flags = self.global_ctx.get_flags();
            if !flags.proxy_forward_by_system
                || flags.no_tun
                || flags.bpf_relay_mode.trim().eq_ignore_ascii_case("off")
                || flags.bpf_relay_mode.trim().eq_ignore_ascii_case("userspace")
            {
                return;
            }
            let mode = if self.global_ctx.enable_exit_node() {
                TcNatMode::ExitNode
            } else if !self.global_ctx.config.get_exit_nodes().is_empty() {
                TcNatMode::ClientGateway
            } else {
                return;
            };

            let global_ctx = self.global_ctx.clone();
            let cancel = self.cancel.clone();
            let inner = self.inner.clone();
            let mut events = global_ctx.subscribe();

            let task = tokio::spawn(async move {
                // Determine active TUN name (already registered in GlobalCtx or via TunDeviceReady event).
                let configured_dev = flags.dev_name.clone();
                let tun_name = if let Some(ready_name) = global_ctx
                    .get_tun_device_name()
                    .filter(|n| !n.is_empty() && ifname_to_index(n).is_some())
                {
                    ready_name
                } else if !configured_dev.is_empty()
                    && ifname_to_index(&configured_dev).is_some()
                {
                    configured_dev
                } else {
                    let deadline = tokio::time::Instant::now() + Duration::from_secs(15);
                    let mut found = None;
                    while found.is_none() {
                        let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
                        if rem.is_zero() {
                            break;
                        }
                        tokio::select! {
                            _ = cancel.cancelled() => return,
                            _ = tokio::time::sleep(rem) => break,
                            ev = events.recv() => {
                                match ev {
                                    Ok(GlobalCtxEvent::TunDeviceReady(name)) => {
                                        found = Some(name);
                                    }
                                    Err(tokio::sync::broadcast::error::RecvError::Closed) => return,
                                    _ => {}
                                }
                            }
                        }
                    }
                    let Some(name) = found else {
                        tracing::debug!("Exit-Node TC-BPF NAT skipped: no TUN device became ready");
                        return;
                    };
                    name
                };

                // Brief settle wait so IPv4/IPv6 routes on TUN & WAN are finalized.
                tokio::select! {
                    _ = cancel.cancelled() => return,
                    _ = tokio::time::sleep(Duration::from_millis(200)) => {}
                }

                let (wan_name, cfg) = match discover_tc_nat_config(&global_ctx, &tun_name, mode) {
                    Ok(v) => v,
                    Err(err) => {
                        tracing::warn!(%err, mode = mode.label(), tun = %tun_name, "TC-BPF NAT discovery skipped; using kernel forwarding/NAT");
                        return;
                    }
                };

                match LoadedTcNat::load_and_attach(mode, cfg) {
                    Ok(loaded) => {
                        let v4_str = if cfg.has_v4 != 0 {
                            Ipv4Addr::from(cfg.wan_ipv4.to_ne_bytes()).to_string()
                        } else {
                            "disabled".to_owned()
                        };
                        let v6_str = if cfg.has_v6 != 0 {
                            let b: Vec<u8> = cfg
                                .wan_ipv6
                                .iter()
                                .flat_map(|w| w.to_ne_bytes())
                                .collect();
                            let arr: [u8; 16] = b.try_into().unwrap();
                            Ipv6Addr::from(arr).to_string()
                        } else {
                            "disabled".to_owned()
                        };
                        tracing::info!(
                            mode = mode.label(),
                            tun = %tun_name,
                            nic = %wan_name,
                            nic_ipv4 = %v4_str,
                            nic_ipv6 = %v6_str,
                            tun_mtu = cfg.tun_mtu,
                            port_range = format!("{}..{}", cfg.port_min, cfg.port_min + cfg.port_range - 1),
                            "TC-BPF Full-Cone NAT attached (bypassing Netfilter/nf_conntrack)"
                        );
                        let mut guard = inner.lock().await;
                        if !guard.pending_bypass_cidrs.is_empty() {
                            loaded.upsert_bypass_cidrs(&guard.pending_bypass_cidrs);
                        }
                        guard.loaded = Some(loaded);
                    }
                    Err(err) => {
                        tracing::warn!(
                            %err,
                            mode = mode.label(),
                            tun = %tun_name,
                            nic = %wan_name,
                            "TC-BPF NAT attach failed; falling back to kernel forwarding/NAT"
                        );
                        return;
                    }
                }

                // Periodic stats reporting while active.
                let mut tick = tokio::time::interval(Duration::from_secs(30));
                tick.tick().await;
                loop {
                    tokio::select! {
                        _ = cancel.cancelled() => break,
                        _ = tick.tick() => {
                            let guard = inner.lock().await;
                            if let Some(loaded) = guard.loaded.as_ref() {
                                let st = loaded.read_stats();
                                if st.egress_v4_pkts + st.ingress_v4_pkts + st.egress_v6_pkts + st.ingress_v6_pkts > 0 {
                                    tracing::debug!(?st, "Exit-Node TC-BPF NAT counters");
                                }
                            }
                        }
                    }
                }
            });

            self.inner.lock().await.task = Some(task);
        }

        pub(crate) async fn shutdown(&self) {
            let (task, loaded) = {
                let mut guard = self.inner.lock().await;
                (guard.task.take(), guard.loaded.take())
            };
            if let Some(task) = task {
                let _ = task.await;
            }
            if let Some(loaded) = loaded {
                let st = loaded.read_stats();
                loaded.detach();
                tracing::info!(
                    mode = loaded.mode.label(),
                    egress_v4_pkts = st.egress_v4_pkts,
                    ingress_v4_pkts = st.ingress_v4_pkts,
                    egress_v6_pkts = st.egress_v6_pkts,
                    ingress_v6_pkts = st.ingress_v6_pkts,
                    icmp_err_pkts = st.icmp_err_pkts,
                    mss_clamped_pkts = st.mss_clamped_pkts,
                    direct_bypass_pkts = st.direct_bypass_pkts,
                    alloc_fail_pkts = st.alloc_fail_pkts,
                    "TC-BPF NAT detached cleanly"
                );
            }
        }
    }
}

#[cfg(not(all(target_os = "linux", not(mobile), target_endian = "little", feature = "tun")))]
mod stub_impl {
    use tokio_util::sync::CancellationToken;
    use crate::common::global_ctx::ArcGlobalCtx;

    pub(crate) struct TcNatRuntime;

    impl TcNatRuntime {
        pub(crate) fn new(_global_ctx: ArcGlobalCtx, _cancel: CancellationToken) -> Self {
            Self
        }
        pub(crate) async fn start(&self) {}
        pub(crate) async fn update_direct_bypass_cidrs(&self, _cidrs: Vec<String>) {}
        pub(crate) async fn shutdown(&self) {}
    }
}

#[cfg(all(target_os = "linux", not(mobile), target_endian = "little", feature = "tun"))]
pub(crate) use linux_impl::TcNatRuntime;
#[cfg(not(all(target_os = "linux", not(mobile), target_endian = "little", feature = "tun")))]
pub(crate) use stub_impl::TcNatRuntime;

#[cfg(all(test, target_os = "linux", not(mobile), target_endian = "little", feature = "tun"))]
mod tests {
    use std::net::{Ipv4Addr, Ipv6Addr};
    use super::linux_impl::{parse_default_route_v4, parse_default_route_v6};

    #[test]
    fn parses_gcp_proc_net_routes_v4_and_v6() {
        let v4 = "\
Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT
ens4\t00000000\t01008C0A\t0003\t0\t0\t100\t00000000\t0\t0\t0
ens4\t01008C0A\t00000000\t0005\t0\t0\t100\tFFFFFFFF\t0\t0\t0
vela0\t00005964\t00000000\t0001\t0\t0\t0\t00FFFFFF\t0\t0\t0
";
        let (if4, gw4) = parse_default_route_v4(v4, "vela0").unwrap();
        assert_eq!(if4, "ens4");
        assert_eq!(gw4, Ipv4Addr::new(10, 140, 0, 1));

        let v6 = "\
260019004030a14f0000000000000000 41 00000000000000000000000000000000 00 fe8000000000000040010afffe8c0001 00000064 00000001 00000000 00400003 ens4
00000000000000000000000000000000 00 00000000000000000000000000000000 00 fe8000000000000040010afffe8c0001 00000064 00000003 00000000 00400003 ens4
00000000000000000000000000000000 00 00000000000000000000000000000000 00 00000000000000000000000000000000 ffffffff 00000001 00000000 00200200 lo
";
        let (if6, gw6) = parse_default_route_v6(v6, Some("ens4"), "vela0").unwrap();
        assert_eq!(if6, "ens4");
        assert_eq!(gw6, "fe80::4001:aff:fe8c:1".parse::<Ipv6Addr>().unwrap());
    }
}
