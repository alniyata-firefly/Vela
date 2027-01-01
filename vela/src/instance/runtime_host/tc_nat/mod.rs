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

#[cfg(all(
    target_os = "linux",
    not(mobile),
    target_endian = "little",
    feature = "tun"
))]
pub(crate) mod dataplane;

#[cfg(all(
    target_os = "linux",
    not(mobile),
    target_endian = "little",
    feature = "tun"
))]
pub(crate) mod tproxy;

pub(crate) const VELA_LINUX_BYPASS_FWMARK: u32 = 0x5645_4c41;
pub(crate) const VELA_PROXY_ROUTE_TABLE: u32 = 20260;

static ACTIVE_LINUX_PROXY_BYPASS_FWMARK: std::sync::atomic::AtomicU32 =
    std::sync::atomic::AtomicU32::new(0);

#[allow(dead_code)]
pub(crate) fn set_active_linux_proxy_bypass_mark(mark: Option<u32>) {
    ACTIVE_LINUX_PROXY_BYPASS_FWMARK.store(mark.unwrap_or(0), std::sync::atomic::Ordering::Release);
    #[cfg(feature = "proxy-compat")]
    vela_proxy_compat::transport::set_linux_bypass_fwmark(mark);
}

#[allow(dead_code)]
pub(crate) fn active_linux_proxy_bypass_mark() -> Option<u32> {
    let raw = ACTIVE_LINUX_PROXY_BYPASS_FWMARK.load(std::sync::atomic::Ordering::Acquire);
    (raw != 0).then_some(raw)
}

#[cfg(target_os = "linux")]
#[allow(dead_code)]
pub(crate) fn apply_linux_proxy_bypass_mark_fd(
    fd: std::os::fd::RawFd,
    remote_ip: Option<std::net::IpAddr>,
) {
    if remote_ip.is_some_and(|ip| ip.is_loopback()) {
        return;
    }
    if let Some(mark) = active_linux_proxy_bypass_mark() {
        let mark_val: nix::libc::c_int = mark as nix::libc::c_int;
        let rc = unsafe {
            nix::libc::setsockopt(
                fd,
                nix::libc::SOL_SOCKET,
                nix::libc::SO_MARK,
                (&mark_val as *const nix::libc::c_int).cast(),
                std::mem::size_of::<nix::libc::c_int>() as nix::libc::socklen_t,
            )
        };
        if rc != 0 {
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() != Some(nix::libc::EPERM) {
                tracing::debug!(
                    fwmark = format_args!("{mark:#x}"),
                    ?err,
                    "best-effort SO_MARK failed on proxy runtime socket"
                );
            }
        }
    }
}

#[cfg(not(target_os = "linux"))]
#[allow(dead_code)]
pub(crate) fn apply_linux_proxy_bypass_mark_fd(_fd: i32, _remote_ip: Option<std::net::IpAddr>) {}

#[allow(dead_code)]
pub(crate) async fn connect_tcp_with_linux_bypass(
    addr: std::net::SocketAddr,
) -> std::io::Result<tokio::net::TcpStream> {
    #[cfg(target_os = "linux")]
    {
        use std::os::fd::{AsRawFd, FromRawFd, IntoRawFd};
        let domain = if addr.is_ipv6() {
            socket2::Domain::IPV6
        } else {
            socket2::Domain::IPV4
        };
        let sock =
            socket2::Socket::new(domain, socket2::Type::STREAM, Some(socket2::Protocol::TCP))?;
        sock.set_nonblocking(true)?;
        let _ = sock.set_tcp_nodelay(true);
        apply_linux_proxy_bypass_mark_fd(sock.as_raw_fd(), Some(addr.ip()));
        let tokio_sock = unsafe { tokio::net::TcpSocket::from_raw_fd(sock.into_raw_fd()) };
        let stream = tokio_sock.connect(addr).await?;
        let _ = stream.set_nodelay(true);
        Ok(stream)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let stream = tokio::net::TcpStream::connect(addr).await?;
        let _ = stream.set_nodelay(true);
        Ok(stream)
    }
}

#[allow(dead_code)]
pub(crate) async fn bind_udp_with_linux_bypass(
    bind_addr: &str,
) -> std::io::Result<tokio::net::UdpSocket> {
    let sock = tokio::net::UdpSocket::bind(bind_addr).await?;
    #[cfg(target_os = "linux")]
    {
        use std::os::fd::AsRawFd;
        apply_linux_proxy_bypass_mark_fd(sock.as_raw_fd(), None);
    }
    Ok(sock)
}

pub(crate) fn bind_icmp_dgram_with_linux_bypass(
    is_v6: bool,
) -> std::io::Result<tokio::net::UdpSocket> {
    #[cfg(unix)]
    {
        #[cfg(target_os = "linux")]
        use std::os::fd::AsRawFd;
        use std::os::fd::OwnedFd;
        let (domain, proto) = if is_v6 {
            (socket2::Domain::IPV6, socket2::Protocol::ICMPV6)
        } else {
            (socket2::Domain::IPV4, socket2::Protocol::ICMPV4)
        };
        let raw = socket2::Socket::new(domain, socket2::Type::DGRAM, Some(proto))?;
        raw.set_nonblocking(true)?;
        let bind_addr: std::net::SocketAddr = if is_v6 {
            std::net::SocketAddr::V6(std::net::SocketAddrV6::new(
                std::net::Ipv6Addr::UNSPECIFIED,
                0,
                0,
                0,
            ))
        } else {
            std::net::SocketAddr::V4(std::net::SocketAddrV4::new(
                std::net::Ipv4Addr::UNSPECIFIED,
                0,
            ))
        };
        raw.bind(&bind_addr.into())?;
        #[cfg(target_os = "linux")]
        apply_linux_proxy_bypass_mark_fd(raw.as_raw_fd(), None);
        let std_sock: std::net::UdpSocket = OwnedFd::from(raw).into();
        tokio::net::UdpSocket::from_std(std_sock)
    }
    #[cfg(not(unix))]
    {
        let _ = is_v6;
        Err(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            "direct DGRAM ICMP sockets are unsupported on this platform",
        ))
    }
}

#[cfg_attr(
    not(all(
        target_os = "linux",
        not(mobile),
        target_endian = "little",
        feature = "tun"
    )),
    allow(dead_code)
)]
pub(crate) struct UnifiedDataplaneSyncInput {
    pub mesh_cidrs: Vec<cidr::IpCidr>,
    pub direct_cidrs: Vec<String>,
    pub local_host_ips: Vec<std::net::IpAddr>,
    pub fakeip_v4: Option<cidr::Ipv4Cidr>,
    pub fakeip_v6: Option<cidr::Ipv6Cidr>,
    pub dns_mode: vela_routing::DnsMode,
    pub default_group: String,
    pub bpf_ip_plan: vela_routing::BpfIpPolicyPlan,
    pub snapshot: vela_routing::ProxyRuntimeSnapshot,
}

#[cfg(all(
    target_os = "linux",
    not(mobile),
    target_endian = "little",
    feature = "tun"
))]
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
                BPF_MAP_TYPE_PERCPU_ARRAY, BPF_PROG_TYPE_SCHED_CLS, BPF_PSEUDO_MAP_FD,
                bpf_map_create, bpf_map_create_lru_no_common, bpf_map_create_with_flags,
                bpf_map_delete_elem, bpf_map_lookup_percpu_elem, bpf_map_update_elem,
                bpf_prog_load_with_license, num_possible_cpus, parse_bpf_elf,
            },
            netlink::{tc_attach_ingress_bpf, tc_detach_ingress_bpf, tc_ensure_clsact},
        },
    };

    const TC_NAT_BPF_ELF: &[u8] = include_bytes!("../../../../bpf/vela_tc_nat.bpfel.o");
    /// Attach before `vela_tc_relay` (`0x4550` = 17744) so WAN ingress DNAT runs first;
    /// unmatched packets return `TC_ACT_UNSPEC` and fall through to `vela_tc_relay` / host stack.
    const TC_NAT_PRIO: u16 = 16384;
    const LEGACY_TC_NAT_PRIO: u16 = 49140;
    const TC_NAT_HANDLE: u32 = 1;
    const NAT_MAX_ENTRIES: u32 = 65536;
    const BYPASS_MAX_ENTRIES: u32 = 16384;
    const NAT_PORT_MIN: u16 = 16384;
    const NAT_PORT_RANGE: u16 = 16384;
    const TC_NAT_MODE_EXIT: u8 = 1;
    const TC_NAT_MODE_CLIENT_GW: u8 = 2;
    /// Dedicated group slot for FakeIP -> TPROXY inspection when domain/L4 rules are active.
    const TPROXY_INSPECT_GROUP_ID: u16 = 255;
    const MAX_POLICY_GROUP_ID: u16 = 254;
    const MAX_NESTED_GROUP_DEPTH: usize = 8;

    pub(super) struct PlannedDataplaneSync {
        pub group_actives: Vec<(u16, super::dataplane::VelaGroupActive)>,
        pub max_policy_group_id: u16,
        pub tproxy_inspect_active: super::dataplane::VelaGroupActive,
        pub v4_rules: Vec<(cidr::Ipv4Cidr, u8, u16)>,
        pub v6_rules: Vec<(cidr::Ipv6Cidr, u8, u16)>,
    }

    fn resolve_target_to_group_active(
        initial_target: &str,
        enabled: bool,
        group_map: &HashMap<&str, &vela_routing::GroupRuntimeSnapshot>,
        ep_kinds: &HashMap<String, (u16, vela_routing::OutboundKind, bool, u32)>,
        dp_cfg: &super::dataplane::VelaDpCfg,
    ) -> super::dataplane::VelaGroupActive {
        if !enabled {
            return super::dataplane::VelaGroupActive {
                action: super::dataplane::VELA_ACT_DIRECT,
                ..Default::default()
            };
        }
        let tproxy_available = dp_cfg.tproxy_port_v4 != 0 || dp_cfg.tproxy_port_v6 != 0;
        let mut current = initial_target.trim();
        for _ in 0..MAX_NESTED_GROUP_DEPTH {
            match current {
                "" | "DIRECT" | "direct" => {
                    return super::dataplane::VelaGroupActive {
                        action: super::dataplane::VELA_ACT_DIRECT,
                        ..Default::default()
                    };
                }
                "REJECT" | "reject" | "REJECT-DROP" | "reject-drop" | "reject_drop" => {
                    return super::dataplane::VelaGroupActive {
                        action: super::dataplane::VELA_ACT_REJECT,
                        ..Default::default()
                    };
                }
                "MESH" | "mesh" | "vela-mesh" => {
                    return super::dataplane::VelaGroupActive {
                        target_ifindex: dp_cfg.mesh_tun_ifindex,
                        action: super::dataplane::VELA_ACT_MESH,
                        allow_udp: 1,
                        ..Default::default()
                    };
                }
                _ => {}
            }
            if let Some(&(ep_id, kind, _alive, ep_gen)) = ep_kinds.get(current) {
                let action = match kind {
                    vela_routing::OutboundKind::VelaNative => super::dataplane::VELA_ACT_NATIVE_L3,
                    vela_routing::OutboundKind::External => {
                        if tproxy_available {
                            super::dataplane::VELA_ACT_PROXY_L4
                        } else {
                            super::dataplane::VELA_ACT_DIRECT
                        }
                    }
                    vela_routing::OutboundKind::Mesh => super::dataplane::VELA_ACT_MESH,
                    vela_routing::OutboundKind::Reject => super::dataplane::VELA_ACT_REJECT,
                    vela_routing::OutboundKind::Direct => super::dataplane::VELA_ACT_DIRECT,
                };
                return super::dataplane::VelaGroupActive {
                    target_ifindex: if action == super::dataplane::VELA_ACT_MESH {
                        dp_cfg.mesh_tun_ifindex
                    } else {
                        dp_cfg.l3_tun_ifindex
                    },
                    endpoint_id: ep_id,
                    endpoint_gen: ep_gen as u16,
                    // Leave `tproxy_port = 0` so BPF selects per-family `cfg->tproxy_port_v4/v6`.
                    tproxy_port: 0,
                    action,
                    allow_udp: u8::from(
                        action == super::dataplane::VELA_ACT_NATIVE_L3
                            || action == super::dataplane::VELA_ACT_MESH,
                    ),
                    _pad: [0; 4],
                };
            }
            if let Some(grp) = group_map.get(current) {
                if grp.active_target == current {
                    break;
                }
                current = grp.active_target.as_str();
                continue;
            }
            break;
        }
        super::dataplane::VelaGroupActive {
            action: super::dataplane::VELA_ACT_DIRECT,
            ..Default::default()
        }
    }

    pub(super) fn plan_unified_dataplane_sync(
        input: &super::UnifiedDataplaneSyncInput,
        ep_kinds: &HashMap<String, (u16, vela_routing::OutboundKind, bool, u32)>,
        dp_cfg: &super::dataplane::VelaDpCfg,
    ) -> PlannedDataplaneSync {
        let tproxy_available = dp_cfg.tproxy_port_v4 != 0 || dp_cfg.tproxy_port_v6 != 0;
        let group_map: HashMap<&str, &vela_routing::GroupRuntimeSnapshot> = input
            .snapshot
            .groups
            .iter()
            .map(|g| (g.name.as_str(), g))
            .collect();

        // Assign deterministic group IDs 1..=254: primary group -> 1, remaining groups -> 2..=254.
        let primary_name: Option<&str> = if !input.default_group.trim().is_empty()
            && group_map.contains_key(input.default_group.trim())
        {
            Some(input.default_group.trim())
        } else {
            input
                .snapshot
                .groups
                .iter()
                .find(|g| g.name.eq_ignore_ascii_case("PROXY"))
                .or_else(|| input.snapshot.groups.first())
                .map(|g| g.name.as_str())
        };

        let mut group_ids: HashMap<String, u16> = HashMap::new();
        let mut group_actives: Vec<(u16, super::dataplane::VelaGroupActive)> = Vec::new();
        let mut group_actions_by_id: HashMap<u16, super::dataplane::VelaGroupActive> =
            HashMap::new();

        let mut next_gid: u16 = 1;
        if let Some(p_name) = primary_name {
            if let Some(p_grp) = group_map.get(p_name) {
                let active = resolve_target_to_group_active(
                    &p_grp.active_target,
                    input.snapshot.enabled,
                    &group_map,
                    ep_kinds,
                    dp_cfg,
                );
                group_ids.insert(p_grp.name.clone(), 1);
                group_actives.push((1, active));
                group_actions_by_id.insert(1, active);
                next_gid = 2;
            }
        }
        for grp in &input.snapshot.groups {
            if group_ids.contains_key(&grp.name) {
                continue;
            }
            if next_gid > MAX_POLICY_GROUP_ID {
                break;
            }
            let gid = next_gid;
            next_gid = next_gid.saturating_add(1);
            let active = resolve_target_to_group_active(
                &grp.active_target,
                input.snapshot.enabled,
                &group_map,
                ep_kinds,
                dp_cfg,
            );
            group_ids.insert(grp.name.clone(), gid);
            group_actives.push((gid, active));
            group_actions_by_id.insert(gid, active);
        }

        // Also allocate slots for direct endpoint targets referenced by IP offload rules.
        for rule in &input.bpf_ip_plan.ip_rules {
            let tgt = rule.target.trim();
            if tgt.is_empty()
                || group_ids.contains_key(tgt)
                || matches!(
                    tgt,
                    "DIRECT"
                        | "direct"
                        | "REJECT"
                        | "reject"
                        | "REJECT-DROP"
                        | "reject-drop"
                        | "reject_drop"
                        | "MESH"
                        | "mesh"
                        | "vela-mesh"
                )
            {
                continue;
            }
            if ep_kinds.contains_key(tgt) && next_gid <= MAX_POLICY_GROUP_ID {
                let gid = next_gid;
                next_gid = next_gid.saturating_add(1);
                let active = resolve_target_to_group_active(
                    tgt,
                    input.snapshot.enabled,
                    &group_map,
                    ep_kinds,
                    dp_cfg,
                );
                group_ids.insert(tgt.to_owned(), gid);
                group_actives.push((gid, active));
                group_actions_by_id.insert(gid, active);
            }
        }

        let max_policy_group_id = next_gid.saturating_sub(1);
        let tproxy_inspect_active = if input.snapshot.enabled && tproxy_available {
            super::dataplane::VelaGroupActive {
                target_ifindex: 0,
                endpoint_id: 0,
                endpoint_gen: 0,
                tproxy_port: 0,
                action: super::dataplane::VELA_ACT_PROXY_L4,
                allow_udp: 0,
                _pad: [0; 4],
            }
        } else {
            super::dataplane::VelaGroupActive {
                action: super::dataplane::VELA_ACT_DIRECT,
                ..Default::default()
            }
        };

        let mut v4_rules: Vec<(cidr::Ipv4Cidr, u8, u16)> = Vec::new();
        let mut v6_rules: Vec<(cidr::Ipv6Cidr, u8, u16)> = Vec::new();

        // 0. GlobalProxy mode catch-all (0.0.0.0/0 & ::/0) before specific bypass/mesh/local rules.
        if input.snapshot.enabled && input.snapshot.mode == vela_routing::RoutingMode::GlobalProxy {
            let final_tgt = input.bpf_ip_plan.final_target.trim();
            let mapped = if final_tgt.eq_ignore_ascii_case("DIRECT") {
                None
            } else if final_tgt.eq_ignore_ascii_case("REJECT") {
                Some((super::dataplane::VELA_ACT_REJECT, 0))
            } else if final_tgt.eq_ignore_ascii_case("MESH")
                || final_tgt.eq_ignore_ascii_case("vela-mesh")
            {
                Some((super::dataplane::VELA_ACT_MESH, 0))
            } else {
                group_ids
                    .get(final_tgt)
                    .copied()
                    .or_else(|| group_actions_by_id.contains_key(&1).then_some(1))
                    .and_then(|gid| {
                        let act = group_actions_by_id.get(&gid)?.action;
                        if act == super::dataplane::VELA_ACT_DIRECT {
                            None
                        } else {
                            let eff_gid = if matches!(
                                act,
                                super::dataplane::VELA_ACT_NATIVE_L3
                                    | super::dataplane::VELA_ACT_PROXY_L4
                            ) {
                                gid
                            } else {
                                0
                            };
                            Some((act, eff_gid))
                        }
                    })
            };
            if let Some((action, gid)) = mapped {
                if let Ok(all4) = "0.0.0.0/0".parse::<cidr::Ipv4Cidr>() {
                    v4_rules.push((all4, action, gid));
                }
                if let Ok(all6) = "::/0".parse::<cidr::Ipv6Cidr>() {
                    v6_rules.push((all6, action, gid));
                }
            }
        }

        // 1. Offload IP policy rules (reverse order so higher-priority rules win on equal prefixlen).
        if input.snapshot.enabled {
            let offload_all_ip_rules = !input.bpf_ip_plan.has_domain_or_l4_rules
                || input.dns_mode == vela_routing::DnsMode::FakeIp
                || !tproxy_available;

            for rule in input.bpf_ip_plan.ip_rules.iter().rev() {
                let tgt = rule.target.trim();
                let is_reject = tgt.eq_ignore_ascii_case("REJECT")
                    || tgt.eq_ignore_ascii_case("REJECT-DROP")
                    || tgt.eq_ignore_ascii_case("reject_drop");
                if !offload_all_ip_rules && !is_reject && !rule.is_override {
                    continue;
                }
                let mapped: Option<(u8, u16)> = if tgt.eq_ignore_ascii_case("DIRECT") {
                    Some((super::dataplane::VELA_ACT_DIRECT, 0))
                } else if is_reject {
                    Some((super::dataplane::VELA_ACT_REJECT, 0))
                } else if tgt.eq_ignore_ascii_case("MESH") || tgt.eq_ignore_ascii_case("vela-mesh")
                {
                    Some((super::dataplane::VELA_ACT_MESH, 0))
                } else if let Some(&gid) = group_ids.get(tgt) {
                    let act = group_actions_by_id
                        .get(&gid)
                        .map(|g| g.action)
                        .unwrap_or(super::dataplane::VELA_ACT_DIRECT);
                    let eff_gid = if matches!(
                        act,
                        super::dataplane::VELA_ACT_NATIVE_L3 | super::dataplane::VELA_ACT_PROXY_L4
                    ) {
                        gid
                    } else {
                        0
                    };
                    Some((act, eff_gid))
                } else {
                    None
                };

                if let Some((action, gid)) = mapped {
                    match rule.cidr {
                        cidr::IpCidr::V4(c) => v4_rules.push((c, action, gid)),
                        cidr::IpCidr::V6(c) => v6_rules.push((c, action, gid)),
                    }
                }
            }

            // 2. Dynamic FakeIP ranges (never hardcoded): route to TPROXY when domain/L4 rules
            //    require inspection, otherwise route directly via primary group (gid 1).
            let primary_action = group_actions_by_id
                .get(&1)
                .map(|g| g.action)
                .unwrap_or(super::dataplane::VELA_ACT_DIRECT);
            let fakeip_target: Option<(u8, u16)> =
                if input.bpf_ip_plan.has_domain_or_l4_rules && tproxy_available {
                    Some((super::dataplane::VELA_ACT_PROXY_L4, TPROXY_INSPECT_GROUP_ID))
                } else if primary_action != super::dataplane::VELA_ACT_DIRECT {
                    let gid = if matches!(
                        primary_action,
                        super::dataplane::VELA_ACT_NATIVE_L3 | super::dataplane::VELA_ACT_PROXY_L4
                    ) {
                        1
                    } else {
                        0
                    };
                    Some((primary_action, gid))
                } else {
                    None
                };

            if let Some((fake_action, fake_gid)) = fakeip_target {
                let fakeip_v4 = input.fakeip_v4.or_else(|| {
                    vela_routing::default_fakeip_v4()
                        .parse::<cidr::Ipv4Cidr>()
                        .ok()
                });
                let fakeip_v6 = input.fakeip_v6.or_else(|| {
                    vela_routing::default_fakeip_v6()
                        .parse::<cidr::Ipv6Cidr>()
                        .ok()
                });
                if let Some(fake4) = fakeip_v4 {
                    v4_rules.push((fake4, fake_action, fake_gid));
                }
                if let Some(fake6) = fakeip_v6 {
                    v6_rules.push((fake6, fake_action, fake_gid));
                }
            }
        }

        // 3. Explicit direct bypass CIDRs always take precedence over offloaded IP rules.
        for raw in &input.direct_cidrs {
            match raw.trim().parse::<cidr::IpCidr>() {
                Ok(cidr::IpCidr::V4(c)) => {
                    v4_rules.push((c, super::dataplane::VELA_ACT_DIRECT, 0));
                }
                Ok(cidr::IpCidr::V6(c)) => {
                    v6_rules.push((c, super::dataplane::VELA_ACT_DIRECT, 0));
                }
                Err(_) => {}
            }
        }

        // 4. Mesh CIDRs take precedence over general rules.
        for c in &input.mesh_cidrs {
            match *c {
                cidr::IpCidr::V4(v4) => {
                    v4_rules.push((v4, super::dataplane::VELA_ACT_MESH, 0));
                }
                cidr::IpCidr::V6(v6) => {
                    v6_rules.push((v6, super::dataplane::VELA_ACT_MESH, 0));
                }
            }
        }

        // 5. Local host dual-stack IPs (/32 & /128) ALWAYS take highest precedence as DIRECT so
        //    inbound SSH, Web UI (:9090), HTTP/SOCKS5 (:7890), and control-plane connections
        //    addressed to this host are never hijacked on TC ingress — even in GlobalProxy mode.
        let tun_v4 =
            (dp_cfg.l3_tun_ipv4 != 0).then(|| Ipv4Addr::from(dp_cfg.l3_tun_ipv4.to_ne_bytes()));
        let tun_v6 = (dp_cfg.l3_tun_ipv6 != [0; 4]).then(|| {
            let mut arr = [0u8; 16];
            for (idx, word) in dp_cfg.l3_tun_ipv6.iter().enumerate() {
                arr[idx * 4..(idx + 1) * 4].copy_from_slice(&word.to_ne_bytes());
            }
            Ipv6Addr::from(arr)
        });
        let mut host_ips: Vec<std::net::IpAddr> = input.local_host_ips.clone();
        if dp_cfg.has_v4 != 0 && dp_cfg.wan_ipv4 != 0 {
            host_ips.push(std::net::IpAddr::V4(Ipv4Addr::from(
                dp_cfg.wan_ipv4.to_ne_bytes(),
            )));
        }
        if dp_cfg.has_v6 != 0 && dp_cfg.wan_ipv6 != [0; 4] {
            let mut arr = [0u8; 16];
            for (idx, word) in dp_cfg.wan_ipv6.iter().enumerate() {
                arr[idx * 4..(idx + 1) * 4].copy_from_slice(&word.to_ne_bytes());
            }
            host_ips.push(std::net::IpAddr::V6(Ipv6Addr::from(arr)));
        }
        let mut seen_host_ips = std::collections::HashSet::with_capacity(host_ips.len());
        for ip in host_ips {
            if ip.is_loopback() || ip.is_unspecified() || ip.is_multicast() {
                continue;
            }
            if !seen_host_ips.insert(ip) {
                continue;
            }
            match ip {
                std::net::IpAddr::V4(v4) => {
                    if tun_v4 == Some(v4) {
                        continue;
                    }
                    if let Ok(c) = cidr::Ipv4Cidr::new(v4, 32) {
                        v4_rules.push((c, super::dataplane::VELA_ACT_DIRECT, 0));
                    }
                }
                std::net::IpAddr::V6(v6) => {
                    if tun_v6 == Some(v6) {
                        continue;
                    }
                    if let Ok(c) = cidr::Ipv6Cidr::new(v6, 128) {
                        v6_rules.push((c, super::dataplane::VELA_ACT_DIRECT, 0));
                    }
                }
            }
        }

        PlannedDataplaneSync {
            group_actives,
            max_policy_group_id,
            tproxy_inspect_active,
            v4_rules,
            v6_rules,
        }
    }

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
    #[derive(Clone, Copy, Default, PartialEq, Eq, Hash)]
    struct LpmKeyV4 {
        prefixlen: u32,
        addr: u32,
    }

    #[repr(C)]
    #[derive(Clone, Copy, Default, PartialEq, Eq, Hash)]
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
        prev_bypass_v4: parking_lot::Mutex<std::collections::HashSet<LpmKeyV4>>,
        prev_bypass_v6: parking_lot::Mutex<std::collections::HashSet<LpmKeyV6>>,
        stats_map_fd: OwnedFd,
        possible_cpus: usize,
        tun_ifindex: i32,
        wan_ifindex: i32,
    }

    impl LoadedTcNat {
        fn upsert_bypass_cidrs(&self, cidrs: &[String]) {
            let one: u8 = 1;
            let mut next_v4 = std::collections::HashSet::new();
            let mut next_v6 = std::collections::HashSet::new();
            for raw in cidrs {
                match raw.trim().parse::<cidr::IpCidr>() {
                    Ok(cidr::IpCidr::V4(c)) => {
                        let key = LpmKeyV4 {
                            prefixlen: u32::from(c.network_length()),
                            addr: u32::from_ne_bytes(c.first_address().octets()),
                        };
                        if next_v4.insert(key) {
                            let _ = bpf_map_update_elem(&self.direct_bypass_v4_fd, &key, &one);
                        }
                    }
                    Ok(cidr::IpCidr::V6(c)) => {
                        let key = LpmKeyV6 {
                            prefixlen: u32::from(c.network_length()),
                            addr: ipv6_to_words(c.first_address()),
                        };
                        if next_v6.insert(key) {
                            let _ = bpf_map_update_elem(&self.direct_bypass_v6_fd, &key, &one);
                        }
                    }
                    Err(_) => {}
                }
            }
            {
                let mut prev = self.prev_bypass_v4.lock();
                for stale in prev.difference(&next_v4) {
                    let _ = bpf_map_delete_elem(&self.direct_bypass_v4_fd, stale);
                }
                *prev = next_v4;
            }
            {
                let mut prev = self.prev_bypass_v6.lock();
                for stale in prev.difference(&next_v6) {
                    let _ = bpf_map_delete_elem(&self.direct_bypass_v6_fd, stale);
                }
                *prev = next_v6;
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

            let (nat4_egress_fd, _) = bpf_map_create_lru_no_common(
                size_of::<Nat4EgressKey>() as u32,
                size_of::<Nat4EgressVal>() as u32,
                NAT_MAX_ENTRIES,
                "vela_nat4_eg",
            )
            .context("create nat4_egress_map")?;

            let (nat4_ingress_fd, _) = bpf_map_create_lru_no_common(
                size_of::<NatIngressKey>() as u32,
                size_of::<Nat4IngressVal>() as u32,
                NAT_MAX_ENTRIES,
                "vela_nat4_in",
            )
            .context("create nat4_ingress_map")?;

            let (nat6_egress_fd, _) = bpf_map_create_lru_no_common(
                size_of::<Nat6EgressKey>() as u32,
                size_of::<Nat6EgressVal>() as u32,
                NAT_MAX_ENTRIES,
                "vela_nat6_eg",
            )
            .context("create nat6_egress_map")?;

            let (nat6_ingress_fd, _) = bpf_map_create_lru_no_common(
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
                bpf_prog_load_with_license(BPF_PROG_TYPE_SCHED_CLS, &parsed.insns, func, b"GPL\0")
            };

            let tun_prog_fd = load_prog("classifier/tun", "vela_tc_nat_tun")?;
            let wan_prog_fd = load_prog("classifier/wan", "vela_tc_nat_wan")?;

            let key0: u32 = 0;
            bpf_map_update_elem(&cfg_map_fd, &key0, &cfg).context("populate nat_cfg_map")?;

            let tun_ifindex = cfg.tun_ifindex as i32;
            let wan_ifindex = cfg.wan_ifindex as i32;

            tc_ensure_clsact(tun_ifindex).context("clsact on tun")?;
            tc_ensure_clsact(wan_ifindex).context("clsact on wan")?;
            let _ = tc_detach_ingress_bpf(tun_ifindex, LEGACY_TC_NAT_PRIO, TC_NAT_HANDLE);
            let _ = tc_detach_ingress_bpf(wan_ifindex, LEGACY_TC_NAT_PRIO, TC_NAT_HANDLE);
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
                prev_bypass_v4: parking_lot::Mutex::new(std::collections::HashSet::new()),
                prev_bypass_v6: parking_lot::Mutex::new(std::collections::HashSet::new()),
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

    pub(super) fn parse_default_route_v4(
        content: &str,
        exclude_iface: &str,
    ) -> Option<(String, Ipv4Addr)> {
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

        let (wan_v4_addr, wan_v6_addr) = iface_addrs(&wan_name, mode == TcNatMode::ClientGateway);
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

    fn collect_local_host_ips(exclude_tun_name: Option<&str>) -> Vec<std::net::IpAddr> {
        let Ok(addrs) = nix::ifaddrs::getifaddrs() else {
            return Vec::new();
        };
        let mut out = Vec::new();
        let mut seen = std::collections::HashSet::new();
        for ifa in addrs {
            if ifa
                .flags
                .contains(nix::net::if_::InterfaceFlags::IFF_LOOPBACK)
                || !ifa.flags.contains(nix::net::if_::InterfaceFlags::IFF_UP)
            {
                continue;
            }
            if exclude_tun_name.is_some_and(|tun| ifa.interface_name == tun) {
                continue;
            }
            let Some(sa) = ifa.address else {
                continue;
            };
            if let Some(v4) = sa.as_sockaddr_in() {
                let ip = std::net::IpAddr::V4(v4.ip());
                if !ip.is_loopback()
                    && !ip.is_unspecified()
                    && !ip.is_multicast()
                    && seen.insert(ip)
                {
                    out.push(ip);
                }
            } else if let Some(v6) = sa.as_sockaddr_in6() {
                let ip = std::net::IpAddr::V6(v6.ip());
                if !ip.is_loopback()
                    && !ip.is_unspecified()
                    && !ip.is_multicast()
                    && seen.insert(ip)
                {
                    out.push(ip);
                }
            }
        }
        out
    }

    struct Inner {
        loaded: Option<LoadedTcNat>,
        task: Option<JoinHandle<()>>,
        pending_bypass_cidrs: Vec<String>,
        unified: Option<Arc<super::dataplane::LinuxBpfDataplane>>,
        tproxy: Option<super::tproxy::LinuxTransparentL4Server>,
        unified_cfg: Option<super::dataplane::VelaDpCfg>,
        unified_ep_ids: HashMap<String, u16>,
        unified_ep_alive: HashMap<u16, (bool, u32)>,
        unified_next_ep_id: u16,
        policy_routing_active: bool,
    }

    impl Drop for Inner {
        fn drop(&mut self) {
            if self.policy_routing_active {
                self.policy_routing_active = false;
                #[cfg(feature = "linux-netlink")]
                crate::common::ifcfg::remove_transparent_proxy_policy_routing(
                    super::VELA_PROXY_ROUTE_TABLE,
                    super::VELA_LINUX_BYPASS_FWMARK,
                );
                super::set_active_linux_proxy_bypass_mark(None);
            }
        }
    }

    pub(crate) struct TcNatRuntime {
        global_ctx: ArcGlobalCtx,
        cancel: CancellationToken,
        inner: Arc<Mutex<Inner>>,
        unified_l4_active: Arc<std::sync::atomic::AtomicBool>,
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
                    unified: None,
                    tproxy: None,
                    unified_cfg: None,
                    unified_ep_ids: HashMap::new(),
                    unified_ep_alive: HashMap::new(),
                    unified_next_ep_id: 1,
                    policy_routing_active: false,
                })),
                unified_l4_active: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            }
        }

        #[allow(dead_code)]
        pub(crate) fn is_unified_bpf_l4_active(&self) -> bool {
            self.unified_l4_active
                .load(std::sync::atomic::Ordering::Acquire)
        }

        async fn ensure_standalone_policy_routing(&self, tun_name: &str) {
            if !super::super::mesh_topology_bridge::is_local_proxy_instance(&self.global_ctx) {
                return;
            }
            {
                let guard = self.inner.lock().await;
                if guard.policy_routing_active {
                    return;
                }
            }
            #[cfg(feature = "linux-netlink")]
            {
                let enable_v4 = self.global_ctx.get_ipv4().is_some();
                let enable_v6 = self.global_ctx.get_ipv6().is_some();
                if !enable_v4 && !enable_v6 {
                    return;
                }
                // Arm SO_MARK BEFORE installing FIB rules so no concurrent outbound socket
                // can race into the transparent proxy routing table.
                super::set_active_linux_proxy_bypass_mark(Some(super::VELA_LINUX_BYPASS_FWMARK));
                match crate::common::ifcfg::install_transparent_proxy_policy_routing(
                    tun_name,
                    enable_v4,
                    enable_v6,
                    super::VELA_PROXY_ROUTE_TABLE,
                    super::VELA_LINUX_BYPASS_FWMARK,
                ) {
                    Ok(()) => {
                        self.inner.lock().await.policy_routing_active = true;
                        tracing::info!(
                            tun = %tun_name,
                            table = super::VELA_PROXY_ROUTE_TABLE,
                            fwmark = format_args!("{:#x}", super::VELA_LINUX_BYPASS_FWMARK),
                            enable_v4,
                            enable_v6,
                            "installed dual-stack RTNETLINK policy routing for transparent proxy"
                        );
                    }
                    Err(err) => {
                        super::set_active_linux_proxy_bypass_mark(None);
                        tracing::warn!(
                            %err,
                            tun = %tun_name,
                            "failed to install RTNETLINK policy routing for transparent proxy; SO_MARK disarmed"
                        );
                    }
                }
            }
            #[cfg(not(feature = "linux-netlink"))]
            {
                let _ = tun_name;
            }
        }

        pub(crate) async fn attach_unified_dataplane(
            &self,
            router: Arc<vela_routing::PolicyRouter>,
            dns: Arc<vela_routing::DnsRouter>,
            #[cfg(feature = "reality")] native_l3: Option<Arc<vela_reality::NativeL3ClientPool>>,
            want_tproxy: bool,
        ) {
            let flags = self.global_ctx.get_flags();
            if flags.no_tun || self.global_ctx.enable_exit_node() {
                return;
            }
            let Some(tun_name) = self
                .global_ctx
                .get_tun_device_name()
                .filter(|n| !n.is_empty() && ifname_to_index(n).is_some())
            else {
                return;
            };
            if flags.proxy_forward_by_system {
                self.ensure_standalone_policy_routing(&tun_name).await;
            }
            if !flags.proxy_forward_by_system
                || flags.bpf_relay_mode.trim().eq_ignore_ascii_case("off")
                || flags
                    .bpf_relay_mode
                    .trim()
                    .eq_ignore_ascii_case("userspace")
            {
                return;
            }
            {
                let guard = self.inner.lock().await;
                if guard.unified.is_some() {
                    return;
                }
            }
            let Ok((wan_name, nat_cfg)) =
                discover_tc_nat_config(&self.global_ctx, &tun_name, TcNatMode::ClientGateway)
            else {
                return;
            };

            let mut dp_cfg = super::dataplane::VelaDpCfg {
                enabled: 1,
                wan_ifindex: nat_cfg.wan_ifindex,
                l3_tun_ifindex: nat_cfg.tun_ifindex,
                mesh_tun_ifindex: nat_cfg.tun_ifindex,
                wan_ipv4: nat_cfg.wan_ipv4,
                l3_tun_ipv4: nat_cfg.tun_ipv4,
                gw_ipv4: nat_cfg.gw_ipv4,
                wan_net_v4: nat_cfg.wan_net_v4,
                wan_mask_v4: nat_cfg.wan_mask_v4,
                wan_ipv6: nat_cfg.wan_ipv6,
                l3_tun_ipv6: nat_cfg.tun_ipv6,
                gw_ipv6: nat_cfg.gw_ipv6,
                wan_net_v6: nat_cfg.wan_net_v6,
                wan_mask_v6: nat_cfg.wan_mask_v6,
                l3_tun_mtu: nat_cfg.tun_mtu,
                node_mode: super::dataplane::VELA_DP_MODE_CLIENT_GW,
                has_v4: nat_cfg.has_v4,
                has_v6: nat_cfg.has_v6,
                // Only enable EDT pacing when a non-zero rate cap is configured so we never
                // needlessly replace the root qdisc with `fq` on an unthrottled uplink.
                enable_edt: 0,
                enable_dns_cache: 1,
                enable_tproxy: u8::from(want_tproxy),
                ..Default::default()
            };

            let mut dp = match super::dataplane::LinuxBpfDataplane::load(dp_cfg) {
                Ok(dp) => dp,
                Err(err) => {
                    tracing::debug!(%err, nic = %wan_name, "unified Linux eBPF dataplane unavailable; falling back to userspace");
                    return;
                }
            };
            if let Err(err) = dp.attach_tc(
                dp_cfg.wan_ifindex as i32,
                Some(dp_cfg.l3_tun_ifindex as i32),
                dp_cfg.enable_edt != 0 && dp.caps.edt_pacing,
            ) {
                tracing::debug!(%err, nic = %wan_name, "unified Linux eBPF TC attach skipped; falling back to userspace");
                return;
            }

            let dp = Arc::new(dp);
            let mut tproxy_srv = None;
            if want_tproxy && dp.caps.tproxy_assign {
                match super::tproxy::LinuxTransparentL4Server::start_dual_stack(
                    0,
                    router,
                    dns,
                    Some(dp.clone()),
                    #[cfg(feature = "reality")]
                    native_l3,
                    None,
                ) {
                    Ok(srv) => {
                        dp_cfg.tproxy_port_v4 = srv.port_v4().to_be();
                        dp_cfg.tproxy_port_v6 = srv.port_v6().unwrap_or(0).to_be();
                        let _ = dp.update_config(&dp_cfg);
                        self.unified_l4_active
                            .store(true, std::sync::atomic::Ordering::Release);
                        tproxy_srv = Some(srv);
                    }
                    Err(err) => {
                        tracing::debug!(%err, "Linux IP_TRANSPARENT listener skipped; retaining compat fallback");
                    }
                }
            }

            tracing::info!(
                nic = %wan_name,
                tun = %tun_name,
                caps = ?dp.caps,
                tproxy_v4 = u16::from_be(dp_cfg.tproxy_port_v4),
                tproxy_v6 = u16::from_be(dp_cfg.tproxy_port_v6),
                "unified modular Linux eBPF dataplane attached"
            );

            // Detach any legacy Client-Gateway TC-BPF NAT filter at prio 16384 so `VELA_ACT_DIRECT`
            // pass-through (`TC_ACT_UNSPEC`) from `vela_dp_classify` (prio 16380) never falls
            // through into `vela_tc_nat_wan` and gets hijacked into TUN.
            let stale_client_gw = {
                let mut guard = self.inner.lock().await;
                guard.unified = Some(dp);
                guard.tproxy = tproxy_srv;
                guard.unified_cfg = Some(dp_cfg);
                if guard
                    .loaded
                    .as_ref()
                    .is_some_and(|l| l.mode == TcNatMode::ClientGateway)
                {
                    guard.loaded.take()
                } else {
                    None
                }
            };
            if let Some(loaded) = stale_client_gw {
                loaded.detach();
                tracing::info!(
                    "detached legacy Client-Gateway TC-BPF NAT filter superseded by unified dataplane"
                );
            }
        }

        pub(crate) async fn sync_unified_dataplane(
            &self,
            mut input: super::UnifiedDataplaneSyncInput,
        ) {
            let mut guard = self.inner.lock().await;
            let Some(dp) = guard.unified.clone() else {
                return;
            };
            let dp_cfg = guard.unified_cfg.unwrap_or_default();
            let tun_name = self.global_ctx.get_tun_device_name();
            input
                .local_host_ips
                .extend(collect_local_host_ips(tun_name.as_deref()));

            // Keep endpoint slot 0 permanently ALIVE so synthetic/DIRECT/REJECT/TPROXY_INSPECT
            // groups (`endpoint_id == 0`) always resolve cleanly in BPF `resolve_group_endpoint`.
            let _ = dp.set_endpoint_state(0, true, 0);

            let mut ep_kinds: HashMap<String, (u16, vela_routing::OutboundKind, bool, u32)> =
                HashMap::new();
            for ep in &input.snapshot.endpoints {
                let id = if let Some(&existing) = guard.unified_ep_ids.get(&ep.id) {
                    existing
                } else {
                    let allocated = guard.unified_next_ep_id.min(1022);
                    guard.unified_next_ep_id = guard.unified_next_ep_id.saturating_add(1).min(1022);
                    guard.unified_ep_ids.insert(ep.id.clone(), allocated);
                    allocated
                };
                let (prev_alive, prev_gen) = guard
                    .unified_ep_alive
                    .get(&id)
                    .copied()
                    .unwrap_or((ep.alive, 1));
                let next_gen = if prev_alive != ep.alive {
                    prev_gen.saturating_add(1)
                } else {
                    prev_gen
                };
                guard.unified_ep_alive.insert(id, (ep.alive, next_gen));
                let _ = dp.set_endpoint_state(u32::from(id), ep.alive, next_gen);
                ep_kinds.insert(ep.id.clone(), (id, ep.kind, ep.alive, next_gen));
            }

            let plan = plan_unified_dataplane_sync(&input, &ep_kinds, &dp_cfg);
            for (gid, active) in &plan.group_actives {
                let _ = dp.set_group_active(u32::from(*gid), *active);
            }
            let _ = dp.clear_unused_groups(u32::from(plan.max_policy_group_id));
            let _ = dp.set_group_active(
                u32::from(TPROXY_INSPECT_GROUP_ID),
                plan.tproxy_inspect_active,
            );
            let _ = dp.sync_ipv4_policy(&plan.v4_rules);
            let _ = dp.sync_ipv6_policy(&plan.v6_rules);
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
                || flags
                    .bpf_relay_mode
                    .trim()
                    .eq_ignore_ascii_case("userspace")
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
                } else if !configured_dev.is_empty() && ifname_to_index(&configured_dev).is_some() {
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

                // Do not attach legacy Client-Gateway TC-BPF NAT if the unified modular eBPF
                // dataplane is already active (Exit-Node mode is never superseded).
                if mode == TcNatMode::ClientGateway && inner.lock().await.unified.is_some() {
                    return;
                }

                match LoadedTcNat::load_and_attach(mode, cfg) {
                    Ok(loaded) => {
                        {
                            let mut guard = inner.lock().await;
                            if mode == TcNatMode::ClientGateway && guard.unified.is_some() {
                                drop(guard);
                                loaded.detach();
                                return;
                            }
                            if !guard.pending_bypass_cidrs.is_empty() {
                                loaded.upsert_bypass_cidrs(&guard.pending_bypass_cidrs);
                            }
                            guard.loaded = Some(loaded);
                        }
                        let v4_str = if cfg.has_v4 != 0 {
                            Ipv4Addr::from(cfg.wan_ipv4.to_ne_bytes()).to_string()
                        } else {
                            "disabled".to_owned()
                        };
                        let v6_str = if cfg.has_v6 != 0 {
                            let b: Vec<u8> =
                                cfg.wan_ipv6.iter().flat_map(|w| w.to_ne_bytes()).collect();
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
            self.unified_l4_active
                .store(false, std::sync::atomic::Ordering::Release);
            let (task, loaded, tproxy, unified, policy_routing_was_active) = {
                let mut guard = self.inner.lock().await;
                let was_active = std::mem::replace(&mut guard.policy_routing_active, false);
                (
                    guard.task.take(),
                    guard.loaded.take(),
                    guard.tproxy.take(),
                    guard.unified.take(),
                    was_active,
                )
            };
            if policy_routing_was_active {
                #[cfg(feature = "linux-netlink")]
                crate::common::ifcfg::remove_transparent_proxy_policy_routing(
                    super::VELA_PROXY_ROUTE_TABLE,
                    super::VELA_LINUX_BYPASS_FWMARK,
                );
                super::set_active_linux_proxy_bypass_mark(None);
                tracing::info!(
                    table = super::VELA_PROXY_ROUTE_TABLE,
                    "removed RTNETLINK policy routing for transparent proxy"
                );
            }
            if let Some(srv) = tproxy {
                srv.shutdown();
            }
            drop(unified);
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

#[cfg(not(all(
    target_os = "linux",
    not(mobile),
    target_endian = "little",
    feature = "tun"
)))]
mod stub_impl {
    use crate::common::global_ctx::ArcGlobalCtx;
    use tokio_util::sync::CancellationToken;

    pub(crate) struct TcNatRuntime;

    impl TcNatRuntime {
        pub(crate) fn new(_global_ctx: ArcGlobalCtx, _cancel: CancellationToken) -> Self {
            Self
        }
        #[allow(dead_code)]
        pub(crate) fn is_unified_bpf_l4_active(&self) -> bool {
            false
        }
        pub(crate) async fn attach_unified_dataplane(
            &self,
            _router: std::sync::Arc<vela_routing::PolicyRouter>,
            _dns: std::sync::Arc<vela_routing::DnsRouter>,
            #[cfg(feature = "reality")] _native_l3: Option<
                std::sync::Arc<vela_reality::NativeL3ClientPool>,
            >,
            _want_tproxy: bool,
        ) {
        }
        pub(crate) async fn sync_unified_dataplane(
            &self,
            _input: super::UnifiedDataplaneSyncInput,
        ) {
        }
        pub(crate) async fn start(&self) {}
        pub(crate) async fn update_direct_bypass_cidrs(&self, _cidrs: Vec<String>) {}
        pub(crate) async fn shutdown(&self) {}
    }
}

#[cfg(all(
    target_os = "linux",
    not(mobile),
    target_endian = "little",
    feature = "tun"
))]
pub(crate) use linux_impl::TcNatRuntime;
#[cfg(not(all(
    target_os = "linux",
    not(mobile),
    target_endian = "little",
    feature = "tun"
)))]
pub(crate) use stub_impl::TcNatRuntime;

#[cfg(all(
    test,
    target_os = "linux",
    not(mobile),
    target_endian = "little",
    feature = "tun"
))]
mod tests {
    use super::UnifiedDataplaneSyncInput;
    use super::dataplane::{
        VELA_ACT_DIRECT, VELA_ACT_MESH, VELA_ACT_NATIVE_L3, VELA_ACT_PROXY_L4, VELA_ACT_REJECT,
        VelaDpCfg,
    };
    use super::linux_impl::{
        parse_default_route_v4, parse_default_route_v6, plan_unified_dataplane_sync,
    };
    use std::collections::HashMap;
    use std::net::{Ipv4Addr, Ipv6Addr};

    #[test]
    fn unified_dataplane_plan_assigns_multi_group_nested_targets_dynamic_fakeip_and_ip_offload() {
        let mut ep_kinds = HashMap::new();
        ep_kinds.insert(
            "ep-native-hk".to_owned(),
            (10u16, vela_routing::OutboundKind::VelaNative, true, 1u32),
        );
        ep_kinds.insert(
            "ep-ext-jp".to_owned(),
            (20u16, vela_routing::OutboundKind::External, true, 2u32),
        );

        let dp_cfg = VelaDpCfg {
            l3_tun_ifindex: 5,
            mesh_tun_ifindex: 6,
            tproxy_port_v4: 12345u16.to_be(),
            tproxy_port_v6: 12345u16.to_be(),
            ..Default::default()
        };

        let snapshot = vela_routing::ProxyRuntimeSnapshot {
            enabled: true,
            mode: vela_routing::RoutingMode::SmartRule,
            revision_sha256: "rev1".to_owned(),
            groups: vec![
                vela_routing::GroupRuntimeSnapshot {
                    name: "PROXY".to_owned(),
                    kind: vela_routing::PolicyGroupKind::Select,
                    active_target: "AUTO".to_owned(),
                    manual_selection: None,
                    candidates: vec!["AUTO".to_owned()],
                },
                vela_routing::GroupRuntimeSnapshot {
                    name: "AUTO".to_owned(),
                    kind: vela_routing::PolicyGroupKind::UrlTest,
                    active_target: "ep-native-hk".to_owned(),
                    manual_selection: None,
                    candidates: vec!["ep-native-hk".to_owned()],
                },
                vela_routing::GroupRuntimeSnapshot {
                    name: "STREAM".to_owned(),
                    kind: vela_routing::PolicyGroupKind::Select,
                    active_target: "ep-ext-jp".to_owned(),
                    manual_selection: None,
                    candidates: vec!["ep-ext-jp".to_owned()],
                },
            ],
            endpoints: Vec::new(),
            connections: Vec::new(),
        };

        let input = UnifiedDataplaneSyncInput {
            mesh_cidrs: vec!["10.126.126.0/24".parse().unwrap()],
            direct_cidrs: vec!["10.0.0.0/8".to_owned()],
            local_host_ips: Vec::new(),
            fakeip_v4: Some("198.18.0.0/15".parse().unwrap()),
            fakeip_v6: Some("fc00:f853:ccd:e793::/64".parse().unwrap()),
            dns_mode: vela_routing::DnsMode::FakeIp,
            default_group: "PROXY".to_owned(),
            bpf_ip_plan: vela_routing::BpfIpPolicyPlan {
                final_target: "PROXY".to_owned(),
                ip_rules: vec![
                    vela_routing::IpOffloadRule {
                        cidr: "1.1.1.0/24".parse().unwrap(),
                        target: "STREAM".to_owned(),
                        is_override: false,
                    },
                    vela_routing::IpOffloadRule {
                        cidr: "114.114.114.0/24".parse().unwrap(),
                        target: "DIRECT".to_owned(),
                        is_override: false,
                    },
                    vela_routing::IpOffloadRule {
                        cidr: "203.0.113.0/24".parse().unwrap(),
                        target: "REJECT".to_owned(),
                        is_override: false,
                    },
                ],
                has_domain_or_l4_rules: true,
            },
            snapshot,
        };

        let plan = plan_unified_dataplane_sync(&input, &ep_kinds, &dp_cfg);
        assert_eq!(plan.max_policy_group_id, 3);
        // Group 1 (PROXY -> AUTO -> ep-native-hk) resolves through nested group to NATIVE_L3!
        let g1 = plan
            .group_actives
            .iter()
            .find(|(id, _)| *id == 1)
            .unwrap()
            .1;
        assert_eq!(g1.action, VELA_ACT_NATIVE_L3);
        assert_eq!(g1.endpoint_id, 10);
        // Group 3 (STREAM -> ep-ext-jp) resolves to PROXY_L4!
        let g3 = plan
            .group_actives
            .iter()
            .find(|(id, _)| *id == 3)
            .unwrap()
            .1;
        assert_eq!(g3.action, VELA_ACT_PROXY_L4);
        assert_eq!(g3.endpoint_id, 20);
        // Dynamic FakeIPv6 uses configured `fc00:f853:ccd:e793::/64` and routes to TPROXY inspect (gid 255).
        assert!(plan.v6_rules.iter().any(|(c, act, gid)| {
            *c == "fc00:f853:ccd:e793::/64".parse::<cidr::Ipv6Cidr>().unwrap()
                && *act == VELA_ACT_PROXY_L4
                && *gid == 255
        }));
        // IP offload rules map STREAM -> (PROXY_L4, 3), geoip -> DIRECT, reject -> REJECT, mesh -> MESH.
        assert!(plan.v4_rules.iter().any(|(c, act, gid)| {
            *c == "1.1.1.0/24".parse::<cidr::Ipv4Cidr>().unwrap()
                && *act == VELA_ACT_PROXY_L4
                && *gid == 3
        }));
        assert!(plan.v4_rules.iter().any(|(c, act, _)| {
            *c == "114.114.114.0/24".parse::<cidr::Ipv4Cidr>().unwrap() && *act == VELA_ACT_DIRECT
        }));
        assert!(plan.v4_rules.iter().any(|(c, act, _)| {
            *c == "203.0.113.0/24".parse::<cidr::Ipv4Cidr>().unwrap() && *act == VELA_ACT_REJECT
        }));
        assert!(plan.v4_rules.iter().any(|(c, act, _)| {
            *c == "10.126.126.0/24".parse::<cidr::Ipv4Cidr>().unwrap() && *act == VELA_ACT_MESH
        }));
    }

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

    #[test]
    fn global_proxy_mode_always_keeps_local_host_dual_stack_ips_direct() {
        let mut ep_kinds = HashMap::new();
        ep_kinds.insert(
            "ep-ext-hk".to_owned(),
            (1u16, vela_routing::OutboundKind::External, true, 1u32),
        );

        let wan_v4 = Ipv4Addr::new(10, 0, 2, 12);
        let sibling_v4 = Ipv4Addr::new(192, 168, 50, 2);
        let wan_v6: Ipv6Addr = "2409:8a00:1234::12".parse().unwrap();
        let sibling_v6: Ipv6Addr = "fd00:10:2::12".parse().unwrap();
        let mut wan_v6_words = [0u32; 4];
        for i in 0..4 {
            wan_v6_words[i] =
                u32::from_ne_bytes(wan_v6.octets()[i * 4..(i + 1) * 4].try_into().unwrap());
        }

        let dp_cfg = VelaDpCfg {
            has_v4: 1,
            has_v6: 1,
            wan_ipv4: u32::from_ne_bytes(wan_v4.octets()),
            wan_ipv6: wan_v6_words,
            l3_tun_ipv4: u32::from_ne_bytes(Ipv4Addr::new(172, 19, 0, 1).octets()),
            tproxy_port_v4: 12345u16.to_be(),
            tproxy_port_v6: 12345u16.to_be(),
            ..Default::default()
        };

        let snapshot = vela_routing::ProxyRuntimeSnapshot {
            enabled: true,
            mode: vela_routing::RoutingMode::GlobalProxy,
            revision_sha256: "rev-global".to_owned(),
            groups: vec![vela_routing::GroupRuntimeSnapshot {
                name: "PROXY".to_owned(),
                kind: vela_routing::PolicyGroupKind::Select,
                active_target: "ep-ext-hk".to_owned(),
                manual_selection: None,
                candidates: vec!["ep-ext-hk".to_owned()],
            }],
            endpoints: Vec::new(),
            connections: Vec::new(),
        };

        let input = UnifiedDataplaneSyncInput {
            mesh_cidrs: Vec::new(),
            direct_cidrs: Vec::new(),
            local_host_ips: vec![
                std::net::IpAddr::V4(sibling_v4),
                std::net::IpAddr::V6(sibling_v6),
                // TUN IP must be skipped rather than treated as host physical IP.
                std::net::IpAddr::V4(Ipv4Addr::new(172, 19, 0, 1)),
            ],
            fakeip_v4: None,
            fakeip_v6: None,
            dns_mode: vela_routing::DnsMode::RealIp,
            default_group: "PROXY".to_owned(),
            bpf_ip_plan: vela_routing::BpfIpPolicyPlan {
                final_target: "PROXY".to_owned(),
                ip_rules: Vec::new(),
                has_domain_or_l4_rules: false,
            },
            snapshot,
        };

        let plan = plan_unified_dataplane_sync(&input, &ep_kinds, &dp_cfg);

        // GlobalProxy catch-all routes general IPv4 & IPv6 to PROXY_L4.
        assert!(plan.v4_rules.iter().any(|(c, act, gid)| {
            *c == "0.0.0.0/0".parse::<cidr::Ipv4Cidr>().unwrap()
                && *act == VELA_ACT_PROXY_L4
                && *gid == 1
        }));
        assert!(plan.v6_rules.iter().any(|(c, act, gid)| {
            *c == "::/0".parse::<cidr::Ipv6Cidr>().unwrap()
                && *act == VELA_ACT_PROXY_L4
                && *gid == 1
        }));

        // Local host /32 & /128 entries ALWAYS take highest precedence as DIRECT in compiled tables.
        let compiled_v4 = super::dataplane::build_ipv4_policy_tables(&plan.v4_rules);
        for ip in [wan_v4, sibling_v4] {
            let cidr32 = cidr::Ipv4Cidr::new(ip, 32).unwrap();
            let last_match = compiled_v4
                .lpm_exceptions
                .iter()
                .rev()
                .find(|(c, _)| *c == cidr32)
                .map(|(_, v)| v.action);
            assert_eq!(
                last_match,
                Some(VELA_ACT_DIRECT),
                "host IPv4 {ip} must stay DIRECT"
            );
        }
        assert!(
            !compiled_v4
                .lpm_exceptions
                .iter()
                .any(|(c, _)| *c == cidr::Ipv4Cidr::new(Ipv4Addr::new(172, 19, 0, 1), 32).unwrap()),
            "TUN IP should not be added as physical host DIRECT rule"
        );
        for ip6 in [wan_v6, sibling_v6] {
            let cidr128 = cidr::Ipv6Cidr::new(ip6, 128).unwrap();
            let last_match = plan
                .v6_rules
                .iter()
                .rev()
                .find(|(c, _, _)| *c == cidr128)
                .map(|(_, act, _)| *act);
            assert_eq!(
                last_match,
                Some(VELA_ACT_DIRECT),
                "host IPv6 {ip6} must stay DIRECT"
            );
        }
    }
}
