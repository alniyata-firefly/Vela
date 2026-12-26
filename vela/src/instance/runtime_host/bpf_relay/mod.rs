//! Built-in Linux kernel BPF UDP relay fast-path runtime controller.
//!
//! Implements automatic multi-tier acceleration with graceful degradation:
//! - L1 Native XDP (`XDP_DRV`) on multi-queue physical Ethernet NICs (with runtime watchdog
//!   auto-fallback to L2 TC-BPF if TX errors or silent XDP blackholes occur);
//! - L2 `TC-BPF` (`clsact` ingress `bpf_redirect`) on virtual / VLAN / bridge / single-queue NICs
//!   and as automatic fallback whenever `XDP_DRV` is unsupported or blocked;
//! - L4 Userspace fallback (zero-error silent pass-through) whenever BPF is disabled, unavailable
//!   (missing `CAP_BPF`/`CAP_NET_ADMIN`, old kernel, non-Linux, Android/mobile), or bypassed by
//!   policy (`disable_relay_data`, `instance_recv_bps_limit`).

#[cfg(all(target_os = "linux", not(mobile), target_endian = "little"))]
pub(super) mod loader;
#[cfg(all(target_os = "linux", not(mobile), target_endian = "little"))]
pub(super) mod netlink;

#[cfg(not(all(target_os = "linux", not(mobile), target_endian = "little")))]
use std::sync::Arc;

#[cfg(not(all(target_os = "linux", not(mobile), target_endian = "little")))]
use tokio_util::sync::CancellationToken;
#[cfg(not(all(target_os = "linux", not(mobile), target_endian = "little")))]
use vela_core::instance::CorePacketPlane;

#[cfg(not(all(target_os = "linux", not(mobile), target_endian = "little")))]
use crate::common::global_ctx::ArcGlobalCtx;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum BpfRelayMode {
    Auto,
    Tc,
    Xdp,
    Off,
}

impl BpfRelayMode {
    pub(crate) fn parse(raw: &str) -> Self {
        match raw.trim().to_ascii_lowercase().as_str() {
            "" | "auto" => Self::Auto,
            "tc" | "tc_bpf" | "tc-bpf" => Self::Tc,
            "xdp" | "xdp_drv" | "xdp-drv" => Self::Xdp,
            "off" | "none" | "disabled" | "false" | "userspace" => Self::Off,
            other => {
                tracing::warn!(
                    bpf_relay_mode = other,
                    "unknown bpf_relay_mode value; falling back to auto"
                );
                Self::Auto
            }
        }
    }
}

#[cfg(not(all(target_os = "linux", not(mobile), target_endian = "little")))]
pub(crate) struct BpfRelayRuntime;

#[cfg(not(all(target_os = "linux", not(mobile), target_endian = "little")))]
impl BpfRelayRuntime {
    pub(crate) fn new(_global_ctx: ArcGlobalCtx, _cancel: CancellationToken) -> Self {
        Self
    }

    pub(crate) async fn start(&self, _packet_plane: Arc<CorePacketPlane>) {}

    pub(crate) async fn shutdown(&self) {}
}

#[cfg(all(target_os = "linux", not(mobile), target_endian = "little"))]
mod linux_impl {
    use std::{
        collections::BTreeSet,
        os::fd::AsRawFd as _,
        path::Path,
        sync::{
            Arc,
            atomic::{AtomicU16, Ordering},
        },
        time::Duration,
    };

    use tokio::sync::Mutex;
    use tokio_util::sync::CancellationToken;
    use vela_core::{
        instance::CorePacketPlane,
        socket::{NetNamespace, SocketContext},
    };

    use super::{
        BpfRelayMode,
        loader::{BpfRelayConfig, BpfRelayStats, ET_MAX_LISTEN_PORTS, LoadedBpfRelay},
        netlink,
    };
    use crate::common::{
        config::ConfigLoader as _,
        global_ctx::{ArcGlobalCtx, GlobalCtxEvent},
        netns::NetNS,
        uplink,
    };

    const ARPHRD_ETHER: u16 = 1;
    const TC_FILTER_HANDLE: u32 = 1;
    static NEXT_TC_PRIO: AtomicU16 = AtomicU16::new(0x4550);

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum ActiveTier {
        XdpDrv,
        TcBpf,
        Userspace,
    }

    impl ActiveTier {
        fn as_str(self) -> &'static str {
            match self {
                Self::XdpDrv => "xdp_drv",
                Self::TcBpf => "tc_bpf",
                Self::Userspace => "userspace",
            }
        }
    }

    #[derive(Clone, Debug)]
    struct TargetIface {
        name: String,
        ifindex: i32,
        multi_queue_physical: bool,
    }

    struct AttachedBpf {
        tier: ActiveTier,
        loaded: LoadedBpfRelay,
        ifaces: Vec<TargetIface>,
        tc_prio: u16,
        net_ns: NetNS,
        last_stats: BpfRelayStats,
        last_tx_pkts_sum: u64,
        blackhole_strikes: u32,
    }

    impl AttachedBpf {
        fn detach_all(&mut self) {
            // Immediately stop fast-path forwarding before removing hooks so no packet is orphaned.
            let mut disabled = BpfRelayConfig::default();
            disabled.enabled = 0;
            let _ = self.loaded.update_config(&disabled);

            let tier = self.tier;
            let tc_prio = self.tc_prio;
            let ifaces = std::mem::take(&mut self.ifaces);
            let _ = self.net_ns.run(|| {
                for iface in &ifaces {
                    match tier {
                        ActiveTier::XdpDrv => {
                            let _ = netlink::xdp_detach_drv(iface.ifindex);
                        }
                        ActiveTier::TcBpf => {
                            let _ = netlink::tc_detach_ingress_bpf(
                                iface.ifindex,
                                tc_prio,
                                TC_FILTER_HANDLE,
                            );
                        }
                        ActiveTier::Userspace => {}
                    }
                }
            });
            self.tier = ActiveTier::Userspace;
        }
    }

    impl Drop for AttachedBpf {
        fn drop(&mut self) {
            if !self.ifaces.is_empty() {
                self.detach_all();
            }
        }
    }

    struct InnerState {
        attached: Option<AttachedBpf>,
        task: Option<tokio::task::JoinHandle<()>>,
    }

    pub(crate) struct BpfRelayRuntime {
        global_ctx: ArcGlobalCtx,
        cancel: CancellationToken,
        inner: Arc<Mutex<InnerState>>,
    }

    impl BpfRelayRuntime {
        pub(crate) fn new(global_ctx: ArcGlobalCtx, cancel: CancellationToken) -> Self {
            Self {
                global_ctx,
                cancel,
                inner: Arc::new(Mutex::new(InnerState {
                    attached: None,
                    task: None,
                })),
            }
        }

        pub(crate) async fn start(&self, packet_plane: Arc<CorePacketPlane>) {
            let mode = BpfRelayMode::parse(&self.global_ctx.get_flags().bpf_relay_mode);
            if mode == BpfRelayMode::Off {
                tracing::info!("bpf_relay_mode=off; relay fast-path disabled (L4 userspace)");
                return;
            }

            let global_ctx = self.global_ctx.clone();
            let cancel = self.cancel.clone();
            let inner = self.inner.clone();

            let handle = tokio::spawn(async move {
                run_controller(global_ctx, packet_plane, cancel, inner).await;
            });
            self.inner.lock().await.task = Some(handle);
        }

        pub(crate) async fn shutdown(&self) {
            let task = self.inner.lock().await.task.take();
            if let Some(handle) = task {
                let _ = handle.await;
            }
            if let Some(mut attached) = self.inner.lock().await.attached.take() {
                attached.detach_all();
                tracing::info!("detached BPF relay fast-path on instance shutdown");
            }
        }
    }

    pub(super) fn collect_udp_listen_ports(
        global_ctx: &ArcGlobalCtx,
        extra_ports: &BTreeSet<u16>,
    ) -> Vec<u16> {
        let mut ports = extra_ports.clone();
        for url in global_ctx
            .config
            .get_listener_uris()
            .into_iter()
            .chain(global_ctx.config.get_mapped_listeners())
        {
            if url.scheme().eq_ignore_ascii_case("udp")
                && let Some(port) = url.port()
                && port > 0
            {
                ports.insert(port);
            }
        }
        ports.into_iter().take(ET_MAX_LISTEN_PORTS).collect()
    }

    fn build_bpf_config(
        global_ctx: &ArcGlobalCtx,
        my_peer_id: u32,
        udp_ports: &[u16],
    ) -> BpfRelayConfig {
        let flags = global_ctx.get_flags();
        let policy_allows_fastpath = !flags.disable_relay_data
            && !udp_ports.is_empty()
            && (flags.instance_recv_bps_limit == 0 || flags.instance_recv_bps_limit == u64::MAX);

        let mut listen_ports = [0u16; ET_MAX_LISTEN_PORTS];
        let num_ports = udp_ports.len().min(ET_MAX_LISTEN_PORTS);
        for (idx, &port) in udp_ports.iter().take(num_ports).enumerate() {
            listen_ports[idx] = port.to_be();
        }

        BpfRelayConfig {
            my_peer_id,
            enabled: u32::from(policy_allows_fastpath),
            auto_learn: 1,
            drop_on_hoplimit: 1,
            listen_ports,
            num_ports: num_ports as u32,
            allow_kcp: u8::from(!flags.disable_relay_kcp),
            allow_quic: u8::from(!flags.disable_relay_quic),
            _pad: [0; 2],
        }
    }

    fn inspect_iface_caps(name: &str, ifindex: u32) -> Option<TargetIface> {
        let sys_dir = Path::new("/sys/class/net").join(name);
        // Only Ethernet (ARPHRD_ETHER == 1) devices carry 14-byte Ethernet headers expected by BPF.
        let arp_type: u16 = std::fs::read_to_string(sys_dir.join("type"))
            .ok()?
            .trim()
            .parse()
            .ok()?;
        if arp_type != ARPHRD_ETHER {
            return None;
        }

        // Physical hardware NICs expose a `device` symlink and do not reside under /sys/devices/virtual.
        let has_device = sys_dir.join("device").exists();
        let is_virtual = std::fs::canonicalize(&sys_dir)
            .ok()
            .is_some_and(|p| p.to_string_lossy().contains("/devices/virtual/"));
        let tx_queues = std::fs::read_dir(sys_dir.join("queues"))
            .ok()
            .map(|entries| {
                entries
                    .flatten()
                    .filter(|e| e.file_name().to_string_lossy().starts_with("tx-"))
                    .count()
            })
            .unwrap_or(0);

        Some(TargetIface {
            name: name.to_owned(),
            ifindex: ifindex as i32,
            multi_queue_physical: has_device && !is_virtual && tx_queues >= 2,
        })
    }

    async fn resolve_target_interfaces(global_ctx: &ArcGlobalCtx) -> Vec<TargetIface> {
        let socket_ctx = SocketContext::default()
            .with_socket_mark(global_ctx.get_flags().socket_mark)
            .with_netns(global_ctx.net_ns.name().map(NetNamespace::new))
            .with_uplink(global_ctx.uplink_config());
        let selected = match uplink::selected_interfaces(&socket_ctx).await {
            Ok(list) => list,
            Err(err) => {
                tracing::debug!(?err, "bpf_relay: no uplink interfaces resolved yet");
                return Vec::new();
            }
        };

        let net_ns = global_ctx.net_ns.clone();
        let raw_ifaces: Vec<(String, u32)> = selected
            .into_iter()
            .map(|iface| (iface.name, iface.index))
            .collect();

        tokio::task::spawn_blocking(move || {
            net_ns.run(|| {
                raw_ifaces
                    .into_iter()
                    .filter_map(|(name, idx)| inspect_iface_caps(&name, idx))
                    .collect()
            })
        })
        .await
        .unwrap_or_default()
    }

    fn read_ifaces_tx_packets(net_ns: &NetNS, ifaces: &[TargetIface]) -> u64 {
        net_ns.run(|| {
            ifaces
                .iter()
                .filter_map(|iface| {
                    std::fs::read_to_string(format!(
                        "/sys/class/net/{}/statistics/tx_packets",
                        iface.name
                    ))
                    .ok()
                    .and_then(|s| s.trim().parse::<u64>().ok())
                })
                .sum()
        })
    }

    fn try_attach_xdp(
        net_ns: &NetNS,
        ifaces: &[TargetIface],
        cfg: &BpfRelayConfig,
    ) -> Result<AttachedBpf, String> {
        let loaded = LoadedBpfRelay::load_xdp().map_err(|e| format!("xdp_load: {e}"))?;
        loaded
            .update_config(cfg)
            .map_err(|e| format!("xdp_config: {e}"))?;

        let mut attached_idxs = Vec::with_capacity(ifaces.len());
        let attach_res: Result<(), String> = net_ns.run(|| {
            for iface in ifaces {
                loaded
                    .update_tx_port(iface.ifindex as u32)
                    .map_err(|e| format!("devmap({}): {e}", iface.name))?;
                if let Err(err) = netlink::xdp_attach_drv(iface.ifindex, loaded.prog_fd.as_raw_fd())
                {
                    for prev in &attached_idxs {
                        let _ = netlink::xdp_detach_drv(*prev);
                    }
                    return Err(format!("xdp_attach_drv({}): {err}", iface.name));
                }
                attached_idxs.push(iface.ifindex);
            }
            Ok(())
        });
        attach_res?;

        let last_tx_pkts_sum = read_ifaces_tx_packets(net_ns, ifaces);
        Ok(AttachedBpf {
            tier: ActiveTier::XdpDrv,
            loaded,
            ifaces: ifaces.to_vec(),
            tc_prio: 0,
            net_ns: net_ns.clone(),
            last_stats: BpfRelayStats::default(),
            last_tx_pkts_sum,
            blackhole_strikes: 0,
        })
    }

    fn try_attach_tc(
        net_ns: &NetNS,
        ifaces: &[TargetIface],
        cfg: &BpfRelayConfig,
    ) -> Result<AttachedBpf, String> {
        let loaded = LoadedBpfRelay::load_tc().map_err(|e| format!("tc_load: {e}"))?;
        loaded
            .update_config(cfg)
            .map_err(|e| format!("tc_config: {e}"))?;

        let prio = NEXT_TC_PRIO.fetch_add(1, Ordering::Relaxed);
        let mut attached_idxs = Vec::with_capacity(ifaces.len());
        let attach_res: Result<(), String> = net_ns.run(|| {
            for iface in ifaces {
                if let Err(err) = netlink::tc_attach_ingress_bpf(
                    iface.ifindex,
                    loaded.prog_fd.as_raw_fd(),
                    prio,
                    TC_FILTER_HANDLE,
                    "vela_tc_relay",
                ) {
                    for prev in &attached_idxs {
                        let _ = netlink::tc_detach_ingress_bpf(*prev, prio, TC_FILTER_HANDLE);
                    }
                    return Err(format!("tc_attach({}): {err}", iface.name));
                }
                attached_idxs.push(iface.ifindex);
            }
            Ok(())
        });
        attach_res?;

        let last_tx_pkts_sum = read_ifaces_tx_packets(net_ns, ifaces);
        Ok(AttachedBpf {
            tier: ActiveTier::TcBpf,
            loaded,
            ifaces: ifaces.to_vec(),
            tc_prio: prio,
            net_ns: net_ns.clone(),
            last_stats: BpfRelayStats::default(),
            last_tx_pkts_sum,
            blackhole_strikes: 0,
        })
    }

    fn probe_and_attach(
        mode: BpfRelayMode,
        net_ns: &NetNS,
        ifaces: &[TargetIface],
        cfg: &BpfRelayConfig,
    ) -> (Option<AttachedBpf>, ActiveTier, Option<String>) {
        if mode == BpfRelayMode::Off || ifaces.is_empty() {
            return (
                None,
                ActiveTier::Userspace,
                Some("disabled_or_no_ethernet_uplink".to_owned()),
            );
        }

        let all_mq_physical = ifaces.iter().all(|i| i.multi_queue_physical);
        let try_xdp_first = match mode {
            BpfRelayMode::Xdp => true,
            BpfRelayMode::Auto => all_mq_physical,
            BpfRelayMode::Tc | BpfRelayMode::Off => false,
        };

        let mut xdp_err = None;
        if try_xdp_first {
            match try_attach_xdp(net_ns, ifaces, cfg) {
                Ok(attached) => return (Some(attached), ActiveTier::XdpDrv, None),
                Err(err) => xdp_err = Some(err),
            }
        }

        match try_attach_tc(net_ns, ifaces, cfg) {
            Ok(attached) => {
                let reason = xdp_err.or_else(|| {
                    (mode == BpfRelayMode::Auto && !all_mq_physical)
                        .then(|| "virtual_or_single_queue_nic_prefers_tc_bpf".to_owned())
                });
                (Some(attached), ActiveTier::TcBpf, reason)
            }
            Err(tc_err) => {
                let reason = match xdp_err {
                    Some(xe) => format!("xdp={xe}; tc={tc_err}"),
                    None => format!("tc={tc_err}"),
                };
                (None, ActiveTier::Userspace, Some(reason))
            }
        }
    }

    async fn run_controller(
        global_ctx: ArcGlobalCtx,
        packet_plane: Arc<CorePacketPlane>,
        cancel: CancellationToken,
        inner: Arc<Mutex<InnerState>>,
    ) {
        let mut events = global_ctx.subscribe();
        let my_peer_id = packet_plane.my_peer_id();
        let mut dynamic_udp_ports: BTreeSet<u16> = BTreeSet::new();

        // Short yield so listener tasks register their UDP ports if configured dynamically.
        tokio::select! {
            _ = cancel.cancelled() => return,
            _ = tokio::time::sleep(Duration::from_millis(150)) => {}
        }

        while let Ok(ev) = events.try_recv() {
            if let GlobalCtxEvent::ListenerAdded(url) = ev
                && url.scheme().eq_ignore_ascii_case("udp")
                && let Some(port) = url.port()
                && port > 0
            {
                dynamic_udp_ports.insert(port);
            }
        }

        let ifaces = resolve_target_interfaces(&global_ctx).await;
        let mut udp_ports = collect_udp_listen_ports(&global_ctx, &dynamic_udp_ports);
        // If configured with ephemeral port-0 UDP listeners, wait briefly for ListenerAdded.
        if !ifaces.is_empty() && udp_ports.is_empty() {
            let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
            while udp_ports.is_empty() {
                let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
                if remaining.is_zero() {
                    break;
                }
                tokio::select! {
                    _ = cancel.cancelled() => return,
                    _ = tokio::time::sleep(remaining) => break,
                    ev = events.recv() => {
                        match ev {
                            Ok(GlobalCtxEvent::ListenerAdded(url))
                                if url.scheme().eq_ignore_ascii_case("udp")
                                    && url.port().is_some_and(|p| p > 0) =>
                            {
                                dynamic_udp_ports.insert(url.port().unwrap());
                                udp_ports = collect_udp_listen_ports(&global_ctx, &dynamic_udp_ports);
                            }
                            Err(tokio::sync::broadcast::error::RecvError::Closed) => return,
                            _ => {}
                        }
                    }
                }
            }
        }
        if ifaces.is_empty() || udp_ports.is_empty() {
            tracing::info!(
                ifaces = ifaces.len(),
                udp_ports = ?udp_ports,
                "bpf_relay: no eligible Ethernet uplink or UDP listener; staying on L4 userspace"
            );
            return;
        }

        let mode = BpfRelayMode::parse(&global_ctx.get_flags().bpf_relay_mode);
        let initial_cfg = build_bpf_config(&global_ctx, my_peer_id, &udp_ports);
        let net_ns = global_ctx.net_ns.clone();
        let ifaces_clone = ifaces.clone();
        let (attached, tier, fallback_reason) = tokio::task::spawn_blocking(move || {
            probe_and_attach(mode, &net_ns, &ifaces_clone, &initial_cfg)
        })
        .await
        .unwrap_or((
            None,
            ActiveTier::Userspace,
            Some("spawn_blocking_failed".to_owned()),
        ));

        let iface_names: Vec<&str> = ifaces.iter().map(|i| i.name.as_str()).collect();
        if let Some(attached) = attached {
            tracing::info!(
                accel_tier = tier.as_str(),
                fallback_reason = fallback_reason.as_deref().unwrap_or("none"),
                ifaces = ?iface_names,
                udp_ports = ?udp_ports,
                my_peer_id,
                enabled = initial_cfg.enabled,
                "BPF relay fast-path attached"
            );
            inner.lock().await.attached = Some(attached);
        } else {
            tracing::warn!(
                accel_tier = ActiveTier::Userspace.as_str(),
                fallback_reason = fallback_reason.as_deref().unwrap_or("unknown"),
                ifaces = ?iface_names,
                "BPF relay fast-path unavailable; running in L4 userspace mode"
            );
            return;
        }

        let mut tick = tokio::time::interval(Duration::from_secs(2));
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        tick.tick().await;

        let mut last_cfg = initial_cfg;

        loop {
            tokio::select! {
                _ = cancel.cancelled() => {
                    break;
                }
                ev = events.recv() => {
                    match ev {
                        Ok(GlobalCtxEvent::ListenerAdded(url)) => {
                            if url.scheme().eq_ignore_ascii_case("udp")
                                && let Some(port) = url.port()
                                && port > 0
                                && dynamic_udp_ports.insert(port)
                            {
                                let ports = collect_udp_listen_ports(&global_ctx, &dynamic_udp_ports);
                                let cfg = build_bpf_config(&global_ctx, my_peer_id, &ports);
                                if cfg != last_cfg {
                                    if let Some(att) = inner.lock().await.attached.as_ref() {
                                        let _ = att.loaded.update_config(&cfg);
                                        last_cfg = cfg;
                                    }
                                }
                            }
                        }
                        Ok(GlobalCtxEvent::PeerRemoved(peer_id)) => {
                            if let Some(att) = inner.lock().await.attached.as_ref() {
                                let _ = att.loaded.delete_route(peer_id);
                            }
                        }
                        Ok(GlobalCtxEvent::PeerConnRemoved(info)) => {
                            if let Some(att) = inner.lock().await.attached.as_ref() {
                                let _ = att.loaded.delete_route(info.peer_id);
                            }
                        }
                        Ok(GlobalCtxEvent::ConfigPatched(_)) => {
                            let new_mode = BpfRelayMode::parse(&global_ctx.get_flags().bpf_relay_mode);
                            if new_mode == BpfRelayMode::Off {
                                if let Some(mut att) = inner.lock().await.attached.take() {
                                    att.detach_all();
                                    tracing::info!("BPF relay fast-path detached via config patch");
                                }
                                break;
                            }
                            let ports = collect_udp_listen_ports(&global_ctx, &dynamic_udp_ports);
                            let cfg = build_bpf_config(&global_ctx, my_peer_id, &ports);
                            if cfg != last_cfg {
                                if let Some(att) = inner.lock().await.attached.as_ref() {
                                    let _ = att.loaded.update_config(&cfg);
                                    last_cfg = cfg;
                                }
                            }
                        }
                        Ok(_) => {}
                        Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {}
                        Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
                    }
                }
                _ = tick.tick() => {
                    let mut fallback_xdp_reason: Option<String> = None;

                    {
                        let mut guard = inner.lock().await;
                        let Some(att) = guard.attached.as_mut() else {
                            break;
                        };
                        if let Ok(stats) = att.loaded.read_stats() {
                            let d_pkts = stats
                                .total_fwd_pkts()
                                .saturating_sub(att.last_stats.total_fwd_pkts());
                            let d_bytes = stats
                                .total_fwd_bytes()
                                .saturating_sub(att.last_stats.total_fwd_bytes());
                            let d_tx_err = stats
                                .tx_errors
                                .saturating_sub(att.last_stats.tx_errors);

                            if d_pkts > 0 || d_bytes > 0 {
                                packet_plane.record_offloaded_forward_data(d_pkts, d_bytes);
                            }

                            if att.tier == ActiveTier::XdpDrv {
                                let cur_tx_pkts = read_ifaces_tx_packets(&att.net_ns, &att.ifaces);
                                let d_nic_tx = cur_tx_pkts.saturating_sub(att.last_tx_pkts_sum);
                                att.last_tx_pkts_sum = cur_tx_pkts;

                                if d_tx_err > 0 {
                                    fallback_xdp_reason = Some(format!(
                                        "xdp_tx_errors_detected(delta={d_tx_err})"
                                    ));
                                } else if d_pkts >= 12 && d_nic_tx.saturating_mul(2) < d_pkts {
                                    // >50% of XDP-forwarded packets never reached NIC TX counters.
                                    att.blackhole_strikes += 1;
                                    if att.blackhole_strikes >= 2 {
                                        fallback_xdp_reason = Some(format!(
                                            "xdp_silent_blackhole_detected(fwd_delta={d_pkts},nic_tx_delta={d_nic_tx})"
                                        ));
                                    }
                                } else if d_pkts > 0 {
                                    att.blackhole_strikes = 0;
                                }
                            }

                            att.last_stats = stats;
                        }
                    }

                    if let Some(reason) = fallback_xdp_reason {
                        tracing::warn!(
                            reason = %reason,
                            "BPF relay watchdog triggered; demoting L1 XDP_DRV -> L2 TC-BPF"
                        );
                        let (old_ifaces, net_ns) = {
                            let mut guard = inner.lock().await;
                            let Some(mut att) = guard.attached.take() else {
                                break;
                            };
                            let ifaces = att.ifaces.clone();
                            let ns = att.net_ns.clone();
                            att.detach_all();
                            (ifaces, ns)
                        };

                        let cfg = last_cfg;
                        let tc_res = tokio::task::spawn_blocking(move || {
                            try_attach_tc(&net_ns, &old_ifaces, &cfg)
                        })
                        .await;
                        match tc_res {
                            Ok(Ok(tc_att)) => {
                                tracing::info!(
                                    accel_tier = ActiveTier::TcBpf.as_str(),
                                    "BPF relay watchdog recovered cleanly on L2 TC-BPF"
                                );
                                inner.lock().await.attached = Some(tc_att);
                            }
                            Ok(Err(tc_err)) => {
                                tracing::warn!(
                                    tc_err = %tc_err,
                                    "BPF relay watchdog L2 TC-BPF fallback failed; continuing in L4 userspace"
                                );
                                break;
                            }
                            Err(_) => break,
                        }
                    }
                }
            }
        }
    }
}

#[cfg(all(target_os = "linux", not(mobile), target_endian = "little"))]
pub(crate) use linux_impl::BpfRelayRuntime;

#[cfg(test)]
mod tests {
    use super::BpfRelayMode;

    #[test]
    fn parses_bpf_relay_mode_variants() {
        assert_eq!(BpfRelayMode::parse(""), BpfRelayMode::Auto);
        assert_eq!(BpfRelayMode::parse("auto"), BpfRelayMode::Auto);
        assert_eq!(BpfRelayMode::parse("TC"), BpfRelayMode::Tc);
        assert_eq!(BpfRelayMode::parse("tc-bpf"), BpfRelayMode::Tc);
        assert_eq!(BpfRelayMode::parse("xdp"), BpfRelayMode::Xdp);
        assert_eq!(BpfRelayMode::parse("off"), BpfRelayMode::Off);
        assert_eq!(BpfRelayMode::parse("userspace"), BpfRelayMode::Off);
        assert_eq!(BpfRelayMode::parse("unknown_value"), BpfRelayMode::Auto);
    }

    #[cfg(all(target_os = "linux", not(mobile), target_endian = "little"))]
    #[test]
    fn collects_shared_gateway_mapped_udp_ports() {
        use std::collections::BTreeSet;
        use std::sync::Arc;
        use crate::common::config::{ConfigLoader, TomlConfigLoader};

        let cfg = TomlConfigLoader::default();
        cfg.set_listeners(Vec::new());
        cfg.set_mapped_listeners(Some(vec![
            "udp://198.51.100.1:22020".parse().unwrap(),
            "udp://[2001:db8::1]:22020".parse().unwrap(),
            "tcp://198.51.100.1:22020".parse().unwrap(),
        ]));
        let ctx = Arc::new(crate::common::global_ctx::GlobalCtx::new(cfg));
        let ports = super::linux_impl::collect_udp_listen_ports(&ctx, &BTreeSet::new());
        assert_eq!(ports, vec![22020]);
    }
}
