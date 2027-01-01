use std::sync::Arc;

use tokio::sync::Mutex;
use tokio_util::sync::CancellationToken;
#[cfg(feature = "web-client")]
use vela_core::config::runtime::CoreInstanceRuntimeConfig;
use vela_core::{
    gateway::dhcp::DhcpHost, host::packet::HostPacketReceiver, instance::CorePacketPlane,
};

use crate::common::global_ctx::ArcGlobalCtx;
#[cfg(feature = "tun")]
use crate::instance::shared_virtual_nic::ArcSharedVirtualNicRegistry;

mod bpf_relay;
pub(crate) mod device_proxy_manager;
mod dhcp;
pub(crate) mod dns_upstream;
mod event_journal;
mod implementation;
#[cfg(feature = "management")]
pub(crate) mod local_web_ui;
#[cfg(feature = "tun")]
mod magic_dns;
pub(crate) mod mesh_topology_bridge;
pub(crate) mod proxy_plane;
#[cfg(all(target_os = "linux", not(mobile)))]
pub(crate) mod resources;
pub(crate) mod ruleset_store;
pub(crate) mod tc_nat;
#[cfg(feature = "tun")]
mod tun_common;
#[cfg(not(feature = "tun"))]
#[path = "runtime_host/tun_disabled.rs"]
mod tun_runtime;
#[cfg(all(feature = "tun", not(mobile)))]
#[path = "runtime_host/tun_desktop.rs"]
mod tun_runtime;
#[cfg(all(feature = "tun", mobile))]
#[path = "runtime_host/tun_mobile.rs"]
mod tun_runtime;
pub(crate) mod udp_direct;

use super::runtime_executor::NativeInstanceExecutor;
use bpf_relay::BpfRelayRuntime;
use event_journal::EventJournal;
#[cfg(feature = "tun")]
use magic_dns::MagicDnsRuntime;
use proxy_plane::ProxyPlaneRuntime;
use tc_nat::TcNatRuntime;
use tun_runtime::NativeTunRuntime;

pub(crate) struct NativeInstanceRuntimeHost {
    global_ctx: ArcGlobalCtx,
    operation: Arc<Mutex<()>>,
    cancel: CancellationToken,
    event_journal: EventJournal,
    tun: NativeTunRuntime,
    bpf_relay: BpfRelayRuntime,
    tc_nat: Arc<TcNatRuntime>,
    proxy_plane: ProxyPlaneRuntime,
    mesh_topology_guard: Mutex<Option<mesh_topology_bridge::MeshTopologyGuard>>,
    mesh_topology_task: Mutex<Option<tokio::task::JoinHandle<()>>>,
    executor: Option<Arc<NativeInstanceExecutor>>,
}

impl NativeInstanceRuntimeHost {
    #[cfg(test)]
    pub(crate) fn new(
        global_ctx: ArcGlobalCtx,
        #[cfg(feature = "tun")] shared_virtual_nic_registry: ArcSharedVirtualNicRegistry,
    ) -> Arc<Self> {
        Self::new_with_executor(
            global_ctx,
            #[cfg(feature = "tun")]
            shared_virtual_nic_registry,
            None,
        )
    }

    pub(super) fn new_with_executor(
        global_ctx: ArcGlobalCtx,
        #[cfg(feature = "tun")] shared_virtual_nic_registry: ArcSharedVirtualNicRegistry,
        executor: Option<Arc<NativeInstanceExecutor>>,
    ) -> Arc<Self> {
        let cancel = CancellationToken::new();
        let tun = NativeTunRuntime::new(
            global_ctx.clone(),
            cancel.clone(),
            #[cfg(feature = "tun")]
            shared_virtual_nic_registry,
        );
        let event_journal = EventJournal::new(&global_ctx);
        let bpf_relay = BpfRelayRuntime::new(global_ctx.clone(), cancel.clone());
        let tc_nat = Arc::new(TcNatRuntime::new(global_ctx.clone(), cancel.clone()));
        let proxy_plane =
            ProxyPlaneRuntime::new(global_ctx.clone(), cancel.clone(), tc_nat.clone());
        Arc::new(Self {
            global_ctx,
            event_journal,
            operation: Arc::new(Mutex::new(())),
            cancel,
            tun,
            bpf_relay,
            tc_nat,
            proxy_plane,
            mesh_topology_guard: Mutex::new(None),
            mesh_topology_task: Mutex::new(None),
            executor,
        })
    }

    async fn prepare_runtime(
        &self,
        packet_plane: Arc<CorePacketPlane>,
    ) -> anyhow::Result<Option<Arc<dyn DhcpHost>>> {
        self.event_journal.start(self.cancel.clone()).await;
        if let Err(err) = self.tun.prepare(packet_plane.clone()).await {
            if mesh_topology_bridge::is_local_proxy_instance(&self.global_ctx) {
                proxy_plane::notify_device_proxy_ready(Err(format!("TUN setup failed: {err:#}")));
            }
            return Err(err);
        }
        self.bpf_relay.start(packet_plane.clone()).await;
        self.tc_nat.start().await;
        self.proxy_plane.start(packet_plane.clone()).await?;
        if !mesh_topology_bridge::is_local_proxy_instance(&self.global_ctx) {
            let initial_exit_snap = packet_plane.remote_native_proxy_exit_snapshot().await;
            let (initial_exits, initial_withdrawals) =
                mesh_topology_bridge::convert_native_exit_snapshot(
                    self.global_ctx.get_id(),
                    &self.global_ctx.get_network_name(),
                    initial_exit_snap,
                );
            let initial = mesh_topology_bridge::collect_topology_from_ctx(
                &self.global_ctx,
                &[],
                &[],
                initial_exits.clone(),
                initial_withdrawals.clone(),
            );
            mesh_topology_bridge::register_packet_plane(
                self.global_ctx.get_id(),
                packet_plane.clone(),
            );
            *self.mesh_topology_guard.lock().await =
                Some(mesh_topology_bridge::register_guard(initial));

            let ctx = self.global_ctx.clone();
            let pp = packet_plane.clone();
            let cancel = self.cancel.clone();
            let mut events = self.global_ctx.subscribe();
            let mut native_exit_rx = pp.subscribe_remote_native_proxy_exits();
            let task = tokio::spawn(async move {
                let mut known_proxy_cidrs = std::collections::BTreeSet::<cidr::Ipv4Cidr>::new();
                let mut known_underlay_ips = std::collections::BTreeSet::<std::net::IpAddr>::new();
                let mut known_native_exits = initial_exits;
                let mut known_withdrawals = initial_withdrawals;
                let publish =
                    |ctx: &ArcGlobalCtx,
                     remote_v4: &std::collections::BTreeSet<cidr::Ipv4Cidr>,
                     remote_v6: &std::collections::BTreeSet<cidr::Ipv6Inet>,
                     underlay: &std::collections::BTreeSet<std::net::IpAddr>,
                     exits: &[mesh_topology_bridge::DiscoveredMeshExit],
                     withdrawals: &[vela_proto::peer_rpc::NativeProxyExitWithdrawal]| {
                        let mut extra_cidrs: Vec<cidr::IpCidr> =
                            remote_v4.iter().copied().map(cidr::IpCidr::V4).collect();
                        for r6 in remote_v6 {
                            if let Ok(c) = cidr::Ipv6Cidr::new(
                                r6.network().first_address(),
                                r6.network_length(),
                            ) {
                                extra_cidrs.push(cidr::IpCidr::V6(c));
                            }
                        }
                        let extra_ips: Vec<std::net::IpAddr> = underlay.iter().copied().collect();
                        mesh_topology_bridge::update(
                            mesh_topology_bridge::collect_topology_from_ctx(
                                ctx,
                                &extra_cidrs,
                                &extra_ips,
                                exits.to_vec(),
                                withdrawals.to_vec(),
                            ),
                        );
                    };

                // Initial remote route sync.
                if let Some(diff) = pp.proxy_cidr_diff(&known_proxy_cidrs).await {
                    known_proxy_cidrs.extend(diff.added);
                }
                let mut known_v6 = pp.public_ipv6_routes().await;
                publish(
                    &ctx,
                    &known_proxy_cidrs,
                    &known_v6,
                    &known_underlay_ips,
                    &known_native_exits,
                    &known_withdrawals,
                );

                loop {
                    tokio::select! {
                        _ = cancel.cancelled() => break,
                        res = async {
                            match native_exit_rx.as_mut() {
                                Some(rx) => rx.changed().await,
                                None => std::future::pending().await,
                            }
                        } => {
                            match res {
                                Ok(()) => {
                                    let snap = pp.remote_native_proxy_exit_snapshot().await;
                                    let (exits, withdrawals) =
                                        mesh_topology_bridge::convert_native_exit_snapshot(
                                            ctx.get_id(),
                                            &ctx.get_network_name(),
                                            snap,
                                        );
                                    known_native_exits = exits;
                                    known_withdrawals = withdrawals;
                                    publish(
                                        &ctx,
                                        &known_proxy_cidrs,
                                        &known_v6,
                                        &known_underlay_ips,
                                        &known_native_exits,
                                        &known_withdrawals,
                                    );
                                }
                                Err(_) => {
                                    native_exit_rx = None;
                                }
                            }
                        }
                        evt = events.recv() => {
                            let Ok(evt) = evt else { break; };
                            let mut changed = false;
                            match evt {
                                crate::common::global_ctx::GlobalCtxEvent::DhcpIpv4Changed(_, _)
                                | crate::common::global_ctx::GlobalCtxEvent::DhcpIpv6Changed(_, _)
                                | crate::common::global_ctx::GlobalCtxEvent::PublicIpv6Changed(_, _)
                                | crate::common::global_ctx::GlobalCtxEvent::TunDeviceReady(_) => {
                                    changed = true;
                                }
                                crate::common::global_ctx::GlobalCtxEvent::ProxyCidrsUpdated(added, removed) => {
                                    for c in added {
                                        known_proxy_cidrs.insert(c);
                                    }
                                    for c in removed {
                                        known_proxy_cidrs.remove(&c);
                                    }
                                    changed = true;
                                }
                                crate::common::global_ctx::GlobalCtxEvent::PublicIpv6RoutesUpdated(added, removed) => {
                                    for r in added {
                                        known_v6.insert(r);
                                    }
                                    for r in removed {
                                        known_v6.remove(&r);
                                    }
                                    changed = true;
                                }
                                crate::common::global_ctx::GlobalCtxEvent::PeerConnAdded(conn) => {
                                    if let Some(tunnel) = conn.tunnel.as_ref() {
                                        if let Some(remote) = tunnel.remote_addr.as_ref() {
                                            if let Ok(u) = url::Url::parse(&remote.url) {
                                                if let Some(host) = u.host_str() {
                                                    let trimmed = host.trim_start_matches('[').trim_end_matches(']');
                                                    if let Ok(ip) = trimmed.parse::<std::net::IpAddr>() {
                                                        known_underlay_ips.insert(ip);
                                                        changed = true;
                                                    }
                                                }
                                            }
                                        }
                                    }
                                }
                                _ => {}
                            }
                            if changed {
                                if let Some(diff) = pp.proxy_cidr_diff(&known_proxy_cidrs).await {
                                    for c in diff.added {
                                        known_proxy_cidrs.insert(c);
                                    }
                                    for c in diff.removed {
                                        known_proxy_cidrs.remove(&c);
                                    }
                                }
                                publish(
                                    &ctx,
                                    &known_proxy_cidrs,
                                    &known_v6,
                                    &known_underlay_ips,
                                    &known_native_exits,
                                    &known_withdrawals,
                                );
                            }
                        }
                    }
                }
            });
            *self.mesh_topology_task.lock().await = Some(task);
        }
        Ok(Some(
            self.tun.dhcp_host(self.operation.clone(), packet_plane),
        ))
    }

    async fn shutdown_runtime(&self) {
        self.cancel.cancel();
        let _operation = self.operation.lock().await;
        if let Some(task) = self.mesh_topology_task.lock().await.take() {
            task.abort();
        }
        self.mesh_topology_guard.lock().await.take();
        self.proxy_plane.shutdown().await;
        self.tc_nat.shutdown().await;
        self.bpf_relay.shutdown().await;
        self.event_journal.stop().await;
        self.tun.shutdown().await;
    }

    fn request_runtime_shutdown(&self) {
        self.cancel.cancel();
    }

    fn management_events_snapshot(&self) -> Vec<String> {
        self.event_journal.events()
    }

    #[cfg(feature = "web-client")]
    fn synchronize_global_ctx_config(
        &self,
        patch: &crate::proto::api::config::InstanceConfigPatch,
        config: &CoreInstanceRuntimeConfig,
    ) {
        if patch.hostname.is_some() {
            self.global_ctx.set_hostname(
                config
                    .peer
                    .runtime
                    .core
                    .node
                    .hostname
                    .clone()
                    .unwrap_or_default(),
            );
        }
        if patch.ipv4.is_some() && !config.services.dhcp_ipv4 {
            self.global_ctx
                .set_ipv4(crate::common::global_ctx::GlobalCtx::runtime_ipv4(
                    &config.peer,
                ));
        }
        if patch.ipv6.is_some() && !config.services.dhcp_ipv6 {
            self.global_ctx
                .set_ipv6(crate::common::global_ctx::GlobalCtx::runtime_ipv6(
                    &config.peer,
                ));
        }
        if patch.disable_relay_data.is_some() || patch.prefer_peer_relay.is_some() {
            self.global_ctx.set_flags(config.peer.flags.clone());
        }
    }

    pub(crate) fn subscribe_event(&self) -> crate::common::global_ctx::EventBusSubscriber {
        self.global_ctx.subscribe()
    }

    #[cfg(all(feature = "tun", mobile))]
    pub(crate) fn tun_enabled(&self) -> bool {
        !self.global_ctx.get_flags().no_tun
    }

    fn attach_runtime_tun_fd(&self, fd: i32) -> anyhow::Result<()> {
        self.tun.attach_fd(fd)
    }

    #[cfg(all(feature = "tun", mobile))]
    pub(crate) async fn attach_runtime_tun_fd_confirmed(
        &self,
        fd: std::os::fd::OwnedFd,
    ) -> anyhow::Result<()> {
        self.tun.attach_fd_confirmed(fd).await
    }

    #[cfg(all(feature = "tun", mobile))]
    pub(crate) async fn detach_runtime_tun_fd_confirmed(&self) -> anyhow::Result<()> {
        self.tun.detach_fd_confirmed().await
    }

    #[cfg(all(feature = "tun", mobile))]
    pub(crate) async fn replace_mobile_tun_fd_in_place(&self, fd: i32) -> anyhow::Result<bool> {
        self.tun.replace_mobile_tun_fd_in_place(fd).await
    }

    #[cfg(all(feature = "tun", mobile))]
    pub(crate) async fn current_mobile_tun_claims(
        &self,
    ) -> Option<crate::instance::shared_virtual_nic::SharedIfConfigClaims> {
        self.tun.current_mobile_tun_claims().await
    }

    #[cfg(all(feature = "tun", mobile))]
    pub(crate) async fn update_mobile_tun_claims_in_place(
        &self,
        claims: crate::instance::shared_virtual_nic::SharedIfConfigClaims,
    ) -> anyhow::Result<bool> {
        self.tun.update_mobile_tun_claims_in_place(claims).await
    }

    #[cfg(all(feature = "tun", mobile))]
    pub(crate) async fn attach_mobile_tun_fd(
        &self,
        fd: i32,
        replace_tun_fd: bool,
        claims: Option<crate::instance::shared_virtual_nic::SharedIfConfigClaims>,
    ) -> anyhow::Result<()> {
        self.tun.attach_mobile_fd(fd, replace_tun_fd, claims).await
    }

    #[cfg(all(feature = "tun", mobile))]
    pub(crate) async fn mobile_tun_claims(
        &self,
        packet_plane: &CorePacketPlane,
    ) -> (
        crate::instance::shared_virtual_nic::SharedIfConfigClaims,
        Option<crate::instance::shared_virtual_nic::SharedIfConfigClaims>,
        bool,
        bool,
        Vec<String>,
        Vec<String>,
    ) {
        let mut claims =
            crate::instance::virtual_nic::NicCtx::mobile_tun_claims(&self.global_ctx, packet_plane)
                .await;
        let proxy_enabled = self.proxy_plane.is_enabled();
        let proxy_dns = proxy_enabled && self.proxy_plane.hijack_port_53();
        let direct_bypass_cidrs = self.proxy_plane.direct_bypass_cidrs();
        let ipv6_disabled_by_proxy = direct_bypass_cidrs.iter().any(|c| {
            c.trim()
                .parse::<cidr::Ipv6Cidr>()
                .is_ok_and(|parsed| parsed.network_length() == 0)
        });
        if proxy_enabled {
            claims
                .ipv4_routes
                .insert(crate::instance::shared_virtual_nic::SharedIpv4Route::new(
                    std::net::Ipv4Addr::UNSPECIFIED,
                    0,
                    None,
                ));
            if !ipv6_disabled_by_proxy {
                claims.ipv6_routes.insert(
                    crate::instance::shared_virtual_nic::SharedIpv6Route::new(
                        std::net::Ipv6Addr::UNSPECIFIED,
                        0,
                        None,
                    ),
                );
            }
            if proxy_dns {
                claims.ipv4_routes.insert(
                    crate::instance::shared_virtual_nic::SharedIpv4Route::new(
                        std::net::Ipv4Addr::new(172, 19, 0, 2),
                        32,
                        None,
                    ),
                );
            }
            if claims.ipv6_addresses.is_empty() {
                if let Ok(v6_ula) = "fdfe:dcba:9876::1/126".parse() {
                    claims.ipv6_addresses.insert(v6_ula);
                }
            }
        }
        (
            claims,
            self.tun.current_mobile_tun_claims().await,
            cfg!(feature = "magic-dns")
                && self.global_ctx.get_flags().accept_dns
                && self.global_ctx.get_ipv4().is_some(),
            proxy_dns,
            direct_bypass_cidrs,
            self.proxy_plane.disallowed_applications(),
        )
    }

    fn install_packet_receiver(&self, receiver: HostPacketReceiver) -> anyhow::Result<()> {
        self.tun.install_packet_receiver(receiver)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::common::{
        config::TomlConfig,
        global_ctx::{GlobalCtx, GlobalCtxEvent},
    };

    fn runtime_host(global_ctx: ArcGlobalCtx) -> Arc<NativeInstanceRuntimeHost> {
        NativeInstanceRuntimeHost::new(
            global_ctx,
            #[cfg(feature = "tun")]
            Arc::new(tokio::sync::Mutex::new(
                crate::instance::shared_virtual_nic::SharedVirtualNicRegistry::new(),
            )),
        )
    }

    #[cfg(feature = "web-client")]
    fn runtime_config(config: &TomlConfig) -> CoreInstanceRuntimeConfig {
        let normalized = vela_core::instance::CoreInstanceConfig::from_toml(config).unwrap();
        CoreInstanceRuntimeConfig {
            services: normalized.connectivity.runtime,
            peer: Arc::new(normalized.peer.snapshot),
        }
    }

    #[test]
    fn runtime_host_owns_event_subscription_context() {
        let global_ctx = Arc::new(GlobalCtx::new(TomlConfig::default()));
        let runtime_host = runtime_host(global_ctx.clone());
        let mut events = runtime_host.subscribe_event();

        global_ctx.issue_event(GlobalCtxEvent::CredentialChanged);

        assert_eq!(
            events.try_recv().unwrap(),
            GlobalCtxEvent::CredentialChanged
        );
    }

    #[cfg(feature = "web-client")]
    #[test]
    fn runtime_host_synchronizes_normalized_config_without_management() {
        use vela_core::{config::toml::ConfigLoader as _, instance::InstanceRuntimeHost as _};

        let config = TomlConfig::default();
        config.set_hostname(Some("before".to_owned()));
        config.set_ipv4(Some("10.20.0.1/24".parse().unwrap()));
        config.set_ipv6(Some("fd00::1/64".parse().unwrap()));
        let global_ctx = Arc::new(GlobalCtx::new(config.clone()));
        let runtime_host = runtime_host(global_ctx.clone());

        assert_eq!(global_ctx.get_hostname(), "before");
        assert_eq!(global_ctx.get_ipv4(), Some("10.20.0.1/24".parse().unwrap()));
        assert_eq!(global_ctx.get_ipv6(), Some("fd00::1/64".parse().unwrap()));
        assert!(!global_ctx.get_flags().disable_relay_data);
        assert!(!global_ctx.get_flags().prefer_peer_relay);

        config.set_hostname(Some("after".to_owned()));
        config.set_ipv4(Some("10.20.0.2/24".parse().unwrap()));
        config.set_ipv6(Some("fd00::2/64".parse().unwrap()));
        let mut flags = config.get_flags();
        flags.disable_relay_data = true;
        flags.prefer_peer_relay = true;
        config.set_flags(flags);
        runtime_host.synchronize_config(
            &crate::proto::api::config::InstanceConfigPatch {
                hostname: Some("ignored-raw-hostname".to_owned()),
                ipv4: Some("10.99.0.1/24".parse::<cidr::Ipv4Inet>().unwrap().into()),
                ipv6: Some("fd99::1/64".parse::<cidr::Ipv6Inet>().unwrap().into()),
                disable_relay_data: Some(false),
                prefer_peer_relay: Some(false),
                ..Default::default()
            },
            &runtime_config(&config),
        );

        assert_eq!(global_ctx.get_hostname(), "after");
        assert_eq!(global_ctx.get_ipv4(), Some("10.20.0.2/24".parse().unwrap()));
        assert_eq!(global_ctx.get_ipv6(), Some("fd00::2/64".parse().unwrap()));
        assert!(global_ctx.get_flags().disable_relay_data);
        assert!(global_ctx.get_flags().prefer_peer_relay);
    }

    #[cfg(feature = "web-client")]
    #[test]
    fn runtime_host_preserves_dhcp_ipv4_during_config_synchronization() {
        use vela_core::{config::toml::ConfigLoader as _, instance::InstanceRuntimeHost as _};

        let config = TomlConfig::default();
        config.set_dhcp(true);
        let global_ctx = Arc::new(GlobalCtx::new(config.clone()));
        let runtime_host = runtime_host(global_ctx.clone());
        let lease = "10.20.0.7/24".parse().unwrap();
        global_ctx.set_ipv4(Some(lease));

        config.set_ipv4(None);
        runtime_host.synchronize_config(
            &crate::proto::api::config::InstanceConfigPatch {
                ipv4: Some("10.99.0.1/24".parse::<cidr::Ipv4Inet>().unwrap().into()),
                ..Default::default()
            },
            &runtime_config(&config),
        );

        assert_eq!(global_ctx.get_ipv4(), Some(lease));
    }
}
