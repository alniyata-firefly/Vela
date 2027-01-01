use std::io;

use clap::Command;
use clap_complete::{Generator, Shell};

mod arch;
mod gateway;
mod host_runtime;
pub mod instance;
mod vpn_portal;

pub mod common;
#[cfg(feature = "management")]
pub mod core;
#[cfg(feature = "upnp")]
pub(crate) mod igd_next;
pub mod proto;
#[cfg(feature = "management-rpc")]
pub mod rpc_service;
#[cfg(feature = "management")]
pub mod service_manager;
pub(crate) mod socket;
pub mod socket_protector;
pub mod tunnel;
pub mod utils;
#[cfg(feature = "web-client")]
pub mod web_client;

#[cfg(test)]
mod tests;

pub use socket::android_net::{
    AndroidPhysicalNetwork, list_android_physical_networks, set_android_physical_networks,
};

pub use instance::runtime_host::device_proxy_manager::{
    DesiredStandaloneSpec, DeviceProxyInstanceDriver, DeviceProxyManager, DeviceProxyManagerConfig,
    LOCAL_PROXY_INSTANCE_ID, PolicyApplyOutcome, compute_controller_scope,
    global_device_proxy_manager, init_global_device_proxy_manager_with_driver,
    notify_android_vpn_proxy_applied, purge_mesh_network_proxy_cache,
    resume_global_device_proxy_mobile_runtime, shutdown_global_device_proxy_manager,
    subscribe_device_proxy_state_changes, suspend_global_device_proxy_mobile_runtime,
    update_global_device_proxy_controller_scope,
};
#[cfg(feature = "management-rpc")]
pub use instance::runtime_host::device_proxy_manager::{
    NativeDeviceProxyInstanceDriver, init_global_device_proxy_manager,
};
pub use instance::runtime_host::mesh_topology_bridge::DiscoveredMeshExit;

/// Subscribe to process-wide mesh topology & discovered native exit changes.
pub fn subscribe_mesh_topology_changes() -> tokio::sync::watch::Receiver<u64> {
    instance::runtime_host::mesh_topology_bridge::subscribe()
}

/// Snapshot of currently active OSPF-discovered mesh native exits across running mesh instances.
pub fn discovered_mesh_native_exits() -> Vec<vela_routing::OutboundEndpointSpec> {
    instance::runtime_host::mesh_topology_bridge::discovered_native_exits()
}

/// Snapshot of local native L3 exit enforcement reports for heartbeat reporting and diagnostics.
pub fn exit_enforcement_reports() -> Vec<vela_proto::web::ExitEnforcementReport> {
    instance::runtime_host::proxy_plane::exit_enforcement_reports()
}

/// Configure process-wide proxy state directory and stable machine identity for exit service IDs
/// and persisted self-managed exit generation/withdrawal tracking.
pub fn set_proxy_host_identity(
    state_dir: Option<std::path::PathBuf>,
    machine_id: Option<uuid::Uuid>,
) {
    instance::runtime_host::proxy_plane::set_proxy_host_identity(state_dir, machine_id);
}

pub const VERSION: &str = common::constants::EASYTIER_VERSION;
rust_i18n::i18n!("locales", fallback = "en");

#[derive(clap::ValueEnum, Debug, Clone, PartialEq)]
pub enum ShellType {
    Bash,
    Elvish,
    Fish,
    Powershell,
    Zsh,
    Nu,
}

impl ShellType {
    pub fn to_shell(&self) -> Option<Shell> {
        match self {
            ShellType::Bash => Some(Shell::Bash),
            ShellType::Elvish => Some(Shell::Elvish),
            ShellType::Fish => Some(Shell::Fish),
            ShellType::Powershell => Some(Shell::PowerShell),
            ShellType::Zsh => Some(Shell::Zsh),
            ShellType::Nu => None,
        }
    }
}

pub fn print_completions<G: Generator>(generator: G, cmd: &mut Command, bin_name: &str) {
    clap_complete::generate(generator, cmd, bin_name, &mut io::stdout());
}

/// Flush DNS connection pools, DNS wire response caches, and proxy server IP caches
/// when the underlying physical network changes (e.g. Android Wi-Fi <-> 5G handoff).
pub fn invalidate_network_caches() {
    vela_routing::dns::invalidate_all_dns_router_caches();
    instance::runtime_host::dns_upstream::invalidate_all_dns_pools();
    #[cfg(feature = "proxy-compat")]
    vela_proxy_compat::transport::invalidate_network_caches();
    #[cfg(feature = "reality")]
    vela_reality::notify_underlay_network_changed();
}

/// Update dynamic underlying physical interface MTU (for mobile 5G / 464XLAT UDP PMTUD),
/// optional platform-discovered physical DNS servers (Android `LinkProperties.dnsServers`),
/// and optionally flush stale network pools/caches on physical network handoff.
pub fn on_network_changed(
    flush_caches: bool,
    physical_mtu: Option<u32>,
    dns_servers: Option<Vec<String>>,
) {
    instance::runtime_host::udp_direct::set_underlying_physical_mtu(physical_mtu);
    if let Some(raw_servers) = dns_servers {
        let mut parsed = Vec::with_capacity(raw_servers.len());
        for raw in raw_servers {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                continue;
            }
            if let Ok(sock) = trimmed.parse::<std::net::SocketAddr>() {
                if !parsed.contains(&sock) {
                    parsed.push(sock);
                }
            } else if let Ok(ip) = trimmed
                .trim_start_matches('[')
                .trim_end_matches(']')
                .parse::<std::net::IpAddr>()
            {
                let sock = std::net::SocketAddr::new(ip, 53);
                if !parsed.contains(&sock) {
                    parsed.push(sock);
                }
            }
        }
        instance::runtime_host::dns_upstream::set_platform_system_nameservers(parsed);
    }
    if flush_caches {
        invalidate_network_caches();
    }
}

/// Synchronize the active TUN MTU into the userspace `CompatNetStack` (e.g. MTU 9000 in pure
/// mobile proxy mode vs <= 1300 in dual-plane Mesh + Proxy mode).
pub fn set_compat_tun_mtu(mtu: Option<u32>) {
    #[cfg(feature = "proxy-compat")]
    vela_proxy_compat::stack::set_global_tun_mtu(mtu.map(|m| m as usize));
    #[cfg(not(feature = "proxy-compat"))]
    let _ = mtu;
}

/// Generate a fresh REALITY X25519 keypair + 8-byte hex short_id for self-managed native proxy exits.
pub fn generate_reality_keypair() -> Option<(String, String, String)> {
    #[cfg(feature = "reality")]
    {
        let kp = vela_reality::RealityKeypair::generate();
        Some((kp.private_key_b64(), kp.public_key_b64(), kp.short_id_hex()))
    }
    #[cfg(not(feature = "reality"))]
    {
        None
    }
}

pub fn print_nushell_completions(cmd: &mut Command, bin_name: &str) {
    clap_complete::generate(
        clap_complete_nushell::Nushell,
        cmd,
        bin_name,
        &mut io::stdout(),
    );
}
