//! Process-wide lock-free Mesh topology bridge connecting active Mesh instances into
//! the local Proxy `PolicyRouter`, unified `DnsRouter`, Android `setHttpProxy` bypass list,
//! and Linux eBPF dataplane without restarting or coupling instance lifecycles.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use arc_swap::ArcSwap;
use cidr::{IpCidr, Ipv4Cidr, Ipv6Cidr};
use once_cell::sync::Lazy;
use parking_lot::RwLock;
use tokio::sync::watch;
use uuid::Uuid;
use vela_proto::peer_rpc::NativeProxyExitWithdrawal;
use vela_routing::{NativeL3OutboundConfig, OutboundEndpointSpec, OutboundKind};

use crate::common::config::ConfigLoader as _;
use crate::common::global_ctx::ArcGlobalCtx;

/// Well-known local proxy standalone instance ID (`vela-gui` `LOCAL_PROXY_INSTANCE_ID`).
pub(crate) const LOCAL_PROXY_INSTANCE_ID_STR: &str = "00000000-0000-4000-8000-000000000001";

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DiscoveredMeshExit {
    pub spec: OutboundEndpointSpec,
    pub ad_generation: u64,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct MeshInstanceTopology {
    pub instance_id: Uuid,
    pub network_name: String,
    pub virtual_cidrs: Vec<IpCidr>,
    pub proxy_cidrs: Vec<IpCidr>,
    pub underlay_ips: Vec<IpAddr>,
    pub underlay_domains: Vec<String>,
    pub magic_dns_zones: Vec<String>,
    pub native_proxy_exits: Vec<DiscoveredMeshExit>,
    pub withdrawn_native_exits: Vec<NativeProxyExitWithdrawal>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct AggregatedMeshTopology {
    pub revision: u64,
    pub has_running_mesh_instance: bool,
    pub mesh_cidrs: Vec<IpCidr>,
    pub underlay_ips: Vec<IpAddr>,
    pub underlay_domains: Vec<String>,
    pub magic_dns_zones: Vec<String>,
    /// Android `VpnService.Builder.setHttpProxy` wildcard exclusion patterns derived from all
    /// active Mesh CIDRs, `proxy_cidrs`, and MagicDNS zones.
    pub http_proxy_bypass_patterns: Vec<String>,
    pub native_proxy_exits: Vec<DiscoveredMeshExit>,
    pub withdrawn_native_exits: Vec<NativeProxyExitWithdrawal>,
}

static NEXT_REVISION: AtomicU64 = AtomicU64::new(1);
static INSTANCES: Lazy<RwLock<HashMap<Uuid, MeshInstanceTopology>>> =
    Lazy::new(|| RwLock::new(HashMap::new()));
static PACKET_PLANES: Lazy<RwLock<HashMap<Uuid, Arc<vela_core::instance::CorePacketPlane>>>> =
    Lazy::new(|| RwLock::new(HashMap::new()));
static AGGREGATED: Lazy<ArcSwap<AggregatedMeshTopology>> =
    Lazy::new(|| ArcSwap::from_pointee(AggregatedMeshTopology::default()));
static REBUILD_LOCK: Lazy<parking_lot::Mutex<()>> = Lazy::new(|| parking_lot::Mutex::new(()));
static CHANGE_TX: Lazy<watch::Sender<u64>> = Lazy::new(|| {
    let (tx, _rx) = watch::channel(0u64);
    tx
});

pub(crate) struct MeshTopologyGuard {
    instance_id: Uuid,
}

impl Drop for MeshTopologyGuard {
    fn drop(&mut self) {
        unregister(self.instance_id);
    }
}

/// Returns `true` when `global_ctx` represents the standalone local proxy plane instance
/// rather than a Mesh network instance.
pub(crate) fn is_local_proxy_instance(global_ctx: &ArcGlobalCtx) -> bool {
    let id_str = global_ctx.get_id().to_string();
    if id_str.eq_ignore_ascii_case(LOCAL_PROXY_INSTANCE_ID_STR) {
        return true;
    }
    let name = global_ctx.get_network_name().to_ascii_lowercase();
    name == "vela-local-proxy" || name.starts_with("vela-proxy")
}

/// Convert an OSPF `NativeExitRouteSnapshot` from one mesh instance into normalized
/// `DiscoveredMeshExit` specs and persistent `NativeProxyExitWithdrawal` tombstones.
pub(crate) fn convert_native_exit_snapshot(
    instance_id: Uuid,
    network_name: &str,
    snap: vela_core::instance::NativeExitRouteSnapshot,
) -> (Vec<DiscoveredMeshExit>, Vec<NativeProxyExitWithdrawal>) {
    let source_network_id = instance_id.to_string();
    let mut exits = Vec::with_capacity(snap.exits.len());
    for (peer_id, hostname, ad) in snap.exits {
        let public_key = ad.reality_public_key.trim().to_owned();
        if public_key.is_empty() {
            continue;
        }
        let public_endpoints: Vec<String> = ad
            .public_endpoints
            .into_iter()
            .map(|ep| ep.trim().to_owned())
            .filter(|ep| !ep.is_empty())
            .collect();
        if public_endpoints.is_empty() {
            continue;
        }
        let service_id = if !ad.service_id.trim().is_empty() {
            ad.service_id.trim().to_owned()
        } else {
            // Stable fallback derived from network_id + reality_public_key (never random peer_id).
            format!("native:{source_network_id}:{public_key}")
        };
        let display_name = if !ad.display_name.trim().is_empty() {
            ad.display_name.trim().to_owned()
        } else if !hostname.trim().is_empty() {
            hostname.trim().to_owned()
        } else if !ad.region.trim().is_empty() {
            format!("Native Exit ({})", ad.region.trim())
        } else {
            service_id.clone()
        };
        let sni = if ad.reality_sni.trim().is_empty() {
            "www.microsoft.com".to_owned()
        } else {
            ad.reality_sni.trim().to_owned()
        };
        let listen_port = u16::try_from(ad.reality_listen_port)
            .ok()
            .filter(|&p| p > 0)
            .unwrap_or(443);
        let parallel_lanes = if ad.parallel_lanes == 0 {
            2
        } else {
            ad.parallel_lanes.clamp(1, 8)
        };
        let spec = OutboundEndpointSpec {
            id: service_id,
            name: display_name,
            kind: OutboundKind::VelaNative,
            region: ad.region.trim().to_owned(),
            tags: vec!["vela-native".to_owned(), "mesh-discovered".to_owned()],
            native_peer_ip: None,
            native_member_id: Some(peer_id.to_string()),
            source_network_id: Some(source_network_id.clone()),
            source_network_name: Some(network_name.to_owned()),
            native_l3: Some(NativeL3OutboundConfig {
                public_endpoints,
                reality_public_key: public_key,
                reality_short_id: ad.reality_short_id.trim().to_owned(),
                reality_sni: sni,
                reality_listen_port: listen_port,
                parallel_lanes,
                fingerprint: None,
            }),
            external: None,
            weight: 1,
            enabled: true,
        };
        exits.push(DiscoveredMeshExit {
            spec,
            ad_generation: ad.ad_generation,
        });
    }
    exits.sort_by(|left, right| {
        left.spec
            .id
            .cmp(&right.spec.id)
            .then_with(|| right.ad_generation.cmp(&left.ad_generation))
    });
    let mut withdrawals: Vec<NativeProxyExitWithdrawal> = snap
        .withdrawals
        .into_iter()
        .filter(|w| !w.service_id.trim().is_empty() && w.withdrawn_generation > 0)
        .collect();
    withdrawals.sort_by(|left, right| {
        left.service_id
            .cmp(&right.service_id)
            .then_with(|| left.withdrawn_generation.cmp(&right.withdrawn_generation))
    });
    (exits, withdrawals)
}

/// Collect current topology facts from a Mesh instance's `GlobalCtx` plus optional remote routes
/// and OSPF-discovered native exits / withdrawals.
pub(crate) fn collect_topology_from_ctx(
    global_ctx: &ArcGlobalCtx,
    extra_proxy_cidrs: &[IpCidr],
    extra_underlay_ips: &[IpAddr],
    native_proxy_exits: Vec<DiscoveredMeshExit>,
    withdrawn_native_exits: Vec<NativeProxyExitWithdrawal>,
) -> MeshInstanceTopology {
    let mut virtual_cidrs = Vec::new();
    if let Some(v4) = global_ctx
        .get_ipv4()
        .or_else(|| global_ctx.config.get_ipv4())
    {
        if let Ok(c) = Ipv4Cidr::new(v4.network().first_address(), v4.network_length()) {
            virtual_cidrs.push(IpCidr::V4(c));
        }
    }
    if let Some(v6) = global_ctx
        .get_ipv6()
        .or_else(|| global_ctx.config.get_ipv6())
    {
        if let Ok(c) = Ipv6Cidr::new(v6.network().first_address(), v6.network_length()) {
            virtual_cidrs.push(IpCidr::V6(c));
        }
    }

    let mut proxy_cidrs = Vec::new();
    for pc in global_ctx.config.get_proxy_cidrs() {
        proxy_cidrs.push(IpCidr::V4(pc.cidr));
        if let Some(mapped) = pc.mapped_cidr {
            proxy_cidrs.push(IpCidr::V4(mapped));
        }
    }
    proxy_cidrs.extend_from_slice(extra_proxy_cidrs);

    let mut underlay_ips = Vec::new();
    let mut underlay_domains = Vec::new();
    for peer in global_ctx.config.get_peers() {
        if let Some(host) = peer.uri.host_str() {
            let trimmed = host.trim().trim_start_matches('[').trim_end_matches(']');
            if let Ok(ip) = trimmed.parse::<IpAddr>() {
                underlay_ips.push(ip);
            } else if !trimmed.is_empty() {
                underlay_domains.push(trimmed.to_ascii_lowercase());
            }
        }
    }
    underlay_ips.extend_from_slice(extra_underlay_ips);

    let mut magic_dns_zones = vec!["et.net".to_owned(), "vela".to_owned()];
    #[allow(deprecated)]
    let custom_zone = global_ctx.get_flags().tld_dns_zone;
    let custom_zone = custom_zone
        .trim()
        .trim_end_matches('.')
        .to_ascii_lowercase();
    if !custom_zone.is_empty() && !magic_dns_zones.contains(&custom_zone) {
        magic_dns_zones.push(custom_zone);
    }

    MeshInstanceTopology {
        instance_id: global_ctx.get_id(),
        network_name: global_ctx.get_network_name(),
        virtual_cidrs,
        proxy_cidrs,
        underlay_ips,
        underlay_domains,
        magic_dns_zones,
        native_proxy_exits,
        withdrawn_native_exits,
    }
}

pub(crate) fn register_guard(entry: MeshInstanceTopology) -> MeshTopologyGuard {
    let instance_id = entry.instance_id;
    update(entry);
    MeshTopologyGuard { instance_id }
}

pub(crate) fn update(entry: MeshInstanceTopology) {
    let changed = {
        let mut guard = INSTANCES.write();
        match guard.get(&entry.instance_id) {
            Some(existing) if *existing == entry => false,
            _ => {
                guard.insert(entry.instance_id, entry);
                true
            }
        }
    };
    if changed {
        rebuild_aggregated();
    }
}

pub(crate) fn register_packet_plane(
    instance_id: Uuid,
    packet_plane: Arc<vela_core::instance::CorePacketPlane>,
) {
    PACKET_PLANES.write().insert(instance_id, packet_plane);
}

#[cfg_attr(
    not(all(feature = "proxy-compat", feature = "smoltcp")),
    allow(dead_code)
)]
pub(crate) fn find_mesh_packet_plane(
    dst_ip: IpAddr,
) -> Option<Arc<vela_core::instance::CorePacketPlane>> {
    let mut candidates: Vec<(u8, Uuid)> = {
        let guard = INSTANCES.read();
        guard
            .values()
            .filter_map(|t| {
                let prefix_len = t
                    .virtual_cidrs
                    .iter()
                    .chain(t.proxy_cidrs.iter())
                    .filter(|c| c.contains(&dst_ip))
                    .map(|c| c.network_length())
                    .max()?;
                Some((prefix_len, t.instance_id))
            })
            .collect()
    };
    if candidates.is_empty() {
        return None;
    }
    candidates.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));
    let planes = PACKET_PLANES.read();
    for (_, inst_id) in candidates {
        if let Some(plane) = planes.get(&inst_id) {
            return Some(plane.clone());
        }
    }
    None
}

pub(crate) fn unregister(instance_id: Uuid) {
    PACKET_PLANES.write().remove(&instance_id);
    let removed = INSTANCES.write().remove(&instance_id).is_some();
    if removed {
        rebuild_aggregated();
    }
}

pub(crate) fn snapshot() -> Arc<AggregatedMeshTopology> {
    AGGREGATED.load_full()
}

pub(crate) fn subscribe() -> watch::Receiver<u64> {
    CHANGE_TX.subscribe()
}

pub(crate) fn discovered_native_exits() -> Vec<OutboundEndpointSpec> {
    snapshot()
        .native_proxy_exits
        .iter()
        .map(|entry| entry.spec.clone())
        .collect()
}

fn rebuild_aggregated() {
    // Serialize read-of-INSTANCES + store-of-AGGREGATED so concurrent updates/unregisters
    // can never overwrite a newer aggregated snapshot with an older one.
    let _rebuild_guard = REBUILD_LOCK.lock();
    let entries: Vec<MeshInstanceTopology> = {
        let guard = INSTANCES.read();
        guard.values().cloned().collect()
    };

    let has_running_mesh_instance = !entries.is_empty();
    let mut mesh_cidrs = Vec::new();
    let mut seen_cidrs = BTreeSet::new();
    let mut underlay_ips = Vec::new();
    let mut seen_ips = BTreeSet::new();
    let mut underlay_domains = BTreeSet::new();
    let mut magic_dns_zones = BTreeSet::new();
    let mut bypass_patterns = BTreeSet::new();
    let mut native_exits_map: BTreeMap<(Option<String>, String), DiscoveredMeshExit> =
        BTreeMap::new();
    let mut withdrawals_map: BTreeMap<String, NativeProxyExitWithdrawal> = BTreeMap::new();

    for entry in entries {
        for c in entry.virtual_cidrs.into_iter().chain(entry.proxy_cidrs) {
            if seen_cidrs.insert(c.to_string()) {
                for pat in cidr_to_http_proxy_bypass_patterns(c) {
                    bypass_patterns.insert(pat);
                }
                mesh_cidrs.push(c);
            }
        }
        for ip in entry.underlay_ips {
            if seen_ips.insert(ip) {
                underlay_ips.push(ip);
            }
        }
        for d in entry.underlay_domains {
            let norm = d.trim().trim_end_matches('.').to_ascii_lowercase();
            if !norm.is_empty() {
                underlay_domains.insert(norm);
            }
        }
        for z in entry.magic_dns_zones {
            let norm = z.trim().trim_end_matches('.').to_ascii_lowercase();
            if !norm.is_empty() {
                bypass_patterns.insert(format!("*.{norm}"));
                magic_dns_zones.insert(norm);
            }
        }
        for exit in entry.native_proxy_exits {
            let key = (exit.spec.source_network_id.clone(), exit.spec.id.clone());
            match native_exits_map.get(&key) {
                Some(existing) if existing.ad_generation > exit.ad_generation => {}
                _ => {
                    native_exits_map.insert(key, exit);
                }
            }
        }
        for withdrawal in entry.withdrawn_native_exits {
            match withdrawals_map.get(&withdrawal.service_id) {
                Some(existing)
                    if existing.withdrawn_generation > withdrawal.withdrawn_generation => {}
                _ => {
                    withdrawals_map.insert(withdrawal.service_id.clone(), withdrawal);
                }
            }
        }
    }

    let revision = NEXT_REVISION.fetch_add(1, Ordering::AcqRel);
    let next = AggregatedMeshTopology {
        revision,
        has_running_mesh_instance,
        mesh_cidrs,
        underlay_ips,
        underlay_domains: underlay_domains.into_iter().collect(),
        magic_dns_zones: magic_dns_zones.into_iter().collect(),
        http_proxy_bypass_patterns: bypass_patterns.into_iter().collect(),
        native_proxy_exits: native_exits_map.into_values().collect(),
        withdrawn_native_exits: withdrawals_map.into_values().collect(),
    };
    AGGREGATED.store(Arc::new(next));
    let _ = CHANGE_TX.send(revision);
}

/// Convert an `IpCidr` into Android `ProxyInfo` wildcard bypass patterns (bounded to avoid
/// bloating `ProxyInfo` exclusion lists while accurately covering Mesh virtual & routed subnets).
pub(crate) fn cidr_to_http_proxy_bypass_patterns(cidr: IpCidr) -> Vec<String> {
    let mut out = Vec::new();
    match cidr {
        IpCidr::V4(v4) => {
            let len = v4.network_length();
            let o = v4.first_address().octets();
            if len == 0 {
                return out;
            }
            if len <= 8 {
                let count = 1u32 << (8 - len);
                if count <= 8 {
                    for delta in 0..count {
                        out.push(format!("{}.*", u32::from(o[0]) + delta));
                    }
                }
            } else if len <= 16 {
                let count = 1u32 << (16 - len);
                if count <= 16 {
                    let base = (u32::from(o[0]) << 8) | u32::from(o[1]);
                    for delta in 0..count {
                        let cur = base + delta;
                        out.push(format!("{}.{}.*", (cur >> 8) & 0xff, cur & 0xff));
                    }
                }
            } else if len <= 24 {
                let count = 1u32 << (24 - len);
                if count <= 16 {
                    let base = (u32::from(o[0]) << 16) | (u32::from(o[1]) << 8) | u32::from(o[2]);
                    for delta in 0..count {
                        let cur = base + delta;
                        out.push(format!(
                            "{}.{}.{}.*",
                            (cur >> 16) & 0xff,
                            (cur >> 8) & 0xff,
                            cur & 0xff
                        ));
                    }
                }
            } else if len == 32 {
                out.push(Ipv4Addr::from(o).to_string());
            } else {
                let count = 1u32 << (32 - len);
                if count <= 16 {
                    let base = u32::from(v4.first_address());
                    for delta in 0..count {
                        out.push(Ipv4Addr::from(base + delta).to_string());
                    }
                } else {
                    out.push(format!("{}.{}.{}.*", o[0], o[1], o[2]));
                }
            }
        }
        IpCidr::V6(_) => {
            // Android AOSP ProxyUtils.EXCL_REGEX forbids ':' in exclusion list entries;
            // emitting any IPv6 literal/pattern invalidates the entire ProxyInfo.
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cidr_patterns_cover_slash23_and_slash32_cleanly() {
        let p23 = cidr_to_http_proxy_bypass_patterns("10.0.2.0/23".parse().unwrap());
        assert_eq!(p23, vec!["10.0.2.*", "10.0.3.*"]);

        let p24 = cidr_to_http_proxy_bypass_patterns("10.126.126.0/24".parse().unwrap());
        assert_eq!(p24, vec!["10.126.126.*"]);

        let p32 = cidr_to_http_proxy_bypass_patterns("192.0.2.9/32".parse().unwrap());
        assert_eq!(p32, vec!["192.0.2.9"]);

        // IPv6 CIDRs must produce empty patterns because AOSP ProxyUtils.EXCL_REGEX forbids ':'.
        for v6 in [
            "fd00:10::/64",
            "2001:db8:1::/48",
            "2001:db8::1/128",
            "fc00::/7",
            "::/0",
        ] {
            assert!(
                cidr_to_http_proxy_bypass_patterns(v6.parse().unwrap()).is_empty(),
                "IPv6 CIDR {v6} must not emit ProxyInfo exclusion patterns"
            );
        }
    }

    #[tokio::test]
    async fn find_mesh_packet_plane_uses_longest_prefix_match() {
        use crate::{
            common::global_ctx::tests::get_mock_global_ctx,
            instance::{
                composition::{NativeCoreInstance, runtime_core_host_adapters},
                config::test_core_instance_config,
            },
        };
        use tokio::sync::mpsc;
        use vela_core::{
            host::packet::{HostPacket, HostPacketChannelSink},
            process_runtime::CoreProcessRuntime,
        };

        let make_plane = || {
            let global_ctx = get_mock_global_ctx();
            let (tx, _rx) = mpsc::channel::<HostPacket>(1);
            let core = NativeCoreInstance::new(
                test_core_instance_config(&global_ctx),
                runtime_core_host_adapters(
                    global_ctx,
                    CoreProcessRuntime::new(),
                    Arc::new(HostPacketChannelSink::new(tx)),
                ),
            )
            .unwrap();
            core.packet_plane()
        };

        let broad_id = Uuid::new_v4();
        let specific_id = Uuid::new_v4();
        let broad_plane = make_plane();
        let specific_plane = make_plane();

        register_packet_plane(broad_id, broad_plane.clone());
        register_packet_plane(specific_id, specific_plane.clone());
        let _broad_guard = register_guard(MeshInstanceTopology {
            instance_id: broad_id,
            network_name: "broad".to_owned(),
            virtual_cidrs: vec!["10.251.0.0/16".parse().unwrap()],
            proxy_cidrs: vec!["0.0.0.0/0".parse().unwrap(), "fd77::/16".parse().unwrap()],
            ..Default::default()
        });
        let _specific_guard = register_guard(MeshInstanceTopology {
            instance_id: specific_id,
            network_name: "specific".to_owned(),
            virtual_cidrs: vec!["10.251.42.0/24".parse().unwrap()],
            proxy_cidrs: vec!["fd77:42::/64".parse().unwrap()],
            ..Default::default()
        });

        let hit_specific_v4 = find_mesh_packet_plane("10.251.42.9".parse().unwrap()).unwrap();
        assert!(Arc::ptr_eq(&hit_specific_v4, &specific_plane));

        let hit_broad_v4 = find_mesh_packet_plane("10.251.99.1".parse().unwrap()).unwrap();
        assert!(Arc::ptr_eq(&hit_broad_v4, &broad_plane));

        let hit_specific_v6 = find_mesh_packet_plane("fd77:42::5".parse().unwrap()).unwrap();
        assert!(Arc::ptr_eq(&hit_specific_v6, &specific_plane));

        let hit_broad_v6 = find_mesh_packet_plane("fd77:99::5".parse().unwrap()).unwrap();
        assert!(Arc::ptr_eq(&hit_broad_v6, &broad_plane));
    }

    #[test]
    fn bridge_aggregates_and_cleans_up_on_guard_drop() {
        let id = Uuid::new_v4();
        let sub = subscribe();
        let unique_cidr: IpCidr = "10.244.244.0/24".parse().unwrap();
        {
            let _guard = register_guard(MeshInstanceTopology {
                instance_id: id,
                network_name: "home-mesh".to_owned(),
                virtual_cidrs: vec![unique_cidr],
                proxy_cidrs: vec!["10.0.2.0/23".parse().unwrap()],
                underlay_ips: vec!["203.0.113.10".parse().unwrap()],
                underlay_domains: vec!["ctrl.example.com".to_owned()],
                magic_dns_zones: vec!["home.arpa".to_owned()],
                native_proxy_exits: Vec::new(),
                withdrawn_native_exits: Vec::new(),
            });
            let snap = snapshot();
            assert!(snap.has_running_mesh_instance);
            assert!(snap.mesh_cidrs.contains(&unique_cidr));
            assert!(snap.mesh_cidrs.contains(&"10.0.2.0/23".parse().unwrap()));
            assert!(snap.underlay_ips.contains(&"203.0.113.10".parse().unwrap()));
            assert!(
                snap.http_proxy_bypass_patterns
                    .contains(&"10.0.2.*".to_owned())
            );
            assert!(
                snap.http_proxy_bypass_patterns
                    .contains(&"10.0.3.*".to_owned())
            );
            assert!(
                snap.http_proxy_bypass_patterns
                    .contains(&"*.home.arpa".to_owned())
            );
            assert!(sub.has_changed().unwrap_or(false));
        }
        let after = snapshot();
        assert!(!after.mesh_cidrs.contains(&unique_cidr));
    }

    #[test]
    fn native_exit_snapshot_conversion_and_aggregation() {
        let net_id = Uuid::new_v4();
        let snap = vela_core::instance::NativeExitRouteSnapshot {
            exits: vec![
                (
                    1001,
                    "hk-host".to_owned(),
                    vela_proto::peer_rpc::NativeProxyExitAd {
                        public_endpoints: vec!["203.0.113.5:443".to_owned()],
                        reality_public_key: "pub-hk-1".to_owned(),
                        reality_short_id: "01020304".to_owned(),
                        reality_sni: "www.microsoft.com".to_owned(),
                        reality_listen_port: 443,
                        parallel_lanes: 4,
                        region: "HK".to_owned(),
                        display_name: "HK Exit".to_owned(),
                        service_id: "native:bridge-unit-hk".to_owned(),
                        ad_generation: 50,
                    },
                ),
                (
                    1002,
                    "invalid-empty".to_owned(),
                    vela_proto::peer_rpc::NativeProxyExitAd {
                        public_endpoints: Vec::new(),
                        reality_public_key: "pub-ignored".to_owned(),
                        ..Default::default()
                    },
                ),
            ],
            withdrawals: vec![NativeProxyExitWithdrawal {
                service_id: "native:old-jp".to_owned(),
                withdrawn_generation: 77,
                withdrawn_unix_ms: 1_700_000_000_000,
            }],
        };

        let (exits, withdrawals) = convert_native_exit_snapshot(net_id, "office-mesh", snap);
        assert_eq!(exits.len(), 1);
        assert_eq!(exits[0].spec.id, "native:bridge-unit-hk");
        assert_eq!(exits[0].spec.name, "HK Exit");
        assert_eq!(
            exits[0].spec.source_network_id.as_deref(),
            Some(net_id.to_string().as_str())
        );
        assert_eq!(
            exits[0].spec.source_network_name.as_deref(),
            Some("office-mesh")
        );
        assert_eq!(exits[0].ad_generation, 50);
        assert_eq!(withdrawals.len(), 1);
        assert_eq!(withdrawals[0].service_id, "native:old-jp");

        let _guard = register_guard(MeshInstanceTopology {
            instance_id: net_id,
            network_name: "office-mesh".to_owned(),
            native_proxy_exits: exits,
            withdrawn_native_exits: withdrawals,
            ..Default::default()
        });
        let agg = snapshot();
        assert!(
            agg.native_proxy_exits
                .iter()
                .any(|e| e.spec.id == "native:bridge-unit-hk" && e.ad_generation == 50)
        );
        assert!(
            agg.withdrawn_native_exits
                .iter()
                .any(|w| w.service_id == "native:old-jp" && w.withdrawn_generation == 77)
        );
    }
}
