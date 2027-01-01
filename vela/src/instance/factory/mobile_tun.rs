#[cfg(any(mobile, test))]
use std::collections::BTreeSet;

#[cfg(mobile)]
use super::{NativeInstanceManager, NativeInstanceRuntimeHost};
#[cfg(any(mobile, test))]
use crate::instance::shared_virtual_nic::{
    SharedIfConfig, SharedIfConfigClaims, SharedIfConfigConflict, SharedIpv4Route,
};
#[cfg(mobile)]
use vela_core::instance::CoreInstanceState;

#[derive(Clone, Debug, Default, serde::Serialize)]
pub struct MobileTunConfig {
    pub instance_ids: Vec<uuid::Uuid>,
    pub addresses: Vec<String>,
    pub routes: Vec<String>,
    pub excluded_routes: Vec<String>,
    /// Pre-subtracted routes (`routes \ excluded_routes`) for Android 7~12 (API < 33)
    /// where `VpnService.Builder.excludeRoute()` is unavailable.
    pub legacy_routes: Vec<String>,
    pub disallowed_applications: Vec<String>,
    /// Dynamic Android `VpnService.Builder.setHttpProxy` bypass patterns derived from all active
    /// Mesh virtual CIDRs, `proxy_cidrs`, and MagicDNS zones so dual-open keeps `setHttpProxy` fast.
    pub http_proxy_bypass_patterns: Vec<String>,
    pub dns: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub effective_mtu: Option<u32>,
    pub rejected: Vec<MobileTunMemberError>,
}

/// Subtract `excluded` IPv4 CIDRs from `included` IPv4 CIDRs.
pub fn subtract_ipv4_cidrs(
    included: &[cidr::Ipv4Cidr],
    excluded: &[cidr::Ipv4Cidr],
) -> Vec<cidr::Ipv4Cidr> {
    let mut current: Vec<(u32, u8)> = included
        .iter()
        .map(|c| (u32::from(c.first_address()), c.network_length()))
        .collect();
    for ex in excluded {
        let ex_net = u32::from(ex.first_address());
        let ex_len = ex.network_length();
        let mut next = Vec::with_capacity(current.len());
        for (net, len) in current {
            subtract_v4_one(net, len, ex_net, ex_len, &mut next);
        }
        current = next;
    }
    current.sort();
    current.dedup();
    current
        .into_iter()
        .filter_map(|(net, len)| cidr::Ipv4Cidr::new(std::net::Ipv4Addr::from(net), len).ok())
        .collect()
}

fn v4_mask(len: u8) -> u32 {
    if len == 0 { 0 } else { !0u32 << (32 - len) }
}

fn subtract_v4_one(net: u32, len: u8, ex_net: u32, ex_len: u8, out: &mut Vec<(u32, u8)>) {
    let min_len = len.min(ex_len);
    let m = v4_mask(min_len);
    if (net & m) != (ex_net & m) {
        out.push((net, len));
        return;
    }
    if ex_len <= len {
        // Excluded CIDR completely covers this block.
        return;
    }
    // Split `net/len` down one bit toward `ex_net/ex_len`.
    let child_len = len + 1;
    let bit = 1u32 << (32 - child_len);
    let left = net;
    let right = net | bit;
    if (ex_net & bit) == 0 {
        out.push((right, child_len));
        subtract_v4_one(left, child_len, ex_net, ex_len, out);
    } else {
        out.push((left, child_len));
        subtract_v4_one(right, child_len, ex_net, ex_len, out);
    }
}

/// Subtract `excluded` IPv6 CIDRs from `included` IPv6 CIDRs.
pub fn subtract_ipv6_cidrs(
    included: &[cidr::Ipv6Cidr],
    excluded: &[cidr::Ipv6Cidr],
) -> Vec<cidr::Ipv6Cidr> {
    let mut current: Vec<(u128, u8)> = included
        .iter()
        .map(|c| (u128::from(c.first_address()), c.network_length()))
        .collect();
    for ex in excluded {
        let ex_net = u128::from(ex.first_address());
        let ex_len = ex.network_length();
        let mut next = Vec::with_capacity(current.len());
        for (net, len) in current {
            subtract_v6_one(net, len, ex_net, ex_len, &mut next);
        }
        current = next;
    }
    current.sort();
    current.dedup();
    current
        .into_iter()
        .filter_map(|(net, len)| cidr::Ipv6Cidr::new(std::net::Ipv6Addr::from(net), len).ok())
        .collect()
}

fn v6_mask(len: u8) -> u128 {
    if len == 0 { 0 } else { !0u128 << (128 - len) }
}

fn subtract_v6_one(net: u128, len: u8, ex_net: u128, ex_len: u8, out: &mut Vec<(u128, u8)>) {
    let min_len = len.min(ex_len);
    let m = v6_mask(min_len);
    if (net & m) != (ex_net & m) {
        out.push((net, len));
        return;
    }
    if ex_len <= len {
        return;
    }
    let child_len = len + 1;
    let bit = 1u128 << (128 - child_len);
    let left = net;
    let right = net | bit;
    if (ex_net & bit) == 0 {
        out.push((right, child_len));
        subtract_v6_one(left, child_len, ex_net, ex_len, out);
    } else {
        out.push((left, child_len));
        subtract_v6_one(right, child_len, ex_net, ex_len, out);
    }
}

/// Subtract active FakeIP CIDR holes from a bypass/excluded CIDR list (e.g. removing `fc00::/18`
/// FakeIPv6 from LAN ULA bypass `fc00::/7` so FakeIPv6 packets still enter `tun0` cleanly).
pub(crate) fn subtract_cidrs_from_list(cidrs: &[String], holes: &[String]) -> Vec<String> {
    if cidrs.is_empty() || holes.is_empty() {
        return cidrs.to_vec();
    }
    let mut v4_holes = Vec::new();
    let mut v6_holes = Vec::new();
    for h in holes {
        if let Ok(c) = h.trim().parse::<cidr::Ipv4Cidr>() {
            v4_holes.push(c);
        } else if let Ok(c) = h.trim().parse::<cidr::Ipv6Cidr>() {
            v6_holes.push(c);
        }
    }
    if v4_holes.is_empty() && v6_holes.is_empty() {
        return cidrs.to_vec();
    }
    let mut out = Vec::with_capacity(cidrs.len() + 4);
    for raw in cidrs {
        let trimmed = raw.trim();
        if let Ok(c4) = trimmed.parse::<cidr::Ipv4Cidr>() {
            if v4_holes.is_empty() {
                out.push(format!("{c4:#}"));
            } else {
                for rem in subtract_ipv4_cidrs(&[c4], &v4_holes) {
                    out.push(format!("{rem:#}"));
                }
            }
        } else if let Ok(c6) = trimmed.parse::<cidr::Ipv6Cidr>() {
            if v6_holes.is_empty() {
                out.push(format!("{c6:#}"));
            } else {
                for rem in subtract_ipv6_cidrs(&[c6], &v6_holes) {
                    out.push(format!("{rem:#}"));
                }
            }
        } else if !trimmed.is_empty() {
            out.push(trimmed.to_owned());
        }
    }
    out
}

/// Compute legacy Android (< API 33) route list by subtracting `excluded_routes` from
/// catch-all default routes (`0.0.0.0/0`, `::/0`), while preserving specific Mesh & TUN subnets.
#[cfg(any(mobile, test))]
pub fn compute_legacy_mobile_routes(routes: &[String], excluded_routes: &[String]) -> Vec<String> {
    if excluded_routes.is_empty() {
        return routes.to_vec();
    }
    let mut v4_default = Vec::new();
    let mut v6_default = Vec::new();
    let mut specific = BTreeSet::new();
    for r in routes {
        if let Ok(c) = r.parse::<cidr::Ipv4Cidr>() {
            if c.network_length() == 0 {
                v4_default.push(c);
            } else {
                specific.insert(format!("{c:#}"));
            }
        } else if let Ok(c) = r.parse::<cidr::Ipv6Cidr>() {
            if c.network_length() == 0 {
                v6_default.push(c);
            } else {
                specific.insert(format!("{c:#}"));
            }
        }
    }
    let mut v4_ex = Vec::new();
    let mut v6_ex = Vec::new();
    for r in excluded_routes {
        if let Ok(c) = r.parse::<cidr::Ipv4Cidr>() {
            v4_ex.push(c);
        } else if let Ok(c) = r.parse::<cidr::Ipv6Cidr>() {
            v6_ex.push(c);
        }
    }
    let mut out = Vec::new();
    for c in subtract_ipv4_cidrs(&v4_default, &v4_ex) {
        out.push(format!("{c:#}"));
    }
    for c in subtract_ipv6_cidrs(&v6_default, &v6_ex) {
        out.push(format!("{c:#}"));
    }
    for s in specific {
        if !out.contains(&s) {
            out.push(s);
        }
    }
    out
}

#[derive(Clone, Debug, serde::Serialize)]
pub struct MobileTunMemberError {
    pub instance_id: uuid::Uuid,
    pub error: String,
}

#[cfg(any(mobile, test))]
#[derive(Clone)]
struct MobileTunMember {
    instance_id: uuid::Uuid,
    claims: SharedIfConfigClaims,
    current_claims: Option<SharedIfConfigClaims>,
    dns: bool,
    proxy_dns: bool,
    excluded_routes: Vec<String>,
    disallowed_applications: Vec<String>,
}

#[cfg(any(mobile, test))]
fn magic_dns_route() -> SharedIpv4Route {
    SharedIpv4Route::new(
        crate::instance::dns_server::MAGIC_DNS_FAKE_IP
            .parse()
            .unwrap(),
        32,
        Some(1),
    )
}

#[cfg(any(mobile, test))]
fn comparable_claims(mut claims: SharedIfConfigClaims) -> SharedIfConfigClaims {
    claims.mtu = None;
    let magic_dns = magic_dns_route();
    claims
        .ipv4_routes
        .retain(|route| route.address != magic_dns.address || route.prefix != magic_dns.prefix);
    claims
}

#[cfg(any(mobile, test))]
fn is_proxy_member(member: &MobileTunMember) -> bool {
    member.instance_id
        == crate::instance::runtime_host::device_proxy_manager::LOCAL_PROXY_INSTANCE_ID
        || member.proxy_dns
}

#[cfg(any(mobile, test))]
fn select_members(
    mut members: Vec<MobileTunMember>,
    mut rejected: Vec<MobileTunMemberError>,
) -> (Vec<MobileTunMember>, Vec<MobileTunMemberError>) {
    // When a local proxy member claims catch-all /0 route(s), strip ONLY the
    // conflicting /0 catch-all route(s) from non-proxy Mesh members so Mesh VIPs,
    // /64 public_ipv6_addr, and specific proxy_cidrs coexist cleanly with Proxy.
    let proxy_has_v4_default = members
        .iter()
        .any(|m| is_proxy_member(m) && m.claims.ipv4_routes.iter().any(|r| r.prefix == 0));
    let proxy_has_v6_default = members
        .iter()
        .any(|m| is_proxy_member(m) && m.claims.ipv6_routes.iter().any(|r| r.prefix == 0));
    if proxy_has_v4_default || proxy_has_v6_default {
        for member in &mut members {
            if is_proxy_member(member) {
                continue;
            }
            if proxy_has_v4_default {
                member.claims.ipv4_routes.retain(|r| r.prefix != 0);
            }
            if proxy_has_v6_default {
                member.claims.ipv6_routes.retain(|r| r.prefix != 0);
            }
        }
    }

    // Keep unchanged attached members ahead of new or reconfigured members.
    members.sort_by_key(|member| {
        !member.current_claims.as_ref().is_some_and(|current| {
            comparable_claims(current.clone()) == comparable_claims(member.claims.clone())
        })
    });
    let mut ifcfg = SharedIfConfig::default();
    let mut accepted = Vec::new();
    for member in members {
        let mut claims = member.claims.clone();
        if member.dns {
            claims.ipv4_routes.insert(magic_dns_route());
        }
        if let Err(error) = ifcfg.ensure_disjoint(member.instance_id, &claims) {
            rejected.push(MobileTunMemberError {
                instance_id: member.instance_id,
                error: error.to_string(),
            });
            continue;
        }
        ifcfg.apply_member_claims(member.instance_id, claims);
        accepted.push(member);
    }
    (accepted, rejected)
}

#[cfg(any(mobile, test))]
fn config_for_members(
    members: &[MobileTunMember],
    rejected: Vec<MobileTunMemberError>,
) -> MobileTunConfig {
    let mut config = MobileTunConfig {
        rejected,
        ..Default::default()
    };
    let mut proxy_v4_addresses = BTreeSet::new();
    let mut proxy_v6_addresses = BTreeSet::new();
    let mut mesh_v4_addresses = BTreeSet::new();
    let mut mesh_v6_addresses = BTreeSet::new();
    let mut routes = BTreeSet::new();
    let mut raw_excluded_routes = BTreeSet::new();
    let mut excluded_route_holes = BTreeSet::new();
    let mut disallowed_applications = BTreeSet::new();
    let mut has_proxy_dns = false;
    let mut min_mesh_mtu: Option<u32> = None;
    for member in members {
        let proxy_member = is_proxy_member(member);
        config.instance_ids.push(member.instance_id);
        for address in &member.claims.ipv4_addresses {
            let formatted = format!("{address:#}");
            if proxy_member {
                proxy_v4_addresses.insert(formatted);
            } else {
                mesh_v4_addresses.insert(formatted);
                if address.network_length() > 0 {
                    excluded_route_holes.insert(format!("{:#}", address.network()));
                }
            }
            routes.insert(format!("{:#}", address.network()));
        }
        for address in &member.claims.ipv6_addresses {
            let formatted = format!("{address:#}");
            if proxy_member {
                proxy_v6_addresses.insert(formatted);
            } else {
                mesh_v6_addresses.insert(formatted);
                if address.network_length() > 0 {
                    excluded_route_holes.insert(format!("{:#}", address.network()));
                }
            }
            routes.insert(format!("{:#}", address.network()));
        }
        for route in &member.claims.ipv4_routes {
            if let Ok(inet) = cidr::Ipv4Inet::new(route.address, route.prefix) {
                let net = format!("{:#}", inet.network());
                if !proxy_member && route.prefix > 0 {
                    excluded_route_holes.insert(net.clone());
                }
                routes.insert(net);
            }
        }
        for route in &member.claims.ipv6_routes {
            if let Ok(inet) = cidr::Ipv6Inet::new(route.address, route.prefix) {
                let net = format!("{:#}", inet.network());
                if !proxy_member && route.prefix > 0 {
                    excluded_route_holes.insert(net.clone());
                }
                routes.insert(net);
            }
        }
        if !proxy_member && let Some(mtu) = member.claims.mtu.filter(|&mtu| mtu > 0) {
            min_mesh_mtu = Some(min_mesh_mtu.map_or(mtu, |cur| cur.min(mtu)));
        }
        if member.dns {
            if config.dns.is_none() {
                config.dns = Some(crate::instance::dns_server::MAGIC_DNS_FAKE_IP.to_owned());
            }
            let magic_dns_cidr = format!("{}/32", crate::instance::dns_server::MAGIC_DNS_FAKE_IP);
            excluded_route_holes.insert(magic_dns_cidr.clone());
            routes.insert(magic_dns_cidr);
        }
        if member.proxy_dns {
            has_proxy_dns = true;
        }
        for ex in &member.excluded_routes {
            if !ex.trim().is_empty() {
                raw_excluded_routes.insert(ex.trim().to_owned());
            }
        }
        for app in &member.disallowed_applications {
            if !app.trim().is_empty() {
                disallowed_applications.insert(app.trim().to_owned());
            }
        }
    }
    if has_proxy_dns {
        // When local proxy DNS interception is active, steer system DNS into the proxy TUN
        // (172.19.0.2:53) and pin a /32 route so 172.16.0.0/12 bypass_lan excludeRoute never shadows it.
        config.dns = Some("172.19.0.2".to_owned());
        routes.insert("172.19.0.2/32".to_owned());
        excluded_route_holes.insert("172.19.0.2/32".to_owned());
    }
    config.instance_ids.sort();
    let mut ordered_addresses = Vec::with_capacity(
        proxy_v4_addresses.len()
            + proxy_v6_addresses.len()
            + mesh_v4_addresses.len()
            + mesh_v6_addresses.len(),
    );
    let mut seen_addresses = BTreeSet::new();
    for addr in proxy_v4_addresses
        .into_iter()
        .chain(proxy_v6_addresses)
        .chain(mesh_v4_addresses)
        .chain(mesh_v6_addresses)
    {
        if seen_addresses.insert(addr.clone()) {
            ordered_addresses.push(addr);
        }
    }
    config.addresses = ordered_addresses;
    config.routes = routes.into_iter().collect();
    let raw_excluded: Vec<String> = raw_excluded_routes.into_iter().collect();
    let holes: Vec<String> = excluded_route_holes.into_iter().collect();
    config.excluded_routes = subtract_cidrs_from_list(&raw_excluded, &holes);
    config.disallowed_applications = disallowed_applications.into_iter().collect();
    config.effective_mtu = min_mesh_mtu.filter(|&mtu| mtu < 1300);
    config.legacy_routes = compute_legacy_mobile_routes(&config.routes, &config.excluded_routes);
    let mut bypass_patterns = BTreeSet::new();
    for pat in
        &crate::instance::runtime_host::mesh_topology_bridge::snapshot().http_proxy_bypass_patterns
    {
        bypass_patterns.insert(pat.clone());
    }
    // Also cover any non-default claimed Mesh member routes directly (e.g., unit tests / static claims).
    for r in &config.routes {
        if r == "0.0.0.0/0"
            || r == "::/0"
            || r.starts_with("172.19.0.")
            || r.starts_with("fdfe:dcba:9876::")
        {
            continue;
        }
        if let Ok(cidr) = r.parse::<cidr::IpCidr>() {
            for pat in crate::instance::runtime_host::mesh_topology_bridge::cidr_to_http_proxy_bypass_patterns(cidr) {
                bypass_patterns.insert(pat);
            }
        }
    }
    config.http_proxy_bypass_patterns = bypass_patterns.into_iter().collect();
    config
}

#[cfg(mobile)]
async fn collect_members(
    manager: &NativeInstanceManager,
    instance_ids: &[uuid::Uuid],
) -> (Vec<MobileTunMember>, Vec<MobileTunMemberError>) {
    let mut members = Vec::new();
    let mut rejected = Vec::new();
    let mut seen = BTreeSet::new();
    for &instance_id in instance_ids {
        if !seen.insert(instance_id) {
            continue;
        }
        let Some(instance) = manager.instance(instance_id) else {
            rejected.push(MobileTunMemberError {
                instance_id,
                error: "TUN-enabled instance is not running".to_owned(),
            });
            continue;
        };
        let state = instance.state();
        if state == CoreInstanceState::Starting {
            rejected.push(MobileTunMemberError {
                instance_id,
                error: "TUN-enabled instance is starting".to_owned(),
            });
            continue;
        }
        if state != CoreInstanceState::Running {
            rejected.push(MobileTunMemberError {
                instance_id,
                error: "TUN-enabled instance is not running".to_owned(),
            });
            continue;
        }
        let Some(runtime) = instance
            .runtime_host::<NativeInstanceRuntimeHost>()
            .filter(|runtime| runtime.tun_enabled())
        else {
            rejected.push(MobileTunMemberError {
                instance_id,
                error: "TUN is disabled on this instance".to_owned(),
            });
            continue;
        };
        let (claims, current_claims, dns, proxy_dns, excluded_routes, disallowed_applications) =
            runtime.mobile_tun_claims(&instance.packet_plane()).await;
        members.push(MobileTunMember {
            instance_id,
            claims,
            current_claims,
            dns,
            proxy_dns,
            excluded_routes,
            disallowed_applications,
        });
    }
    (members, rejected)
}

#[cfg(mobile)]
pub async fn get_mobile_tun_config(
    manager: &NativeInstanceManager,
    instance_ids: &[uuid::Uuid],
) -> MobileTunConfig {
    let (members, rejected) = collect_members(manager, instance_ids).await;
    let (members, rejected) = select_members(members, rejected);
    config_for_members(&members, rejected)
}

#[cfg(any(mobile, test))]
fn is_claim_conflict(error: &anyhow::Error) -> bool {
    error
        .chain()
        .any(|error| error.is::<SharedIfConfigConflict>())
}

#[cfg(mobile)]
pub async fn attach_mobile_tun_fd(
    manager: &NativeInstanceManager,
    fd: i32,
    instance_ids: Option<&[uuid::Uuid]>,
) -> anyhow::Result<MobileTunConfig> {
    let all_ids = manager
        .instances()
        .into_iter()
        .filter(|instance| {
            instance.state() == CoreInstanceState::Running
                && instance
                    .runtime_host::<NativeInstanceRuntimeHost>()
                    .is_some_and(NativeInstanceRuntimeHost::tun_enabled)
        })
        .map(|instance| instance.instance_id())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect::<Vec<_>>();
    if fd <= 0 {
        let mut errors = Vec::new();
        for id in all_ids {
            if let Err(error) = attach_member(manager, id, 0, false, None).await {
                errors.push(error.to_string());
            }
        }
        anyhow::ensure!(
            errors.is_empty(),
            "failed to detach mobile TUN fd: {}",
            errors.join("; ")
        );
        return Ok(MobileTunConfig::default());
    }
    let (members, rejected) = collect_members(manager, instance_ids.unwrap_or(&all_ids)).await;
    let (mut members, mut rejected) = select_members(members, rejected);
    // Attach proxy members first so they claim catch-all /0 routes before Mesh route updaters run.
    members.sort_by_key(|member| !is_proxy_member(member));
    let selected_ids: BTreeSet<uuid::Uuid> = members.iter().map(|m| m.instance_id).collect();
    detach_unselected_ghost_members(manager, &all_ids, &selected_ids).await;
    let mut attached = Vec::new();
    // Open once; a rejected member never replaces or tears down this shared fd.
    for member in members {
        match attach_member(
            manager,
            member.instance_id,
            fd,
            attached.is_empty(),
            Some(member.claims.clone()),
        )
        .await
        {
            Ok(()) => attached.push(member),
            Err(error) if is_claim_conflict(&error) => {
                attach_member(manager, member.instance_id, 0, false, None).await?;
                rejected.push(MobileTunMemberError {
                    instance_id: member.instance_id,
                    error: error.to_string(),
                });
            }
            Err(error) => {
                for id in &all_ids {
                    let _ = attach_member(manager, *id, 0, false, None).await;
                }
                return Err(error.context("failed to attach mobile TUN fd"));
            }
        }
    }
    Ok(config_for_members(&attached, rejected))
}

/// In-place mobile TUN reconfiguration (make-before-break): replaces the shared
/// dispatcher's OS fd BEFORE touching any member so already-attached members keep
/// their live tunnels and NAT table intact, and any replacement error preserves
/// existing members untouched for retry or rollback.
#[cfg(mobile)]
pub async fn reconfigure_mobile_tun_fd(
    manager: &NativeInstanceManager,
    fd: i32,
    instance_ids: Option<&[uuid::Uuid]>,
) -> anyhow::Result<MobileTunConfig> {
    if fd <= 0 {
        anyhow::bail!("reconfigure_mobile_tun_fd requires a positive TUN fd");
    }
    let all_ids = manager
        .instances()
        .into_iter()
        .filter(|instance| {
            instance.state() == CoreInstanceState::Running
                && instance
                    .runtime_host::<NativeInstanceRuntimeHost>()
                    .is_some_and(NativeInstanceRuntimeHost::tun_enabled)
        })
        .map(|instance| instance.instance_id())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect::<Vec<_>>();
    let (members, rejected) = collect_members(manager, instance_ids.unwrap_or(&all_ids)).await;
    let (mut members, mut rejected) = select_members(members, rejected);
    // Attach proxy members first so they claim catch-all /0 routes before Mesh route updaters run.
    members.sort_by_key(|member| !is_proxy_member(member));
    let selected_ids: BTreeSet<uuid::Uuid> = members.iter().map(|m| m.instance_id).collect();
    if members.is_empty() {
        detach_unselected_ghost_members(manager, &all_ids, &selected_ids).await;
        return Ok(config_for_members(&[], rejected));
    }

    // Attempt true in-place fd replacement on the existing live dispatcher FIRST.
    // On any error (e.g. race with dispatcher shutdown), fall back to full attach.
    let mut replaced_in_place = false;
    for member in &members {
        if let Some(instance) = manager.instance(member.instance_id)
            && let Some(runtime) = instance.runtime_host::<NativeInstanceRuntimeHost>()
        {
            match runtime.replace_mobile_tun_fd_in_place(fd).await {
                Ok(replaced) => {
                    replaced_in_place = replaced;
                }
                Err(error) => {
                    tracing::warn!(
                        ?error,
                        fd,
                        "in-place mobile TUN fd replacement failed; falling back to full attach"
                    );
                    replaced_in_place = false;
                }
            }
            break;
        }
    }
    if !replaced_in_place {
        return attach_mobile_tun_fd(manager, fd, instance_ids).await;
    }

    // Detach any running TUN-enabled instance not selected into this reconfigure
    // before applying updated/new claims so no ghost members or stale claims remain.
    detach_unselected_ghost_members(manager, &all_ids, &selected_ids).await;

    // Dispatcher fd is now swapped in place while preserving existing members & NAT.
    // Process unchanged and already-attached changed members BEFORE brand-new members
    // so stripped claims (e.g. Mesh /0 when Proxy joins) are released in-place first.
    let mut unchanged_members = Vec::new();
    let mut changed_attached_members = Vec::new();
    let mut new_members = Vec::new();
    for member in members {
        let unchanged_attached = member.current_claims.as_ref().is_some_and(|current| {
            comparable_claims(current.clone()) == comparable_claims(member.claims.clone())
        });
        if unchanged_attached {
            unchanged_members.push(member);
        } else if member.current_claims.is_some() {
            changed_attached_members.push(member);
        } else {
            new_members.push(member);
        }
    }

    let mut attached = Vec::with_capacity(
        unchanged_members.len() + changed_attached_members.len() + new_members.len(),
    );
    attached.extend(unchanged_members);

    for member in changed_attached_members {
        let updated_in_place =
            match update_member_claims_in_place(manager, member.instance_id, member.claims.clone())
                .await
            {
                Ok(updated) => updated,
                Err(error) if is_claim_conflict(&error) => {
                    let _ = attach_member(manager, member.instance_id, 0, false, None).await;
                    rejected.push(MobileTunMemberError {
                        instance_id: member.instance_id,
                        error: error.to_string(),
                    });
                    continue;
                }
                Err(error) => {
                    tracing::warn!(
                        instance_id = %member.instance_id,
                        ?error,
                        "in-place mobile TUN claim update failed; falling back to member reattach"
                    );
                    false
                }
            };
        if updated_in_place {
            attached.push(member);
            continue;
        }
        match attach_member(
            manager,
            member.instance_id,
            fd,
            false,
            Some(member.claims.clone()),
        )
        .await
        {
            Ok(()) => attached.push(member),
            Err(error) if is_claim_conflict(&error) => {
                let _ = attach_member(manager, member.instance_id, 0, false, None).await;
                rejected.push(MobileTunMemberError {
                    instance_id: member.instance_id,
                    error: error.to_string(),
                });
            }
            Err(error) => {
                return Err(error.context("failed to attach member during mobile TUN reconfigure"));
            }
        }
    }

    for member in new_members {
        match attach_member(
            manager,
            member.instance_id,
            fd,
            false,
            Some(member.claims.clone()),
        )
        .await
        {
            Ok(()) => attached.push(member),
            Err(error) if is_claim_conflict(&error) => {
                let _ = attach_member(manager, member.instance_id, 0, false, None).await;
                rejected.push(MobileTunMemberError {
                    instance_id: member.instance_id,
                    error: error.to_string(),
                });
            }
            Err(error) => {
                // Preserve already-attached members rather than detaching everyone on error.
                return Err(error.context("failed to attach member during mobile TUN reconfigure"));
            }
        }
    }
    Ok(config_for_members(&attached, rejected))
}

#[cfg(mobile)]
async fn detach_unselected_ghost_members(
    manager: &NativeInstanceManager,
    all_ids: &[uuid::Uuid],
    selected_ids: &BTreeSet<uuid::Uuid>,
) {
    for &id in all_ids {
        if selected_ids.contains(&id) {
            continue;
        }
        let has_claims = match manager.instance(id) {
            Some(instance) => match instance.runtime_host::<NativeInstanceRuntimeHost>() {
                Some(runtime) => runtime.current_mobile_tun_claims().await.is_some(),
                None => false,
            },
            None => false,
        };
        if has_claims && let Err(error) = attach_member(manager, id, 0, false, None).await {
            tracing::warn!(
                instance_id = %id,
                ?error,
                "failed to detach unselected mobile TUN ghost member"
            );
        }
    }
}

#[cfg(mobile)]
async fn update_member_claims_in_place(
    manager: &NativeInstanceManager,
    instance_id: uuid::Uuid,
    claims: SharedIfConfigClaims,
) -> anyhow::Result<bool> {
    let instance = manager
        .instance(instance_id)
        .ok_or_else(|| anyhow::anyhow!("instance {instance_id} is unavailable"))?;
    let runtime = instance
        .runtime_host::<NativeInstanceRuntimeHost>()
        .ok_or_else(|| anyhow::anyhow!("native runtime host is unavailable"))?;
    runtime.update_mobile_tun_claims_in_place(claims).await
}

#[cfg(mobile)]
async fn attach_member(
    manager: &NativeInstanceManager,
    instance_id: uuid::Uuid,
    fd: i32,
    replace_tun_fd: bool,
    claims: Option<SharedIfConfigClaims>,
) -> anyhow::Result<()> {
    let instance = manager
        .instance(instance_id)
        .ok_or_else(|| anyhow::anyhow!("instance {instance_id} is unavailable"))?;
    let runtime = instance
        .runtime_host::<NativeInstanceRuntimeHost>()
        .ok_or_else(|| anyhow::anyhow!("native runtime host is unavailable"))?;
    runtime
        .attach_mobile_tun_fd(fd, replace_tun_fd, claims)
        .await
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::instance::shared_virtual_nic::SharedIpv6Route;

    fn member(id: u128, address: &str) -> MobileTunMember {
        MobileTunMember {
            instance_id: uuid::Uuid::from_u128(id),
            claims: SharedIfConfigClaims {
                ipv4_addresses: BTreeSet::from([address.parse().unwrap()]),
                ..Default::default()
            },
            current_claims: None,
            dns: false,
            proxy_dns: false,
            excluded_routes: Vec::new(),
            disallowed_applications: Vec::new(),
        }
    }

    #[test]
    fn keeps_attached_member_when_bootstrap_subnets_overlap() {
        let mut existing = member(2, "10.126.126.2/24");
        existing.current_claims = Some(existing.claims.clone());
        let (members, rejected) =
            select_members(vec![member(1, "10.126.126.1/24"), existing], Vec::new());
        let config = config_for_members(&members, rejected);
        assert_eq!(config.instance_ids, vec![uuid::Uuid::from_u128(2)]);
        assert_eq!(config.addresses, vec!["10.126.126.2/24"]);
        assert_eq!(config.routes, vec!["10.126.126.0/24"]);
        assert_eq!(config.rejected[0].instance_id, uuid::Uuid::from_u128(1));
    }

    #[test]
    fn reconfigured_member_does_not_displace_unchanged_member() {
        let mut changed = member(1, "10.0.2.1/24");
        changed.current_claims = Some(member(1, "10.0.1.1/24").claims);
        let mut unchanged = member(2, "10.0.2.2/24");
        unchanged.current_claims = Some(unchanged.claims.clone());
        unchanged.current_claims.as_mut().unwrap().mtu = Some(1300);
        let (members, rejected) = select_members(vec![changed, unchanged], Vec::new());
        let config = config_for_members(&members, rejected);
        assert_eq!(config.instance_ids, vec![uuid::Uuid::from_u128(2)]);
        assert_eq!(config.rejected[0].instance_id, uuid::Uuid::from_u128(1));
    }

    #[test]
    fn projects_ipv6_and_shared_dns_and_rejects_overlapping_proxy_routes() {
        let mut first = member(1, "10.0.1.1/24");
        first.dns = true;
        first
            .claims
            .ipv4_addresses
            .insert("10.0.4.1/32".parse().unwrap());
        first
            .claims
            .ipv6_addresses
            .insert("2001:db8::1/128".parse().unwrap());
        first
            .claims
            .ipv6_routes
            .insert(SharedIpv6Route::new("::".parse().unwrap(), 0, Some(5)));
        let mut second = member(2, "10.0.2.1/24");
        second.dns = true;
        let (members, rejected) = select_members(
            vec![first, second, member(3, "100.100.100.101/32")],
            Vec::new(),
        );
        let config = config_for_members(&members, rejected);
        assert_eq!(config.instance_ids.len(), 2);
        assert!(config.addresses.contains(&"10.0.4.1/32".to_owned()));
        assert!(config.routes.contains(&"10.0.4.1/32".to_owned()));
        assert!(config.addresses.contains(&"2001:db8::1/128".to_owned()));
        assert!(config.routes.contains(&"2001:db8::1/128".to_owned()));
        assert!(config.routes.contains(&"::/0".to_owned()));
        assert_eq!(
            config
                .routes
                .iter()
                .filter(|route| *route == "100.100.100.101/32")
                .count(),
            1
        );
        assert_eq!(config.dns.as_deref(), Some("100.100.100.101"));
        assert_eq!(config.rejected[0].instance_id, uuid::Uuid::from_u128(3));
        let mut route_owner = member(2, "10.0.2.1/24");
        route_owner.claims.ipv4_routes.insert(SharedIpv4Route::new(
            "10.0.1.0".parse().unwrap(),
            24,
            None,
        ));
        let (members, rejected) =
            select_members(vec![member(1, "10.0.1.1/24"), route_owner], Vec::new());
        let config = config_for_members(&members, rejected);
        assert_eq!(config.instance_ids.len(), 1);
        assert_eq!(config.rejected[0].instance_id, uuid::Uuid::from_u128(2));
    }

    #[test]
    fn distinguishes_claim_conflicts_from_device_failures_through_context() {
        let mut claims = SharedIfConfig::default();
        claims.apply_member_claims(uuid::Uuid::from_u128(1), member(1, "10.0.1.1/24").claims);
        let conflict = claims
            .ensure_disjoint(uuid::Uuid::from_u128(2), &member(2, "10.0.1.2/24").claims)
            .unwrap_err();
        let error = anyhow::Error::new(crate::common::error::Error::from(conflict))
            .context("attach mobile TUN failed");
        assert!(is_claim_conflict(&error));
        assert!(!is_claim_conflict(&anyhow::Error::new(
            std::io::Error::from_raw_os_error(19)
        )));
    }

    #[test]
    fn android_legacy_cidr_subtraction_excludes_lan_v4_and_ula_v6_and_coexists_with_mesh() {
        // 1. Proxy catch-all (/0) coexists cleanly with Mesh subnet (/24) on mobile TUN!
        let mesh = member(1, "10.144.144.2/24");
        let mut proxy = member(2, "172.19.0.1/30");
        proxy.proxy_dns = true;
        proxy.excluded_routes = vec!["172.16.0.0/12".to_owned()];
        proxy
            .claims
            .ipv4_routes
            .insert(SharedIpv4Route::new("0.0.0.0".parse().unwrap(), 0, None));
        proxy
            .claims
            .ipv6_routes
            .insert(SharedIpv6Route::new("::".parse().unwrap(), 0, None));
        let (members, rejected) = select_members(vec![proxy, mesh], Vec::new());
        assert!(rejected.is_empty(), "proxy /0 must coexist with mesh /24");
        assert_eq!(members.len(), 2);
        let cfg = config_for_members(&members, rejected);
        assert_eq!(cfg.dns.as_deref(), Some("172.19.0.2"));
        assert!(
            cfg.routes.contains(&"172.19.0.2/32".to_owned()),
            "proxy DNS /32 route must be pinned so 172.16.0.0/12 excludeRoute never shadows it"
        );

        // 2. Android 7~12 CIDR subtraction removes LAN IPv4 & ULA IPv6 from default routes
        //    while preserving specific Mesh & TUN subnets and public space.
        let legacy = compute_legacy_mobile_routes(
            &[
                "0.0.0.0/0".to_owned(),
                "::/0".to_owned(),
                "10.144.144.0/24".to_owned(),
                "172.19.0.0/30".to_owned(),
            ],
            &[
                "10.0.0.0/8".to_owned(),
                "172.16.0.0/12".to_owned(),
                "192.168.0.0/16".to_owned(),
                "fc00::/7".to_owned(),
            ],
        );
        let v4s: Vec<cidr::Ipv4Cidr> = legacy.iter().filter_map(|s| s.parse().ok()).collect();
        let v6s: Vec<cidr::Ipv6Cidr> = legacy.iter().filter_map(|s| s.parse().ok()).collect();
        assert!(!v4s.iter().any(|c| c.contains(&"10.0.2.1".parse().unwrap())));
        assert!(
            v4s.iter()
                .any(|c| c.contains(&"10.144.144.5".parse().unwrap()))
        );
        assert!(
            v4s.iter()
                .any(|c| c.contains(&"172.19.0.2".parse().unwrap()))
        );
        assert!(
            !v4s.iter()
                .any(|c| c.contains(&"192.168.1.1".parse().unwrap()))
        );
        assert!(
            v4s.iter()
                .any(|c| c.contains(&"142.250.190.78".parse().unwrap()))
        );
        assert!(v4s.iter().any(|c| c.contains(&"1.1.1.1".parse().unwrap())));
        assert!(
            !v6s.iter()
                .any(|c| c.contains(&"fd00:1::1".parse().unwrap()))
        );
        assert!(
            v6s.iter()
                .any(|c| c.contains(&"2606:4700:4700::1111".parse().unwrap()))
        );

        // 3. Active FakeIPv6 pool (`fc00::/18`) must be carved out of `fc00::/7` LAN bypass
        //    so Android `excludeRoute` does not blackhole FakeIPv6 traffic while keeping `fd00::/8`.
        let carved = subtract_cidrs_from_list(
            &["10.0.0.0/8".to_owned(), "fc00::/7".to_owned()],
            &["198.18.0.0/15".to_owned(), "fc00::/18".to_owned()],
        );
        let carved_v6: Vec<cidr::Ipv6Cidr> = carved.iter().filter_map(|s| s.parse().ok()).collect();
        assert!(
            !carved_v6
                .iter()
                .any(|c| c.contains(&"fc00::1".parse().unwrap())),
            "FakeIPv6 address must not remain in excluded bypass routes"
        );
        assert!(
            carved_v6
                .iter()
                .any(|c| c.contains(&"fd00:1234::1".parse().unwrap())),
            "RFC 4193 LAN ULA fd00::/8 must remain excluded"
        );
    }

    #[test]
    fn preserves_slash32_and_slash128_prefix_in_subtraction_and_legacy_routes() {
        let sub_v4 = subtract_cidrs_from_list(
            &[
                "10.0.0.0/31".to_owned(),
                "100.100.100.101/32".to_owned(),
                "172.19.0.2/32".to_owned(),
            ],
            &["10.0.0.1/32".to_owned()],
        );
        assert!(sub_v4.contains(&"10.0.0.0/32".to_owned()));
        assert!(sub_v4.contains(&"100.100.100.101/32".to_owned()));
        assert!(sub_v4.contains(&"172.19.0.2/32".to_owned()));
        assert!(sub_v4.iter().all(|c| c.contains('/')));

        let sub_v6 = subtract_cidrs_from_list(&["::/127".to_owned()], &["::1/128".to_owned()]);
        assert_eq!(sub_v6, vec!["::/128".to_owned()]);

        let legacy = compute_legacy_mobile_routes(
            &[
                "0.0.0.0/0".to_owned(),
                "::/0".to_owned(),
                "100.100.100.101/32".to_owned(),
                "172.19.0.2/32".to_owned(),
                "2001:db8::1/128".to_owned(),
            ],
            &["10.0.0.0/8".to_owned(), "::1/128".to_owned()],
        );
        assert!(
            legacy.iter().all(|r| r.contains('/')),
            "every legacy route must include /prefix: {legacy:?}"
        );
        assert!(legacy.contains(&"100.100.100.101/32".to_owned()));
        assert!(legacy.contains(&"172.19.0.2/32".to_owned()));
        assert!(legacy.contains(&"2001:db8::1/128".to_owned()));
        assert!(legacy.contains(&"::/128".to_owned()));
    }

    #[test]
    fn orders_proxy_addresses_first_carves_mesh_exclusions_and_exports_effective_mtu() {
        let proxy_id = crate::instance::runtime_host::device_proxy_manager::LOCAL_PROXY_INSTANCE_ID;
        let mut mesh = member(1, "10.144.144.2/24");
        mesh.dns = true;
        mesh.claims
            .ipv6_addresses
            .insert("fd00:10::2/64".parse().unwrap());
        mesh.claims.ipv4_routes.insert(SharedIpv4Route::new(
            "192.168.50.0".parse().unwrap(),
            24,
            None,
        ));
        mesh.claims.mtu = Some(1280);

        let mut proxy = MobileTunMember {
            instance_id: proxy_id,
            claims: SharedIfConfigClaims {
                ipv4_addresses: BTreeSet::from(["172.19.0.1/30".parse().unwrap()]),
                ipv6_addresses: BTreeSet::from(["fdfe:dcba:9876::1/126".parse().unwrap()]),
                ipv4_routes: BTreeSet::from([
                    SharedIpv4Route::new("0.0.0.0".parse().unwrap(), 0, None),
                    SharedIpv4Route::new("172.19.0.2".parse().unwrap(), 32, None),
                ]),
                ipv6_routes: BTreeSet::from([SharedIpv6Route::new("::".parse().unwrap(), 0, None)]),
                mtu: None,
            },
            current_claims: None,
            dns: false,
            proxy_dns: true,
            excluded_routes: vec![
                "10.0.0.0/8".to_owned(),
                "172.16.0.0/12".to_owned(),
                "192.168.0.0/16".to_owned(),
                "100.64.0.0/10".to_owned(),
                "fc00::/7".to_owned(),
            ],
            disallowed_applications: Vec::new(),
        };

        let (members, rejected) = select_members(vec![mesh, proxy.clone()], Vec::new());
        assert!(rejected.is_empty());
        let cfg = config_for_members(&members, rejected);

        // Proxy IPv4 and IPv6 addresses must appear before Mesh addresses.
        assert_eq!(
            cfg.addresses,
            vec![
                "172.19.0.1/30".to_owned(),
                "fdfe:dcba:9876::1/126".to_owned(),
                "10.144.144.2/24".to_owned(),
                "fd00:10::2/64".to_owned(),
            ]
        );
        assert_eq!(cfg.effective_mtu, Some(1280));
        assert!(cfg.excluded_routes.iter().all(|c| c.contains('/')));
        assert!(cfg.legacy_routes.iter().all(|c| c.contains('/')));

        let ex_v4: Vec<cidr::Ipv4Cidr> = cfg
            .excluded_routes
            .iter()
            .filter_map(|s| s.parse().ok())
            .collect();
        let ex_v6: Vec<cidr::Ipv6Cidr> = cfg
            .excluded_routes
            .iter()
            .filter_map(|s| s.parse().ok())
            .collect();

        // Mesh VIP, Mesh proxy_cidr, MagicDNS, Proxy DNS, and Mesh IPv6 must NOT be shadowed.
        assert!(
            !ex_v4
                .iter()
                .any(|c| c.contains(&"10.144.144.5".parse().unwrap()))
        );
        assert!(
            !ex_v4
                .iter()
                .any(|c| c.contains(&"192.168.50.10".parse().unwrap()))
        );
        assert!(
            !ex_v4
                .iter()
                .any(|c| c.contains(&"100.100.100.101".parse().unwrap()))
        );
        assert!(
            !ex_v4
                .iter()
                .any(|c| c.contains(&"172.19.0.2".parse().unwrap()))
        );
        assert!(
            !ex_v6
                .iter()
                .any(|c| c.contains(&"fd00:10::5".parse().unwrap()))
        );

        // Unrelated LAN/ULA addresses must remain excluded.
        assert!(
            ex_v4
                .iter()
                .any(|c| c.contains(&"10.0.2.1".parse().unwrap()))
        );
        assert!(
            ex_v4
                .iter()
                .any(|c| c.contains(&"192.168.1.1".parse().unwrap()))
        );
        assert!(
            ex_v4
                .iter()
                .any(|c| c.contains(&"172.16.5.1".parse().unwrap()))
        );
        assert!(
            ex_v4
                .iter()
                .any(|c| c.contains(&"100.64.0.1".parse().unwrap()))
        );
        assert!(
            ex_v6
                .iter()
                .any(|c| c.contains(&"fd99::1".parse().unwrap()))
        );

        // Proxy IPv6 disabled (::/0 in excluded_routes) must still carve out Mesh IPv6 subnet.
        proxy.claims.ipv6_routes.clear();
        proxy.excluded_routes = vec!["::/0".to_owned()];
        let mut mesh_high_mtu = member(2, "10.144.144.2/24");
        mesh_high_mtu
            .claims
            .ipv6_addresses
            .insert("fd00:10::2/64".parse().unwrap());
        mesh_high_mtu.claims.mtu = Some(1352);
        let (members2, rejected2) = select_members(vec![mesh_high_mtu, proxy], Vec::new());
        assert!(rejected2.is_empty());
        let cfg2 = config_for_members(&members2, rejected2);
        assert_eq!(cfg2.effective_mtu, None);
        let ex2_v6: Vec<cidr::Ipv6Cidr> = cfg2
            .excluded_routes
            .iter()
            .filter_map(|s| s.parse().ok())
            .collect();
        assert!(
            !ex2_v6
                .iter()
                .any(|c| c.contains(&"fd00:10::5".parse().unwrap()))
        );
        assert!(
            ex2_v6
                .iter()
                .any(|c| c.contains(&"2606:4700:4700::1111".parse().unwrap()))
        );
        assert!(cfg2.routes.contains(&"fd00:10::/64".to_owned()));
        assert!(cfg2.legacy_routes.contains(&"fd00:10::/64".to_owned()));
    }

    #[test]
    fn mesh_default_routes_and_broad_rfc1918_coexist_with_proxy() {
        let proxy_id = crate::instance::runtime_host::device_proxy_manager::LOCAL_PROXY_INSTANCE_ID;
        let mut mesh = member(1, "10.144.144.2/24");
        mesh.claims
            .ipv6_addresses
            .insert("2001:db8:1::1/64".parse().unwrap());
        // Mesh exit node /0, public_ipv6_addr ::/0, and broad RFC1918/ULA proxy_cidrs.
        mesh.claims
            .ipv4_routes
            .insert(SharedIpv4Route::new("0.0.0.0".parse().unwrap(), 0, None));
        mesh.claims.ipv4_routes.insert(SharedIpv4Route::new(
            "172.16.0.0".parse().unwrap(),
            12,
            None,
        ));
        mesh.claims
            .ipv6_routes
            .insert(SharedIpv6Route::new("::".parse().unwrap(), 0, Some(5)));
        mesh.claims
            .ipv6_routes
            .insert(SharedIpv6Route::new("fc00::".parse().unwrap(), 7, None));

        let proxy = MobileTunMember {
            instance_id: proxy_id,
            claims: SharedIfConfigClaims {
                ipv4_addresses: BTreeSet::from(["172.19.0.1/30".parse().unwrap()]),
                ipv6_addresses: BTreeSet::from(["fdfe:dcba:9876::1/126".parse().unwrap()]),
                ipv4_routes: BTreeSet::from([
                    SharedIpv4Route::new("0.0.0.0".parse().unwrap(), 0, None),
                    SharedIpv4Route::new("172.19.0.2".parse().unwrap(), 32, None),
                ]),
                ipv6_routes: BTreeSet::from([SharedIpv6Route::new("::".parse().unwrap(), 0, None)]),
                mtu: None,
            },
            current_claims: None,
            dns: false,
            proxy_dns: true,
            excluded_routes: vec!["172.16.0.0/12".to_owned(), "fc00::/7".to_owned()],
            disallowed_applications: Vec::new(),
        };

        let (members, rejected) = select_members(vec![mesh, proxy], Vec::new());
        assert!(
            rejected.is_empty(),
            "mesh with /0 and 172.16.0.0/12 must coexist with proxy: {rejected:?}"
        );
        assert_eq!(members.len(), 2);

        let accepted_mesh = members
            .iter()
            .find(|m| m.instance_id == uuid::Uuid::from_u128(1))
            .unwrap();
        assert!(
            !accepted_mesh
                .claims
                .ipv4_routes
                .iter()
                .any(|r| r.prefix == 0)
        );
        assert!(
            !accepted_mesh
                .claims
                .ipv6_routes
                .iter()
                .any(|r| r.prefix == 0)
        );
        assert!(
            accepted_mesh
                .claims
                .ipv4_routes
                .contains(&SharedIpv4Route::new(
                    "172.16.0.0".parse().unwrap(),
                    12,
                    None
                ))
        );
        assert!(
            accepted_mesh
                .claims
                .ipv6_routes
                .contains(&SharedIpv6Route::new("fc00::".parse().unwrap(), 7, None))
        );
        assert!(
            accepted_mesh
                .claims
                .ipv6_addresses
                .contains(&"2001:db8:1::1/64".parse().unwrap())
        );
    }
}
