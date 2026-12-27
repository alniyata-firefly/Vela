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
    pub dns: Option<String>,
    pub rejected: Vec<MobileTunMemberError>,
}

/// Subtract `excluded` IPv4 CIDRs from `included` IPv4 CIDRs (for Android API < 33).
#[cfg(any(mobile, test))]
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

#[cfg(any(mobile, test))]
fn v4_mask(len: u8) -> u32 {
    if len == 0 { 0 } else { !0u32 << (32 - len) }
}

#[cfg(any(mobile, test))]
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

/// Subtract `excluded` IPv6 CIDRs from `included` IPv6 CIDRs (for Android API < 33).
#[cfg(any(mobile, test))]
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

#[cfg(any(mobile, test))]
fn v6_mask(len: u8) -> u128 {
    if len == 0 { 0 } else { !0u128 << (128 - len) }
}

#[cfg(any(mobile, test))]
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
                specific.insert(c.to_string());
            }
        } else if let Ok(c) = r.parse::<cidr::Ipv6Cidr>() {
            if c.network_length() == 0 {
                v6_default.push(c);
            } else {
                specific.insert(c.to_string());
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
        out.push(c.to_string());
    }
    for c in subtract_ipv6_cidrs(&v6_default, &v6_ex) {
        out.push(c.to_string());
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
fn select_members(
    mut members: Vec<MobileTunMember>,
    mut rejected: Vec<MobileTunMemberError>,
) -> (Vec<MobileTunMember>, Vec<MobileTunMemberError>) {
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
    let mut addresses = BTreeSet::new();
    let mut routes = BTreeSet::new();
    let mut excluded_routes = BTreeSet::new();
    let mut disallowed_applications = BTreeSet::new();
    let mut has_proxy_dns = false;
    for member in members {
        config.instance_ids.push(member.instance_id);
        for address in &member.claims.ipv4_addresses {
            addresses.insert(format!("{address:#}"));
            routes.insert(format!("{:#}", address.network()));
        }
        for address in &member.claims.ipv6_addresses {
            addresses.insert(format!("{address:#}"));
            routes.insert(format!("{:#}", address.network()));
        }
        for route in &member.claims.ipv4_routes {
            if let Ok(route) = cidr::Ipv4Inet::new(route.address, route.prefix) {
                routes.insert(format!("{:#}", route.network()));
            }
        }
        for route in &member.claims.ipv6_routes {
            if let Ok(route) = cidr::Ipv6Inet::new(route.address, route.prefix) {
                routes.insert(format!("{:#}", route.network()));
            }
        }
        if member.dns {
            if config.dns.is_none() {
                config.dns = Some(crate::instance::dns_server::MAGIC_DNS_FAKE_IP.to_owned());
            }
            routes.insert(format!(
                "{}/32",
                crate::instance::dns_server::MAGIC_DNS_FAKE_IP
            ));
        }
        if member.proxy_dns {
            has_proxy_dns = true;
        }
        for ex in &member.excluded_routes {
            if !ex.trim().is_empty() {
                excluded_routes.insert(ex.trim().to_owned());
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
        // (172.19.0.2:53) so domestic/overseas DoH/RealIP/FakeIP routing works cleanly on mobile.
        config.dns = Some("172.19.0.2".to_owned());
    }
    config.instance_ids.sort();
    config.addresses = addresses.into_iter().collect();
    config.routes = routes.into_iter().collect();
    config.excluded_routes = excluded_routes.into_iter().collect();
    config.disallowed_applications = disallowed_applications.into_iter().collect();
    config.legacy_routes = compute_legacy_mobile_routes(&config.routes, &config.excluded_routes);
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
        let instance = manager.instance(instance_id);
        let runtime = instance
            .as_ref()
            .filter(|instance| instance.state() == CoreInstanceState::Running)
            .and_then(|instance| instance.runtime_host::<NativeInstanceRuntimeHost>())
            .filter(|runtime| runtime.tun_enabled());
        let Some(runtime) = runtime else {
            rejected.push(MobileTunMemberError {
                instance_id,
                error: "TUN-enabled instance is not running".to_owned(),
            });
            continue;
        };
        let (claims, current_claims, dns, proxy_dns, excluded_routes, disallowed_applications) =
            runtime
                .mobile_tun_claims(&instance.as_ref().unwrap().packet_plane())
                .await;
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
    let (members, mut rejected) = select_members(members, rejected);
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
    }
}
