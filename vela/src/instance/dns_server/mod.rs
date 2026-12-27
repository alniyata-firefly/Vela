// This module is copy and modified from https://github.com/fanyang89/libdns
#[cfg(all(feature = "magic-dns", feature = "tun"))]
pub(crate) mod config;
#[cfg(all(feature = "magic-dns", feature = "tun"))]
pub(crate) mod server;
#[cfg(all(feature = "magic-dns", feature = "tun"))]
pub(crate) mod zone;

#[cfg(all(feature = "magic-dns", feature = "tun"))]
pub mod client_instance;
#[cfg(all(feature = "magic-dns", feature = "tun"))]
mod records;
#[cfg(all(feature = "magic-dns", feature = "tun"))]
pub mod runner;
#[cfg(all(feature = "magic-dns", feature = "tun"))]
pub mod server_instance;
#[cfg(all(feature = "magic-dns", feature = "tun"))]
pub mod system_config;

#[cfg(all(test, feature = "tun", feature = "magic-dns"))]
mod tests;

pub static MAGIC_DNS_INSTANCE_ADDR: &str = "tcp://127.0.0.1:49813";
pub static MAGIC_DNS_INSTANCE_SOCKET_ADDR: &str = "127.0.0.1:49813";
pub static MAGIC_DNS_FAKE_IP: &str = "100.100.100.101";
pub use vela_core::config::toml::DEFAULT_ET_DNS_ZONE;

#[cfg(target_os = "linux")]
pub fn recover_system_dns_at_startup() -> std::io::Result<()> {
    #[cfg(all(feature = "magic-dns", feature = "tun"))]
    system_config::resolv_conf::ResolvConfConfigurator::recover_at_startup(
        "/etc/resolv.conf".into(),
    )?;
    Ok(())
}

/// Process-wide lightweight MagicDNS registry bridging active Mesh MagicDNS authorities
/// into standalone local Proxy `DnsRouter` instances during dual-plane single-TUN coexistence.
#[cfg(all(feature = "magic-dns", feature = "tun"))]
pub(crate) mod process_bridge {
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicU64, Ordering};

    use async_trait::async_trait;
    use once_cell::sync::Lazy;
    use parking_lot::RwLock;
    use vela_core::gateway::magic_dns::{
        MagicDnsQuery, MagicDnsQueryResolver, MagicDnsQueryResult,
    };
    use vela_routing::MagicDnsUpstream;

    struct BridgeEntry {
        id: u64,
        zones: Vec<String>,
        resolver: Arc<dyn MagicDnsQueryResolver>,
    }

    static NEXT_ID: AtomicU64 = AtomicU64::new(1);
    static REGISTRY: Lazy<RwLock<Vec<BridgeEntry>>> = Lazy::new(|| RwLock::new(Vec::new()));

    pub(crate) struct MagicDnsBridgeGuard {
        id: u64,
    }

    impl Drop for MagicDnsBridgeGuard {
        fn drop(&mut self) {
            REGISTRY.write().retain(|e| e.id != self.id);
        }
    }

    pub(crate) fn register(
        zones: Vec<String>,
        resolver: Arc<dyn MagicDnsQueryResolver>,
    ) -> MagicDnsBridgeGuard {
        let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
        let normalized: Vec<String> = zones
            .into_iter()
            .map(|z| z.trim().trim_end_matches('.').to_ascii_lowercase())
            .filter(|z| !z.is_empty())
            .collect();
        REGISTRY.write().push(BridgeEntry {
            id,
            zones: normalized,
            resolver,
        });
        MagicDnsBridgeGuard { id }
    }

    pub(crate) struct ProcessMagicDnsUpstream;

    #[async_trait]
    impl MagicDnsUpstream for ProcessMagicDnsUpstream {
        fn owns_domain(&self, domain: &str) -> bool {
            let d = domain.trim().trim_end_matches('.').to_ascii_lowercase();
            let guard = REGISTRY.read();
            if guard.is_empty() {
                return false;
            }
            guard.iter().any(|entry| {
                entry
                    .zones
                    .iter()
                    .any(|z| d == *z || d.ends_with(&format!(".{z}")))
            })
        }

        async fn resolve_wire(&self, wire_query: &[u8]) -> Option<Vec<u8>> {
            let resolvers: Vec<Arc<dyn MagicDnsQueryResolver>> = {
                let guard = REGISTRY.read();
                guard.iter().map(|e| Arc::clone(&e.resolver)).collect()
            };
            let source = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 53000);
            for resolver in resolvers {
                let query = MagicDnsQuery {
                    payload: wire_query.to_vec(),
                    source,
                };
                if let MagicDnsQueryResult::Response(Some(resp)) = resolver.resolve(query).await {
                    return Some(resp);
                }
            }
            None
        }
    }
}
