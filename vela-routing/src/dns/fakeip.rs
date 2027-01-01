//! Dual-stack FakeIP address pool with CIDR overlap validation, bounded bidirectional LRU,
//! and atomic disk persistence.

use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::Path;

use anyhow::{Context, bail};
use cidr::{IpCidr, Ipv4Cidr, Ipv6Cidr};
use parking_lot::RwLock;
use serde::{Deserialize, Serialize};

use crate::rules::srs::normalize_domain;

const DEFAULT_CAPACITY: usize = 32_768;

#[derive(Clone, Debug, Serialize, Deserialize)]
struct PersistedFakeIpState {
    inet4_range: String,
    inet6_range: String,
    v4_entries: Vec<(String, Ipv4Addr)>,
    v6_entries: Vec<(String, Ipv6Addr)>,
}

struct PoolInner {
    v4_base: u32,
    v4_size: u32,
    v4_cursor: u32,
    v6_base: u128,
    v6_size: u128,
    v6_cursor: u128,
    capacity: usize,
    v4_seq: u64,
    domain_to_v4: HashMap<String, Ipv4Addr>,
    v4_to_domain: HashMap<Ipv4Addr, String>,
    v4_gen: HashMap<String, u64>,
    v4_lru: VecDeque<(u64, String)>,
    v6_seq: u64,
    domain_to_v6: HashMap<String, Ipv6Addr>,
    v6_to_domain: HashMap<Ipv6Addr, String>,
    v6_gen: HashMap<String, u64>,
    v6_lru: VecDeque<(u64, String)>,
}

impl PoolInner {
    fn touch_v4(&mut self, key: &str) {
        self.v4_seq = self.v4_seq.wrapping_add(1);
        let seq = self.v4_seq;
        self.v4_gen.insert(key.to_owned(), seq);
        self.v4_lru.push_back((seq, key.to_owned()));
        let limit = self.capacity.saturating_mul(2).max(64);
        if self.v4_lru.len() > limit {
            let gens = &self.v4_gen;
            self.v4_lru.retain(|(s, d)| gens.get(d) == Some(s));
        }
    }

    fn touch_v6(&mut self, key: &str) {
        self.v6_seq = self.v6_seq.wrapping_add(1);
        let seq = self.v6_seq;
        self.v6_gen.insert(key.to_owned(), seq);
        self.v6_lru.push_back((seq, key.to_owned()));
        let limit = self.capacity.saturating_mul(2).max(64);
        if self.v6_lru.len() > limit {
            let gens = &self.v6_gen;
            self.v6_lru.retain(|(s, d)| gens.get(d) == Some(s));
        }
    }

    fn evict_oldest_v4(&mut self) -> bool {
        while let Some((seq, oldest)) = self.v4_lru.pop_front() {
            if self.v4_gen.get(&oldest) == Some(&seq) {
                self.v4_gen.remove(&oldest);
                if let Some(old_ip) = self.domain_to_v4.remove(&oldest) {
                    self.v4_to_domain.remove(&old_ip);
                }
                return true;
            }
        }
        false
    }

    fn evict_oldest_v6(&mut self) -> bool {
        while let Some((seq, oldest)) = self.v6_lru.pop_front() {
            if self.v6_gen.get(&oldest) == Some(&seq) {
                self.v6_gen.remove(&oldest);
                if let Some(old_ip) = self.domain_to_v6.remove(&oldest) {
                    self.v6_to_domain.remove(&old_ip);
                }
                return true;
            }
        }
        false
    }
}

pub struct FakeIpPool {
    inet4: Ipv4Cidr,
    inet6: Ipv6Cidr,
    ttl_secs: u32,
    inner: RwLock<PoolInner>,
}

impl FakeIpPool {
    pub fn new(inet4: Ipv4Cidr, inet6: Ipv6Cidr, ttl_secs: u32) -> anyhow::Result<Self> {
        let v4_host_bits = 32u32.saturating_sub(inet4.network_length() as u32);
        if v4_host_bits < 4 {
            bail!("FakeIP IPv4 range {inet4} is too small (need at least /28)");
        }
        let v4_size = (1u64 << v4_host_bits).min(u32::MAX as u64) as u32;
        let v4_base = u32::from(inet4.first_address());

        let v6_host_bits = 128u32.saturating_sub(inet6.network_length() as u32);
        if v6_host_bits < 16 {
            bail!("FakeIP IPv6 range {inet6} is too small (need at least /112)");
        }
        let v6_size = if v6_host_bits >= 64 {
            1u128 << 32
        } else {
            1u128 << v6_host_bits
        };
        let v6_base = u128::from(inet6.first_address());

        Ok(Self {
            inet4,
            inet6,
            ttl_secs: ttl_secs.max(1),
            inner: RwLock::new(PoolInner {
                v4_base,
                v4_size,
                v4_cursor: 2, // skip .0 and .1
                v6_base,
                v6_size,
                v6_cursor: 2,
                capacity: DEFAULT_CAPACITY,
                v4_seq: 0,
                domain_to_v4: HashMap::new(),
                v4_to_domain: HashMap::new(),
                v4_gen: HashMap::new(),
                v4_lru: VecDeque::new(),
                v6_seq: 0,
                domain_to_v6: HashMap::new(),
                v6_to_domain: HashMap::new(),
                v6_gen: HashMap::new(),
                v6_lru: VecDeque::new(),
            }),
        })
    }

    pub fn validate_no_overlap(&self, forbidden: &[IpCidr]) -> anyhow::Result<()> {
        for c in forbidden {
            match c {
                IpCidr::V4(v4) => {
                    if cidrs_overlap_v4(self.inet4, *v4) {
                        bail!(
                            "FakeIP IPv4 pool {} overlaps with mesh/proxy CIDR {v4}",
                            self.inet4
                        );
                    }
                }
                IpCidr::V6(v6) => {
                    if cidrs_overlap_v6(self.inet6, *v6) {
                        bail!(
                            "FakeIP IPv6 pool {} overlaps with mesh/proxy CIDR {v6}",
                            self.inet6
                        );
                    }
                }
            }
        }
        Ok(())
    }

    pub fn inet4_cidr(&self) -> Ipv4Cidr {
        self.inet4
    }

    pub fn inet6_cidr(&self) -> Ipv6Cidr {
        self.inet6
    }

    pub fn ttl_secs(&self) -> u32 {
        self.ttl_secs
    }

    pub fn contains(&self, ip: IpAddr) -> bool {
        match ip {
            IpAddr::V4(v4) => self.inet4.contains(&v4),
            IpAddr::V6(v6) => self.inet6.contains(&v6),
        }
    }

    pub fn allocate_v4(&self, domain: &str) -> Ipv4Addr {
        let key = normalize_domain(domain);
        let mut inner = self.inner.write();
        if let Some(&existing) = inner.domain_to_v4.get(&key) {
            inner.touch_v4(&key);
            return existing;
        }
        let max_entries = inner.capacity.min(inner.v4_size.saturating_sub(3) as usize);
        while inner.domain_to_v4.len() >= max_entries {
            if !inner.evict_oldest_v4() {
                break;
            }
        }
        let usable = inner.v4_size.saturating_sub(3).max(1);
        let ip = loop {
            let offset = 2 + (inner.v4_cursor % usable);
            inner.v4_cursor = inner.v4_cursor.wrapping_add(1);
            let candidate = Ipv4Addr::from(inner.v4_base.wrapping_add(offset));
            if !inner.v4_to_domain.contains_key(&candidate) {
                break candidate;
            }
        };
        inner.domain_to_v4.insert(key.clone(), ip);
        inner.v4_to_domain.insert(ip, key.clone());
        inner.touch_v4(&key);
        ip
    }

    pub fn allocate_v6(&self, domain: &str) -> Ipv6Addr {
        let key = normalize_domain(domain);
        let mut inner = self.inner.write();
        if let Some(&existing) = inner.domain_to_v6.get(&key) {
            inner.touch_v6(&key);
            return existing;
        }
        while inner.domain_to_v6.len() >= inner.capacity {
            if !inner.evict_oldest_v6() {
                break;
            }
        }
        let usable = inner.v6_size.saturating_sub(3).max(1);
        let ip = loop {
            let offset = 2 + (inner.v6_cursor % usable);
            inner.v6_cursor = inner.v6_cursor.wrapping_add(1);
            let candidate = Ipv6Addr::from(inner.v6_base.wrapping_add(offset));
            if !inner.v6_to_domain.contains_key(&candidate) {
                break candidate;
            }
        };
        inner.domain_to_v6.insert(key.clone(), ip);
        inner.v6_to_domain.insert(ip, key.clone());
        inner.touch_v6(&key);
        ip
    }

    pub fn lookup_domain(&self, ip: IpAddr) -> Option<String> {
        if !self.contains(ip) {
            return None;
        }
        // Fast check: skip write lock if missing or already the most-recently-used entry.
        let needs_touch = {
            let inner = self.inner.read();
            let found = match ip {
                IpAddr::V4(v4) => inner
                    .v4_to_domain
                    .get(&v4)
                    .map(|d| (d.clone(), inner.v4_lru.back().is_some_and(|(_, b)| b == d))),
                IpAddr::V6(v6) => inner
                    .v6_to_domain
                    .get(&v6)
                    .map(|d| (d.clone(), inner.v6_lru.back().is_some_and(|(_, b)| b == d))),
            };
            let Some((domain, is_mru)) = found else {
                return None;
            };
            if is_mru {
                return Some(domain);
            }
            domain
        };
        let mut inner = self.inner.write();
        match ip {
            IpAddr::V4(v4) => {
                let d = inner.v4_to_domain.get(&v4)?.clone();
                inner.touch_v4(&d);
                Some(d)
            }
            IpAddr::V6(v6) => {
                let d = inner.v6_to_domain.get(&v6)?.clone();
                inner.touch_v6(&d);
                Some(d)
            }
        }
        .or(Some(needs_touch))
    }

    pub fn save_to_file(&self, path: &Path) -> anyhow::Result<()> {
        let state = {
            let inner = self.inner.read();
            PersistedFakeIpState {
                inet4_range: self.inet4.to_string(),
                inet6_range: self.inet6.to_string(),
                v4_entries: inner
                    .v4_lru
                    .iter()
                    .filter(|(s, d)| inner.v4_gen.get(d) == Some(s))
                    .filter_map(|(_, d)| inner.domain_to_v4.get(d).map(|&ip| (d.clone(), ip)))
                    .collect(),
                v6_entries: inner
                    .v6_lru
                    .iter()
                    .filter(|(s, d)| inner.v6_gen.get(d) == Some(s))
                    .filter_map(|(_, d)| inner.domain_to_v6.get(d).map(|&ip| (d.clone(), ip)))
                    .collect(),
            }
        };
        let bytes = serde_json::to_vec(&state)?;
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let tmp = path.with_extension("tmp");
        std::fs::write(&tmp, bytes).context("write fakeip temp cache")?;
        std::fs::rename(&tmp, path).context("atomic rename fakeip cache")?;
        Ok(())
    }

    pub fn load_from_file(&self, path: &Path) -> anyhow::Result<usize> {
        if !path.exists() {
            return Ok(0);
        }
        let raw = std::fs::read(path).context("read fakeip cache")?;
        let state: PersistedFakeIpState = serde_json::from_slice(&raw)?;
        if state.inet4_range != self.inet4.to_string()
            || state.inet6_range != self.inet6.to_string()
        {
            return Ok(0);
        }
        let mut inner = self.inner.write();
        let mut restored = 0usize;
        for (domain, ip) in state.v4_entries {
            if self.inet4.contains(&ip) && !inner.v4_to_domain.contains_key(&ip) {
                let d = normalize_domain(&domain);
                inner.domain_to_v4.insert(d.clone(), ip);
                inner.v4_to_domain.insert(ip, d.clone());
                inner.touch_v4(&d);
                restored += 1;
            }
        }
        for (domain, ip) in state.v6_entries {
            if self.inet6.contains(&ip) && !inner.v6_to_domain.contains_key(&ip) {
                let d = normalize_domain(&domain);
                inner.domain_to_v6.insert(d.clone(), ip);
                inner.v6_to_domain.insert(ip, d.clone());
                inner.touch_v6(&d);
                restored += 1;
            }
        }
        Ok(restored)
    }
}

fn cidrs_overlap_v4(a: Ipv4Cidr, b: Ipv4Cidr) -> bool {
    a.contains(&b.first_address()) || b.contains(&a.first_address())
}

fn cidrs_overlap_v6(a: Ipv6Cidr, b: Ipv6Cidr) -> bool {
    a.contains(&b.first_address()) || b.contains(&a.first_address())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn allocates_persists_and_rejects_overlapping_cidrs() {
        let pool = FakeIpPool::new(
            "198.18.0.0/15".parse().unwrap(),
            "fc00:f853:ccd:e793::/64".parse().unwrap(),
            5,
        )
        .unwrap();
        assert!(
            pool.validate_no_overlap(&["10.144.144.0/24".parse().unwrap()])
                .is_ok()
        );
        assert!(
            pool.validate_no_overlap(&["198.18.1.0/24".parse().unwrap()])
                .is_err()
        );

        let v4 = pool.allocate_v4("www.google.com");
        assert_eq!(v4, pool.allocate_v4("WWW.GOOGLE.COM."));
        assert_eq!(
            pool.lookup_domain(IpAddr::V4(v4)).as_deref(),
            Some("www.google.com")
        );

        let v6 = pool.allocate_v6("www.google.com");
        assert_eq!(
            pool.lookup_domain(IpAddr::V6(v6)).as_deref(),
            Some("www.google.com")
        );

        let tmp =
            std::env::temp_dir().join(format!("vela-fakeip-test-{}.json", std::process::id()));
        pool.save_to_file(&tmp).unwrap();
        let pool2 = FakeIpPool::new(
            "198.18.0.0/15".parse().unwrap(),
            "fc00:f853:ccd:e793::/64".parse().unwrap(),
            5,
        )
        .unwrap();
        assert_eq!(pool2.load_from_file(&tmp).unwrap(), 2);
        assert_eq!(
            pool2.lookup_domain(IpAddr::V4(v4)).as_deref(),
            Some("www.google.com")
        );
        let _ = std::fs::remove_file(&tmp);
    }

    #[test]
    fn hit_refreshes_lru_position_instead_of_fifo_eviction() {
        // /28 gives v4_size=16 -> max_entries=13.
        let pool = FakeIpPool::new(
            "198.18.0.0/28".parse().unwrap(),
            "fc00:f853:ccd:e793::/64".parse().unwrap(),
            5,
        )
        .unwrap();
        let first = pool.allocate_v4("hot.example");
        let second = pool.allocate_v4("cold.example");
        // Fill remaining 11 slots.
        for i in 0..11 {
            pool.allocate_v4(&format!("fill-{i}.example"));
        }
        // Touch hot.example via allocate and lookup so it becomes MRU.
        assert_eq!(pool.allocate_v4("hot.example"), first);
        assert_eq!(
            pool.lookup_domain(IpAddr::V4(first)).as_deref(),
            Some("hot.example")
        );
        // Inserting one more must evict cold.example (true LRU), NOT hot.example.
        let newest = pool.allocate_v4("newest.example");
        assert_eq!(
            pool.lookup_domain(IpAddr::V4(first)).as_deref(),
            Some("hot.example")
        );
        assert_ne!(
            pool.lookup_domain(IpAddr::V4(second)).as_deref(),
            Some("cold.example")
        );
        assert!(!pool.inner.read().domain_to_v4.contains_key("cold.example"));
        assert_eq!(
            pool.lookup_domain(IpAddr::V4(newest)).as_deref(),
            Some("newest.example")
        );
    }
}
