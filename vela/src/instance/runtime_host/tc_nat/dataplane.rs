//! Unified Modular Linux eBPF Dataplane Runtime (`vela_dataplane.bpfel.o`).
//!
//! Pure-Rust loader & controller (zero `libbpf`, zero `iptables`/`nftables`/`nf_conntrack`,
//! zero hardcoded kernel versions). Probes capabilities dynamically at load time:
//! - `.rodata` frozen constants (`BPF_MAP_FREEZE` + `BPF_PSEUDO_MAP_VALUE`) for verifier DCE
//! - 1-hop `PROG_ARRAY` micro-modules (`tc/classify` -> `tc/mesh` | `tc/native_l3` | `tc/proxy_l4`)
//! - Per-CPU lockless LRU maps (`BPF_F_NO_COMMON_LRU`) + O(1) IPv4 2-level ARRAY policy lookup
//! - Unified FakeIP (`198.18.0.0/15`) L3 <-> L4 seamless failover (`group_active_map` +
//!   `endpoint_state_map` `DEAD` fast eviction + flow stickiness for graceful failback)
//! - Hot UDP/53 in-kernel DNS cache reflection (`dns_cache_map`)
//! - Lockless EDT egress pacing (`tc/egress_edt` + `sch_fq`, auto-skipped on kernels < 5.18)
//! - Local host transparent L4 (`cgroup/connect{4,6}`, `cgroup/sendmsg{4,6}`) & `SOCKHASH` splice

#![allow(dead_code)]

use std::{
    collections::{HashMap, HashSet},
    mem::size_of,
    net::{Ipv4Addr, Ipv6Addr},
    os::fd::{AsRawFd, OwnedFd},
    time::Duration,
};

use anyhow::{Context, Result};
use cidr::{Ipv4Cidr, Ipv6Cidr};
use nix::libc;
use parking_lot::Mutex;

use crate::instance::runtime_host::bpf_relay::{
    loader::{
        BPF_CGROUP_INET4_CONNECT, BPF_CGROUP_INET6_CONNECT, BPF_CGROUP_UDP4_SENDMSG,
        BPF_CGROUP_UDP6_SENDMSG, BPF_F_NO_PREALLOC, BPF_F_RDONLY_PROG, BPF_MAP_TYPE_ARRAY,
        BPF_MAP_TYPE_LPM_TRIE, BPF_MAP_TYPE_PERCPU_ARRAY, BPF_MAP_TYPE_PROG_ARRAY,
        BPF_MAP_TYPE_RINGBUF, BPF_MAP_TYPE_SOCKHASH, BPF_PROG_TYPE_CGROUP_SOCK_ADDR,
        BPF_PROG_TYPE_SCHED_CLS, BPF_PROG_TYPE_SK_MSG, BPF_PROG_TYPE_SK_SKB, BPF_SK_MSG_VERDICT,
        BPF_SK_SKB_STREAM_VERDICT, bpf_map_create, bpf_map_create_lru_no_common,
        bpf_map_create_with_flags, bpf_map_delete_elem, bpf_map_freeze, bpf_map_lookup_percpu_elem,
        bpf_map_update_elem, bpf_map_update_elem_bytes, bpf_prog_attach, bpf_prog_detach,
        bpf_prog_load_typed, num_possible_cpus, parse_bpf_elf, parse_bpf_elf_rodata,
        patch_bpf_relocs,
    },
    netlink::{
        tc_attach_egress_bpf, tc_attach_ingress_bpf, tc_detach_egress_bpf, tc_detach_ingress_bpf,
        tc_ensure_clsact, tc_ensure_root_fq,
    },
};

pub(crate) const VELA_DP_BPF_ELF: &[u8] = include_bytes!("../../../../bpf/vela_dataplane.bpfel.o");

#[allow(dead_code)]
pub(crate) const VELA_DP_MODE_HOST: u8 = 1;
pub(crate) const VELA_DP_MODE_CLIENT_GW: u8 = 2;
#[allow(dead_code)]
pub(crate) const VELA_DP_MODE_EXIT: u8 = 3;

pub(crate) const VELA_ACT_DIRECT: u8 = 0;
pub(crate) const VELA_ACT_MESH: u8 = 1;
pub(crate) const VELA_ACT_NATIVE_L3: u8 = 2;
pub(crate) const VELA_ACT_PROXY_L4: u8 = 3;
pub(crate) const VELA_ACT_REJECT: u8 = 4;

pub(crate) const VELA_STAGE_MESH: u32 = 0;
pub(crate) const VELA_STAGE_NATIVE_L3: u32 = 1;
pub(crate) const VELA_STAGE_PROXY_L4: u32 = 2;
pub(crate) const VELA_STAGE_MAX: u32 = 4;

pub(crate) const VELA_L1_FLAG_BRANCH: u32 = 1 << 31;
pub(crate) const VELA_L1_FLAG_HAS_LPM: u32 = 1 << 30;

const VELA_DP_FLOW_MAX_ENTRIES: u32 = 65536;
const VELA_DP_L1_ENTRIES: u32 = 65536;
const VELA_DP_L2_ENTRIES: u32 = 65536;
const VELA_DP_LPM_MAX_ENTRIES: u32 = 32768;
const VELA_DP_GROUP_MAX_ENTRIES: u32 = 256;
const VELA_DP_ENDPOINT_MAX_ENTRIES: u32 = 1024;
const VELA_DP_FAKEIP_MAX_ENTRIES: u32 = 16384;
const VELA_DP_DNS_MAX_ENTRIES: u32 = 4096;
const VELA_DP_ORIG_DST_ENTRIES: u32 = 32768;
const VELA_DP_SOCKHASH_ENTRIES: u32 = 16384;
const VELA_TC_NAT_MAX_ENTRIES: u32 = 65536;
const VELA_DP_PORT_MIN: u16 = 16384;
const VELA_DP_PORT_MASK: u16 = 16383;

/// Attach ahead of `TC_NAT_PRIO` (16384) and `vela_tc_relay` (`0x4550` = 17744);
/// pass-through packets return `TC_ACT_UNSPEC` so subsequent TC filters still run.
const DP_TC_PRIO: u16 = 16380;
const LEGACY_DP_TC_PRIO: u16 = 49135;
const DP_TC_HANDLE_INGRESS: u32 = 1;
const DP_TC_HANDLE_EGRESS: u32 = 2;

// ============================================================================
// Exact C ABI Mirrors of `vela/bpf/tc_nat_common.h`
// ============================================================================

#[repr(C, align(8))]
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct VelaDpCfg {
    pub enabled: u32,
    pub wan_ifindex: u32,
    pub l3_tun_ifindex: u32,
    pub mesh_tun_ifindex: u32,
    pub wan_ipv4: u32,
    pub l3_tun_ipv4: u32,
    pub gw_ipv4: u32,
    pub wan_net_v4: u32,
    pub wan_mask_v4: u32,
    pub wan_ipv6: [u32; 4],
    pub l3_tun_ipv6: [u32; 4],
    pub gw_ipv6: [u32; 4],
    pub wan_net_v6: [u32; 4],
    pub wan_mask_v6: [u32; 4],
    pub edt_rate_bps: u64,
    pub self_cgroup_id: u64,
    pub tproxy_port_v4: u16,
    pub tproxy_port_v6: u16,
    pub cgroup_proxy_port: u16,
    pub l3_tun_mtu: u16,
    pub port_min: u16,
    pub port_mask: u16,
    pub node_mode: u8,
    pub has_v4: u8,
    pub has_v6: u8,
    pub enable_edt: u8,
    pub enable_dns_cache: u8,
    pub enable_tproxy: u8,
    pub _pad: [u8; 2],
}

#[repr(C, align(8))]
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct VelaFlowKeyV4 {
    pub src_ip: u32,
    pub dst_ip: u32,
    pub src_port: u16,
    pub dst_port: u16,
    pub proto: u8,
    pub _pad: [u8; 3],
}

#[repr(C, align(8))]
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct VelaFlowKeyV6 {
    pub src_ip: [u32; 4],
    pub dst_ip: [u32; 4],
    pub src_port: u16,
    pub dst_port: u16,
    pub proto: u8,
    pub _pad: [u8; 3],
}

#[repr(C, align(8))]
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct VelaFlowCacheVal {
    pub last_seen_ns: u64,
    pub target_ifindex: u32,
    pub real_ip_v4: u32,
    pub nat_port: u16,
    pub endpoint_id: u16,
    pub endpoint_gen: u16,
    pub group_id: u16,
    pub action: u8,
    pub flags: u8,
    pub allow_udp: u8,
    pub _pad: [u8; 5],
}

#[repr(C, align(8))]
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct VelaGroupActive {
    pub target_ifindex: u32,
    pub endpoint_id: u16,
    pub endpoint_gen: u16,
    pub tproxy_port: u16,
    pub action: u8,
    pub allow_udp: u8,
    pub _pad: [u8; 4],
}

#[repr(C, align(8))]
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct VelaEndpointState {
    pub alive: u32,
    pub generation: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub(crate) struct VelaPolicyVal {
    pub group_id: u16,
    pub action: u8,
    pub _pad: u8,
}

#[repr(C, align(8))]
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct VelaFakeipL3Val {
    pub real_ip_v6: [u32; 4],
    pub real_ip_v4: u32,
    pub group_id: u16,
    pub is_v6: u8,
    pub valid: u8,
}

#[repr(C, align(8))]
#[derive(Clone, Copy, Debug)]
pub(crate) struct VelaDnsCacheKey {
    pub qname_hash: u64,
    pub qtype: u16,
    pub qclass: u16,
    pub qname_len: u16,
    pub _pad: u16,
    pub qname: [u8; 48],
}

impl Default for VelaDnsCacheKey {
    fn default() -> Self {
        Self {
            qname_hash: 0,
            qtype: 0,
            qclass: 0,
            qname_len: 0,
            _pad: 0,
            qname: [0; 48],
        }
    }
}

#[repr(C, align(8))]
#[derive(Clone, Copy, Debug)]
pub(crate) struct VelaDnsCacheVal {
    pub expires_ns: u64,
    pub resp_len: u16,
    pub _pad: [u8; 6],
    pub resp: [u8; 112],
}

impl Default for VelaDnsCacheVal {
    fn default() -> Self {
        Self {
            expires_ns: 0,
            resp_len: 0,
            _pad: [0; 6],
            resp: [0; 112],
        }
    }
}

#[repr(C, align(8))]
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct VelaOrigDstVal {
    pub orig_ip_v6: [u32; 4],
    pub orig_ip_v4: u32,
    pub orig_port: u16,
    pub family: u8,
    pub proto: u8,
}

#[repr(C, align(4))]
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct VelaSockhashKey {
    pub sip4: u32,
    pub dip4: u32,
    pub sport: u16,
    pub dport: u16,
    pub family: u8,
    pub _pad: [u8; 3],
}

#[repr(C, align(8))]
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct VelaDpScratch {
    pub ip_off: u32,
    pub l4_off: u32,
    pub target_ifindex: u32,
    pub src_ip_v4: u32,
    pub dst_ip_v4: u32,
    pub real_ip_v4: u32,
    pub src_ip_v6: [u32; 4],
    pub dst_ip_v6: [u32; 4],
    pub src_port: u16,
    pub dst_port: u16,
    pub tproxy_port: u16,
    pub group_id: u16,
    pub endpoint_id: u16,
    pub endpoint_gen: u16,
    pub proto: u8,
    pub is_v6: u8,
    pub action: u8,
    pub flags: u8,
    pub is_syn: u8,
    pub is_closing: u8,
    pub tcp_doff: u8,
    pub allow_udp: u8,
    pub old_ttl: u8,
    pub _pad: [u8; 3],
}

#[repr(C, align(8))]
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct VelaDpEvent {
    pub ts_ns: u64,
    pub src_ip_v4: u32,
    pub dst_ip_v4: u32,
    pub src_port: u16,
    pub dst_port: u16,
    pub group_id: u16,
    pub endpoint_id: u16,
    pub event_type: u8,
    pub action: u8,
    pub proto: u8,
    pub _pad: [u8; 5],
}

#[repr(C, align(8))]
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct VelaDpStats {
    pub rx_pkts: u64,
    pub rx_bytes: u64,
    pub fast_hit_pkts: u64,
    pub mesh_pkts: u64,
    pub l3_pkts: u64,
    pub l4_pkts: u64,
    pub direct_pkts: u64,
    pub reject_pkts: u64,
    pub dns_cache_hits: u64,
    pub failover_evictions: u64,
    pub edt_paced_pkts: u64,
    pub sockhash_redirects: u64,
    pub cgroup_redirects: u64,
    pub l3_dnat_pkts: u64,
    pub l3_nat_alloc_fail: u64,
    pub mss_clamped_pkts: u64,
}

impl VelaDpStats {
    fn accumulate(&mut self, other: &Self) {
        self.rx_pkts = self.rx_pkts.wrapping_add(other.rx_pkts);
        self.rx_bytes = self.rx_bytes.wrapping_add(other.rx_bytes);
        self.fast_hit_pkts = self.fast_hit_pkts.wrapping_add(other.fast_hit_pkts);
        self.mesh_pkts = self.mesh_pkts.wrapping_add(other.mesh_pkts);
        self.l3_pkts = self.l3_pkts.wrapping_add(other.l3_pkts);
        self.l4_pkts = self.l4_pkts.wrapping_add(other.l4_pkts);
        self.direct_pkts = self.direct_pkts.wrapping_add(other.direct_pkts);
        self.reject_pkts = self.reject_pkts.wrapping_add(other.reject_pkts);
        self.dns_cache_hits = self.dns_cache_hits.wrapping_add(other.dns_cache_hits);
        self.failover_evictions = self
            .failover_evictions
            .wrapping_add(other.failover_evictions);
        self.edt_paced_pkts = self.edt_paced_pkts.wrapping_add(other.edt_paced_pkts);
        self.sockhash_redirects = self
            .sockhash_redirects
            .wrapping_add(other.sockhash_redirects);
        self.cgroup_redirects = self.cgroup_redirects.wrapping_add(other.cgroup_redirects);
        self.l3_dnat_pkts = self.l3_dnat_pkts.wrapping_add(other.l3_dnat_pkts);
        self.l3_nat_alloc_fail = self.l3_nat_alloc_fail.wrapping_add(other.l3_nat_alloc_fail);
        self.mss_clamped_pkts = self.mss_clamped_pkts.wrapping_add(other.mss_clamped_pkts);
    }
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

// Compile-time ABI verification against `vela/bpf/tc_nat_common.h`
const _: () = assert!(size_of::<VelaDpCfg>() == 160);
const _: () = assert!(size_of::<VelaFlowKeyV4>() == 16);
const _: () = assert!(size_of::<VelaFlowKeyV6>() == 40);
const _: () = assert!(size_of::<VelaFlowCacheVal>() == 32);
const _: () = assert!(size_of::<VelaGroupActive>() == 16);
const _: () = assert!(size_of::<VelaEndpointState>() == 8);
const _: () = assert!(size_of::<VelaPolicyVal>() == 4);
const _: () = assert!(size_of::<VelaFakeipL3Val>() == 24);
const _: () = assert!(size_of::<VelaDnsCacheKey>() == 64);
const _: () = assert!(size_of::<VelaDnsCacheVal>() == 128);
const _: () = assert!(size_of::<VelaOrigDstVal>() == 24);
const _: () = assert!(size_of::<VelaSockhashKey>() == 16);
const _: () = assert!(size_of::<VelaDpScratch>() == 80);
const _: () = assert!(size_of::<VelaDpEvent>() == 32);
const _: () = assert!(size_of::<VelaDpStats>() == 128);

/// Abstraction boundary for future Linux 6.1+ `io_uring` and 6.9+ `bpf_arena` backends.
#[allow(dead_code)]
pub(crate) trait DataplaneIoBackend: Send + Sync {
    fn backend_name(&self) -> &'static str;
    fn supports_zero_copy_splice(&self) -> bool;
    fn supports_edt_pacing(&self) -> bool;
    fn supports_bpf_arena(&self) -> bool {
        false
    }
}

/// Probed kernel capabilities for graceful feature downgrade (zero hardcoded kernel versions).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct DataplaneCaps {
    pub no_common_lru: bool,
    pub rodata_frozen: bool,
    pub tproxy_assign: bool,
    pub edt_pacing: bool,
    pub cgroup_l4: bool,
    pub sockhash_splice: bool,
    pub ringbuf_events: bool,
}

/// Built O(1) IPv4 2-level direct-index ARRAY tables (`/0../24`) + rare `/25../32` LPM exceptions.
#[derive(Debug, Default)]
pub(crate) struct CompiledIpv4PolicyTables {
    pub l1_updates: HashMap<u32, u32>,
    pub l2_updates: HashMap<u32, VelaPolicyVal>,
    pub lpm_exceptions: Vec<(Ipv4Cidr, VelaPolicyVal)>,
}

/// Compile IPv4 policy rules `(cidr, action, group_id)` into O(1) 2-level ARRAY + `/25../32` LPM.
/// Longer prefix length always takes precedence over shorter prefix length.
pub(crate) fn build_ipv4_policy_tables(rules: &[(Ipv4Cidr, u8, u16)]) -> CompiledIpv4PolicyTables {
    let mut sorted = rules.to_vec();
    // Apply shortest prefixes first so more-specific prefixes overwrite them cleanly.
    sorted.sort_by_key(|(c, _, _)| c.network_length());

    // Track per-/16 leaf or expanded [256] L2 entries and whether /25../32 exceptions exist.
    enum Slot {
        Leaf(VelaPolicyVal),
        Expanded(Box<[VelaPolicyVal; 256]>),
    }
    let mut l1_slots: HashMap<u16, Slot> = HashMap::new();
    let mut has_lpm: HashMap<u16, bool> = HashMap::new();
    let mut lpm_exceptions = Vec::new();

    for (cidr, action, group_id) in sorted {
        let val = VelaPolicyVal {
            group_id,
            action,
            _pad: 0,
        };
        let net = u32::from(cidr.first_address());
        let plen = cidr.network_length();
        if plen <= 16 {
            let start_l1 = (net >> 16) as u32;
            let count = 1u32 << (16 - plen);
            for idx in start_l1..(start_l1 + count).min(65536) {
                l1_slots.insert(idx as u16, Slot::Leaf(val));
            }
        } else if plen <= 24 {
            let l1_idx = (net >> 16) as u16;
            let base_b2 = ((net >> 8) & 0xff) as usize;
            let count = 1usize << (24 - plen);
            let slot = l1_slots
                .entry(l1_idx)
                .or_insert_with(|| Slot::Leaf(VelaPolicyVal::default()));
            if let Slot::Leaf(existing) = *slot {
                *slot = Slot::Expanded(Box::new([existing; 256]));
            }
            if let Slot::Expanded(arr) = slot {
                for b2 in base_b2..(base_b2 + count).min(256) {
                    arr[b2] = val;
                }
            }
        } else {
            let l1_idx = (net >> 16) as u16;
            has_lpm.insert(l1_idx, true);
            lpm_exceptions.push((cidr, val));
        }
    }

    let mut out = CompiledIpv4PolicyTables {
        l1_updates: HashMap::new(),
        l2_updates: HashMap::new(),
        lpm_exceptions,
    };

    // Pre-compute majority value and exception count for every expanded /16 so we allocate the
    // 256 L2 blocks to the /16s that save the most LPM entries and preserve non-DIRECT bases on
    // overflow (e.g. `0.0.0.0/0 -> PROXY` with `geoip-cn -> DIRECT` holes).
    let mut expanded_summary: HashMap<u16, (VelaPolicyVal, usize)> = HashMap::new();
    let mut candidates: Vec<(u16, usize)> = Vec::new();
    for (&l1_idx, slot) in &l1_slots {
        if let Slot::Expanded(arr) = slot {
            let mut counts: Vec<(VelaPolicyVal, usize)> = Vec::new();
            for &pv in arr.iter() {
                if let Some((_, cnt)) = counts.iter_mut().find(|(v, _)| *v == pv) {
                    *cnt += 1;
                } else {
                    counts.push((pv, 1));
                }
            }
            let (base_pv, base_cnt) = counts
                .into_iter()
                .max_by(|(a_val, a_cnt), (b_val, b_cnt)| {
                    a_cnt
                        .cmp(b_cnt)
                        .then_with(|| b_val.action.cmp(&a_val.action))
                        .then_with(|| b_val.group_id.cmp(&a_val.group_id))
                })
                .unwrap_or((VelaPolicyVal::default(), 256));
            let exc_count = 256usize.saturating_sub(base_cnt);
            expanded_summary.insert(l1_idx, (base_pv, exc_count));
            if exc_count > 0 {
                candidates.push((l1_idx, exc_count));
            }
        }
    }
    candidates.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    let l2_selected: HashSet<u16> = candidates
        .into_iter()
        .take(256)
        .map(|(idx, _)| idx)
        .collect();

    let mut next_block: u32 = 0;
    let mut keys: Vec<u16> = l1_slots
        .keys()
        .copied()
        .chain(has_lpm.keys().copied())
        .collect();
    keys.sort_unstable();
    keys.dedup();

    for l1_idx in keys {
        let lpm_bit = if has_lpm.get(&l1_idx).copied().unwrap_or(false) {
            VELA_L1_FLAG_HAS_LPM
        } else {
            0
        };
        match l1_slots.get(&l1_idx) {
            Some(Slot::Expanded(arr)) if l2_selected.contains(&l1_idx) && next_block < 256 => {
                let blk = next_block;
                next_block += 1;
                out.l1_updates
                    .insert(u32::from(l1_idx), VELA_L1_FLAG_BRANCH | lpm_bit | blk);
                for (b2, &pv) in arr.iter().enumerate() {
                    out.l2_updates.insert((blk << 8) | (b2 as u32), pv);
                }
            }
            Some(Slot::Leaf(pv)) => {
                let packed = lpm_bit | ((u32::from(pv.group_id)) << 8) | u32::from(pv.action);
                out.l1_updates.insert(u32::from(l1_idx), packed);
            }
            Some(Slot::Expanded(arr)) => {
                // Uniform /16 or overflow beyond 256 L2 blocks: encode the majority `base_pv`
                // directly in the L1 leaf and push ONLY `/24` entries that differ from `base_pv`
                // into `policy_lpm_v4`. BPF `lookup_policy_v4` falls back to L1 leaf on LPM miss.
                let (base_pv, exc_count) = expanded_summary
                    .get(&l1_idx)
                    .copied()
                    .unwrap_or((VelaPolicyVal::default(), 0));
                let eff_lpm_bit = if exc_count > 0 {
                    VELA_L1_FLAG_HAS_LPM
                } else {
                    lpm_bit
                };
                let packed =
                    eff_lpm_bit | ((u32::from(base_pv.group_id)) << 8) | u32::from(base_pv.action);
                out.l1_updates.insert(u32::from(l1_idx), packed);
                if exc_count > 0 {
                    for (b2, &pv) in arr.iter().enumerate() {
                        if pv != base_pv {
                            let ip = Ipv4Addr::from((u32::from(l1_idx) << 16) | ((b2 as u32) << 8));
                            if let Ok(c) = Ipv4Cidr::new(ip, 24) {
                                out.lpm_exceptions.push((c, pv));
                            }
                        }
                    }
                }
            }
            None => {
                out.l1_updates.insert(u32::from(l1_idx), lpm_bit);
            }
        }
    }
    out
}

/// FNV-1a hash matching `vela_dataplane.bpf.c` `try_dns_cache_reply_v4`.
pub(crate) fn hash_dns_qname_wire(qname_wire: &[u8]) -> u64 {
    let mut h: u64 = 14_695_981_039_346_656_037;
    for &b in qname_wire {
        h ^= u64::from(b);
        h = h.wrapping_mul(1_099_511_628_211);
        if b == 0 {
            break;
        }
    }
    h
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

fn monotonic_ns() -> u64 {
    let mut ts: libc::timespec = unsafe { std::mem::zeroed() };
    unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut ts) };
    (ts.tv_sec as u64)
        .saturating_mul(1_000_000_000)
        .saturating_add(ts.tv_nsec as u64)
}

#[derive(Default)]
struct SyncedPolicyState {
    prev_l1_keys: HashSet<u32>,
    prev_lpm_v4_keys: HashSet<LpmKeyV4>,
    prev_lpm_v6_keys: HashSet<LpmKeyV6>,
    max_group_id_written: u32,
}

#[allow(dead_code)]
pub(crate) struct LinuxBpfDataplane {
    pub caps: DataplaneCaps,
    pub classify_prog_fd: OwnedFd,
    pub mesh_prog_fd: OwnedFd,
    pub native_l3_prog_fd: OwnedFd,
    pub proxy_l4_prog_fd: Option<OwnedFd>,
    pub l3_tun_ingress_prog_fd: OwnedFd,
    pub egress_edt_prog_fd: Option<OwnedFd>,
    pub cgroup_connect4_fd: Option<OwnedFd>,
    pub cgroup_connect6_fd: Option<OwnedFd>,
    pub cgroup_sendmsg4_fd: Option<OwnedFd>,
    pub cgroup_sendmsg6_fd: Option<OwnedFd>,
    pub sk_skb_verdict_fd: Option<OwnedFd>,
    pub sk_msg_verdict_fd: Option<OwnedFd>,

    _rodata_map_fd: Option<OwnedFd>,
    dp_cfg_map_fd: OwnedFd,
    stage_progs_fd: OwnedFd,
    _dp_scratch_map_fd: OwnedFd,
    dp_stats_map_fd: OwnedFd,
    _edt_last_ns_map_fd: OwnedFd,
    flow_cache_v4_fd: OwnedFd,
    flow_cache_v6_fd: OwnedFd,
    policy_v4_l1_fd: OwnedFd,
    policy_v4_l2_fd: OwnedFd,
    policy_lpm_v4_fd: OwnedFd,
    policy_lpm_v6_fd: OwnedFd,
    group_active_map_fd: OwnedFd,
    endpoint_state_map_fd: OwnedFd,
    fakeip_l3_v4_map_fd: OwnedFd,
    _fakeip_rev_v4_map_fd: OwnedFd,
    _dp_nat4_egress_fd: OwnedFd,
    _dp_nat4_ingress_fd: OwnedFd,
    _dp_nat6_egress_fd: OwnedFd,
    _dp_nat6_ingress_fd: OwnedFd,
    dns_cache_map_fd: OwnedFd,
    orig_dst_map_fd: OwnedFd,
    sockhash_map_fd: Option<OwnedFd>,
    sockhash_peer_map_fd: OwnedFd,
    _dp_events_rb_fd: Option<OwnedFd>,

    possible_cpus: usize,
    attached_wan_ifindex: Option<i32>,
    attached_l3_tun_ifindex: Option<i32>,
    attached_edt: bool,
    attached_cgroup_fd: Option<OwnedFd>,
    synced_policy: Mutex<SyncedPolicyState>,
}

impl DataplaneIoBackend for LinuxBpfDataplane {
    fn backend_name(&self) -> &'static str {
        "linux-modular-tc-cgroup-sockhash-ebpf"
    }

    fn supports_zero_copy_splice(&self) -> bool {
        self.caps.sockhash_splice
    }

    fn supports_edt_pacing(&self) -> bool {
        self.caps.edt_pacing
    }
}

#[allow(dead_code)]
impl LinuxBpfDataplane {
    /// Load and verify all eBPF micro-modules with frozen `.rodata` topology constants and
    /// automatic kernel capability probing.
    pub(crate) fn load(mut cfg: VelaDpCfg) -> Result<Self> {
        if cfg.port_min == 0 {
            cfg.port_min = VELA_DP_PORT_MIN;
        }
        if cfg.port_mask == 0 {
            cfg.port_mask = VELA_DP_PORT_MASK;
        }

        let mut caps = DataplaneCaps::default();

        // 1. Freeze .rodata topology constants so verifier dead-code-eliminates unused branches.
        let rodata_map_fd = if let Some(mut ro) = parse_bpf_elf_rodata(VELA_DP_BPF_ELF)? {
            ro.set_u32("cfg_node_mode", u32::from(cfg.node_mode));
            ro.set_u32("cfg_has_v6", u32::from(cfg.has_v6));
            ro.set_u32("cfg_enable_edt", u32::from(cfg.enable_edt));
            ro.set_u32("cfg_enable_dns_cache", u32::from(cfg.enable_dns_cache));
            ro.set_u32("cfg_enable_tproxy", u32::from(cfg.enable_tproxy));
            ro.set_u32("cfg_wan_ifindex", cfg.wan_ifindex);
            ro.set_u32("cfg_l3_tun_ifindex", cfg.l3_tun_ifindex);
            ro.set_u32("cfg_mesh_tun_ifindex", cfg.mesh_tun_ifindex);

            let fd = match bpf_map_create_with_flags(
                BPF_MAP_TYPE_ARRAY,
                size_of::<u32>() as u32,
                ro.bytes.len() as u32,
                1,
                BPF_F_RDONLY_PROG,
                "vela_dp_rodata",
            ) {
                Ok(fd) => fd,
                Err(_) => bpf_map_create(
                    BPF_MAP_TYPE_ARRAY,
                    size_of::<u32>() as u32,
                    ro.bytes.len() as u32,
                    1,
                    "vela_dp_rodata",
                )
                .context("create .rodata map")?,
            };
            bpf_map_update_elem_bytes(&fd, &0u32.to_ne_bytes(), &ro.bytes)
                .context("populate .rodata map")?;
            caps.rodata_frozen = bpf_map_freeze(&fd).is_ok();
            Some(fd)
        } else {
            None
        };

        // 2. Create BPF maps (per-CPU lockless LRU wherever hot).
        let dp_cfg_map_fd = bpf_map_create(
            BPF_MAP_TYPE_ARRAY,
            size_of::<u32>() as u32,
            size_of::<VelaDpCfg>() as u32,
            1,
            "vela_dp_cfg",
        )
        .context("create dp_cfg_map")?;

        let stage_progs_fd = bpf_map_create(
            BPF_MAP_TYPE_PROG_ARRAY,
            size_of::<u32>() as u32,
            size_of::<u32>() as u32,
            VELA_STAGE_MAX,
            "vela_dp_stages",
        )
        .context("create stage_progs")?;

        let dp_scratch_map_fd = bpf_map_create(
            BPF_MAP_TYPE_PERCPU_ARRAY,
            size_of::<u32>() as u32,
            size_of::<VelaDpScratch>() as u32,
            1,
            "vela_dp_scrat",
        )
        .context("create dp_scratch_map")?;

        let dp_stats_map_fd = bpf_map_create(
            BPF_MAP_TYPE_PERCPU_ARRAY,
            size_of::<u32>() as u32,
            size_of::<VelaDpStats>() as u32,
            1,
            "vela_dp_stats",
        )
        .context("create dp_stats_map")?;

        let edt_last_ns_map_fd = bpf_map_create(
            BPF_MAP_TYPE_PERCPU_ARRAY,
            size_of::<u32>() as u32,
            size_of::<u64>() as u32,
            1,
            "vela_dp_edt",
        )
        .context("create edt_last_ns_map")?;

        let (flow_cache_v4_fd, lru_ok) = bpf_map_create_lru_no_common(
            size_of::<VelaFlowKeyV4>() as u32,
            size_of::<VelaFlowCacheVal>() as u32,
            VELA_DP_FLOW_MAX_ENTRIES,
            "vela_flow_v4",
        )
        .context("create flow_cache_v4")?;
        caps.no_common_lru = lru_ok;

        let (flow_cache_v6_fd, _) = bpf_map_create_lru_no_common(
            size_of::<VelaFlowKeyV6>() as u32,
            size_of::<VelaFlowCacheVal>() as u32,
            VELA_DP_FLOW_MAX_ENTRIES,
            "vela_flow_v6",
        )
        .context("create flow_cache_v6")?;

        let policy_v4_l1_fd = bpf_map_create(
            BPF_MAP_TYPE_ARRAY,
            size_of::<u32>() as u32,
            size_of::<u32>() as u32,
            VELA_DP_L1_ENTRIES,
            "vela_pol_v4_l1",
        )
        .context("create policy_v4_l1")?;

        let policy_v4_l2_fd = bpf_map_create(
            BPF_MAP_TYPE_ARRAY,
            size_of::<u32>() as u32,
            size_of::<VelaPolicyVal>() as u32,
            VELA_DP_L2_ENTRIES,
            "vela_pol_v4_l2",
        )
        .context("create policy_v4_l2")?;

        let policy_lpm_v4_fd = bpf_map_create_with_flags(
            BPF_MAP_TYPE_LPM_TRIE,
            size_of::<LpmKeyV4>() as u32,
            size_of::<VelaPolicyVal>() as u32,
            VELA_DP_LPM_MAX_ENTRIES,
            BPF_F_NO_PREALLOC,
            "vela_pol_lpm4",
        )
        .context("create policy_lpm_v4")?;

        let policy_lpm_v6_fd = bpf_map_create_with_flags(
            BPF_MAP_TYPE_LPM_TRIE,
            size_of::<LpmKeyV6>() as u32,
            size_of::<VelaPolicyVal>() as u32,
            VELA_DP_LPM_MAX_ENTRIES,
            BPF_F_NO_PREALLOC,
            "vela_pol_lpm6",
        )
        .context("create policy_lpm_v6")?;

        let group_active_map_fd = bpf_map_create(
            BPF_MAP_TYPE_ARRAY,
            size_of::<u32>() as u32,
            size_of::<VelaGroupActive>() as u32,
            VELA_DP_GROUP_MAX_ENTRIES,
            "vela_grp_act",
        )
        .context("create group_active_map")?;

        let endpoint_state_map_fd = bpf_map_create(
            BPF_MAP_TYPE_ARRAY,
            size_of::<u32>() as u32,
            size_of::<VelaEndpointState>() as u32,
            VELA_DP_ENDPOINT_MAX_ENTRIES,
            "vela_ep_state",
        )
        .context("create endpoint_state_map")?;

        let (fakeip_l3_v4_map_fd, _) = bpf_map_create_lru_no_common(
            size_of::<u32>() as u32,
            size_of::<VelaFakeipL3Val>() as u32,
            VELA_DP_FAKEIP_MAX_ENTRIES,
            "vela_fakeip4",
        )
        .context("create fakeip_l3_v4_map")?;

        let (fakeip_rev_v4_map_fd, _) = bpf_map_create_lru_no_common(
            size_of::<u32>() as u32,
            size_of::<u32>() as u32,
            VELA_DP_FAKEIP_MAX_ENTRIES,
            "vela_fakerev4",
        )
        .context("create fakeip_rev_v4_map")?;

        let (dp_nat4_egress_fd, _) = bpf_map_create_lru_no_common(
            size_of::<Nat4EgressKey>() as u32,
            size_of::<Nat4EgressVal>() as u32,
            VELA_TC_NAT_MAX_ENTRIES,
            "vela_dp_n4eg",
        )
        .context("create dp_nat4_egress_map")?;

        let (dp_nat4_ingress_fd, _) = bpf_map_create_lru_no_common(
            size_of::<NatIngressKey>() as u32,
            size_of::<Nat4IngressVal>() as u32,
            VELA_TC_NAT_MAX_ENTRIES,
            "vela_dp_n4in",
        )
        .context("create dp_nat4_ingress_map")?;

        let (dp_nat6_egress_fd, _) = bpf_map_create_lru_no_common(
            size_of::<Nat6EgressKey>() as u32,
            size_of::<Nat6EgressVal>() as u32,
            VELA_TC_NAT_MAX_ENTRIES,
            "vela_dp_n6eg",
        )
        .context("create dp_nat6_egress_map")?;

        let (dp_nat6_ingress_fd, _) = bpf_map_create_lru_no_common(
            size_of::<NatIngressKey>() as u32,
            size_of::<Nat6IngressVal>() as u32,
            VELA_TC_NAT_MAX_ENTRIES,
            "vela_dp_n6in",
        )
        .context("create dp_nat6_ingress_map")?;

        let (dns_cache_map_fd, _) = bpf_map_create_lru_no_common(
            size_of::<VelaDnsCacheKey>() as u32,
            size_of::<VelaDnsCacheVal>() as u32,
            VELA_DP_DNS_MAX_ENTRIES,
            "vela_dns_cache",
        )
        .context("create dns_cache_map")?;

        let (orig_dst_map_fd, _) = bpf_map_create_lru_no_common(
            size_of::<u64>() as u32,
            size_of::<VelaOrigDstVal>() as u32,
            VELA_DP_ORIG_DST_ENTRIES,
            "vela_orig_dst",
        )
        .context("create orig_dst_map")?;

        let sockhash_map_fd = bpf_map_create(
            BPF_MAP_TYPE_SOCKHASH,
            size_of::<VelaSockhashKey>() as u32,
            size_of::<u32>() as u32,
            VELA_DP_SOCKHASH_ENTRIES,
            "vela_sockhash",
        )
        .ok();

        let (sockhash_peer_map_fd, _) = bpf_map_create_lru_no_common(
            size_of::<VelaSockhashKey>() as u32,
            size_of::<VelaSockhashKey>() as u32,
            VELA_DP_SOCKHASH_ENTRIES,
            "vela_sh_peer",
        )
        .context("create sockhash_peer_map")?;

        let dp_events_rb_fd =
            bpf_map_create(BPF_MAP_TYPE_RINGBUF, 0, 0, 64 * 1024, "vela_dp_ev_rb").ok();
        caps.ringbuf_events = dp_events_rb_fd.is_some();

        let mut map_fds: HashMap<&str, i32> = HashMap::new();
        map_fds.insert("dp_cfg_map", dp_cfg_map_fd.as_raw_fd());
        map_fds.insert("stage_progs", stage_progs_fd.as_raw_fd());
        map_fds.insert("dp_scratch_map", dp_scratch_map_fd.as_raw_fd());
        map_fds.insert("dp_stats_map", dp_stats_map_fd.as_raw_fd());
        map_fds.insert("edt_last_ns_map", edt_last_ns_map_fd.as_raw_fd());
        map_fds.insert("flow_cache_v4", flow_cache_v4_fd.as_raw_fd());
        map_fds.insert("flow_cache_v6", flow_cache_v6_fd.as_raw_fd());
        map_fds.insert("policy_v4_l1", policy_v4_l1_fd.as_raw_fd());
        map_fds.insert("policy_v4_l2", policy_v4_l2_fd.as_raw_fd());
        map_fds.insert("policy_lpm_v4", policy_lpm_v4_fd.as_raw_fd());
        map_fds.insert("policy_lpm_v6", policy_lpm_v6_fd.as_raw_fd());
        map_fds.insert("group_active_map", group_active_map_fd.as_raw_fd());
        map_fds.insert("endpoint_state_map", endpoint_state_map_fd.as_raw_fd());
        map_fds.insert("fakeip_l3_v4_map", fakeip_l3_v4_map_fd.as_raw_fd());
        map_fds.insert("fakeip_rev_v4_map", fakeip_rev_v4_map_fd.as_raw_fd());
        map_fds.insert("dp_nat4_egress_map", dp_nat4_egress_fd.as_raw_fd());
        map_fds.insert("dp_nat4_ingress_map", dp_nat4_ingress_fd.as_raw_fd());
        map_fds.insert("dp_nat6_egress_map", dp_nat6_egress_fd.as_raw_fd());
        map_fds.insert("dp_nat6_ingress_map", dp_nat6_ingress_fd.as_raw_fd());
        map_fds.insert("dns_cache_map", dns_cache_map_fd.as_raw_fd());
        map_fds.insert("orig_dst_map", orig_dst_map_fd.as_raw_fd());
        map_fds.insert("sockhash_peer_map", sockhash_peer_map_fd.as_raw_fd());
        if let Some(ref fd) = sockhash_map_fd {
            map_fds.insert("sockhash_map", fd.as_raw_fd());
        }
        if let Some(ref fd) = dp_events_rb_fd {
            map_fds.insert("dp_events_rb", fd.as_raw_fd());
        }

        let ro_fd = rodata_map_fd.as_ref().map(AsRawFd::as_raw_fd);
        let load_prog =
            |sec: &str, func: &str, prog_type: u32, attach_type: Option<u32>| -> Result<OwnedFd> {
                let mut parsed = parse_bpf_elf(VELA_DP_BPF_ELF, sec, func)?;
                patch_bpf_relocs(&mut parsed.insns, &parsed.relocs, &map_fds, ro_fd, func)?;
                bpf_prog_load_typed(prog_type, attach_type, &parsed.insns, func, b"GPL\0")
            };

        // 3. Load core TC pipeline micro-modules + populate 1-hop PROG_ARRAY.
        let classify_prog_fd = load_prog(
            "tc/classify",
            "vela_dp_classify",
            BPF_PROG_TYPE_SCHED_CLS,
            None,
        )?;
        let mesh_prog_fd = load_prog(
            "tc/mesh",
            "vela_dp_stage_mesh",
            BPF_PROG_TYPE_SCHED_CLS,
            None,
        )?;
        let native_l3_prog_fd = load_prog(
            "tc/native_l3",
            "vela_dp_stage_native_l3",
            BPF_PROG_TYPE_SCHED_CLS,
            None,
        )?;
        let proxy_l4_prog_fd = load_prog(
            "tc/proxy_l4",
            "vela_dp_stage_proxy_l4",
            BPF_PROG_TYPE_SCHED_CLS,
            None,
        )
        .ok();
        caps.tproxy_assign = proxy_l4_prog_fd.is_some();

        let l3_tun_ingress_prog_fd = load_prog(
            "tc/l3_tun_ingress",
            "vela_dp_l3_tun_ingress",
            BPF_PROG_TYPE_SCHED_CLS,
            None,
        )?;

        bpf_map_update_elem(
            &stage_progs_fd,
            &VELA_STAGE_MESH,
            &(mesh_prog_fd.as_raw_fd() as u32),
        )
        .context("register tc/mesh in PROG_ARRAY")?;
        bpf_map_update_elem(
            &stage_progs_fd,
            &VELA_STAGE_NATIVE_L3,
            &(native_l3_prog_fd.as_raw_fd() as u32),
        )
        .context("register tc/native_l3 in PROG_ARRAY")?;
        if let Some(ref p4) = proxy_l4_prog_fd {
            bpf_map_update_elem(
                &stage_progs_fd,
                &VELA_STAGE_PROXY_L4,
                &(p4.as_raw_fd() as u32),
            )
            .context("register tc/proxy_l4 in PROG_ARRAY")?;
        }

        // 4. Optional kernel-version-dependent modules (EDT >= 5.18, cgroup L4, SOCKHASH).
        let egress_edt_prog_fd = load_prog(
            "tc/egress_edt",
            "vela_dp_egress_edt",
            BPF_PROG_TYPE_SCHED_CLS,
            None,
        )
        .ok();
        caps.edt_pacing = egress_edt_prog_fd.is_some();

        let cgroup_connect4_fd = load_prog(
            "cgroup/connect4",
            "vela_dp_cgroup_connect4",
            BPF_PROG_TYPE_CGROUP_SOCK_ADDR,
            Some(BPF_CGROUP_INET4_CONNECT),
        )
        .ok();
        let cgroup_connect6_fd = load_prog(
            "cgroup/connect6",
            "vela_dp_cgroup_connect6",
            BPF_PROG_TYPE_CGROUP_SOCK_ADDR,
            Some(BPF_CGROUP_INET6_CONNECT),
        )
        .ok();
        let cgroup_sendmsg4_fd = load_prog(
            "cgroup/sendmsg4",
            "vela_dp_cgroup_sendmsg4",
            BPF_PROG_TYPE_CGROUP_SOCK_ADDR,
            Some(BPF_CGROUP_UDP4_SENDMSG),
        )
        .ok();
        let cgroup_sendmsg6_fd = load_prog(
            "cgroup/sendmsg6",
            "vela_dp_cgroup_sendmsg6",
            BPF_PROG_TYPE_CGROUP_SOCK_ADDR,
            Some(BPF_CGROUP_UDP6_SENDMSG),
        )
        .ok();
        caps.cgroup_l4 = cgroup_connect4_fd.is_some();

        let (sk_skb_verdict_fd, sk_msg_verdict_fd) = if let Some(ref sh_fd) = sockhash_map_fd {
            let sk_skb = load_prog(
                "sk_skb/stream_verdict",
                "vela_dp_sk_skb_verdict",
                BPF_PROG_TYPE_SK_SKB,
                Some(BPF_SK_SKB_STREAM_VERDICT),
            )
            .ok();
            let sk_msg = load_prog(
                "sk_msg",
                "vela_dp_sk_msg_verdict",
                BPF_PROG_TYPE_SK_MSG,
                Some(BPF_SK_MSG_VERDICT),
            )
            .ok();
            let mut attached = false;
            if let Some(ref p) = sk_skb {
                if bpf_prog_attach(
                    sh_fd.as_raw_fd(),
                    p.as_raw_fd(),
                    BPF_SK_SKB_STREAM_VERDICT,
                    0,
                )
                .is_ok()
                {
                    attached = true;
                }
            }
            // Note: `sk_msg` is loaded & verified above for local-to-local capability probing,
            // while network proxy splicing attaches only `sk_skb/stream_verdict` (egress splice).
            caps.sockhash_splice = attached;
            (sk_skb, sk_msg)
        } else {
            (None, None)
        };

        bpf_map_update_elem(&dp_cfg_map_fd, &0u32, &cfg).context("populate dp_cfg_map")?;

        Ok(Self {
            caps,
            classify_prog_fd,
            mesh_prog_fd,
            native_l3_prog_fd,
            proxy_l4_prog_fd,
            l3_tun_ingress_prog_fd,
            egress_edt_prog_fd,
            cgroup_connect4_fd,
            cgroup_connect6_fd,
            cgroup_sendmsg4_fd,
            cgroup_sendmsg6_fd,
            sk_skb_verdict_fd,
            sk_msg_verdict_fd,
            _rodata_map_fd: rodata_map_fd,
            dp_cfg_map_fd,
            stage_progs_fd,
            _dp_scratch_map_fd: dp_scratch_map_fd,
            dp_stats_map_fd,
            _edt_last_ns_map_fd: edt_last_ns_map_fd,
            flow_cache_v4_fd,
            flow_cache_v6_fd,
            policy_v4_l1_fd,
            policy_v4_l2_fd,
            policy_lpm_v4_fd,
            policy_lpm_v6_fd,
            group_active_map_fd,
            endpoint_state_map_fd,
            fakeip_l3_v4_map_fd,
            _fakeip_rev_v4_map_fd: fakeip_rev_v4_map_fd,
            _dp_nat4_egress_fd: dp_nat4_egress_fd,
            _dp_nat4_ingress_fd: dp_nat4_ingress_fd,
            _dp_nat6_egress_fd: dp_nat6_egress_fd,
            _dp_nat6_ingress_fd: dp_nat6_ingress_fd,
            dns_cache_map_fd,
            orig_dst_map_fd,
            sockhash_map_fd,
            sockhash_peer_map_fd,
            _dp_events_rb_fd: dp_events_rb_fd,
            possible_cpus: num_possible_cpus(),
            attached_wan_ifindex: None,
            attached_l3_tun_ifindex: None,
            attached_edt: false,
            attached_cgroup_fd: None,
            synced_policy: Mutex::new(SyncedPolicyState::default()),
        })
    }

    pub(crate) fn update_config(&self, cfg: &VelaDpCfg) -> Result<()> {
        bpf_map_update_elem(&self.dp_cfg_map_fd, &0u32, cfg).context("update dp_cfg_map")
    }

    pub(crate) fn attach_tc(
        &mut self,
        wan_ifindex: i32,
        l3_tun_ifindex: Option<i32>,
        attach_edt: bool,
    ) -> Result<()> {
        tc_ensure_clsact(wan_ifindex).context("clsact on wan")?;
        let _ = tc_detach_ingress_bpf(wan_ifindex, LEGACY_DP_TC_PRIO, DP_TC_HANDLE_INGRESS);
        let _ = tc_detach_ingress_bpf(wan_ifindex, DP_TC_PRIO, DP_TC_HANDLE_INGRESS);
        tc_attach_ingress_bpf(
            wan_ifindex,
            self.classify_prog_fd.as_raw_fd(),
            DP_TC_PRIO,
            DP_TC_HANDLE_INGRESS,
            "vela_dp_classify",
        )
        .context("attach tc/classify on wan")?;
        self.attached_wan_ifindex = Some(wan_ifindex);

        if let Some(tun_if) = l3_tun_ifindex {
            tc_ensure_clsact(tun_if).context("clsact on l3_tun")?;
            let _ = tc_detach_ingress_bpf(tun_if, LEGACY_DP_TC_PRIO, DP_TC_HANDLE_INGRESS);
            let _ = tc_detach_ingress_bpf(tun_if, DP_TC_PRIO, DP_TC_HANDLE_INGRESS);
            tc_attach_ingress_bpf(
                tun_if,
                self.l3_tun_ingress_prog_fd.as_raw_fd(),
                DP_TC_PRIO,
                DP_TC_HANDLE_INGRESS,
                "vela_dp_l3_tun_ingress",
            )
            .context("attach tc/l3_tun_ingress on l3_tun")?;
            self.attached_l3_tun_ifindex = Some(tun_if);
        }

        if attach_edt && let Some(ref edt_fd) = self.egress_edt_prog_fd {
            if tc_ensure_root_fq(wan_ifindex).is_ok() {
                let _ = tc_detach_egress_bpf(wan_ifindex, LEGACY_DP_TC_PRIO, DP_TC_HANDLE_EGRESS);
                let _ = tc_detach_egress_bpf(wan_ifindex, DP_TC_PRIO, DP_TC_HANDLE_EGRESS);
                if tc_attach_egress_bpf(
                    wan_ifindex,
                    edt_fd.as_raw_fd(),
                    DP_TC_PRIO,
                    DP_TC_HANDLE_EGRESS,
                    "vela_dp_egress_edt",
                )
                .is_ok()
                {
                    self.attached_edt = true;
                }
            }
        }
        Ok(())
    }

    pub(crate) fn sync_ipv4_policy(&self, rules: &[(Ipv4Cidr, u8, u16)]) -> Result<()> {
        let compiled = build_ipv4_policy_tables(rules);
        let mut state = self.synced_policy.lock();

        let mut new_lpm_entries: Vec<(LpmKeyV4, VelaPolicyVal)> =
            Vec::with_capacity(compiled.lpm_exceptions.len());
        let mut new_lpm_v4_keys = HashSet::with_capacity(compiled.lpm_exceptions.len());
        for &(cidr, val) in &compiled.lpm_exceptions {
            let key = LpmKeyV4 {
                prefixlen: u32::from(cidr.network_length()),
                addr: ipv4_to_be32(cidr.first_address()),
            };
            new_lpm_v4_keys.insert(key);
            new_lpm_entries.push((key, val));
        }

        // If inserting new LPM keys before deleting stale ones would exceed map capacity,
        // prune stale keys first so hot reloads never hit E2BIG.
        let delete_lpm_first =
            state.prev_lpm_v4_keys.len() + new_lpm_v4_keys.len() > VELA_DP_LPM_MAX_ENTRIES as usize;
        if delete_lpm_first {
            for old_key in state.prev_lpm_v4_keys.difference(&new_lpm_v4_keys) {
                match bpf_map_delete_elem(&self.policy_lpm_v4_fd, old_key) {
                    Ok(()) => {}
                    Err(err) if err.raw_os_error() == Some(libc::ENOENT) => {}
                    Err(err) => return Err(err.into()),
                }
            }
        }

        for (l2_idx, val) in &compiled.l2_updates {
            bpf_map_update_elem(&self.policy_v4_l2_fd, l2_idx, val)?;
        }
        for (key, val) in &new_lpm_entries {
            bpf_map_update_elem(&self.policy_lpm_v4_fd, key, val)?;
        }

        let mut new_l1_keys = HashSet::with_capacity(compiled.l1_updates.len());
        for (&l1_idx, &packed) in &compiled.l1_updates {
            bpf_map_update_elem(&self.policy_v4_l1_fd, &l1_idx, &packed)?;
            new_l1_keys.insert(l1_idx);
        }

        let zero_l1: u32 = 0;
        for &old_l1 in state.prev_l1_keys.difference(&new_l1_keys) {
            bpf_map_update_elem(&self.policy_v4_l1_fd, &old_l1, &zero_l1)?;
        }

        if !delete_lpm_first {
            for old_key in state.prev_lpm_v4_keys.difference(&new_lpm_v4_keys) {
                match bpf_map_delete_elem(&self.policy_lpm_v4_fd, old_key) {
                    Ok(()) => {}
                    Err(err) if err.raw_os_error() == Some(libc::ENOENT) => {}
                    Err(err) => return Err(err.into()),
                }
            }
        }

        state.prev_l1_keys = new_l1_keys;
        state.prev_lpm_v4_keys = new_lpm_v4_keys;
        Ok(())
    }

    pub(crate) fn sync_ipv6_policy(&self, rules: &[(Ipv6Cidr, u8, u16)]) -> Result<()> {
        let mut sorted = rules.to_vec();
        sorted.sort_by_key(|(c, _, _)| c.network_length());

        let mut new_entries: Vec<(LpmKeyV6, VelaPolicyVal)> = Vec::with_capacity(sorted.len());
        let mut new_lpm_v6_keys = HashSet::with_capacity(sorted.len());
        for (cidr, action, group_id) in sorted {
            let key = LpmKeyV6 {
                prefixlen: u32::from(cidr.network_length()),
                addr: ipv6_to_words(cidr.first_address()),
            };
            let val = VelaPolicyVal {
                group_id,
                action,
                _pad: 0,
            };
            new_lpm_v6_keys.insert(key);
            new_entries.push((key, val));
        }

        let mut state = self.synced_policy.lock();
        let delete_lpm_first =
            state.prev_lpm_v6_keys.len() + new_lpm_v6_keys.len() > VELA_DP_LPM_MAX_ENTRIES as usize;
        if delete_lpm_first {
            for old_key in state.prev_lpm_v6_keys.difference(&new_lpm_v6_keys) {
                match bpf_map_delete_elem(&self.policy_lpm_v6_fd, old_key) {
                    Ok(()) => {}
                    Err(err) if err.raw_os_error() == Some(libc::ENOENT) => {}
                    Err(err) => return Err(err.into()),
                }
            }
        }

        for (key, val) in &new_entries {
            bpf_map_update_elem(&self.policy_lpm_v6_fd, key, val)?;
        }

        if !delete_lpm_first {
            for old_key in state.prev_lpm_v6_keys.difference(&new_lpm_v6_keys) {
                match bpf_map_delete_elem(&self.policy_lpm_v6_fd, old_key) {
                    Ok(()) => {}
                    Err(err) if err.raw_os_error() == Some(libc::ENOENT) => {}
                    Err(err) => return Err(err.into()),
                }
            }
        }

        state.prev_lpm_v6_keys = new_lpm_v6_keys;
        Ok(())
    }

    pub(crate) fn set_group_active(&self, group_id: u32, active: VelaGroupActive) -> Result<()> {
        bpf_map_update_elem(&self.group_active_map_fd, &group_id, &active)
            .context("update group_active_map")?;
        if group_id < VELA_DP_GROUP_MAX_ENTRIES {
            let mut state = self.synced_policy.lock();
            if group_id > state.max_group_id_written {
                state.max_group_id_written = group_id;
            }
        }
        Ok(())
    }

    pub(crate) fn clear_unused_groups(&self, active_max_group_id: u32) -> Result<()> {
        let mut state = self.synced_policy.lock();
        let prev_max = state
            .max_group_id_written
            .min(VELA_DP_GROUP_MAX_ENTRIES.saturating_sub(1));
        let start = active_max_group_id.saturating_add(1).max(1);
        if start <= prev_max {
            let direct = VelaGroupActive {
                action: VELA_ACT_DIRECT,
                ..Default::default()
            };
            for gid in start..=prev_max {
                bpf_map_update_elem(&self.group_active_map_fd, &gid, &direct)
                    .context("clear unused group_active_map slot")?;
            }
        }
        state.max_group_id_written = active_max_group_id.min(VELA_DP_GROUP_MAX_ENTRIES - 1);
        Ok(())
    }

    pub(crate) fn set_endpoint_state(
        &self,
        endpoint_id: u32,
        alive: bool,
        generation: u32,
    ) -> Result<()> {
        let st = VelaEndpointState {
            alive: u32::from(alive),
            generation,
        };
        bpf_map_update_elem(&self.endpoint_state_map_fd, &endpoint_id, &st)
            .context("update endpoint_state_map")
    }

    pub(crate) fn upsert_fakeip_l3_v4(
        &self,
        fake_ip: Ipv4Addr,
        real_ip: Ipv4Addr,
        group_id: u16,
    ) -> Result<()> {
        let key = ipv4_to_be32(fake_ip);
        let val = VelaFakeipL3Val {
            real_ip_v6: [0; 4],
            real_ip_v4: ipv4_to_be32(real_ip),
            group_id,
            is_v6: 0,
            valid: 1,
        };
        bpf_map_update_elem(&self.fakeip_l3_v4_map_fd, &key, &val)
            .context("update fakeip_l3_v4_map")
    }

    pub(crate) fn upsert_dns_cache_v4(
        &self,
        qname_wire: &[u8],
        qtype: u16,
        qclass: u16,
        resp_wire: &[u8],
        ttl: Duration,
    ) -> Result<()> {
        if qname_wire.is_empty()
            || qname_wire.len() > 48
            || resp_wire.len() < 12
            || resp_wire.len() > 112
        {
            return Ok(());
        }
        let mut key = VelaDnsCacheKey {
            qname_hash: hash_dns_qname_wire(qname_wire),
            qtype,
            qclass,
            qname_len: qname_wire.len() as u16,
            _pad: 0,
            qname: [0; 48],
        };
        key.qname[..qname_wire.len()].copy_from_slice(qname_wire);

        let mut val = VelaDnsCacheVal {
            expires_ns: monotonic_ns().saturating_add(ttl.as_nanos() as u64),
            resp_len: resp_wire.len() as u16,
            _pad: [0; 6],
            resp: [0; 112],
        };
        val.resp[..resp_wire.len()].copy_from_slice(resp_wire);
        bpf_map_update_elem(&self.dns_cache_map_fd, &key, &val).context("update dns_cache_map")
    }

    pub(crate) fn register_sockhash_pair(
        &self,
        a_fd: i32,
        a_key: VelaSockhashKey,
        b_fd: i32,
        b_key: VelaSockhashKey,
    ) -> Result<()> {
        let Some(ref sh_fd) = self.sockhash_map_fd else {
            return Ok(());
        };
        bpf_map_update_elem(&self.sockhash_peer_map_fd, &a_key, &b_key)?;
        bpf_map_update_elem(&self.sockhash_peer_map_fd, &b_key, &a_key)?;
        bpf_map_update_elem(sh_fd, &a_key, &(a_fd as u32))?;
        bpf_map_update_elem(sh_fd, &b_key, &(b_fd as u32))?;
        Ok(())
    }

    pub(crate) fn unregister_sockhash_pair(&self, a_key: VelaSockhashKey, b_key: VelaSockhashKey) {
        let _ = bpf_map_delete_elem(&self.sockhash_peer_map_fd, &a_key);
        let _ = bpf_map_delete_elem(&self.sockhash_peer_map_fd, &b_key);
        if let Some(ref sh_fd) = self.sockhash_map_fd {
            let _ = bpf_map_delete_elem(sh_fd, &a_key);
            let _ = bpf_map_delete_elem(sh_fd, &b_key);
        }
    }

    pub(crate) fn read_stats(&self) -> VelaDpStats {
        let mut total = VelaDpStats::default();
        if let Ok(percpu) =
            bpf_map_lookup_percpu_elem::<VelaDpStats>(&self.dp_stats_map_fd, self.possible_cpus)
        {
            for slot in &percpu {
                total.accumulate(slot);
            }
        }
        total
    }

    pub(crate) fn detach(&mut self) {
        if let Some(wan_if) = self.attached_wan_ifindex.take() {
            let _ = tc_detach_ingress_bpf(wan_if, DP_TC_PRIO, DP_TC_HANDLE_INGRESS);
            if self.attached_edt {
                let _ = tc_detach_egress_bpf(wan_if, DP_TC_PRIO, DP_TC_HANDLE_EGRESS);
                self.attached_edt = false;
            }
        }
        if let Some(tun_if) = self.attached_l3_tun_ifindex.take() {
            let _ = tc_detach_ingress_bpf(tun_if, DP_TC_PRIO, DP_TC_HANDLE_INGRESS);
        }
        if let Some(cg_fd) = self.attached_cgroup_fd.take() {
            if let Some(ref p) = self.cgroup_connect4_fd {
                let _ = bpf_prog_detach(cg_fd.as_raw_fd(), p.as_raw_fd(), BPF_CGROUP_INET4_CONNECT);
            }
            if let Some(ref p) = self.cgroup_connect6_fd {
                let _ = bpf_prog_detach(cg_fd.as_raw_fd(), p.as_raw_fd(), BPF_CGROUP_INET6_CONNECT);
            }
            if let Some(ref p) = self.cgroup_sendmsg4_fd {
                let _ = bpf_prog_detach(cg_fd.as_raw_fd(), p.as_raw_fd(), BPF_CGROUP_UDP4_SENDMSG);
            }
            if let Some(ref p) = self.cgroup_sendmsg6_fd {
                let _ = bpf_prog_detach(cg_fd.as_raw_fd(), p.as_raw_fd(), BPF_CGROUP_UDP6_SENDMSG);
            }
        }
        if let Some(ref sh_fd) = self.sockhash_map_fd {
            if let Some(ref p) = self.sk_skb_verdict_fd {
                let _ =
                    bpf_prog_detach(sh_fd.as_raw_fd(), p.as_raw_fd(), BPF_SK_SKB_STREAM_VERDICT);
            }
        }
    }
}

impl Drop for LinuxBpfDataplane {
    fn drop(&mut self) {
        self.detach();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::instance::runtime_host::bpf_relay::loader::bpf_prog_test_run_skb;

    #[test]
    fn dataplane_elf_parses_all_12_programs_and_rodata() {
        let ro = parse_bpf_elf_rodata(VELA_DP_BPF_ELF)
            .unwrap()
            .expect("expected .rodata section");
        assert!(ro.symbols.contains_key("cfg_node_mode"));
        assert!(ro.symbols.contains_key("cfg_has_v6"));
        assert!(ro.symbols.contains_key("cfg_enable_edt"));
        assert!(ro.symbols.contains_key("cfg_enable_dns_cache"));
        assert!(ro.symbols.contains_key("cfg_enable_tproxy"));
        assert!(ro.symbols.contains_key("cfg_wan_ifindex"));
        assert!(ro.symbols.contains_key("cfg_l3_tun_ifindex"));
        assert!(ro.symbols.contains_key("cfg_mesh_tun_ifindex"));

        for (sec, func) in [
            ("tc/classify", "vela_dp_classify"),
            ("tc/mesh", "vela_dp_stage_mesh"),
            ("tc/native_l3", "vela_dp_stage_native_l3"),
            ("tc/proxy_l4", "vela_dp_stage_proxy_l4"),
            ("tc/l3_tun_ingress", "vela_dp_l3_tun_ingress"),
            ("tc/egress_edt", "vela_dp_egress_edt"),
            ("cgroup/connect4", "vela_dp_cgroup_connect4"),
            ("cgroup/connect6", "vela_dp_cgroup_connect6"),
            ("cgroup/sendmsg4", "vela_dp_cgroup_sendmsg4"),
            ("cgroup/sendmsg6", "vela_dp_cgroup_sendmsg6"),
            ("sk_skb/stream_verdict", "vela_dp_sk_skb_verdict"),
            ("sk_msg", "vela_dp_sk_msg_verdict"),
        ] {
            let parsed = parse_bpf_elf(VELA_DP_BPF_ELF, sec, func)
                .unwrap_or_else(|e| panic!("failed to parse {sec}:{func}: {e:#}"));
            assert!(!parsed.insns.is_empty() && parsed.insns.len() % 8 == 0);
        }
    }

    #[test]
    fn ipv4_two_level_policy_table_handles_mixed_prefixes_and_lpm_exceptions() {
        let rules = vec![
            ("10.0.0.0/8".parse().unwrap(), VELA_ACT_DIRECT, 0),
            ("10.126.126.0/24".parse().unwrap(), VELA_ACT_MESH, 0),
            ("10.126.126.99/32".parse().unwrap(), VELA_ACT_REJECT, 0),
            ("198.18.0.0/15".parse().unwrap(), VELA_ACT_NATIVE_L3, 7),
        ];
        let compiled = build_ipv4_policy_tables(&rules);
        // 10.126.0.0/16 must be expanded to L2 AND have HAS_LPM set because of /32 exception
        let l1_10_126 = compiled.l1_updates[&((10 << 8) | 126)];
        assert_ne!(l1_10_126 & VELA_L1_FLAG_BRANCH, 0);
        assert_ne!(l1_10_126 & VELA_L1_FLAG_HAS_LPM, 0);
        let blk = l1_10_126 & 0xff;
        assert_eq!(
            compiled.l2_updates[&((blk << 8) | 126)],
            VelaPolicyVal {
                group_id: 0,
                action: VELA_ACT_MESH,
                _pad: 0
            }
        );
        // 198.18.0.0/15 -> both 198.18 and 198.19 are direct L1 leaves pointing to group 7
        for second in [18u32, 19u32] {
            let leaf = compiled.l1_updates[&((198 << 8) | second)];
            assert_eq!(leaf & VELA_L1_FLAG_BRANCH, 0);
            assert_eq!((leaf & 0xff) as u8, VELA_ACT_NATIVE_L3);
            assert_eq!(((leaf >> 8) & 0xffff) as u16, 7);
        }
        assert_eq!(compiled.lpm_exceptions.len(), 1);
    }

    /// Pure-Rust mirror of `lookup_policy_v4` in `vela_dataplane.bpf.c` to verify compiled tables.
    fn simulate_lookup_policy_v4(
        compiled: &CompiledIpv4PolicyTables,
        dst_ip: Ipv4Addr,
    ) -> VelaPolicyVal {
        let host_ip = u32::from(dst_ip);
        let l1_idx = host_ip >> 16;
        let Some(&entry) = compiled.l1_updates.get(&l1_idx) else {
            return VelaPolicyVal::default();
        };
        if (entry & VELA_L1_FLAG_HAS_LPM) != 0 {
            let mut best: Option<(u8, VelaPolicyVal)> = None;
            for &(cidr, pv) in &compiled.lpm_exceptions {
                if cidr.contains(&dst_ip) {
                    let plen = cidr.network_length();
                    if best.is_none_or(|(b_plen, _)| plen >= b_plen) {
                        best = Some((plen, pv));
                    }
                }
            }
            if let Some((_, pv)) = best {
                return pv;
            }
        }
        if (entry & VELA_L1_FLAG_BRANCH) != 0 {
            let blk = entry & 0xff;
            let l2_idx = (blk << 8) | ((host_ip >> 8) & 0xff);
            return compiled
                .l2_updates
                .get(&l2_idx)
                .copied()
                .unwrap_or_default();
        }
        VelaPolicyVal {
            group_id: ((entry >> 8) & 0xffff) as u16,
            action: (entry & 0xff) as u8,
            _pad: 0,
        }
    }

    #[test]
    fn ipv4_policy_table_l2_overflow_preserves_non_direct_base_and_direct_holes() {
        let mut rules: Vec<(Ipv4Cidr, u8, u16)> =
            vec![("0.0.0.0/0".parse().unwrap(), VELA_ACT_PROXY_L4, 1)];
        // Create 270 distinct /16 blocks each with a /24 DIRECT hole (exceeds 256 L2 block limit).
        for i in 0..270u16 {
            let first_octet = 11u8 + (i / 256) as u8;
            let second_octet = (i % 256) as u8;
            let hole_cidr =
                Ipv4Cidr::new(Ipv4Addr::new(first_octet, second_octet, 5, 0), 24).unwrap();
            rules.push((hole_cidr, VELA_ACT_DIRECT, 0));
        }
        // Also add a /32 REJECT exception inside one of the overflowed /16 blocks.
        let overflow_reject = Ipv4Cidr::new(Ipv4Addr::new(12, 10, 5, 99), 32).unwrap();
        rules.push((overflow_reject, VELA_ACT_REJECT, 0));

        let compiled = build_ipv4_policy_tables(&rules);

        let proxy_val = VelaPolicyVal {
            group_id: 1,
            action: VELA_ACT_PROXY_L4,
            _pad: 0,
        };
        let direct_val = VelaPolicyVal {
            group_id: 0,
            action: VELA_ACT_DIRECT,
            _pad: 0,
        };
        let reject_val = VelaPolicyVal {
            group_id: 0,
            action: VELA_ACT_REJECT,
            _pad: 0,
        };

        // Verify ALL 270 /16 blocks (both L2-resident and L2-overflowed) return exact actions:
        // - `.5.1` inside every /24 hole -> DIRECT (group 0)
        // - `.6.1` sibling /24 in same /16 -> PROXY_L4 (group 1)
        let mut overflow_l1_count = 0usize;
        for i in 0..270u16 {
            let first_octet = 11u8 + (i / 256) as u8;
            let second_octet = (i % 256) as u8;
            let l1_idx = (u32::from(first_octet) << 8) | u32::from(second_octet);
            let packed = compiled.l1_updates[&l1_idx];
            if (packed & VELA_L1_FLAG_BRANCH) == 0 {
                overflow_l1_count += 1;
                assert_ne!(packed & VELA_L1_FLAG_HAS_LPM, 0);
                assert_eq!((packed & 0xff) as u8, VELA_ACT_PROXY_L4);
                assert_eq!(((packed >> 8) & 0xffff) as u16, 1);
            }
            assert_eq!(
                simulate_lookup_policy_v4(
                    &compiled,
                    Ipv4Addr::new(first_octet, second_octet, 5, 1)
                ),
                direct_val,
                "DIRECT hole failed for {first_octet}.{second_octet}.5.1"
            );
            assert_eq!(
                simulate_lookup_policy_v4(
                    &compiled,
                    Ipv4Addr::new(first_octet, second_octet, 6, 1)
                ),
                proxy_val,
                "Non-hole sibling /24 lost base PROXY action for {first_octet}.{second_octet}.6.1"
            );
        }
        assert_eq!(overflow_l1_count, 270 - 256);

        // Verify /32 REJECT inside overflowed /16 overrides /24 DIRECT hole, while sibling stays DIRECT.
        assert_eq!(
            simulate_lookup_policy_v4(&compiled, Ipv4Addr::new(12, 10, 5, 99)),
            reject_val
        );
        assert_eq!(
            simulate_lookup_policy_v4(&compiled, Ipv4Addr::new(12, 10, 5, 98)),
            direct_val
        );
        // Untouched /16 still matches 0.0.0.0/0 -> PROXY_L4 (group 1).
        assert_eq!(
            simulate_lookup_policy_v4(&compiled, Ipv4Addr::new(8, 8, 8, 8)),
            proxy_val
        );
        // Only the 14 overflowed /24 DIRECT holes + 1 /32 REJECT should be in LPM (not 255*14!).
        assert_eq!(compiled.lpm_exceptions.len(), 15);
    }

    fn build_eth_ipv4_udp(
        src_ip: Ipv4Addr,
        dst_ip: Ipv4Addr,
        src_port: u16,
        dst_port: u16,
    ) -> Vec<u8> {
        let mut pkt = vec![0u8; 14 + 20 + 8 + 4];
        pkt[12] = 0x08;
        pkt[13] = 0x00;
        pkt[14] = 0x45;
        let tot_len = (20 + 8 + 4u16).to_be_bytes();
        pkt[16..18].copy_from_slice(&tot_len);
        pkt[22] = 64;
        pkt[23] = 17; // UDP
        pkt[26..30].copy_from_slice(&src_ip.octets());
        pkt[30..34].copy_from_slice(&dst_ip.octets());
        let csum = ipv4_checksum(&pkt[14..34]);
        pkt[24..26].copy_from_slice(&csum.to_be_bytes());
        pkt[34..36].copy_from_slice(&src_port.to_be_bytes());
        pkt[36..38].copy_from_slice(&dst_port.to_be_bytes());
        pkt[38..40].copy_from_slice(&12u16.to_be_bytes());
        pkt
    }

    fn build_eth_ipv6_udp(
        src_ip: Ipv6Addr,
        dst_ip: Ipv6Addr,
        src_port: u16,
        dst_port: u16,
    ) -> Vec<u8> {
        let mut pkt = vec![0u8; 14 + 40 + 8 + 4];
        pkt[12] = 0x86;
        pkt[13] = 0xdd;
        pkt[14] = 0x60;
        pkt[18..20].copy_from_slice(&12u16.to_be_bytes());
        pkt[20] = 17; // UDP
        pkt[21] = 64;
        pkt[22..38].copy_from_slice(&src_ip.octets());
        pkt[38..54].copy_from_slice(&dst_ip.octets());
        pkt[54..56].copy_from_slice(&src_port.to_be_bytes());
        pkt[56..58].copy_from_slice(&dst_port.to_be_bytes());
        pkt[58..60].copy_from_slice(&12u16.to_be_bytes());
        pkt
    }

    #[test]
    fn kernel_prog_test_run_dynamic_ipv6_fakeip_hot_reload_and_multi_group() {
        if unsafe { libc::geteuid() } != 0 {
            return;
        }
        let cfg = VelaDpCfg {
            enabled: 1,
            wan_ifindex: 1,
            l3_tun_ifindex: 1,
            mesh_tun_ifindex: 1,
            wan_ipv4: ipv4_to_be32(Ipv4Addr::new(10, 0, 2, 1)),
            l3_tun_ipv4: ipv4_to_be32(Ipv4Addr::new(100, 127, 0, 2)),
            gw_ipv4: ipv4_to_be32(Ipv4Addr::new(10, 0, 2, 254)),
            l3_tun_ipv6: ipv6_to_words("fd7e:5645:4c41:e000::2".parse().unwrap()),
            tproxy_port_v4: 12345u16.to_be(),
            tproxy_port_v6: 12345u16.to_be(),
            cgroup_proxy_port: 12346u16.to_be(),
            l3_tun_mtu: 1380,
            port_min: VELA_DP_PORT_MIN,
            port_mask: VELA_DP_PORT_MASK,
            node_mode: VELA_DP_MODE_CLIENT_GW,
            has_v4: 1,
            has_v6: 1,
            enable_edt: 0,
            enable_dns_cache: 0,
            enable_tproxy: 1,
            ..Default::default()
        };

        let Ok(dp) = LinuxBpfDataplane::load(cfg) else {
            return;
        };
        if !dp.caps.tproxy_assign {
            return;
        }

        // Permanent alive sentinel for endpoint_id=0 (DIRECT/REJECT/synthetic groups).
        dp.set_endpoint_state(0, true, 0).unwrap();
        dp.set_endpoint_state(10, true, 1).unwrap();
        dp.set_endpoint_state(20, true, 1).unwrap();

        let mut out = vec![0u8; 256];

        // 1. Dynamic IPv6 FakeIP `fc00:f853:ccd:e793::/64` matches NATIVE_L3 and PROXY_L4.
        dp.set_group_active(
            1,
            VelaGroupActive {
                target_ifindex: 1,
                endpoint_id: 10,
                endpoint_gen: 1,
                tproxy_port: 0,
                action: VELA_ACT_NATIVE_L3,
                allow_udp: 1,
                _pad: [0; 4],
            },
        )
        .unwrap();
        dp.sync_ipv6_policy(&[(
            "fc00:f853:ccd:e793::/64".parse().unwrap(),
            VELA_ACT_NATIVE_L3,
            1,
        )])
        .unwrap();

        let fake_v6_tcp = build_eth_ipv6_tcp_syn(
            "fd00::50".parse().unwrap(),
            "fc00:f853:ccd:e793::42".parse().unwrap(),
            50001,
            443,
        );
        let (rc, _) =
            bpf_prog_test_run_skb(&dp.classify_prog_fd, &fake_v6_tcp, &mut out, None).unwrap();
        assert_eq!(rc, 7, "dynamic IPv6 FakeIP should hit NATIVE_L3 redirect");
        assert_eq!(
            &out[22..38],
            &"fd7e:5645:4c41:e000::2"
                .parse::<Ipv6Addr>()
                .unwrap()
                .octets()
        );

        dp.set_group_active(
            1,
            VelaGroupActive {
                target_ifindex: 0,
                endpoint_id: 20,
                endpoint_gen: 1,
                tproxy_port: 0,
                action: VELA_ACT_PROXY_L4,
                allow_udp: 0,
                _pad: [0; 4],
            },
        )
        .unwrap();
        let fake_v6_quic = build_eth_ipv6_udp(
            "fd00::50".parse().unwrap(),
            "fc00:f853:ccd:e793::42".parse().unwrap(),
            50002,
            443,
        );
        let (rc, _) =
            bpf_prog_test_run_skb(&dp.classify_prog_fd, &fake_v6_quic, &mut out, None).unwrap();
        assert_eq!(
            rc, 2,
            "dynamic IPv6 FakeIP UDP/443 should reach tc/proxy_l4 and drop QUIC when allow_udp=0"
        );

        // 2. Hot reload: add IPv4 L1/LPM + IPv6 LPM REJECT rules -> hit -> remove -> revert to DIRECT.
        dp.sync_ipv4_policy(&[
            ("203.0.113.0/24".parse().unwrap(), VELA_ACT_REJECT, 0),
            ("198.51.100.7/32".parse().unwrap(), VELA_ACT_REJECT, 0),
        ])
        .unwrap();
        dp.sync_ipv6_policy(&[("2001:db8:dead::/48".parse().unwrap(), VELA_ACT_REJECT, 0)])
            .unwrap();

        let p_v4_24 = build_eth_ipv4_tcp_syn(
            Ipv4Addr::new(10, 0, 2, 50),
            Ipv4Addr::new(203, 0, 113, 5),
            51001,
            443,
        );
        let p_v4_32 = build_eth_ipv4_tcp_syn(
            Ipv4Addr::new(10, 0, 2, 50),
            Ipv4Addr::new(198, 51, 100, 7),
            51002,
            443,
        );
        let p_v6_48 = build_eth_ipv6_tcp_syn(
            "fd00::50".parse().unwrap(),
            "2001:db8:dead::1".parse().unwrap(),
            51003,
            443,
        );
        assert_eq!(
            bpf_prog_test_run_skb(&dp.classify_prog_fd, &p_v4_24, &mut out, None)
                .unwrap()
                .0,
            2
        );
        assert_eq!(
            bpf_prog_test_run_skb(&dp.classify_prog_fd, &p_v4_32, &mut out, None)
                .unwrap()
                .0,
            2
        );
        assert_eq!(
            bpf_prog_test_run_skb(&dp.classify_prog_fd, &p_v6_48, &mut out, None)
                .unwrap()
                .0,
            2
        );

        let direct_before = dp.read_stats().direct_pkts;
        dp.sync_ipv4_policy(&[]).unwrap();
        dp.sync_ipv6_policy(&[]).unwrap();

        // Use fresh source ports so flow_cache misses and hits the reloaded policy maps.
        let p_v4_24_after = build_eth_ipv4_tcp_syn(
            Ipv4Addr::new(10, 0, 2, 50),
            Ipv4Addr::new(203, 0, 113, 5),
            51011,
            443,
        );
        let p_v4_32_after = build_eth_ipv4_tcp_syn(
            Ipv4Addr::new(10, 0, 2, 50),
            Ipv4Addr::new(198, 51, 100, 7),
            51012,
            443,
        );
        let p_v6_48_after = build_eth_ipv6_tcp_syn(
            "fd00::50".parse().unwrap(),
            "2001:db8:dead::1".parse().unwrap(),
            51013,
            443,
        );
        assert_eq!(
            bpf_prog_test_run_skb(&dp.classify_prog_fd, &p_v4_24_after, &mut out, None)
                .unwrap()
                .0,
            u32::MAX // TC_ACT_UNSPEC pass-through
        );
        assert_eq!(
            bpf_prog_test_run_skb(&dp.classify_prog_fd, &p_v4_32_after, &mut out, None)
                .unwrap()
                .0,
            u32::MAX
        );
        assert_eq!(
            bpf_prog_test_run_skb(&dp.classify_prog_fd, &p_v6_48_after, &mut out, None)
                .unwrap()
                .0,
            u32::MAX
        );
        assert_eq!(dp.read_stats().direct_pkts, direct_before + 3);

        // 3. Multi-group `group_active_map`: group 1 -> NATIVE_L3, group 2 -> PROXY_L4.
        dp.set_group_active(
            1,
            VelaGroupActive {
                target_ifindex: 1,
                endpoint_id: 10,
                endpoint_gen: 1,
                tproxy_port: 0,
                action: VELA_ACT_NATIVE_L3,
                allow_udp: 1,
                _pad: [0; 4],
            },
        )
        .unwrap();
        dp.set_group_active(
            2,
            VelaGroupActive {
                target_ifindex: 0,
                endpoint_id: 20,
                endpoint_gen: 1,
                tproxy_port: 0,
                action: VELA_ACT_PROXY_L4,
                allow_udp: 0,
                _pad: [0; 4],
            },
        )
        .unwrap();
        dp.sync_ipv4_policy(&[
            ("198.18.0.0/16".parse().unwrap(), VELA_ACT_NATIVE_L3, 1),
            ("198.19.0.0/16".parse().unwrap(), VELA_ACT_PROXY_L4, 2),
        ])
        .unwrap();
        dp.sync_ipv6_policy(&[
            ("2001:db8:1::/48".parse().unwrap(), VELA_ACT_NATIVE_L3, 1),
            ("2001:db8:2::/48".parse().unwrap(), VELA_ACT_PROXY_L4, 2),
        ])
        .unwrap();

        let g1_v4 = build_eth_ipv4_tcp_syn(
            Ipv4Addr::new(10, 0, 2, 50),
            Ipv4Addr::new(198, 18, 0, 10),
            52001,
            443,
        );
        let g2_v4 = build_eth_ipv4_udp(
            Ipv4Addr::new(10, 0, 2, 50),
            Ipv4Addr::new(198, 19, 0, 10),
            52002,
            443,
        );
        let g1_v6 = build_eth_ipv6_tcp_syn(
            "fd00::50".parse().unwrap(),
            "2001:db8:1::10".parse().unwrap(),
            52003,
            443,
        );
        let g2_v6 = build_eth_ipv6_udp(
            "fd00::50".parse().unwrap(),
            "2001:db8:2::10".parse().unwrap(),
            52004,
            443,
        );
        assert_eq!(
            bpf_prog_test_run_skb(&dp.classify_prog_fd, &g1_v4, &mut out, None)
                .unwrap()
                .0,
            7,
            "group 1 IPv4 CIDR must hit NATIVE_L3"
        );
        assert_eq!(
            bpf_prog_test_run_skb(&dp.classify_prog_fd, &g2_v4, &mut out, None)
                .unwrap()
                .0,
            2,
            "group 2 IPv4 CIDR must hit PROXY_L4"
        );
        assert_eq!(
            bpf_prog_test_run_skb(&dp.classify_prog_fd, &g1_v6, &mut out, None)
                .unwrap()
                .0,
            7,
            "group 1 IPv6 CIDR must hit NATIVE_L3"
        );
        assert_eq!(
            bpf_prog_test_run_skb(&dp.classify_prog_fd, &g2_v6, &mut out, None)
                .unwrap()
                .0,
            2,
            "group 2 IPv6 CIDR must hit PROXY_L4"
        );

        // Removing group 2 via clear_unused_groups(1) resets group 2 back to DIRECT.
        dp.clear_unused_groups(1).unwrap();
        let g2_v4_after = build_eth_ipv4_udp(
            Ipv4Addr::new(10, 0, 2, 50),
            Ipv4Addr::new(198, 19, 0, 10),
            52005,
            443,
        );
        assert_eq!(
            bpf_prog_test_run_skb(&dp.classify_prog_fd, &g2_v4_after, &mut out, None)
                .unwrap()
                .0,
            u32::MAX,
            "cleared group 2 should revert to DIRECT (TC_ACT_UNSPEC)"
        );
    }

    fn ipv4_checksum(hdr: &[u8]) -> u16 {
        let mut sum: u32 = 0;
        for chunk in hdr.chunks(2) {
            let word = u16::from_be_bytes([chunk[0], chunk.get(1).copied().unwrap_or(0)]);
            sum += u32::from(word);
        }
        while (sum >> 16) != 0 {
            sum = (sum & 0xffff) + (sum >> 16);
        }
        !(sum as u16)
    }

    fn build_eth_ipv4_tcp_syn(
        src_ip: Ipv4Addr,
        dst_ip: Ipv4Addr,
        src_port: u16,
        dst_port: u16,
    ) -> Vec<u8> {
        let mut pkt = vec![0u8; 14 + 20 + 24];
        pkt[12] = 0x08;
        pkt[13] = 0x00;
        // IPv4 header
        pkt[14] = 0x45;
        let tot_len = (20 + 24u16).to_be_bytes();
        pkt[16..18].copy_from_slice(&tot_len);
        pkt[22] = 64; // TTL
        pkt[23] = 6; // TCP
        pkt[26..30].copy_from_slice(&src_ip.octets());
        pkt[30..34].copy_from_slice(&dst_ip.octets());
        let csum = ipv4_checksum(&pkt[14..34]);
        pkt[24..26].copy_from_slice(&csum.to_be_bytes());
        // TCP SYN with MSS=1460 option
        pkt[34..36].copy_from_slice(&src_port.to_be_bytes());
        pkt[36..38].copy_from_slice(&dst_port.to_be_bytes());
        pkt[46] = 0x60; // data offset = 6 words (24 bytes)
        pkt[47] = 0x02; // SYN
        pkt[54..58].copy_from_slice(&[2, 4, (1460 >> 8) as u8, (1460 & 0xff) as u8]);
        pkt
    }

    fn build_eth_ipv4_dns_query(
        src_ip: Ipv4Addr,
        dst_ip: Ipv4Addr,
        src_port: u16,
        txid: u16,
        qname_wire: &[u8],
    ) -> Vec<u8> {
        let dns_len = 12 + qname_wire.len() + 4;
        let mut pkt = vec![0u8; 14 + 20 + 8 + dns_len];
        // Dest MAC = 00:00:00:00:00:00 matches loopback in BPF_PROG_TEST_RUN (PACKET_HOST = 0).
        pkt[6..12].copy_from_slice(&[0x11, 0x22, 0x33, 0x44, 0x55, 0x02]);
        pkt[12] = 0x08;
        pkt[13] = 0x00;
        pkt[14] = 0x45;
        let tot_len = (20 + 8 + dns_len) as u16;
        pkt[16..18].copy_from_slice(&tot_len.to_be_bytes());
        pkt[22] = 64;
        pkt[23] = 17; // UDP
        pkt[26..30].copy_from_slice(&src_ip.octets());
        pkt[30..34].copy_from_slice(&dst_ip.octets());
        let csum = ipv4_checksum(&pkt[14..34]);
        pkt[24..26].copy_from_slice(&csum.to_be_bytes());
        pkt[34..36].copy_from_slice(&src_port.to_be_bytes());
        pkt[36..38].copy_from_slice(&53u16.to_be_bytes());
        pkt[38..40].copy_from_slice(&((8 + dns_len) as u16).to_be_bytes());
        let d = 42;
        pkt[d..d + 2].copy_from_slice(&txid.to_be_bytes());
        pkt[d + 2] = 0x01; // RD=1, QR=0
        pkt[d + 5] = 0x01; // QDCOUNT=1
        pkt[d + 12..d + 12 + qname_wire.len()].copy_from_slice(qname_wire);
        let qt = d + 12 + qname_wire.len();
        pkt[qt..qt + 4].copy_from_slice(&[0x00, 0x01, 0x00, 0x01]); // A IN
        pkt
    }

    fn build_eth_ipv6_tcp_syn(
        src_ip: Ipv6Addr,
        dst_ip: Ipv6Addr,
        src_port: u16,
        dst_port: u16,
    ) -> Vec<u8> {
        let mut pkt = vec![0u8; 14 + 40 + 24];
        pkt[12] = 0x86;
        pkt[13] = 0xdd;
        pkt[14] = 0x60;
        pkt[18..20].copy_from_slice(&24u16.to_be_bytes());
        pkt[20] = 6; // TCP
        pkt[21] = 64; // hop limit
        pkt[22..38].copy_from_slice(&src_ip.octets());
        pkt[38..54].copy_from_slice(&dst_ip.octets());
        pkt[54..56].copy_from_slice(&src_port.to_be_bytes());
        pkt[56..58].copy_from_slice(&dst_port.to_be_bytes());
        pkt[66] = 0x60;
        pkt[67] = 0x02;
        pkt[74..78].copy_from_slice(&[2, 4, (1440 >> 8) as u8, (1440 & 0xff) as u8]);
        pkt
    }

    #[test]
    fn kernel_verifier_and_prog_test_run_end_to_end_dual_stack_and_failover() {
        if unsafe { libc::geteuid() } != 0 {
            return;
        }
        let cfg = VelaDpCfg {
            enabled: 1,
            wan_ifindex: 1,
            l3_tun_ifindex: 1,
            mesh_tun_ifindex: 1,
            wan_ipv4: ipv4_to_be32(Ipv4Addr::new(10, 0, 2, 1)),
            l3_tun_ipv4: ipv4_to_be32(Ipv4Addr::new(100, 127, 0, 2)),
            gw_ipv4: ipv4_to_be32(Ipv4Addr::new(10, 0, 2, 254)),
            l3_tun_ipv6: ipv6_to_words("fd7e:5645:4c41:e000::2".parse().unwrap()),
            tproxy_port_v4: 12345u16.to_be(),
            tproxy_port_v6: 12345u16.to_be(),
            cgroup_proxy_port: 12346u16.to_be(),
            l3_tun_mtu: 1380,
            port_min: VELA_DP_PORT_MIN,
            port_mask: VELA_DP_PORT_MASK,
            node_mode: VELA_DP_MODE_CLIENT_GW,
            has_v4: 1,
            has_v6: 1,
            enable_edt: 1,
            enable_dns_cache: 1,
            enable_tproxy: 1,
            edt_rate_bps: 100_000_000,
            ..Default::default()
        };

        let dp = LinuxBpfDataplane::load(cfg).expect("load modular eBPF dataplane into kernel");
        assert!(
            dp.caps.no_common_lru,
            "expected BPF_F_NO_COMMON_LRU on Linux 6.x"
        );
        assert!(
            dp.caps.rodata_frozen,
            "expected frozen .rodata on Linux 6.x"
        );
        assert!(dp.caps.tproxy_assign, "expected bpf_sk_assign on Linux 6.x");
        assert!(
            dp.caps.edt_pacing,
            "expected bpf_skb_set_tstamp EDT on Linux 6.x"
        );
        assert!(dp.caps.cgroup_l4, "expected cgroup sock_addr on Linux 6.x");
        assert!(
            dp.caps.sockhash_splice,
            "expected SOCKHASH splice on Linux 6.x"
        );
        assert!(dp.caps.ringbuf_events, "expected RINGBUF on Linux 6.x");

        // Configure policy: Mesh 10.126.126.0/24, Unified FakeIP 198.18.0.0/15 -> group 1, IPv6 2001:db8::/32 -> group 1
        dp.sync_ipv4_policy(&[
            ("10.126.126.0/24".parse().unwrap(), VELA_ACT_MESH, 0),
            ("198.18.0.0/15".parse().unwrap(), VELA_ACT_NATIVE_L3, 1),
        ])
        .unwrap();
        dp.sync_ipv6_policy(&[("2001:db8::/32".parse().unwrap(), VELA_ACT_NATIVE_L3, 1)])
            .unwrap();

        // Group 1 initially points to Native L3 endpoint #10 (gen=1, ALIVE)
        dp.set_endpoint_state(10, true, 1).unwrap();
        dp.set_group_active(
            1,
            VelaGroupActive {
                target_ifindex: 1,
                endpoint_id: 10,
                endpoint_gen: 1,
                tproxy_port: 12345u16.to_be(),
                action: VELA_ACT_NATIVE_L3,
                allow_udp: 1,
                _pad: [0; 4],
            },
        )
        .unwrap();
        dp.upsert_fakeip_l3_v4(Ipv4Addr::new(198, 18, 0, 42), Ipv4Addr::new(1, 1, 1, 1), 1)
            .unwrap();

        // Seed hot DNS cache entry for "a.test."
        let qname_wire = b"\x01a\x04test\x00";
        let mut fake_dns_resp = vec![0u8; 32];
        fake_dns_resp[2] = 0x81; // QR=1 RD=1
        fake_dns_resp[3] = 0x80; // RA=1
        fake_dns_resp[7] = 0x01; // ANCOUNT=1
        fake_dns_resp[28..32].copy_from_slice(&[198, 18, 0, 42]);
        dp.upsert_dns_cache_v4(qname_wire, 1, 1, &fake_dns_resp, Duration::from_secs(60))
            .unwrap();

        let mut out = vec![0u8; 256];

        // 1. Hot UDP/53 DNS cache hit reflects in-kernel with client TxID preserved (0xBEEF)
        let dns_q = build_eth_ipv4_dns_query(
            Ipv4Addr::new(10, 0, 2, 50),
            Ipv4Addr::new(10, 0, 2, 1),
            54321,
            0xBEEF,
            qname_wire,
        );
        let (rc, out_len) =
            bpf_prog_test_run_skb(&dp.classify_prog_fd, &dns_q, &mut out, None).unwrap();
        assert_eq!(rc, 7); // TC_ACT_REDIRECT
        assert_eq!(&out[42..44], &[0xBE, 0xEF]); // TxID preserved
        assert_eq!(&out[30..34], &[10, 0, 2, 50]); // dst swapped back to client
        assert!(out_len >= 42 + 32);

        // 2. Mesh packet routes to tc/mesh
        let mesh_pkt = build_eth_ipv4_tcp_syn(
            Ipv4Addr::new(10, 0, 2, 50),
            Ipv4Addr::new(10, 126, 126, 5),
            40001,
            80,
        );
        let (rc, _) =
            bpf_prog_test_run_skb(&dp.classify_prog_fd, &mesh_pkt, &mut out, None).unwrap();
        assert_eq!(rc, 7); // TC_ACT_REDIRECT -> mesh_tun_ifindex

        // 3. Unified FakeIP 198.18.0.42 -> tc/native_l3: rewrites dst -> 1.1.1.1, SNATs src -> 100.127.0.2, clamps MSS -> 1340
        let fake_pkt = build_eth_ipv4_tcp_syn(
            Ipv4Addr::new(10, 0, 2, 50),
            Ipv4Addr::new(198, 18, 0, 42),
            40002,
            443,
        );
        let (rc, _) =
            bpf_prog_test_run_skb(&dp.classify_prog_fd, &fake_pkt, &mut out, None).unwrap();
        assert_eq!(rc, 7); // TC_ACT_REDIRECT -> l3_tun_ifindex
        assert_eq!(&out[26..30], &[100, 127, 0, 2]); // SNAT src -> l3_tun_ipv4
        assert_eq!(&out[30..34], &[1, 1, 1, 1]); // FakeIP -> RealIP in-kernel rewrite
        let clamped_mss = u16::from_be_bytes([out[56], out[57]]);
        assert_eq!(clamped_mss, 1340); // 1380 - 40

        // 4. Dual-stack IPv6 packet routes cleanly through tc/native_l3
        let v6_pkt = build_eth_ipv6_tcp_syn(
            "fd00::50".parse().unwrap(),
            "2001:db8::1".parse().unwrap(),
            40003,
            443,
        );
        let (rc, _) = bpf_prog_test_run_skb(&dp.classify_prog_fd, &v6_pkt, &mut out, None).unwrap();
        assert_eq!(rc, 7); // TC_ACT_REDIRECT
        assert_eq!(
            &out[22..38],
            &"fd7e:5645:4c41:e000::2"
                .parse::<Ipv6Addr>()
                .unwrap()
                .octets()
        );

        // 5. Same-group L3 -> L4 failover: mark endpoint #10 DEAD & switch group 1 -> L4 endpoint #20
        dp.set_endpoint_state(10, false, 1).unwrap();
        dp.set_endpoint_state(20, true, 2).unwrap();
        dp.set_group_active(
            1,
            VelaGroupActive {
                target_ifindex: 0,
                endpoint_id: 20,
                endpoint_gen: 2,
                tproxy_port: 12345u16.to_be(),
                action: VELA_ACT_PROXY_L4,
                allow_udp: 0,
                _pad: [0; 4],
            },
        )
        .unwrap();

        // Next packet on stale L3 flow (sport 40002) triggers DEAD fast eviction -> TC_ACT_UNSPEC (pass-through)
        let (rc, _) =
            bpf_prog_test_run_skb(&dp.classify_prog_fd, &fake_pkt, &mut out, None).unwrap();
        assert_eq!(rc, u32::MAX); // TC_ACT_UNSPEC (evicted!)

        // 6. New flow (sport 40004) after L3->L4 failover hits group 1 -> PROXY_L4 (endpoint #20),
        //    and then switching group 1 back to recovered L3 (endpoint #10 gen=3) keeps sport 40004
        //    sticky on L4 (graceful failback) while a brand-new flow (sport 40005) takes L3 immediately!
        let l4_pkt = build_eth_ipv4_tcp_syn(
            Ipv4Addr::new(10, 0, 2, 50),
            Ipv4Addr::new(198, 18, 0, 42),
            40004,
            443,
        );
        let (rc, _) = bpf_prog_test_run_skb(&dp.classify_prog_fd, &l4_pkt, &mut out, None).unwrap();
        assert_eq!(rc, u32::MAX); // tc/proxy_l4 without listening socket -> TC_ACT_UNSPEC

        // Recover L3 endpoint #10 (gen=3) and switch group 1 back to NATIVE_L3 while keeping #20 ALIVE
        dp.set_endpoint_state(10, true, 3).unwrap();
        dp.set_group_active(
            1,
            VelaGroupActive {
                target_ifindex: 1,
                endpoint_id: 10,
                endpoint_gen: 3,
                tproxy_port: 12345u16.to_be(),
                action: VELA_ACT_NATIVE_L3,
                allow_udp: 1,
                _pad: [0; 4],
            },
        )
        .unwrap();

        // Existing L4 flow (sport 40004) stays sticky on ALIVE endpoint #20 (zero disconnect!)
        let (rc, _) = bpf_prog_test_run_skb(&dp.classify_prog_fd, &l4_pkt, &mut out, None).unwrap();
        assert_eq!(rc, u32::MAX);

        // New flow (sport 40005) immediately takes recovered NATIVE_L3 endpoint #10!
        let recovered_l3_pkt = build_eth_ipv4_tcp_syn(
            Ipv4Addr::new(10, 0, 2, 50),
            Ipv4Addr::new(198, 18, 0, 42),
            40005,
            443,
        );
        let (rc, _) =
            bpf_prog_test_run_skb(&dp.classify_prog_fd, &recovered_l3_pkt, &mut out, None).unwrap();
        assert_eq!(rc, 7); // TC_ACT_REDIRECT -> l3_tun_ifindex
        assert_eq!(&out[30..34], &[1, 1, 1, 1]);

        let st = dp.read_stats();
        assert_eq!(st.dns_cache_hits, 1);
        assert_eq!(st.mesh_pkts, 1);
        assert_eq!(st.l3_pkts, 3); // 2 IPv4 + 1 IPv6
        assert_eq!(st.mss_clamped_pkts, 3);
        assert_eq!(st.failover_evictions, 1);
        assert!(
            st.fast_hit_pkts >= 1,
            "expected fast flow_cache hit on sticky L4 flow"
        );
    }

    #[test]
    fn netns_attach_tc_and_edt_and_detach_leaves_zero_orphan_filters() {
        let Ok(wan_name) = std::env::var("VELA_NETNS_TEST_WAN_IF") else {
            return;
        };
        let Ok(tun_name) = std::env::var("VELA_NETNS_TEST_TUN_IF") else {
            return;
        };
        let wan_if = std::fs::read_to_string(format!("/sys/class/net/{wan_name}/ifindex"))
            .unwrap()
            .trim()
            .parse::<i32>()
            .unwrap();
        let tun_if = std::fs::read_to_string(format!("/sys/class/net/{tun_name}/ifindex"))
            .unwrap()
            .trim()
            .parse::<i32>()
            .unwrap();

        let cfg = VelaDpCfg {
            enabled: 1,
            wan_ifindex: wan_if as u32,
            l3_tun_ifindex: tun_if as u32,
            mesh_tun_ifindex: tun_if as u32,
            wan_ipv4: ipv4_to_be32(Ipv4Addr::new(10, 200, 1, 1)),
            l3_tun_ipv4: ipv4_to_be32(Ipv4Addr::new(100, 127, 0, 2)),
            gw_ipv4: ipv4_to_be32(Ipv4Addr::new(10, 200, 1, 2)),
            l3_tun_ipv6: ipv6_to_words("fd7e:5645:4c41:e000::2".parse().unwrap()),
            tproxy_port_v4: 12345u16.to_be(),
            tproxy_port_v6: 12345u16.to_be(),
            cgroup_proxy_port: 12346u16.to_be(),
            l3_tun_mtu: 1380,
            port_min: VELA_DP_PORT_MIN,
            port_mask: VELA_DP_PORT_MASK,
            node_mode: VELA_DP_MODE_CLIENT_GW,
            has_v4: 1,
            has_v6: 1,
            enable_edt: 1,
            enable_dns_cache: 1,
            enable_tproxy: 1,
            edt_rate_bps: 100_000_000,
            ..Default::default()
        };

        let mut dp = LinuxBpfDataplane::load(cfg).expect("load dataplane in isolated netns");
        dp.attach_tc(wan_if, Some(tun_if), true)
            .expect("attach tc/classify, tc/l3_tun_ingress, and sch_fq + tc/egress_edt");
        assert!(
            dp.attached_edt,
            "expected EDT egress pacing attached with sch_fq"
        );

        let qdisc_out = std::process::Command::new("tc")
            .args(["qdisc", "show", "dev", &wan_name])
            .output()
            .unwrap();
        let qdisc_txt = String::from_utf8_lossy(&qdisc_out.stdout);
        assert!(
            qdisc_txt.contains("qdisc fq "),
            "expected root fq qdisc: {qdisc_txt}"
        );
        assert!(
            qdisc_txt.contains("qdisc clsact"),
            "expected clsact qdisc: {qdisc_txt}"
        );

        let ing_out = std::process::Command::new("tc")
            .args(["filter", "show", "dev", &wan_name, "ingress"])
            .output()
            .unwrap();
        let ing_txt = String::from_utf8_lossy(&ing_out.stdout);
        assert!(
            ing_txt.contains("vela_dp_classify"),
            "expected ingress classifier: {ing_txt}"
        );

        let eg_out = std::process::Command::new("tc")
            .args(["filter", "show", "dev", &wan_name, "egress"])
            .output()
            .unwrap();
        let eg_txt = String::from_utf8_lossy(&eg_out.stdout);
        assert!(
            eg_txt.contains("vela_dp_egress_edt"),
            "expected egress EDT filter: {eg_txt}"
        );

        // Detach cleanly and verify ZERO orphan filters remain.
        dp.detach();
        let ing_after = std::process::Command::new("tc")
            .args(["filter", "show", "dev", &wan_name, "ingress"])
            .output()
            .unwrap();
        assert!(!String::from_utf8_lossy(&ing_after.stdout).contains("vela_dp_classify"));
        let eg_after = std::process::Command::new("tc")
            .args(["filter", "show", "dev", &wan_name, "egress"])
            .output()
            .unwrap();
        assert!(!String::from_utf8_lossy(&eg_after.stdout).contains("vela_dp_egress_edt"));
    }

    #[test]
    fn kernel_sockhash_zero_copy_tcp_splice_transfers_data_without_userspace_copy() {
        if unsafe { libc::geteuid() } != 0 {
            return;
        }
        use std::io::{Read, Write};
        use std::net::{TcpListener, TcpStream};

        let cfg = VelaDpCfg {
            enabled: 1,
            has_v4: 1,
            has_v6: 1,
            node_mode: VELA_DP_MODE_CLIENT_GW,
            ..Default::default()
        };
        let dp = LinuxBpfDataplane::load(cfg).expect("load dataplane for SOCKHASH test");
        assert!(
            dp.caps.sockhash_splice,
            "expected SOCKHASH support on Linux 6.x"
        );

        // Create two TCP connections: client <-> proxy_a  AND  proxy_b <-> backend
        let proxy_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let backend_listener = TcpListener::bind("127.0.0.1:0").unwrap();

        let mut client = TcpStream::connect(proxy_listener.local_addr().unwrap()).unwrap();
        let (proxy_a, _) = proxy_listener.accept().unwrap();

        let proxy_b = TcpStream::connect(backend_listener.local_addr().unwrap()).unwrap();
        let (mut backend, _) = backend_listener.accept().unwrap();

        let mk_key = |s: &TcpStream| -> VelaSockhashKey {
            let std::net::SocketAddr::V4(l) = s.local_addr().unwrap() else {
                unreachable!()
            };
            let std::net::SocketAddr::V4(r) = s.peer_addr().unwrap() else {
                unreachable!()
            };
            VelaSockhashKey {
                sip4: u32::from_ne_bytes(l.ip().octets()),
                dip4: u32::from_ne_bytes(r.ip().octets()),
                sport: l.port().to_be(),
                dport: r.port().to_be(),
                family: libc::AF_INET as u8,
                _pad: [0; 3],
            }
        };

        // Register proxy_a <-> proxy_b into SOCKHASH; DO NOT read/write proxy_a or proxy_b in userspace!
        dp.register_sockhash_pair(
            proxy_a.as_raw_fd(),
            mk_key(&proxy_a),
            proxy_b.as_raw_fd(),
            mk_key(&proxy_b),
        )
        .expect("register SOCKHASH pair");

        client
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        backend
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();

        // Client -> backend purely via kernel SOCKHASH (zero userspace read/write on proxy_a/proxy_b!)
        client.write_all(b"zero-copy-c2b").unwrap();
        let mut buf = [0u8; 64];
        let n = backend.read(&mut buf).unwrap();
        assert_eq!(&buf[..n], b"zero-copy-c2b");

        // Backend -> client purely via kernel SOCKHASH!
        backend.write_all(b"zero-copy-b2c").unwrap();
        let n2 = client.read(&mut buf).unwrap();
        assert_eq!(&buf[..n2], b"zero-copy-b2c");

        let st = dp.read_stats();
        assert!(
            st.sockhash_redirects >= 2,
            "expected >= 2 kernel SOCKHASH redirects, got {}",
            st.sockhash_redirects
        );
    }

    fn open_lab_tun(name: &str) -> std::os::fd::OwnedFd {
        use std::os::fd::FromRawFd;
        const IFF_TUN: libc::c_short = 0x0001;
        const IFF_NO_PI: libc::c_short = 0x1000;
        const TUNSETIFF: libc::c_ulong = 0x4004_54ca;

        #[repr(C)]
        struct IfReq {
            ifr_name: [u8; libc::IFNAMSIZ],
            ifr_flags: libc::c_short,
            _pad: [u8; 22],
        }

        let path = std::ffi::CString::new("/dev/net/tun").unwrap();
        let fd = unsafe { libc::open(path.as_ptr(), libc::O_RDWR | libc::O_NONBLOCK) };
        assert!(
            fd >= 0,
            "open /dev/net/tun failed: {}",
            std::io::Error::last_os_error()
        );
        let mut ifr = IfReq {
            ifr_name: [0; libc::IFNAMSIZ],
            ifr_flags: IFF_TUN | IFF_NO_PI,
            _pad: [0; 22],
        };
        let nb = name.as_bytes();
        ifr.ifr_name[..nb.len()].copy_from_slice(nb);
        let rc = unsafe { libc::ioctl(fd, TUNSETIFF as _, &mut ifr) };
        assert_eq!(
            rc,
            0,
            "TUNSETIFF({name}) failed: {}",
            std::io::Error::last_os_error()
        );
        unsafe { std::os::fd::OwnedFd::from_raw_fd(fd) }
    }

    fn run_ip_cmd(args: &[&str]) {
        let out = std::process::Command::new("ip")
            .args(args)
            .output()
            .expect("spawn ip");
        assert!(
            out.status.success(),
            "ip {} failed: {}",
            args.join(" "),
            String::from_utf8_lossy(&out.stderr)
        );
    }

    #[test]
    fn netns_multi_hop_dual_stack_and_failover_lab() {
        if std::env::var("VELA_MULTI_NETNS_LAB").as_deref() != Ok("1") {
            return;
        }
        let lan_if_name = std::env::var("VELA_LAB_LAN_IF").unwrap_or_else(|_| "veth-lan".into());
        let wan_peer_ip: Ipv4Addr = std::env::var("VELA_LAB_WAN_PEER")
            .unwrap_or_else(|_| "10.200.2.2".into())
            .parse()
            .unwrap();
        let l4_override: std::net::SocketAddr = std::env::var("VELA_LAB_L4_UPSTREAM")
            .unwrap_or_else(|_| "10.200.2.2:9090".into())
            .parse()
            .unwrap();

        let rt = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .unwrap();

        rt.block_on(async move {
            use std::sync::Arc;
            use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
            use tokio::net::{TcpListener, UdpSocket};

            let tun_l3 = Arc::new(tokio::io::unix::AsyncFd::new(open_lab_tun("tun-l3")).unwrap());
            let tun_mesh =
                Arc::new(tokio::io::unix::AsyncFd::new(open_lab_tun("tun-mesh")).unwrap());

            run_ip_cmd(&["link", "set", "dev", "tun-l3", "mtu", "1380", "up"]);
            run_ip_cmd(&["addr", "add", "100.127.0.2/30", "dev", "tun-l3"]);
            run_ip_cmd(&[
                "-6",
                "addr",
                "add",
                "fd7e:5645:4c41:e000::2/64",
                "dev",
                "tun-l3",
            ]);
            run_ip_cmd(&["link", "set", "dev", "tun-mesh", "mtu", "1380", "up"]);
            run_ip_cmd(&["addr", "add", "10.126.126.1/24", "dev", "tun-mesh"]);

            // Bridge tun-l3 <-> ns-wan:39991 and tun-mesh <-> ns-wan:39992
            let spawn_tun_udp_bridge = |tun_fd: Arc<tokio::io::unix::AsyncFd<OwnedFd>>,
                                        local_port: u16,
                                        remote_port: u16| {
                tokio::spawn(async move {
                    let sock = Arc::new(
                        UdpSocket::bind(("10.200.2.1", local_port))
                            .await
                            .expect("bind bridge udp"),
                    );
                    sock.connect((wan_peer_ip, remote_port)).await.unwrap();

                    let tun_r = Arc::clone(&tun_fd);
                    let sock_s = Arc::clone(&sock);
                    let t1 = tokio::spawn(async move {
                        let mut buf = [0u8; 4096];
                        loop {
                            let Ok(mut guard) = tun_r.readable().await else {
                                break;
                            };
                            match guard.try_io(|inner| {
                                let n = unsafe {
                                    libc::read(
                                        inner.as_raw_fd(),
                                        buf.as_mut_ptr().cast(),
                                        buf.len(),
                                    )
                                };
                                if n < 0 {
                                    Err(std::io::Error::last_os_error())
                                } else {
                                    Ok(n as usize)
                                }
                            }) {
                                Ok(Ok(n)) if n > 0 => {
                                    let _ = sock_s.send(&buf[..n]).await;
                                }
                                Ok(Ok(_)) => {}
                                Ok(Err(_)) => break,
                                Err(_would_block) => continue,
                            }
                        }
                    });

                    let tun_w = Arc::clone(&tun_fd);
                    let sock_r = Arc::clone(&sock);
                    let t2 = tokio::spawn(async move {
                        let mut buf = [0u8; 4096];
                        while let Ok(n) = sock_r.recv(&mut buf).await {
                            if n == 0 {
                                continue;
                            }
                            if let Ok(mut guard) = tun_w.writable().await {
                                let _ = guard.try_io(|inner| {
                                    let w = unsafe {
                                        libc::write(inner.as_raw_fd(), buf.as_ptr().cast(), n)
                                    };
                                    if w < 0 {
                                        Err(std::io::Error::last_os_error())
                                    } else {
                                        Ok(w as usize)
                                    }
                                });
                            }
                        }
                    });
                    let _ = tokio::join!(t1, t2);
                })
            };

            let b_l3 = spawn_tun_udp_bridge(Arc::clone(&tun_l3), 39991, 39991);
            let b_mesh = spawn_tun_udp_bridge(Arc::clone(&tun_mesh), 39992, 39992);

            let lan_if = std::fs::read_to_string(format!("/sys/class/net/{lan_if_name}/ifindex"))
                .unwrap()
                .trim()
                .parse::<i32>()
                .unwrap();
            let l3_if = std::fs::read_to_string("/sys/class/net/tun-l3/ifindex")
                .unwrap()
                .trim()
                .parse::<i32>()
                .unwrap();
            let mesh_if = std::fs::read_to_string("/sys/class/net/tun-mesh/ifindex")
                .unwrap()
                .trim()
                .parse::<i32>()
                .unwrap();

            let cfg = VelaDpCfg {
                enabled: 1,
                wan_ifindex: lan_if as u32,
                l3_tun_ifindex: l3_if as u32,
                mesh_tun_ifindex: mesh_if as u32,
                wan_ipv4: ipv4_to_be32(Ipv4Addr::new(10, 200, 1, 1)),
                l3_tun_ipv4: ipv4_to_be32(Ipv4Addr::new(100, 127, 0, 2)),
                gw_ipv4: ipv4_to_be32(Ipv4Addr::new(10, 200, 1, 50)),
                wan_net_v4: ipv4_to_be32(Ipv4Addr::new(10, 200, 1, 0)),
                wan_mask_v4: ipv4_to_be32(Ipv4Addr::new(255, 255, 255, 0)),
                wan_ipv6: ipv6_to_words("fd00:200:1::1".parse().unwrap()),
                l3_tun_ipv6: ipv6_to_words("fd7e:5645:4c41:e000::2".parse().unwrap()),
                gw_ipv6: ipv6_to_words("fd00:200:1::50".parse().unwrap()),
                wan_net_v6: ipv6_to_words("fd00:200:1::".parse().unwrap()),
                wan_mask_v6: ipv6_to_words("ffff:ffff:ffff:ffff::".parse().unwrap()),
                edt_rate_bps: 12_500_000, // 100 Mbps EDT pacing cap on bulk packets >= 256B
                tproxy_port_v4: 12345u16.to_be(),
                tproxy_port_v6: 12345u16.to_be(),
                cgroup_proxy_port: 12346u16.to_be(),
                l3_tun_mtu: 1380,
                port_min: VELA_DP_PORT_MIN,
                port_mask: VELA_DP_PORT_MASK,
                node_mode: VELA_DP_MODE_CLIENT_GW,
                has_v4: 1,
                has_v6: 1,
                enable_edt: 1,
                enable_dns_cache: 1,
                enable_tproxy: 1,
                ..Default::default()
            };

            let mut dp = LinuxBpfDataplane::load(cfg).expect("load unified eBPF dataplane");
            dp.attach_tc(lan_if, Some(l3_if), true)
                .expect("attach TC classify + l3_tun_ingress + sch_fq/egress_edt");

            // Policy tables:
            // - 10.200.1.0/24 -> DIRECT (LAN & control channel)
            // - 10.126.126.0/24 -> MESH (tun-mesh)
            // - 198.18.0.0/15 -> group 1 (initially Native L3)
            // - 2001:db8::/32 -> group 1 (initially Native L3)
            dp.sync_ipv4_policy(&[
                ("10.200.1.0/24".parse().unwrap(), VELA_ACT_DIRECT, 0),
                ("10.126.126.0/24".parse().unwrap(), VELA_ACT_MESH, 0),
                ("198.18.0.0/15".parse().unwrap(), VELA_ACT_NATIVE_L3, 1),
            ])
            .unwrap();
            dp.sync_ipv6_policy(&[("2001:db8::/32".parse().unwrap(), VELA_ACT_NATIVE_L3, 1)])
                .unwrap();

            // Initially group 1 -> Native L3 endpoint #10 (gen=1, ALIVE)
            dp.set_endpoint_state(10, true, 1).unwrap();
            dp.set_endpoint_state(20, true, 2).unwrap();
            dp.set_group_active(
                1,
                VelaGroupActive {
                    target_ifindex: l3_if as u32,
                    endpoint_id: 10,
                    endpoint_gen: 1,
                    tproxy_port: 12345u16.to_be(),
                    action: VELA_ACT_NATIVE_L3,
                    allow_udp: 1,
                    _pad: [0; 4],
                },
            )
            .unwrap();
            dp.upsert_fakeip_l3_v4(Ipv4Addr::new(198, 18, 0, 42), Ipv4Addr::new(1, 1, 1, 1), 1)
                .unwrap();

            // Seed hot in-kernel UDP/53 DNS cache entry for "a.test." -> 198.18.0.42
            let qname_wire = b"\x01a\x04test\x00";
            let mut dns_resp = Vec::new();
            dns_resp
                .extend_from_slice(&[0x00, 0x00, 0x81, 0x80, 0x00, 0x01, 0x00, 0x01, 0, 0, 0, 0]);
            dns_resp.extend_from_slice(qname_wire);
            dns_resp.extend_from_slice(&[0x00, 0x01, 0x00, 0x01]);
            dns_resp.extend_from_slice(&[0xc0, 0x0c, 0x00, 0x01, 0x00, 0x01, 0, 0, 0, 60, 0, 4]);
            dns_resp.extend_from_slice(&[198, 18, 0, 42]);
            dp.upsert_dns_cache_v4(qname_wire, 1, 1, &dns_resp, Duration::from_secs(120))
                .unwrap();

            let dp = Arc::new(dp);
            let router = Arc::new(vela_routing::PolicyRouter::new());
            let dns = Arc::new(vela_routing::DnsRouter::new());
            let tproxy = super::super::tproxy::LinuxTransparentL4Server::start_dual_stack(
                12345,
                router,
                dns,
                Some(Arc::clone(&dp)),
                #[cfg(feature = "reality")]
                None,
                Some(l4_override),
            )
            .expect("start dual-stack IP_TRANSPARENT L4 server");

            let ctrl = TcpListener::bind("10.200.1.1:39999")
                .await
                .expect("bind lab control socket");
            println!(
                "LAB_READY caps={:?} tproxy_v4={} tproxy_v6={:?}",
                dp.caps,
                tproxy.port_v4(),
                tproxy.port_v6()
            );

            loop {
                let Ok((stream, _)) = ctrl.accept().await else {
                    break;
                };
                let (rd, mut wr) = stream.into_split();
                let mut line = String::new();
                let mut reader = BufReader::new(rd);
                if reader.read_line(&mut line).await.unwrap_or(0) == 0 {
                    continue;
                }
                match line.trim() {
                    "FAILOVER_L4" => {
                        dp.set_endpoint_state(10, false, 1).unwrap();
                        dp.set_endpoint_state(20, true, 2).unwrap();
                        dp.set_group_active(
                            1,
                            VelaGroupActive {
                                target_ifindex: 0,
                                endpoint_id: 20,
                                endpoint_gen: 2,
                                tproxy_port: 12345u16.to_be(),
                                action: VELA_ACT_PROXY_L4,
                                allow_udp: 0,
                                _pad: [0; 4],
                            },
                        )
                        .unwrap();
                        let _ = wr.write_all(b"OK\n").await;
                    }
                    "FAILBACK_L3" => {
                        dp.set_endpoint_state(10, true, 3).unwrap();
                        dp.set_group_active(
                            1,
                            VelaGroupActive {
                                target_ifindex: l3_if as u32,
                                endpoint_id: 10,
                                endpoint_gen: 3,
                                tproxy_port: 12345u16.to_be(),
                                action: VELA_ACT_NATIVE_L3,
                                allow_udp: 1,
                                _pad: [0; 4],
                            },
                        )
                        .unwrap();
                        let _ = wr.write_all(b"OK\n").await;
                    }
                    "STATS" => {
                        let st = dp.read_stats();
                        let msg = format!("{st:?}\n");
                        let _ = wr.write_all(msg.as_bytes()).await;
                    }
                    "QUIT" => {
                        let st = dp.read_stats();
                        println!("LAB_FINAL_STATS {st:?}");
                        let _ = wr.write_all(b"BYE\n").await;
                        break;
                    }
                    _ => {
                        let _ = wr.write_all(b"ERR\n").await;
                    }
                }
            }

            tproxy.shutdown();
            b_l3.abort();
            b_mesh.abort();
            drop(dp);
        });
    }
}
