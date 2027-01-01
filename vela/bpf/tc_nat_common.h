// SPDX-License-Identifier: Apache-2.0
#ifndef VELA_TC_NAT_COMMON_H
#define VELA_TC_NAT_COMMON_H

#include <linux/types.h>

#define VELA_TC_NAT_MODE_EXIT       1
#define VELA_TC_NAT_MODE_CLIENT_GW  2

#define VELA_TC_NAT_MAX_ENTRIES   65536
#define VELA_TC_NAT_PORT_MIN      16384
#define VELA_TC_NAT_PORT_RANGE    16384
#define VELA_TC_NAT_PORT_MASK     (VELA_TC_NAT_PORT_RANGE - 1)
#define VELA_TC_NAT_PROBE_STEPS   8

// Idle timeouts for stale port reclamation (nanoseconds)
#define VELA_TC_NAT_TCP_TTL_NS       (3600ULL * 1000000000ULL)
#define VELA_TC_NAT_TCP_CLOSE_TTL_NS (30ULL   * 1000000000ULL)
#define VELA_TC_NAT_UDP_TTL_NS       (180ULL  * 1000000000ULL)

// Shared configuration between userspace loader and vela_tc_nat.bpf.c (config_map[0]).
struct vela_tc_nat_cfg {
    __u32 enabled;
    __u32 tun_ifindex;
    __u32 wan_ifindex;
    __be32 wan_ipv4;
    __be32 tun_ipv4;
    __be32 gw_ipv4;
    __be32 wan_net_v4;
    __be32 wan_mask_v4;
    __u32 wan_ipv6[4];
    __u32 tun_ipv6[4];
    __u32 gw_ipv6[4];
    __u32 wan_net_v6[4];
    __u32 wan_mask_v6[4];
    __u16 port_min;
    __u16 port_range;
    __u16 tun_mtu;
    __u8 mode;
    __u8 has_v4;
    __u8 has_v6;
    __u8 _pad[3];
};

// Full-Cone EIM egress key: (orig_src_ip, orig_src_port, proto) -> nat_port
struct vela_nat4_egress_key {
    __be32 src_ip;
    __be16 src_port;
    __u8 proto;
    __u8 _pad;
};

struct vela_nat4_egress_val {
    __be16 nat_port;
    __u16 _pad;
    __u32 _pad2;
    __u64 last_seen_ns;
};

// Full-Cone EIF ingress key: (nat_port, proto) -> (orig_src_ip, orig_src_port)
struct vela_nat_ingress_key {
    __be16 nat_port;
    __u8 proto;
    __u8 _pad;
};

struct vela_nat4_ingress_val {
    __be32 orig_ip;
    __be16 orig_port;
    __u8 closing;
    __u8 _pad;
    __u64 last_seen_ns;
};

struct vela_nat6_egress_key {
    __u32 src_ip[4];
    __be16 src_port;
    __u8 proto;
    __u8 _pad;
};

struct vela_nat6_egress_val {
    __be16 nat_port;
    __u16 _pad;
    __u32 _pad2;
    __u64 last_seen_ns;
};

struct vela_nat6_ingress_val {
    __u32 orig_ip[4];
    __be16 orig_port;
    __u8 closing;
    __u8 _pad;
    __u64 last_seen_ns;
};

#define VELA_TC_NAT_BYPASS_MAX_ENTRIES 16384

struct vela_lpm_key_v4 {
    __u32 prefixlen;
    __be32 addr;
};

struct vela_lpm_key_v6 {
    __u32 prefixlen;
    __u32 addr[4];
};

struct vela_tc_nat_stats {
    __u64 egress_v4_pkts;
    __u64 egress_v4_bytes;
    __u64 ingress_v4_pkts;
    __u64 ingress_v4_bytes;
    __u64 egress_v6_pkts;
    __u64 egress_v6_bytes;
    __u64 ingress_v6_pkts;
    __u64 ingress_v6_bytes;
    __u64 pass_host_pkts;
    __u64 alloc_fail_pkts;
    __u64 icmp_err_pkts;
    __u64 mss_clamped_pkts;
    __u64 direct_bypass_pkts;
};

// ============================================================================
// Unified Modular Linux eBPF Dataplane ABI (vela_dataplane.bpf.c)
// ============================================================================

#define VELA_DP_MODE_HOST       1
#define VELA_DP_MODE_CLIENT_GW  2
#define VELA_DP_MODE_EXIT       3

#define VELA_DP_FLOW_MAX_ENTRIES    65536
#define VELA_DP_L1_ENTRIES          65536
#define VELA_DP_L2_ENTRIES          65536
#define VELA_DP_LPM_MAX_ENTRIES     32768
#define VELA_DP_GROUP_MAX_ENTRIES   256
#define VELA_DP_ENDPOINT_MAX_ENTRIES 1024
#define VELA_DP_FAKEIP_MAX_ENTRIES  16384
#define VELA_DP_DNS_MAX_ENTRIES     4096
#define VELA_DP_ORIG_DST_ENTRIES    32768
#define VELA_DP_SOCKHASH_ENTRIES    16384

// Packed 32-bit IPv4 L1 entry layout (O(1) 2-level ARRAY, DIR-24-8 / Poptrie style):
// - bit 31 == 0: direct leaf for this /16 -> bits[0..7]=action, bits[8..23]=group_id
// - bit 31 == 1: points to L2 block -> bits[0..7]=block_idx (0..255), index = (block_idx << 8) | ip_b2
// - bit 30 == 1: at least one /25../32 exception exists under this /16 -> check policy_lpm_v4 first
#define VELA_L1_FLAG_BRANCH     (1U << 31)
#define VELA_L1_FLAG_HAS_LPM    (1U << 30)
#define VELA_L1_BLOCK_MASK      0x000000FFU

enum vela_dp_action {
    VELA_ACT_DIRECT    = 0,
    VELA_ACT_MESH      = 1,
    VELA_ACT_NATIVE_L3 = 2,
    VELA_ACT_PROXY_L4  = 3,
    VELA_ACT_REJECT    = 4,
};

enum vela_dp_stage {
    VELA_STAGE_MESH      = 0,
    VELA_STAGE_NATIVE_L3 = 1,
    VELA_STAGE_PROXY_L4  = 2,
    VELA_STAGE_MAX       = 4,
};

#define VELA_FLOW_FLAG_FAKEIP   (1U << 0)
#define VELA_FLOW_FLAG_CLOSING  (1U << 1)

#define VELA_DP_EVT_FAILOVER_EVICT 1
#define VELA_DP_EVT_NAT_ALLOC_FAIL 2

struct vela_dp_cfg {
    __u32 enabled;
    __u32 wan_ifindex;
    __u32 l3_tun_ifindex;
    __u32 mesh_tun_ifindex;
    __be32 wan_ipv4;
    __be32 l3_tun_ipv4;
    __be32 gw_ipv4;
    __be32 wan_net_v4;
    __be32 wan_mask_v4;
    __u32 wan_ipv6[4];
    __u32 l3_tun_ipv6[4];
    __u32 gw_ipv6[4];
    __u32 wan_net_v6[4];
    __u32 wan_mask_v6[4];
    __u64 edt_rate_bps;
    __u64 self_cgroup_id;
    __be16 tproxy_port_v4;
    __be16 tproxy_port_v6;
    __be16 cgroup_proxy_port;
    __u16 l3_tun_mtu;
    __u16 port_min;
    __u16 port_mask;
    __u8 node_mode;
    __u8 has_v4;
    __u8 has_v6;
    __u8 enable_edt;
    __u8 enable_dns_cache;
    __u8 enable_tproxy;
    __u8 _pad[2];
} __attribute__((aligned(8)));

struct vela_flow_key_v4 {
    __be32 src_ip;
    __be32 dst_ip;
    __be16 src_port;
    __be16 dst_port;
    __u8 proto;
    __u8 _pad[3];
} __attribute__((aligned(8)));

struct vela_flow_key_v6 {
    __u32 src_ip[4];
    __u32 dst_ip[4];
    __be16 src_port;
    __be16 dst_port;
    __u8 proto;
    __u8 _pad[3];
} __attribute__((aligned(8)));

struct vela_flow_cache_val {
    __u64 last_seen_ns;
    __u32 target_ifindex;
    __be32 real_ip_v4;
    __be16 nat_port;
    __u16 endpoint_id;
    __u16 endpoint_gen;
    __u16 group_id;
    __u8 action;
    __u8 flags;
    __u8 allow_udp;
    __u8 _pad[5];
} __attribute__((aligned(8)));

struct vela_group_active {
    __u32 target_ifindex;
    __u16 endpoint_id;
    __u16 endpoint_gen;
    __be16 tproxy_port;
    __u8 action;
    __u8 allow_udp;
    __u8 _pad[4];
} __attribute__((aligned(8)));

struct vela_endpoint_state {
    __u32 alive;
    __u32 generation;
} __attribute__((aligned(8)));

struct vela_policy_val {
    __u16 group_id;
    __u8 action;
    __u8 _pad;
};

struct vela_fakeip_l3_val {
    __u32 real_ip_v6[4];
    __be32 real_ip_v4;
    __u16 group_id;
    __u8 is_v6;
    __u8 valid;
} __attribute__((aligned(8)));

struct vela_dns_cache_key {
    __u64 qname_hash;
    __u16 qtype;
    __u16 qclass;
    __u16 qname_len;
    __u16 _pad;
    __u8 qname[48];
} __attribute__((aligned(8)));

struct vela_dns_cache_val {
    __u64 expires_ns;
    __u16 resp_len;
    __u8 _pad[6];
    __u8 resp[112];
} __attribute__((aligned(8)));

struct vela_orig_dst_val {
    __u32 orig_ip_v6[4];
    __be32 orig_ip_v4;
    __be16 orig_port;
    __u8 family;
    __u8 proto;
} __attribute__((aligned(8)));

struct vela_sockhash_key {
    __be32 sip4;
    __be32 dip4;
    __be16 sport;
    __be16 dport;
    __u8 family;
    __u8 _pad[3];
} __attribute__((aligned(4)));

struct vela_dp_scratch {
    __u32 ip_off;
    __u32 l4_off;
    __u32 target_ifindex;
    __be32 src_ip_v4;
    __be32 dst_ip_v4;
    __be32 real_ip_v4;
    __u32 src_ip_v6[4];
    __u32 dst_ip_v6[4];
    __be16 src_port;
    __be16 dst_port;
    __be16 tproxy_port;
    __u16 group_id;
    __u16 endpoint_id;
    __u16 endpoint_gen;
    __u8 proto;
    __u8 is_v6;
    __u8 action;
    __u8 flags;
    __u8 is_syn;
    __u8 is_closing;
    __u8 tcp_doff;
    __u8 allow_udp;
    __u8 old_ttl;
    __u8 _pad[3];
} __attribute__((aligned(8)));

struct vela_dp_event {
    __u64 ts_ns;
    __be32 src_ip_v4;
    __be32 dst_ip_v4;
    __be16 src_port;
    __be16 dst_port;
    __u16 group_id;
    __u16 endpoint_id;
    __u8 event_type;
    __u8 action;
    __u8 proto;
    __u8 _pad[5];
} __attribute__((aligned(8)));

struct vela_dp_stats {
    __u64 rx_pkts;
    __u64 rx_bytes;
    __u64 fast_hit_pkts;
    __u64 mesh_pkts;
    __u64 l3_pkts;
    __u64 l4_pkts;
    __u64 direct_pkts;
    __u64 reject_pkts;
    __u64 dns_cache_hits;
    __u64 failover_evictions;
    __u64 edt_paced_pkts;
    __u64 sockhash_redirects;
    __u64 cgroup_redirects;
    __u64 l3_dnat_pkts;
    __u64 l3_nat_alloc_fail;
    __u64 mss_clamped_pkts;
} __attribute__((aligned(8)));

#endif // VELA_TC_NAT_COMMON_H
