// SPDX-License-Identifier: Apache-2.0
#ifndef VELA_TC_NAT_COMMON_H
#define VELA_TC_NAT_COMMON_H

#include <linux/types.h>

#define VELA_TC_NAT_MODE_EXIT       1
#define VELA_TC_NAT_MODE_CLIENT_GW  2

#define VELA_TC_NAT_MAX_ENTRIES   65536
#define VELA_TC_NAT_PORT_MIN      10000
#define VELA_TC_NAT_PORT_RANGE    20000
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

#endif // VELA_TC_NAT_COMMON_H
