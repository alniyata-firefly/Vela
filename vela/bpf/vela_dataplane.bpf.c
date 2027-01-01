// SPDX-License-Identifier: Apache-2.0
// Vela Unified Modular Linux eBPF Dataplane (IPv4 + IPv6 Dual-Stack, Zero iptables/nf_conntrack)
//
// Modular 1-hop PROG_ARRAY architecture + .rodata verifier dead-code elimination:
//   1. `tc/classify`        : Single merged bounds check -> hot UDP/53 DNS cache direct reply ->
//                             per-CPU LRU 5-tuple flow_cache (with DEAD endpoint fast eviction) ->
//                             IPv4 O(1) 2-level ARRAY / IPv6 LPM_TRIE -> group_active_map ->
//                             at most 1 bpf_tail_call into stage_progs.
//   2. `tc/mesh`            : Direct bpf_redirect to Mesh TUN (0ms pacing, isolated from Proxy).
//   3. `tc/native_l3`       : In-kernel FakeIP L3 rewrite + Full-Cone NAT (power-of-2 mask +
//                             BPF_F_NO_COMMON_LRU) + TCP SYN MSS clamp -> bpf_redirect(l3_tun).
//   4. `tc/proxy_l4`        : Transparent transit L4 via bpf_sk_lookup_tcp/udp + bpf_sk_assign
//                             (with QUIC UDP/443 fast reject when allow_udp == 0).
//   5. `tc/l3_tun_ingress`  : L3 TUN return path Full-Cone DNAT + FakeIP reverse restore +
//                             MSS clamp -> bpf_redirect_neigh(wan).
//   6. `tc/egress_edt`      : Lockless EDT pacing via bpf_skb_set_tstamp + sch_fq (Linux >= 5.18,
//                             skips Mesh & small ACK/gaming packets < 256B).
//   7. `cgroup/connect{4,6}` & `cgroup/sendmsg{4,6}`: Local host transparent L4 redirect skipping
//                             self cgroup, storing orig_dst in per-CPU LRU map by socket cookie.
//   8. `sk_skb/stream_verdict` & `sk_msg`: SOCKHASH zero-copy raw TCP splice (DIRECT / Vision).

#include <linux/bpf.h>
#include <linux/if_ether.h>
#include <linux/ip.h>
#include <linux/ipv6.h>
#include <linux/in.h>
#include <linux/pkt_cls.h>
#include <linux/tcp.h>
#include <linux/udp.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>

#include "tc_nat_common.h"

#ifndef AF_INET
#define AF_INET 2
#endif
#ifndef AF_INET6
#define AF_INET6 10
#endif
#ifndef BPF_SKB_TSTAMP_DELIVERY_MONO
#define BPF_SKB_TSTAMP_DELIVERY_MONO 1
#endif

// ============================================================================
// Load-time frozen .rodata topology constants (dead branches eliminated by verifier)
// ============================================================================
volatile const __u32 cfg_node_mode = VELA_DP_MODE_CLIENT_GW;
volatile const __u32 cfg_has_v6 = 1;
volatile const __u32 cfg_enable_edt = 0;
volatile const __u32 cfg_enable_dns_cache = 1;
volatile const __u32 cfg_enable_tproxy = 1;
volatile const __u32 cfg_wan_ifindex = 0;
volatile const __u32 cfg_l3_tun_ifindex = 0;
volatile const __u32 cfg_mesh_tun_ifindex = 0;

// ============================================================================
// BPF Maps (per-CPU LRU everywhere on hot paths to eliminate spinlock contention)
// ============================================================================

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct vela_dp_cfg);
} dp_cfg_map SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_PROG_ARRAY);
    __uint(max_entries, VELA_STAGE_MAX);
    __type(key, __u32);
    __type(value, __u32);
} stage_progs SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct vela_dp_scratch);
} dp_scratch_map SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct vela_dp_stats);
} dp_stats_map SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, __u64);
} edt_last_ns_map SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, VELA_DP_FLOW_MAX_ENTRIES);
    __uint(map_flags, BPF_F_NO_COMMON_LRU);
    __type(key, struct vela_flow_key_v4);
    __type(value, struct vela_flow_cache_val);
} flow_cache_v4 SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, VELA_DP_FLOW_MAX_ENTRIES);
    __uint(map_flags, BPF_F_NO_COMMON_LRU);
    __type(key, struct vela_flow_key_v6);
    __type(value, struct vela_flow_cache_val);
} flow_cache_v6 SEC(".maps");

// O(1) IPv4 2-level direct-index ARRAY policy table (/0../24) + rare /25../32 LPM exception table
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, VELA_DP_L1_ENTRIES);
    __type(key, __u32);
    __type(value, __u32);
} policy_v4_l1 SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, VELA_DP_L2_ENTRIES);
    __type(key, __u32);
    __type(value, struct vela_policy_val);
} policy_v4_l2 SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_LPM_TRIE);
    __uint(max_entries, VELA_DP_LPM_MAX_ENTRIES);
    __uint(map_flags, BPF_F_NO_PREALLOC);
    __type(key, struct vela_lpm_key_v4);
    __type(value, struct vela_policy_val);
} policy_lpm_v4 SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_LPM_TRIE);
    __uint(max_entries, VELA_DP_LPM_MAX_ENTRIES);
    __uint(map_flags, BPF_F_NO_PREALLOC);
    __type(key, struct vela_lpm_key_v6);
    __type(value, struct vela_policy_val);
} policy_lpm_v6 SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, VELA_DP_GROUP_MAX_ENTRIES);
    __type(key, __u32);
    __type(value, struct vela_group_active);
} group_active_map SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, VELA_DP_ENDPOINT_MAX_ENTRIES);
    __type(key, __u32);
    __type(value, struct vela_endpoint_state);
} endpoint_state_map SEC(".maps");

// FakeIP (198.18.0.0/15 or fc00:198::/32) -> real IP for in-kernel L3 rewrite
struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, VELA_DP_FAKEIP_MAX_ENTRIES);
    __uint(map_flags, BPF_F_NO_COMMON_LRU);
    __type(key, __be32);
    __type(value, struct vela_fakeip_l3_val);
} fakeip_l3_v4_map SEC(".maps");

// Reverse map (real_ip_v4 -> fake_ip_v4) for L3 TUN return-path restoration
struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, VELA_DP_FAKEIP_MAX_ENTRIES);
    __uint(map_flags, BPF_F_NO_COMMON_LRU);
    __type(key, __be32);
    __type(value, __be32);
} fakeip_rev_v4_map SEC(".maps");

// Full-Cone NAT tables (per-CPU LRU + power-of-2 port mask)
struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, VELA_TC_NAT_MAX_ENTRIES);
    __uint(map_flags, BPF_F_NO_COMMON_LRU);
    __type(key, struct vela_nat4_egress_key);
    __type(value, struct vela_nat4_egress_val);
} dp_nat4_egress_map SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, VELA_TC_NAT_MAX_ENTRIES);
    __uint(map_flags, BPF_F_NO_COMMON_LRU);
    __type(key, struct vela_nat_ingress_key);
    __type(value, struct vela_nat4_ingress_val);
} dp_nat4_ingress_map SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, VELA_TC_NAT_MAX_ENTRIES);
    __uint(map_flags, BPF_F_NO_COMMON_LRU);
    __type(key, struct vela_nat6_egress_key);
    __type(value, struct vela_nat6_egress_val);
} dp_nat6_egress_map SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, VELA_TC_NAT_MAX_ENTRIES);
    __uint(map_flags, BPF_F_NO_COMMON_LRU);
    __type(key, struct vela_nat_ingress_key);
    __type(value, struct vela_nat6_ingress_val);
} dp_nat6_ingress_map SEC(".maps");

// Hot UDP/53 in-kernel DNS cache (BMC-style direct response)
struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, VELA_DP_DNS_MAX_ENTRIES);
    __uint(map_flags, BPF_F_NO_COMMON_LRU);
    __type(key, struct vela_dns_cache_key);
    __type(value, struct vela_dns_cache_val);
} dns_cache_map SEC(".maps");

// cgroup original destination table keyed by bpf_get_socket_cookie(ctx)
struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, VELA_DP_ORIG_DST_ENTRIES);
    __uint(map_flags, BPF_F_NO_COMMON_LRU);
    __type(key, __u64);
    __type(value, struct vela_orig_dst_val);
} orig_dst_map SEC(".maps");

// SOCKHASH zero-copy raw TCP splice tables
struct {
    __uint(type, BPF_MAP_TYPE_SOCKHASH);
    __uint(max_entries, VELA_DP_SOCKHASH_ENTRIES);
    __type(key, struct vela_sockhash_key);
    __type(value, __u32);
} sockhash_map SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, VELA_DP_SOCKHASH_ENTRIES);
    __uint(map_flags, BPF_F_NO_COMMON_LRU);
    __type(key, struct vela_sockhash_key);
    __type(value, struct vela_sockhash_key);
} sockhash_peer_map SEC(".maps");

// Threshold / anomaly ringbuf
struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 64 * 1024);
} dp_events_rb SEC(".maps");

// ============================================================================
// Inline Helpers
// ============================================================================

static __always_inline struct vela_dp_stats *get_dp_stats(void) {
    __u32 k = 0;
    return bpf_map_lookup_elem(&dp_stats_map, &k);
}

static __always_inline struct vela_dp_cfg *get_dp_cfg(void) {
    __u32 k = 0;
    return bpf_map_lookup_elem(&dp_cfg_map, &k);
}

static __always_inline struct vela_dp_scratch *get_dp_scratch(void) {
    __u32 k = 0;
    return bpf_map_lookup_elem(&dp_scratch_map, &k);
}

static __always_inline void emit_dp_event(
    __u8 event_type,
    __u8 action,
    __u8 proto,
    __u16 group_id,
    __u16 endpoint_id,
    __be32 src_ip_v4,
    __be32 dst_ip_v4,
    __be16 src_port,
    __be16 dst_port
) {
    struct vela_dp_event *ev = bpf_ringbuf_reserve(&dp_events_rb, sizeof(*ev), 0);
    if (!ev)
        return;
    ev->ts_ns = bpf_ktime_get_ns();
    ev->src_ip_v4 = src_ip_v4;
    ev->dst_ip_v4 = dst_ip_v4;
    ev->src_port = src_port;
    ev->dst_port = dst_port;
    ev->group_id = group_id;
    ev->endpoint_id = endpoint_id;
    ev->event_type = event_type;
    ev->action = action;
    ev->proto = proto;
    ev->_pad[0] = 0;
    ev->_pad[1] = 0;
    ev->_pad[2] = 0;
    ev->_pad[3] = 0;
    ev->_pad[4] = 0;
    bpf_ringbuf_submit(ev, 0);
}

static __always_inline int dp_v6_eq(const __u32 a[4], const __u32 b[4]) {
    return a[0] == b[0] && a[1] == b[1] && a[2] == b[2] && a[3] == b[3];
}

static __always_inline int dp_v6_is_on_link(const struct vela_dp_cfg *cfg, const __u32 ip[4]) {
    if ((cfg->wan_mask_v6[0] | cfg->wan_mask_v6[1] | cfg->wan_mask_v6[2] | cfg->wan_mask_v6[3]) == 0)
        return 0;
    return (ip[0] & cfg->wan_mask_v6[0]) == cfg->wan_net_v6[0] &&
           (ip[1] & cfg->wan_mask_v6[1]) == cfg->wan_net_v6[1] &&
           (ip[2] & cfg->wan_mask_v6[2]) == cfg->wan_net_v6[2] &&
           (ip[3] & cfg->wan_mask_v6[3]) == cfg->wan_net_v6[3];
}

static __always_inline __u64 dp_entry_ttl_ns(__u8 proto, __u8 closing) {
    if (proto == IPPROTO_TCP)
        return closing ? VELA_TC_NAT_TCP_CLOSE_TTL_NS : VELA_TC_NAT_TCP_TTL_NS;
    return VELA_TC_NAT_UDP_TTL_NS;
}

static __always_inline __u32 dp_hash_v4(__be32 ip, __be16 port, __u8 proto) {
    __u32 h = (__u32)ip ^ ((__u32)port << 16) ^ ((__u32)proto << 8);
    h ^= h >> 16;
    h *= 0x7feb352dU;
    h ^= h >> 15;
    return h;
}

static __always_inline __u32 dp_hash_v6(const __u32 ip[4], __be16 port, __u8 proto) {
    __u32 h = ip[0] ^ ip[1] ^ ip[2] ^ ip[3] ^ ((__u32)port << 16) ^ ((__u32)proto << 8);
    h ^= h >> 16;
    h *= 0x7feb352dU;
    h ^= h >> 15;
    return h;
}

// O(1) IPv4 policy lookup: 1-2 direct ARRAY loads for /0../24, LPM fallback ONLY if /25../32 flag set
static __always_inline struct vela_policy_val lookup_policy_v4(__be32 dst_ip) {
    struct vela_policy_val res = { .group_id = 0, .action = VELA_ACT_DIRECT, ._pad = 0 };
    __u32 host_ip = bpf_ntohl(dst_ip);
    __u32 l1_idx = host_ip >> 16;
    __u32 *l1 = bpf_map_lookup_elem(&policy_v4_l1, &l1_idx);
    if (!l1)
        return res;
    __u32 entry = *l1;
    if (entry & VELA_L1_FLAG_HAS_LPM) {
        struct vela_lpm_key_v4 lk = { .prefixlen = 32, .addr = dst_ip };
        struct vela_policy_val *lv = bpf_map_lookup_elem(&policy_lpm_v4, &lk);
        if (lv)
            return *lv;
    }
    if (entry & VELA_L1_FLAG_BRANCH) {
        __u32 blk = entry & VELA_L1_BLOCK_MASK;
        __u32 l2_idx = (blk << 8) | ((host_ip >> 8) & 0xFFU);
        struct vela_policy_val *v2 = bpf_map_lookup_elem(&policy_v4_l2, &l2_idx);
        if (v2)
            return *v2;
        return res;
    }
    res.action = (__u8)(entry & 0xFFU);
    res.group_id = (__u16)((entry >> 8) & 0xFFFFU);
    return res;
}

static __always_inline struct vela_policy_val lookup_policy_v6(const __u32 dst_ip[4]) {
    struct vela_policy_val res = { .group_id = 0, .action = VELA_ACT_DIRECT, ._pad = 0 };
    struct vela_lpm_key_v6 lk = { .prefixlen = 128 };
    __builtin_memcpy(lk.addr, dst_ip, 16);
    struct vela_policy_val *lv = bpf_map_lookup_elem(&policy_lpm_v6, &lk);
    if (lv)
        return *lv;
    return res;
}

// Resolve indirect policy group -> active endpoint (L3 or L4) + verify endpoint ALIVE
static __always_inline int resolve_group_endpoint(
    __u16 group_id,
    __u8 fallback_action,
    struct vela_group_active *out_grp
) {
    __u32 gkey = (__u32)group_id;
    struct vela_group_active *grp = bpf_map_lookup_elem(&group_active_map, &gkey);
    if (!grp) {
        out_grp->action = fallback_action;
        out_grp->endpoint_id = 0;
        out_grp->endpoint_gen = 0;
        out_grp->tproxy_port = 0;
        out_grp->allow_udp = 1;
        out_grp->target_ifindex = 0;
        return 0;
    }
    *out_grp = *grp;
    __u32 ep_key = (__u32)grp->endpoint_id;
    struct vela_endpoint_state *ep = bpf_map_lookup_elem(&endpoint_state_map, &ep_key);
    if (ep && ep->alive == 0)
        return -1;
    return 0;
}

static __always_inline int endpoint_is_alive_and_fresh(__u16 endpoint_id, __u16 endpoint_gen) {
    if (endpoint_id == 0)
        return 1;
    __u32 ep_key = (__u32)endpoint_id;
    struct vela_endpoint_state *ep = bpf_map_lookup_elem(&endpoint_state_map, &ep_key);
    if (!ep)
        return 1;
    if (ep->alive == 0)
        return 0;
    if (ep->generation != (__u32)endpoint_gen)
        return 0;
    return 1;
}

// Fast FNV-1a hash over bounded DNS QNAME (up to 48 bytes) for BMC-style hot DNS cache lookup
static __always_inline int try_dns_cache_reply_v4(
    struct __sk_buff *skb,
    __u32 ip_off,
    __u32 l4_off,
    __be32 src_ip,
    __be32 dst_ip,
    __be16 src_port,
    __be16 dst_port
) {
    if (dst_port != bpf_htons(53))
        return 0;
    __u32 dns_off = l4_off + sizeof(struct udphdr);
    __u8 dns_hdr[12] = {};
    if (bpf_skb_load_bytes(skb, dns_off, dns_hdr, sizeof(dns_hdr)) < 0)
        return 0;
    // Standard query: QR=0, OPCODE=0, QDCOUNT=1
    if ((dns_hdr[2] & 0xF8) != 0 || dns_hdr[4] != 0 || dns_hdr[5] != 1)
        return 0;

    __u8 qbuf[52] = {};
    __u32 q_avail = skb->len > (dns_off + 12) ? (skb->len - (dns_off + 12)) : 0;
    if (q_avail < 6)
        return 0;
    __u64 to_load = q_avail > 52 ? 52ULL : (__u64)q_avail;
    // Use __u64 so -mcpu=v2 compares the live register directly without a 32-bit shift copy.
    asm volatile("" : "+r"(to_load));
    if (to_load < 6ULL)
        return 0;
    asm volatile("" : "+r"(to_load));
    if (to_load > 52ULL)
        return 0;
    if (bpf_skb_load_bytes(skb, dns_off + 12, qbuf, (__u32)to_load) < 0)
        return 0;

    struct vela_dns_cache_key dkey = {};
    __u64 h = 14695981039346656037ULL;
    __u16 qlen = 0;
    for (int i = 0; i < 48; i++) {
        if ((__u32)i >= to_load)
            break;
        __u8 b = qbuf[i];
        dkey.qname[i] = b;
        h ^= b;
        h *= 1099511628211ULL;
        qlen = (__u16)(i + 1);
        if (b == 0)
            break;
    }
    if (qlen == 0 || qlen > 48 || ((__u32)qlen + 4) > to_load)
        return 0;
    __u32 qt_off = ((__u32)qlen) & 0x3F;
    if (qt_off > 48)
        return 0;
    dkey.qname_hash = h;
    dkey.qname_len = qlen;
    dkey.qtype = ((__u16)qbuf[qt_off] << 8) | qbuf[qt_off + 1];
    dkey.qclass = ((__u16)qbuf[qt_off + 2] << 8) | qbuf[qt_off + 3];

    struct vela_dns_cache_val *val = bpf_map_lookup_elem(&dns_cache_map, &dkey);
    if (!val)
        return 0;
    __u64 now = bpf_ktime_get_ns();
    __u32 new_dns_len = val->resp_len;
    if (val->expires_ns <= now || new_dns_len < 12 || new_dns_len > 112)
        return 0;

    // Expand to fixed 112B staging window, store compile-time-constant 112B response, then trim to exact length
    if (bpf_skb_change_tail(skb, dns_off + 112, 0) < 0)
        return 0;
    if (bpf_skb_store_bytes(skb, dns_off, val->resp, 112, 0) < 0)
        return 0;
    // Preserve original client DNS TxID (first 2 bytes)
    __u8 txid[2] = { dns_hdr[0], dns_hdr[1] };
    if (bpf_skb_store_bytes(skb, dns_off, txid, 2, 0) < 0)
        return 0;
    if (bpf_skb_change_tail(skb, dns_off + new_dns_len, 0) < 0)
        return 0;

    // Swap Ethernet MACs if L2 present
    if (ip_off == sizeof(struct ethhdr)) {
        __u8 macs[12] = {};
        if (bpf_skb_load_bytes(skb, 0, macs, 12) < 0)
            return 0;
        __u8 swapped[12] = {
            macs[6], macs[7], macs[8], macs[9], macs[10], macs[11],
            macs[0], macs[1], macs[2], macs[3], macs[4], macs[5]
        };
        if (bpf_skb_store_bytes(skb, 0, swapped, 12, 0) < 0)
            return 0;
    }

    // Swap IPv4 src/dst & update total length + checksum; swap UDP src/dst & zero UDP csum (RFC 768)
    __be16 new_ip_tot = bpf_htons((__u16)((l4_off - ip_off) + sizeof(struct udphdr) + new_dns_len));
    __be16 new_udp_len = bpf_htons((__u16)(sizeof(struct udphdr) + new_dns_len));
    __be16 zero_csum = 0;

    __be16 old_ip_tot = 0;
    if (bpf_skb_load_bytes(skb, ip_off + offsetof(struct iphdr, tot_len), &old_ip_tot, 2) < 0)
        return 0;
    if (bpf_l3_csum_replace(skb, ip_off + offsetof(struct iphdr, check), old_ip_tot, new_ip_tot, 2) < 0)
        return 0;
    if (bpf_skb_store_bytes(skb, ip_off + offsetof(struct iphdr, tot_len), &new_ip_tot, 2, 0) < 0)
        return 0;
    if (bpf_skb_store_bytes(skb, ip_off + offsetof(struct iphdr, saddr), &dst_ip, 4, 0) < 0)
        return 0;
    if (bpf_skb_store_bytes(skb, ip_off + offsetof(struct iphdr, daddr), &src_ip, 4, 0) < 0)
        return 0;
    if (bpf_skb_store_bytes(skb, l4_off + offsetof(struct udphdr, source), &dst_port, 2, 0) < 0)
        return 0;
    if (bpf_skb_store_bytes(skb, l4_off + offsetof(struct udphdr, dest), &src_port, 2, 0) < 0)
        return 0;
    if (bpf_skb_store_bytes(skb, l4_off + offsetof(struct udphdr, len), &new_udp_len, 2, 0) < 0)
        return 0;
    if (bpf_skb_store_bytes(skb, l4_off + offsetof(struct udphdr, check), &zero_csum, 2, 0) < 0)
        return 0;

    struct vela_dp_stats *st = get_dp_stats();
    if (st)
        st->dns_cache_hits++;
    return 1;
}

// ============================================================================
// Stage 0: `tc/classify` — Single merged bounds check + 5-tuple LRU + Policy -> 1-hop tail_call
// ============================================================================

SEC("tc/classify")
int vela_dp_classify(struct __sk_buff *skb) {
    struct vela_dp_cfg *cfg = get_dp_cfg();
    if (!cfg || !cfg->enabled)
        return TC_ACT_UNSPEC;

    // On client gateway L2 ingress, only intercept unicast frames addressed to this host
    if (cfg_node_mode == VELA_DP_MODE_CLIENT_GW && skb->pkt_type != 0)
        return TC_ACT_UNSPEC;

    void *data = (void *)(long)skb->data;
    void *data_end = (void *)(long)skb->data_end;
    struct ethhdr *eth = data;
    if ((void *)(eth + 1) > data_end)
        return TC_ACT_UNSPEC;

    struct vela_dp_stats *st = get_dp_stats();
    if (st) {
        st->rx_pkts++;
        st->rx_bytes += skb->len;
    }

    struct vela_dp_scratch *sc = get_dp_scratch();
    if (!sc)
        return TC_ACT_UNSPEC;

    __u32 ip_off = sizeof(struct ethhdr);
    __u64 now = bpf_ktime_get_ns();

    if (eth->h_proto == bpf_htons(ETH_P_IP) && cfg->has_v4) {
        struct iphdr *iph = data + ip_off;
        if ((void *)(iph + 1) > data_end)
            return TC_ACT_UNSPEC;
        if (iph->version != 4 || iph->ihl < 5 || (iph->frag_off & bpf_htons(0x3fff)) || iph->ttl <= 1)
            return TC_ACT_UNSPEC;

        __u8 proto = iph->protocol;
        __u8 old_ttl = iph->ttl;
        __u32 l4_off = ip_off + (__u32)iph->ihl * 4;
        __be32 src_ip = iph->saddr;
        __be32 dst_ip = iph->daddr;
        __be16 src_port = 0;
        __be16 dst_port = 0;
        __u8 is_syn = 0;
        __u8 is_closing = 0;
        __u8 tcp_doff = 0;

        if (proto == IPPROTO_TCP) {
            struct tcphdr *th = data + l4_off;
            if ((void *)(th + 1) > data_end)
                return TC_ACT_UNSPEC;
            src_port = th->source;
            dst_port = th->dest;
            is_syn = th->syn;
            is_closing = th->fin || th->rst;
            tcp_doff = th->doff;
        } else if (proto == IPPROTO_UDP) {
            struct udphdr *uh = data + l4_off;
            if ((void *)(uh + 1) > data_end)
                return TC_ACT_UNSPEC;
            src_port = uh->source;
            dst_port = uh->dest;
            if (cfg_enable_dns_cache && cfg->enable_dns_cache && dst_port == bpf_htons(53)) {
                if (try_dns_cache_reply_v4(skb, ip_off, l4_off, src_ip, dst_ip, src_port, dst_port))
                    return bpf_redirect(skb->ifindex, 0);
            }
        } else {
            return TC_ACT_UNSPEC;
        }

        // Fast path: per-CPU LRU 5-tuple flow cache (guarantees flow stickiness & L4->L3 graceful failback)
        struct vela_flow_key_v4 fkey = {
            .src_ip = src_ip,
            .dst_ip = dst_ip,
            .src_port = src_port,
            .dst_port = dst_port,
            .proto = proto,
        };
        struct vela_flow_cache_val *fval = bpf_map_lookup_elem(&flow_cache_v4, &fkey);
        __u8 action = VELA_ACT_DIRECT;
        __u16 group_id = 0;
        __u16 endpoint_id = 0;
        __u16 endpoint_gen = 0;
        __be16 tproxy_port = cfg->tproxy_port_v4;
        __u32 target_ifindex = 0;
        __be32 real_ip_v4 = dst_ip;
        __u8 flags = 0;
        __u8 allow_udp = 1;

        if (fval) {
            if (!endpoint_is_alive_and_fresh(fval->endpoint_id, fval->endpoint_gen)) {
                // Dead endpoint fast eviction: remove stale 5-tuple so client resets/reconnects immediately
                bpf_map_delete_elem(&flow_cache_v4, &fkey);
                if (st)
                    st->failover_evictions++;
                emit_dp_event(
                    VELA_DP_EVT_FAILOVER_EVICT, fval->action, proto,
                    fval->group_id, fval->endpoint_id, src_ip, dst_ip, src_port, dst_port);
                return TC_ACT_UNSPEC;
            }
            __u8 f_closing = (fval->flags & VELA_FLOW_FLAG_CLOSING) ? 1 : 0;
            if ((now > fval->last_seen_ns &&
                 (now - fval->last_seen_ns) > dp_entry_ttl_ns(proto, f_closing)) ||
                (proto == IPPROTO_TCP && is_syn && f_closing)) {
                bpf_map_delete_elem(&flow_cache_v4, &fkey);
                fval = NULL;
            }
        }

        if (fval) {
            if (now > fval->last_seen_ns && (now - fval->last_seen_ns) > 1000000000ULL)
                fval->last_seen_ns = now;
            if (is_closing)
                fval->flags |= VELA_FLOW_FLAG_CLOSING;
            action = fval->action;
            group_id = fval->group_id;
            endpoint_id = fval->endpoint_id;
            endpoint_gen = fval->endpoint_gen;
            if (fval->nat_port)
                tproxy_port = fval->nat_port;
            target_ifindex = fval->target_ifindex;
            real_ip_v4 = fval->real_ip_v4 ? fval->real_ip_v4 : dst_ip;
            flags = fval->flags;
            allow_udp = fval->allow_udp;
            if (st)
                st->fast_hit_pkts++;
        } else {
            // First packet: O(1) IPv4 2-level ARRAY policy lookup + group_active indirection
            struct vela_policy_val pv = lookup_policy_v4(dst_ip);
            action = pv.action;
            group_id = pv.group_id;
            if (action == VELA_ACT_NATIVE_L3 || action == VELA_ACT_PROXY_L4) {
                struct vela_group_active grp = {};
                if (resolve_group_endpoint(group_id, action, &grp) < 0)
                    return TC_ACT_UNSPEC;
                action = grp.action;
                endpoint_id = grp.endpoint_id;
                endpoint_gen = grp.endpoint_gen;
                if (grp.tproxy_port)
                    tproxy_port = grp.tproxy_port;
                target_ifindex = grp.target_ifindex;
                allow_udp = grp.allow_udp;
            }
            // Check unified FakeIP L3 map if destined to FakeIP pool (198.18.0.0/15)
            if (action == VELA_ACT_NATIVE_L3) {
                struct vela_fakeip_l3_val *fk = bpf_map_lookup_elem(&fakeip_l3_v4_map, &dst_ip);
                if (fk && fk->valid && !fk->is_v6 && fk->real_ip_v4 != 0) {
                    real_ip_v4 = fk->real_ip_v4;
                    flags |= VELA_FLOW_FLAG_FAKEIP;
                }
            }
            if (is_closing)
                flags |= VELA_FLOW_FLAG_CLOSING;
            struct vela_flow_cache_val new_fv = {
                .last_seen_ns = now,
                .target_ifindex = target_ifindex,
                .real_ip_v4 = real_ip_v4,
                .nat_port = (action == VELA_ACT_PROXY_L4) ? tproxy_port : 0,
                .endpoint_id = endpoint_id,
                .endpoint_gen = endpoint_gen,
                .group_id = group_id,
                .action = action,
                .flags = flags,
                .allow_udp = allow_udp,
            };
            bpf_map_update_elem(&flow_cache_v4, &fkey, &new_fv, BPF_ANY);
        }

        if (action == VELA_ACT_DIRECT) {
            if (st) st->direct_pkts++;
            return TC_ACT_UNSPEC;
        }
        if (action == VELA_ACT_REJECT) {
            if (st) st->reject_pkts++;
            return TC_ACT_SHOT;
        }

        // Populate per-CPU scratchpad and tail-call (strictly <= 1 hop!)
        sc->ip_off = ip_off;
        sc->l4_off = l4_off;
        sc->target_ifindex = target_ifindex;
        sc->src_ip_v4 = src_ip;
        sc->dst_ip_v4 = dst_ip;
        sc->real_ip_v4 = real_ip_v4;
        sc->src_port = src_port;
        sc->dst_port = dst_port;
        sc->tproxy_port = tproxy_port;
        sc->group_id = group_id;
        sc->endpoint_id = endpoint_id;
        sc->endpoint_gen = endpoint_gen;
        sc->proto = proto;
        sc->is_v6 = 0;
        sc->action = action;
        sc->flags = flags;
        sc->is_syn = is_syn;
        sc->is_closing = is_closing;
        sc->tcp_doff = tcp_doff;
        sc->allow_udp = allow_udp;
        sc->old_ttl = old_ttl;

        if (action == VELA_ACT_MESH)
            bpf_tail_call(skb, &stage_progs, VELA_STAGE_MESH);
        else if (action == VELA_ACT_NATIVE_L3)
            bpf_tail_call(skb, &stage_progs, VELA_STAGE_NATIVE_L3);
        else if (action == VELA_ACT_PROXY_L4 && cfg_enable_tproxy && cfg->enable_tproxy)
            bpf_tail_call(skb, &stage_progs, VELA_STAGE_PROXY_L4);
        return TC_ACT_UNSPEC;
    }

    if (cfg_has_v6 && eth->h_proto == bpf_htons(ETH_P_IPV6) && cfg->has_v6) {
        struct ipv6hdr *ip6 = data + ip_off;
        if ((void *)(ip6 + 1) > data_end)
            return TC_ACT_UNSPEC;
        if (ip6->hop_limit <= 1)
            return TC_ACT_UNSPEC;

        __u8 proto = ip6->nexthdr;
        __u8 old_hlim = ip6->hop_limit;
        __u32 l4_off = ip_off + sizeof(struct ipv6hdr);
        __be16 src_port = 0;
        __be16 dst_port = 0;
        __u8 is_syn = 0;
        __u8 is_closing = 0;
        __u8 tcp_doff = 0;

        if (proto == IPPROTO_TCP) {
            struct tcphdr *th = data + l4_off;
            if ((void *)(th + 1) > data_end)
                return TC_ACT_UNSPEC;
            src_port = th->source;
            dst_port = th->dest;
            is_syn = th->syn;
            is_closing = th->fin || th->rst;
            tcp_doff = th->doff;
        } else if (proto == IPPROTO_UDP) {
            struct udphdr *uh = data + l4_off;
            if ((void *)(uh + 1) > data_end)
                return TC_ACT_UNSPEC;
            src_port = uh->source;
            dst_port = uh->dest;
        } else {
            return TC_ACT_UNSPEC;
        }

        struct vela_flow_key_v6 fkey6 = {
            .src_port = src_port,
            .dst_port = dst_port,
            .proto = proto,
        };
        __builtin_memcpy(fkey6.src_ip, &ip6->saddr, 16);
        __builtin_memcpy(fkey6.dst_ip, &ip6->daddr, 16);

        struct vela_flow_cache_val *fval = bpf_map_lookup_elem(&flow_cache_v6, &fkey6);
        __u8 action = VELA_ACT_DIRECT;
        __u16 group_id = 0;
        __u16 endpoint_id = 0;
        __u16 endpoint_gen = 0;
        __be16 tproxy_port = cfg->tproxy_port_v6;
        __u32 target_ifindex = 0;
        __u8 flags = 0;
        __u8 allow_udp = 1;

        if (fval) {
            if (!endpoint_is_alive_and_fresh(fval->endpoint_id, fval->endpoint_gen)) {
                bpf_map_delete_elem(&flow_cache_v6, &fkey6);
                if (st)
                    st->failover_evictions++;
                return TC_ACT_UNSPEC;
            }
            __u8 f_closing = (fval->flags & VELA_FLOW_FLAG_CLOSING) ? 1 : 0;
            if ((now > fval->last_seen_ns &&
                 (now - fval->last_seen_ns) > dp_entry_ttl_ns(proto, f_closing)) ||
                (proto == IPPROTO_TCP && is_syn && f_closing)) {
                bpf_map_delete_elem(&flow_cache_v6, &fkey6);
                fval = NULL;
            }
        }

        if (fval) {
            if (now > fval->last_seen_ns && (now - fval->last_seen_ns) > 1000000000ULL)
                fval->last_seen_ns = now;
            if (is_closing)
                fval->flags |= VELA_FLOW_FLAG_CLOSING;
            action = fval->action;
            group_id = fval->group_id;
            endpoint_id = fval->endpoint_id;
            endpoint_gen = fval->endpoint_gen;
            if (fval->nat_port)
                tproxy_port = fval->nat_port;
            target_ifindex = fval->target_ifindex;
            flags = fval->flags;
            allow_udp = fval->allow_udp;
            if (st)
                st->fast_hit_pkts++;
        } else {
            struct vela_policy_val pv = lookup_policy_v6(fkey6.dst_ip);
            action = pv.action;
            group_id = pv.group_id;
            if (action == VELA_ACT_NATIVE_L3 || action == VELA_ACT_PROXY_L4) {
                struct vela_group_active grp = {};
                if (resolve_group_endpoint(group_id, action, &grp) < 0)
                    return TC_ACT_UNSPEC;
                action = grp.action;
                endpoint_id = grp.endpoint_id;
                endpoint_gen = grp.endpoint_gen;
                if (grp.tproxy_port)
                    tproxy_port = grp.tproxy_port;
                target_ifindex = grp.target_ifindex;
                allow_udp = grp.allow_udp;
            }
            if (is_closing)
                flags |= VELA_FLOW_FLAG_CLOSING;
            struct vela_flow_cache_val new_fv = {
                .last_seen_ns = now,
                .target_ifindex = target_ifindex,
                .real_ip_v4 = 0,
                .nat_port = (action == VELA_ACT_PROXY_L4) ? tproxy_port : 0,
                .endpoint_id = endpoint_id,
                .endpoint_gen = endpoint_gen,
                .group_id = group_id,
                .action = action,
                .flags = flags,
                .allow_udp = allow_udp,
            };
            bpf_map_update_elem(&flow_cache_v6, &fkey6, &new_fv, BPF_ANY);
        }

        if (action == VELA_ACT_DIRECT) {
            if (st) st->direct_pkts++;
            return TC_ACT_UNSPEC;
        }
        if (action == VELA_ACT_REJECT) {
            if (st) st->reject_pkts++;
            return TC_ACT_SHOT;
        }

        sc->ip_off = ip_off;
        sc->l4_off = l4_off;
        sc->target_ifindex = target_ifindex;
        __builtin_memcpy(sc->src_ip_v6, fkey6.src_ip, 16);
        __builtin_memcpy(sc->dst_ip_v6, fkey6.dst_ip, 16);
        sc->src_port = src_port;
        sc->dst_port = dst_port;
        sc->tproxy_port = tproxy_port;
        sc->group_id = group_id;
        sc->endpoint_id = endpoint_id;
        sc->endpoint_gen = endpoint_gen;
        sc->proto = proto;
        sc->is_v6 = 1;
        sc->action = action;
        sc->flags = flags;
        sc->is_syn = is_syn;
        sc->is_closing = is_closing;
        sc->tcp_doff = tcp_doff;
        sc->allow_udp = allow_udp;
        sc->old_ttl = old_hlim;

        if (action == VELA_ACT_MESH)
            bpf_tail_call(skb, &stage_progs, VELA_STAGE_MESH);
        else if (action == VELA_ACT_NATIVE_L3)
            bpf_tail_call(skb, &stage_progs, VELA_STAGE_NATIVE_L3);
        else if (action == VELA_ACT_PROXY_L4 && cfg_enable_tproxy && cfg->enable_tproxy)
            bpf_tail_call(skb, &stage_progs, VELA_STAGE_PROXY_L4);
    }

    return TC_ACT_UNSPEC;
}

// ============================================================================
// Stage 1: `tc/mesh` — Direct zero-pacing Mesh TUN redirect
// ============================================================================

SEC("tc/mesh")
int vela_dp_stage_mesh(struct __sk_buff *skb) {
    struct vela_dp_cfg *cfg = get_dp_cfg();
    struct vela_dp_scratch *sc = get_dp_scratch();
    if (!cfg || !sc)
        return TC_ACT_UNSPEC;
    __u32 ifidx = sc->target_ifindex ? sc->target_ifindex
                                     : (cfg_mesh_tun_ifindex ? cfg_mesh_tun_ifindex : cfg->mesh_tun_ifindex);
    if (!ifidx)
        return TC_ACT_UNSPEC;
    struct vela_dp_stats *st = get_dp_stats();
    if (st)
        st->mesh_pkts++;
    return bpf_redirect(ifidx, 0);
}

// ============================================================================
// Stage 2: `tc/native_l3` — FakeIP L3 rewrite + Full-Cone SNAT (power-of-2 mask) + MSS clamp
// ============================================================================

static __always_inline __be16 dp_alloc_nat4(
    const struct vela_dp_cfg *cfg,
    __be32 src_ip,
    __be16 src_port,
    __u8 proto,
    __u64 now,
    __u8 is_syn,
    __u8 is_closing
) {
    struct vela_nat4_egress_key ek = { .src_ip = src_ip, .src_port = src_port, .proto = proto };
    struct vela_nat4_egress_val *ev = bpf_map_lookup_elem(&dp_nat4_egress_map, &ek);
    if (ev) {
        struct vela_nat_ingress_key ik = { .nat_port = ev->nat_port, .proto = proto };
        struct vela_nat4_ingress_val *iv = bpf_map_lookup_elem(&dp_nat4_ingress_map, &ik);
        if (iv && iv->orig_ip == src_ip && iv->orig_port == src_port) {
            if (now > ev->last_seen_ns && (now - ev->last_seen_ns) > 1000000000ULL)
                ev->last_seen_ns = now;
            if (now > iv->last_seen_ns && (now - iv->last_seen_ns) > 1000000000ULL)
                iv->last_seen_ns = now;
            if (is_closing)
                iv->closing = 1;
            else if (is_syn)
                iv->closing = 0;
            return ev->nat_port;
        }
    }

    __u16 pmin = cfg->port_min ? cfg->port_min : VELA_TC_NAT_PORT_MIN;
    __u16 mask = cfg->port_mask ? cfg->port_mask : VELA_TC_NAT_PORT_MASK;
    __u32 base = dp_hash_v4(src_ip, src_port, proto) & (__u32)mask;

#pragma unroll
    for (int step = 0; step < VELA_TC_NAT_PROBE_STEPS; step++) {
        __u16 host_port = pmin + (__u16)((base + (__u32)step) & (__u32)mask);
        __be16 cand = bpf_htons(host_port);
        struct vela_nat_ingress_key ik = { .nat_port = cand, .proto = proto };
        struct vela_nat4_ingress_val *iv = bpf_map_lookup_elem(&dp_nat4_ingress_map, &ik);
        int free_slot = (!iv) ||
            (iv->orig_ip == src_ip && iv->orig_port == src_port) ||
            (now > iv->last_seen_ns && (now - iv->last_seen_ns) > dp_entry_ttl_ns(proto, iv->closing));
        if (free_slot) {
            struct vela_nat4_ingress_val new_iv = {
                .orig_ip = src_ip,
                .orig_port = src_port,
                .closing = is_closing,
                .last_seen_ns = now,
            };
            struct vela_nat4_egress_val new_ev = {
                .nat_port = cand,
                .last_seen_ns = now,
            };
            bpf_map_update_elem(&dp_nat4_ingress_map, &ik, &new_iv, BPF_ANY);
            bpf_map_update_elem(&dp_nat4_egress_map, &ek, &new_ev, BPF_ANY);
            return cand;
        }
    }
    return 0;
}

static __always_inline __be16 dp_alloc_nat6(
    const struct vela_dp_cfg *cfg,
    const __u32 src_ip[4],
    __be16 src_port,
    __u8 proto,
    __u64 now,
    __u8 is_syn,
    __u8 is_closing
) {
    struct vela_nat6_egress_key ek = { .src_port = src_port, .proto = proto };
    __builtin_memcpy(ek.src_ip, src_ip, 16);
    struct vela_nat6_egress_val *ev = bpf_map_lookup_elem(&dp_nat6_egress_map, &ek);
    if (ev) {
        struct vela_nat_ingress_key ik = { .nat_port = ev->nat_port, .proto = proto };
        struct vela_nat6_ingress_val *iv = bpf_map_lookup_elem(&dp_nat6_ingress_map, &ik);
        if (iv && dp_v6_eq(iv->orig_ip, src_ip) && iv->orig_port == src_port) {
            if (now > ev->last_seen_ns && (now - ev->last_seen_ns) > 1000000000ULL)
                ev->last_seen_ns = now;
            if (now > iv->last_seen_ns && (now - iv->last_seen_ns) > 1000000000ULL)
                iv->last_seen_ns = now;
            if (is_closing)
                iv->closing = 1;
            else if (is_syn)
                iv->closing = 0;
            return ev->nat_port;
        }
    }

    __u16 pmin = cfg->port_min ? cfg->port_min : VELA_TC_NAT_PORT_MIN;
    __u16 mask = cfg->port_mask ? cfg->port_mask : VELA_TC_NAT_PORT_MASK;
    __u32 base = dp_hash_v6(src_ip, src_port, proto) & (__u32)mask;

#pragma unroll
    for (int step = 0; step < VELA_TC_NAT_PROBE_STEPS; step++) {
        __u16 host_port = pmin + (__u16)((base + (__u32)step) & (__u32)mask);
        __be16 cand = bpf_htons(host_port);
        struct vela_nat_ingress_key ik = { .nat_port = cand, .proto = proto };
        struct vela_nat6_ingress_val *iv = bpf_map_lookup_elem(&dp_nat6_ingress_map, &ik);
        int free_slot = (!iv) ||
            (dp_v6_eq(iv->orig_ip, src_ip) && iv->orig_port == src_port) ||
            (now > iv->last_seen_ns && (now - iv->last_seen_ns) > dp_entry_ttl_ns(proto, iv->closing));
        if (free_slot) {
            struct vela_nat6_ingress_val new_iv = {
                .orig_port = src_port,
                .closing = is_closing,
                .last_seen_ns = now,
            };
            __builtin_memcpy(new_iv.orig_ip, src_ip, 16);
            struct vela_nat6_egress_val new_ev = {
                .nat_port = cand,
                .last_seen_ns = now,
            };
            bpf_map_update_elem(&dp_nat6_ingress_map, &ik, &new_iv, BPF_ANY);
            bpf_map_update_elem(&dp_nat6_egress_map, &ek, &new_ev, BPF_ANY);
            return cand;
        }
    }
    return 0;
}

static __always_inline void dp_clamp_mss(
    struct __sk_buff *skb,
    __u32 l4_off,
    __u8 tcp_doff,
    __u16 max_mss
) {
    if (tcp_doff < 6 || max_mss < 536)
        return;
    __u8 opts[4] = {};
    if (bpf_skb_load_bytes(skb, l4_off + 20, opts, 4) < 0)
        return;
    if (opts[0] != 2 || opts[1] != 4)
        return;
    __u16 old_mss_host = ((__u16)opts[2] << 8) | opts[3];
    if (old_mss_host <= max_mss)
        return;
    __be16 old_mss = bpf_htons(old_mss_host);
    __be16 new_mss = bpf_htons(max_mss);
    if (bpf_l4_csum_replace(skb, l4_off + offsetof(struct tcphdr, check), old_mss, new_mss, 2) < 0)
        return;
    if (bpf_skb_store_bytes(skb, l4_off + 22, &new_mss, 2, 0) < 0)
        return;
    struct vela_dp_stats *st = get_dp_stats();
    if (st)
        st->mss_clamped_pkts++;
}

SEC("tc/native_l3")
int vela_dp_stage_native_l3(struct __sk_buff *skb) {
    struct vela_dp_cfg *cfg = get_dp_cfg();
    struct vela_dp_scratch *sc = get_dp_scratch();
    if (!cfg || !sc)
        return TC_ACT_UNSPEC;

    __u32 l3_ifidx = sc->target_ifindex ? sc->target_ifindex
                                        : (cfg_l3_tun_ifindex ? cfg_l3_tun_ifindex : cfg->l3_tun_ifindex);
    if (!l3_ifidx)
        return TC_ACT_UNSPEC;

    __u64 now = bpf_ktime_get_ns();
    __u32 ip_off = sc->ip_off;
    __u32 l4_off = sc->l4_off;
    __u8 proto = sc->proto;
    __u64 udp_zero = (proto == IPPROTO_UDP) ? BPF_F_MARK_MANGLED_0 : 0;
    __u32 l4_csum_off = (proto == IPPROTO_TCP)
        ? (l4_off + offsetof(struct tcphdr, check))
        : (l4_off + offsetof(struct udphdr, check));

    if (!sc->is_v6) {
        __be16 nat_port = dp_alloc_nat4(cfg, sc->src_ip_v4, sc->src_port, proto, now, sc->is_syn, sc->is_closing);
        if (!nat_port) {
            struct vela_dp_stats *st = get_dp_stats();
            if (st) st->l3_nat_alloc_fail++;
            emit_dp_event(
                VELA_DP_EVT_NAT_ALLOC_FAIL, VELA_ACT_NATIVE_L3, proto,
                sc->group_id, sc->endpoint_id, sc->src_ip_v4, sc->dst_ip_v4, sc->src_port, sc->dst_port);
            return TC_ACT_UNSPEC;
        }

        // 1. TTL - 1
        __u8 new_ttl = sc->old_ttl - 1;
        __be16 old_tp = bpf_htons(((__u16)sc->old_ttl << 8) | proto);
        __be16 new_tp = bpf_htons(((__u16)new_ttl << 8) | proto);
        if (bpf_l3_csum_replace(skb, ip_off + offsetof(struct iphdr, check), old_tp, new_tp, 2) < 0)
            return TC_ACT_UNSPEC;
        if (bpf_skb_store_bytes(skb, ip_off + offsetof(struct iphdr, ttl), &new_ttl, 1, 0) < 0)
            return TC_ACT_UNSPEC;

        // 2. SNAT src_ip -> l3_tun_ipv4 & src_port -> nat_port
        if (sc->src_ip_v4 != cfg->l3_tun_ipv4) {
            if (bpf_l3_csum_replace(skb, ip_off + offsetof(struct iphdr, check), sc->src_ip_v4, cfg->l3_tun_ipv4, 4) < 0)
                return TC_ACT_UNSPEC;
            if (bpf_l4_csum_replace(skb, l4_csum_off, sc->src_ip_v4, cfg->l3_tun_ipv4, BPF_F_PSEUDO_HDR | udp_zero | 4) < 0)
                return TC_ACT_UNSPEC;
            if (bpf_skb_store_bytes(skb, ip_off + offsetof(struct iphdr, saddr), &cfg->l3_tun_ipv4, 4, 0) < 0)
                return TC_ACT_UNSPEC;
        }
        if (sc->src_port != nat_port) {
            if (bpf_l4_csum_replace(skb, l4_csum_off, sc->src_port, nat_port, udp_zero | 2) < 0)
                return TC_ACT_UNSPEC;
            if (bpf_skb_store_bytes(skb, l4_off, &nat_port, 2, 0) < 0)
                return TC_ACT_UNSPEC;
        }

        // 3. In-kernel FakeIP -> RealIP L3 destination rewrite (when FakeIP hit)
        if ((sc->flags & VELA_FLOW_FLAG_FAKEIP) && sc->real_ip_v4 && sc->real_ip_v4 != sc->dst_ip_v4) {
            if (bpf_l3_csum_replace(skb, ip_off + offsetof(struct iphdr, check), sc->dst_ip_v4, sc->real_ip_v4, 4) < 0)
                return TC_ACT_UNSPEC;
            if (bpf_l4_csum_replace(skb, l4_csum_off, sc->dst_ip_v4, sc->real_ip_v4, BPF_F_PSEUDO_HDR | udp_zero | 4) < 0)
                return TC_ACT_UNSPEC;
            if (bpf_skb_store_bytes(skb, ip_off + offsetof(struct iphdr, daddr), &sc->real_ip_v4, 4, 0) < 0)
                return TC_ACT_UNSPEC;
            bpf_map_update_elem(&fakeip_rev_v4_map, &sc->real_ip_v4, &sc->dst_ip_v4, BPF_ANY);
        }

        if (proto == IPPROTO_TCP && sc->is_syn) {
            __u16 mtu = cfg->l3_tun_mtu ? cfg->l3_tun_mtu : 1380;
            if (mtu > 40)
                dp_clamp_mss(skb, l4_off, sc->tcp_doff, mtu - 40);
        }

        struct vela_dp_stats *st = get_dp_stats();
        if (st) st->l3_pkts++;
        return bpf_redirect(l3_ifidx, 0);
    }

    if (cfg_has_v6) {
        __be16 nat_port = dp_alloc_nat6(cfg, sc->src_ip_v6, sc->src_port, proto, now, sc->is_syn, sc->is_closing);
        if (!nat_port) {
            struct vela_dp_stats *st = get_dp_stats();
            if (st) st->l3_nat_alloc_fail++;
            return TC_ACT_UNSPEC;
        }

        __u8 new_hlim = sc->old_ttl - 1;
        if (bpf_skb_store_bytes(skb, ip_off + offsetof(struct ipv6hdr, hop_limit), &new_hlim, 1, 0) < 0)
            return TC_ACT_UNSPEC;

#pragma unroll
        for (int i = 0; i < 4; i++) {
            if (sc->src_ip_v6[i] != cfg->l3_tun_ipv6[i]) {
                if (bpf_l4_csum_replace(skb, l4_csum_off, sc->src_ip_v6[i], cfg->l3_tun_ipv6[i], BPF_F_PSEUDO_HDR | udp_zero | 4) < 0)
                    return TC_ACT_UNSPEC;
            }
        }
        if (bpf_skb_store_bytes(skb, ip_off + offsetof(struct ipv6hdr, saddr), cfg->l3_tun_ipv6, 16, 0) < 0)
            return TC_ACT_UNSPEC;
        if (sc->src_port != nat_port) {
            if (bpf_l4_csum_replace(skb, l4_csum_off, sc->src_port, nat_port, udp_zero | 2) < 0)
                return TC_ACT_UNSPEC;
            if (bpf_skb_store_bytes(skb, l4_off, &nat_port, 2, 0) < 0)
                return TC_ACT_UNSPEC;
        }
        if (proto == IPPROTO_TCP && sc->is_syn) {
            __u16 mtu = cfg->l3_tun_mtu ? cfg->l3_tun_mtu : 1380;
            if (mtu > 60)
                dp_clamp_mss(skb, l4_off, sc->tcp_doff, mtu - 60);
        }
        struct vela_dp_stats *st = get_dp_stats();
        if (st) st->l3_pkts++;
        return bpf_redirect(l3_ifidx, 0);
    }

    return TC_ACT_UNSPEC;
}

// ============================================================================
// Stage 3: `tc/proxy_l4` — Zero-iptables transparent L4 via bpf_sk_assign
// ============================================================================

SEC("tc/proxy_l4")
int vela_dp_stage_proxy_l4(struct __sk_buff *skb) {
    struct vela_dp_cfg *cfg = get_dp_cfg();
    struct vela_dp_scratch *sc = get_dp_scratch();
    if (!cfg || !sc)
        return TC_ACT_UNSPEC;

    // Fast drop/reject QUIC (UDP/443) when active L4 endpoint does not support UDP
    if (sc->proto == IPPROTO_UDP && !sc->allow_udp) {
        if (sc->dst_port == bpf_htons(443))
            return TC_ACT_SHOT;
        return TC_ACT_UNSPEC;
    }

    __be16 l4_port = sc->tproxy_port ? sc->tproxy_port
                                     : (sc->is_v6 ? cfg->tproxy_port_v6 : cfg->tproxy_port_v4);
    if (!l4_port)
        return TC_ACT_UNSPEC;

    struct bpf_sock_tuple tuple = {};
    struct bpf_sock *sk = NULL;

    if (!sc->is_v6) {
        // First look up an established / SYN-RECV transparent socket matching exact 4-tuple
        tuple.ipv4.saddr = sc->src_ip_v4;
        tuple.ipv4.daddr = sc->dst_ip_v4;
        tuple.ipv4.sport = sc->src_port;
        tuple.ipv4.dport = sc->dst_port;
        if (sc->proto == IPPROTO_TCP) {
            sk = bpf_skc_lookup_tcp(skb, &tuple, sizeof(tuple.ipv4), BPF_F_CURRENT_NETNS, 0);
            if (sk && sc->is_syn && sk->state == BPF_TCP_TIME_WAIT) {
                bpf_sk_release(sk);
                sk = NULL;
            }
            if (!sk) {
                // Fall back to local IP_TRANSPARENT listening socket on loopback
                tuple.ipv4.saddr = 0;
                tuple.ipv4.sport = 0;
                tuple.ipv4.daddr = bpf_htonl(0x7F000001U);
                tuple.ipv4.dport = l4_port;
                sk = bpf_skc_lookup_tcp(skb, &tuple, sizeof(tuple.ipv4), BPF_F_CURRENT_NETNS, 0);
            }
        } else if (sc->proto == IPPROTO_UDP) {
            tuple.ipv4.saddr = 0;
            tuple.ipv4.sport = 0;
            tuple.ipv4.daddr = bpf_htonl(0x7F000001U);
            tuple.ipv4.dport = l4_port;
            sk = bpf_sk_lookup_udp(skb, &tuple, sizeof(tuple.ipv4), BPF_F_CURRENT_NETNS, 0);
        }
    } else if (cfg_has_v6) {
        __builtin_memcpy(tuple.ipv6.saddr, sc->src_ip_v6, 16);
        __builtin_memcpy(tuple.ipv6.daddr, sc->dst_ip_v6, 16);
        tuple.ipv6.sport = sc->src_port;
        tuple.ipv6.dport = sc->dst_port;
        if (sc->proto == IPPROTO_TCP) {
            sk = bpf_skc_lookup_tcp(skb, &tuple, sizeof(tuple.ipv6), BPF_F_CURRENT_NETNS, 0);
            if (sk && sc->is_syn && sk->state == BPF_TCP_TIME_WAIT) {
                bpf_sk_release(sk);
                sk = NULL;
            }
            if (!sk) {
                __builtin_memset(&tuple, 0, sizeof(tuple));
                tuple.ipv6.daddr[3] = bpf_htonl(1); // ::1
                tuple.ipv6.dport = l4_port;
                sk = bpf_skc_lookup_tcp(skb, &tuple, sizeof(tuple.ipv6), BPF_F_CURRENT_NETNS, 0);
            }
        } else if (sc->proto == IPPROTO_UDP) {
            __builtin_memset(&tuple, 0, sizeof(tuple));
            tuple.ipv6.daddr[3] = bpf_htonl(1);
            tuple.ipv6.dport = l4_port;
            sk = bpf_sk_lookup_udp(skb, &tuple, sizeof(tuple.ipv6), BPF_F_CURRENT_NETNS, 0);
        }
    }

    if (!sk)
        return TC_ACT_UNSPEC;

    long ret = bpf_sk_assign(skb, sk, 0);
    bpf_sk_release(sk);
    if (ret == 0) {
        struct vela_dp_stats *st = get_dp_stats();
        if (st) st->l4_pkts++;
        return TC_ACT_OK;
    }
    return TC_ACT_UNSPEC;
}

// ============================================================================
// L3 TUN Return Path: `tc/l3_tun_ingress` — Full-Cone DNAT + FakeIP reverse restore -> WAN
// ============================================================================

SEC("tc/l3_tun_ingress")
int vela_dp_l3_tun_ingress(struct __sk_buff *skb) {
    struct vela_dp_cfg *cfg = get_dp_cfg();
    if (!cfg || !cfg->enabled)
        return TC_ACT_UNSPEC;
    __u32 wan_if = cfg_wan_ifindex ? cfg_wan_ifindex : cfg->wan_ifindex;
    if (!wan_if)
        return TC_ACT_UNSPEC;

    void *data = (void *)(long)skb->data;
    void *data_end = (void *)(long)skb->data_end;
    __u64 now = bpf_ktime_get_ns();

    if (skb->protocol == bpf_htons(ETH_P_IP) && cfg->has_v4) {
        struct iphdr *iph = data;
        if ((void *)(iph + 1) > data_end)
            return TC_ACT_UNSPEC;
        if (iph->version != 4 || iph->ihl < 5 || (iph->frag_off & bpf_htons(0x3fff)) ||
            iph->daddr != cfg->l3_tun_ipv4 || iph->ttl <= 1)
            return TC_ACT_UNSPEC;

        __u8 proto = iph->protocol;
        __u8 old_ttl = iph->ttl;
        __be32 src_ip = iph->saddr;
        __u32 l4_off = (__u32)iph->ihl * 4;
        if (l4_off < 20 || l4_off > 60)
            return TC_ACT_UNSPEC;
        __be16 dst_port = 0;
        __u8 is_syn = 0;
        __u8 is_closing = 0;
        __u8 tcp_doff = 0;
        if (proto == IPPROTO_TCP) {
            struct tcphdr th = {};
            if (bpf_skb_load_bytes(skb, l4_off, &th, sizeof(th)) < 0)
                return TC_ACT_UNSPEC;
            dst_port = th.dest;
            is_syn = th.syn;
            is_closing = th.fin || th.rst;
            tcp_doff = th.doff;
        } else if (proto == IPPROTO_UDP) {
            struct udphdr uh = {};
            if (bpf_skb_load_bytes(skb, l4_off, &uh, sizeof(uh)) < 0)
                return TC_ACT_UNSPEC;
            dst_port = uh.dest;
        } else {
            return TC_ACT_UNSPEC;
        }

        struct vela_nat_ingress_key ik = { .nat_port = dst_port, .proto = proto };
        struct vela_nat4_ingress_val *iv = bpf_map_lookup_elem(&dp_nat4_ingress_map, &ik);
        if (!iv)
            return TC_ACT_UNSPEC;
        if (now > iv->last_seen_ns && (now - iv->last_seen_ns) > dp_entry_ttl_ns(proto, iv->closing))
            return TC_ACT_UNSPEC;
        if (now > iv->last_seen_ns && (now - iv->last_seen_ns) > 1000000000ULL)
            iv->last_seen_ns = now;
        if (is_closing && !iv->closing)
            iv->closing = 1;

        __be32 orig_ip = iv->orig_ip;
        __be16 orig_port = iv->orig_port;
        __u64 udp_zero = (proto == IPPROTO_UDP) ? BPF_F_MARK_MANGLED_0 : 0;
        __u32 l4_csum_off = (proto == IPPROTO_TCP)
            ? (l4_off + offsetof(struct tcphdr, check))
            : (l4_off + offsetof(struct udphdr, check));

        __u8 new_ttl = old_ttl - 1;
        __be16 old_tp = bpf_htons(((__u16)old_ttl << 8) | proto);
        __be16 new_tp = bpf_htons(((__u16)new_ttl << 8) | proto);
        if (bpf_l3_csum_replace(skb, offsetof(struct iphdr, check), old_tp, new_tp, 2) < 0)
            return TC_ACT_UNSPEC;
        if (bpf_skb_store_bytes(skb, offsetof(struct iphdr, ttl), &new_ttl, 1, 0) < 0)
            return TC_ACT_UNSPEC;

        // DNAT dst_ip -> orig_ip & dst_port -> orig_port
        if (cfg->l3_tun_ipv4 != orig_ip) {
            if (bpf_l3_csum_replace(skb, offsetof(struct iphdr, check), cfg->l3_tun_ipv4, orig_ip, 4) < 0)
                return TC_ACT_UNSPEC;
            if (bpf_l4_csum_replace(skb, l4_csum_off, cfg->l3_tun_ipv4, orig_ip, BPF_F_PSEUDO_HDR | udp_zero | 4) < 0)
                return TC_ACT_UNSPEC;
            if (bpf_skb_store_bytes(skb, offsetof(struct iphdr, daddr), &orig_ip, 4, 0) < 0)
                return TC_ACT_UNSPEC;
        }
        if (dst_port != orig_port) {
            if (bpf_l4_csum_replace(skb, l4_csum_off, dst_port, orig_port, udp_zero | 2) < 0)
                return TC_ACT_UNSPEC;
            if (bpf_skb_store_bytes(skb, l4_off + 2, &orig_port, 2, 0) < 0)
                return TC_ACT_UNSPEC;
        }

        // Reverse FakeIP restore (real_ip -> fake_ip) if present
        __be32 *fake_src = bpf_map_lookup_elem(&fakeip_rev_v4_map, &src_ip);
        if (fake_src && *fake_src != 0 && *fake_src != src_ip) {
            __be32 fip = *fake_src;
            if (bpf_l3_csum_replace(skb, offsetof(struct iphdr, check), src_ip, fip, 4) < 0)
                return TC_ACT_UNSPEC;
            if (bpf_l4_csum_replace(skb, l4_csum_off, src_ip, fip, BPF_F_PSEUDO_HDR | udp_zero | 4) < 0)
                return TC_ACT_UNSPEC;
            if (bpf_skb_store_bytes(skb, offsetof(struct iphdr, saddr), &fip, 4, 0) < 0)
                return TC_ACT_UNSPEC;
        }

        if (proto == IPPROTO_TCP && is_syn) {
            __u16 mtu = cfg->l3_tun_mtu ? cfg->l3_tun_mtu : 1380;
            if (mtu > 40)
                dp_clamp_mss(skb, l4_off, tcp_doff, mtu - 40);
        }

        struct vela_dp_stats *st = get_dp_stats();
        if (st) st->l3_dnat_pkts++;

        if (bpf_skb_change_head(skb, sizeof(struct ethhdr), 0) < 0)
            return TC_ACT_UNSPEC;
        __be16 eth_p = bpf_htons(ETH_P_IP);
        if (bpf_skb_store_bytes(skb, offsetof(struct ethhdr, h_proto), &eth_p, 2, 0) < 0)
            return TC_ACT_UNSPEC;
        struct bpf_redir_neigh nh = {};
        nh.nh_family = AF_INET;
        nh.ipv4_nh = (cfg->wan_mask_v4 != 0 && (orig_ip & cfg->wan_mask_v4) == cfg->wan_net_v4)
            ? orig_ip : cfg->gw_ipv4;
        return bpf_redirect_neigh(wan_if, &nh, sizeof(nh), 0);
    }

    if (cfg_has_v6 && skb->protocol == bpf_htons(ETH_P_IPV6) && cfg->has_v6) {
        struct ipv6hdr *ip6 = data;
        if ((void *)(ip6 + 1) > data_end)
            return TC_ACT_UNSPEC;
        __u32 dst6[4];
        __builtin_memcpy(dst6, &ip6->daddr, 16);
        if (!dp_v6_eq(dst6, cfg->l3_tun_ipv6) || ip6->hop_limit <= 1)
            return TC_ACT_UNSPEC;

        __u8 proto = ip6->nexthdr;
        __u8 old_hlim = ip6->hop_limit;
        __u32 l4_off = sizeof(struct ipv6hdr);
        __be16 dst_port = 0;
        __u8 is_syn = 0;
        __u8 is_closing = 0;
        __u8 tcp_doff = 0;
        if (proto == IPPROTO_TCP) {
            struct tcphdr th = {};
            if (bpf_skb_load_bytes(skb, l4_off, &th, sizeof(th)) < 0)
                return TC_ACT_UNSPEC;
            dst_port = th.dest;
            is_syn = th.syn;
            is_closing = th.fin || th.rst;
            tcp_doff = th.doff;
        } else if (proto == IPPROTO_UDP) {
            struct udphdr uh = {};
            if (bpf_skb_load_bytes(skb, l4_off, &uh, sizeof(uh)) < 0)
                return TC_ACT_UNSPEC;
            dst_port = uh.dest;
        } else {
            return TC_ACT_UNSPEC;
        }

        struct vela_nat_ingress_key ik = { .nat_port = dst_port, .proto = proto };
        struct vela_nat6_ingress_val *iv = bpf_map_lookup_elem(&dp_nat6_ingress_map, &ik);
        if (!iv)
            return TC_ACT_UNSPEC;
        if (now > iv->last_seen_ns && (now - iv->last_seen_ns) > dp_entry_ttl_ns(proto, iv->closing))
            return TC_ACT_UNSPEC;
        if (now > iv->last_seen_ns && (now - iv->last_seen_ns) > 1000000000ULL)
            iv->last_seen_ns = now;
        if (is_closing && !iv->closing)
            iv->closing = 1;
        __u32 orig_ip[4];
        __builtin_memcpy(orig_ip, iv->orig_ip, 16);
        __be16 orig_port = iv->orig_port;
        __u64 udp_zero = (proto == IPPROTO_UDP) ? BPF_F_MARK_MANGLED_0 : 0;
        __u32 l4_csum_off = (proto == IPPROTO_TCP)
            ? (l4_off + offsetof(struct tcphdr, check))
            : (l4_off + offsetof(struct udphdr, check));

        __u8 new_hlim = old_hlim - 1;
        if (bpf_skb_store_bytes(skb, offsetof(struct ipv6hdr, hop_limit), &new_hlim, 1, 0) < 0)
            return TC_ACT_UNSPEC;
#pragma unroll
        for (int i = 0; i < 4; i++) {
            if (dst6[i] != orig_ip[i]) {
                if (bpf_l4_csum_replace(skb, l4_csum_off, dst6[i], orig_ip[i], BPF_F_PSEUDO_HDR | udp_zero | 4) < 0)
                    return TC_ACT_UNSPEC;
            }
        }
        if (bpf_skb_store_bytes(skb, offsetof(struct ipv6hdr, daddr), orig_ip, 16, 0) < 0)
            return TC_ACT_UNSPEC;
        if (dst_port != orig_port) {
            if (bpf_l4_csum_replace(skb, l4_csum_off, dst_port, orig_port, udp_zero | 2) < 0)
                return TC_ACT_UNSPEC;
            if (bpf_skb_store_bytes(skb, l4_off + 2, &orig_port, 2, 0) < 0)
                return TC_ACT_UNSPEC;
        }

        if (proto == IPPROTO_TCP && is_syn) {
            __u16 mtu = cfg->l3_tun_mtu ? cfg->l3_tun_mtu : 1380;
            if (mtu > 60)
                dp_clamp_mss(skb, l4_off, tcp_doff, mtu - 60);
        }

        struct vela_dp_stats *st = get_dp_stats();
        if (st) st->l3_dnat_pkts++;

        if (bpf_skb_change_head(skb, sizeof(struct ethhdr), 0) < 0)
            return TC_ACT_UNSPEC;
        __be16 eth_p6 = bpf_htons(ETH_P_IPV6);
        if (bpf_skb_store_bytes(skb, offsetof(struct ethhdr, h_proto), &eth_p6, 2, 0) < 0)
            return TC_ACT_UNSPEC;
        struct bpf_redir_neigh nh = {};
        nh.nh_family = AF_INET6;
        if (dp_v6_is_on_link(cfg, orig_ip))
            __builtin_memcpy(nh.ipv6_nh, orig_ip, 16);
        else
            __builtin_memcpy(nh.ipv6_nh, cfg->gw_ipv6, 16);
        return bpf_redirect_neigh(wan_if, &nh, sizeof(nh), 0);
    }

    return TC_ACT_UNSPEC;
}

// ============================================================================
// Lockless EDT Egress Pacing: `tc/egress_edt` (Linux >= 5.18 + sch_fq)
// ============================================================================

SEC("tc/egress_edt")
int vela_dp_egress_edt(struct __sk_buff *skb) {
    if (!cfg_enable_edt)
        return TC_ACT_UNSPEC;
    struct vela_dp_cfg *cfg = get_dp_cfg();
    if (!cfg || !cfg->enabled || !cfg->enable_edt || cfg->edt_rate_bps == 0)
        return TC_ACT_UNSPEC;

    // Never pace small packets (TCP ACKs, DNS, gaming, Mesh keepalives < 256 bytes)
    if (skb->len < 256)
        return TC_ACT_UNSPEC;

    // Never pace Mesh overlay traffic (if marked or addressed to Mesh TUN)
    if (skb->mark == 0x56454C41U)
        return TC_ACT_UNSPEC;

    __u32 k0 = 0;
    __u64 *last_ns = bpf_map_lookup_elem(&edt_last_ns_map, &k0);
    if (!last_ns)
        return TC_ACT_UNSPEC;

    __u64 now = bpf_ktime_get_ns();
    __u64 delay_ns = ((__u64)skb->len * 1000000000ULL) / cfg->edt_rate_bps;
    __u64 depart = *last_ns + delay_ns;
    if (depart < now)
        depart = now;
    // Cap horizon at 50ms so bursts never build unbounded EDT queues
    if (depart > now + 50000000ULL)
        return TC_ACT_SHOT;

    *last_ns = depart;
    if (depart > now) {
        bpf_skb_set_tstamp(skb, depart, BPF_SKB_TSTAMP_DELIVERY_MONO);
        struct vela_dp_stats *st = get_dp_stats();
        if (st) st->edt_paced_pkts++;
    }
    return TC_ACT_UNSPEC;
}

// ============================================================================
// Local Host Transparent L4 Redirect (`cgroup/connect{4,6}` & `cgroup/sendmsg{4,6}`)
// ============================================================================

SEC("cgroup/connect4")
int vela_dp_cgroup_connect4(struct bpf_sock_addr *ctx) {
    struct vela_dp_cfg *cfg = get_dp_cfg();
    if (!cfg || !cfg->enabled || !cfg->cgroup_proxy_port)
        return 1;
    if (cfg->self_cgroup_id && bpf_get_current_cgroup_id() == cfg->self_cgroup_id)
        return 1;

    __be32 dst_ip = ctx->user_ip4;
    // Skip loopback (127.0.0.0/8)
    if ((bpf_ntohl(dst_ip) >> 24) == 127)
        return 1;

    struct vela_policy_val pv = lookup_policy_v4(dst_ip);
    __u8 action = pv.action;
    if (action == VELA_ACT_NATIVE_L3 || action == VELA_ACT_PROXY_L4) {
        struct vela_group_active grp = {};
        if (resolve_group_endpoint(pv.group_id, action, &grp) == 0)
            action = grp.action;
    }
    if (action != VELA_ACT_PROXY_L4)
        return 1;

    __u64 cookie = bpf_get_socket_cookie(ctx);
    struct vela_orig_dst_val orig = {
        .orig_ip_v4 = dst_ip,
        .orig_port = (__be16)ctx->user_port,
        .family = AF_INET,
        .proto = IPPROTO_TCP,
    };
    bpf_map_update_elem(&orig_dst_map, &cookie, &orig, BPF_ANY);

    ctx->user_ip4 = bpf_htonl(0x7F000001U);
    ctx->user_port = (__u32)cfg->cgroup_proxy_port;
    struct vela_dp_stats *st = get_dp_stats();
    if (st) st->cgroup_redirects++;
    return 1;
}

SEC("cgroup/connect6")
int vela_dp_cgroup_connect6(struct bpf_sock_addr *ctx) {
    if (!cfg_has_v6)
        return 1;
    struct vela_dp_cfg *cfg = get_dp_cfg();
    if (!cfg || !cfg->enabled || !cfg->cgroup_proxy_port)
        return 1;
    if (cfg->self_cgroup_id && bpf_get_current_cgroup_id() == cfg->self_cgroup_id)
        return 1;

    __u32 dst6[4] = { ctx->user_ip6[0], ctx->user_ip6[1], ctx->user_ip6[2], ctx->user_ip6[3] };
    if (dst6[0] == 0 && dst6[1] == 0 && dst6[2] == 0 && dst6[3] == bpf_htonl(1))
        return 1;

    struct vela_policy_val pv = lookup_policy_v6(dst6);
    __u8 action = pv.action;
    if (action == VELA_ACT_NATIVE_L3 || action == VELA_ACT_PROXY_L4) {
        struct vela_group_active grp = {};
        if (resolve_group_endpoint(pv.group_id, action, &grp) == 0)
            action = grp.action;
    }
    if (action != VELA_ACT_PROXY_L4)
        return 1;

    __u64 cookie = bpf_get_socket_cookie(ctx);
    struct vela_orig_dst_val orig = {
        .orig_port = (__be16)ctx->user_port,
        .family = AF_INET6,
        .proto = IPPROTO_TCP,
    };
    __builtin_memcpy(orig.orig_ip_v6, dst6, 16);
    bpf_map_update_elem(&orig_dst_map, &cookie, &orig, BPF_ANY);

    ctx->user_ip6[0] = 0;
    ctx->user_ip6[1] = 0;
    ctx->user_ip6[2] = 0;
    ctx->user_ip6[3] = bpf_htonl(1);
    ctx->user_port = (__u32)cfg->cgroup_proxy_port;
    struct vela_dp_stats *st = get_dp_stats();
    if (st) st->cgroup_redirects++;
    return 1;
}

SEC("cgroup/sendmsg4")
int vela_dp_cgroup_sendmsg4(struct bpf_sock_addr *ctx) {
    struct vela_dp_cfg *cfg = get_dp_cfg();
    if (!cfg || !cfg->enabled || !cfg->cgroup_proxy_port)
        return 1;
    if (cfg->self_cgroup_id && bpf_get_current_cgroup_id() == cfg->self_cgroup_id)
        return 1;

    __be32 dst_ip = ctx->user_ip4;
    if ((bpf_ntohl(dst_ip) >> 24) == 127)
        return 1;

    struct vela_policy_val pv = lookup_policy_v4(dst_ip);
    if (pv.action != VELA_ACT_PROXY_L4 && pv.action != VELA_ACT_NATIVE_L3)
        return 1;
    struct vela_group_active grp = {};
    if (resolve_group_endpoint(pv.group_id, pv.action, &grp) == 0) {
        if (grp.action != VELA_ACT_PROXY_L4)
            return 1;
        if (!grp.allow_udp && (__be16)ctx->user_port == bpf_htons(443))
            return 0; // EPERM fast-reject QUIC UDP/443 on TCP-only L4 endpoint -> immediate TCP fallback
    }
    return 1;
}

SEC("cgroup/sendmsg6")
int vela_dp_cgroup_sendmsg6(struct bpf_sock_addr *ctx) {
    if (!cfg_has_v6)
        return 1;
    struct vela_dp_cfg *cfg = get_dp_cfg();
    if (!cfg || !cfg->enabled || !cfg->cgroup_proxy_port)
        return 1;
    if (cfg->self_cgroup_id && bpf_get_current_cgroup_id() == cfg->self_cgroup_id)
        return 1;

    __u32 dst6[4] = { ctx->user_ip6[0], ctx->user_ip6[1], ctx->user_ip6[2], ctx->user_ip6[3] };
    if (dst6[0] == 0 && dst6[1] == 0 && dst6[2] == 0 && dst6[3] == bpf_htonl(1))
        return 1;

    struct vela_policy_val pv = lookup_policy_v6(dst6);
    if (pv.action != VELA_ACT_PROXY_L4 && pv.action != VELA_ACT_NATIVE_L3)
        return 1;
    struct vela_group_active grp = {};
    if (resolve_group_endpoint(pv.group_id, pv.action, &grp) == 0) {
        if (grp.action != VELA_ACT_PROXY_L4)
            return 1;
        if (!grp.allow_udp && (__be16)ctx->user_port == bpf_htons(443))
            return 0;
    }
    return 1;
}

// ============================================================================
// SOCKHASH Zero-Copy Raw TCP Splice (`sk_skb/stream_verdict` + `sk_msg`)
// ============================================================================

SEC("sk_skb/stream_verdict")
int vela_dp_sk_skb_verdict(struct __sk_buff *skb) {
    struct vela_sockhash_key self_key = {
        .sip4 = skb->local_ip4,
        .dip4 = skb->remote_ip4,
        .sport = bpf_htons((__u16)skb->local_port),
        .dport = bpf_htons((__u16)bpf_ntohl(skb->remote_port)),
        .family = AF_INET,
    };
    struct vela_sockhash_key *peer_key = bpf_map_lookup_elem(&sockhash_peer_map, &self_key);
    if (!peer_key)
        return SK_PASS;
    long rc = bpf_sk_redirect_hash(skb, &sockhash_map, peer_key, 0);
    if (rc == SK_PASS) {
        struct vela_dp_stats *st = get_dp_stats();
        if (st) st->sockhash_redirects++;
    }
    return (int)rc;
}

SEC("sk_msg")
int vela_dp_sk_msg_verdict(struct sk_msg_md *msg) {
    struct vela_sockhash_key self_key = {
        .sip4 = msg->local_ip4,
        .dip4 = msg->remote_ip4,
        .sport = bpf_htons((__u16)msg->local_port),
        .dport = bpf_htons((__u16)bpf_ntohl(msg->remote_port)),
        .family = AF_INET,
    };
    struct vela_sockhash_key *peer_key = bpf_map_lookup_elem(&sockhash_peer_map, &self_key);
    if (!peer_key)
        return SK_PASS;
    long rc = bpf_msg_redirect_hash(msg, &sockhash_map, peer_key, BPF_F_INGRESS);
    if (rc == SK_PASS) {
        struct vela_dp_stats *st = get_dp_stats();
        if (st) st->sockhash_redirects++;
    }
    return (int)rc;
}

char _license[] SEC("license") = "GPL";
