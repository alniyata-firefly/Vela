// SPDX-License-Identifier: Apache-2.0
// Vela Dual-Mode TC-BPF Full-Cone NAT Fast-Path (Dual-Stack IPv4 + IPv6, TCP/UDP/ICMP + Errors + MSS Clamp)
//
// Bypasses Linux Netfilter / nf_conntrack / iptables / nftables / ip_forward completely:
// - Mode 1 (`VELA_TC_NAT_MODE_EXIT`, Exit Node):
//   * `vela_tc_nat_tun` (TUN TC ingress): Full-Cone SNAT (orig_tun -> wan_ip:nat_port) + MSS clamp -> `bpf_redirect_neigh(wan)`
//   * `vela_tc_nat_wan` (WAN TC ingress): Full-Cone DNAT (wan_ip:nat_port -> orig_tun) + ICMP error + MSS clamp -> `bpf_redirect(tun)`
// - Mode 2 (`VELA_TC_NAT_MODE_CLIENT_GW`, Bypass Gateway / Client Router):
//   * `vela_tc_nat_wan` (LAN TC ingress): Transit public-dest packets (PACKET_HOST, non-LAN/non-private) ->
//       Full-Cone SNAT (lan_client -> tun_ip:nat_port) + MSS clamp -> `bpf_redirect(tun)`
//   * `vela_tc_nat_tun` (TUN TC ingress): Full-Cone DNAT (tun_ip:nat_port -> lan_client) + ICMP error + MSS clamp -> `bpf_redirect_neigh(lan)`
// - Preserves 64 KiB GSO/GRO super-packets end-to-end and fast-reclaims closed TCP ports (FIN/RST -> 30s TTL).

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

// Minimal self-contained RFC 792 / RFC 4443 ICMP headers (avoids glibc header conflicts).
#define VELA_ICMP_ECHOREPLY        0
#define VELA_ICMP_DEST_UNREACH     3
#define VELA_ICMP_ECHO             8
#define VELA_ICMP_TIME_EXCEEDED   11

#define VELA_ICMPV6_DEST_UNREACH   1
#define VELA_ICMPV6_PKT_TOOBIG     2
#define VELA_ICMPV6_TIME_EXCEEDED  3
#define VELA_ICMPV6_ECHO_REQUEST 128
#define VELA_ICMPV6_ECHO_REPLY   129

struct vela_icmp_echo_hdr {
    __u8   type;
    __u8   code;
    __sum16 checksum;
    __be16 id;
    __be16 seq;
};

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct vela_tc_nat_cfg);
} nat_cfg_map SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, VELA_TC_NAT_MAX_ENTRIES);
    __uint(map_flags, BPF_F_NO_COMMON_LRU);
    __type(key, struct vela_nat4_egress_key);
    __type(value, struct vela_nat4_egress_val);
} nat4_egress_map SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, VELA_TC_NAT_MAX_ENTRIES);
    __uint(map_flags, BPF_F_NO_COMMON_LRU);
    __type(key, struct vela_nat_ingress_key);
    __type(value, struct vela_nat4_ingress_val);
} nat4_ingress_map SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, VELA_TC_NAT_MAX_ENTRIES);
    __uint(map_flags, BPF_F_NO_COMMON_LRU);
    __type(key, struct vela_nat6_egress_key);
    __type(value, struct vela_nat6_egress_val);
} nat6_egress_map SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, VELA_TC_NAT_MAX_ENTRIES);
    __uint(map_flags, BPF_F_NO_COMMON_LRU);
    __type(key, struct vela_nat_ingress_key);
    __type(value, struct vela_nat6_ingress_val);
} nat6_ingress_map SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct vela_tc_nat_stats);
} nat_stats_map SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_LPM_TRIE);
    __uint(max_entries, VELA_TC_NAT_BYPASS_MAX_ENTRIES);
    __uint(map_flags, BPF_F_NO_PREALLOC);
    __type(key, struct vela_lpm_key_v4);
    __type(value, __u8);
} direct_bypass_v4 SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_LPM_TRIE);
    __uint(max_entries, VELA_TC_NAT_BYPASS_MAX_ENTRIES);
    __uint(map_flags, BPF_F_NO_PREALLOC);
    __type(key, struct vela_lpm_key_v6);
    __type(value, __u8);
} direct_bypass_v6 SEC(".maps");

static __always_inline struct vela_tc_nat_stats *get_nat_stats(void) {
    __u32 k = 0;
    return bpf_map_lookup_elem(&nat_stats_map, &k);
}

static __always_inline __u64 entry_ttl_ns(__u8 proto, __u8 closing) {
    if (proto == IPPROTO_TCP) {
        return closing ? VELA_TC_NAT_TCP_CLOSE_TTL_NS : VELA_TC_NAT_TCP_TTL_NS;
    }
    return VELA_TC_NAT_UDP_TTL_NS;
}

static __always_inline int v6_eq(const __u32 a[4], const __u32 b[4]) {
    return a[0] == b[0] && a[1] == b[1] && a[2] == b[2] && a[3] == b[3];
}

static __always_inline int v6_is_special(const __u32 a[4]) {
    __u32 w0 = bpf_ntohl(a[0]);
    // ff00::/8 multicast, fe80::/10 link-local, :: unspecified, ::1 loopback
    if ((w0 >> 24) == 0xff)
        return 1;
    if ((w0 >> 22) == (0xfe80 >> 6))
        return 1;
    if (a[0] == 0 && a[1] == 0 && a[2] == 0 && (a[3] == 0 || a[3] == bpf_htonl(1)))
        return 1;
    return 0;
}

static __always_inline int v6_is_private_or_special(const __u32 a[4]) {
    if (v6_is_special(a))
        return 1;
    // fc00::/7 ULA (fc00:: - fdff::)
    __u32 w0 = bpf_ntohl(a[0]);
    if ((w0 >> 25) == (0xfc >> 1))
        return 1;
    return 0;
}

static __always_inline int v4_is_special(__be32 ip) {
    __u32 h = bpf_ntohl(ip);
    // 0.0.0.0/8, 127.0.0.0/8, 224.0.0.0/4+ (multicast/reserved/broadcast)
    if ((h >> 24) == 0 || (h >> 24) == 127 || (h >> 28) >= 14)
        return 1;
    return 0;
}

static __always_inline int v4_is_private_or_special(__be32 ip) {
    if (v4_is_special(ip))
        return 1;
    __u32 h = bpf_ntohl(ip);
    __u32 b0 = h >> 24;
    __u32 b1 = (h >> 16) & 0xff;
    // 10.0.0.0/8, 100.64.0.0/10 (CGNAT/overlay), 169.254.0.0/16, 172.16.0.0/12, 192.168.0.0/16
    if (b0 == 10)
        return 1;
    if (b0 == 100 && (b1 & 0xc0) == 64)
        return 1;
    if (b0 == 169 && b1 == 254)
        return 1;
    if (b0 == 172 && (b1 & 0xf0) == 16)
        return 1;
    if (b0 == 192 && b1 == 168)
        return 1;
    return 0;
}

static __always_inline int v6_is_on_link(const struct vela_tc_nat_cfg *cfg, const __u32 ip[4]) {
    if ((cfg->wan_mask_v6[0] | cfg->wan_mask_v6[1] | cfg->wan_mask_v6[2] | cfg->wan_mask_v6[3]) == 0)
        return 0;
    return (ip[0] & cfg->wan_mask_v6[0]) == cfg->wan_net_v6[0] &&
           (ip[1] & cfg->wan_mask_v6[1]) == cfg->wan_net_v6[1] &&
           (ip[2] & cfg->wan_mask_v6[2]) == cfg->wan_net_v6[2] &&
           (ip[3] & cfg->wan_mask_v6[3]) == cfg->wan_net_v6[3];
}

static __always_inline __u32 hash_v4(__be32 ip, __be16 port, __u8 proto) {
    __u32 h = (__u32)ip ^ ((__u32)port << 16) ^ ((__u32)proto << 8);
    h ^= h >> 16;
    h *= 0x7feb352dU;
    h ^= h >> 15;
    return h;
}

static __always_inline __u32 hash_v6(const __u32 ip[4], __be16 port, __u8 proto) {
    __u32 h = ip[0] ^ ip[1] ^ ip[2] ^ ip[3] ^ ((__u32)port << 16) ^ ((__u32)proto << 8);
    h ^= h >> 16;
    h *= 0x7feb352dU;
    h ^= h >> 15;
    return h;
}

static __always_inline __be16 alloc_or_get_nat4(
    const struct vela_tc_nat_cfg *cfg,
    __be32 src_ip,
    __be16 src_port,
    __u8 proto,
    __u64 now,
    __u8 is_syn,
    __u8 is_closing
) {
    struct vela_nat4_egress_key ek = {
        .src_ip = src_ip,
        .src_port = src_port,
        .proto = proto,
        ._pad = 0,
    };
    struct vela_nat4_egress_val *ev = bpf_map_lookup_elem(&nat4_egress_map, &ek);
    if (ev) {
        struct vela_nat_ingress_key ik = {
            .nat_port = ev->nat_port,
            .proto = proto,
            ._pad = 0,
        };
        struct vela_nat4_ingress_val *iv = bpf_map_lookup_elem(&nat4_ingress_map, &ik);
        if (iv && iv->orig_ip == src_ip && iv->orig_port == src_port) {
            if (now > ev->last_seen_ns && (now - ev->last_seen_ns) > 1000000000ULL)
                ev->last_seen_ns = now;
            if (now > iv->last_seen_ns && (now - iv->last_seen_ns) > 1000000000ULL)
                iv->last_seen_ns = now;
            if (is_closing) {
                if (!iv->closing)
                    iv->closing = 1;
            } else if (is_syn) {
                if (iv->closing)
                    iv->closing = 0;
            }
            return ev->nat_port;
        }
    }

    __u16 pmin = cfg->port_min ? cfg->port_min : VELA_TC_NAT_PORT_MIN;
    __u16 prng = cfg->port_range ? cfg->port_range : VELA_TC_NAT_PORT_RANGE;
    __u32 mask = ((prng & (prng - 1)) == 0) ? ((__u32)prng - 1) : 0;
    __u32 hval = hash_v4(src_ip, src_port, proto);
    __u32 base = mask ? (hval & mask) : (hval % prng);

#pragma unroll
    for (int step = 0; step < VELA_TC_NAT_PROBE_STEPS; step++) {
        __u32 off = mask ? ((base + (__u32)step) & mask) : ((base + (__u32)step) % prng);
        __u16 host_port = pmin + (__u16)off;
        __be16 cand = bpf_htons(host_port);
        struct vela_nat_ingress_key ik = {
            .nat_port = cand,
            .proto = proto,
            ._pad = 0,
        };
        struct vela_nat4_ingress_val *iv = bpf_map_lookup_elem(&nat4_ingress_map, &ik);
        int free_slot = 0;
        if (!iv) {
            free_slot = 1;
        } else if (iv->orig_ip == src_ip && iv->orig_port == src_port) {
            free_slot = 1;
        } else if (now > iv->last_seen_ns && (now - iv->last_seen_ns) > entry_ttl_ns(proto, iv->closing)) {
            free_slot = 1;
        }
        if (free_slot) {
            struct vela_nat4_ingress_val new_iv = {
                .orig_ip = src_ip,
                .orig_port = src_port,
                .closing = is_closing,
                ._pad = 0,
                .last_seen_ns = now,
            };
            struct vela_nat4_egress_val new_ev = {
                .nat_port = cand,
                ._pad = 0,
                ._pad2 = 0,
                .last_seen_ns = now,
            };
            bpf_map_update_elem(&nat4_ingress_map, &ik, &new_iv, BPF_ANY);
            bpf_map_update_elem(&nat4_egress_map, &ek, &new_ev, BPF_ANY);
            return cand;
        }
    }
    return 0;
}

static __always_inline __be16 alloc_or_get_nat6(
    const struct vela_tc_nat_cfg *cfg,
    const __u32 src_ip[4],
    __be16 src_port,
    __u8 proto,
    __u64 now,
    __u8 is_syn,
    __u8 is_closing
) {
    struct vela_nat6_egress_key ek = {
        .src_ip = { src_ip[0], src_ip[1], src_ip[2], src_ip[3] },
        .src_port = src_port,
        .proto = proto,
        ._pad = 0,
    };
    struct vela_nat6_egress_val *ev = bpf_map_lookup_elem(&nat6_egress_map, &ek);
    if (ev) {
        struct vela_nat_ingress_key ik = {
            .nat_port = ev->nat_port,
            .proto = proto,
            ._pad = 0,
        };
        struct vela_nat6_ingress_val *iv = bpf_map_lookup_elem(&nat6_ingress_map, &ik);
        if (iv && v6_eq(iv->orig_ip, src_ip) && iv->orig_port == src_port) {
            if (now > ev->last_seen_ns && (now - ev->last_seen_ns) > 1000000000ULL)
                ev->last_seen_ns = now;
            if (now > iv->last_seen_ns && (now - iv->last_seen_ns) > 1000000000ULL)
                iv->last_seen_ns = now;
            if (is_closing) {
                if (!iv->closing)
                    iv->closing = 1;
            } else if (is_syn) {
                if (iv->closing)
                    iv->closing = 0;
            }
            return ev->nat_port;
        }
    }

    __u16 pmin = cfg->port_min ? cfg->port_min : VELA_TC_NAT_PORT_MIN;
    __u16 prng = cfg->port_range ? cfg->port_range : VELA_TC_NAT_PORT_RANGE;
    __u32 mask = ((prng & (prng - 1)) == 0) ? ((__u32)prng - 1) : 0;
    __u32 hval = hash_v6(src_ip, src_port, proto);
    __u32 base = mask ? (hval & mask) : (hval % prng);

#pragma unroll
    for (int step = 0; step < VELA_TC_NAT_PROBE_STEPS; step++) {
        __u32 off = mask ? ((base + (__u32)step) & mask) : ((base + (__u32)step) % prng);
        __u16 host_port = pmin + (__u16)off;
        __be16 cand = bpf_htons(host_port);
        struct vela_nat_ingress_key ik = {
            .nat_port = cand,
            .proto = proto,
            ._pad = 0,
        };
        struct vela_nat6_ingress_val *iv = bpf_map_lookup_elem(&nat6_ingress_map, &ik);
        int free_slot = 0;
        if (!iv) {
            free_slot = 1;
        } else if (v6_eq(iv->orig_ip, src_ip) && iv->orig_port == src_port) {
            free_slot = 1;
        } else if (now > iv->last_seen_ns && (now - iv->last_seen_ns) > entry_ttl_ns(proto, iv->closing)) {
            free_slot = 1;
        }
        if (free_slot) {
            struct vela_nat6_ingress_val new_iv = {
                .orig_ip = { src_ip[0], src_ip[1], src_ip[2], src_ip[3] },
                .orig_port = src_port,
                .closing = is_closing,
                ._pad = 0,
                .last_seen_ns = now,
            };
            struct vela_nat6_egress_val new_ev = {
                .nat_port = cand,
                ._pad = 0,
                ._pad2 = 0,
                .last_seen_ns = now,
            };
            bpf_map_update_elem(&nat6_ingress_map, &ik, &new_iv, BPF_ANY);
            bpf_map_update_elem(&nat6_egress_map, &ek, &new_ev, BPF_ANY);
            return cand;
        }
    }
    return 0;
}

static __always_inline void clamp_tcp_syn_mss(
    struct __sk_buff *skb,
    __u32 l4_off,
    __u8 tcp_doff,
    __u16 max_mss
) {
    if (tcp_doff < 6 || max_mss < 536)
        return;
    // Standard TCP SYN/SYN-ACK places MSS option (kind=2, len=4) at opt offset 0 (or after NOPs).
    // Use constant stack indices so LLVM never emits pointer bitwise arithmetic rejected by BPF verifier.
    __u8 opts[8] = {};
    if (bpf_skb_load_bytes(skb, l4_off + 20, opts, 4) < 0)
        return;
    __u16 old_mss_host = 0;
    __u32 mss_off = 0;
    if (opts[0] == 2 && opts[1] == 4) {
        old_mss_host = ((__u16)opts[2] << 8) | opts[3];
        mss_off = l4_off + 22;
    } else if (opts[0] == 1 && tcp_doff >= 7) {
        if (bpf_skb_load_bytes(skb, l4_off + 20, opts, 8) == 0) {
            if (opts[1] == 2 && opts[2] == 4) {
                old_mss_host = ((__u16)opts[3] << 8) | opts[4];
                mss_off = l4_off + 23;
            } else if (opts[1] == 1 && opts[2] == 2 && opts[3] == 4) {
                old_mss_host = ((__u16)opts[4] << 8) | opts[5];
                mss_off = l4_off + 24;
            } else if (opts[1] == 1 && opts[2] == 1 && opts[3] == 2 && opts[4] == 4) {
                old_mss_host = ((__u16)opts[5] << 8) | opts[6];
                mss_off = l4_off + 25;
            }
        }
    }
    if (mss_off == 0 || old_mss_host <= max_mss)
        return;
    __be16 old_mss = bpf_htons(old_mss_host);
    __be16 new_mss = bpf_htons(max_mss);
    if (bpf_l4_csum_replace(skb, l4_off + offsetof(struct tcphdr, check), old_mss, new_mss, 2) < 0)
        return;
    if (bpf_skb_store_bytes(skb, mss_off, &new_mss, 2, 0) < 0)
        return;
    struct vela_tc_nat_stats *st = get_nat_stats();
    if (st) st->mss_clamped_pkts++;
}

static __always_inline int rewrite_v4_addr_and_port(
    struct __sk_buff *skb,
    __u32 ip_off,
    __u32 l4_off,
    __u8 proto,
    __u8 old_ttl,
    __u32 addr_field_off,
    __be32 old_ip,
    __be32 new_ip,
    __u32 port_field_off,
    __be16 old_port,
    __be16 new_port
) {
    __u8 new_ttl = old_ttl - 1;
    __be16 old_ttl_proto = bpf_htons(((__u16)old_ttl << 8) | proto);
    __be16 new_ttl_proto = bpf_htons(((__u16)new_ttl << 8) | proto);
    if (bpf_l3_csum_replace(skb, ip_off + offsetof(struct iphdr, check), old_ttl_proto, new_ttl_proto, 2) < 0)
        return -1;
    if (bpf_skb_store_bytes(skb, ip_off + offsetof(struct iphdr, ttl), &new_ttl, 1, 0) < 0)
        return -1;

    __u64 udp_zero_flag = (proto == IPPROTO_UDP) ? BPF_F_MARK_MANGLED_0 : 0;
    __u32 l4_csum_off = 0;
    if (proto == IPPROTO_TCP) {
        l4_csum_off = l4_off + offsetof(struct tcphdr, check);
    } else if (proto == IPPROTO_UDP) {
        l4_csum_off = l4_off + offsetof(struct udphdr, check);
    } else if (proto == IPPROTO_ICMP) {
        l4_csum_off = l4_off + offsetof(struct vela_icmp_echo_hdr, checksum);
    }

    if (old_ip != new_ip) {
        if (bpf_l3_csum_replace(skb, ip_off + offsetof(struct iphdr, check), old_ip, new_ip, 4) < 0)
            return -1;
        if (proto == IPPROTO_TCP || proto == IPPROTO_UDP) {
            if (bpf_l4_csum_replace(skb, l4_csum_off, old_ip, new_ip, BPF_F_PSEUDO_HDR | udp_zero_flag | 4) < 0)
                return -1;
        }
        if (bpf_skb_store_bytes(skb, ip_off + addr_field_off, &new_ip, 4, 0) < 0)
            return -1;
    }

    if (old_port != new_port) {
        if (bpf_l4_csum_replace(skb, l4_csum_off, old_port, new_port, udp_zero_flag | 2) < 0)
            return -1;
        if (bpf_skb_store_bytes(skb, l4_off + port_field_off, &new_port, 2, 0) < 0)
            return -1;
    }
    return 0;
}

static __always_inline int rewrite_v6_addr_and_port(
    struct __sk_buff *skb,
    __u32 ip_off,
    __u32 l4_off,
    __u8 proto,
    __u8 old_hlim,
    __u32 addr_field_off,
    const __u32 old_ip[4],
    const __u32 new_ip[4],
    __u32 port_field_off,
    __be16 old_port,
    __be16 new_port
) {
    __u8 new_hlim = old_hlim - 1;
    if (bpf_skb_store_bytes(skb, ip_off + offsetof(struct ipv6hdr, hop_limit), &new_hlim, 1, 0) < 0)
        return -1;

    __u64 udp_zero_flag = (proto == IPPROTO_UDP) ? BPF_F_MARK_MANGLED_0 : 0;
    __u32 l4_csum_off = 0;
    if (proto == IPPROTO_TCP) {
        l4_csum_off = l4_off + offsetof(struct tcphdr, check);
    } else if (proto == IPPROTO_UDP) {
        l4_csum_off = l4_off + offsetof(struct udphdr, check);
    } else if (proto == IPPROTO_ICMPV6) {
        l4_csum_off = l4_off + offsetof(struct vela_icmp_echo_hdr, checksum);
    }

#pragma unroll
    for (int i = 0; i < 4; i++) {
        if (old_ip[i] != new_ip[i]) {
            if (bpf_l4_csum_replace(skb, l4_csum_off, old_ip[i], new_ip[i], BPF_F_PSEUDO_HDR | udp_zero_flag | 4) < 0)
                return -1;
        }
    }
    if (bpf_skb_store_bytes(skb, ip_off + addr_field_off, new_ip, 16, 0) < 0)
        return -1;

    if (old_port != new_port) {
        if (bpf_l4_csum_replace(skb, l4_csum_off, old_port, new_port, udp_zero_flag | 2) < 0)
            return -1;
        if (bpf_skb_store_bytes(skb, l4_off + port_field_off, &new_port, 2, 0) < 0)
            return -1;
    }
    return 0;
}

static __always_inline int redirect_l3_to_l2_v4(
    struct __sk_buff *skb,
    const struct vela_tc_nat_cfg *cfg,
    __be32 dst_ip
) {
    if (bpf_skb_change_head(skb, sizeof(struct ethhdr), 0) < 0)
        return TC_ACT_UNSPEC;
    __be16 eth_p = bpf_htons(ETH_P_IP);
    if (bpf_skb_store_bytes(skb, offsetof(struct ethhdr, h_proto), &eth_p, 2, 0) < 0)
        return TC_ACT_UNSPEC;
    struct bpf_redir_neigh nh = {};
    nh.nh_family = AF_INET;
    if (cfg->wan_mask_v4 != 0 && (dst_ip & cfg->wan_mask_v4) == cfg->wan_net_v4) {
        nh.ipv4_nh = dst_ip;
    } else {
        nh.ipv4_nh = cfg->gw_ipv4;
    }
    return bpf_redirect_neigh(cfg->wan_ifindex, &nh, sizeof(nh), 0);
}

static __always_inline int redirect_l3_to_l2_v6(
    struct __sk_buff *skb,
    const struct vela_tc_nat_cfg *cfg,
    const __u32 dst_ip[4]
) {
    if (bpf_skb_change_head(skb, sizeof(struct ethhdr), 0) < 0)
        return TC_ACT_UNSPEC;
    __be16 eth_p6 = bpf_htons(ETH_P_IPV6);
    if (bpf_skb_store_bytes(skb, offsetof(struct ethhdr, h_proto), &eth_p6, 2, 0) < 0)
        return TC_ACT_UNSPEC;
    struct bpf_redir_neigh nh = {};
    nh.nh_family = AF_INET6;
    if (v6_is_on_link(cfg, dst_ip)) {
        __builtin_memcpy(nh.ipv6_nh, dst_ip, 16);
    } else {
        __builtin_memcpy(nh.ipv6_nh, cfg->gw_ipv6, 16);
    }
    return bpf_redirect_neigh(cfg->wan_ifindex, &nh, sizeof(nh), 0);
}

// Translates inbound ICMPv4 error (Dest Unreachable / Time Exceeded) by rewriting outer dst IP
// and embedded inner original src IP + src port (or ICMP echo ID) back to the NAT origin.
static __always_inline int handle_icmp4_error(
    struct __sk_buff *skb,
    const struct vela_tc_nat_cfg *cfg,
    __u32 ip_off,
    __u32 l4_off,
    __u8 old_ttl,
    __be32 outer_dst_ip,
    int to_l2_wan
) {
    __u32 inner_ip_off = l4_off + 8;
    struct iphdr inner_iph = {};
    if (bpf_skb_load_bytes(skb, inner_ip_off, &inner_iph, sizeof(inner_iph)) < 0)
        return TC_ACT_UNSPEC;
    if (inner_iph.version != 4 || inner_iph.ihl < 5 || inner_iph.saddr != outer_dst_ip)
        return TC_ACT_UNSPEC;

    __u32 inner_l4_off = inner_ip_off + (__u32)inner_iph.ihl * 4;
    __u8 inner_l4[8] = {};
    if (bpf_skb_load_bytes(skb, inner_l4_off, inner_l4, sizeof(inner_l4)) < 0)
        return TC_ACT_UNSPEC;

    __u8 inner_proto = inner_iph.protocol;
    __u32 inner_port_off = 0;
    __be16 nat_port = 0;
    if (inner_proto == IPPROTO_TCP || inner_proto == IPPROTO_UDP) {
        inner_port_off = 0;
        __builtin_memcpy(&nat_port, &inner_l4[0], 2);
    } else if (inner_proto == IPPROTO_ICMP) {
        inner_port_off = 4;
        __builtin_memcpy(&nat_port, &inner_l4[4], 2);
    } else {
        return TC_ACT_UNSPEC;
    }

    __u16 host_port = bpf_ntohs(nat_port);
    __u16 pmin = cfg->port_min ? cfg->port_min : VELA_TC_NAT_PORT_MIN;
    __u16 prng = cfg->port_range ? cfg->port_range : VELA_TC_NAT_PORT_RANGE;
    if (host_port < pmin || host_port >= (__u16)(pmin + prng))
        return TC_ACT_UNSPEC;

    struct vela_nat_ingress_key ik = {
        .nat_port = nat_port,
        .proto = inner_proto,
        ._pad = 0,
    };
    struct vela_nat4_ingress_val *iv = bpf_map_lookup_elem(&nat4_ingress_map, &ik);
    if (!iv)
        return TC_ACT_UNSPEC;

    __be32 orig_ip = iv->orig_ip;
    __be16 orig_port = iv->orig_port;

    // 1. Outer IPv4 TTL - 1 and outer daddr rewrite.
    __u8 new_ttl = old_ttl - 1;
    __be16 old_tp = bpf_htons(((__u16)old_ttl << 8) | IPPROTO_ICMP);
    __be16 new_tp = bpf_htons(((__u16)new_ttl << 8) | IPPROTO_ICMP);
    if (bpf_l3_csum_replace(skb, ip_off + offsetof(struct iphdr, check), old_tp, new_tp, 2) < 0)
        return TC_ACT_UNSPEC;
    if (bpf_skb_store_bytes(skb, ip_off + offsetof(struct iphdr, ttl), &new_ttl, 1, 0) < 0)
        return TC_ACT_UNSPEC;
    if (outer_dst_ip != orig_ip) {
        if (bpf_l3_csum_replace(skb, ip_off + offsetof(struct iphdr, check), outer_dst_ip, orig_ip, 4) < 0)
            return TC_ACT_UNSPEC;
        if (bpf_skb_store_bytes(skb, ip_off + offsetof(struct iphdr, daddr), &orig_ip, 4, 0) < 0)
            return TC_ACT_UNSPEC;
        // 2. Embedded inner IPv4 saddr + inner IPv4 checksum (sum of inner header stays invariant).
        if (bpf_l3_csum_replace(skb, inner_ip_off + offsetof(struct iphdr, check), outer_dst_ip, orig_ip, 4) < 0)
            return TC_ACT_UNSPEC;
        if (bpf_skb_store_bytes(skb, inner_ip_off + offsetof(struct iphdr, saddr), &orig_ip, 4, 0) < 0)
            return TC_ACT_UNSPEC;
    }
    // 3. Embedded inner L4 src_port / Echo ID + outer ICMPv4 checksum.
    if (nat_port != orig_port) {
        if (bpf_l4_csum_replace(skb, l4_off + offsetof(struct vela_icmp_echo_hdr, checksum), nat_port, orig_port, 2) < 0)
            return TC_ACT_UNSPEC;
        if (bpf_skb_store_bytes(skb, inner_l4_off + inner_port_off, &orig_port, 2, 0) < 0)
            return TC_ACT_UNSPEC;
    }

    struct vela_tc_nat_stats *st = get_nat_stats();
    if (st) {
        st->icmp_err_pkts++;
        st->ingress_v4_pkts++;
        st->ingress_v4_bytes += skb->len;
    }
    if (to_l2_wan)
        return redirect_l3_to_l2_v4(skb, cfg, orig_ip);
    return bpf_redirect(cfg->tun_ifindex, 0);
}

// Translates inbound ICMPv6 error (Dest Unreachable / Packet Too Big / Time Exceeded).
static __always_inline int handle_icmp6_error(
    struct __sk_buff *skb,
    const struct vela_tc_nat_cfg *cfg,
    __u32 ip_off,
    __u32 l4_off,
    __u8 old_hlim,
    const __u32 outer_dst_ip[4],
    int to_l2_wan
) {
    __u32 inner_ip_off = l4_off + 8;
    struct ipv6hdr inner_ip6 = {};
    if (bpf_skb_load_bytes(skb, inner_ip_off, &inner_ip6, sizeof(inner_ip6)) < 0)
        return TC_ACT_UNSPEC;
    __u32 inner_src[4];
    __builtin_memcpy(inner_src, &inner_ip6.saddr, 16);
    if (!v6_eq(inner_src, outer_dst_ip))
        return TC_ACT_UNSPEC;

    __u32 inner_l4_off = inner_ip_off + sizeof(struct ipv6hdr);
    __u8 inner_l4[8] = {};
    if (bpf_skb_load_bytes(skb, inner_l4_off, inner_l4, sizeof(inner_l4)) < 0)
        return TC_ACT_UNSPEC;

    __u8 inner_proto = inner_ip6.nexthdr;
    __u32 inner_port_off = 0;
    __be16 nat_port = 0;
    if (inner_proto == IPPROTO_TCP || inner_proto == IPPROTO_UDP) {
        inner_port_off = 0;
        __builtin_memcpy(&nat_port, &inner_l4[0], 2);
    } else if (inner_proto == IPPROTO_ICMPV6) {
        inner_port_off = 4;
        __builtin_memcpy(&nat_port, &inner_l4[4], 2);
    } else {
        return TC_ACT_UNSPEC;
    }

    __u16 host_port = bpf_ntohs(nat_port);
    __u16 pmin = cfg->port_min ? cfg->port_min : VELA_TC_NAT_PORT_MIN;
    __u16 prng = cfg->port_range ? cfg->port_range : VELA_TC_NAT_PORT_RANGE;
    if (host_port < pmin || host_port >= (__u16)(pmin + prng))
        return TC_ACT_UNSPEC;

    struct vela_nat_ingress_key ik = {
        .nat_port = nat_port,
        .proto = inner_proto,
        ._pad = 0,
    };
    struct vela_nat6_ingress_val *iv = bpf_map_lookup_elem(&nat6_ingress_map, &ik);
    if (!iv)
        return TC_ACT_UNSPEC;

    __u32 orig_ip[4];
    __builtin_memcpy(orig_ip, iv->orig_ip, 16);
    __be16 orig_port = iv->orig_port;
    __u32 icmp_csum_off = l4_off + offsetof(struct vela_icmp_echo_hdr, checksum);

    __u8 new_hlim = old_hlim - 1;
    if (bpf_skb_store_bytes(skb, ip_off + offsetof(struct ipv6hdr, hop_limit), &new_hlim, 1, 0) < 0)
        return TC_ACT_UNSPEC;

#pragma unroll
    for (int i = 0; i < 4; i++) {
        if (outer_dst_ip[i] != orig_ip[i]) {
            // Update outer ICMPv6 pseudo-header contribution + embedded inner IPv6 saddr body contribution.
            if (bpf_l4_csum_replace(skb, icmp_csum_off, outer_dst_ip[i], orig_ip[i], BPF_F_PSEUDO_HDR | 4) < 0)
                return TC_ACT_UNSPEC;
            if (bpf_l4_csum_replace(skb, icmp_csum_off, outer_dst_ip[i], orig_ip[i], 4) < 0)
                return TC_ACT_UNSPEC;
        }
    }
    if (bpf_skb_store_bytes(skb, ip_off + offsetof(struct ipv6hdr, daddr), orig_ip, 16, 0) < 0)
        return TC_ACT_UNSPEC;
    if (bpf_skb_store_bytes(skb, inner_ip_off + offsetof(struct ipv6hdr, saddr), orig_ip, 16, 0) < 0)
        return TC_ACT_UNSPEC;

    if (nat_port != orig_port) {
        if (bpf_l4_csum_replace(skb, icmp_csum_off, nat_port, orig_port, 2) < 0)
            return TC_ACT_UNSPEC;
        if (bpf_skb_store_bytes(skb, inner_l4_off + inner_port_off, &orig_port, 2, 0) < 0)
            return TC_ACT_UNSPEC;
    }

    struct vela_tc_nat_stats *st = get_nat_stats();
    if (st) {
        st->icmp_err_pkts++;
        st->ingress_v6_pkts++;
        st->ingress_v6_bytes += skb->len;
    }
    if (to_l2_wan)
        return redirect_l3_to_l2_v6(skb, cfg, orig_ip);
    return bpf_redirect(cfg->tun_ifindex, 0);
}

// ---------------------------------------------------------------------------
// Core SNAT and DNAT routines shared symmetrically by Exit-Node & Client-GW
// ---------------------------------------------------------------------------

static __always_inline int do_snat_v4(
    struct __sk_buff *skb,
    const struct vela_tc_nat_cfg *cfg,
    __u32 ip_off,
    __be32 new_src_ip,
    int to_l2_wan
) {
    void *data = (void *)(long)skb->data;
    void *data_end = (void *)(long)skb->data_end;
    struct iphdr *iph = data + ip_off;
    if ((void *)(iph + 1) > data_end)
        return TC_ACT_UNSPEC;
    if (iph->version != 4 || iph->ihl < 5)
        return TC_ACT_UNSPEC;
    if (iph->frag_off & bpf_htons(0x3fff))
        return TC_ACT_UNSPEC;
    if (iph->ttl <= 1)
        return TC_ACT_UNSPEC;

    __be32 src_ip = iph->saddr;
    __be32 dst_ip = iph->daddr;
    if (cfg->mode == VELA_TC_NAT_MODE_CLIENT_GW) {
        if (dst_ip == cfg->wan_ipv4 || dst_ip == cfg->tun_ipv4 || v4_is_private_or_special(dst_ip))
            return TC_ACT_UNSPEC;
        if (cfg->wan_mask_v4 != 0 && (dst_ip & cfg->wan_mask_v4) == cfg->wan_net_v4)
            return TC_ACT_UNSPEC;
        struct vela_lpm_key_v4 bkey = { .prefixlen = 32, .addr = dst_ip };
        if (bpf_map_lookup_elem(&direct_bypass_v4, &bkey)) {
            struct vela_tc_nat_stats *st = get_nat_stats();
            if (st) st->direct_bypass_pkts++;
            return TC_ACT_UNSPEC;
        }
    } else {
        if (dst_ip == cfg->tun_ipv4 || dst_ip == cfg->wan_ipv4 || v4_is_special(dst_ip))
            return TC_ACT_UNSPEC;
    }

    __u8 proto = iph->protocol;
    __u8 old_ttl = iph->ttl;
    __u32 l4_off = ip_off + (__u32)iph->ihl * 4;
    __be16 orig_port = 0;
    __u32 port_field_off = 0;
    __u8 is_syn = 0;
    __u8 is_closing = 0;
    __u8 tcp_doff = 0;

    if (proto == IPPROTO_TCP) {
        struct tcphdr *th = data + l4_off;
        if ((void *)(th + 1) > data_end)
            return TC_ACT_UNSPEC;
        orig_port = th->source;
        port_field_off = offsetof(struct tcphdr, source);
        is_syn = th->syn;
        is_closing = th->fin || th->rst;
        tcp_doff = th->doff;
    } else if (proto == IPPROTO_UDP) {
        struct udphdr *uh = data + l4_off;
        if ((void *)(uh + 1) > data_end)
            return TC_ACT_UNSPEC;
        orig_port = uh->source;
        port_field_off = offsetof(struct udphdr, source);
    } else if (proto == IPPROTO_ICMP) {
        struct vela_icmp_echo_hdr *ih = data + l4_off;
        if ((void *)(ih + 1) > data_end)
            return TC_ACT_UNSPEC;
        if (ih->type != VELA_ICMP_ECHO && ih->type != VELA_ICMP_ECHOREPLY)
            return TC_ACT_UNSPEC;
        orig_port = ih->id;
        port_field_off = offsetof(struct vela_icmp_echo_hdr, id);
    } else {
        return TC_ACT_UNSPEC;
    }

    __u64 now = bpf_ktime_get_ns();
    __be16 nat_port = alloc_or_get_nat4(cfg, src_ip, orig_port, proto, now, is_syn, is_closing);
    if (!nat_port) {
        struct vela_tc_nat_stats *st = get_nat_stats();
        if (st) st->alloc_fail_pkts++;
        return TC_ACT_UNSPEC;
    }

    if (rewrite_v4_addr_and_port(
            skb, ip_off, l4_off, proto, old_ttl,
            offsetof(struct iphdr, saddr), src_ip, new_src_ip,
            port_field_off, orig_port, nat_port) < 0)
        return TC_ACT_UNSPEC;

    if (proto == IPPROTO_TCP && is_syn) {
        __u16 mtu = cfg->tun_mtu ? cfg->tun_mtu : 1380;
        if (mtu > 40)
            clamp_tcp_syn_mss(skb, l4_off, tcp_doff, mtu - 40);
    }

    struct vela_tc_nat_stats *st = get_nat_stats();
    if (st) {
        st->egress_v4_pkts++;
        st->egress_v4_bytes += skb->len;
    }

    if (to_l2_wan)
        return redirect_l3_to_l2_v4(skb, cfg, dst_ip);
    return bpf_redirect(cfg->tun_ifindex, 0);
}

static __always_inline int do_snat_v6(
    struct __sk_buff *skb,
    const struct vela_tc_nat_cfg *cfg,
    __u32 ip_off,
    const __u32 new_src_ip[4],
    int to_l2_wan
) {
    void *data = (void *)(long)skb->data;
    void *data_end = (void *)(long)skb->data_end;
    struct ipv6hdr *ip6 = data + ip_off;
    if ((void *)(ip6 + 1) > data_end)
        return TC_ACT_UNSPEC;
    if (ip6->hop_limit <= 1)
        return TC_ACT_UNSPEC;

    __u32 src_ip[4];
    __u32 dst_ip[4];
    __builtin_memcpy(src_ip, &ip6->saddr, 16);
    __builtin_memcpy(dst_ip, &ip6->daddr, 16);
    if (cfg->mode == VELA_TC_NAT_MODE_CLIENT_GW) {
        if (v6_eq(dst_ip, cfg->wan_ipv6) || v6_eq(dst_ip, cfg->tun_ipv6) ||
            v6_is_private_or_special(dst_ip) || v6_is_on_link(cfg, dst_ip))
            return TC_ACT_UNSPEC;
        struct vela_lpm_key_v6 bkey6 = { .prefixlen = 128 };
        __builtin_memcpy(bkey6.addr, dst_ip, 16);
        if (bpf_map_lookup_elem(&direct_bypass_v6, &bkey6)) {
            struct vela_tc_nat_stats *st = get_nat_stats();
            if (st) st->direct_bypass_pkts++;
            return TC_ACT_UNSPEC;
        }
    } else {
        if (v6_eq(dst_ip, cfg->tun_ipv6) || v6_eq(dst_ip, cfg->wan_ipv6) || v6_is_special(dst_ip))
            return TC_ACT_UNSPEC;
    }

    __u8 proto = ip6->nexthdr;
    __u8 old_hlim = ip6->hop_limit;
    __u32 l4_off = ip_off + sizeof(struct ipv6hdr);
    __be16 orig_port = 0;
    __u32 port_field_off = 0;
    __u8 is_syn = 0;
    __u8 is_closing = 0;
    __u8 tcp_doff = 0;

    if (proto == IPPROTO_TCP) {
        struct tcphdr *th = data + l4_off;
        if ((void *)(th + 1) > data_end)
            return TC_ACT_UNSPEC;
        orig_port = th->source;
        port_field_off = offsetof(struct tcphdr, source);
        is_syn = th->syn;
        is_closing = th->fin || th->rst;
        tcp_doff = th->doff;
    } else if (proto == IPPROTO_UDP) {
        struct udphdr *uh = data + l4_off;
        if ((void *)(uh + 1) > data_end)
            return TC_ACT_UNSPEC;
        orig_port = uh->source;
        port_field_off = offsetof(struct udphdr, source);
    } else if (proto == IPPROTO_ICMPV6) {
        struct vela_icmp_echo_hdr *ih = data + l4_off;
        if ((void *)(ih + 1) > data_end)
            return TC_ACT_UNSPEC;
        if (ih->type != VELA_ICMPV6_ECHO_REQUEST && ih->type != VELA_ICMPV6_ECHO_REPLY)
            return TC_ACT_UNSPEC;
        orig_port = ih->id;
        port_field_off = offsetof(struct vela_icmp_echo_hdr, id);
    } else {
        return TC_ACT_UNSPEC;
    }

    __u64 now = bpf_ktime_get_ns();
    __be16 nat_port = alloc_or_get_nat6(cfg, src_ip, orig_port, proto, now, is_syn, is_closing);
    if (!nat_port) {
        struct vela_tc_nat_stats *st = get_nat_stats();
        if (st) st->alloc_fail_pkts++;
        return TC_ACT_UNSPEC;
    }

    if (rewrite_v6_addr_and_port(
            skb, ip_off, l4_off, proto, old_hlim,
            offsetof(struct ipv6hdr, saddr), src_ip, new_src_ip,
            port_field_off, orig_port, nat_port) < 0)
        return TC_ACT_UNSPEC;

    if (proto == IPPROTO_TCP && is_syn) {
        __u16 mtu = cfg->tun_mtu ? cfg->tun_mtu : 1380;
        if (mtu > 60)
            clamp_tcp_syn_mss(skb, l4_off, tcp_doff, mtu - 60);
    }

    struct vela_tc_nat_stats *st = get_nat_stats();
    if (st) {
        st->egress_v6_pkts++;
        st->egress_v6_bytes += skb->len;
    }

    if (to_l2_wan)
        return redirect_l3_to_l2_v6(skb, cfg, dst_ip);
    return bpf_redirect(cfg->tun_ifindex, 0);
}

static __always_inline int do_dnat_v4(
    struct __sk_buff *skb,
    const struct vela_tc_nat_cfg *cfg,
    __u32 ip_off,
    __be32 expected_dst_ip,
    int to_l2_wan
) {
    void *data = (void *)(long)skb->data;
    void *data_end = (void *)(long)skb->data_end;
    struct iphdr *iph = data + ip_off;
    if ((void *)(iph + 1) > data_end)
        return TC_ACT_UNSPEC;
    if (iph->version != 4 || iph->ihl < 5)
        return TC_ACT_UNSPEC;
    if (iph->daddr != expected_dst_ip)
        return TC_ACT_UNSPEC;
    if (iph->frag_off & bpf_htons(0x3fff))
        return TC_ACT_UNSPEC;
    if (iph->ttl <= 1)
        return TC_ACT_UNSPEC;

    __u8 proto = iph->protocol;
    __u8 old_ttl = iph->ttl;
    __u32 l4_off = ip_off + (__u32)iph->ihl * 4;
    __be16 dst_port = 0;
    __u32 port_field_off = 0;
    __u8 is_syn = 0;
    __u8 is_closing = 0;
    __u8 tcp_doff = 0;

    if (proto == IPPROTO_TCP) {
        struct tcphdr *th = data + l4_off;
        if ((void *)(th + 1) > data_end)
            return TC_ACT_UNSPEC;
        dst_port = th->dest;
        port_field_off = offsetof(struct tcphdr, dest);
        is_syn = th->syn;
        is_closing = th->fin || th->rst;
        tcp_doff = th->doff;
    } else if (proto == IPPROTO_UDP) {
        struct udphdr *uh = data + l4_off;
        if ((void *)(uh + 1) > data_end)
            return TC_ACT_UNSPEC;
        dst_port = uh->dest;
        port_field_off = offsetof(struct udphdr, dest);
    } else if (proto == IPPROTO_ICMP) {
        struct vela_icmp_echo_hdr *ih = data + l4_off;
        if ((void *)(ih + 1) > data_end)
            return TC_ACT_UNSPEC;
        if (ih->type == VELA_ICMP_DEST_UNREACH || ih->type == VELA_ICMP_TIME_EXCEEDED) {
            return handle_icmp4_error(skb, cfg, ip_off, l4_off, old_ttl, expected_dst_ip, to_l2_wan);
        }
        if (ih->type != VELA_ICMP_ECHOREPLY && ih->type != VELA_ICMP_ECHO)
            return TC_ACT_UNSPEC;
        dst_port = ih->id;
        port_field_off = offsetof(struct vela_icmp_echo_hdr, id);
    } else {
        return TC_ACT_UNSPEC;
    }

    __u16 host_port = bpf_ntohs(dst_port);
    __u16 pmin = cfg->port_min ? cfg->port_min : VELA_TC_NAT_PORT_MIN;
    __u16 prng = cfg->port_range ? cfg->port_range : VELA_TC_NAT_PORT_RANGE;
    if (host_port < pmin || host_port >= (__u16)(pmin + prng))
        return TC_ACT_UNSPEC;

    struct vela_nat_ingress_key ik = {
        .nat_port = dst_port,
        .proto = proto,
        ._pad = 0,
    };
    struct vela_nat4_ingress_val *iv = bpf_map_lookup_elem(&nat4_ingress_map, &ik);
    if (!iv) {
        struct vela_tc_nat_stats *st = get_nat_stats();
        if (st) st->pass_host_pkts++;
        return TC_ACT_UNSPEC;
    }
    __u64 now = bpf_ktime_get_ns();
    if (now > iv->last_seen_ns && (now - iv->last_seen_ns) > entry_ttl_ns(proto, iv->closing))
        return TC_ACT_UNSPEC;
    if (now > iv->last_seen_ns && (now - iv->last_seen_ns) > 1000000000ULL)
        iv->last_seen_ns = now;
    if (is_closing && !iv->closing)
        iv->closing = 1;
    __be32 orig_ip = iv->orig_ip;
    __be16 orig_port = iv->orig_port;

    if (rewrite_v4_addr_and_port(
            skb, ip_off, l4_off, proto, old_ttl,
            offsetof(struct iphdr, daddr), expected_dst_ip, orig_ip,
            port_field_off, dst_port, orig_port) < 0)
        return TC_ACT_UNSPEC;

    if (proto == IPPROTO_TCP && is_syn) {
        __u16 mtu = cfg->tun_mtu ? cfg->tun_mtu : 1380;
        if (mtu > 40)
            clamp_tcp_syn_mss(skb, l4_off, tcp_doff, mtu - 40);
    }

    struct vela_tc_nat_stats *st = get_nat_stats();
    if (st) {
        st->ingress_v4_pkts++;
        st->ingress_v4_bytes += skb->len;
    }

    if (to_l2_wan)
        return redirect_l3_to_l2_v4(skb, cfg, orig_ip);
    return bpf_redirect(cfg->tun_ifindex, 0);
}

static __always_inline int do_dnat_v6(
    struct __sk_buff *skb,
    const struct vela_tc_nat_cfg *cfg,
    __u32 ip_off,
    const __u32 expected_dst_ip[4],
    int to_l2_wan
) {
    void *data = (void *)(long)skb->data;
    void *data_end = (void *)(long)skb->data_end;
    struct ipv6hdr *ip6 = data + ip_off;
    if ((void *)(ip6 + 1) > data_end)
        return TC_ACT_UNSPEC;
    if (ip6->hop_limit <= 1)
        return TC_ACT_UNSPEC;

    __u32 dst_ip[4];
    __builtin_memcpy(dst_ip, &ip6->daddr, 16);
    if (!v6_eq(dst_ip, expected_dst_ip))
        return TC_ACT_UNSPEC;

    __u8 proto = ip6->nexthdr;
    __u8 old_hlim = ip6->hop_limit;
    __u32 l4_off = ip_off + sizeof(struct ipv6hdr);
    __be16 dst_port = 0;
    __u32 port_field_off = 0;
    __u8 is_syn = 0;
    __u8 is_closing = 0;
    __u8 tcp_doff = 0;

    if (proto == IPPROTO_TCP) {
        struct tcphdr *th = data + l4_off;
        if ((void *)(th + 1) > data_end)
            return TC_ACT_UNSPEC;
        dst_port = th->dest;
        port_field_off = offsetof(struct tcphdr, dest);
        is_syn = th->syn;
        is_closing = th->fin || th->rst;
        tcp_doff = th->doff;
    } else if (proto == IPPROTO_UDP) {
        struct udphdr *uh = data + l4_off;
        if ((void *)(uh + 1) > data_end)
            return TC_ACT_UNSPEC;
        dst_port = uh->dest;
        port_field_off = offsetof(struct udphdr, dest);
    } else if (proto == IPPROTO_ICMPV6) {
        struct vela_icmp_echo_hdr *ih = data + l4_off;
        if ((void *)(ih + 1) > data_end)
            return TC_ACT_UNSPEC;
        if (ih->type == VELA_ICMPV6_DEST_UNREACH ||
            ih->type == VELA_ICMPV6_PKT_TOOBIG ||
            ih->type == VELA_ICMPV6_TIME_EXCEEDED) {
            return handle_icmp6_error(skb, cfg, ip_off, l4_off, old_hlim, expected_dst_ip, to_l2_wan);
        }
        if (ih->type != VELA_ICMPV6_ECHO_REPLY && ih->type != VELA_ICMPV6_ECHO_REQUEST)
            return TC_ACT_UNSPEC;
        dst_port = ih->id;
        port_field_off = offsetof(struct vela_icmp_echo_hdr, id);
    } else {
        return TC_ACT_UNSPEC;
    }

    __u16 host_port = bpf_ntohs(dst_port);
    __u16 pmin = cfg->port_min ? cfg->port_min : VELA_TC_NAT_PORT_MIN;
    __u16 prng = cfg->port_range ? cfg->port_range : VELA_TC_NAT_PORT_RANGE;
    if (host_port < pmin || host_port >= (__u16)(pmin + prng))
        return TC_ACT_UNSPEC;

    struct vela_nat_ingress_key ik = {
        .nat_port = dst_port,
        .proto = proto,
        ._pad = 0,
    };
    struct vela_nat6_ingress_val *iv = bpf_map_lookup_elem(&nat6_ingress_map, &ik);
    if (!iv) {
        struct vela_tc_nat_stats *st = get_nat_stats();
        if (st) st->pass_host_pkts++;
        return TC_ACT_UNSPEC;
    }
    __u64 now = bpf_ktime_get_ns();
    if (now > iv->last_seen_ns && (now - iv->last_seen_ns) > entry_ttl_ns(proto, iv->closing))
        return TC_ACT_UNSPEC;
    if (now > iv->last_seen_ns && (now - iv->last_seen_ns) > 1000000000ULL)
        iv->last_seen_ns = now;
    if (is_closing && !iv->closing)
        iv->closing = 1;
    __u32 orig_ip[4];
    __builtin_memcpy(orig_ip, iv->orig_ip, 16);
    __be16 orig_port = iv->orig_port;

    if (rewrite_v6_addr_and_port(
            skb, ip_off, l4_off, proto, old_hlim,
            offsetof(struct ipv6hdr, daddr), expected_dst_ip, orig_ip,
            port_field_off, dst_port, orig_port) < 0)
        return TC_ACT_UNSPEC;

    if (proto == IPPROTO_TCP && is_syn) {
        __u16 mtu = cfg->tun_mtu ? cfg->tun_mtu : 1380;
        if (mtu > 60)
            clamp_tcp_syn_mss(skb, l4_off, tcp_doff, mtu - 60);
    }

    struct vela_tc_nat_stats *st = get_nat_stats();
    if (st) {
        st->ingress_v6_pkts++;
        st->ingress_v6_bytes += skb->len;
    }

    if (to_l2_wan)
        return redirect_l3_to_l2_v6(skb, cfg, orig_ip);
    return bpf_redirect(cfg->tun_ifindex, 0);
}

// ---------------------------------------------------------------------------
// Program 1: L3 TUN (`vela0`) TC Ingress
//   - MODE_EXIT:      SNAT (orig_tun -> wan_ip:nat_port) -> bpf_redirect_neigh(wan)
//   - MODE_CLIENT_GW: DNAT (tun_ip:nat_port -> orig_lan) -> bpf_redirect_neigh(lan)
// ---------------------------------------------------------------------------
SEC("classifier/tun")
int vela_tc_nat_tun(struct __sk_buff *skb) {
    __u32 zero = 0;
    struct vela_tc_nat_cfg *cfg = bpf_map_lookup_elem(&nat_cfg_map, &zero);
    if (!cfg || !cfg->enabled || !cfg->wan_ifindex)
        return TC_ACT_UNSPEC;

    if (cfg->mode == VELA_TC_NAT_MODE_CLIENT_GW) {
        if (skb->protocol == bpf_htons(ETH_P_IP) && cfg->has_v4)
            return do_dnat_v4(skb, cfg, 0, cfg->tun_ipv4, 1);
        if (skb->protocol == bpf_htons(ETH_P_IPV6) && cfg->has_v6)
            return do_dnat_v6(skb, cfg, 0, cfg->tun_ipv6, 1);
        return TC_ACT_UNSPEC;
    }

    if (skb->protocol == bpf_htons(ETH_P_IP) && cfg->has_v4)
        return do_snat_v4(skb, cfg, 0, cfg->wan_ipv4, 1);
    if (skb->protocol == bpf_htons(ETH_P_IPV6) && cfg->has_v6)
        return do_snat_v6(skb, cfg, 0, cfg->wan_ipv6, 1);
    return TC_ACT_UNSPEC;
}

// ---------------------------------------------------------------------------
// Program 2: L2 Physical NIC (`ens4` WAN or `eth0` LAN) TC Ingress
//   - MODE_EXIT:      DNAT (wan_ip:nat_port -> orig_tun) -> bpf_redirect(tun)
//   - MODE_CLIENT_GW: SNAT (orig_lan -> tun_ip:nat_port) -> bpf_redirect(tun)
// ---------------------------------------------------------------------------
SEC("classifier/wan")
int vela_tc_nat_wan(struct __sk_buff *skb) {
    __u32 zero = 0;
    struct vela_tc_nat_cfg *cfg = bpf_map_lookup_elem(&nat_cfg_map, &zero);
    if (!cfg || !cfg->enabled || !cfg->tun_ifindex)
        return TC_ACT_UNSPEC;

    void *data = (void *)(long)skb->data;
    void *data_end = (void *)(long)skb->data_end;
    struct ethhdr *eth = data;
    if ((void *)(eth + 1) > data_end)
        return TC_ACT_UNSPEC;

    __u32 ip_off = sizeof(struct ethhdr);

    if (cfg->mode == VELA_TC_NAT_MODE_CLIENT_GW) {
        // Only intercept L3 transit unicast frames explicitly addressed to this gateway's MAC.
        if (skb->pkt_type != 0)
            return TC_ACT_UNSPEC;
        if (eth->h_proto == bpf_htons(ETH_P_IP) && cfg->has_v4)
            return do_snat_v4(skb, cfg, ip_off, cfg->tun_ipv4, 0);
        if (eth->h_proto == bpf_htons(ETH_P_IPV6) && cfg->has_v6)
            return do_snat_v6(skb, cfg, ip_off, cfg->tun_ipv6, 0);
        return TC_ACT_UNSPEC;
    }

    if (eth->h_proto == bpf_htons(ETH_P_IP) && cfg->has_v4)
        return do_dnat_v4(skb, cfg, ip_off, cfg->wan_ipv4, 0);
    if (eth->h_proto == bpf_htons(ETH_P_IPV6) && cfg->has_v6)
        return do_dnat_v6(skb, cfg, ip_off, cfg->wan_ipv6, 0);
    return TC_ACT_UNSPEC;
}

char _license[] SEC("license") = "GPL";
