// SPDX-License-Identifier: Apache-2.0
// Vela UDP Relay L2 TC-BPF Fast-Path (Dual-Stack IPv4 + IPv6, works on ANY NIC incl. VLAN/single-queue)

#include <linux/bpf.h>
#include <linux/if_ether.h>
#include <linux/ip.h>
#include <linux/ipv6.h>
#include <linux/in.h>
#include <linux/pkt_cls.h>
#include <linux/udp.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>

#include "xdp_relay_common.h"

struct et_udp_tunnel_hdr {
    __u32 conn_id;
    __u8  msg_type;
    __u8  padding;
    __u16 len;
} __attribute__((packed));

struct et_peer_mgr_hdr {
    __u32 from_peer_id;
    __u32 to_peer_id;
    __u8  packet_type;
    __u8  flags;
    __u8  forward_counter;
    __u8  reserved;
    __u32 len;
} __attribute__((packed));

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct et_xdp_config);
} config_map SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, ET_MAX_ROUTES);
    __type(key, __u32);
    __type(value, struct et_route_entry);
} route_map SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct et_xdp_stats);
} stats_map SEC(".maps");

static __always_inline struct et_xdp_stats *get_stats(void) {
    __u32 k = 0;
    return bpf_map_lookup_elem(&stats_map, &k);
}

static __always_inline int is_listen_port(const struct et_xdp_config *cfg, __be16 port) {
    __u32 n = cfg->num_ports;
    if (n > ET_MAX_LISTEN_PORTS)
        n = ET_MAX_LISTEN_PORTS;
#pragma clang loop unroll(full)
    for (int i = 0; i < ET_MAX_LISTEN_PORTS; i++) {
        if ((__u32)i < n && cfg->listen_ports[i] == port)
            return 1;
    }
    return 0;
}

static __always_inline int is_valid_peer_mgr_packet(
    const struct udphdr *udph,
    const struct et_udp_tunnel_hdr *uh,
    const struct et_peer_mgr_hdr *pm
) {
    if (uh->padding != 0)
        return 0;
    __u32 udp_len = bpf_ntohs(udph->len);
    __u32 expected_udp_len = sizeof(struct udphdr) + sizeof(struct et_udp_tunnel_hdr) + (__u32)uh->len;
    if (udp_len != expected_udp_len)
        return 0;
    if (uh->len < sizeof(struct et_peer_mgr_hdr))
        return 0;
    if (pm->reserved != 0)
        return 0;
    if (pm->packet_type == 0 || pm->packet_type > ET_MAX_PKT_TYPE)
        return 0;
    if (pm->from_peer_id == 0)
        return 0;
    if (pm->forward_counter == 0 || pm->forward_counter > 16)
        return 0;

    __u32 inner_len = (__u32)uh->len - sizeof(struct et_peer_mgr_hdr);
    __u32 pm_len = pm->len;
    if (pm->flags & ET_FLAG_COMPRESSED) {
        if (pm_len == 0 || pm_len > 65535 || inner_len == 0)
            return 0;
    } else if (pm->flags & ET_FLAG_ENCRYPTED) {
        if (pm_len != inner_len && pm_len + ET_AEAD_TAIL_SIZE != inner_len)
            return 0;
    } else {
        if (pm_len != inner_len)
            return 0;
    }
    return 1;
}

static __always_inline int is_fastpath_data_type(const struct et_xdp_config *cfg, __u8 ptype) {
    if (ptype == ET_PKT_DATA ||
        ptype == ET_PKT_DATA_VNET ||
        ptype == ET_PKT_FEC_SOURCE ||
        ptype == ET_PKT_FEC_REPAIR ||
        ptype == ET_PKT_FEC_FEEDBACK)
        return 1;
    if (cfg->allow_kcp && (ptype == ET_PKT_KCP_SRC || ptype == ET_PKT_KCP_DST))
        return 1;
    if (cfg->allow_quic && (ptype == ET_PKT_QUIC_SRC || ptype == ET_PKT_QUIC_DST))
        return 1;
    return 0;
}

static __always_inline __sum16 csum_fold_helper(__s64 csum) {
    __u64 c = (__u64)csum;
    c = (c & 0xffffffff) + (c >> 32);
    c = (c & 0xffff) + (c >> 16);
    c = (c & 0xffff) + (c >> 16);
    return (__sum16)~c;
}

static __always_inline void tc_learn_peer_v4(
    struct __sk_buff *skb,
    struct ethhdr *eth,
    struct iphdr *iph,
    struct udphdr *udph,
    __u32 from_peer_id,
    __u32 conn_id,
    int is_data,
    struct et_xdp_stats *st
) {
    if (from_peer_id == 0)
        return;
    struct et_route_entry *cur = bpf_map_lookup_elem(&route_map, &from_peer_id);
    if (cur && cur->valid) {
        if (cur->family == 6)
            return;
        if (cur->family == 4) {
            if (cur->conn_id != conn_id && !is_data)
                return;
            if (cur->conn_id == conn_id &&
                cur->out_ifindex == skb->ifindex &&
                cur->dst_ip.v4 == iph->saddr &&
                cur->dst_port == udph->source &&
                cur->src_ip.v4 == iph->daddr &&
                cur->src_port == udph->dest) {
                return;
            }
        }
    }

    struct et_route_entry entry = {};
    entry.conn_id = conn_id;
    entry.out_ifindex = skb->ifindex;
    entry.family = 4;
    entry.valid = 1;
    entry.src_port = udph->dest;
    entry.dst_port = udph->source;
    __builtin_memcpy(entry.src_mac, eth->h_dest, 6);
    __builtin_memcpy(entry.dst_mac, eth->h_source, 6);
    entry.src_ip.v4 = iph->daddr;
    entry.dst_ip.v4 = iph->saddr;

    bpf_map_update_elem(&route_map, &from_peer_id, &entry, BPF_ANY);
    st->learned_updates++;
}

static __always_inline void tc_learn_peer_v6(
    struct __sk_buff *skb,
    struct ethhdr *eth,
    struct ipv6hdr *ip6h,
    struct udphdr *udph,
    __u32 from_peer_id,
    __u32 conn_id,
    int is_data,
    struct et_xdp_stats *st
) {
    if (from_peer_id == 0)
        return;
    __u32 saddr[4], daddr[4];
    __builtin_memcpy(saddr, &ip6h->saddr, 16);
    __builtin_memcpy(daddr, &ip6h->daddr, 16);

    struct et_route_entry *cur = bpf_map_lookup_elem(&route_map, &from_peer_id);
    if (cur && cur->valid && cur->family == 6) {
        if (cur->conn_id != conn_id && !is_data)
            return;
        if (cur->conn_id == conn_id &&
            cur->out_ifindex == skb->ifindex &&
            cur->dst_port == udph->source &&
            cur->src_port == udph->dest &&
            cur->dst_ip.v6[0] == saddr[0] && cur->dst_ip.v6[1] == saddr[1] &&
            cur->dst_ip.v6[2] == saddr[2] && cur->dst_ip.v6[3] == saddr[3] &&
            cur->src_ip.v6[0] == daddr[0] && cur->src_ip.v6[1] == daddr[1] &&
            cur->src_ip.v6[2] == daddr[2] && cur->src_ip.v6[3] == daddr[3]) {
            return;
        }
    }

    struct et_route_entry entry = {};
    entry.conn_id = conn_id;
    entry.out_ifindex = skb->ifindex;
    entry.family = 6;
    entry.valid = 1;
    entry.src_port = udph->dest;
    entry.dst_port = udph->source;
    __builtin_memcpy(entry.src_mac, eth->h_dest, 6);
    __builtin_memcpy(entry.dst_mac, eth->h_source, 6);
    __builtin_memcpy(entry.src_ip.v6, daddr, 16);
    __builtin_memcpy(entry.dst_ip.v6, saddr, 16);

    bpf_map_update_elem(&route_map, &from_peer_id, &entry, BPF_ANY);
    st->learned_updates++;
}

static __always_inline int tc_handle_v4(struct __sk_buff *skb,
                                        struct et_xdp_config *cfg,
                                        struct et_xdp_stats *st) {
    const __u32 l3_off = sizeof(struct ethhdr);
    const __u32 l4_off = l3_off + sizeof(struct iphdr);
    const __u32 et_uh_off = l4_off + sizeof(struct udphdr);
    const __u32 et_pm_off = et_uh_off + sizeof(struct et_udp_tunnel_hdr);
    const __u32 need_len = et_pm_off + sizeof(struct et_peer_mgr_hdr);

    if (skb->len < need_len)
        return TC_ACT_OK;
    if (bpf_skb_pull_data(skb, need_len) < 0)
        return TC_ACT_OK;

    void *data = (void *)(long)skb->data;
    void *data_end = (void *)(long)skb->data_end;
    if (data + need_len > data_end)
        return TC_ACT_OK;

    struct ethhdr *eth = data;
    struct iphdr *iph = data + l3_off;
    struct udphdr *udph = data + l4_off;

    if (iph->ihl != 5 || iph->protocol != IPPROTO_UDP)
        return TC_ACT_OK;
    if (iph->frag_off & bpf_htons(0x3FFF))
        return TC_ACT_OK;

    if (!is_listen_port(cfg, udph->dest)) {
        st->pass_non_et++;
        return TC_ACT_OK;
    }

    struct et_udp_tunnel_hdr *uh = data + et_uh_off;
    if (uh->msg_type != ET_UDP_MSG_DATA) {
        st->pass_ctrl++;
        return TC_ACT_OK;
    }

    struct et_peer_mgr_hdr *pm = data + et_pm_off;
    if (pm->packet_type & ET_FEC_KIND_MASK) {
        st->pass_fec++;
        return TC_ACT_OK;
    }
    if (!is_valid_peer_mgr_packet(udph, uh, pm)) {
        st->pass_ctrl++;
        return TC_ACT_OK;
    }

    __u32 from_peer_id = pm->from_peer_id;
    __u32 to_peer_id = pm->to_peer_id;

    if (cfg->auto_learn && pm->forward_counter <= 1 &&
        from_peer_id != cfg->my_peer_id &&
        pm->packet_type != ET_PKT_PONG) {
        tc_learn_peer_v4(skb, eth, iph, udph, from_peer_id, uh->conn_id,
                         is_fastpath_data_type(cfg, pm->packet_type), st);
    }

    if (!cfg->enabled) {
        st->pass_disabled++;
        return TC_ACT_OK;
    }
    if (to_peer_id == 0 || to_peer_id == cfg->my_peer_id) {
        st->pass_local++;
        return TC_ACT_OK;
    }
    if (!is_fastpath_data_type(cfg, pm->packet_type)) {
        st->pass_ctrl++;
        return TC_ACT_OK;
    }
    if (pm->forward_counter > ET_MAX_FORWARD_COUNTER) {
        st->drop_hoplimit++;
        return cfg->drop_on_hoplimit ? TC_ACT_SHOT : TC_ACT_OK;
    }

    struct et_route_entry *rt = bpf_map_lookup_elem(&route_map, &to_peer_id);
    if (!rt || !rt->valid) {
        st->pass_miss++;
        return TC_ACT_OK;
    }
    if (rt->family == 6) {
        if (udph->check == 0) {
            st->pass_family_mismatch++;
            return TC_ACT_OK;
        }
        __u16 udp_len = bpf_ntohs(udph->len);
        if (cfg->max_v6_udp_len == 0 || udp_len > cfg->max_v6_udp_len) {
            st->pass_family_mismatch++;
            return TC_ACT_OK;
        }

        struct et_route_entry route = *rt;
        __be32 old_s = iph->saddr;
        __be32 old_d = iph->daddr;
        __be16 old_sp = udph->source;
        __be16 old_dp = udph->dest;
        __u32 old_conn = uh->conn_id;
        __u32 new_conn = route.conn_id;

        __u32 old_pmw = 0, new_pmw = 0;
        __builtin_memcpy(&old_pmw, &pm->packet_type, 4);
        __u8 new_flags = pm->flags;
        __u8 new_fc = pm->forward_counter;
        if (new_fc > 2 && (new_flags & ET_FLAG_LATENCY_FIRST))
            new_flags &= ~ET_FLAG_LATENCY_FIRST;
        new_fc += 1;
        __u8 pm_bytes[4] = { pm->packet_type, new_flags, new_fc, pm->reserved };
        __builtin_memcpy(&new_pmw, pm_bytes, 4);

        if (bpf_skb_change_proto(skb, bpf_htons(ETH_P_IPV6), 0) < 0)
            goto err_tx;

        struct ethhdr new_eth = {};
        __builtin_memcpy(new_eth.h_dest, route.dst_mac, 6);
        __builtin_memcpy(new_eth.h_source, route.src_mac, 6);
        new_eth.h_proto = bpf_htons(ETH_P_IPV6);

        struct ipv6hdr new_ip6 = {};
        new_ip6.version = 6;
        new_ip6.payload_len = bpf_htons(udp_len);
        new_ip6.nexthdr = IPPROTO_UDP;
        new_ip6.hop_limit = 64;
        __builtin_memcpy(&new_ip6.saddr, route.src_ip.v6, 16);
        __builtin_memcpy(&new_ip6.daddr, route.dst_ip.v6, 16);

        const __u32 l4_off_v6 = l3_off + sizeof(struct ipv6hdr);
        const __u32 et_uh_off_v6 = l4_off_v6 + sizeof(struct udphdr);
        const __u32 et_pm_off_v6 = et_uh_off_v6 + sizeof(struct et_udp_tunnel_hdr);
        const __u32 csum_off_v6 = l4_off_v6 + offsetof(struct udphdr, check);
        const __u64 l4_flags = BPF_F_MARK_MANGLED_0;

        if (bpf_skb_store_bytes(skb, 0, &new_eth, sizeof(new_eth), 0) < 0 ||
            bpf_skb_store_bytes(skb, l3_off, &new_ip6, sizeof(new_ip6), 0) < 0 ||
            bpf_skb_store_bytes(skb, l4_off_v6 + offsetof(struct udphdr, source), &route.src_port, 2, 0) < 0 ||
            bpf_skb_store_bytes(skb, l4_off_v6 + offsetof(struct udphdr, dest), &route.dst_port, 2, 0) < 0 ||
            bpf_skb_store_bytes(skb, et_uh_off_v6 + offsetof(struct et_udp_tunnel_hdr, conn_id), &new_conn, 4, 0) < 0 ||
            bpf_skb_store_bytes(skb, et_pm_off_v6 + offsetof(struct et_peer_mgr_hdr, packet_type), &new_pmw, 4, 0) < 0)
            goto err_tx;

        __s64 pseudo_diff = bpf_csum_diff(&old_s, 4, route.src_ip.v6, 16, 0);
        if (pseudo_diff < 0)
            goto err_tx;
        pseudo_diff = bpf_csum_diff(&old_d, 4, route.dst_ip.v6, 16, (__wsum)pseudo_diff);
        if (pseudo_diff < 0)
            goto err_tx;

        if (bpf_l4_csum_replace(skb, csum_off_v6, 0, (__u64)(__u32)pseudo_diff,
                                l4_flags | BPF_F_PSEUDO_HDR) < 0 ||
            bpf_l4_csum_replace(skb, csum_off_v6, old_sp, route.src_port, l4_flags | 2) < 0 ||
            bpf_l4_csum_replace(skb, csum_off_v6, old_dp, route.dst_port, l4_flags | 2) < 0 ||
            bpf_l4_csum_replace(skb, csum_off_v6, old_conn, new_conn, l4_flags | 4) < 0 ||
            bpf_l4_csum_replace(skb, csum_off_v6, old_pmw, new_pmw, l4_flags | 4) < 0)
            goto err_tx;

        st->fwd_v6_pkts++;
        st->fwd_v6_bytes += sizeof(struct ethhdr) + sizeof(struct ipv6hdr) + (__u64)udp_len;

        int act = bpf_redirect(route.out_ifindex, 0);
        if (act != TC_ACT_REDIRECT)
            st->tx_errors++;
        return act;
    }
    if (rt->family != 4) {
        st->pass_family_mismatch++;
        return TC_ACT_OK;
    }

    struct et_route_entry route = *rt;
    __be32 old_s = iph->saddr;
    __be32 old_d = iph->daddr;
    __u8 old_ttl = iph->ttl;
    __u8 new_ttl = 64;
    __be16 old_sp = udph->source;
    __be16 old_dp = udph->dest;
    __u16 old_udp_csum = udph->check;
    __u32 old_conn = uh->conn_id;
    __u32 new_conn = route.conn_id;

    __u32 old_pmw = 0, new_pmw = 0;
    __builtin_memcpy(&old_pmw, &pm->packet_type, 4);
    __u8 new_flags = pm->flags;
    __u8 new_fc = pm->forward_counter;
    if (new_fc > 2 && (new_flags & ET_FLAG_LATENCY_FIRST))
        new_flags &= ~ET_FLAG_LATENCY_FIRST;
    new_fc += 1;
    __u8 pm_bytes[4] = { pm->packet_type, new_flags, new_fc, pm->reserved };
    __builtin_memcpy(&new_pmw, pm_bytes, 4);

    __u32 pkt_len = skb->len;
    const __u32 l3_csum_off = l3_off + offsetof(struct iphdr, check);
    const __u32 csum_off = l4_off + offsetof(struct udphdr, check);
    const __u64 l4_flags = BPF_F_MARK_MANGLED_0;

    if (bpf_skb_store_bytes(skb, 0, route.dst_mac, 6, 0) < 0 ||
        bpf_skb_store_bytes(skb, 6, route.src_mac, 6, 0) < 0 ||
        bpf_skb_store_bytes(skb, l3_off + offsetof(struct iphdr, saddr), &route.src_ip.v4, 4, 0) < 0 ||
        bpf_skb_store_bytes(skb, l3_off + offsetof(struct iphdr, daddr), &route.dst_ip.v4, 4, 0) < 0 ||
        bpf_skb_store_bytes(skb, l3_off + offsetof(struct iphdr, ttl), &new_ttl, 1, 0) < 0 ||
        bpf_skb_store_bytes(skb, l4_off + offsetof(struct udphdr, source), &route.src_port, 2, 0) < 0 ||
        bpf_skb_store_bytes(skb, l4_off + offsetof(struct udphdr, dest), &route.dst_port, 2, 0) < 0 ||
        bpf_skb_store_bytes(skb, et_uh_off + offsetof(struct et_udp_tunnel_hdr, conn_id), &new_conn, 4, 0) < 0 ||
        bpf_skb_store_bytes(skb, et_pm_off + offsetof(struct et_peer_mgr_hdr, packet_type), &new_pmw, 4, 0) < 0)
        goto err_tx;

    bpf_l3_csum_replace(skb, l3_csum_off, old_s, route.src_ip.v4, 4);
    bpf_l3_csum_replace(skb, l3_csum_off, old_d, route.dst_ip.v4, 4);
    bpf_l3_csum_replace(skb, l3_csum_off, bpf_htons((__u16)old_ttl << 8),
                        bpf_htons((__u16)new_ttl << 8), 2);

    if (old_udp_csum != 0) {
        bpf_l4_csum_replace(skb, csum_off, old_s, route.src_ip.v4, l4_flags | BPF_F_PSEUDO_HDR | 4);
        bpf_l4_csum_replace(skb, csum_off, old_d, route.dst_ip.v4, l4_flags | BPF_F_PSEUDO_HDR | 4);
        bpf_l4_csum_replace(skb, csum_off, old_sp, route.src_port, l4_flags | 2);
        bpf_l4_csum_replace(skb, csum_off, old_dp, route.dst_port, l4_flags | 2);
        bpf_l4_csum_replace(skb, csum_off, old_conn, new_conn, l4_flags | 4);
        bpf_l4_csum_replace(skb, csum_off, old_pmw, new_pmw, l4_flags | 4);
    }

    st->fwd_v4_pkts++;
    st->fwd_v4_bytes += pkt_len;

    int act = bpf_redirect(route.out_ifindex, 0);
    if (act != TC_ACT_REDIRECT)
        st->tx_errors++;
    return act;

err_tx:
    st->tx_errors++;
    return TC_ACT_OK;
}

static __always_inline int tc_handle_v6(struct __sk_buff *skb,
                                        struct et_xdp_config *cfg,
                                        struct et_xdp_stats *st) {
    const __u32 l3_off = sizeof(struct ethhdr);
    const __u32 l4_off = l3_off + sizeof(struct ipv6hdr);
    const __u32 et_uh_off = l4_off + sizeof(struct udphdr);
    const __u32 et_pm_off = et_uh_off + sizeof(struct et_udp_tunnel_hdr);
    const __u32 need_len = et_pm_off + sizeof(struct et_peer_mgr_hdr);

    if (skb->len < need_len)
        return TC_ACT_OK;
    if (bpf_skb_pull_data(skb, need_len) < 0)
        return TC_ACT_OK;

    void *data = (void *)(long)skb->data;
    void *data_end = (void *)(long)skb->data_end;
    if (data + need_len > data_end)
        return TC_ACT_OK;

    struct ethhdr *eth = data;
    struct ipv6hdr *ip6h = data + l3_off;
    struct udphdr *udph = data + l4_off;

    if (ip6h->nexthdr != IPPROTO_UDP)
        return TC_ACT_OK;

    if (!is_listen_port(cfg, udph->dest)) {
        st->pass_non_et++;
        return TC_ACT_OK;
    }

    struct et_udp_tunnel_hdr *uh = data + et_uh_off;
    if (uh->msg_type != ET_UDP_MSG_DATA) {
        st->pass_ctrl++;
        return TC_ACT_OK;
    }

    struct et_peer_mgr_hdr *pm = data + et_pm_off;
    if (pm->packet_type & ET_FEC_KIND_MASK) {
        st->pass_fec++;
        return TC_ACT_OK;
    }
    if (!is_valid_peer_mgr_packet(udph, uh, pm)) {
        st->pass_ctrl++;
        return TC_ACT_OK;
    }

    __u32 from_peer_id = pm->from_peer_id;
    __u32 to_peer_id = pm->to_peer_id;

    if (cfg->auto_learn && pm->forward_counter <= 1 &&
        from_peer_id != cfg->my_peer_id &&
        pm->packet_type != ET_PKT_PONG) {
        tc_learn_peer_v6(skb, eth, ip6h, udph, from_peer_id, uh->conn_id,
                         is_fastpath_data_type(cfg, pm->packet_type), st);
    }

    if (!cfg->enabled) {
        st->pass_disabled++;
        return TC_ACT_OK;
    }
    if (to_peer_id == 0 || to_peer_id == cfg->my_peer_id) {
        st->pass_local++;
        return TC_ACT_OK;
    }
    if (!is_fastpath_data_type(cfg, pm->packet_type)) {
        st->pass_ctrl++;
        return TC_ACT_OK;
    }
    if (pm->forward_counter > ET_MAX_FORWARD_COUNTER) {
        st->drop_hoplimit++;
        return cfg->drop_on_hoplimit ? TC_ACT_SHOT : TC_ACT_OK;
    }

    struct et_route_entry *rt = bpf_map_lookup_elem(&route_map, &to_peer_id);
    if (!rt || !rt->valid) {
        st->pass_miss++;
        return TC_ACT_OK;
    }
    if (rt->family == 4) {
        __u16 udp_len = bpf_ntohs(udph->len);
        if (udp_len > 65535 - sizeof(struct iphdr)) {
            st->pass_family_mismatch++;
            return TC_ACT_OK;
        }

        struct et_route_entry route = *rt;
        __u32 old_s[4], old_d[4];
        __builtin_memcpy(old_s, &ip6h->saddr, 16);
        __builtin_memcpy(old_d, &ip6h->daddr, 16);
        __be16 old_sp = udph->source;
        __be16 old_dp = udph->dest;
        __u32 old_conn = uh->conn_id;
        __u32 new_conn = route.conn_id;

        __u32 old_pmw = 0, new_pmw = 0;
        __builtin_memcpy(&old_pmw, &pm->packet_type, 4);
        __u8 new_flags = pm->flags;
        __u8 new_fc = pm->forward_counter;
        if (new_fc > 2 && (new_flags & ET_FLAG_LATENCY_FIRST))
            new_flags &= ~ET_FLAG_LATENCY_FIRST;
        new_fc += 1;
        __u8 pm_bytes[4] = { pm->packet_type, new_flags, new_fc, pm->reserved };
        __builtin_memcpy(&new_pmw, pm_bytes, 4);

        if (bpf_skb_change_proto(skb, bpf_htons(ETH_P_IP), 0) < 0)
            goto err_tx;

        struct ethhdr new_eth = {};
        __builtin_memcpy(new_eth.h_dest, route.dst_mac, 6);
        __builtin_memcpy(new_eth.h_source, route.src_mac, 6);
        new_eth.h_proto = bpf_htons(ETH_P_IP);

        struct iphdr new_ip = {};
        new_ip.version = 4;
        new_ip.ihl = 5;
        new_ip.tos = 0;
        new_ip.tot_len = bpf_htons((__u16)(sizeof(struct iphdr) + udp_len));
        new_ip.id = 0;
        new_ip.frag_off = bpf_htons(0x4000);
        new_ip.ttl = 64;
        new_ip.protocol = IPPROTO_UDP;
        new_ip.check = 0;
        new_ip.saddr = route.src_ip.v4;
        new_ip.daddr = route.dst_ip.v4;
        __s64 ip_csum = bpf_csum_diff(0, 0, (__be32 *)&new_ip, sizeof(new_ip), 0);
        if (ip_csum < 0)
            goto err_tx;
        new_ip.check = csum_fold_helper(ip_csum);

        const __u32 l4_off_v4 = l3_off + sizeof(struct iphdr);
        const __u32 et_uh_off_v4 = l4_off_v4 + sizeof(struct udphdr);
        const __u32 et_pm_off_v4 = et_uh_off_v4 + sizeof(struct et_udp_tunnel_hdr);
        const __u32 csum_off_v4 = l4_off_v4 + offsetof(struct udphdr, check);
        const __u64 l4_flags = BPF_F_MARK_MANGLED_0;

        if (bpf_skb_store_bytes(skb, 0, &new_eth, sizeof(new_eth), 0) < 0 ||
            bpf_skb_store_bytes(skb, l3_off, &new_ip, sizeof(new_ip), 0) < 0 ||
            bpf_skb_store_bytes(skb, l4_off_v4 + offsetof(struct udphdr, source), &route.src_port, 2, 0) < 0 ||
            bpf_skb_store_bytes(skb, l4_off_v4 + offsetof(struct udphdr, dest), &route.dst_port, 2, 0) < 0 ||
            bpf_skb_store_bytes(skb, et_uh_off_v4 + offsetof(struct et_udp_tunnel_hdr, conn_id), &new_conn, 4, 0) < 0 ||
            bpf_skb_store_bytes(skb, et_pm_off_v4 + offsetof(struct et_peer_mgr_hdr, packet_type), &new_pmw, 4, 0) < 0)
            goto err_tx;

        __s64 pseudo_diff = bpf_csum_diff(old_s, 16, &route.src_ip.v4, 4, 0);
        if (pseudo_diff < 0)
            goto err_tx;
        pseudo_diff = bpf_csum_diff(old_d, 16, &route.dst_ip.v4, 4, (__wsum)pseudo_diff);
        if (pseudo_diff < 0)
            goto err_tx;

        if (bpf_l4_csum_replace(skb, csum_off_v4, 0, (__u64)(__u32)pseudo_diff,
                                l4_flags | BPF_F_PSEUDO_HDR) < 0 ||
            bpf_l4_csum_replace(skb, csum_off_v4, old_sp, route.src_port, l4_flags | 2) < 0 ||
            bpf_l4_csum_replace(skb, csum_off_v4, old_dp, route.dst_port, l4_flags | 2) < 0 ||
            bpf_l4_csum_replace(skb, csum_off_v4, old_conn, new_conn, l4_flags | 4) < 0 ||
            bpf_l4_csum_replace(skb, csum_off_v4, old_pmw, new_pmw, l4_flags | 4) < 0)
            goto err_tx;

        st->fwd_v4_pkts++;
        st->fwd_v4_bytes += sizeof(struct ethhdr) + sizeof(struct iphdr) + (__u64)udp_len;

        int act = bpf_redirect(route.out_ifindex, 0);
        if (act != TC_ACT_REDIRECT)
            st->tx_errors++;
        return act;
    }
    if (rt->family != 6) {
        st->pass_family_mismatch++;
        return TC_ACT_OK;
    }

    struct et_route_entry route = *rt;
    __u32 old_s[4], old_d[4];
    __builtin_memcpy(old_s, &ip6h->saddr, 16);
    __builtin_memcpy(old_d, &ip6h->daddr, 16);
    __u8 new_hl = 64;
    __be16 old_sp = udph->source;
    __be16 old_dp = udph->dest;
    __u32 old_conn = uh->conn_id;
    __u32 new_conn = route.conn_id;

    __u32 old_pmw = 0, new_pmw = 0;
    __builtin_memcpy(&old_pmw, &pm->packet_type, 4);
    __u8 new_flags = pm->flags;
    __u8 new_fc = pm->forward_counter;
    if (new_fc > 2 && (new_flags & ET_FLAG_LATENCY_FIRST))
        new_flags &= ~ET_FLAG_LATENCY_FIRST;
    new_fc += 1;
    __u8 pm_bytes[4] = { pm->packet_type, new_flags, new_fc, pm->reserved };
    __builtin_memcpy(&new_pmw, pm_bytes, 4);

    __u32 pkt_len = skb->len;
    const __u32 csum_off = l4_off + offsetof(struct udphdr, check);
    const __u64 l4_flags = BPF_F_MARK_MANGLED_0;

    if (bpf_skb_store_bytes(skb, 0, route.dst_mac, 6, 0) < 0 ||
        bpf_skb_store_bytes(skb, 6, route.src_mac, 6, 0) < 0 ||
        bpf_skb_store_bytes(skb, l3_off + offsetof(struct ipv6hdr, saddr), route.src_ip.v6, 16, 0) < 0 ||
        bpf_skb_store_bytes(skb, l3_off + offsetof(struct ipv6hdr, daddr), route.dst_ip.v6, 16, 0) < 0 ||
        bpf_skb_store_bytes(skb, l3_off + offsetof(struct ipv6hdr, hop_limit), &new_hl, 1, 0) < 0 ||
        bpf_skb_store_bytes(skb, l4_off + offsetof(struct udphdr, source), &route.src_port, 2, 0) < 0 ||
        bpf_skb_store_bytes(skb, l4_off + offsetof(struct udphdr, dest), &route.dst_port, 2, 0) < 0 ||
        bpf_skb_store_bytes(skb, et_uh_off + offsetof(struct et_udp_tunnel_hdr, conn_id), &new_conn, 4, 0) < 0 ||
        bpf_skb_store_bytes(skb, et_pm_off + offsetof(struct et_peer_mgr_hdr, packet_type), &new_pmw, 4, 0) < 0)
        goto err_tx;

#pragma unroll
    for (int i = 0; i < 4; i++) {
        bpf_l4_csum_replace(skb, csum_off, old_s[i], route.src_ip.v6[i], l4_flags | BPF_F_PSEUDO_HDR | 4);
        bpf_l4_csum_replace(skb, csum_off, old_d[i], route.dst_ip.v6[i], l4_flags | BPF_F_PSEUDO_HDR | 4);
    }
    bpf_l4_csum_replace(skb, csum_off, old_sp, route.src_port, l4_flags | 2);
    bpf_l4_csum_replace(skb, csum_off, old_dp, route.dst_port, l4_flags | 2);
    bpf_l4_csum_replace(skb, csum_off, old_conn, new_conn, l4_flags | 4);
    bpf_l4_csum_replace(skb, csum_off, old_pmw, new_pmw, l4_flags | 4);

    st->fwd_v6_pkts++;
    st->fwd_v6_bytes += pkt_len;

    int act = bpf_redirect(route.out_ifindex, 0);
    if (act != TC_ACT_REDIRECT)
        st->tx_errors++;
    return act;

err_tx:
    st->tx_errors++;
    return TC_ACT_OK;
}

SEC("tc")
int vela_tc_relay(struct __sk_buff *skb) {
    struct et_xdp_stats *st = get_stats();
    if (!st)
        return TC_ACT_OK;
    __u32 cfg_key = 0;
    struct et_xdp_config *cfg = bpf_map_lookup_elem(&config_map, &cfg_key);
    if (!cfg)
        return TC_ACT_OK;

    __u16 proto = bpf_ntohs((__be16)skb->protocol);
    if (proto == ETH_P_IP)
        return tc_handle_v4(skb, cfg, st);
    if (proto == ETH_P_IPV6)
        return tc_handle_v6(skb, cfg, st);
    return TC_ACT_OK;
}

char LICENSE[] SEC("license") = "Apache-2.0";
