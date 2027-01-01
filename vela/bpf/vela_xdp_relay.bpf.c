// SPDX-License-Identifier: Apache-2.0
// Vela UDP Relay L1 Native XDP Fast-Path (Dual-Stack IPv4 + IPv6, XDP_TX + XDP_REDIRECT)

#include <linux/bpf.h>
#include <linux/if_ether.h>
#include <linux/ip.h>
#include <linux/ipv6.h>
#include <linux/in.h>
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
    __uint(type, BPF_MAP_TYPE_DEVMAP);
    __uint(max_entries, ET_MAX_DEVMAP_ENTRIES);
    __type(key, __u32);
    __type(value, __u32);
} tx_port_map SEC(".maps");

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

static __always_inline void update_ipv4_hdr_csum(struct iphdr *iph) {
    iph->check = 0;
    __s64 csum = bpf_csum_diff(0, 0, (__be32 *)iph, sizeof(*iph), 0);
    iph->check = csum_fold_helper(csum);
}

static __always_inline void update_udp_csum_v4(
    struct udphdr *udph,
    __be32 old_saddr, __be32 new_saddr,
    __be32 old_daddr, __be32 new_daddr,
    __u32 old_ports, __u32 new_ports,
    __u32 old_conn, __u32 new_conn,
    __u32 old_pmw, __u32 new_pmw
) {
    if (udph->check == 0)
        return;

    __s64 csum = ~((__u32)udph->check) & 0xffff;
    csum = bpf_csum_diff(&old_saddr, 4, &new_saddr, 4, csum);
    csum = bpf_csum_diff(&old_daddr, 4, &new_daddr, 4, csum);
    csum = bpf_csum_diff(&old_ports, 4, &new_ports, 4, csum);
    csum = bpf_csum_diff(&old_conn, 4, &new_conn, 4, csum);
    csum = bpf_csum_diff(&old_pmw, 4, &new_pmw, 4, csum);
    __sum16 res = csum_fold_helper(csum);
    udph->check = (res == 0) ? 0xffff : res;
}

static __always_inline void update_udp_csum_v6(
    struct udphdr *udph,
    __u32 old_saddr[4], __u32 new_saddr[4],
    __u32 old_daddr[4], __u32 new_daddr[4],
    __u32 old_ports, __u32 new_ports,
    __u32 old_conn, __u32 new_conn,
    __u32 old_pmw, __u32 new_pmw
) {
    __s64 csum = ~((__u32)udph->check) & 0xffff;
    csum = bpf_csum_diff(old_saddr, 16, new_saddr, 16, csum);
    csum = bpf_csum_diff(old_daddr, 16, new_daddr, 16, csum);
    csum = bpf_csum_diff(&old_ports, 4, &new_ports, 4, csum);
    csum = bpf_csum_diff(&old_conn, 4, &new_conn, 4, csum);
    csum = bpf_csum_diff(&old_pmw, 4, &new_pmw, 4, csum);
    __sum16 res = csum_fold_helper(csum);
    udph->check = (res == 0) ? 0xffff : res;
}

static __always_inline void update_udp_csum_v4_to_v6(
    struct udphdr *udph,
    __u16 old_check,
    __be32 old_saddr, __u32 new_saddr[4],
    __be32 old_daddr, __u32 new_daddr[4],
    __u32 old_ports, __u32 new_ports,
    __u32 old_conn, __u32 new_conn,
    __u32 old_pmw, __u32 new_pmw
) {
    __s64 csum = ~((__u32)old_check) & 0xffff;
    csum = bpf_csum_diff(&old_saddr, 4, new_saddr, 16, csum);
    csum = bpf_csum_diff(&old_daddr, 4, new_daddr, 16, csum);
    csum = bpf_csum_diff(&old_ports, 4, &new_ports, 4, csum);
    csum = bpf_csum_diff(&old_conn, 4, &new_conn, 4, csum);
    csum = bpf_csum_diff(&old_pmw, 4, &new_pmw, 4, csum);
    __sum16 res = csum_fold_helper(csum);
    udph->check = (res == 0) ? 0xffff : res;
}

static __always_inline void update_udp_csum_v6_to_v4(
    struct udphdr *udph,
    __u16 old_check,
    __u32 old_saddr[4], __be32 new_saddr,
    __u32 old_daddr[4], __be32 new_daddr,
    __u32 old_ports, __u32 new_ports,
    __u32 old_conn, __u32 new_conn,
    __u32 old_pmw, __u32 new_pmw
) {
    if (old_check == 0) {
        udph->check = 0;
        return;
    }

    __s64 csum = ~((__u32)old_check) & 0xffff;
    csum = bpf_csum_diff(old_saddr, 16, &new_saddr, 4, csum);
    csum = bpf_csum_diff(old_daddr, 16, &new_daddr, 4, csum);
    csum = bpf_csum_diff(&old_ports, 4, &new_ports, 4, csum);
    csum = bpf_csum_diff(&old_conn, 4, &new_conn, 4, csum);
    csum = bpf_csum_diff(&old_pmw, 4, &new_pmw, 4, csum);
    __sum16 res = csum_fold_helper(csum);
    udph->check = (res == 0) ? 0xffff : res;
}

static __always_inline void learn_peer_v4(
    struct xdp_md *ctx,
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
                cur->out_ifindex == ctx->ingress_ifindex &&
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
    entry.out_ifindex = ctx->ingress_ifindex;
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

static __always_inline void learn_peer_v6(
    struct xdp_md *ctx,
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
            cur->out_ifindex == ctx->ingress_ifindex &&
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
    entry.out_ifindex = ctx->ingress_ifindex;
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

static __always_inline int emit_packet(struct xdp_md *ctx, __u32 out_ifindex, struct et_xdp_stats *st) {
    if (out_ifindex == ctx->ingress_ifindex)
        return XDP_TX;
    int act = bpf_redirect_map(&tx_port_map, out_ifindex, XDP_ABORTED);
    if (act != XDP_REDIRECT)
        st->tx_errors++;
    return act;
}

static __always_inline int xdp_handle_v4(
    struct xdp_md *ctx,
    void *data,
    void *data_end,
    struct et_xdp_config *cfg,
    struct et_xdp_stats *st
) {
    struct ethhdr *eth = data;
    struct iphdr *iph = (void *)(eth + 1);
    if ((void *)(iph + 1) > data_end)
        return XDP_PASS;
    if (iph->ihl != 5 || iph->protocol != IPPROTO_UDP)
        return XDP_PASS;
    if (iph->frag_off & bpf_htons(0x3FFF))
        return XDP_PASS;

    struct udphdr *udph = (void *)(iph + 1);
    if ((void *)(udph + 1) > data_end)
        return XDP_PASS;

    if (!is_listen_port(cfg, udph->dest)) {
        st->pass_non_et++;
        return XDP_PASS;
    }

    struct et_udp_tunnel_hdr *uh = (void *)(udph + 1);
    if ((void *)(uh + 1) > data_end) {
        st->pass_non_et++;
        return XDP_PASS;
    }
    if (uh->msg_type != ET_UDP_MSG_DATA) {
        st->pass_ctrl++;
        return XDP_PASS;
    }

    struct et_peer_mgr_hdr *pm = (void *)(uh + 1);
    if ((void *)(pm + 1) > data_end) {
        st->pass_ctrl++;
        return XDP_PASS;
    }
    if (pm->packet_type & ET_FEC_KIND_MASK) {
        st->pass_fec++;
        return XDP_PASS;
    }
    if (!is_valid_peer_mgr_packet(udph, uh, pm)) {
        st->pass_ctrl++;
        return XDP_PASS;
    }

    __u32 from_peer_id = pm->from_peer_id;
    __u32 to_peer_id = pm->to_peer_id;

    if (cfg->auto_learn && pm->forward_counter <= 1 && from_peer_id != cfg->my_peer_id &&
        pm->packet_type != ET_PKT_PONG) {
        learn_peer_v4(ctx, eth, iph, udph, from_peer_id, uh->conn_id,
                      is_fastpath_data_type(cfg, pm->packet_type), st);
    }

    if (!cfg->enabled) {
        st->pass_disabled++;
        return XDP_PASS;
    }
    if (to_peer_id == 0 || to_peer_id == cfg->my_peer_id) {
        st->pass_local++;
        return XDP_PASS;
    }
    if (!is_fastpath_data_type(cfg, pm->packet_type)) {
        st->pass_ctrl++;
        return XDP_PASS;
    }
    if (pm->forward_counter > ET_MAX_FORWARD_COUNTER) {
        st->drop_hoplimit++;
        return cfg->drop_on_hoplimit ? XDP_DROP : XDP_PASS;
    }

    struct et_route_entry *rt = bpf_map_lookup_elem(&route_map, &to_peer_id);
    if (!rt || !rt->valid) {
        st->pass_miss++;
        return XDP_PASS;
    }
    if (rt->family == 6) {
        if (udph->check == 0) {
            st->pass_family_mismatch++;
            return XDP_PASS;
        }
        __u16 udp_len = bpf_ntohs(udph->len);
        if (cfg->max_v6_udp_len == 0 || udp_len > cfg->max_v6_udp_len) {
            st->pass_family_mismatch++;
            return XDP_PASS;
        }

        struct et_route_entry route = *rt;
        __be32 old_s = iph->saddr;
        __be32 old_d = iph->daddr;
        __u16 old_udp_csum = udph->check;

        __u32 old_ports = 0, new_ports = 0;
        __builtin_memcpy(&old_ports, &udph->source, 4);
        __u16 nsp = route.src_port;
        __u16 ndp = route.dst_port;
        __u8 np_bytes[4];
        __builtin_memcpy(np_bytes, &nsp, 2);
        __builtin_memcpy(np_bytes + 2, &ndp, 2);
        __builtin_memcpy(&new_ports, np_bytes, 4);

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

        if (bpf_xdp_adjust_head(ctx, -20) < 0) {
            st->tx_errors++;
            return XDP_PASS;
        }

        data = (void *)(long)ctx->data;
        data_end = (void *)(long)ctx->data_end;
        struct ethhdr *new_eth = data;
        struct ipv6hdr *ip6h = (void *)(new_eth + 1);
        struct udphdr *new_udph = (void *)(ip6h + 1);
        struct et_udp_tunnel_hdr *new_uh = (void *)(new_udph + 1);
        struct et_peer_mgr_hdr *new_pm = (void *)(new_uh + 1);
        if ((void *)(new_pm + 1) > data_end) {
            st->tx_errors++;
            return XDP_DROP;
        }

        __builtin_memcpy(new_eth->h_dest, route.dst_mac, 6);
        __builtin_memcpy(new_eth->h_source, route.src_mac, 6);
        new_eth->h_proto = bpf_htons(ETH_P_IPV6);

        __builtin_memset(ip6h, 0, sizeof(*ip6h));
        ip6h->version = 6;
        ip6h->payload_len = bpf_htons(udp_len);
        ip6h->nexthdr = IPPROTO_UDP;
        ip6h->hop_limit = 64;
        __builtin_memcpy(&ip6h->saddr, route.src_ip.v6, 16);
        __builtin_memcpy(&ip6h->daddr, route.dst_ip.v6, 16);

        new_udph->source = route.src_port;
        new_udph->dest = route.dst_port;
        new_uh->conn_id = new_conn;
        __builtin_memcpy(&new_pm->packet_type, &new_pmw, 4);

        update_udp_csum_v4_to_v6(
            new_udph, old_udp_csum,
            old_s, route.src_ip.v6,
            old_d, route.dst_ip.v6,
            old_ports, new_ports,
            old_conn, new_conn,
            old_pmw, new_pmw
        );

        st->fwd_v6_pkts++;
        st->fwd_v6_bytes += sizeof(struct ethhdr) + sizeof(struct ipv6hdr) + (__u64)udp_len;
        return emit_packet(ctx, route.out_ifindex, st);
    }
    if (rt->family != 4) {
        st->pass_family_mismatch++;
        return XDP_PASS;
    }

    __u32 old_ports = 0, new_ports = 0;
    __builtin_memcpy(&old_ports, &udph->source, 4);
    __u16 nsp = rt->src_port;
    __u16 ndp = rt->dst_port;
    __u8 np_bytes[4];
    __builtin_memcpy(np_bytes, &nsp, 2);
    __builtin_memcpy(np_bytes + 2, &ndp, 2);
    __builtin_memcpy(&new_ports, np_bytes, 4);

    __u32 old_conn = uh->conn_id;
    __u32 new_conn = rt->conn_id;

    __u32 old_pmw = 0, new_pmw = 0;
    __builtin_memcpy(&old_pmw, &pm->packet_type, 4);

    if (pm->forward_counter > 2 && (pm->flags & ET_FLAG_LATENCY_FIRST))
        pm->flags &= ~ET_FLAG_LATENCY_FIRST;
    pm->forward_counter += 1;
    __builtin_memcpy(&new_pmw, &pm->packet_type, 4);

    uh->conn_id = new_conn;
    udph->source = rt->src_port;
    udph->dest = rt->dst_port;
    __builtin_memcpy(eth->h_source, rt->src_mac, 6);
    __builtin_memcpy(eth->h_dest, rt->dst_mac, 6);

    __u64 pkt_len = sizeof(struct ethhdr) + sizeof(struct iphdr) + (__u64)bpf_ntohs(udph->len);
    __be32 old_s = iph->saddr;
    __be32 old_d = iph->daddr;
    __be32 new_s = rt->src_ip.v4;
    __be32 new_d = rt->dst_ip.v4;

    iph->saddr = new_s;
    iph->daddr = new_d;
    iph->ttl = 64;
    update_ipv4_hdr_csum(iph);
    update_udp_csum_v4(udph, old_s, new_s, old_d, new_d,
                       old_ports, new_ports, old_conn, new_conn, old_pmw, new_pmw);
    st->fwd_v4_pkts++;
    st->fwd_v4_bytes += pkt_len;

    return emit_packet(ctx, rt->out_ifindex, st);
}

static __always_inline int xdp_handle_v6(
    struct xdp_md *ctx,
    void *data,
    void *data_end,
    struct et_xdp_config *cfg,
    struct et_xdp_stats *st
) {
    struct ethhdr *eth = data;
    struct ipv6hdr *ip6h = (void *)(eth + 1);
    if ((void *)(ip6h + 1) > data_end)
        return XDP_PASS;
    if (ip6h->nexthdr != IPPROTO_UDP)
        return XDP_PASS;

    struct udphdr *udph = (void *)(ip6h + 1);
    if ((void *)(udph + 1) > data_end)
        return XDP_PASS;

    if (!is_listen_port(cfg, udph->dest)) {
        st->pass_non_et++;
        return XDP_PASS;
    }

    struct et_udp_tunnel_hdr *uh = (void *)(udph + 1);
    if ((void *)(uh + 1) > data_end) {
        st->pass_non_et++;
        return XDP_PASS;
    }
    if (uh->msg_type != ET_UDP_MSG_DATA) {
        st->pass_ctrl++;
        return XDP_PASS;
    }

    struct et_peer_mgr_hdr *pm = (void *)(uh + 1);
    if ((void *)(pm + 1) > data_end) {
        st->pass_ctrl++;
        return XDP_PASS;
    }
    if (pm->packet_type & ET_FEC_KIND_MASK) {
        st->pass_fec++;
        return XDP_PASS;
    }
    if (!is_valid_peer_mgr_packet(udph, uh, pm)) {
        st->pass_ctrl++;
        return XDP_PASS;
    }

    __u32 from_peer_id = pm->from_peer_id;
    __u32 to_peer_id = pm->to_peer_id;

    if (cfg->auto_learn && pm->forward_counter <= 1 && from_peer_id != cfg->my_peer_id &&
        pm->packet_type != ET_PKT_PONG) {
        learn_peer_v6(ctx, eth, ip6h, udph, from_peer_id, uh->conn_id,
                      is_fastpath_data_type(cfg, pm->packet_type), st);
    }

    if (!cfg->enabled) {
        st->pass_disabled++;
        return XDP_PASS;
    }
    if (to_peer_id == 0 || to_peer_id == cfg->my_peer_id) {
        st->pass_local++;
        return XDP_PASS;
    }
    if (!is_fastpath_data_type(cfg, pm->packet_type)) {
        st->pass_ctrl++;
        return XDP_PASS;
    }
    if (pm->forward_counter > ET_MAX_FORWARD_COUNTER) {
        st->drop_hoplimit++;
        return cfg->drop_on_hoplimit ? XDP_DROP : XDP_PASS;
    }

    struct et_route_entry *rt = bpf_map_lookup_elem(&route_map, &to_peer_id);
    if (!rt || !rt->valid) {
        st->pass_miss++;
        return XDP_PASS;
    }
    if (rt->family == 4) {
        __u16 udp_len = bpf_ntohs(udph->len);
        if (udp_len > 65535 - sizeof(struct iphdr)) {
            st->pass_family_mismatch++;
            return XDP_PASS;
        }

        struct et_route_entry route = *rt;
        __u32 old_s[4], old_d[4];
        __builtin_memcpy(old_s, &ip6h->saddr, 16);
        __builtin_memcpy(old_d, &ip6h->daddr, 16);
        __u16 old_udp_csum = udph->check;

        __u32 old_ports = 0, new_ports = 0;
        __builtin_memcpy(&old_ports, &udph->source, 4);
        __u16 nsp = route.src_port;
        __u16 ndp = route.dst_port;
        __u8 np_bytes[4];
        __builtin_memcpy(np_bytes, &nsp, 2);
        __builtin_memcpy(np_bytes + 2, &ndp, 2);
        __builtin_memcpy(&new_ports, np_bytes, 4);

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

        if (bpf_xdp_adjust_head(ctx, 20) < 0) {
            st->tx_errors++;
            return XDP_PASS;
        }

        data = (void *)(long)ctx->data;
        data_end = (void *)(long)ctx->data_end;
        struct ethhdr *new_eth = data;
        struct iphdr *iph = (void *)(new_eth + 1);
        struct udphdr *new_udph = (void *)(iph + 1);
        struct et_udp_tunnel_hdr *new_uh = (void *)(new_udph + 1);
        struct et_peer_mgr_hdr *new_pm = (void *)(new_uh + 1);
        if ((void *)(new_pm + 1) > data_end) {
            st->tx_errors++;
            return XDP_DROP;
        }

        __builtin_memcpy(new_eth->h_dest, route.dst_mac, 6);
        __builtin_memcpy(new_eth->h_source, route.src_mac, 6);
        new_eth->h_proto = bpf_htons(ETH_P_IP);

        __builtin_memset(iph, 0, sizeof(*iph));
        iph->version = 4;
        iph->ihl = 5;
        iph->tos = 0;
        iph->tot_len = bpf_htons((__u16)(sizeof(struct iphdr) + udp_len));
        iph->id = 0;
        iph->frag_off = bpf_htons(0x4000);
        iph->ttl = 64;
        iph->protocol = IPPROTO_UDP;
        iph->saddr = route.src_ip.v4;
        iph->daddr = route.dst_ip.v4;
        update_ipv4_hdr_csum(iph);

        new_udph->source = route.src_port;
        new_udph->dest = route.dst_port;
        new_uh->conn_id = new_conn;
        __builtin_memcpy(&new_pm->packet_type, &new_pmw, 4);

        update_udp_csum_v6_to_v4(
            new_udph, old_udp_csum,
            old_s, route.src_ip.v4,
            old_d, route.dst_ip.v4,
            old_ports, new_ports,
            old_conn, new_conn,
            old_pmw, new_pmw
        );

        st->fwd_v4_pkts++;
        st->fwd_v4_bytes += sizeof(struct ethhdr) + sizeof(struct iphdr) + (__u64)udp_len;
        return emit_packet(ctx, route.out_ifindex, st);
    }
    if (rt->family != 6) {
        st->pass_family_mismatch++;
        return XDP_PASS;
    }

    __u32 old_ports = 0, new_ports = 0;
    __builtin_memcpy(&old_ports, &udph->source, 4);
    __u16 nsp = rt->src_port;
    __u16 ndp = rt->dst_port;
    __u8 np_bytes[4];
    __builtin_memcpy(np_bytes, &nsp, 2);
    __builtin_memcpy(np_bytes + 2, &ndp, 2);
    __builtin_memcpy(&new_ports, np_bytes, 4);

    __u32 old_conn = uh->conn_id;
    __u32 new_conn = rt->conn_id;

    __u32 old_pmw = 0, new_pmw = 0;
    __builtin_memcpy(&old_pmw, &pm->packet_type, 4);

    if (pm->forward_counter > 2 && (pm->flags & ET_FLAG_LATENCY_FIRST))
        pm->flags &= ~ET_FLAG_LATENCY_FIRST;
    pm->forward_counter += 1;
    __builtin_memcpy(&new_pmw, &pm->packet_type, 4);

    uh->conn_id = new_conn;
    udph->source = rt->src_port;
    udph->dest = rt->dst_port;
    __builtin_memcpy(eth->h_source, rt->src_mac, 6);
    __builtin_memcpy(eth->h_dest, rt->dst_mac, 6);

    __u64 pkt_len = sizeof(struct ethhdr) + sizeof(struct ipv6hdr) + (__u64)bpf_ntohs(udph->len);
    __u32 old_s[4], old_d[4], new_s[4], new_d[4];
    __builtin_memcpy(old_s, &ip6h->saddr, 16);
    __builtin_memcpy(old_d, &ip6h->daddr, 16);
    __builtin_memcpy(new_s, rt->src_ip.v6, 16);
    __builtin_memcpy(new_d, rt->dst_ip.v6, 16);

    __builtin_memcpy(&ip6h->saddr, new_s, 16);
    __builtin_memcpy(&ip6h->daddr, new_d, 16);
    ip6h->hop_limit = 64;
    update_udp_csum_v6(udph, old_s, new_s, old_d, new_d,
                       old_ports, new_ports, old_conn, new_conn, old_pmw, new_pmw);
    st->fwd_v6_pkts++;
    st->fwd_v6_bytes += pkt_len;

    return emit_packet(ctx, rt->out_ifindex, st);
}

SEC("xdp")
int vela_xdp_relay(struct xdp_md *ctx) {
    void *data = (void *)(long)ctx->data;
    void *data_end = (void *)(long)ctx->data_end;
    struct et_xdp_stats *st = get_stats();
    if (!st)
        return XDP_PASS;

    struct ethhdr *eth = data;
    if ((void *)(eth + 1) > data_end)
        return XDP_PASS;

    __u32 cfg_key = 0;
    struct et_xdp_config *cfg = bpf_map_lookup_elem(&config_map, &cfg_key);
    if (!cfg)
        return XDP_PASS;

    __u16 h_proto = bpf_ntohs(eth->h_proto);
    if (h_proto == ETH_P_IP)
        return xdp_handle_v4(ctx, data, data_end, cfg, st);
    if (h_proto == ETH_P_IPV6)
        return xdp_handle_v6(ctx, data, data_end, cfg, st);
    return XDP_PASS;
}

char LICENSE[] SEC("license") = "Apache-2.0";
