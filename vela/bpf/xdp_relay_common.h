// SPDX-License-Identifier: Apache-2.0
#ifndef EASYTIER_XDP_RELAY_COMMON_H
#define EASYTIER_XDP_RELAY_COMMON_H

#include <linux/types.h>

#define ET_MAX_LISTEN_PORTS 16
#define ET_MAX_ROUTES 16384
#define ET_MAX_DEVMAP_ENTRIES 4096

/* Mirror of easytier-core/src/packet/mod.rs constants */
#define ET_UDP_MSG_DATA 3

#define ET_PKT_DATA 1
#define ET_PKT_HANDSHAKE 2
#define ET_PKT_PING 4
#define ET_PKT_PONG 5
#define ET_PKT_RPC_REQ 8
#define ET_PKT_RPC_RESP 9
#define ET_PKT_FOREIGN_NET 10
#define ET_PKT_KCP_SRC 11
#define ET_PKT_KCP_DST 12
#define ET_PKT_QUIC_SRC 16
#define ET_PKT_QUIC_DST 17
#define ET_PKT_DATA_VNET 22
#define ET_PKT_FEC_SOURCE 23
#define ET_PKT_FEC_REPAIR 24
#define ET_PKT_FEC_FEEDBACK 25

#define ET_FEC_KIND_MASK 0xC0
#define ET_FLAG_ENCRYPTED 0x01
#define ET_FLAG_LATENCY_FIRST 0x02
#define ET_FLAG_COMPRESSED 0x10
#define ET_AEAD_TAIL_SIZE 28
#define ET_MAX_PKT_TYPE 25
#define ET_MAX_FORWARD_COUNTER 7

struct et_xdp_config {
    __u32 my_peer_id;
    __u32 enabled;          /* 1 = fast-path active, 0 = pass all to userspace */
    __u32 auto_learn;       /* 1 = learn 1-hop peers when forward_counter <= 1 */
    __u32 drop_on_hoplimit; /* 1 = drop when forward_counter > 7, 0 = pass */
    __u16 listen_ports[ET_MAX_LISTEN_PORTS]; /* network byte order (be16) */
    __u32 num_ports;
    __u8  allow_kcp;        /* 1 = allow fast-path relay of KCP proxy packets */
    __u8  allow_quic;       /* 1 = allow fast-path relay of QUIC proxy packets */
    __u16 max_v6_udp_len;   /* host byte order: max UDP length (egress IPv6 MTU - 40) for v4->v6; 0 = fallback */
};

struct et_route_entry {
    __u32 conn_id;       /* UDPTunnelHeader.conn_id (wire LE u32 raw bytes) */
    __u32 out_ifindex;   /* egress interface index */
    __u8  family;        /* 4 = IPv4, 6 = IPv6 */
    __u8  valid;         /* 1 = active */
    __u8  _pad[2];
    __be16 src_port;     /* relay UDP port (network byte order) */
    __be16 dst_port;     /* peer UDP port (network byte order) */
    __u8  src_mac[6];    /* relay egress NIC MAC */
    __u8  dst_mac[6];    /* next-hop / peer MAC */
    union {
        __be32 v4;
        __u32  v6[4];
    } src_ip;
    union {
        __be32 v4;
        __u32  v6[4];
    } dst_ip;
};

struct et_xdp_stats {
    __u64 fwd_v4_pkts;
    __u64 fwd_v4_bytes;
    __u64 fwd_v6_pkts;
    __u64 fwd_v6_bytes;
    __u64 pass_non_et;
    __u64 pass_local;
    __u64 pass_ctrl;
    __u64 pass_fec;
    __u64 pass_miss;
    __u64 pass_disabled;
    __u64 pass_family_mismatch;
    __u64 drop_hoplimit;
    __u64 learned_updates;
    __u64 tx_errors;
};

#endif /* EASYTIER_XDP_RELAY_COMMON_H */
