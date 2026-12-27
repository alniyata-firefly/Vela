//! Reproducible performance benchmark suite covering:
//! 1. PolicyRouter + FakeIpL3Nat per-packet hot path (50 endpoints, Fallback/UrlTest groups)
//! 2. ShadowsocksStream AES-256-GCM & ChaCha20-Poly1305 bulk throughput
//! 3. CompatNetStack (smoltcp) end-to-end TCP bulk throughput & single-RTT echo latency
//! 4. RealityStream userspace TLS 1.3 (non-kTLS path) bulk throughput
//! 5. DnsRouter repeated query throughput (cache effectiveness)

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::mpsc;
use vela_proxy_compat::outbound::ShadowsocksStream;
use vela_proxy_compat::stack::{CompatNetStack, CompatOutboundTarget, CompatStackConfig};
use vela_reality::{
    FingerprintProfile, RealityClientConfig, RealityKeypair, RealityServerAccept,
    RealityServerConfig, RealityServerState, accept_reality, connect_reality,
};
use vela_routing::{
    ConnectionMeta, DnsConfigSpec, DnsRouter, DnsServerSpec, DnsUpstreamResolver, FakeIpL3Nat,
    FlowKey, OutboundEndpointSpec, OutboundKind, PolicyGroupFilter, PolicyGroupKind,
    PolicyGroupSpec, PolicyRouter, ProxyPolicyBundle, RoutingMode, RuleCondition, RuleSetData,
    RuleSpec,
};

fn build_50_node_router() -> PolicyRouter {
    let router = PolicyRouter::new();
    let mut endpoints = Vec::with_capacity(50);
    let regions = ["HK", "TW", "JP", "SG", "US"];
    for i in 0..50 {
        let region = regions[i % regions.len()];
        endpoints.push(OutboundEndpointSpec {
            id: format!("node-{i:02}"),
            name: format!("{region}-Node-{i:02}"),
            kind: if i < 2 {
                OutboundKind::VelaNative
            } else {
                OutboundKind::External
            },
            region: region.to_owned(),
            tags: vec![region.to_lowercase(), "premium".to_owned()],
            native_peer_ip: if i < 2 {
                Some(IpAddr::V4(Ipv4Addr::new(100, 64, 4, (i + 1) as u8)))
            } else {
                None
            },
            native_member_id: None,
            native_l3: None,
            external: None,
            weight: 1,
            enabled: true,
        });
    }
    let bundle = ProxyPolicyBundle {
        enabled: true,
        mode: RoutingMode::SmartRule,
        default_group: "PROXY".to_owned(),
        endpoints,
        groups: vec![PolicyGroupSpec {
            name: "PROXY".to_owned(),
            kind: PolicyGroupKind::UrlTest,
            candidates: vec![],
            filter: Some(PolicyGroupFilter {
                kinds: vec![OutboundKind::VelaNative, OutboundKind::External],
                ..Default::default()
            }),
            default_target: None,
            probe_url: vela_routing::default_probe_url(),
            probe_interval_secs: 300,
            latency_threshold_ms: 200,
            tolerance_ms: 20,
            region_priority: vec!["HK".to_owned(), "TW".to_owned(), "JP".to_owned()],
        }],
        rules: vec![
            RuleSpec {
                id: "r1".to_owned(),
                name: "cn".to_owned(),
                enabled: true,
                condition: RuleCondition::DomainSuffix {
                    values: vec![
                        "baidu.com".to_owned(),
                        "qq.com".to_owned(),
                        "bilibili.com".to_owned(),
                    ],
                },
                target: "DIRECT".to_owned(),
            },
            RuleSpec {
                id: "r2".to_owned(),
                name: "ad".to_owned(),
                enabled: true,
                condition: RuleCondition::DomainSuffix {
                    values: vec!["ads.example.com".to_owned()],
                },
                target: "REJECT".to_owned(),
            },
            RuleSpec {
                id: "r3".to_owned(),
                name: "overseas".to_owned(),
                enabled: true,
                condition: RuleCondition::DomainSuffix {
                    values: vec!["google.com".to_owned(), "github.com".to_owned()],
                },
                target: "PROXY".to_owned(),
            },
        ],
        ..Default::default()
    };
    router.apply_bundle(bundle, &HashMap::new());
    for i in 0..50 {
        router.update_endpoint_health(&format!("node-{i:02}"), true, Some(25 + (i as u32) * 3));
    }
    router
}

#[test]
fn bench_01_policy_router_and_fakeip_l3_nat() {
    let router = build_50_node_router();
    let nat = FakeIpL3Nat::new();
    let fake_ip: IpAddr = "198.18.0.42".parse().unwrap();
    let real_ip: IpAddr = "142.250.190.4".parse().unwrap();
    nat.insert_resolved(fake_ip, "node-00", real_ip, Duration::from_secs(120));

    let flow = FlowKey {
        proto: 6,
        src_ip: "10.144.144.2".parse().unwrap(),
        dst_ip: fake_ip,
        src_port: 51234,
        dst_port: 443,
    };
    let meta = ConnectionMeta {
        proto: 6,
        src_ip: Some(flow.src_ip),
        dst_ip: Some(fake_ip),
        src_port: 51234,
        dst_port: 443,
        domain: Some("www.google.com".to_owned()),
        process_name: None,
        app_package: None,
    };

    // Simulate 100,000 outbound packets on an established flow.
    let iters = 100_000usize;
    let start = Instant::now();
    let mut hits = 0usize;
    for _ in 0..iters {
        let dec = router.route(&meta, Some(flow));
        if matches!(dec, vela_routing::PolicyDecision::Endpoint { .. }) {
            hits += 1;
        }
    }
    let dt = start.elapsed();
    let kpps = (iters as f64 / dt.as_secs_f64()) / 1000.0;
    let ns_per_pkt = dt.as_nanos() as f64 / iters as f64;
    assert_eq!(hits, iters);
    println!(
        "[BENCH] PolicyRouter::route (50 nodes, UrlTest): {iters} pkts in {:.2} ms => {:.1} Kpps ({:.0} ns/pkt)",
        dt.as_secs_f64() * 1000.0,
        kpps,
        ns_per_pkt
    );

    // Measure zero-clone per-flow cached `route_fast` (used by proxy_plane.rs steady-state hot path).
    let fast_iters = 500_000usize;
    let start_fast = Instant::now();
    let mut fast_hits = 0usize;
    for _ in 0..fast_iters {
        let dec = router.route_fast(&meta, Some(flow));
        if matches!(dec, vela_routing::FastPolicyDecision::Endpoint(_)) {
            fast_hits += 1;
        }
    }
    let dt_fast = start_fast.elapsed();
    assert_eq!(fast_hits, fast_iters);
    println!(
        "[BENCH] PolicyRouter::route_fast (flow-cached, 50 nodes): {fast_iters} pkts in {:.2} ms => {:.1} Kpps ({:.0} ns/pkt)",
        dt_fast.as_secs_f64() * 1000.0,
        (fast_iters as f64 / dt_fast.as_secs_f64()) / 1000.0,
        dt_fast.as_nanos() as f64 / fast_iters as f64
    );

    // Simulate FakeIpL3Nat outbound + inbound rewrite round-trip (200,000 rewrites).
    let mut pkt = vec![0u8; 40];
    pkt[0] = 0x45;
    pkt[2..4].copy_from_slice(&40u16.to_be_bytes());
    pkt[8] = 64;
    pkt[9] = 6;
    pkt[12..16].copy_from_slice(&[10, 144, 144, 2]);
    pkt[16..20].copy_from_slice(&[198, 18, 0, 42]);
    pkt[20..22].copy_from_slice(&51234u16.to_be_bytes());
    pkt[22..24].copy_from_slice(&443u16.to_be_bytes());
    pkt[32] = 0x50;

    let mut ret = pkt.clone();
    ret[12..16].copy_from_slice(&[142, 250, 190, 4]);
    ret[16..20].copy_from_slice(&[10, 144, 144, 2]);
    ret[20..22].copy_from_slice(&443u16.to_be_bytes());
    ret[22..24].copy_from_slice(&51234u16.to_be_bytes());

    let nat_iters = 200_000usize;
    let start2 = Instant::now();
    for _ in 0..nat_iters {
        pkt[16..20].copy_from_slice(&[198, 18, 0, 42]);
        let _ = nat.rewrite_outbound(&mut pkt, "node-00");
        ret[12..16].copy_from_slice(&[142, 250, 190, 4]);
        let _ = nat.rewrite_inbound(&mut ret);
    }
    let dt2 = start2.elapsed();
    let total_ops = nat_iters * 2;
    println!(
        "[BENCH] FakeIpL3Nat (out+in rewrite): {total_ops} ops in {:.2} ms => {:.1} Kops/s ({:.0} ns/op)",
        dt2.as_secs_f64() * 1000.0,
        (total_ops as f64 / dt2.as_secs_f64()) / 1000.0,
        dt2.as_nanos() as f64 / total_ops as f64
    );
}

#[tokio::test]
async fn bench_02_shadowsocks_stream_throughput() {
    for (method, pass) in [
        ("aes-256-gcm", "vela-bench-password"),
        ("chacha20-ietf-poly1305", "vela-bench-password"),
    ] {
        let total_bytes: usize = 32 * 1024 * 1024;
        let (a, b) = tokio::io::duplex(256 * 1024);
        let mut client = ShadowsocksStream::connect(Box::new(a), method, pass).unwrap();
        let mut server = ShadowsocksStream::connect(Box::new(b), method, pass).unwrap();

        let start = Instant::now();
        let writer = tokio::spawn(async move {
            let chunk = vec![0xA5u8; 16 * 1024];
            let mut rem = total_bytes;
            while rem > 0 {
                let n = rem.min(chunk.len());
                client.write_all(&chunk[..n]).await.unwrap();
                rem -= n;
            }
            client.flush().await.unwrap();
            client.shutdown().await.unwrap();
        });

        let mut read_buf = vec![0u8; 32 * 1024];
        let mut got = 0usize;
        loop {
            let n = server.read(&mut read_buf).await.unwrap();
            if n == 0 {
                break;
            }
            got += n;
        }
        writer.await.unwrap();
        assert_eq!(got, total_bytes);
        let dt = start.elapsed();
        let mib_s = (total_bytes as f64 / (1024.0 * 1024.0)) / dt.as_secs_f64();
        println!(
            "[BENCH] ShadowsocksStream ({method}): 32 MiB in {:.2} ms => {:.1} MiB/s",
            dt.as_secs_f64() * 1000.0,
            mib_s
        );
    }
}

#[tokio::test]
async fn bench_03_reality_userspace_tls13_throughput() {
    let kp = RealityKeypair::generate();
    let server_cfg = RealityServerConfig {
        dest: "127.0.0.1:1".into(),
        private_key: kp.private_key,
        server_names: vec!["www.microsoft.com".into()],
        short_ids: vec![kp.short_id.to_vec()],
        max_time_diff_secs: 120,
        max_fallback_conns: 4,
        padding: false,
        ktls: false,
    };
    let state = RealityServerState::new(server_cfg);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    let total_bytes: usize = 32 * 1024 * 1024;
    let srv = tokio::spawn(async move {
        let (sock, _) = listener.accept().await.unwrap();
        let RealityServerAccept::Authenticated(mut stream) =
            accept_reality(sock, &state).await.unwrap()
        else {
            panic!("expected auth");
        };
        let mut buf = vec![0u8; 32 * 1024];
        let mut got = 0usize;
        while got < total_bytes {
            let n = stream.read(&mut buf).await.unwrap();
            if n == 0 {
                break;
            }
            got += n;
        }
        got
    });

    let c_sock = tokio::net::TcpStream::connect(addr).await.unwrap();
    let _ = c_sock.set_nodelay(true);
    let c_cfg = RealityClientConfig {
        server_name: "www.microsoft.com".into(),
        public_key: kp.public_key,
        short_id: kp.short_id.to_vec(),
        fingerprint: FingerprintProfile::Chrome,
        padding: false,
        ktls: false,
    };
    let mut c_stream = connect_reality(c_sock, &c_cfg).await.unwrap();

    let start = Instant::now();
    let chunk = vec![0x5Au8; 16 * 1024];
    let mut rem = total_bytes;
    while rem > 0 {
        let n = rem.min(chunk.len());
        c_stream.write_all(&chunk[..n]).await.unwrap();
        rem -= n;
    }
    c_stream.flush().await.unwrap();
    let got = srv.await.unwrap();
    assert_eq!(got, total_bytes);
    let dt = start.elapsed();
    let mib_s = (total_bytes as f64 / (1024.0 * 1024.0)) / dt.as_secs_f64();
    println!(
        "[BENCH] RealityStream userspace TLS 1.3 (non-kTLS): 32 MiB in {:.2} ms => {:.1} MiB/s",
        dt.as_secs_f64() * 1000.0,
        mib_s
    );
}

fn internet_checksum(data: &[u8]) -> u16 {
    let mut sum = 0u32;
    for chunk in data.chunks(2) {
        let word = if chunk.len() == 2 {
            u16::from_be_bytes([chunk[0], chunk[1]]) as u32
        } else {
            (chunk[0] as u32) << 8
        };
        sum += word;
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

fn build_ipv4_tcp_packet(
    src: Ipv4Addr,
    dst: Ipv4Addr,
    src_port: u16,
    dst_port: u16,
    seq: u32,
    ack: u32,
    flags: u8,
    payload: &[u8],
) -> Vec<u8> {
    let total_len = (40 + payload.len()) as u16;
    let mut pkt = vec![0u8; total_len as usize];
    pkt[0] = 0x45;
    pkt[2..4].copy_from_slice(&total_len.to_be_bytes());
    pkt[8] = 64;
    pkt[9] = 6;
    pkt[12..16].copy_from_slice(&src.octets());
    pkt[16..20].copy_from_slice(&dst.octets());
    let ip_csum = internet_checksum(&pkt[0..20]);
    pkt[10..12].copy_from_slice(&ip_csum.to_be_bytes());
    pkt[20..22].copy_from_slice(&src_port.to_be_bytes());
    pkt[22..24].copy_from_slice(&dst_port.to_be_bytes());
    pkt[24..28].copy_from_slice(&seq.to_be_bytes());
    pkt[28..32].copy_from_slice(&ack.to_be_bytes());
    pkt[32] = 0x50;
    pkt[33] = flags;
    pkt[34..36].copy_from_slice(&65535u16.to_be_bytes());
    pkt[40..].copy_from_slice(payload);
    let tcp_len = (20 + payload.len()) as u16;
    let mut pseudo = Vec::with_capacity(12 + tcp_len as usize);
    pseudo.extend_from_slice(&src.octets());
    pseudo.extend_from_slice(&dst.octets());
    pseudo.extend_from_slice(&[0, 6]);
    pseudo.extend_from_slice(&tcp_len.to_be_bytes());
    pseudo.extend_from_slice(&pkt[20..]);
    let tcp_csum = internet_checksum(&pseudo);
    pkt[36..38].copy_from_slice(&tcp_csum.to_be_bytes());
    pkt
}

#[tokio::test]
async fn bench_04_compat_stack_echo_latency() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        if let Ok((mut s, _)) = listener.accept().await {
            let _ = s.set_nodelay(true);
            let mut buf = [0u8; 256];
            loop {
                match s.read(&mut buf).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        if s.write_all(&buf[..n]).await.is_err() {
                            break;
                        }
                    }
                }
            }
        }
    });

    let dns = Arc::new(DnsRouter::new());
    let (tx_ret, mut rx_ret) = mpsc::channel::<bytes::BytesMut>(256);
    let stack = CompatNetStack::spawn(CompatStackConfig::default(), dns, tx_ret);

    let client_ip = Ipv4Addr::new(10, 144, 144, 2);
    let dst_ip = Ipv4Addr::new(127, 0, 0, 1);
    let client_port = 55999u16;

    let syn = build_ipv4_tcp_packet(client_ip, dst_ip, client_port, port, 1000, 0, 0x02, &[]);
    assert!(stack.try_feed_packet(syn, CompatOutboundTarget::Direct));
    let syn_ack = tokio::time::timeout(Duration::from_secs(2), rx_ret.recv())
        .await
        .unwrap()
        .unwrap();
    let mut srv_seq =
        u32::from_be_bytes([syn_ack[24], syn_ack[25], syn_ack[26], syn_ack[27]]).wrapping_add(1);
    let mut cli_seq = 1001u32;

    // Complete 3-way handshake
    let ack = build_ipv4_tcp_packet(
        client_ip,
        dst_ip,
        client_port,
        port,
        cli_seq,
        srv_seq,
        0x10,
        &[],
    );
    assert!(stack.try_feed_packet(ack, CompatOutboundTarget::Direct));
    tokio::time::sleep(Duration::from_millis(10)).await;

    // Measure 50 sequential 1-RTT ping-pong echo exchanges (exposes 2ms polling overhead!)
    let mut rtts_us = Vec::with_capacity(50);
    for i in 0..50u8 {
        let msg = [b'P', b'I', b'N', b'G', i];
        let t0 = Instant::now();
        let pkt = build_ipv4_tcp_packet(
            client_ip,
            dst_ip,
            client_port,
            port,
            cli_seq,
            srv_seq,
            0x18,
            &msg,
        );
        cli_seq = cli_seq.wrapping_add(msg.len() as u32);
        assert!(stack.try_feed_packet(pkt, CompatOutboundTarget::Direct));
        loop {
            let reply = tokio::time::timeout(Duration::from_secs(2), rx_ret.recv())
                .await
                .unwrap()
                .unwrap();
            if reply.len() > 40 {
                let plen = reply.len() - 40;
                srv_seq = srv_seq.wrapping_add(plen as u32);
                rtts_us.push(t0.elapsed().as_micros() as u64);
                let ack2 = build_ipv4_tcp_packet(
                    client_ip,
                    dst_ip,
                    client_port,
                    port,
                    cli_seq,
                    srv_seq,
                    0x10,
                    &[],
                );
                let _ = stack.try_feed_packet(ack2, CompatOutboundTarget::Direct);
                break;
            }
        }
    }
    rtts_us.sort_unstable();
    let avg_us = rtts_us.iter().sum::<u64>() as f64 / rtts_us.len() as f64;
    let p50 = rtts_us[rtts_us.len() / 2];
    let p95 = rtts_us[(rtts_us.len() * 95) / 100];
    println!(
        "[BENCH] CompatNetStack 1-RTT echo (50 samples): avg={:.0} us ({:.2} ms), p50={} us, p95={} us",
        avg_us,
        avg_us / 1000.0,
        p50,
        p95
    );
}

fn build_dns_a_query(id: u16, labels: &[&str]) -> Vec<u8> {
    let mut out = Vec::with_capacity(64);
    out.extend_from_slice(&id.to_be_bytes());
    out.extend_from_slice(&[0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]);
    for label in labels {
        out.push(label.len() as u8);
        out.extend_from_slice(label.as_bytes());
    }
    out.push(0x00);
    out.extend_from_slice(&[0x00, 0x01, 0x00, 0x01]); // QTYPE=A, QCLASS=IN
    out
}

fn build_dns_a_response(query: &[u8], ip: [u8; 4], ttl: u32) -> Vec<u8> {
    let mut out = query.to_vec();
    out[2] = 0x81;
    out[3] = 0x80;
    out[6] = 0x00;
    out[7] = 0x01; // ANCOUNT=1
    out.extend_from_slice(&[0xc0, 0x0c, 0x00, 0x01, 0x00, 0x01]); // ptr to qname, A, IN
    out.extend_from_slice(&ttl.to_be_bytes());
    out.extend_from_slice(&[0x00, 0x04]);
    out.extend_from_slice(&ip);
    out
}

struct CountingUpstream(Arc<AtomicUsize>);
#[async_trait]
impl DnsUpstreamResolver for CountingUpstream {
    async fn exchange(
        &self,
        _server: &DnsServerSpec,
        wire_query: &[u8],
        _bootstrap: Option<&DnsServerSpec>,
    ) -> anyhow::Result<Vec<u8>> {
        self.0.fetch_add(1, Ordering::Relaxed);
        Ok(build_dns_a_response(wire_query, [110, 242, 68, 66], 120))
    }
}

#[tokio::test]
async fn bench_05_dns_router_repeated_queries() {
    let router = DnsRouter::new();
    let upstream_hits = Arc::new(AtomicUsize::new(0));
    router.set_upstream_resolver(Some(Arc::new(CountingUpstream(upstream_hits.clone()))));

    let mut sets = HashMap::new();
    sets.insert(
        "geosite-cn".to_owned(),
        RuleSetData {
            domain_suffixes: vec!["baidu.com".to_owned()],
            ..Default::default()
        },
    );
    router.apply_config(DnsConfigSpec::default(), &sets, &[]);

    let wire = build_dns_a_query(0x4321, &["www", "baidu", "com"]);

    let iters = 10_000usize;
    let start = Instant::now();
    for _ in 0..iters {
        let resp = router.handle_wire_query(&wire).await.unwrap();
        assert!(resp.len() > 12);
    }
    let dt = start.elapsed();
    let qps = iters as f64 / dt.as_secs_f64();
    println!(
        "[BENCH] DnsRouter repeated query ({iters}x): {:.2} ms => {:.0} QPS (upstream calls={})",
        dt.as_secs_f64() * 1000.0,
        qps,
        upstream_hits.load(Ordering::Relaxed)
    );
}
