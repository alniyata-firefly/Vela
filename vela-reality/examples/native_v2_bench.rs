//! Vela Native Protocol v2 Hardware Microbenchmark & Live Dual-Stack E2E Harness.
//!
//! Modes:
//! - `bench`: Hardware crypto (AEGIS-128L vs AES-128-GCM vs ChaCha20-Poly1305),
//!            Sliding-Window RLC vs Block RS burst-loss simulation, and ECF/LinUCB/CoDel latency.
//! - `server <bind_addr> <echo_port>`: Live Native v2 Exit Server (TCP REALITY+kTLS + UDP AEGIS-RLC + Inline L4).
//! - `client <server_addr> <pub_hex> <short_id_hex> <echo_target> [lanes] [udp_fec_interval]`:
//!            Live Native v2 Client running all 6 E2E checks over real IPv4/IPv6/Wi-Fi/`tc netem`.

use std::collections::{BTreeMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use bytes::Bytes;
use ring::aead::{AES_128_GCM, Aad, CHACHA20_POLY1305, LessSafeKey, Nonce, UnboundKey};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, UdpSocket};
use tokio::sync::mpsc;
use vela_reality::aegis128l::{
    ReplayWindow256, active_backend, decrypt_in_place_128, encrypt_in_place_128,
};
use vela_reality::copa_sched::{
    CoDelSojournAqm, LaneScheduleMetrics, LinUcbPathBandit, mark_inner_l3_ecn_ce, select_lane_ecf,
};
use vela_reality::streaming_fec::{GilbertElliottEstimator, SlidingRlcDecoder, SlidingRlcEncoder};
use vela_reality::{
    FingerprintProfile, L3FrameFlags, NativeL3ClientPool, NativeL3EndpointTarget,
    NativeL3ExitServer, NativeL4Target, RealityKeypair, RealityServerConfig, UDP_FEC_DISABLED,
};

#[tokio::main]
async fn main() {
    let args: Vec<String> = std::env::args().collect();
    let mode = args.get(1).map(String::as_str).unwrap_or("bench");
    match mode {
        "bench" => run_microbenchmarks(),
        "server" => {
            let bind_str = args.get(2).map(String::as_str).unwrap_or("0.0.0.0:19443");
            let echo_port: u16 = args.get(3).and_then(|s| s.parse().ok()).unwrap_or(19444);
            let fec_interval: i32 = args.get(4).and_then(|s| s.parse().ok()).unwrap_or(0);
            run_server(bind_str, echo_port, fec_interval).await;
        }
        "client" => {
            if args.len() < 6 {
                eprintln!(
                    "usage: native_v2_bench client <server_ip:port> <pub_hex> <short_id_hex> <echo_target_ip:port> [lanes] [fec_interval]"
                );
                std::process::exit(2);
            }
            let server_addr = &args[2];
            let pub_hex = &args[3];
            let sid_hex = &args[4];
            let echo_target = &args[5];
            let lanes: usize = args.get(6).and_then(|s| s.parse().ok()).unwrap_or(4);
            let fec_interval: i32 = args.get(7).and_then(|s| s.parse().ok()).unwrap_or(0);
            run_client(
                server_addr,
                pub_hex,
                sid_hex,
                echo_target,
                lanes,
                fec_interval,
            )
            .await;
        }
        other => {
            eprintln!("unknown mode: {other} (expected bench | server | client)");
            std::process::exit(2);
        }
    }
}

// ============================================================================
// Mode 1: Hardware Microbenchmarks (Linux x86-64 AES-NI & Android ARMv8 AES-CE)
// ============================================================================

fn run_microbenchmarks() {
    println!("=== Vela Native Protocol v2 Microbenchmark ===");
    println!(
        "arch={} aegis_backend={}",
        std::env::consts::ARCH,
        active_backend()
    );

    // 1. AEAD Crypto Throughput: AEGIS-128L vs AES-128-GCM (ring) vs ChaCha20-Poly1305 (ring)
    println!("\n--- 1. AEAD Throughput (Encrypt + Decrypt Roundtrip) ---");
    let key16 = [0x42u8; 16];
    let key32 = [0x55u8; 32];
    let ad = [0x11u8; 8];
    let gcm_key = LessSafeKey::new(UnboundKey::new(&AES_128_GCM, &key16).unwrap());
    let chacha_key = LessSafeKey::new(UnboundKey::new(&CHACHA20_POLY1305, &key32).unwrap());

    for &pkt_len in &[64usize, 1280, 16384] {
        let iters: usize = match pkt_len {
            64 => 200_000,
            1280 => 80_000,
            _ => 12_000,
        };
        let total_bytes = (pkt_len as f64) * (iters as f64);

        // AEGIS-128L
        let mut buf = vec![0xa5u8; pkt_len];
        let t0 = Instant::now();
        for i in 0..iters {
            let mut nonce = [0u8; 16];
            nonce[8..16].copy_from_slice(&(i as u64).to_be_bytes());
            let tag = encrypt_in_place_128(&key16, &nonce, &ad, &mut buf);
            decrypt_in_place_128(&key16, &nonce, &ad, &mut buf, &tag).unwrap();
        }
        let dt_aegis = t0.elapsed().as_secs_f64();
        // Both encrypt + decrypt processed `total_bytes * 2` bytes; report 1-way effective rate = 2x roundtrip
        let aegis_mibs = (total_bytes * 2.0) / dt_aegis / (1024.0 * 1024.0);
        let aegis_ns = (dt_aegis * 1e9) / (iters as f64 * 2.0);

        // AES-128-GCM (ring)
        let mut gcm_buf = vec![0xa5u8; pkt_len + 16];
        let t1 = Instant::now();
        for i in 0..iters {
            let mut n12 = [0u8; 12];
            n12[4..12].copy_from_slice(&(i as u64).to_be_bytes());
            gcm_buf.truncate(pkt_len);
            let tag = gcm_key
                .seal_in_place_separate_tag(
                    Nonce::assume_unique_for_key(n12),
                    Aad::from(&ad),
                    &mut gcm_buf[..pkt_len],
                )
                .unwrap();
            gcm_buf.extend_from_slice(tag.as_ref());
            gcm_key
                .open_in_place(
                    Nonce::assume_unique_for_key(n12),
                    Aad::from(&ad),
                    &mut gcm_buf,
                )
                .unwrap();
        }
        let dt_gcm = t1.elapsed().as_secs_f64();
        let gcm_mibs = (total_bytes * 2.0) / dt_gcm / (1024.0 * 1024.0);
        let gcm_ns = (dt_gcm * 1e9) / (iters as f64 * 2.0);

        // ChaCha20-Poly1305 (ring)
        let mut cc_buf = vec![0xa5u8; pkt_len + 16];
        let t2 = Instant::now();
        for i in 0..iters {
            let mut n12 = [0u8; 12];
            n12[4..12].copy_from_slice(&(i as u64).to_be_bytes());
            cc_buf.truncate(pkt_len);
            let tag = chacha_key
                .seal_in_place_separate_tag(
                    Nonce::assume_unique_for_key(n12),
                    Aad::from(&ad),
                    &mut cc_buf[..pkt_len],
                )
                .unwrap();
            cc_buf.extend_from_slice(tag.as_ref());
            chacha_key
                .open_in_place(
                    Nonce::assume_unique_for_key(n12),
                    Aad::from(&ad),
                    &mut cc_buf,
                )
                .unwrap();
        }
        let dt_cc = t2.elapsed().as_secs_f64();
        let cc_mibs = (total_bytes * 2.0) / dt_cc / (1024.0 * 1024.0);
        let cc_ns = (dt_cc * 1e9) / (iters as f64 * 2.0);

        println!(
            "pkt={pkt_len:5}B | AEGIS-128L: {:8.1} MiB/s ({:6.1} ns/op) | AES-128-GCM: {:8.1} MiB/s ({:6.1} ns/op) | ChaCha20: {:8.1} MiB/s ({:6.1} ns/op) | speedup_vs_gcm={:.2}x",
            aegis_mibs,
            aegis_ns,
            gcm_mibs,
            gcm_ns,
            cc_mibs,
            cc_ns,
            aegis_mibs / gcm_mibs
        );
    }

    // 2. Sliding-Window RLC FEC vs Fixed-Block RS(9,3) (both 33% redundancy!) under Gilbert-Elliott Burst Loss
    println!(
        "\n--- 2. Sliding-Window RLC (W=18, 33% OH) vs Block RS(9,3) (33% OH) under Gilbert-Elliott Burst Loss ---"
    );
    for &(label, p_gb, p_bg) in &[
        ("GE 5% (burst~2.5)", 0.021, 0.40),
        ("GE 10% (burst~3.3)", 0.033, 0.30),
        ("GE 15% (burst~4.0)", 0.044, 0.25),
    ] {
        let total_src = 2400usize;
        let mut rng_state = 0x1234_5678_9abc_def0u64 ^ ((p_gb * 1e6) as u64);
        let mut next_f64 = || -> f64 {
            rng_state = rng_state
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            ((rng_state >> 11) as f64) / ((1u64 << 53) as f64)
        };

        // Generate shared Gilbert-Elliott loss trace over wire slots (src + repair = 3200 packets).
        let total_wire = total_src + total_src / 3;
        let mut in_bad = false;
        let mut wire_lost = vec![false; total_wire];
        for slot in wire_lost.iter_mut() {
            let u = next_f64();
            if in_bad {
                if u < p_bg {
                    in_bad = false;
                }
            } else if u < p_gb {
                in_bad = true;
            }
            *slot = in_bad;
        }

        // Evaluate Block RS(9,3): every 9 src packets followed by 3 parities; recovers iff <=3 of 12 lost.
        let mut raw_delivered = 0usize;
        let mut rs_delivered = 0usize;
        let mut rs_rec_delay_sum = 0usize;
        let mut rs_rec_count = 0usize;
        for blk in 0..(total_src / 9) {
            let base = blk * 12;
            let mut lost_in_blk = 0usize;
            let mut src_lost_positions = Vec::new();
            for j in 0..12 {
                if wire_lost[base + j] {
                    lost_in_blk += 1;
                    if j < 9 {
                        src_lost_positions.push(j);
                    }
                } else if j < 9 {
                    raw_delivered += 1;
                    rs_delivered += 1;
                }
            }
            if !src_lost_positions.is_empty() && lost_in_blk <= 3 {
                // Must wait until enough of the 12 packets arrive (at least index 9 + needed parities - 1).
                let needed = src_lost_positions.len();
                let mut seen_good = 0usize;
                let mut solve_pos = 11usize;
                for j in 0..12 {
                    if !wire_lost[base + j] {
                        seen_good += 1;
                        if seen_good == 9 {
                            solve_pos = j;
                            break;
                        }
                    }
                }
                rs_delivered += needed;
                for &p in &src_lost_positions {
                    rs_rec_delay_sum += solve_pos.saturating_sub(p);
                    rs_rec_count += 1;
                }
            }
        }

        // Evaluate Sliding-Window RLC (W=18, 1 repair every 3 src packets = identical 33% overhead!).
        let mut enc = SlidingRlcEncoder::new(18);
        let mut dec = SlidingRlcDecoder::new(128);
        let mut rlc_delivered = HashSet::new();
        let mut sent_wire_pos = BTreeMap::new();
        let mut rlc_rec_delay_sum = 0usize;
        let mut rlc_rec_count = 0usize;
        let mut ge_est = GilbertElliottEstimator::new();
        let mut wire_idx = 0usize;
        let payload_sample = vec![0x33u8; 256];

        for i in 0..total_src {
            let seq = enc.push_source(&payload_sample);
            sent_wire_pos.insert(seq, wire_idx);
            let lost = wire_lost[wire_idx];
            wire_idx += 1;
            ge_est.observe(lost);
            if !lost {
                rlc_delivered.insert(seq);
                for (rseq, _) in dec.on_source(seq, &payload_sample) {
                    if rlc_delivered.insert(rseq) {
                        let d = wire_idx.saturating_sub(sent_wire_pos[&rseq]);
                        rlc_rec_delay_sum += d;
                        rlc_rec_count += 1;
                    }
                }
            }
            if (i + 1) % 3 == 0 {
                let rep = enc.generate_repair().unwrap();
                let rlost = wire_lost[wire_idx];
                wire_idx += 1;
                if !rlost {
                    for (rseq, _) in dec.on_repair(&rep) {
                        if rlc_delivered.insert(rseq) {
                            let d = wire_idx.saturating_sub(sent_wire_pos[&rseq]);
                            rlc_rec_delay_sum += d;
                            rlc_rec_count += 1;
                        }
                    }
                }
            }
        }

        let raw_pct = 100.0 * (raw_delivered as f64) / (total_src as f64);
        let rs_pct = 100.0 * (rs_delivered as f64) / (total_src as f64);
        let rlc_pct = 100.0 * (rlc_delivered.len() as f64) / (total_src as f64);
        let rs_avg_d = if rs_rec_count > 0 {
            rs_rec_delay_sum as f64 / rs_rec_count as f64
        } else {
            0.0
        };
        let rlc_avg_d = if rlc_rec_count > 0 {
            rlc_rec_delay_sum as f64 / rlc_rec_count as f64
        } else {
            0.0
        };
        println!(
            "{label:20} | raw={raw_pct:5.2}% | Block RS(9,3)={rs_pct:5.2}% (delay={rs_avg_d:4.2} pkt) | Sliding-RLC(W=18)={rlc_pct:5.2}% (delay={rlc_avg_d:4.2} pkt) | GE_est_loss={:.1}% burst={:.2}",
            ge_est.steady_loss_rate() * 100.0,
            ge_est.mean_burst_len()
        );
    }

    // 3. Hot-path scheduling overhead (ECF + 4D LinUCB + CoDel-ECN + RFC 6479 Replay)
    println!("\n--- 3. Control & Scheduler Hot-Path Overhead ---");
    let lanes = [
        LaneScheduleMetrics {
            alive: true,
            srtt_us: 22_000,
            rttvar_us: 3_000,
            queued_bytes: 32_768,
            cwnd_bytes: 128 * 1024,
            queue_full: false,
        },
        LaneScheduleMetrics {
            alive: true,
            srtt_us: 65_000,
            rttvar_us: 12_000,
            queued_bytes: 4_096,
            cwnd_bytes: 128 * 1024,
            queue_full: false,
        },
        LaneScheduleMetrics {
            alive: true,
            srtt_us: 19_000,
            rttvar_us: 2_000,
            queued_bytes: 0,
            cwnd_bytes: 128 * 1024,
            queue_full: false,
        },
        LaneScheduleMetrics {
            alive: true,
            srtt_us: 24_000,
            rttvar_us: 4_000,
            queued_bytes: 8_192,
            cwnd_bytes: 128 * 1024,
            queue_full: false,
        },
    ];
    let mut bandit = LinUcbPathBandit::new(2, 0.25);
    let mut codel = CoDelSojournAqm::default();
    let mut replay = ReplayWindow256::new();
    let c0 = LinUcbPathBandit::context(22_000, 1_000, 0.0);
    let c1 = LinUcbPathBandit::context(18_000, 500, 0.01);
    let mut ip4 = [0u8; 20];
    ip4[0] = 0x45;
    ip4[1] = 0x02;
    let now = Instant::now();
    let ops = 500_000usize;
    let t0 = Instant::now();
    let mut sink = 0usize;
    for i in 0..ops {
        sink ^= select_lane_ecf(i & 3, &lanes);
        let arm = bandit.select(&[(0, c0), (1, c1)]).unwrap_or(0);
        if i & 15 == 0 {
            bandit.observe_reward(arm, &c1, 0.9);
        }
        let _ = codel.evaluate(now, now);
        sink ^= usize::from(replay.accept(i as u64));
        ip4[1] = 0x02;
        sink ^= usize::from(mark_inner_l3_ecn_ce(&mut ip4));
    }
    let dt_ns = t0.elapsed().as_secs_f64() * 1e9 / (ops as f64);
    println!(
        "ECF(4-lane) + LinUCB(4D) + CoDel + RFC6479 + RFC6040-ECN combined: {:.1} ns/pkt (sink={sink})",
        dt_ns
    );
}

// ============================================================================
// Mode 2: Live Native v2 Exit Server (TCP REALITY+kTLS + UDP AEGIS-RLC + Inline L4)
// ============================================================================

async fn run_server(bind_str: &str, echo_port: u16, fec_interval: i32) {
    let kp = RealityKeypair::generate();
    let short_id = vec![0xaa, 0xbb, 0xcc, 0xdd];
    let pub_hex = hex::encode(kp.public_key);
    let sid_hex = hex::encode(&short_id);

    let cfg = RealityServerConfig {
        dest: "127.0.0.1:1".to_owned(),
        server_names: vec!["www.microsoft.com".to_owned()],
        private_key: kp.private_key,
        short_ids: vec![short_id],
        max_time_diff_secs: 120,
        max_fallback_conns: 32,
        padding: false,
        ktls: true,
    };

    let tcp_listener = TcpListener::bind(bind_str)
        .await
        .expect("bind native v2 TCP listener");
    let local_tcp = tcp_listener.local_addr().unwrap();
    let udp_sock = UdpSocket::bind(local_tcp)
        .await
        .expect("bind native v2 UDP socket");
    let local_udp = udp_sock.local_addr().unwrap();

    let (egress_tx, mut egress_rx) = mpsc::channel::<(L3FrameFlags, Bytes)>(4096);
    let srv = Arc::new(NativeL3ExitServer::new(cfg, egress_tx));
    if fec_interval < 0 {
        srv.set_forced_udp_fec_interval(UDP_FEC_DISABLED);
    } else if fec_interval > 0 {
        srv.set_forced_udp_fec_interval(fec_interval as usize);
    }
    let _accept_task = srv.spawn_accept_loop(tcp_listener);
    let _udp_task = srv.spawn_udp_loop(udp_sock);

    // L3 packet echo reflector (swaps src<->dst IP & sport<->dport and bounces back through exit_server).
    let srv_bounce = Arc::clone(&srv);
    tokio::spawn(async move {
        while let Some((flags, payload)) = egress_rx.recv().await {
            let mut pkt = payload.to_vec();
            if swap_l3_l4_endpoints(&mut pkt, flags) {
                let _ = srv_bounce.dispatch_return_packet(flags, pkt);
            }
        }
    });

    // Local TCP echo server for Inline L4 multiplexed stream benchmarks (dual-stack bind).
    let echo_bind = if local_tcp.is_ipv6() {
        SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), echo_port)
    } else {
        SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), echo_port)
    };
    let echo_listener = TcpListener::bind(echo_bind)
        .await
        .expect("bind L4 echo target");
    let actual_echo_port = echo_listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = echo_listener.accept().await else {
                break;
            };
            let _ = s.set_nodelay(true);
            tokio::spawn(async move {
                let mut buf = vec![0u8; 32 * 1024];
                while let Ok(n) = s.read(&mut buf).await {
                    if n == 0 {
                        break;
                    }
                    if s.write_all(&buf[..n]).await.is_err() {
                        break;
                    }
                }
            });
        }
    });

    println!(
        "READY pub={pub_hex} short_id={sid_hex} tcp_port={} udp_port={} echo_port={actual_echo_port}",
        local_tcp.port(),
        local_udp.port()
    );
    std::future::pending::<()>().await;
}

fn swap_l3_l4_endpoints(pkt: &mut [u8], flags: L3FrameFlags) -> bool {
    let off = if flags.is_vnet_gso() { 10 } else { 0 };
    if pkt.len() <= off {
        return false;
    }
    let ip = &mut pkt[off..];
    match ip[0] >> 4 {
        4 if ip.len() >= 28 => {
            let ihl = ((ip[0] & 0x0f) as usize) * 4;
            if ip.len() < ihl + 4 {
                return false;
            }
            for i in 0..4 {
                ip.swap(12 + i, 16 + i);
            }
            ip.swap(ihl, ihl + 2);
            ip.swap(ihl + 1, ihl + 3);
            true
        }
        6 if ip.len() >= 44 => {
            for i in 0..16 {
                ip.swap(8 + i, 24 + i);
            }
            ip.swap(40, 42);
            ip.swap(41, 43);
            true
        }
        _ => false,
    }
}

// ============================================================================
// Mode 3: Live Native v2 Client E2E Verification Suite
// ============================================================================

async fn run_client(
    server_addr: &str,
    pub_hex: &str,
    sid_hex: &str,
    echo_target_str: &str,
    lanes: usize,
    fec_interval: i32,
) {
    let pub_key: [u8; 32] = hex::decode(pub_hex)
        .expect("valid pub_hex")
        .try_into()
        .expect("32-byte pubkey");
    let short_id = hex::decode(sid_hex).expect("valid short_id_hex");
    let echo_target: SocketAddr = echo_target_str.parse().expect("valid echo_target ip:port");
    let port: u16 = server_addr
        .rsplit_once(':')
        .and_then(|(_, p)| p.parse().ok())
        .unwrap_or(19443);

    println!(
        "=== Vela Native Protocol v2 Live Client Test (arch={} aegis={} lanes={} fec_interval={}) ===",
        std::env::consts::ARCH,
        active_backend(),
        lanes,
        fec_interval
    );

    let (in_tx, mut in_rx) = mpsc::channel(4096);
    let client = NativeL3ClientPool::new(in_tx);
    let target = NativeL3EndpointTarget {
        id: "native:v2-live".to_owned(),
        public_endpoints: vec![server_addr.to_owned()],
        reality_public_key: pub_key,
        reality_short_id: short_id,
        reality_sni: "www.microsoft.com".to_owned(),
        reality_listen_port: port,
        parallel_lanes: lanes,
        fingerprint: FingerprintProfile::Chrome,
    };
    client.sync_endpoints(vec![target]);

    // 1. Wait for Shared-Slot Multi-Lane Handshake + UDP AEGIS-128L Activation + All-Lane RTT
    let t_hs = Instant::now();
    let ready_stats = tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            let _ = client
                .measure_rtt("native:v2-live", Duration::from_secs(2))
                .await;
            if let Some(st) = client.endpoint_stats("native:v2-live") {
                if st.negotiated_slot > 0 && st.udp_active && st.lane_srtt_us.iter().all(|&r| r > 0)
                {
                    return st;
                }
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .expect("native v2 handshake & UDP activation timed out");
    println!(
        "[1] Handshake + Shared Slot + UDP AEGIS Ready in {:.1} ms | slot={} lanes_rtt_ms={:?}",
        t_hs.elapsed().as_secs_f64() * 1000.0,
        ready_stats.negotiated_slot,
        ready_stats
            .lane_srtt_us
            .iter()
            .map(|&u| format!("{:.2}", u as f64 / 1000.0))
            .collect::<Vec<_>>()
    );

    if fec_interval < 0 {
        client.set_udp_fec_interval("native:v2-live", UDP_FEC_DISABLED);
    } else if fec_interval > 0 {
        client.set_udp_fec_interval("native:v2-live", fec_interval as usize);
    }

    // 2. Dual-Stack L3 Multi-Lane TCP Tunnel Throughput & RTT (IPv4 + IPv6)
    let local_v4 = Ipv4Addr::new(172, 19, 0, 1);
    let remote_v4 = Ipv4Addr::new(1, 1, 1, 1);
    let local_v6: Ipv6Addr = "fdfe:dcba:9876::1".parse().unwrap();
    let remote_v6: Ipv6Addr = "2606:4700:4700::1111".parse().unwrap();

    // Drain any stray packets first.
    while in_rx.try_recv().is_ok() {}

    let l3_tcp_count = 400usize;
    let payload_1200 = vec![0x5au8; 1200];
    let t_l3 = Instant::now();
    let mut l3_sent = 0usize;
    for i in 0..l3_tcp_count {
        let pkt = if i % 4 == 0 {
            build_ipv6_tcp_like(local_v6, remote_v6, 40000 + (i as u16), 443, &payload_1200)
        } else {
            build_ipv4_tcp(local_v4, remote_v4, 40000 + (i as u16), 443, &payload_1200)
        };
        if client.try_send_packet(
            "native:v2-live",
            (i as u64) * 2654435761,
            L3FrameFlags::RAW_IP,
            Bytes::from(pkt),
        ) {
            l3_sent += 1;
        }
    }
    let mut l3_got_v4 = 0usize;
    let mut l3_got_v6 = 0usize;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(6);
    while l3_got_v4 + l3_got_v6 < l3_sent {
        let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
        if rem.is_zero() {
            break;
        }
        match tokio::time::timeout(rem, in_rx.recv()).await {
            Ok(Some(p)) if !p.payload.is_empty() => {
                if p.payload[0] >> 4 == 4 {
                    l3_got_v4 += 1;
                } else if p.payload[0] >> 4 == 6 {
                    l3_got_v6 += 1;
                }
            }
            _ => break,
        }
    }
    let dt_l3 = t_l3.elapsed().as_secs_f64();
    let l3_mbps = ((l3_got_v4 + l3_got_v6) as f64 * 1240.0 * 8.0 * 2.0) / dt_l3 / 1e6;
    println!(
        "[2] L3 Multi-Lane Dual-Stack Echo: {}/{} (v4={l3_got_v4} v6={l3_got_v6}) in {:.1} ms | duplex_rate={:.2} Mbps",
        l3_got_v4 + l3_got_v6,
        l3_sent,
        dt_l3 * 1000.0,
        l3_mbps
    );

    // 3. UDP AEGIS-128L + Sliding-Window RLC Real-Time Datagram Stream (Burst-Loss Resilience)
    while in_rx.try_recv().is_ok() {}
    let udp_count = 300usize;
    let mut sent_ts: BTreeMap<u32, Instant> = BTreeMap::new();
    let mut rtts_ms: Vec<f64> = Vec::with_capacity(udp_count);
    let mut got_ids: HashSet<u32> = HashSet::new();

    for i in 0..udp_count {
        let mut pdata = vec![0x77u8; 800];
        pdata[0..4].copy_from_slice(&(i as u32).to_be_bytes());
        let pkt = if i % 2 == 0 {
            build_ipv4_udp(local_v4, remote_v4, 50000 + (i as u16), 5300, &pdata)
        } else {
            build_ipv6_udp(local_v6, remote_v6, 50000 + (i as u16), 5300, &pdata)
        };
        sent_ts.insert(i as u32, Instant::now());
        let _ = client.try_send_packet_udp_only(
            "native:v2-live",
            L3FrameFlags::RAW_IP,
            Bytes::from(pkt),
        );
        // Pace lightly at ~1 ms so sliding-window RLC repairs interleave cleanly.
        tokio::time::sleep(Duration::from_millis(1)).await;
        while let Ok(got) = in_rx.try_recv() {
            if let Some(id) = extract_udp_test_id(&got.payload) {
                if got_ids.insert(id) {
                    if let Some(ts) = sent_ts.get(&id) {
                        rtts_ms.push(ts.elapsed().as_secs_f64() * 1000.0);
                    }
                }
            }
        }
    }
    let drain_end = tokio::time::Instant::now() + Duration::from_millis(1500);
    while got_ids.len() < udp_count {
        let rem = drain_end.saturating_duration_since(tokio::time::Instant::now());
        if rem.is_zero() {
            break;
        }
        match tokio::time::timeout(rem, in_rx.recv()).await {
            Ok(Some(got)) => {
                if let Some(id) = extract_udp_test_id(&got.payload) {
                    if got_ids.insert(id) {
                        if let Some(ts) = sent_ts.get(&id) {
                            rtts_ms.push(ts.elapsed().as_secs_f64() * 1000.0);
                        }
                    }
                }
            }
            _ => break,
        }
    }
    rtts_ms.sort_by(|a, b| a.partial_cmp(b).unwrap());
    let p50 = percentile(&rtts_ms, 0.50);
    let p99 = percentile(&rtts_ms, 0.99);
    let st_after_udp = client.endpoint_stats("native:v2-live").unwrap();
    println!(
        "[3] UDP AEGIS-128L + Sliding-RLC Dual-Stack: {}/{} ({:.2}%) | P50={:.2} ms P99={:.2} ms | tx_src={} tx_rep={} rx_recovered={}",
        got_ids.len(),
        udp_count,
        100.0 * got_ids.len() as f64 / udp_count as f64,
        p50,
        p99,
        st_after_udp.udp_tx_source,
        st_after_udp.udp_tx_repair,
        st_after_udp.udp_rx_recovered
    );

    // 4. 0-RTT UDP Port/IP Migration Test
    while in_rx.try_recv().is_ok() {}
    let t_mig = Instant::now();
    client.trigger_udp_rebind("native:v2-live");
    tokio::time::sleep(Duration::from_millis(30)).await;
    let mig_count = 40usize;
    let mut mig_got: HashSet<u32> = HashSet::new();
    let mut first_mig_ms = None;
    for i in 0..mig_count {
        let id = 10_000 + i as u32;
        let mut pdata = vec![0x99u8; 256];
        pdata[0..4].copy_from_slice(&id.to_be_bytes());
        let pkt = build_ipv4_udp(local_v4, remote_v4, 52000 + (i as u16), 5300, &pdata);
        let _ = client.try_send_packet_udp_only(
            "native:v2-live",
            L3FrameFlags::RAW_IP,
            Bytes::from(pkt),
        );
        tokio::time::sleep(Duration::from_millis(2)).await;
        while let Ok(got) = in_rx.try_recv() {
            if let Some(rid) = extract_udp_test_id(&got.payload) {
                if rid >= 10_000 && mig_got.insert(rid) && first_mig_ms.is_none() {
                    first_mig_ms = Some(t_mig.elapsed().as_secs_f64() * 1000.0);
                }
            }
        }
    }
    let mig_end = tokio::time::Instant::now() + Duration::from_millis(1000);
    while mig_got.len() < mig_count {
        let rem = mig_end.saturating_duration_since(tokio::time::Instant::now());
        if rem.is_zero() {
            break;
        }
        match tokio::time::timeout(rem, in_rx.recv()).await {
            Ok(Some(got)) => {
                if let Some(rid) = extract_udp_test_id(&got.payload) {
                    if rid >= 10_000 && mig_got.insert(rid) && first_mig_ms.is_none() {
                        first_mig_ms = Some(t_mig.elapsed().as_secs_f64() * 1000.0);
                    }
                }
            }
            _ => break,
        }
    }
    println!(
        "[4] 0-RTT UDP Connection Migration: {}/{} delivered | first_reply={:.2} ms",
        mig_got.len(),
        mig_count,
        first_mig_ms.unwrap_or(-1.0)
    );

    // 5. Inline L4 Multiplexed TCP Stream (Latency + Bulk 8 MiB Duplex Throughput, Zero TCP-over-TCP)
    let t_open = Instant::now();
    let mut l4 = client
        .open_l4_stream(
            "native:v2-live",
            NativeL4Target::Ip(echo_target),
            Duration::from_secs(5),
        )
        .await
        .expect("open inline L4 stream");
    let open_ms = t_open.elapsed().as_secs_f64() * 1000.0;

    let mut l4_rtts = Vec::with_capacity(20);
    let ping64 = [0x44u8; 64];
    let mut pong64 = [0u8; 64];
    for _ in 0..20 {
        let ts = Instant::now();
        l4.write_all(&ping64).await.unwrap();
        l4.read_exact(&mut pong64).await.unwrap();
        assert_eq!(pong64, ping64);
        l4_rtts.push(ts.elapsed().as_secs_f64() * 1000.0);
    }
    l4_rtts.sort_by(|a, b| a.partial_cmp(b).unwrap());

    let bulk_bytes = 8 * 1024 * 1024usize;
    let chunk = vec![0x6du8; 16 * 1024];
    let (mut l4_rd, mut l4_wr) = tokio::io::split(l4);
    let t_bulk = Instant::now();
    let writer_task = tokio::spawn(async move {
        let mut left = bulk_bytes;
        while left > 0 {
            let n = left.min(chunk.len());
            l4_wr.write_all(&chunk[..n]).await.unwrap();
            left -= n;
        }
        l4_wr.shutdown().await.unwrap();
    });
    let mut total_read = 0usize;
    let mut rbuf = vec![0u8; 32 * 1024];
    while total_read < bulk_bytes {
        let n = l4_rd.read(&mut rbuf).await.unwrap();
        if n == 0 {
            break;
        }
        total_read += n;
    }
    writer_task.await.unwrap();
    assert_eq!(
        total_read, bulk_bytes,
        "inline L4 stream truncated: expected {bulk_bytes} bytes, got {total_read}"
    );
    let dt_bulk = t_bulk.elapsed().as_secs_f64();
    let bulk_mbps = (total_read as f64 * 8.0 * 2.0) / dt_bulk / 1e6;
    println!(
        "[5] Inline L4 TCP Stream (Zero TCP-over-TCP): open={open_ms:.2} ms | 64B P50={:.2} ms P99={:.2} ms | 8MiB echo={total_read}B duplex={bulk_mbps:.2} Mbps",
        percentile(&l4_rtts, 0.50),
        percentile(&l4_rtts, 0.99),
    );

    let final_st = client.endpoint_stats("native:v2-live").unwrap();
    println!(
        "[6] Final Telemetry: slot={} tcp_tx={} tcp_rx={} udp_tx_src={} udp_tx_rep={} udp_rx_src={} udp_rx_rec={} ecn_ce={} acks_thinned={}",
        final_st.negotiated_slot,
        final_st.tcp_tx_frames,
        final_st.tcp_rx_frames,
        final_st.udp_tx_source,
        final_st.udp_tx_repair,
        final_st.udp_rx_source,
        final_st.udp_rx_recovered,
        final_st.ecn_ce_marked,
        final_st.pure_acks_thinned,
    );
}

fn percentile(sorted: &[f64], p: f64) -> f64 {
    if sorted.is_empty() {
        return 0.0;
    }
    let idx = ((sorted.len() - 1) as f64 * p).round() as usize;
    sorted[idx.min(sorted.len() - 1)]
}

fn extract_udp_test_id(pkt: &[u8]) -> Option<u32> {
    if pkt.len() < 32 {
        return None;
    }
    match pkt[0] >> 4 {
        4 if pkt.len() >= 32 && pkt[9] == 17 => {
            Some(u32::from_be_bytes(pkt[28..32].try_into().ok()?))
        }
        6 if pkt.len() >= 52 && pkt[6] == 17 => {
            Some(u32::from_be_bytes(pkt[48..52].try_into().ok()?))
        }
        _ => None,
    }
}

fn internet_checksum(data: &[u8]) -> u16 {
    let mut sum = 0u32;
    let mut chunks = data.chunks_exact(2);
    for c in &mut chunks {
        sum += u16::from_be_bytes([c[0], c[1]]) as u32;
    }
    if let Some(&b) = chunks.remainder().first() {
        sum += (b as u32) << 8;
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

fn build_ipv4_tcp(src: Ipv4Addr, dst: Ipv4Addr, sport: u16, dport: u16, payload: &[u8]) -> Vec<u8> {
    let total_len = 40 + payload.len();
    let mut pkt = vec![0u8; total_len];
    pkt[0] = 0x45;
    pkt[1] = 0x02; // ECT(0) so CoDel RFC 6040 ECN marking can engage if queued
    pkt[2..4].copy_from_slice(&(total_len as u16).to_be_bytes());
    pkt[8] = 64;
    pkt[9] = 6;
    pkt[12..16].copy_from_slice(&src.octets());
    pkt[16..20].copy_from_slice(&dst.octets());
    let ip_csum = internet_checksum(&pkt[..20]);
    pkt[10..12].copy_from_slice(&ip_csum.to_be_bytes());
    pkt[20..22].copy_from_slice(&sport.to_be_bytes());
    pkt[22..24].copy_from_slice(&dport.to_be_bytes());
    pkt[32] = 0x50;
    pkt[40..].copy_from_slice(payload);
    pkt
}

fn build_ipv6_tcp_like(
    src: Ipv6Addr,
    dst: Ipv6Addr,
    sport: u16,
    dport: u16,
    payload: &[u8],
) -> Vec<u8> {
    let plen = 20 + payload.len();
    let mut pkt = vec![0u8; 40 + plen];
    pkt[0] = 0x60;
    pkt[1] = 0x20; // ECT(0)
    pkt[4..6].copy_from_slice(&(plen as u16).to_be_bytes());
    pkt[6] = 6;
    pkt[7] = 64;
    pkt[8..24].copy_from_slice(&src.octets());
    pkt[24..40].copy_from_slice(&dst.octets());
    pkt[40..42].copy_from_slice(&sport.to_be_bytes());
    pkt[42..44].copy_from_slice(&dport.to_be_bytes());
    pkt[52] = 0x50;
    pkt[60..].copy_from_slice(payload);
    pkt
}

fn build_ipv4_udp(src: Ipv4Addr, dst: Ipv4Addr, sport: u16, dport: u16, payload: &[u8]) -> Vec<u8> {
    let udp_len = 8 + payload.len();
    let total_len = 20 + udp_len;
    let mut pkt = vec![0u8; total_len];
    pkt[0] = 0x45;
    pkt[2..4].copy_from_slice(&(total_len as u16).to_be_bytes());
    pkt[8] = 64;
    pkt[9] = 17;
    pkt[12..16].copy_from_slice(&src.octets());
    pkt[16..20].copy_from_slice(&dst.octets());
    let ip_csum = internet_checksum(&pkt[..20]);
    pkt[10..12].copy_from_slice(&ip_csum.to_be_bytes());
    pkt[20..22].copy_from_slice(&sport.to_be_bytes());
    pkt[22..24].copy_from_slice(&dport.to_be_bytes());
    pkt[24..26].copy_from_slice(&(udp_len as u16).to_be_bytes());
    pkt[28..].copy_from_slice(payload);
    pkt
}

fn build_ipv6_udp(src: Ipv6Addr, dst: Ipv6Addr, sport: u16, dport: u16, payload: &[u8]) -> Vec<u8> {
    let udp_len = 8 + payload.len();
    let mut pkt = vec![0u8; 40 + udp_len];
    pkt[0] = 0x60;
    pkt[4..6].copy_from_slice(&(udp_len as u16).to_be_bytes());
    pkt[6] = 17;
    pkt[7] = 64;
    pkt[8..24].copy_from_slice(&src.octets());
    pkt[24..40].copy_from_slice(&dst.octets());
    pkt[40..42].copy_from_slice(&sport.to_be_bytes());
    pkt[42..44].copy_from_slice(&dport.to_be_bytes());
    pkt[44..46].copy_from_slice(&(udp_len as u16).to_be_bytes());
    pkt[48..].copy_from_slice(payload);
    pkt
}
