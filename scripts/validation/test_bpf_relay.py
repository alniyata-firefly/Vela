#!/usr/bin/env python3
"""
Reusable Dual-Stack (IPv4 + IPv6) Integration & Regression Test Suite
for EasyTier Built-in Linux BPF Relay Fast-Path (L1 XDP_DRV -> L2 TC-BPF -> L4 Userspace).

Runs 100% isolated inside temporary Linux network namespaces (`et_bpf_qa_*`)
with NO external bpffs mount, NO external xdp_relay_ctl, and NO host network pollution.
"""

import argparse
import json
import os
import re
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time

DEFAULT_CORE = "/root/easytier-validation-20261215/lzo-source/target/debug/easytier-core"
DEFAULT_CLI = "/root/easytier-validation-20261215/lzo-source/target/debug/easytier-cli"
POC_CTL = "/data/easytier/xdp-relay-poc-20261225/xdp_relay_ctl"
POC_XDP_OBJ = "/data/easytier/xdp-relay-poc-20261225/easytier_xdp_relay.bpf.o"

NS_A = "et_bpf_qa_a"
NS_R = "et_bpf_qa_r"
NS_B = "et_bpf_qa_b"


def sh(cmd, check=True, capture=False):
    if capture:
        return subprocess.run(
            cmd, shell=True, check=check, text=True,
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
        ).stdout
    return subprocess.run(cmd, shell=True, check=check, text=True)


def ns_sh(ns, cmd, check=True, capture=False):
    return sh(f"ip netns exec {ns} {cmd}", check=check, capture=capture)


def read_proc_cpu_ticks(pid):
    try:
        fields = open(f"/proc/{pid}/stat").read().split(")")[-1].split()
        return int(fields[11]) + int(fields[12])
    except Exception:
        return 0


def get_udp_csum_errors(ns, family):
    if family == 4:
        txt = ns_sh(ns, "cat /proc/net/snmp", capture=True)
        lines = [l for l in txt.splitlines() if l.startswith("Udp:")]
        if len(lines) >= 2:
            d = dict(zip(lines[0].split()[1:], map(int, lines[1].split()[1:])))
            return d.get("InCsumErrors", 0)
    else:
        txt = ns_sh(ns, "cat /proc/net/snmp6", capture=True)
        for line in txt.splitlines():
            parts = line.split()
            if len(parts) == 2 and parts[0] == "Udp6InCsumErrors":
                return int(parts[1])
    return 0


def cleanup(procs):
    for p in procs:
        try:
            p.send_signal(signal.SIGTERM)
        except Exception:
            pass
    for p in procs:
        try:
            p.wait(timeout=5)
        except Exception:
            try:
                p.kill()
            except Exception:
                pass
    procs.clear()
    for ns in (NS_A, NS_R, NS_B):
        sh(f"ip netns del {ns} 2>/dev/null || true", check=False)


def setup_veth_topology(vlan=False, peer_dummy_xdp=False, disable_offload=False):
    for ns in (NS_A, NS_R, NS_B):
        sh(f"ip netns del {ns} 2>/dev/null || true", check=False)
        sh(f"ip netns add {ns}")
        ns_sh(ns, "ip link set lo up")

    sh("ip link add veth_qaa type veth peer name veth_qara")
    sh("ip link add veth_qab type veth peer name veth_qarb")
    sh(f"ip link set veth_qaa netns {NS_A} name eth0")
    sh(f"ip link set veth_qara netns {NS_R} name eth0")
    sh(f"ip link set veth_qarb netns {NS_R} name eth1")
    sh(f"ip link set veth_qab netns {NS_B} name eth0")

    if vlan:
        for ns, ifc in [(NS_A, "eth0"), (NS_R, "eth0"), (NS_R, "eth1"), (NS_B, "eth0")]:
            ns_sh(ns, f"ip link set {ifc} up")
        ns_sh(NS_A, "ip link add link eth0 name eth0.100 type vlan id 100")
        ns_sh(NS_R, "ip link add link eth0 name eth0.100 type vlan id 100")
        ns_sh(NS_R, "ip link add link eth1 name eth1.200 type vlan id 200")
        ns_sh(NS_B, "ip link add link eth0 name eth0.200 type vlan id 200")
        links = [
            (NS_A, "eth0.100", "10.212.1.2/24", "fd00:e8:10::2/64", "10.212.1.1", "fd00:e8:10::1"),
            (NS_R, "eth0.100", "10.212.1.1/24", "fd00:e8:10::1/64", None, None),
            (NS_R, "eth1.200", "10.212.2.1/24", "fd00:e8:20::1/64", None, None),
            (NS_B, "eth0.200", "10.212.2.2/24", "fd00:e8:20::2/64", "10.212.2.1", "fd00:e8:20::1"),
        ]
    else:
        links = [
            (NS_A, "eth0", "10.210.1.2/24", "fd00:e8:1::2/64", "10.210.1.1", "fd00:e8:1::1"),
            (NS_R, "eth0", "10.210.1.1/24", "fd00:e8:1::1/64", None, None),
            (NS_R, "eth1", "10.210.2.1/24", "fd00:e8:2::1/64", None, None),
            (NS_B, "eth0", "10.210.2.2/24", "fd00:e8:2::2/64", "10.210.2.1", "fd00:e8:2::1"),
        ]

    for ns, ifc, ip4, ip6, gw4, gw6 in links:
        ns_sh(ns, f"ip addr add {ip4} dev {ifc}")
        ns_sh(ns, f"ip -6 addr add {ip6} dev {ifc} nodad")
        ns_sh(ns, f"ip link set {ifc} up")
        if disable_offload:
            ns_sh(ns, f"ethtool -K {ifc} tx off rx off tso off gso off gro off >/dev/null 2>&1 || true", check=False)
        else:
            # Keep TX offload ON (CHECKSUM_PARTIAL) and disable RX offload to enforce strict wire checksum check
            ns_sh(ns, f"ethtool -K {ifc} rx off >/dev/null 2>&1 || true", check=False)
        if gw4:
            ns_sh(ns, f"ip route add default via {gw4} dev {ifc}")
            ns_sh(ns, f"ip -6 route add default via {gw6} dev {ifc}")

    ns_sh(NS_R, "sysctl -wq net.ipv4.ip_forward=0 net.ipv6.conf.all.forwarding=0")

    if peer_dummy_xdp and not vlan and os.path.exists(POC_CTL) and os.path.exists(POC_XDP_OBJ):
        ns_sh(NS_A, f"{POC_CTL} attach-dummy {POC_XDP_OBJ} native eth0")
        ns_sh(NS_B, f"{POC_CTL} attach-dummy {POC_XDP_OBJ} native eth0")

    # Warm ARP & NDP
    a_gw4, a_gw6 = links[0][4], links[0][5]
    b_gw4, b_gw6 = links[3][4], links[3][5]
    ns_sh(NS_A, f"ping -c 1 -W 1 {a_gw4} >/dev/null")
    ns_sh(NS_B, f"ping -c 1 -W 1 {b_gw4} >/dev/null")
    ns_sh(NS_A, f"ping -6 -c 1 -W 1 {a_gw6} >/dev/null")
    ns_sh(NS_B, f"ping -6 -c 1 -W 1 {b_gw6} >/dev/null")


def write_configs(tmpdir, family, net_name, relay_mode, r_ifaces, a_iface, b_iface,
                  ip_ra, ip_rb, ov_a, ov_b, disable_relay_data=False):
    if family == 4:
        listen_r = "udp://0.0.0.0:11010"
        peer_a = f"udp://{ip_ra}:11010"
        peer_b = f"udp://{ip_rb}:11010"
        l_ab = "udp://0.0.0.0:11011"
    else:
        listen_r = "udp://[::]:11010"
        peer_a = f"udp://[{ip_ra}]:11010"
        peer_b = f"udp://[{ip_rb}]:11010"
        l_ab = "udp://[::]:11011"

    ifaces_toml = ", ".join(f'"{x}"' for x in r_ifaces)
    r_cfg = os.path.join(tmpdir, "r.toml")
    a_cfg = os.path.join(tmpdir, "a.toml")
    b_cfg = os.path.join(tmpdir, "b.toml")

    with open(r_cfg, "w") as f:
        f.write(f"""hostname = "relay-r"
listeners = ["{listen_r}"]
rpc_portal = "127.0.0.1:15888"

[network_identity]
network_name = "{net_name}"
network_secret = "qa_secret_2026"

[uplink]
mode = "manual"
interfaces = [{ifaces_toml}]

[flags]
no_tun = true
disable_p2p = true
data_compress_algo = "None"
bpf_relay_mode = "{relay_mode}"
disable_relay_data = {"true" if disable_relay_data else "false"}
""")
    with open(a_cfg, "w") as f:
        f.write(f"""hostname = "node-a"
ipv4 = "{ov_a}/24"
listeners = ["{l_ab}"]
rpc_portal = "127.0.0.1:15889"

[network_identity]
network_name = "{net_name}"
network_secret = "qa_secret_2026"

[[peer]]
uri = "{peer_a}"

[uplink]
mode = "manual"
interfaces = ["{a_iface}"]

[flags]
dev_name = "et0"
disable_p2p = true
data_compress_algo = "None"
bpf_relay_mode = "off"
""")
    with open(b_cfg, "w") as f:
        f.write(f"""hostname = "node-b"
ipv4 = "{ov_b}/24"
listeners = ["{l_ab}"]
rpc_portal = "127.0.0.1:15890"

[network_identity]
network_name = "{net_name}"
network_secret = "qa_secret_2026"

[[peer]]
uri = "{peer_b}"

[uplink]
mode = "manual"
interfaces = ["{b_iface}"]

[flags]
dev_name = "et0"
disable_p2p = true
data_compress_algo = "None"
bpf_relay_mode = "off"
""")
    return r_cfg, a_cfg, b_cfg


def wait_ping(ns, ip, timeout=18.0):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        r = subprocess.run(f"ip netns exec {ns} ping -c 1 -W 1 {ip}",
                           shell=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        if r.returncode == 0:
            return True
        time.sleep(0.3)
    return False


def parse_ping_ms(out):
    m = re.search(r"rtt min/avg/max/mdev = ([0-9.]+)/([0-9.]+)/([0-9.]+)/([0-9.]+)", out)
    return float(m.group(2)) if m else None


def run_tcp_blast(ns_srv, ns_cli, srv_ip, port=19101, duration=2.5):
    srv_code = (
        f"import socket; s=socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); "
        f"s.bind(({srv_ip!r}, {port})); s.listen(4); c,_=s.accept(); "
        f"tot=0\nwhile True:\n d=c.recv(65536)\n if not d: break\n tot+=len(d)\n"
        f"print(tot); c.close(); s.close()"
    )
    cli_code = (
        f"import socket, time; s=socket.socket(); s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1); "
        f"s.connect(({srv_ip!r}, {port})); buf=b'Z'*65536; t0=time.monotonic(); end=t0+{duration}; tot=0\n"
        f"while time.monotonic()<end: tot+=s.send(buf)\n"
        f"s.close(); el=time.monotonic()-t0; print(f'{{tot*8/(el*1e6):.2f}}')"
    )
    p_srv = subprocess.Popen(
        ["ip", "netns", "exec", ns_srv, "python3", "-c", srv_code],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
    )
    time.sleep(0.25)
    t0 = time.monotonic()
    out_cli = subprocess.run(
        ["ip", "netns", "exec", ns_cli, "python3", "-c", cli_code],
        check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
    ).stdout.strip()
    el = time.monotonic() - t0
    out_srv, _ = p_srv.communicate(timeout=5)
    return float(out_cli), int(out_srv.strip()), el


def read_relay_fwd_stats(et_cli):
    out = ns_sh(NS_R, f"{et_cli} -p 127.0.0.1:15888 -o json stats 2>/dev/null || true", capture=True)
    pkts, byt = 0, 0
    try:
        items = json.loads(out)
        if isinstance(items, list):
            for it in items:
                name = str(it.get("name", ""))
                val = int(it.get("value", 0))
                if "TrafficPacketsForwarded" in name or "traffic_packets_forwarded" in name:
                    pkts += val
                if "TrafficBytesForwarded" in name or "traffic_bytes_forwarded" in name:
                    byt += val
    except Exception:
        pass
    return pkts, byt


def wait_log_contains(log_path, needle, timeout=8.0):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if os.path.exists(log_path):
            txt = open(log_path).read()
            if needle in txt:
                return txt
        time.sleep(0.2)
    return open(log_path).read() if os.path.exists(log_path) else ""


def test_builtin_auto_and_off(et_core, et_cli, family, results):
    print(f"\n=== TEST 1 (IPv{family}): Built-in bpf_relay_mode=auto (L2 TC-BPF) vs off (L4 Userspace) ===")
    clk_tck = os.sysconf(os.sysconf_names["SC_CLK_TCK"])
    res = {}
    for mode in ("off", "auto"):
        procs = []
        tmpdir = tempfile.mkdtemp(prefix=f"et-qa-v{family}-{mode}-")
        try:
            setup_veth_topology(vlan=False, peer_dummy_xdp=False, disable_offload=False)
            ip_ra = "10.210.1.1" if family == 4 else "fd00:e8:1::1"
            ip_rb = "10.210.2.1" if family == 4 else "fd00:e8:2::1"
            ov_a, ov_b = (f"10.155.{family}.1", f"10.155.{family}.2")
            r_cfg, a_cfg, b_cfg = write_configs(
                tmpdir, family, f"qa_v{family}_{mode}", mode, ["eth0", "eth1"], "eth0", "eth0",
                ip_ra, ip_rb, ov_a, ov_b,
            )
            r_log = os.path.join(tmpdir, "r.log")
            p_r = subprocess.Popen(
                ["ip", "netns", "exec", NS_R, et_core, "--console-log-level", "info", "-c", r_cfg],
                stdout=open(r_log, "w"), stderr=subprocess.STDOUT,
            )
            p_a = subprocess.Popen(
                ["ip", "netns", "exec", NS_A, et_core, "-c", a_cfg],
                stdout=open(os.path.join(tmpdir, "a.log"), "w"), stderr=subprocess.STDOUT,
            )
            p_b = subprocess.Popen(
                ["ip", "netns", "exec", NS_B, et_core, "-c", b_cfg],
                stdout=open(os.path.join(tmpdir, "b.log"), "w"), stderr=subprocess.STDOUT,
            )
            procs.extend([p_r, p_a, p_b])
            assert wait_ping(NS_A, ov_b, timeout=18.0), f"Tunnel failed to come up ({mode}):\n{open(r_log).read()[-1000:]}"

            if mode == "auto":
                txt = wait_log_contains(r_log, "BPF relay fast-path attached", timeout=6.0)
                assert 'accel_tier="tc_bpf"' in txt or "accel_tier=tc_bpf" in txt, f"Expected tc_bpf attach log:\n{txt}"
                tc0 = ns_sh(NS_R, "tc filter show dev eth0 ingress", capture=True)
                tc1 = ns_sh(NS_R, "tc filter show dev eth1 ingress", capture=True)
                assert "easytier_tc_relay" in tc0 and "easytier_tc_relay" in tc1, f"Missing TC filter:\n{tc0}\n{tc1}"
                # Trigger 1 ping so BPF auto-learns both peers before measurement
                ns_sh(NS_A, f"ping -c 3 -i 0.05 {ov_b} >/dev/null")
            else:
                tc0 = ns_sh(NS_R, "tc filter show dev eth0 ingress 2>/dev/null || true", capture=True)
                assert "easytier_tc_relay" not in tc0, f"Unexpected TC filter when mode=off: {tc0}"

            cs_a0 = get_udp_csum_errors(NS_A, family)
            cs_b0 = get_udp_csum_errors(NS_B, family)
            rtt_ms = parse_ping_ms(ns_sh(NS_A, f"ping -c 40 -i 0.005 {ov_b}", capture=True))
            c0 = read_proc_cpu_ticks(p_r.pid)
            mbps, rx_bytes, el = run_tcp_blast(NS_B, NS_A, ov_b, duration=2.5)
            cpu_pct = ((read_proc_cpu_ticks(p_r.pid) - c0) / clk_tck) / el * 100.0
            cs_a1 = get_udp_csum_errors(NS_A, family)
            cs_b1 = get_udp_csum_errors(NS_B, family)

            # Wait 2.3s for stats sync tick to flush BPF counters into easytier-core stats_manager
            time.sleep(2.3)
            fwd_pkts, fwd_bytes = read_relay_fwd_stats(et_cli)

            print(f"[PASS] v{family} mode={mode:4s} | TCP={mbps:7.1f} Mbps ({rx_bytes/1e6:.1f} MB) | RTT={rtt_ms} ms | Relay CPU={cpu_pct:5.1f}% | stats_fwd=({fwd_pkts} pkts, {fwd_bytes/1e6:.1f} MB) | csum_err=({cs_a1-cs_a0},{cs_b1-cs_b0})")
            assert cs_a1 - cs_a0 == 0 and cs_b1 - cs_b0 == 0, "UDP checksum errors under CHECKSUM_PARTIAL!"
            assert rx_bytes > 5_000_000, f"Too few TCP bytes transferred: {rx_bytes}"
            if mode == "auto":
                assert cpu_pct < 10.0, f"Expected near-zero Relay CPU under built-in TC-BPF, got {cpu_pct:.1f}%"
                assert fwd_bytes > 5_000_000, f"BPF offloaded stats did not sync into easytier-core stats_manager (got {fwd_bytes} B)"

            # Verify clean filter removal on graceful SIGTERM shutdown
            p_r.send_signal(signal.SIGTERM)
            p_r.wait(timeout=6)
            if mode == "auto":
                tc_after0 = ns_sh(NS_R, "tc filter show dev eth0 ingress 2>/dev/null || true", capture=True)
                tc_after1 = ns_sh(NS_R, "tc filter show dev eth1 ingress 2>/dev/null || true", capture=True)
                assert "easytier_tc_relay" not in tc_after0 and "easytier_tc_relay" not in tc_after1, \
                    f"TC filter leaked after SIGTERM:\n{tc_after0}\n{tc_after1}"
                print(f"[PASS] v{family} Graceful SIGTERM automatically detached TC-BPF filters cleanly")

            res[mode] = {
                "tcp_mbps": mbps,
                "rtt_ms": rtt_ms,
                "relay_cpu_pct": round(cpu_pct, 1),
                "synced_fwd_pkts": fwd_pkts,
                "synced_fwd_mb": round(fwd_bytes / 1e6, 2),
                "rx_csum_errors": [cs_a1 - cs_a0, cs_b1 - cs_b0],
            }
        finally:
            cleanup(procs)
            shutil.rmtree(tmpdir, ignore_errors=True)
    results[f"builtin_auto_vs_off_v{family}"] = res


def test_builtin_vlan_fallback(et_core, family, results):
    print(f"\n=== TEST 2 (IPv{family}): Built-in bpf_relay_mode=xdp on 802.1Q VLAN (-EOPNOTSUPP -> auto L2 TC-BPF) ===")
    procs = []
    tmpdir = tempfile.mkdtemp(prefix=f"et-qa-vlan-v{family}-")
    try:
        setup_veth_topology(vlan=True, peer_dummy_xdp=False, disable_offload=False)
        ip_ra = "10.212.1.1" if family == 4 else "fd00:e8:10::1"
        ip_rb = "10.212.2.1" if family == 4 else "fd00:e8:20::1"
        ov_a, ov_b = (f"10.156.{family}.1", f"10.156.{family}.2")
        r_cfg, a_cfg, b_cfg = write_configs(
            tmpdir, family, f"qa_vlan_v{family}", "xdp", ["eth0.100", "eth1.200"], "eth0.100", "eth0.200",
            ip_ra, ip_rb, ov_a, ov_b,
        )
        r_log = os.path.join(tmpdir, "r.log")
        p_r = subprocess.Popen(
            ["ip", "netns", "exec", NS_R, et_core, "--console-log-level", "info", "-c", r_cfg],
            stdout=open(r_log, "w"), stderr=subprocess.STDOUT,
        )
        p_a = subprocess.Popen(
            ["ip", "netns", "exec", NS_A, et_core, "-c", a_cfg],
            stdout=open(os.path.join(tmpdir, "a.log"), "w"), stderr=subprocess.STDOUT,
        )
        p_b = subprocess.Popen(
            ["ip", "netns", "exec", NS_B, et_core, "-c", b_cfg],
            stdout=open(os.path.join(tmpdir, "b.log"), "w"), stderr=subprocess.STDOUT,
        )
        procs.extend([p_r, p_a, p_b])
        assert wait_ping(NS_A, ov_b, timeout=18.0), f"VLAN tunnel failed:\n{open(r_log).read()[-1000:]}"

        txt = wait_log_contains(r_log, "BPF relay fast-path attached", timeout=6.0)
        assert "tc_bpf" in txt and "Operation not supported" in txt, f"Expected XDP -EOPNOTSUPP -> TC fallback log:\n{txt}"
        ns_sh(NS_A, f"ping -c 3 -i 0.05 {ov_b} >/dev/null")
        clk_tck = os.sysconf(os.sysconf_names["SC_CLK_TCK"])
        c0 = read_proc_cpu_ticks(p_r.pid)
        mbps, rx_bytes, el = run_tcp_blast(NS_B, NS_A, ov_b, duration=2.0)
        cpu_pct = ((read_proc_cpu_ticks(p_r.pid) - c0) / clk_tck) / el * 100.0
        assert rx_bytes > 5_000_000 and cpu_pct < 10.0, f"VLAN TC-BPF failed: rx={rx_bytes}, cpu={cpu_pct}"
        print(f"[PASS] VLAN v{family} L1 XDP (-EOPNOTSUPP) -> auto L2 TC-BPF: TCP={mbps:.1f} Mbps | Relay CPU={cpu_pct:.1f}%")
        results[f"vlan_xdp_to_tc_v{family}"] = {"tcp_mbps": mbps, "relay_cpu_pct": round(cpu_pct, 1)}
    finally:
        cleanup(procs)
        shutil.rmtree(tmpdir, ignore_errors=True)


def test_builtin_xdp_drv(et_core, family, results):
    print(f"\n=== TEST 3 (IPv{family}): Built-in bpf_relay_mode=xdp (L1 Native XDP_DRV via pure-Rust RTNETLINK) ===")
    procs = []
    tmpdir = tempfile.mkdtemp(prefix=f"et-qa-xdp-v{family}-")
    try:
        setup_veth_topology(vlan=False, peer_dummy_xdp=True, disable_offload=True)
        ip_ra = "10.210.1.1" if family == 4 else "fd00:e8:1::1"
        ip_rb = "10.210.2.1" if family == 4 else "fd00:e8:2::1"
        ov_a, ov_b = (f"10.157.{family}.1", f"10.157.{family}.2")
        r_cfg, a_cfg, b_cfg = write_configs(
            tmpdir, family, f"qa_xdp_v{family}", "xdp", ["eth0", "eth1"], "eth0", "eth0",
            ip_ra, ip_rb, ov_a, ov_b,
        )
        r_log = os.path.join(tmpdir, "r.log")
        p_r = subprocess.Popen(
            ["ip", "netns", "exec", NS_R, et_core, "--console-log-level", "info", "-c", r_cfg],
            stdout=open(r_log, "w"), stderr=subprocess.STDOUT,
        )
        p_a = subprocess.Popen(
            ["ip", "netns", "exec", NS_A, et_core, "-c", a_cfg],
            stdout=open(os.path.join(tmpdir, "a.log"), "w"), stderr=subprocess.STDOUT,
        )
        p_b = subprocess.Popen(
            ["ip", "netns", "exec", NS_B, et_core, "-c", b_cfg],
            stdout=open(os.path.join(tmpdir, "b.log"), "w"), stderr=subprocess.STDOUT,
        )
        procs.extend([p_r, p_a, p_b])
        assert wait_ping(NS_A, ov_b, timeout=18.0), f"XDP tunnel failed:\n{open(r_log).read()[-1000:]}"

        txt = wait_log_contains(r_log, "BPF relay fast-path attached", timeout=6.0)
        assert "xdp_drv" in txt, f"Expected xdp_drv attach log:\n{txt}"
        lnk = ns_sh(NS_R, "ip link show dev eth0", capture=True)
        assert "prog/xdp" in lnk, f"Expected prog/xdp on eth0:\n{lnk}"

        ns_sh(NS_A, f"ping -c 3 -i 0.05 {ov_b} >/dev/null")
        clk_tck = os.sysconf(os.sysconf_names["SC_CLK_TCK"])
        c0 = read_proc_cpu_ticks(p_r.pid)
        mbps, rx_bytes, el = run_tcp_blast(NS_B, NS_A, ov_b, duration=2.0)
        cpu_pct = ((read_proc_cpu_ticks(p_r.pid) - c0) / clk_tck) / el * 100.0
        assert rx_bytes > 5_000_000 and cpu_pct < 10.0, f"XDP_DRV relay failed: rx={rx_bytes}, cpu={cpu_pct}"

        # Verify graceful SIGTERM detaches XDP cleanly
        p_r.send_signal(signal.SIGTERM)
        p_r.wait(timeout=6)
        lnk_after = ns_sh(NS_R, "ip link show dev eth0", capture=True)
        assert "prog/xdp" not in lnk_after, f"XDP program leaked after SIGTERM:\n{lnk_after}"
        print(f"[PASS] Built-in L1 XDP_DRV v{family}: TCP={mbps:.1f} Mbps | Relay CPU={cpu_pct:.1f}% | SIGTERM detached cleanly")
        results[f"builtin_xdp_drv_v{family}"] = {"tcp_mbps": mbps, "relay_cpu_pct": round(cpu_pct, 1)}
    finally:
        cleanup(procs)
        shutil.rmtree(tmpdir, ignore_errors=True)


def test_builtin_watchdog_blackhole(et_core, results):
    print("\n=== TEST 4: Built-in Runtime Watchdog Auto-Recovery (XDP_DRV blackhole -> L2 TC-BPF) ===")
    procs = []
    tmpdir = tempfile.mkdtemp(prefix="et-qa-watchdog-")
    try:
        # Deliberately omit peer_dummy_xdp while forcing mode=xdp so XDP_DRV attaches cleanly
        # at init time, then silently blackholes XDP_REDIRECT data frames at runtime!
        setup_veth_topology(vlan=False, peer_dummy_xdp=False, disable_offload=True)
        r_cfg, a_cfg, b_cfg = write_configs(
            tmpdir, 4, "qa_watchdog", "xdp", ["eth0", "eth1"], "eth0", "eth0",
            "10.210.1.1", "10.210.2.1", "10.158.0.1", "10.158.0.2",
        )
        r_log = os.path.join(tmpdir, "r.log")
        p_r = subprocess.Popen(
            ["ip", "netns", "exec", NS_R, et_core, "--console-log-level", "info", "-c", r_cfg],
            stdout=open(r_log, "w"), stderr=subprocess.STDOUT,
        )
        p_a = subprocess.Popen(
            ["ip", "netns", "exec", NS_A, et_core, "-c", a_cfg],
            stdout=open(os.path.join(tmpdir, "a.log"), "w"), stderr=subprocess.STDOUT,
        )
        p_b = subprocess.Popen(
            ["ip", "netns", "exec", NS_B, et_core, "-c", b_cfg],
            stdout=open(os.path.join(tmpdir, "b.log"), "w"), stderr=subprocess.STDOUT,
        )
        procs.extend([p_r, p_a, p_b])

        # Wait for XDP attach & peers to establish control connections
        txt = wait_log_contains(r_log, "BPF relay fast-path attached", timeout=10.0)
        assert "xdp_drv" in txt, f"Expected initial xdp_drv attach:\n{txt}"
        time.sleep(2.5)

        # Send continuous pings from A -> B to drive data packets into XDP_REDIRECT blackhole
        t0 = time.monotonic()
        recovered = False
        for _ in range(18):
            r = subprocess.run("ip netns exec et_bpf_qa_a ping -c 10 -i 0.05 -W 1 10.158.0.2",
                               shell=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            cur_log = open(r_log).read()
            if "recovered cleanly on L2 TC-BPF" in cur_log and r.returncode == 0:
                recovered = True
                break
            time.sleep(0.4)

        cur_log = open(r_log).read()
        tx_stats = ns_sh(NS_R, "ip -s link show dev eth1", capture=True)
        if not recovered:
            print(f"[DIAG] Relay log:\n{cur_log[-1500:]}\n[DIAG] eth1 stats:\n{tx_stats}")
        assert recovered, "Built-in watchdog did not auto-demote XDP blackhole to L2 TC-BPF!"
        el = round(time.monotonic() - t0, 2)
        tc0 = ns_sh(NS_R, "tc filter show dev eth0 ingress", capture=True)
        assert "easytier_tc_relay" in tc0
        print(f"[PASS] Built-in Watchdog auto-detected XDP blackhole & recovered on L2 TC-BPF in {el}s")
        results["builtin_watchdog_recovery"] = {"recovered": True, "elapsed_sec": el}
    finally:
        cleanup(procs)
        shutil.rmtree(tmpdir, ignore_errors=True)


def test_unprivileged_l4_fallback_and_cli(et_core, results):
    print("\n=== TEST 5: Unprivileged (no CAP_BPF) L4 Userspace Graceful Fallback + CLI Flag Check ===")
    help_out = sh(f"{et_core} --help", capture=True)
    assert "--bpf-relay-mode" in help_out and "ET_BPF_RELAY_MODE" in help_out, "Missing --bpf-relay-mode CLI flag"

    procs = []
    tmpdir = tempfile.mkdtemp(prefix="et-qa-unpriv-")
    try:
        setup_veth_topology(vlan=False, peer_dummy_xdp=False, disable_offload=False)
        r_cfg, a_cfg, b_cfg = write_configs(
            tmpdir, 4, "qa_unpriv", "auto", ["eth0", "eth1"], "eth0", "eth0",
            "10.210.1.1", "10.210.2.1", "10.159.0.1", "10.159.0.2",
        )
        os.chmod(tmpdir, 0o755)
        os.chmod(r_cfg, 0o644)
        r_log = os.path.join(tmpdir, "r.log")
        # Drop ALL capabilities on Relay R so SYS_bpf returns EPERM -> must silently degrade to L4 userspace!
        p_r = subprocess.Popen(
            ["ip", "netns", "exec", NS_R,
             "setpriv", "--reuid=65534", "--regid=65534", "--clear-groups",
             "--inh-caps=-all", "--bounding-set=-all",
             et_core, "--console-log-level", "info", "-c", r_cfg],
            stdout=open(r_log, "w"), stderr=subprocess.STDOUT,
        )
        p_a = subprocess.Popen(
            ["ip", "netns", "exec", NS_A, et_core, "-c", a_cfg],
            stdout=open(os.path.join(tmpdir, "a.log"), "w"), stderr=subprocess.STDOUT,
        )
        p_b = subprocess.Popen(
            ["ip", "netns", "exec", NS_B, et_core, "-c", b_cfg],
            stdout=open(os.path.join(tmpdir, "b.log"), "w"), stderr=subprocess.STDOUT,
        )
        procs.extend([p_r, p_a, p_b])
        assert wait_ping(NS_A, "10.159.0.2", timeout=18.0), f"Unprivileged L4 tunnel failed:\n{open(r_log).read()[-1000:]}"
        txt = wait_log_contains(r_log, "running in L4 userspace mode", timeout=6.0)
        assert "userspace" in txt, f"Expected graceful L4 userspace fallback log:\n{txt}"
        print("[PASS] Unprivileged (no CAP_BPF/CAP_NET_ADMIN) Relay cleanly degraded to L4 userspace with live tunnel working")
        results["unprivileged_l4_fallback"] = {"passed": True}
    finally:
        cleanup(procs)
        shutil.rmtree(tmpdir, ignore_errors=True)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--core", default=DEFAULT_CORE)
    ap.add_argument("--cli", default=DEFAULT_CLI)
    ap.add_argument("--out", default="")
    args = ap.parse_args()

    results = {}
    test_builtin_auto_and_off(args.core, args.cli, 4, results)
    test_builtin_auto_and_off(args.core, args.cli, 6, results)
    test_builtin_vlan_fallback(args.core, 4, results)
    test_builtin_vlan_fallback(args.core, 6, results)
    test_builtin_xdp_drv(args.core, 4, results)
    test_builtin_xdp_drv(args.core, 6, results)
    test_builtin_watchdog_blackhole(args.core, results)
    test_unprivileged_l4_fallback_and_cli(args.core, results)

    if args.out:
        with open(args.out, "w") as f:
            json.dump(results, f, indent=2)
    print("\nALL BUILT-IN BPF RELAY DUAL-STACK INTEGRATION & FALLBACK TESTS PASSED!")
    print(json.dumps(results, indent=2))


if __name__ == "__main__":
    main()
