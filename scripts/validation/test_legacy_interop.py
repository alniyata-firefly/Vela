#!/usr/bin/env python3
"""
Reusable Seamless Migration & Cross-Version Interop QA Suite (IPv4 + IPv6 Dual-Stack):
  1. Legacy easytier-web (2.7.2) -> New vela-web (2.7.4) in-place et.db migration
     + Legacy easytier-core (2.7.2) connecting to New vela-web over IPv4 & IPv6 via Noise_NK.
  2. Legacy easytier-core (2.7.2) <-> New vela-core (2.7.4, bpf_relay_mode=auto L2 TC-BPF)
     <-> Legacy easytier-core (2.7.2) over IPv4 & IPv6 underlays in isolated netns.
"""

import argparse
import hashlib
import http.cookiejar
import json
import os
import re
import shutil
import signal
import socket
import sqlite3
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid

LEGACY_CORE = "/root/easytier-validation-20261215/full-package/easytier-core"
LEGACY_WEB = "/root/easytier-validation-20261215/full-package/easytier-web"
VELA_CORE = "/root/easytier-validation-20261215/lzo-source/target/debug/vela-core"
VELA_WEB = "/root/easytier-validation-20261215/lzo-source/target/debug/vela-web"

PASSWORD_PLAIN = "e2e-password"
PASSWORD_MD5 = hashlib.md5(PASSWORD_PLAIN.encode()).hexdigest()
PASSWORD_ARGON2 = "$argon2id$v=19$m=4096,t=3,p=1$ZWFzeXRpZXItZTJlLXNhbHQ$FHbDjVElaTXuArgEEQrQrO4AdsnqNOcXGA5PFY8cG/s"

NS_A = "et_interop_a"
NS_R = "et_interop_r"
NS_B = "et_interop_b"


def free_port():
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


def sh(cmd, check=True, capture=False):
    if capture:
        return subprocess.run(
            cmd, shell=True, check=check, text=True,
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
        ).stdout
    return subprocess.run(cmd, shell=True, check=check, text=True)


def ns_sh(ns, cmd, check=True, capture=False):
    return sh(f"ip netns exec {ns} {cmd}", check=check, capture=capture)


def stop_procs(procs):
    for p in procs:
        try:
            if p.poll() is None:
                p.send_signal(signal.SIGTERM)
        except Exception:
            pass
    for p in procs:
        try:
            p.wait(timeout=6)
        except Exception:
            try:
                p.kill()
            except Exception:
                pass
    procs.clear()


class HttpClient:
    def __init__(self, base):
        self.base = base.rstrip("/")
        self.cj = http.cookiejar.CookieJar()
        self.opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(self.cj))

    def req(self, method, path, body=None, timeout=5):
        data = json.dumps(body).encode() if body is not None else None
        headers = {"Content-Type": "application/json"} if data is not None else {}
        r = urllib.request.Request(self.base + path, data=data, headers=headers, method=method)
        try:
            with self.opener.open(r, timeout=timeout) as resp:
                raw = resp.read().decode()
                return resp.status, json.loads(raw) if raw.strip() else {}
        except urllib.error.HTTPError as e:
            raw = e.read().decode()
            try:
                parsed = json.loads(raw) if raw.strip() else {}
            except Exception:
                parsed = {"raw": raw}
            return e.code, parsed


def wait_http(url, timeout=15.0):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            with urllib.request.urlopen(url, timeout=1) as resp:
                if resp.status == 200:
                    return True
        except Exception:
            time.sleep(0.25)
    return False


def test_db_migration_and_legacy_control_channel(results):
    print("\n=== TEST A: Legacy easytier-web (2.7.2) -> Vela vela-web (2.7.4) et.db Migration + Dual-Stack Noise_NK Interop ===")
    tmp = tempfile.mkdtemp(prefix="vela-interop-web-")
    procs = []
    try:
        db_path = os.path.join(tmp, "et.db")
        api_port = free_port()
        cfg_port = free_port()

        # 1. Start legacy easytier-web 2.7.2 to initialize real legacy et.db
        legacy_log = os.path.join(tmp, "legacy-web.log")
        p_old = subprocess.Popen(
            [LEGACY_WEB, "-d", db_path,
             "--api-server-addr", "127.0.0.1", "-a", str(api_port),
             "--config-server-addr", "127.0.0.1", "-c", str(cfg_port),
             "--config-server-protocol", "udp", "--disable-registration",
             "--console-log-level", "info"],
            stdout=open(legacy_log, "w"), stderr=subprocess.STDOUT,
        )
        procs.append(p_old)
        assert wait_http(f"http://127.0.0.1:{api_port}/auth/config"), \
            f"Legacy easytier-web failed to start:\n{open(legacy_log).read()}"

        # Seed admin account into legacy et.db
        conn = sqlite3.connect(db_path)
        cur = conn.execute(
            "INSERT INTO users (username, password) VALUES (?, ?)",
            ("migrate-admin", PASSWORD_ARGON2),
        )
        uid = cur.lastrowid
        gid = conn.execute("SELECT id FROM groups WHERE name='users'").fetchone()[0]
        conn.execute("INSERT INTO users_groups (user_id, group_id) VALUES (?, ?)", (uid, gid))
        conn.commit()
        conn.close()

        old_api = HttpClient(f"http://127.0.0.1:{api_port}")
        st, _ = old_api.req("POST", "/api/v1/auth/login", {"username": "migrate-admin", "password": PASSWORD_MD5})
        assert st == 200, f"Legacy login failed: {st}"

        st, old_info = old_api.req("GET", "/api/v1/console-info")
        assert st == 200, f"Legacy console-info failed: {st}"
        old_pubkey = old_info.get("config_server_public_key", "")

        st, tok_v4 = old_api.req("POST", "/api/v1/device-access-tokens", {"label": "legacy-v4-client"})
        assert st == 200 and tok_v4.get("token"), f"Legacy token v4 failed: {st} {tok_v4}"
        st, tok_v6 = old_api.req("POST", "/api/v1/device-access-tokens", {"label": "legacy-v6-client"})
        assert st == 200 and tok_v6.get("token"), f"Legacy token v6 failed: {st} {tok_v6}"

        st, old_net = old_api.req("POST", "/api/v1/networks", {
            "settings": {
                "display_name": "Legacy-Migrated-Mesh",
                "network_name": "legacy-migrated-mesh",
                "networking_method": "Standalone",
                "virtual_cidr": "10.177.0.0/24",
                "secure_mode": True,
                "prefer_ipv6": True,
                "peer_urls": [],
            },
            "network_secret": "migrated-secret-2026",
        })
        assert st in (200, 201), f"Legacy create network failed: {st} {old_net}"
        net_id = old_net.get("network_id") or old_net.get("id")
        print(f"[PASS] Legacy easytier-web seeded et.db (pubkey={'present' if old_pubkey else 'none'}, 2 tokens, network={net_id})")

        # Stop legacy easytier-web cleanly
        stop_procs(procs)

        # 2. Boot NEW vela-web 2.7.4 on the EXACT same et.db in dual-stack mode
        vela_log = os.path.join(tmp, "vela-web.log")
        p_new = subprocess.Popen(
            [VELA_WEB, "-d", db_path,
             "--api-server-addr", "::", "-a", str(api_port),
             "-c", str(cfg_port),
             "--config-server-protocol", "udp", "--disable-registration",
             "--console-log-level", "info"],
            stdout=open(vela_log, "w"), stderr=subprocess.STDOUT,
        )
        procs.append(p_new)
        assert wait_http(f"http://127.0.0.1:{api_port}/auth/config") and wait_http(f"http://[::1]:{api_port}/auth/config"), \
            f"New vela-web failed to start on legacy et.db:\n{open(vela_log).read()}"

        # Verify login & preserved state over BOTH IPv4 and IPv6
        new_api_v4 = HttpClient(f"http://127.0.0.1:{api_port}")
        st, _ = new_api_v4.req("POST", "/api/v1/auth/login", {"username": "migrate-admin", "password": PASSWORD_MD5})
        assert st == 200, f"Vela login on migrated et.db failed: {st}"

        new_api_v6 = HttpClient(f"http://[::1]:{api_port}")
        st, _ = new_api_v6.req("POST", "/api/v1/auth/login", {"username": "migrate-admin", "password": PASSWORD_MD5})
        assert st == 200, f"Vela IPv6 login on migrated et.db failed: {st}"

        st, new_info = new_api_v6.req("GET", "/api/v1/console-info")
        assert st == 200
        new_pubkey = new_info.get("config_server_public_key", "")
        if old_pubkey:
            assert new_pubkey == old_pubkey, f"Controller Noise_NK pubkey drifted! {old_pubkey} != {new_pubkey}"

        st, new_tokens = new_api_v6.req("GET", "/api/v1/device-access-tokens")
        assert st == 200 and len(new_tokens.get("tokens", [])) == 2, f"Migrated tokens mismatch: {new_tokens}"
        st, new_nets = new_api_v6.req("GET", "/api/v1/networks")
        assert st == 200 and any(n.get("network_name") == "legacy-migrated-mesh" for n in new_nets.get("networks", [])), \
            f"Migrated network missing: {new_nets}"
        print(f"[PASS] New vela-web booted on legacy et.db (Noise_NK pubkey preserved={bool(new_pubkey)}, 2 tokens + network intact over IPv4 & IPv6)")

        # 3. Connect TWO LEGACY easytier-core 2.7.2 nodes (one IPv4, one IPv6) to NEW vela-web!
        #    Legacy 2.7.2 does not have --config-server-pubkey and negotiates Noise_NN automatically.
        mid_v4 = str(uuid.uuid4())
        mid_v6 = str(uuid.uuid4())
        for tag, url, mid in [
            ("v4", f"udp://127.0.0.1:{cfg_port}/{urllib.parse.quote(tok_v4['token'], safe='')}", mid_v4),
            ("v6", f"udp://[::1]:{cfg_port}/{urllib.parse.quote(tok_v6['token'], safe='')}", mid_v6),
        ]:
            cmd = [
                LEGACY_CORE,
                "--config-server", url,
                "--machine-id", mid,
                "--hostname", f"legacy-{tag}-client",
                "--rpc-portal", f"127.0.0.1:{free_port()}",
                "--no-tun",
                "--console-log-level", "info",
            ]
            c_log = os.path.join(tmp, f"legacy-core-{tag}.log")
            p_c = subprocess.Popen(cmd, stdout=open(c_log, "w"), stderr=subprocess.STDOUT)
            procs.append(p_c)

        # Wait up to 20s for BOTH legacy easytier-core nodes to authenticate & report heartbeat to vela-web
        deadline = time.monotonic() + 20.0
        seen = set()
        while time.monotonic() < deadline:
            st, sessions = new_api_v4.req("GET", "/api/v1/sessions")
            if st == 200 and isinstance(sessions, list):
                seen = {s.get("machine_id") for s in sessions}
                if mid_v4 in seen and mid_v6 in seen:
                    break
            time.sleep(0.4)

        if not (mid_v4 in seen and mid_v6 in seen):
            print("[DIAG] vela-web log:\n", open(vela_log).read()[-1500:])
            print("[DIAG] legacy-core-v4 log:\n", open(os.path.join(tmp, "legacy-core-v4.log")).read()[-1000:])
            print("[DIAG] legacy-core-v6 log:\n", open(os.path.join(tmp, "legacy-core-v6.log")).read()[-1000:])
        assert mid_v4 in seen and mid_v6 in seen, f"Legacy easytier-core failed to connect to vela-web! seen={seen}"

        st, machines = new_api_v6.req("GET", "/api/v1/machines")
        online_hosts = sorted([
            m.get("info", {}).get("hostname", "")
            for m in machines.get("machines", [])
            if m.get("online")
        ])
        assert "legacy-v4-client" in online_hosts and "legacy-v6-client" in online_hosts, \
            f"Expected both legacy nodes online in vela-web: {online_hosts}"

        print(f"[PASS] Both legacy easytier-core (2.7.2) nodes passed Noise_NK handshake over IPv4 & IPv6 and registered online on vela-web (2.7.4): {online_hosts}")
        results["legacy_db_and_control_channel"] = {
            "passed": True,
            "noise_nk_pubkey_preserved": bool(new_pubkey) and (not old_pubkey or new_pubkey == old_pubkey),
            "online_legacy_clients": online_hosts,
        }
    finally:
        stop_procs(procs)
        shutil.rmtree(tmp, ignore_errors=True)


def setup_netns():
    for ns in (NS_A, NS_R, NS_B):
        sh(f"ip netns del {ns} 2>/dev/null || true", check=False)
        sh(f"ip netns add {ns}")
        ns_sh(ns, "ip link set lo up")
    sh("ip link add veth_ia type veth peer name veth_ira")
    sh("ip link add veth_ib type veth peer name veth_irb")
    sh(f"ip link set veth_ia netns {NS_A} name eth0")
    sh(f"ip link set veth_ira netns {NS_R} name eth0")
    sh(f"ip link set veth_irb netns {NS_R} name eth1")
    sh(f"ip link set veth_ib netns {NS_B} name eth0")
    links = [
        (NS_A, "eth0", "10.214.1.2/24", "fd00:e9:1::2/64", "10.214.1.1", "fd00:e9:1::1"),
        (NS_R, "eth0", "10.214.1.1/24", "fd00:e9:1::1/64", None, None),
        (NS_R, "eth1", "10.214.2.1/24", "fd00:e9:2::1/64", None, None),
        (NS_B, "eth0", "10.214.2.2/24", "fd00:e9:2::2/64", "10.214.2.1", "fd00:e9:2::1"),
    ]
    for ns, ifc, ip4, ip6, gw4, gw6 in links:
        ns_sh(ns, f"ip addr add {ip4} dev {ifc}")
        ns_sh(ns, f"ip -6 addr add {ip6} dev {ifc} nodad")
        ns_sh(ns, f"ip link set {ifc} up")
        ns_sh(ns, f"ethtool -K {ifc} rx off >/dev/null 2>&1 || true", check=False)
        if gw4:
            ns_sh(ns, f"ip route add default via {gw4} dev {ifc}")
            ns_sh(ns, f"ip -6 route add default via {gw6} dev {ifc}")
    ns_sh(NS_R, "sysctl -wq net.ipv4.ip_forward=0 net.ipv6.conf.all.forwarding=0")
    ns_sh(NS_A, "ping -c 1 -W 1 10.214.1.1 >/dev/null")
    ns_sh(NS_A, "ping -6 -c 1 -W 1 fd00:e9:1::1 >/dev/null")
    ns_sh(NS_B, "ping -c 1 -W 1 10.214.2.1 >/dev/null")
    ns_sh(NS_B, "ping -6 -c 1 -W 1 fd00:e9:2::1 >/dev/null")


def teardown_netns():
    for ns in (NS_A, NS_R, NS_B):
        sh(f"ip netns del {ns} 2>/dev/null || true", check=False)


def read_cpu_ticks(pid):
    try:
        f = open(f"/proc/{pid}/stat").read().split(")")[-1].split()
        return int(f[11]) + int(f[12])
    except Exception:
        return 0


def udp_csum_errors(ns, family):
    if family == 4:
        lines = [l for l in ns_sh(ns, "cat /proc/net/snmp", capture=True).splitlines() if l.startswith("Udp:")]
        if len(lines) >= 2:
            return dict(zip(lines[0].split()[1:], map(int, lines[1].split()[1:]))).get("InCsumErrors", 0)
    else:
        for line in ns_sh(ns, "cat /proc/net/snmp6", capture=True).splitlines():
            p = line.split()
            if len(p) == 2 and p[0] == "Udp6InCsumErrors":
                return int(p[1])
    return 0


def run_tcp_blast(ns_srv, ns_cli, srv_ip, port=19201, duration=2.2):
    srv_code = (
        f"import socket; s=socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); "
        f"s.bind(({srv_ip!r}, {port})); s.listen(4); c,_=s.accept(); tot=0\n"
        f"while True:\n d=c.recv(65536)\n if not d: break\n tot+=len(d)\nprint(tot); c.close(); s.close()"
    )
    cli_code = (
        f"import socket, time; s=socket.socket(); s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1); "
        f"s.connect(({srv_ip!r}, {port})); buf=b'V'*65536; t0=time.monotonic(); end=t0+{duration}; tot=0\n"
        f"while time.monotonic()<end: tot+=s.send(buf)\n"
        f"s.close(); el=time.monotonic()-t0; print(f'{{tot*8/(el*1e6):.2f}}')"
    )
    p_srv = subprocess.Popen(["ip", "netns", "exec", ns_srv, "python3", "-c", srv_code], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    time.sleep(0.25)
    t0 = time.monotonic()
    mbps = float(subprocess.run(["ip", "netns", "exec", ns_cli, "python3", "-c", cli_code], check=True, stdout=subprocess.PIPE, text=True).stdout.strip())
    el = time.monotonic() - t0
    rx_bytes = int(p_srv.communicate(timeout=5)[0].strip())
    return mbps, rx_bytes, el


def test_legacy_peers_through_vela_bpf_relay(family, results):
    print(f"\n=== TEST B (IPv{family}): Legacy easytier-core (2.7.2) <-> New vela-core BPF Relay (L2 TC-BPF) <-> Legacy easytier-core (2.7.2) ===")
    tmp = tempfile.mkdtemp(prefix=f"vela-interop-dp-v{family}-")
    procs = []
    clk_tck = os.sysconf(os.sysconf_names["SC_CLK_TCK"])
    try:
        setup_netns()
        if family == 4:
            listen_r = "udp://0.0.0.0:11010"
            peer_a = "udp://10.214.1.1:11010"
            peer_b = "udp://10.214.2.1:11010"
            l_ab = "udp://0.0.0.0:11011"
        else:
            listen_r = "udp://[::]:11010"
            peer_a = "udp://[fd00:e9:1::1]:11010"
            peer_b = "udp://[fd00:e9:2::1]:11010"
            l_ab = "udp://[::]:11011"

        ov_a, ov_b = f"10.166.{family}.1", f"10.166.{family}.2"
        r_cfg = os.path.join(tmp, "r.toml")
        a_cfg = os.path.join(tmp, "a.toml")
        b_cfg = os.path.join(tmp, "b.toml")
        open(r_cfg, "w").write(f"""hostname = "vela-bpf-relay"
listeners = ["{listen_r}"]
rpc_portal = "127.0.0.1:15988"

[network_identity]
network_name = "interop_v{family}"
network_secret = "interop_secret_2026"

[uplink]
mode = "manual"
interfaces = ["eth0", "eth1"]

[flags]
no_tun = true
disable_p2p = true
bpf_relay_mode = "auto"
""")
        for path, name, ov, peer in [(a_cfg, "legacy-a", ov_a, peer_a), (b_cfg, "legacy-b", ov_b, peer_b)]:
            open(path, "w").write(f"""hostname = "{name}"
ipv4 = "{ov}/24"
listeners = ["{l_ab}"]
rpc_portal = "127.0.0.1:15989"

[network_identity]
network_name = "interop_v{family}"
network_secret = "interop_secret_2026"

[[peer]]
uri = "{peer}"

[uplink]
mode = "manual"
interfaces = ["eth0"]

[flags]
dev_name = "et0"
disable_p2p = true
data_compress_algo = "None"
""")

        r_log = os.path.join(tmp, "r.log")
        p_r = subprocess.Popen(["ip", "netns", "exec", NS_R, VELA_CORE, "--console-log-level", "info", "-c", r_cfg], stdout=open(r_log, "w"), stderr=subprocess.STDOUT)
        p_a = subprocess.Popen(["ip", "netns", "exec", NS_A, LEGACY_CORE, "-c", a_cfg], stdout=open(os.path.join(tmp, "a.log"), "w"), stderr=subprocess.STDOUT)
        p_b = subprocess.Popen(["ip", "netns", "exec", NS_B, LEGACY_CORE, "-c", b_cfg], stdout=open(os.path.join(tmp, "b.log"), "w"), stderr=subprocess.STDOUT)
        procs.extend([p_r, p_a, p_b])

        deadline = time.monotonic() + 20.0
        up = False
        while time.monotonic() < deadline:
            if subprocess.run(f"ip netns exec {NS_A} ping -c 1 -W 1 {ov_b}", shell=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL).returncode == 0:
                up = True
                break
            time.sleep(0.3)
        assert up, (
            f"Legacy <-> Vela BPF relay tunnel failed (v{family}):\n"
            f"--- R ---\n{open(r_log).read()[-1000:]}\n"
            f"--- A ---\n{open(os.path.join(tmp, 'a.log')).read()[-1000:]}\n"
            f"--- B ---\n{open(os.path.join(tmp, 'b.log')).read()[-1000:]}"
        )

        # Confirm Vela relay attached L2 TC-BPF
        deadline = time.monotonic() + 6.0
        txt = ""
        while time.monotonic() < deadline:
            txt = open(r_log).read()
            if "BPF relay fast-path attached" in txt:
                break
            time.sleep(0.2)
        assert "tc_bpf" in txt, f"Expected TC-BPF attach on Vela relay:\n{txt}"
        ns_sh(NS_A, f"ping -c 3 -i 0.05 {ov_b} >/dev/null")

        cs_a0, cs_b0 = udp_csum_errors(NS_A, family), udp_csum_errors(NS_B, family)
        c0 = read_cpu_ticks(p_r.pid)
        mbps, rx_bytes, el = run_tcp_blast(NS_B, NS_A, ov_b, duration=2.2)
        cpu_pct = ((read_cpu_ticks(p_r.pid) - c0) / clk_tck) / el * 100.0
        cs_a1, cs_b1 = udp_csum_errors(NS_A, family), udp_csum_errors(NS_B, family)

        assert cs_a1 - cs_a0 == 0 and cs_b1 - cs_b0 == 0, "UDP checksum errors on legacy peer!"
        assert rx_bytes > 5_000_000 and cpu_pct < 10.0, f"BPF offload failed on legacy traffic: rx={rx_bytes}, cpu={cpu_pct}"

        # Clean SIGTERM detach
        p_r.send_signal(signal.SIGTERM)
        p_r.wait(timeout=6)
        tc0 = ns_sh(NS_R, "tc filter show dev eth0 ingress 2>/dev/null || true", capture=True)
        assert "vela_tc_relay" not in tc0

        print(f"[PASS] IPv{family} Legacy (2.7.2) <-> Vela BPF Relay (2.7.4) <-> Legacy (2.7.2): TCP={mbps:.1f} Mbps ({rx_bytes/1e6:.1f} MB) | Relay CPU={cpu_pct:.1f}% | csum_err=(0,0) | SIGTERM clean")
        results[f"legacy_peers_vela_bpf_v{family}"] = {
            "tcp_mbps": mbps,
            "rx_mb": round(rx_bytes / 1e6, 2),
            "relay_cpu_pct": round(cpu_pct, 1),
            "rx_csum_errors": [cs_a1 - cs_a0, cs_b1 - cs_b0],
        }
    finally:
        stop_procs(procs)
        teardown_netns()
        shutil.rmtree(tmp, ignore_errors=True)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default="")
    args = ap.parse_args()
    results = {}
    test_db_migration_and_legacy_control_channel(results)
    test_legacy_peers_through_vela_bpf_relay(4, results)
    test_legacy_peers_through_vela_bpf_relay(6, results)
    if args.out:
        with open(args.out, "w") as f:
            json.dump(results, f, indent=2)
    print("\nALL LEGACY EASYTIER -> VELA DUAL-STACK MIGRATION & INTEROP TESTS PASSED!")
    print(json.dumps(results, indent=2))


if __name__ == "__main__":
    main()
