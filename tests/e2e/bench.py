#!/usr/bin/env python3
"""Resource usage benchmark of a node daemon (Photon Daemon or any daemon
speaking the same protocol), driven through the mock Panel.

Scenario, for each binary given on the command line:
  1. boot with no server, measure RSS and CPU while idle;
  2. create, install and start N servers that print 10 console lines/s,
     attach 2 websocket clients per server, measure RSS and CPU;
  3. stop and delete everything.

    sudo python3 tests/e2e/bench.py --daemon photon=target/release/photon-daemon [--daemon other=/path/bin]
"""

import argparse
import json
import os
import shutil
import subprocess
import sys
import threading
import time
import uuid as uuidlib

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import run as R  # noqa: E402

TICKS = os.sysconf("SC_CLK_TCK")
WORK = "/tmp/photon-bench"


def cpu_seconds(pid):
    with open("/proc/{}/stat".format(pid)) as f:
        fields = f.read().rsplit(")", 1)[1].split()
    return (int(fields[11]) + int(fields[12])) / TICKS


def rss_mib(pid):
    with open("/proc/{}/status".format(pid)) as f:
        for line in f:
            if line.startswith("VmRSS:"):
                return int(line.split()[1]) / 1024
    return 0.0


def measure(pid, seconds):
    c0, t0 = cpu_seconds(pid), time.time()
    peak = 0.0
    while time.time() - t0 < seconds:
        peak = max(peak, rss_mib(pid))
        time.sleep(1)
    c1, t1 = cpu_seconds(pid), time.time()
    return {"cpu_percent": round(100 * (c1 - c0) / (t1 - t0), 2), "rss_mib": round(rss_mib(pid), 1), "rss_peak_mib": round(peak, 1)}


def bench_definition(uid, port):
    d = R.server_definition(uid, port)
    d["settings"]["invocation"] = "i=0; while true; do i=$((i+1)); echo \"[Server thread/INFO]: tick $i players=0 tps=20.0\"; sleep 0.1; done"
    d["process_configuration"]["startup"]["done"] = ["tick 1 "]
    d["process_configuration"]["configs"] = []
    d["node"] = "bench"
    return d


def run_one(name, binary, servers, measure_secs):
    base = os.path.join(WORK, name)
    shutil.rmtree(base, ignore_errors=True)
    R.WORK = base
    os.makedirs(base)
    R.NODES["bench"] = {"api": R.pick_port(8080), "sftp": 0, "token_id": "benchid", "token": "bench-secret-" + "c" * 40}
    R.NODES["bench"]["sftp"] = R.pick_port(2022, {R.NODES["bench"]["api"]})
    R.mock("POST", "/_mock/token", json={"token": "benchid." + R.NODES["bench"]["token"], "node": "bench"})
    R.write_config("bench")
    # Use a dedicated network so that different daemons never collide.
    cfg = json.load(open(R.config_path("bench")))
    cfg["debug"] = False
    cfg["docker"] = {"network": {"name": name + "_nw", "interface": "172.31.0.1",
                                 "interfaces": {"v4": {"subnet": "172.31.0.0/16", "gateway": "172.31.0.1"}},
                                 "driver": "bridge", "network_mode": name + "_nw", "is_internal": False,
                                 "enable_icc": True, "network_mtu": 1500}}
    json.dump(cfg, open(R.config_path("bench"), "w"))
    R.BIN = os.path.abspath(binary)
    logf = open(os.path.join(base, "daemon.out"), "ab")
    p = subprocess.Popen([R.BIN, "--config", R.config_path("bench")], stdout=logf, stderr=subprocess.STDOUT)
    R.PROCS["bench"] = p
    out = {"binary_mib": round(os.path.getsize(R.BIN) / 1024 / 1024, 1)}
    try:
        R.wait_for(lambda: R.api("bench", "GET", "/api/system").status_code == 200, 60, what="api")
        time.sleep(5)
        out["idle"] = measure(p.pid, measure_secs)

        uids = [str(uuidlib.uuid4()) for _ in range(servers)]
        for i, u in enumerate(uids):
            R.mock("POST", "/_mock/servers", json=bench_definition(u, 30000 + i))
            r = R.api("bench", "POST", "/api/servers", json={"uuid": u, "start_on_completion": False})
            assert r.status_code in (200, 202), r.text
        for u in uids:
            R.wait_for(lambda u=u: any(x["body"].get("successful") for x in R.panel_requests("/servers/{}/install".format(u), "POST")), 300, what="install")
        for u in uids:
            R.api("bench", "POST", "/api/servers/{}/power".format(u), json={"action": "start"})
        for u in uids:
            R.wait_for(lambda u=u: R.api("bench", "GET", "/api/servers/" + u).json().get("state") == "running", 120, what="running")

        stop = threading.Event()
        received = [0]

        def reader(u):
            ws = R.Ws("bench", u)
            while not stop.is_set():
                try:
                    ws.conn.recv(timeout=0.5)
                    received[0] += 1
                except TimeoutError:
                    pass
                except Exception:  # noqa: BLE001
                    break
            ws.close()

        threads = [threading.Thread(target=reader, args=(u,), daemon=True) for u in uids for _ in range(2)]
        for t in threads:
            t.start()
        time.sleep(5)
        received[0] = 0
        out["running"] = measure(p.pid, measure_secs)
        out["running"]["ws_messages_per_s"] = round(received[0] / measure_secs, 1)
        stop.set()
        for t in threads:
            t.join(5)
        for u in uids:
            R.api("bench", "POST", "/api/servers/{}/power".format(u), json={"action": "kill"})
        time.sleep(2)
        for u in uids:
            R.api("bench", "DELETE", "/api/servers/" + u)
            R.mock("DELETE", "/_mock/servers/" + u)
    finally:
        p.terminate()
        try:
            p.wait(30)
        except subprocess.TimeoutExpired:
            p.kill()
        R.PROCS.pop("bench", None)
        subprocess.run("docker ps -aq --filter label=Service | xargs -r docker rm -f", shell=True, capture_output=True)
        subprocess.run(["docker", "network", "rm", name + "_nw"], capture_output=True)
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--daemon", action="append", required=True, help="name=path (repeatable)")
    ap.add_argument("--servers", type=int, default=5)
    ap.add_argument("--seconds", type=int, default=60)
    a = ap.parse_args()
    os.makedirs(WORK, exist_ok=True)
    R.PANEL_PORT = R.pick_port(R.PANEL_PORT)
    R.PANEL = "http://127.0.0.1:{}".format(R.PANEL_PORT)
    panel = subprocess.Popen([sys.executable, "-I", os.path.join(R.HERE, "mock_panel.py"), "--port", str(R.PANEL_PORT)],
                             stdout=open(os.path.join(WORK, "panel.out"), "w"), stderr=subprocess.STDOUT)
    try:
        R.wait_for(lambda: R.port_open(R.PANEL_PORT), 10, what="mock panel")
        R.build_image()
        results = {}
        for d in a.daemon:
            name, _, path = d.partition("=")
            print("benchmarking {} ...".format(name), flush=True)
            results[name] = run_one(name, path, a.servers, a.seconds)
            print(json.dumps(results[name], indent=2), flush=True)
        print("\nsummary ({} servers, {} console lines/s each, 2 websocket clients per server, {}s windows)".format(a.servers, 10, a.seconds))
        print("{:<10} {:>8} {:>10} {:>10} {:>12} {:>12} {:>10}".format("daemon", "binary", "idle RSS", "idle CPU", "load RSS", "load CPU", "ws msg/s"))
        for n, r in results.items():
            print("{:<10} {:>6.1f}Mi {:>8.1f}Mi {:>9.2f}% {:>10.1f}Mi {:>11.2f}% {:>10}".format(
                n, r["binary_mib"], r["idle"]["rss_mib"], r["idle"]["cpu_percent"], r["running"]["rss_mib"], r["running"]["cpu_percent"], r["running"]["ws_messages_per_s"]))
    finally:
        panel.terminate()


if __name__ == "__main__":
    main()
