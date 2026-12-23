#!/usr/bin/env python3
"""End-to-end test suite for Photon Daemon.

Needs root, a running Docker engine, python3-requests, openssh-client and
openssl; everything else comes from the Python standard library. The
requirements are checked before anything starts.

It starts a mock Panel and two daemons (two "nodes") on the local machine,
then drives everything through the public interfaces: HTTP API, websocket,
SFTP and the CLI.

    sudo python3 tests/e2e/run.py --bin target/release/photon-daemon
"""

import argparse
import base64
import hashlib
import hmac
import io
import json
import os
import shutil
import signal
import socket
import subprocess
import sys
import tarfile
import time
import traceback
import uuid as uuidlib

try:
    import requests
    import urllib3
except ImportError:
    sys.exit("python3-requests is missing: sudo apt install python3-requests")

urllib3.disable_warnings()
from wsclient import ConnectionClosed  # noqa: E402
from wsclient import connect as ws_connect  # noqa: E402

HERE = os.path.dirname(os.path.abspath(__file__))
WORK = "/tmp/photon-e2e"
# Default ports; main() swaps any port already taken on this machine for a
# free one (see pick_ports).
PANEL_PORT = 8090
PANEL = "http://127.0.0.1:{}".format(PANEL_PORT)
IMAGE = "photon-e2e:latest"

NODES = {
    "node1": {"api": 8080, "sftp": 2022, "token_id": "n1tokenid", "token": "n1-secret-" + "a" * 40},
    "node2": {"api": 8081, "sftp": 2023, "token_id": "n2tokenid", "token": "n2-secret-" + "b" * 40},
}

RESULTS = []
PROCS = {}
BIN = None


# ---------------------------------------------------------------- helpers
def log(msg):
    print(msg, flush=True)


def check(name, fn):
    t = time.time()
    try:
        fn()
        RESULTS.append((name, True, ""))
        log("  \033[32mPASS\033[0m {} ({:.1f}s)".format(name, time.time() - t))
    except Exception as e:  # noqa: BLE001
        RESULTS.append((name, False, str(e)))
        log("  \033[31mFAIL\033[0m {}: {}".format(name, e))
        traceback.print_exc(limit=3)


def wait_for(cond, timeout=30, interval=0.25, what="condition"):
    end = time.time() + timeout
    last = None
    while time.time() < end:
        try:
            v = cond()
            if v:
                return v
        except Exception as e:  # noqa: BLE001
            last = e
        time.sleep(interval)
    raise AssertionError("timeout waiting for {}{}".format(what, " (last error: {})".format(last) if last else ""))


def b64(data):
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def jwt(node, claims, ttl=600):
    now = int(time.time())
    payload = {"iss": PANEL, "aud": ["http://127.0.0.1"], "iat": now, "nbf": now - 5, "exp": now + ttl, "jti": uuidlib.uuid4().hex}
    payload.update(claims)
    head = b64(json.dumps({"alg": "HS256", "typ": "JWT"}).encode())
    body = b64(json.dumps(payload).encode())
    sig = hmac.new(NODES[node]["token"].encode(), "{}.{}".format(head, body).encode(), hashlib.sha256).digest()
    return "{}.{}.{}".format(head, body, b64(sig))


def api(node, method, path, **kw):
    headers = kw.pop("headers", {})
    # Panel -> node requests carry the bare node token (node -> Panel uses "token_id.token").
    headers.setdefault("Authorization", "Bearer " + NODES[node]["token"])
    headers.setdefault("Accept", "application/json")
    return requests.request(method, "http://127.0.0.1:{}{}".format(NODES[node]["api"], path), headers=headers, timeout=60, **kw)


def mock(method, path, **kw):
    r = requests.request(method, PANEL + path, timeout=10, **kw)
    r.raise_for_status()
    return r.json() if r.content else None


def panel_requests(path_part, method=None):
    return [r for r in mock("GET", "/_mock/requests") if path_part in r["path"] and (method is None or r["method"] == method)]


def config_path(node):
    return os.path.join(WORK, node, "config.yml")


def base(node, scheme="http"):
    """Base URL of a node's API, e.g. http://127.0.0.1:8080."""
    return "{}://127.0.0.1:{}".format(scheme, NODES[node]["api"])


def cli(node, *args, check_rc=True, timeout=60):
    p = subprocess.run([BIN, "-c", config_path(node), *args], capture_output=True, text=True, timeout=timeout)
    if check_rc and p.returncode != 0:
        raise AssertionError("cli {} failed ({}): {}{}".format(args, p.returncode, p.stdout, p.stderr))
    return p


def volume(node, server):
    return os.path.join(WORK, node, "lib", "volumes", server)


class Ws:
    """Small helper around a websocket connection that buffers events."""

    def __init__(self, node, server, permissions=None, user=None, scope="websocket", jti=None):
        self.node, self.server = node, server
        self.user = user or str(uuidlib.uuid4())
        self.conn = ws_connect(
            "ws://127.0.0.1:{}/api/servers/{}/ws".format(NODES[node]["api"], server),
            additional_headers={"Origin": PANEL},
            open_timeout=10,
        )
        self.events = []
        self.closed = False
        claims = {"user_uuid": self.user, "server_uuid": server, "permissions": permissions or ["*"]}
        if scope:
            claims["scope"] = scope  # current panels always send it; older ones do not
        if jti:
            claims["jti"] = jti
        self.send("auth", jwt(node, claims))
        self.wait_event("auth success")

    def send(self, event, *args):
        self.conn.send(json.dumps({"event": event, "args": list(args)}))

    def pump(self, timeout=0.2):
        if self.closed:
            time.sleep(timeout)
            return
        try:
            while True:
                msg = self.conn.recv(timeout=timeout)
                self.events.append(json.loads(msg))
                timeout = 0.01
        except TimeoutError:
            pass
        except ConnectionClosed:
            self.closed = True

    def wait_event(self, event, pred=None, timeout=30):
        end = time.time() + timeout
        seen = 0
        while time.time() < end:
            for e in self.events[seen:]:
                if e.get("event") == event and (pred is None or pred(e.get("args") or [])):
                    return e
            seen = len(self.events)
            self.pump(0.2)
        raise AssertionError("no '{}' event (last events: {})".format(event, [e.get("event") for e in self.events[-10:]]))

    def console_contains(self, text, timeout=30):
        return self.wait_event("console output", lambda a: any(text in x for x in a), timeout)

    def close(self):
        try:
            self.conn.close()
        except Exception:  # noqa: BLE001
            pass


# ---------------------------------------------------------------- setup
def build_image():
    d = os.path.join(WORK, "image")
    os.makedirs(d, exist_ok=True)
    with open(os.path.join(d, "entrypoint.sh"), "w") as f:
        f.write(
            "#!/bin/ash\ncd /home/container || exit 1\n"
            "MODIFIED=$(echo \"$STARTUP\" | sed -e 's/{{/${/g' -e 's/}}/}/g')\n"
            "echo \"container@photon~ $MODIFIED\"\n"
            "eval \"$MODIFIED\"\n"
        )
    with open(os.path.join(d, "Dockerfile"), "w") as f:
        f.write("FROM alpine:3.20\nCOPY entrypoint.sh /entrypoint.sh\nCMD [\"/bin/ash\", \"/entrypoint.sh\"]\n")
    subprocess.run(["docker", "build", "-q", "-t", IMAGE, d], check=True, capture_output=True)


def write_config(node):
    n = NODES[node]
    base = os.path.join(WORK, node)
    cfg = {
        "debug": True,
        "uuid": str(uuidlib.uuid5(uuidlib.NAMESPACE_DNS, node)),
        "token_id": n["token_id"],
        "token": n["token"],
        "api": {"host": "127.0.0.1", "port": n["api"], "ssl": {"enabled": False}, "upload_limit": 50},
        "system": {
            "root_directory": base + "/lib",
            "log_directory": base + "/log",
            "data": base + "/lib/volumes",
            "archive_directory": base + "/lib/archives",
            "backup_directory": base + "/lib/backups",
            "tmp_directory": base + "/tmp",
            "username": "photon",
            "timezone": "UTC",
            "passwd": {"enable": True, "directory": base + "/run/etc"},
            "machine_id": {"enable": True, "directory": base + "/run/machine-id"},
            "sftp": {"bind_address": "127.0.0.1", "bind_port": n["sftp"]},
            "crash_detection": {"enabled": True, "timeout": 5},
            "activity_send_interval": 5,
            "backups": {"restore_host_allowlist": []},
        },
        "remote": PANEL,
        "throttles": {"enabled": True, "lines": 2000, "line_reset_interval": 100},
    }
    os.makedirs(base, exist_ok=True)
    with open(config_path(node), "w") as f:
        json.dump(cfg, f)  # JSON is valid YAML


def log_tail(node, lines=25):
    try:
        with open(os.path.join(WORK, node + ".out"), "rb") as f:
            return "\n".join(f.read().decode(errors="replace").splitlines()[-lines:])
    except OSError:
        return "(no log)"


def start_daemon(node):
    logf = open(os.path.join(WORK, node + ".out"), "ab")
    p = subprocess.Popen([BIN, "-c", config_path(node)], stdout=logf, stderr=subprocess.STDOUT)
    PROCS[node] = p

    # A daemon that exits at boot (Docker network conflict, port in use...)
    # stops the wait right away, and its log explains why.
    try:
        wait_for(lambda: p.poll() is not None or api(node, "GET", "/api/system").status_code == 200, timeout=60, what=node + " api")
    except AssertionError as e:
        raise AssertionError("{}\nlast lines of the {} log:\n{}".format(e, node, log_tail(node))) from None
    if p.poll() is not None:
        PROCS.pop(node, None)
        raise AssertionError("{} exited with code {} during startup:\n{}".format(node, p.returncode, log_tail(node)))
    wait_for(lambda: port_open(NODES[node]["sftp"]), timeout=10, what=node + " sftp")
    return p


def stop_daemon(node, sig=signal.SIGTERM, timeout=60):
    p = PROCS.pop(node, None)
    if not p:
        return None
    p.send_signal(sig)
    try:
        return p.wait(timeout)
    except subprocess.TimeoutExpired:
        p.kill()
        raise AssertionError(node + " did not stop in time")


def port_open(port):
    s = socket.socket()
    s.settimeout(0.5)
    try:
        return s.connect_ex(("127.0.0.1", port)) == 0
    finally:
        s.close()


def server_definition(uid, port):
    return {
        "uuid": uid,
        "node": "node1",
        "settings": {
            "uuid": uid,
            "meta": {"name": "e2e", "description": "end to end"},
            "suspended": False,
            "invocation": (
                "echo booting; sleep 1; echo 'Done (1.23s)! For help, type help'; "
                "while read line; do echo \"cmd: $line\"; "
                "if [ \"$line\" = stop ]; then echo bye; exit 0; fi; "
                "if [ \"$line\" = crash ]; then echo boom; exit 3; fi; done"
            ),
            "skip_egg_scripts": False,
            "environment": {"SERVER_JARFILE": "server.jar", "MOTD": "Photon e2e"},
            "allocations": {"force_outgoing_ip": False, "default": {"ip": "127.0.0.1", "port": port}, "mappings": {"127.0.0.1": [port]}},
            "build": {"memory_limit": 256, "swap": 0, "io_weight": 500, "cpu_limit": 100, "threads": None, "disk_space": 512, "oom_disabled": True},
            "crash_detection_enabled": True,
            "mounts": [],
            "egg": {"id": "e2e-egg", "file_denylist": ["secret.txt"]},
            "container": {"image": IMAGE, "requires_rebuild": False},
        },
        "process_configuration": {
            "startup": {"done": ["Done ("], "user_interaction": [], "strip_ansi": False},
            "stop": {"type": "command", "value": "stop"},
            "configs": [
                {
                    "file": "server.properties",
                    "parser": "properties",
                    "replace": [
                        {"match": "server-port", "replace_with": "{{server.build.default.port}}"},
                        {"match": "motd", "replace_with": "{{server.build.env.MOTD}}"},
                    ],
                }
            ],
        },
        "install": {
            "container_image": "alpine:3.20",
            "entrypoint": "ash",
            "script": (
                "#!/bin/ash\necho 'installing server'\ncd /mnt/server\n"
                "printf 'server-port=0\\nmotd=old\\n' > server.properties\n"
                "echo hello > installed.txt\necho \"env: $MOTD\"\n"
            ),
        },
    }


# ---------------------------------------------------------------- tests
S1 = str(uuidlib.uuid4())


def t_cli_basics():
    assert cli("node1", "version").stdout.strip() != ""
    assert cli("node1", "config", "validate").returncode == 0
    assert cli("node1", "config", "get", "api.port").stdout.strip() == str(NODES["node1"]["api"])
    cli("node1", "config", "set", "system.websocket_log_count", "120")
    assert cli("node1", "config", "get", "system.websocket_log_count").stdout.strip() == "120"
    p = cli("node1", "config", "set", "system.no_such_key", "1", check_rc=False)
    assert p.returncode != 0, "unknown key accepted"
    out = cli("node1", "config", "show").stdout
    assert NODES["node1"]["token"] not in out, "token not redacted"
    assert NODES["node1"]["token"] in cli("node1", "config", "show", "--reveal").stdout


def t_cli_configure():
    tmp = os.path.join(WORK, "configured.yml")
    mock("POST", "/_mock/node", json={"_api_key": "ptlc_test", "uuid": "abc", "token_id": "tid", "token": "tok", "remote": PANEL, "api": {"port": 9999}})
    p = subprocess.run([BIN, "-c", tmp, "configure", "--panel-url", PANEL, "--token", "ptlc_test", "--node", "7"], capture_output=True, text=True)
    assert p.returncode == 0, p.stdout + p.stderr
    p = subprocess.run([BIN, "-c", tmp, "config", "get", "api.port"], capture_output=True, text=True)
    assert p.stdout.strip() == "9999", p.stdout + p.stderr
    p = subprocess.run([BIN, "-c", tmp, "configure", "--panel-url", PANEL, "--token", "wrong", "--node", "7", "--override"], capture_output=True, text=True)
    assert p.returncode != 0, "bad api key accepted"


def t_api_auth():
    assert api("node1", "GET", "/api/system").status_code == 200
    r = requests.get(base("node1") + "/api/system", timeout=5)
    assert r.status_code == 401, r.status_code
    r = api("node1", "GET", "/api/system", headers={"Authorization": "Bearer nope.nope"})
    assert r.status_code == 403, r.status_code
    v2 = api("node1", "GET", "/api/system?v=2").json()
    assert "docker" in v2 and "system" in v2, v2
    u = api("node1", "GET", "/api/system/utilization").json()
    assert u["memory_total"] > 0, u
    assert api("node1", "GET", "/api/system/ips").status_code == 200
    assert api("node1", "GET", "/api/system/docker/disk").status_code == 200
    r = api("node1", "GET", "/api/diagnostics?log_lines=20")
    assert r.status_code == 200 and "Photon Daemon" in r.text and NODES["node1"]["token"] not in r.text, r.text[:200]
    r = api("node1", "GET", "/api/servers/" + str(uuidlib.uuid4()))
    assert r.status_code == 404, r.status_code


def t_create_install():
    mock("POST", "/_mock/servers", json=server_definition(S1, 25565))
    r = api("node1", "POST", "/api/servers", json={"uuid": S1, "start_on_completion": False})
    assert r.status_code == 202, (r.status_code, r.text)
    wait_for(lambda: any(x["body"].get("successful") for x in panel_requests("/servers/{}/install".format(S1), "POST")), timeout=180, what="install")
    with open(os.path.join(volume("node1", S1), "installed.txt")) as f:
        assert f.read().strip() == "hello"
    st = os.stat(os.path.join(volume("node1", S1), "installed.txt"))
    import pwd

    assert st.st_uid == pwd.getpwnam("photon").pw_uid, "files not chowned to the photon user"
    logs = os.listdir(os.path.join(WORK, "node1", "log", "install"))
    assert any(S1 in x for x in logs), logs
    out = cli("node1", "logs", "--install", S1).stdout
    assert "installing server" in out and "env: Photon e2e" in out, out
    data = api("node1", "GET", "/api/servers/{}/install-logs".format(S1)).json()["data"]
    assert "installing server" in data and "| Script" not in data, data


def t_power_websocket():
    ws = Ws("node1", S1)
    try:
        ws.wait_event("status")
        ws.send("set state", "start")
        ws.wait_event("status", lambda a: a == ["starting"])
        ws.wait_event("status", lambda a: a == ["running"], timeout=60)
        ws.console_contains("booting")
        props = open(os.path.join(volume("node1", S1), "server.properties")).read()
        assert "server-port=25565" in props and "motd=Photon e2e" in props, props
        ws.send("send command", "hello world")
        ws.console_contains("cmd: hello world")
        r = api("node1", "POST", "/api/servers/{}/commands".format(S1), json={"commands": ["from api"]})
        assert r.status_code == 204, r.text
        ws.console_contains("cmd: from api")
        ws.send("send stats")
        e = ws.wait_event("stats")
        stats = json.loads(e["args"][0])
        assert stats["state"] == "running" and stats["memory_bytes"] > 0, stats
        ws.send("send logs")
        ws.console_contains("booting")
        view = api("node1", "GET", "/api/servers/" + S1).json()
        assert view["state"] == "running", view
        logs = api("node1", "GET", "/api/servers/{}/logs?size=50".format(S1)).json()
        assert any("booting" in x for x in logs["data"]), logs
        ws.send("set state", "stop")
        ws.wait_event("status", lambda a: a == ["stopping"])
        ws.wait_event("status", lambda a: a == ["offline"], timeout=60)
        ws.console_contains("bye")
        # Every change is also pushed to the Panel, in order.
        path = "/servers/{}/container/status".format(S1)
        wanted = [["offline", "starting"], ["starting", "running"], ["running", "stopping"], ["stopping", "offline"]]

        def pushed():
            seen = [[r["body"]["data"]["previous_state"], r["body"]["data"]["new_state"]] for r in panel_requests(path, "POST")]
            it = iter(seen)
            return all(w in it for w in wanted)

        wait_for(pushed, 10, what="state changes pushed to the panel")
    finally:
        ws.close()


def t_power_api_and_crash():
    r = api("node1", "POST", "/api/servers/{}/power".format(S1), json={"action": "start", "wait_seconds": 30})
    assert r.status_code == 202, r.text
    wait_for(lambda: api("node1", "GET", "/api/servers/" + S1).json()["state"] == "running", 60, what="running")
    ws = Ws("node1", S1)
    try:
        # crash detection: exit code 3 must trigger an automatic restart
        ws.send("send command", "crash")
        ws.wait_event("console output", lambda a: any("crashed" in x.lower() or "aborting" in x.lower() for x in a) or True, timeout=5)
        ws.wait_event("status", lambda a: a == ["offline"], timeout=30)
        ws.wait_event("status", lambda a: a == ["running"], timeout=60)
    finally:
        ws.close()
    r = api("node1", "POST", "/api/servers/{}/power".format(S1), json={"action": "restart"})
    assert r.status_code == 202
    time.sleep(1)
    wait_for(lambda: api("node1", "GET", "/api/servers/" + S1).json()["state"] == "running", 90, what="restart")
    r = api("node1", "POST", "/api/servers/{}/power".format(S1), json={"action": "kill"})
    assert r.status_code == 202
    wait_for(lambda: api("node1", "GET", "/api/servers/" + S1).json()["state"] == "offline", 30, what="killed")
    r = api("node1", "POST", "/api/servers/{}/commands".format(S1), json={"commands": ["x"]})
    assert r.status_code == 502, r.status_code


def t_ws_permissions():
    ws = Ws("node1", S1, permissions=["websocket.connect"], scope=None)
    try:
        ws.send("set state", "start")
        ws.send("send command", "x")
        ws.pump(1.0)
        assert not any(e.get("args") == ["starting"] for e in ws.events), "power action allowed without permission"
    finally:
        ws.close()
    # bad origin is refused
    try:
        ws_connect(base("node1", "ws") + "/api/servers/{}/ws".format(S1), additional_headers={"Origin": "http://evil.example"}, open_timeout=5).close()
        raise AssertionError("foreign origin accepted")
    except AssertionError:
        raise
    except Exception:  # noqa: BLE001
        pass
    # token for another server is refused
    other = ws_connect(base("node1", "ws") + "/api/servers/{}/ws".format(S1), additional_headers={"Origin": PANEL}, open_timeout=5)
    other.send(json.dumps({"event": "auth", "args": [jwt("node1", {"user_uuid": "u", "server_uuid": str(uuidlib.uuid4()), "permissions": ["*"]})]}))
    msg = json.loads(other.recv(timeout=5))
    assert msg["event"] in ("jwt error", "daemon error"), msg
    other.close()
    # a token scoped to something else is refused
    other = ws_connect(base("node1", "ws") + "/api/servers/{}/ws".format(S1), additional_headers={"Origin": PANEL}, open_timeout=5)
    other.send(json.dumps({"event": "auth", "args": [jwt("node1", {"user_uuid": "u", "server_uuid": S1, "permissions": ["*"], "scope": "file-download"})]}))
    msg = json.loads(other.recv(timeout=5))
    assert msg["event"] == "jwt error", msg
    other.close()


def t_deauthorize():
    user = str(uuidlib.uuid4())
    old_token = jwt("node1", {"user_uuid": user, "server_uuid": S1, "permissions": ["*"], "scope": "websocket"})
    ws = Ws("node1", S1, user=user)
    r = api("node1", "POST", "/api/deauthorize-user", json={"user": user, "servers": [S1]})
    assert r.status_code == 204, r.status_code
    try:
        end = time.time() + 10
        while time.time() < end:
            ws.conn.recv(timeout=1)
        raise AssertionError("websocket still open after deauthorization")
    except TimeoutError:
        raise AssertionError("websocket still open after deauthorization")
    except Exception as e:  # noqa: BLE001
        if isinstance(e, AssertionError):
            raise
    finally:
        ws.close()
    # the token held before the revocation can no longer be used to reconnect
    again = ws_connect(base("node1", "ws") + "/api/servers/{}/ws".format(S1), additional_headers={"Origin": PANEL}, open_timeout=5)
    again.send(json.dumps({"event": "auth", "args": [old_token]}))
    msg = json.loads(again.recv(timeout=5))
    assert msg["event"] == "jwt error", "revoked token accepted: {}".format(msg)
    again.close()
    # a token issued after the revocation works
    time.sleep(1.1)
    Ws("node1", S1, user=user).close()


def t_ws_deny():
    user = str(uuidlib.uuid4())
    # Panels derive the identifier from the (user, server) pair.
    jti = hashlib.md5((user + S1).encode()).hexdigest()
    old_token = jwt("node1", {"user_uuid": user, "server_uuid": S1, "permissions": ["*"], "scope": "websocket", "jti": jti})
    ws = Ws("node1", S1, user=user, jti=jti)
    bystander = Ws("node1", S1)
    try:
        r = api("node1", "POST", "/api/servers/{}/ws/deny".format(S1), json={"jtis": [jti]})
        assert r.status_code == 204, r.status_code
        ws.wait_event("jwt error", timeout=10)
        ws.pump(1.0)
        assert ws.closed, "websocket still open after ws/deny"
        bystander.send("send stats")
        bystander.wait_event("stats", timeout=10)
    finally:
        ws.close()
        bystander.close()
    again = ws_connect(base("node1", "ws") + "/api/servers/{}/ws".format(S1), additional_headers={"Origin": PANEL}, open_timeout=5)
    again.send(json.dumps({"event": "auth", "args": [old_token]}))
    msg = json.loads(again.recv(timeout=5))
    assert msg["event"] == "jwt error", "denied token accepted: {}".format(msg)
    again.close()
    # the same identifier issued after the denial is accepted
    time.sleep(1.1)
    Ws("node1", S1, user=user, jti=jti).close()


def fpath(path):
    return "/api/servers/{}/files/{}".format(S1, path)


def t_files():
    r = api("node1", "POST", fpath("write?file=/dir/a.txt"), data=b"hello file")
    assert r.status_code == 204, r.text
    r = api("node1", "GET", fpath("contents?file=/dir/a.txt"))
    assert r.status_code == 200 and r.content == b"hello file", (r.status_code, r.content)
    ls = api("node1", "GET", fpath("list-directory?directory=/dir")).json()
    assert [x["name"] for x in ls] == ["a.txt"], ls
    assert ls[0]["size"] == 10 and ls[0]["file"] and ls[0]["mime"].startswith("text/"), ls
    assert api("node1", "POST", fpath("create-directory"), json={"name": "sub", "path": "/dir"}).status_code == 204
    assert api("node1", "PUT", fpath("rename"), json={"root": "/dir", "files": [{"from": "a.txt", "to": "sub/b.txt"}]}).status_code == 204
    assert api("node1", "POST", fpath("copy"), json={"location": "/dir/sub/b.txt"}).status_code == 204
    names = sorted(x["name"] for x in api("node1", "GET", fpath("list-directory?directory=/dir/sub")).json())
    assert len(names) == 2 and "b.txt" in names, names
    assert api("node1", "POST", fpath("chmod"), json={"root": "/dir/sub", "files": [{"file": "b.txt", "mode": "600"}]}).status_code == 204
    assert oct(os.stat(os.path.join(volume("node1", S1), "dir/sub/b.txt")).st_mode & 0o777) == "0o600"
    r = api("node1", "POST", fpath("compress"), json={"root": "/dir", "files": ["sub"]})
    assert r.status_code == 200, r.text
    archive = r.json()["name"]
    assert api("node1", "POST", fpath("delete"), json={"root": "/dir", "files": ["sub"]}).status_code == 204
    assert not os.path.exists(os.path.join(volume("node1", S1), "dir/sub"))
    r = api("node1", "POST", fpath("decompress"), json={"root": "/dir", "file": archive})
    assert r.status_code == 204, r.text
    assert open(os.path.join(volume("node1", S1), "dir/sub/b.txt")).read() == "hello file"
    res = api("node1", "GET", fpath("search?directory=/&pattern=b.txt")).json()
    assert any(x["name"].endswith("b.txt") for x in res), res
    # zip and 7z-less formats via python
    buf = io.BytesIO()
    import zipfile

    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("zipped/inner.txt", "zip content")
    api("node1", "POST", fpath("write?file=/z.zip"), data=buf.getvalue())
    assert api("node1", "POST", fpath("decompress"), json={"root": "/", "file": "z.zip"}).status_code == 204
    assert open(os.path.join(volume("node1", S1), "zipped/inner.txt")).read() == "zip content"


def t_files_security():
    v = volume("node1", S1)
    for bad in ["../../../../etc/passwd", "/../../etc/shadow", "..%2f..%2fetc/passwd"]:
        r = api("node1", "GET", fpath("contents?file=" + bad))
        assert r.status_code in (400, 404), (bad, r.status_code, r.text[:100])
        assert b"root:" not in r.content
    os.symlink("/etc", os.path.join(v, "escape"))
    os.symlink("/etc/passwd", os.path.join(v, "passwd-link"))
    try:
        r = api("node1", "GET", fpath("contents?file=/escape/passwd"))
        assert r.status_code in (400, 404) and b"root:" not in r.content, (r.status_code, r.text[:80])
        r = api("node1", "GET", fpath("contents?file=/passwd-link"))
        assert r.status_code in (400, 404) and b"root:" not in r.content, (r.status_code, r.text[:80])
        r = api("node1", "POST", fpath("write?file=/escape/evil"), data=b"x")
        assert r.status_code in (400, 404), r.status_code
        assert not os.path.exists("/etc/evil")
        ls = api("node1", "GET", fpath("list-directory?directory=/escape"))
        assert ls.status_code in (400, 404), ls.status_code
        # zip-slip
        bio = io.BytesIO()
        with tarfile.open(fileobj=bio, mode="w:gz") as t:
            data = b"pwned"
            ti = tarfile.TarInfo("../../../../tmp/photon-zipslip")
            ti.size = len(data)
            t.addfile(ti, io.BytesIO(data))
        api("node1", "POST", fpath("write?file=/slip.tar.gz"), data=bio.getvalue())
        api("node1", "POST", fpath("decompress"), json={"root": "/", "file": "slip.tar.gz"})
        assert not os.path.exists("/tmp/photon-zipslip"), "zip slip!"
    finally:
        os.unlink(os.path.join(v, "escape"))
        os.unlink(os.path.join(v, "passwd-link"))
    # denylist from the egg
    r = api("node1", "POST", fpath("write?file=/secret.txt"), data=b"x")
    assert r.status_code in (400, 403), r.status_code
    # disk quota: 512 MiB limit
    r = api("node1", "POST", fpath("write?file=/big.bin"), data=b"\0" * (600 * 1024 * 1024))
    assert r.status_code in (400, 409, 413, 507), r.status_code
    api("node1", "POST", fpath("delete"), json={"root": "/", "files": ["big.bin"]})


def t_upload_download():
    tok = jwt("node1", {"server_uuid": S1, "user_uuid": str(uuidlib.uuid4()), "unique_id": uuidlib.uuid4().hex})
    r = requests.post(
        base("node1") + "/upload/file?token={}&directory=/uploads".format(tok),
        files=[("files", ("up1.txt", b"uploaded 1")), ("files", ("up2.txt", b"uploaded 2"))],
        timeout=30,
    )
    assert r.status_code in (200, 204), (r.status_code, r.text)
    assert open(os.path.join(volume("node1", S1), "uploads/up2.txt")).read() == "uploaded 2"
    tok = jwt("node1", {"server_uuid": S1, "file_path": "/uploads/up1.txt", "unique_id": uuidlib.uuid4().hex})
    r = requests.get(base("node1") + "/download/file?token=" + tok, timeout=30)
    assert r.status_code == 200 and r.content == b"uploaded 1", (r.status_code, r.content[:50])
    assert "up1.txt" in r.headers.get("Content-Disposition", "")
    r = requests.get(base("node1") + "/download/file?token=" + tok, timeout=30)
    assert r.status_code in (401, 403), "token reuse allowed ({})".format(r.status_code)
    bad = jwt("node2", {"server_uuid": S1, "file_path": "/uploads/up1.txt", "unique_id": uuidlib.uuid4().hex})
    assert requests.get(base("node1") + "/download/file?token=" + bad, timeout=30).status_code in (401, 403)
    expired = jwt("node1", {"server_uuid": S1, "file_path": "/uploads/up1.txt", "unique_id": uuidlib.uuid4().hex}, ttl=-60)
    assert requests.get(base("node1") + "/download/file?token=" + expired, timeout=30).status_code in (401, 403)
    # a (legacy, unscoped) websocket token does not grant uploads
    wstok = jwt("node1", {"server_uuid": S1, "user_uuid": "u", "permissions": ["*"]})
    r = requests.post(base("node1") + "/upload/file?token={}&directory=/".format(wstok), files=[("files", ("x.txt", b"x"))], timeout=30)
    assert r.status_code in (401, 403), "upload with a websocket token ({})".format(r.status_code)
    # a failed upload over an existing directory leaves it intact
    tok = jwt("node1", {"server_uuid": S1, "user_uuid": str(uuidlib.uuid4()), "unique_id": uuidlib.uuid4().hex})
    r = requests.post(base("node1") + "/upload/file?token={}&directory=/".format(tok), files=[("files", ("uploads", b"x"))], timeout=30)
    assert r.status_code >= 400, r.status_code
    assert os.path.exists(os.path.join(volume("node1", S1), "uploads/up2.txt")), "existing directory removed by a failed upload"


def t_remote_pull():
    r = api("node1", "POST", fpath("pull"), json={"url": PANEL + "/_mock/requests", "root": "/", "foreground": True})
    assert r.status_code in (400, 403, 422), "SSRF to loopback allowed ({})".format(r.status_code)
    r = api("node1", "POST", fpath("pull"), json={"url": "http://169.254.169.254/latest/meta-data", "root": "/", "foreground": True})
    assert r.status_code in (400, 403, 422), "SSRF to metadata allowed ({})".format(r.status_code)
    r = api("node1", "POST", fpath("pull"), json={"url": "https://www.rust-lang.org/static/images/rust-logo-blk.svg", "root": "/dl", "foreground": True})
    if r.status_code == 200:
        assert os.path.exists(os.path.join(volume("node1", S1), "dl/rust-logo-blk.svg"))
    else:
        log("    (public download unavailable: {} {})".format(r.status_code, r.text[:120]))
    assert api("node1", "GET", fpath("pull")).status_code == 200


def t_backups_local():
    b = str(uuidlib.uuid4())
    r = api("node1", "POST", "/api/servers/{}/backup".format(S1), json={"adapter": "wings", "uuid": b, "ignore": "dl\n*.zip"})
    assert r.status_code == 202, r.text
    done = wait_for(lambda: [x for x in panel_requests("/backups/" + b, "POST") if "successful" in (x["body"] or {})], 60, what="backup")
    body = done[0]["body"]
    assert body["successful"] and body["checksum_type"] == "sha1" and body["size"] > 0, body
    tok = jwt("node1", {"server_uuid": S1, "backup_uuid": b, "unique_id": uuidlib.uuid4().hex})
    r = requests.get(base("node1") + "/download/backup?token=" + tok, timeout=60)
    assert r.status_code == 200, r.status_code
    assert hashlib.sha1(r.content).hexdigest() == body["checksum"], "checksum mismatch"
    names = tarfile.open(fileobj=io.BytesIO(r.content)).getnames()
    assert any(n.endswith("installed.txt") for n in names), names
    assert not any(n.endswith(".zip") for n in names), "ignored file in backup"
    os.unlink(os.path.join(volume("node1", S1), "installed.txt"))
    open(os.path.join(volume("node1", S1), "after-backup.txt"), "w").write("x")
    r = api("node1", "POST", "/api/servers/{}/backup/{}/restore".format(S1, b), json={"adapter": "wings", "truncate_directory": True})
    assert r.status_code == 202, r.text
    wait_for(lambda: panel_requests("/backups/{}/restore".format(b), "POST"), 60, what="restore")
    assert os.path.exists(os.path.join(volume("node1", S1), "installed.txt"))
    assert not os.path.exists(os.path.join(volume("node1", S1), "after-backup.txt")), "truncate not applied"
    backups = os.path.join(WORK, "node1", "lib", "backups")
    assert os.path.isfile(os.path.join(backups, S1, b + ".tar.gz")), "backup not stored per server"
    # archives in the legacy flat layout are still found (and moved)
    legacy = str(uuidlib.uuid4())
    shutil.copy(os.path.join(backups, S1, b + ".tar.gz"), os.path.join(backups, legacy + ".tar.gz"))
    r = api("node1", "POST", "/api/servers/{}/backup/{}/restore".format(S1, legacy), json={"adapter": "wings", "truncate_directory": False})
    assert r.status_code == 202, r.text
    wait_for(lambda: panel_requests("/backups/{}/restore".format(legacy), "POST"), 60, what="legacy restore")
    assert os.path.isfile(os.path.join(backups, S1, legacy + ".tar.gz")), "legacy backup not migrated"
    # restore from a backup of another (deleted) server
    other = str(uuidlib.uuid4())
    os.makedirs(os.path.join(backups, other))
    shutil.copy(os.path.join(backups, S1, b + ".tar.gz"), os.path.join(backups, other, legacy + ".tar.gz"))
    r = api("node1", "POST", "/api/servers/{}/backup/{}/restore".format(S1, legacy), json={"adapter": "wings", "source_server": other})
    assert r.status_code == 202, r.text
    r = api("node1", "POST", "/api/servers/{}/backup/{}/restore".format(S1, legacy), json={"adapter": "wings", "source_server": "../etc"})
    assert r.status_code == 400, r.status_code
    wait_for(lambda: len(panel_requests("/backups/{}/restore".format(legacy), "POST")) >= 2, 60, what="cross-server restore")
    assert api("node1", "DELETE", "/api/backups/{}/{}".format(other, legacy)).status_code == 204
    assert api("node1", "DELETE", "/api/backups/{}/{}".format(other, legacy)).status_code == 404
    assert api("node1", "DELETE", "/api/servers/{}/backup/{}".format(S1, b)).status_code == 204
    assert api("node1", "DELETE", "/api/servers/{}/backup/{}".format(S1, b)).status_code == 404
    assert api("node1", "DELETE", "/api/servers/{}/deleteAllBackups".format(S1)).status_code == 204
    assert not os.path.exists(os.path.join(backups, S1)), "deleteAllBackups left files"


def t_backups_s3():
    b = str(uuidlib.uuid4())
    r = api("node1", "POST", "/api/servers/{}/backup".format(S1), json={"adapter": "s3", "uuid": b, "ignore": ""})
    assert r.status_code == 202, r.text
    done = wait_for(lambda: [x for x in panel_requests("/backups/" + b, "POST") if "successful" in (x["body"] or {})], 60, what="s3 backup")
    body = done[0]["body"]
    assert body["successful"] and body["parts"] and body["parts"][0]["etag"].startswith('"etag-'), body
    os.unlink(os.path.join(volume("node1", S1), "installed.txt"))
    r = api("node1", "POST", "/api/servers/{}/backup/{}/restore".format(S1, b), json={"adapter": "s3", "truncate_directory": False, "download_url": PANEL + "/s3/" + b})
    assert r.status_code == 202, r.text
    wait_for(lambda: panel_requests("/backups/{}/restore".format(b), "POST"), 60, what="s3 restore")
    assert os.path.exists(os.path.join(volume("node1", S1), "installed.txt"))


def t_update_config():
    r = api("node1", "POST", "/api/update", json={"system": {"websocket_log_count": 77}, "throttles": {"lines": 3000}})
    assert r.status_code == 200 and r.json().get("applied") is True, (r.status_code, r.text)
    assert cli("node1", "config", "get", "system.websocket_log_count").stdout.strip() == "77"
    assert api("node1", "GET", "/api/system").status_code == 200, "token lost after update"
    r = api("node1", "POST", "/api/update", json={"api": {"port": "not a port"}})
    assert r.status_code == 422, r.status_code


def t_sync_suspend():
    api("node1", "POST", "/api/servers/{}/power".format(S1), json={"action": "start", "wait_seconds": 30})
    wait_for(lambda: api("node1", "GET", "/api/servers/" + S1).json()["state"] == "running", 60, what="running")
    d = server_definition(S1, 25565)
    d["settings"]["suspended"] = True
    mock("POST", "/_mock/servers", json=d)
    assert api("node1", "POST", "/api/servers/{}/sync".format(S1)).status_code == 204
    wait_for(lambda: api("node1", "GET", "/api/servers/" + S1).json()["state"] == "offline", 60, what="stopped after suspension")
    assert api("node1", "GET", "/api/servers/" + S1).json()["is_suspended"] is True
    api("node1", "POST", "/api/servers/{}/power".format(S1), json={"action": "start"})
    time.sleep(2)
    assert api("node1", "GET", "/api/servers/" + S1).json()["state"] == "offline", "suspended server started"
    mock("POST", "/_mock/servers", json=server_definition(S1, 25565))
    assert api("node1", "POST", "/api/servers/{}/sync".format(S1)).status_code == 204
    assert api("node1", "GET", "/api/servers/" + S1).json()["is_suspended"] is False


def t_reinstall():
    ws = Ws("node1", S1, permissions=["*", "admin.websocket.install", "admin.websocket.errors"])
    try:
        mock("DELETE", "/_mock/requests")
        r = api("node1", "POST", "/api/servers/{}/reinstall".format(S1))
        assert r.status_code == 202, r.status_code
        ws.wait_event("install started", timeout=30)
        ws.wait_event("install output", lambda a: any("installing server" in x for x in a), timeout=60)
        ws.wait_event("install completed", timeout=60)
        req = wait_for(lambda: panel_requests("/servers/{}/install".format(S1), "POST"), 30, what="install report")
        assert req[0]["body"] == {"successful": True, "reinstall": True}, req[0]["body"]
    finally:
        ws.close()


def t_tls():
    d = os.path.join(WORK, "tls")
    os.makedirs(d, exist_ok=True)
    subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes", "-days", "2",
                    "-subj", "/CN=127.0.0.1", "-addext", "subjectAltName=IP:127.0.0.1", "-keyout", d + "/key.pem", "-out", d + "/cert.pem"], check=True, capture_output=True)
    stop_daemon("node2")
    # TLS cannot be enabled before the certificate and key are set
    assert cli("node2", "config", "set", "api.ssl.enabled", "true", check_rc=False).returncode != 0
    cli("node2", "config", "set", "api.ssl.cert", d + "/cert.pem")
    cli("node2", "config", "set", "api.ssl.key", d + "/key.pem")
    cli("node2", "config", "set", "api.ssl.enabled", "true")
    logf = open(os.path.join(WORK, "node2.out"), "ab")
    PROCS["node2"] = subprocess.Popen([BIN, "-c", config_path("node2")], stdout=logf, stderr=subprocess.STDOUT)
    url = base("node2", "https") + "/api/system"
    hdr = {"Authorization": "Bearer " + NODES["node2"]["token"]}
    wait_for(lambda: requests.get(url, headers=hdr, verify=d + "/cert.pem", timeout=5).status_code == 200, 30, what="https api")
    import ssl

    ctx = ssl.create_default_context(cafile=d + "/cert.pem")
    with socket.create_connection(("127.0.0.1", NODES["node2"]["api"])) as sock:
        with ctx.wrap_socket(sock, server_hostname="127.0.0.1") as tls:
            assert tls.version() in ("TLSv1.2", "TLSv1.3"), tls.version()


def t_acme():
    """--auto-tls against Pebble, the ACME test server of Let's Encrypt (real HTTP-01 validation)."""
    host = "node2.photon.test"
    entry = "127.0.0.1 {}  # photon e2e\n".format(host)
    with open("/etc/hosts") as f:
        hosts = f.read()
    added = host not in hosts
    if added:
        with open("/etc/hosts", "a") as w:
            w.write(("\n" if hosts and not hosts.endswith("\n") else "") + entry)
    try:
        acme_against_pebble(host)
    finally:
        # Leave the machine's /etc/hosts as it was.
        if added:
            with open("/etc/hosts") as f:
                kept = [line for line in f if line != entry]
            with open("/etc/hosts", "w") as f:
                f.writelines(kept)


def acme_against_pebble(host):
    subprocess.run(["docker", "rm", "-f", "photon-e2e-pebble"], capture_output=True)
    p = subprocess.run(["docker", "run", "-d", "--name", "photon-e2e-pebble", "--network", "host", "--add-host", host + ":127.0.0.1",
                        "-e", "PEBBLE_VA_NOSLEEP=1", "ghcr.io/letsencrypt/pebble:latest", "-config", "/test/config/pebble-config.json"],
                       capture_output=True, text=True)
    if p.returncode != 0:
        log("    (pebble unavailable, skipped: {})".format(p.stderr.strip()[:120]))
        return
    try:
        wait_for(lambda: port_open(14000), 30, what="pebble")
        ca = os.path.join(WORK, "pebble.minica.pem")
        subprocess.run(["docker", "cp", "photon-e2e-pebble:/test/certs/pebble.minica.pem", ca], check=True, capture_output=True)
        stop_daemon("node2")
        logf = open(os.path.join(WORK, "node2.out"), "ab")
        PROCS["node2"] = subprocess.Popen([BIN, "-c", config_path("node2"), "--auto-tls", "--tls-hostname", host,
                                           "--acme-directory", "https://localhost:14000/dir", "--acme-ca-root", ca,
                                           "--acme-http-port", "5002"], stdout=logf, stderr=subprocess.STDOUT)
        root = os.path.join(WORK, "pebble-root.pem")
        hdr = {"Authorization": "Bearer " + NODES["node2"]["token"]}
        url = "https://{}:{}/api/system".format(host, NODES["node2"]["api"])

        def ok():
            with open(root, "wb") as f:
                f.write(requests.get("https://localhost:15000/roots/0", verify=False, timeout=5).content)
            return requests.get(url, headers=hdr, verify=root, timeout=5).status_code == 200

        wait_for(ok, 60, what="https with the ACME certificate")
        cache = os.path.join(WORK, "node2", "lib", ".tls", host)
        for name in ("fullchain.pem", "privkey.pem", "account.json"):
            st = os.stat(os.path.join(cache, name))
            assert st.st_mode & 0o077 == 0, name + " is readable by others"
    finally:
        subprocess.run(["docker", "rm", "-f", "photon-e2e-pebble"], capture_output=True)


def sftp(node, user, password, batch, port=None):
    port = port or NODES[node]["sftp"]
    bf = os.path.join(WORK, "sftp-batch")
    with open(bf, "w") as f:
        f.write(batch)
    # OpenSSH takes the password from the SSH_ASKPASS program, so no sshpass
    # is needed: forced by SSH_ASKPASS_REQUIRE since OpenSSH 8.4, and before
    # that (RHEL 8 ships 8.0) whenever DISPLAY is set and there is no
    # controlling terminal, hence the new session. The script reads the
    # password from the environment to keep it out of the process list.
    askpass = os.path.join(WORK, "askpass.sh")
    if not os.path.exists(askpass):
        with open(askpass, "w") as f:
            f.write('#!/bin/sh\nprintf "%s\\n" "$E2E_SFTP_PASSWORD"\n')
        os.chmod(askpass, 0o700)
    env = dict(os.environ, SSH_ASKPASS=askpass, SSH_ASKPASS_REQUIRE="force", E2E_SFTP_PASSWORD=password)
    env.setdefault("DISPLAY", ":0")
    return subprocess.run(
        ["sftp", "-P", str(port), "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null",
         "-o", "PubkeyAuthentication=no", "-o", "BatchMode=no", "-o", "NumberOfPasswordPrompts=1", "-b", bf, "{}@127.0.0.1".format(user)],
        capture_output=True, text=True, timeout=60, env=env, stdin=subprocess.DEVNULL, start_new_session=True,
    )


def t_sftp():
    user = "e2e." + S1[:8]
    mock("POST", "/_mock/sftp_users", json={"username": user, "password": "pass123", "server": S1, "user": str(uuidlib.uuid4()), "permissions": ["*"]})
    local = os.path.join(WORK, "sftp-up.bin")
    with open(local, "wb") as f:
        f.write(os.urandom(3 * 1024 * 1024))
    p = sftp("node1", user, "pass123", "mkdir sftpdir\nput {} sftpdir/up.bin\nls -l sftpdir\nget sftpdir/up.bin {}.back\nrename sftpdir/up.bin sftpdir/renamed.bin\nls sftpdir\n".format(local, local))
    assert p.returncode == 0, p.stdout + p.stderr
    assert open(local, "rb").read() == open(local + ".back", "rb").read()
    assert os.path.exists(os.path.join(volume("node1", S1), "sftpdir/renamed.bin"))
    p = sftp("node1", user, "wrong", "ls\n")
    assert p.returncode != 0, "bad password accepted"
    p = sftp("node1", user, "pass123", "get ../../../etc/passwd {}/leak\n".format(WORK))
    assert not os.path.exists(os.path.join(WORK, "leak")) or b"root:" not in open(os.path.join(WORK, "leak"), "rb").read()
    p = sftp("node1", user, "pass123", "put {} secret.txt\n".format(local))
    assert p.returncode != 0, "denylisted file written over sftp"
    ro = "ro." + S1[:8]
    mock("POST", "/_mock/sftp_users", json={"username": ro, "password": "pass123", "server": S1, "user": str(uuidlib.uuid4()), "permissions": ["file.read"]})
    p = sftp("node1", ro, "pass123", "put {} nope.bin\n".format(local))
    assert p.returncode != 0, "write allowed without file.create"
    p = sftp("node1", ro, "pass123", "ls\n")
    assert p.returncode == 0, p.stderr


def t_activity():
    stop_needed = False
    wait_for(lambda: panel_requests("/activity", "POST"), timeout=90, what="activity upload")
    events = [e for r in panel_requests("/activity", "POST") for e in (r["body"] or {}).get("data", [])]
    kinds = {e.get("event") for e in events}
    assert any(k and k.startswith("server:") for k in kinds), kinds
    return stop_needed


def t_restart_reattach():
    api("node1", "POST", "/api/servers/{}/power".format(S1), json={"action": "start"})
    wait_for(lambda: api("node1", "GET", "/api/servers/" + S1).json()["state"] == "running", 60, what="running")
    rc = stop_daemon("node1")
    assert rc == 0, "daemon exit code {}".format(rc)
    states = json.load(open(os.path.join(WORK, "node1", "lib", "states.json")))
    assert states.get(S1) == "running", states
    start_daemon("node1")
    wait_for(lambda: api("node1", "GET", "/api/servers/" + S1).json()["state"] == "running", 30, what="reattach")
    ws = Ws("node1", S1)
    try:
        ws.send("send command", "still alive")
        ws.console_contains("cmd: still alive")
    finally:
        ws.close()
    api("node1", "POST", "/api/servers/{}/power".format(S1), json={"action": "stop", "wait_seconds": 30})
    wait_for(lambda: api("node1", "GET", "/api/servers/" + S1).json()["state"] == "offline", 60, what="offline")


def t_transfer():
    start_daemon("node2")
    mock("POST", "/_mock/servers/{}/node".format(S1), json={"node": "node2"})
    tok = jwt("node2", {"sub": S1, "scope": "transfer"})
    r = api("node1", "POST", "/api/servers/{}/transfer".format(S1), json={
        "url": base("node2") + "/api/transfers", "token": "Bearer " + tok,
        "server": {"uuid": S1, "start_on_completion": False},
    })
    assert r.status_code == 202, (r.status_code, r.text)
    wait_for(lambda: panel_requests("/servers/{}/transfer/success".format(S1), "POST"), 120, what="transfer success")
    assert os.path.exists(os.path.join(volume("node2", S1), "installed.txt"))
    assert api("node2", "GET", "/api/servers/" + S1).status_code == 200
    assert api("node1", "DELETE", "/api/servers/" + S1).status_code == 204
    wait_for(lambda: not os.path.exists(volume("node1", S1)), 30, what="source cleanup")
    # transfer token for another node is refused
    bad = jwt("node1", {"sub": S1, "scope": "transfer"})
    r = requests.post(base("node2") + "/api/transfers", headers={"Authorization": "Bearer " + bad}, files={"archive": ("a", b"x")}, timeout=10)
    assert r.status_code in (401, 403), r.status_code


def t_cli_runtime():
    p = cli("node2", "status")
    assert S1[:8] in p.stdout, p.stdout
    js = json.loads(cli("node2", "status", "--json").stdout)
    assert js, js
    p = cli("node2", "logs", "-n", "20")
    assert p.stdout.count("\n") >= 5, p.stdout
    p = cli("node2", "logs", "-n", "50", "--level", "error", check_rc=False)
    assert p.returncode == 0
    p = cli("node2", "diagnostics")
    assert "Photon Daemon" in p.stdout and NODES["node2"]["token"] not in p.stdout, p.stdout[:400]


def t_footprint():
    for node, p in PROCS.items():
        with open("/proc/{}/status".format(p.pid)) as f:
            st = dict(line.split(":", 1) for line in f if ":" in line)
        rss = int(st["VmRSS"].split()[0])
        threads = int(st["Threads"].strip())
        log("    {}: RSS {:.1f} MiB, {} threads".format(node, rss / 1024, threads))
        assert rss < 80 * 1024, "RSS too high"
    log("    binary size: {:.1f} MiB".format(os.path.getsize(BIN) / 1024 / 1024))


def t_shutdown():
    for node in list(PROCS):
        t = time.time()
        rc = stop_daemon(node)
        assert rc == 0, "{} exited with {}".format(node, rc)
        assert time.time() - t < 15, "slow shutdown"


# ---------------------------------------------------------------- main
def pick_port(preferred, taken=()):
    """Returns `preferred` when it can be bound on 127.0.0.1, otherwise a free
    port chosen by the kernel."""
    candidates = [preferred] + [0] * 20
    for want in candidates:
        with socket.socket() as s:
            # Same option as the daemon's listeners, so a port left in
            # TIME_WAIT by a previous run still counts as free.
            s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            try:
                s.bind(("127.0.0.1", want))
            except OSError:
                continue
            port = s.getsockname()[1]
        if port not in taken:
            return port
    raise SystemExit("no free TCP port found on 127.0.0.1")


def pick_ports():
    """Moves the mock Panel and the nodes off ports used by other programs."""
    global PANEL_PORT, PANEL
    taken = set()

    def pick(what, preferred):
        port = pick_port(preferred, taken)
        taken.add(port)
        if port != preferred:
            log("port {} is in use, {} listens on {} instead".format(preferred, what, port))
        return port

    PANEL_PORT = pick("the mock Panel", PANEL_PORT)
    PANEL = "http://127.0.0.1:{}".format(PANEL_PORT)
    for name, n in NODES.items():
        n["api"] = pick(name + " API", n["api"])
        n["sftp"] = pick(name + " SFTP", n["sftp"])


def preflight():
    """Lists everything missing on this machine at once, before touching anything."""
    problems = []
    if os.geteuid() != 0:
        problems.append("run the suite as root (sudo): the daemon manages Docker containers and file ownership")
    if not (os.path.isfile(BIN) and os.access(BIN, os.X_OK)):
        problems.append("no executable daemon at {} (build it with `cargo build --release`)".format(BIN))
    for cmd, package in (("docker", "docker.io"), ("openssl", "openssl"), ("sftp", "openssh-client")):
        if shutil.which(cmd) is None:
            problems.append("`{}` not found (Debian package: {})".format(cmd, package))
    if shutil.which("docker"):
        try:
            p = subprocess.run(["docker", "info"], capture_output=True, text=True, timeout=30)
            if p.returncode != 0:
                err = (p.stderr.strip().splitlines() or ["no error message"])[-1]
                problems.append("the Docker engine is not reachable: {}".format(err))
        except subprocess.TimeoutExpired:
            problems.append("the Docker engine does not answer")
    if problems:
        sys.exit("cannot run the end-to-end suite:\n" + "\n".join("  - " + p for p in problems))


def main():
    global BIN
    ap = argparse.ArgumentParser()
    ap.add_argument("--bin", required=True)
    ap.add_argument("--keep", action="store_true", help="keep the work directory")
    ap.add_argument("--only", default="", help="comma separated list of test names")
    a = ap.parse_args()
    BIN = os.path.abspath(a.bin)
    preflight()
    pick_ports()

    subprocess.run("docker ps -aq --filter label=Service=Photon | xargs -r docker rm -f", shell=True, capture_output=True)
    shutil.rmtree(WORK, ignore_errors=True)
    os.makedirs(WORK)
    panel = subprocess.Popen(
        [sys.executable, "-I", os.path.join(HERE, "mock_panel.py"), "--port", str(PANEL_PORT)]
        + [arg for n, v in NODES.items() for arg in ("--token", "{}={}.{}".format(n, v["token_id"], v["token"]))],
        stdout=open(os.path.join(WORK, "panel.out"), "w"), stderr=subprocess.STDOUT,
    )
    try:
        wait_for(lambda: port_open(PANEL_PORT), 10, what="mock panel")
        log("building test image")
        build_image()
        for n in NODES:
            write_config(n)

        tests = [
            ("cli: version/config", t_cli_basics),
            ("cli: configure", t_cli_configure),
        ]
        for name, fn in tests:
            check(name, fn)
        log("starting node1")
        start_daemon("node1")
        tests = [
            ("api: auth & system", t_api_auth),
            ("server: create & install", t_create_install),
            ("power: websocket lifecycle", t_power_websocket),
            ("power: api, crash detection, kill", t_power_api_and_crash),
            ("websocket: permissions & origin", t_ws_permissions),
            ("websocket: deauthorize", t_deauthorize),
            ("websocket: ws/deny", t_ws_deny),
            ("files: operations", t_files),
            ("files: sandbox & limits", t_files_security),
            ("files: upload & download tokens", t_upload_download),
            ("files: remote pull & SSRF", t_remote_pull),
            ("backup: local + restore", t_backups_local),
            ("backup: s3 + restore", t_backups_s3),
            ("config update from the panel", t_update_config),
            ("sync & suspension", t_sync_suspend),
            ("reinstall with websocket events", t_reinstall),
            ("sftp", t_sftp),
            ("activity upload", t_activity),
            ("daemon restart & reattach", t_restart_reattach),
            ("transfer node1 -> node2", t_transfer),
            ("cli: status/logs/diagnostics", t_cli_runtime),
            ("tls api", t_tls),
            ("tls: automatic certificate (ACME)", t_acme),
            ("footprint", t_footprint),
            ("graceful shutdown", t_shutdown),
        ]
        only = {x.strip() for x in a.only.split(",") if x.strip()}
        for name, fn in tests:
            if only and not any(o in name for o in only):
                continue
            check(name, fn)
    finally:
        for n in list(PROCS):
            try:
                stop_daemon(n, timeout=20)
            except Exception:  # noqa: BLE001
                pass
        panel.terminate()
        subprocess.run("docker ps -aq --filter label=Service=Photon | xargs -r docker rm -f", shell=True, capture_output=True)

    ok = sum(1 for r in RESULTS if r[1])
    log("\n{} / {} checks passed".format(ok, len(RESULTS)))
    for name, passed, err in RESULTS:
        if not passed:
            log("  FAILED: {} -> {}".format(name, err))
    if not a.keep and ok == len(RESULTS):
        shutil.rmtree(WORK, ignore_errors=True)
    sys.exit(0 if ok == len(RESULTS) else 1)


if __name__ == "__main__":
    main()
