#!/usr/bin/env python3
"""Minimal Panel emulator used by the end-to-end tests of Photon Daemon.

Implements the `/api/remote/*` routes a node talks to, the node configuration
route used by `photon-daemon configure`, a tiny S3-like endpoint for backup
uploads, and a few `/_mock/*` helpers so the test driver can inspect what the
daemon sent.

Only the Python standard library is used.
"""

import argparse
import json
import re
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

LOCK = threading.Lock()
STATE = {
    "servers": {},  # uuid -> {"settings": ..., "process_configuration": ...}
    "install": {},  # uuid -> install script payload
    "sftp_users": {},  # username -> {"password", "server", "permissions", "user"}
    "requests": [],  # recorded requests (method, path, body)
    "s3": {},  # backup uuid -> {part_number: bytes}
    "node": {},  # node configuration returned to `configure`
    "tokens": {},  # "token_id.token" -> node name
}


def record(method, path, body):
    with LOCK:
        STATE["requests"].append({"method": method, "path": path, "body": body})
        if len(STATE["requests"]) > 5000:
            del STATE["requests"][:1000]


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt, *args):  # keep test output readable
        pass

    # -- helpers ---------------------------------------------------------
    def body(self):
        n = int(self.headers.get("Content-Length") or 0)
        return self.rfile.read(n) if n else b""

    def send(self, code, payload=None, headers=None, raw=None):
        data = raw if raw is not None else (b"" if payload is None else json.dumps(payload).encode())
        self.send_response(code)
        if raw is None and payload is not None:
            self.send_header("Content-Type", "application/json")
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(data)

    def node(self):
        """Returns the node owning the bearer token, or None."""
        auth = self.headers.get("Authorization") or ""
        if not auth.startswith("Bearer "):
            return None
        return STATE["tokens"].get(auth[len("Bearer ") :])

    def json_body(self, raw):
        try:
            return json.loads(raw or b"{}")
        except ValueError:
            return None

    # -- routing ---------------------------------------------------------
    def do_GET(self):
        self.route("GET")

    def do_POST(self):
        self.route("POST")

    def do_PUT(self):
        self.route("PUT")

    def do_DELETE(self):
        self.route("DELETE")

    def route(self, method):
        url = urlparse(self.path)
        path = url.path
        query = parse_qs(url.query)
        raw = self.body()

        if path.startswith("/_mock/"):
            return self.mock(method, path, raw)
        if path.startswith("/s3/"):
            return self.s3(method, path, raw)

        if path.startswith("/api/application/nodes/") and path.endswith("/configuration"):
            if self.headers.get("Authorization") != "Bearer " + STATE["node"].get("_api_key", "app-key"):
                return self.send(403, {"errors": [{"code": "AccessDenied", "detail": "bad api key"}]})
            cfg = {k: v for k, v in STATE["node"].items() if not k.startswith("_")}
            return self.send(200, cfg)

        if not path.startswith("/api/remote/"):
            return self.send(404, {"errors": [{"code": "NotFound", "detail": path}]})
        body = self.json_body(raw)
        record(method, path, body)
        node = self.node()
        if node is None:
            return self.send(403, {"errors": [{"code": "AccessDenied", "detail": "invalid node token"}]})

        sub = path[len("/api/remote") :]
        if method == "GET" and sub == "/servers":
            # Laravel semantics: 1-based pages, page < 1 means page 1.
            page = max(1, int((query.get("page") or ["1"])[0]))
            per = max(1, int((query.get("per_page") or ["50"])[0]))
            with LOCK:
                items = [
                    {"uuid": u, "settings": v["settings"], "process_configuration": v["process_configuration"]}
                    for u, v in STATE["servers"].items()
                    if v.get("node") == node
                ]
            last = max(1, -(-len(items) // per))
            chunk = items[(page - 1) * per : page * per]
            return self.send(200, {"data": chunk, "meta": {"current_page": page, "last_page": last, "total": len(items)}})
        if method == "POST" and sub == "/servers/reset":
            return self.send(204)

        m = re.fullmatch(r"/servers/([0-9a-f-]{36})(/.*)?", sub)
        if m:
            uuid, rest = m.group(1), m.group(2) or ""
            with LOCK:
                srv = STATE["servers"].get(uuid)
            if srv is None:
                return self.send(404, {"errors": [{"code": "NotFound", "detail": "server not found"}]})
            if method == "GET" and rest == "":
                return self.send(200, {"settings": srv["settings"], "process_configuration": srv["process_configuration"]})
            if method == "GET" and rest == "/install":
                return self.send(200, STATE["install"].get(uuid) or default_install())
            if method == "POST" and rest in ("/install", "/archive", "/transfer/success", "/transfer/failure", "/container/status"):
                return self.send(204)
            return self.send(404, {"errors": [{"code": "NotFound", "detail": sub}]})

        if method == "POST" and sub == "/sftp/auth":
            user = STATE["sftp_users"].get(body.get("username", ""))
            if not user:
                return self.send(403, {"errors": [{"code": "InvalidCredentials", "detail": "bad credentials"}]})
            if body.get("type") == "password" and body.get("password") != user["password"]:
                return self.send(403, {"errors": [{"code": "InvalidCredentials", "detail": "bad credentials"}]})
            if body.get("type") == "public_key" and body.get("password") not in user.get("keys", []):
                return self.send(403, {"errors": [{"code": "InvalidCredentials", "detail": "bad key"}]})
            return self.send(200, {"server": user["server"], "user": user["user"], "permissions": user["permissions"]})

        m = re.fullmatch(r"/backups/([0-9a-f-]{36})(/restore)?", sub)
        if m:
            uuid = m.group(1)
            if method == "GET":
                size = int((query.get("size") or ["0"])[0])
                part = 5 * 1024 * 1024
                n = max(1, -(-size // part))
                base = "http://{}/s3/{}".format(self.headers.get("Host"), uuid)
                return self.send(200, {"parts": ["{}?partNumber={}".format(base, i + 1) for i in range(n)], "part_size": part})
            return self.send(204)

        if method == "POST" and sub == "/activity":
            return self.send(204)
        return self.send(404, {"errors": [{"code": "NotFound", "detail": sub}]})

    def s3(self, method, path, raw):
        uuid = path.split("/")[2]
        q = parse_qs(urlparse(self.path).query)
        if method == "PUT":
            part = int((q.get("partNumber") or ["1"])[0])
            with LOCK:
                STATE["s3"].setdefault(uuid, {})[part] = raw
            record("PUT", path, {"part": part, "size": len(raw)})
            return self.send(200, headers={"ETag": '"etag-{}-{}"'.format(uuid[:8], part)})
        if method == "GET":
            with LOCK:
                parts = STATE["s3"].get(uuid)
            if not parts:
                return self.send(404, {"error": "no such backup"})
            data = b"".join(parts[k] for k in sorted(parts))
            return self.send(200, raw=data, headers={"Content-Type": "application/gzip"})
        return self.send(405)

    def mock(self, method, path, raw):
        body = self.json_body(raw)
        if path == "/_mock/requests":
            if method == "DELETE":
                with LOCK:
                    STATE["requests"].clear()
                return self.send(204)
            with LOCK:
                return self.send(200, list(STATE["requests"]))
        if path == "/_mock/servers" and method == "POST":
            with LOCK:
                STATE["servers"][body["uuid"]] = {
                    "node": body.get("node", "node1"),
                    "settings": body["settings"],
                    "process_configuration": body["process_configuration"],
                }
                if "install" in body:
                    STATE["install"][body["uuid"]] = body["install"]
            return self.send(204)
        m = re.fullmatch(r"/_mock/servers/([0-9a-f-]{36})/node", path)
        if m and method == "POST":
            with LOCK:
                STATE["servers"][m.group(1)]["node"] = body["node"]
            return self.send(204)
        m = re.fullmatch(r"/_mock/servers/([0-9a-f-]{36})", path)
        if m and method == "DELETE":
            with LOCK:
                STATE["servers"].pop(m.group(1), None)
            return self.send(204)
        if path == "/_mock/sftp_users" and method == "POST":
            with LOCK:
                STATE["sftp_users"][body["username"]] = body
            return self.send(204)
        if path == "/_mock/node" and method == "POST":
            with LOCK:
                STATE["node"] = body
            return self.send(204)
        if path == "/_mock/token" and method == "POST":
            with LOCK:
                STATE["tokens"][body["token"]] = body.get("node", "node1")
            return self.send(204)
        return self.send(404, {"error": "unknown mock route"})


def default_install():
    return {
        "container_image": "alpine:3.20",
        "entrypoint": "ash",
        "script": "#!/bin/ash\necho installing\ncd /mnt/server\necho hello > installed.txt\n",
    }


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=8090)
    ap.add_argument("--token", action="append", default=[], help="node=token_id.token (repeatable)")
    a = ap.parse_args()
    for t in a.token:
        node, _, tok = t.partition("=")
        STATE["tokens"][tok] = node
    srv = ThreadingHTTPServer((a.host, a.port), Handler)
    srv.daemon_threads = True
    print("mock panel listening on {}:{}".format(a.host, a.port), flush=True)
    srv.serve_forever()


if __name__ == "__main__":
    main()
