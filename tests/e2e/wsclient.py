"""Minimal synchronous WebSocket client (RFC 6455) for the end-to-end tests.

It covers only what the tests need: text messages over ws://, extra request
headers (Origin), receive timeouts and a clean close. Written with the
standard library only, so the suite runs on a stock Debian without pip
packages.

    conn = connect("ws://127.0.0.1:8080/api/servers/<uuid>/ws", additional_headers={"Origin": panel})
    conn.send('{"event": "auth", "args": ["<jwt>"]}')
    msg = conn.recv(timeout=5)  # str; TimeoutError or ConnectionClosed otherwise
    conn.close()
"""

import base64
import hashlib
import os
import socket
import struct
import time
from urllib.parse import urlsplit

# Fixed GUID of the opening handshake (RFC 6455, section 1.3).
_GUID = b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11"

_CONT, _TEXT, _BINARY, _CLOSE, _PING, _PONG = 0x0, 0x1, 0x2, 0x8, 0x9, 0xA


class ConnectionClosed(Exception):
    """The connection is closed: close frame received or socket ended."""


class HandshakeError(Exception):
    """The server did not accept the upgrade (for example HTTP 403)."""


def _mask(data, key):
    # XOR the whole payload at once through big integers, much faster in
    # Python than a byte loop.
    if not data:
        return b""
    k = (key * (len(data) // 4 + 1))[: len(data)]
    return (int.from_bytes(data, "big") ^ int.from_bytes(k, "big")).to_bytes(len(data), "big")


class Connection:
    def __init__(self, sock, buffered=b""):
        self.sock = sock
        self.buf = bytearray(buffered)
        self.closed = False
        self.close_sent = False
        # Opcode and payloads of a fragmented message being received.
        self.frag_op = None
        self.frags = []

    # ------------------------------------------------------------ sending
    def _send_frame(self, opcode, payload):
        n = len(payload)
        if n < 126:
            header = struct.pack("!BB", 0x80 | opcode, 0x80 | n)
        elif n < 1 << 16:
            header = struct.pack("!BBH", 0x80 | opcode, 0x80 | 126, n)
        else:
            header = struct.pack("!BBQ", 0x80 | opcode, 0x80 | 127, n)
        # Client frames must be masked.
        key = os.urandom(4)
        self.sock.sendall(header + key + _mask(payload, key))

    def send(self, message):
        if self.closed:
            raise ConnectionClosed("connection already closed")
        if isinstance(message, str):
            self._send_frame(_TEXT, message.encode())
        else:
            self._send_frame(_BINARY, bytes(message))

    # ---------------------------------------------------------- receiving
    def _parse(self):
        """Removes one complete frame from the buffer, or returns None."""
        b = self.buf
        if len(b) < 2:
            return None
        fin, opcode = bool(b[0] & 0x80), b[0] & 0x0F
        masked, n, pos = b[1] & 0x80, b[1] & 0x7F, 2
        if n == 126:
            if len(b) < 4:
                return None
            n, pos = struct.unpack_from("!H", b, 2)[0], 4
        elif n == 127:
            if len(b) < 10:
                return None
            n, pos = struct.unpack_from("!Q", b, 2)[0], 10
        key = None
        if masked:  # servers should not mask, but accept it
            if len(b) < pos + 4:
                return None
            key, pos = bytes(b[pos : pos + 4]), pos + 4
        if len(b) < pos + n:
            return None
        payload = bytes(b[pos : pos + n])
        del b[: pos + n]
        if key:
            payload = _mask(payload, key)
        return fin, opcode, payload

    def _fill(self, deadline):
        """Reads more bytes from the socket before `deadline` (None: wait forever)."""
        if self.closed:
            raise ConnectionClosed("connection closed")
        if deadline is None:
            self.sock.settimeout(None)
        else:
            left = deadline - time.monotonic()
            if left <= 0:
                raise TimeoutError("no message received in time")
            self.sock.settimeout(left)
        try:
            chunk = self.sock.recv(65536)
        except TimeoutError:
            raise TimeoutError("no message received in time") from None
        except OSError as e:
            self._abort()
            raise ConnectionClosed(str(e)) from None
        if not chunk:
            self._abort()
            raise ConnectionClosed("connection ended by the server")
        self.buf += chunk

    def recv(self, timeout=None):
        """Returns the next message (str for text, bytes for binary).

        Raises TimeoutError when nothing arrives within `timeout` seconds; a
        partially received message stays buffered for the next call.
        """
        deadline = None if timeout is None else time.monotonic() + timeout
        while True:
            frame = self._parse()
            if frame is None:
                self._fill(deadline)
                continue
            fin, opcode, payload = frame
            if opcode == _PING:
                try:
                    self._send_frame(_PONG, payload)
                except OSError:
                    pass
                continue
            if opcode == _PONG:
                continue
            if opcode == _CLOSE:
                if not self.close_sent:
                    try:
                        self._send_frame(_CLOSE, payload[:2])
                    except OSError:
                        pass
                self._abort()
                code = struct.unpack("!H", payload[:2])[0] if len(payload) >= 2 else 1005
                raise ConnectionClosed("closed by the server (code {})".format(code))
            if opcode in (_TEXT, _BINARY):
                self.frag_op, self.frags = opcode, [payload]
            elif opcode == _CONT:
                self.frags.append(payload)
            if fin:
                data, op = b"".join(self.frags), self.frag_op
                self.frag_op, self.frags = None, []
                return data.decode() if op == _TEXT else data

    # ------------------------------------------------------------ closing
    def _abort(self):
        self.closed = True
        try:
            self.sock.close()
        except OSError:
            pass

    def close(self, wait=2.0):
        """Starts the closing handshake and waits briefly for the server's reply."""
        if self.closed:
            return
        try:
            self._send_frame(_CLOSE, struct.pack("!H", 1000))
            self.close_sent = True
            end = time.monotonic() + wait
            while time.monotonic() < end:
                self.recv(timeout=end - time.monotonic())
        except (ConnectionClosed, TimeoutError, OSError):
            pass
        finally:
            self._abort()


def connect(url, additional_headers=None, open_timeout=10):
    """Opens a ws:// connection. Raises HandshakeError when the upgrade is refused."""
    u = urlsplit(url)
    if u.scheme != "ws":
        raise ValueError("only ws:// URLs are supported")
    port = u.port or 80
    path = (u.path or "/") + ("?" + u.query if u.query else "")
    sock = socket.create_connection((u.hostname, port), timeout=open_timeout)
    try:
        sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        key = base64.b64encode(os.urandom(16)).decode()
        lines = [
            "GET {} HTTP/1.1".format(path),
            "Host: {}:{}".format(u.hostname, port),
            "Upgrade: websocket",
            "Connection: Upgrade",
            "Sec-WebSocket-Key: " + key,
            "Sec-WebSocket-Version: 13",
        ]
        lines += ["{}: {}".format(k, v) for k, v in (additional_headers or {}).items()]
        sock.sendall(("\r\n".join(lines) + "\r\n\r\n").encode())

        resp = b""
        while b"\r\n\r\n" not in resp:
            chunk = sock.recv(4096)
            if not chunk:
                raise HandshakeError("connection closed during the handshake")
            resp += chunk
            if len(resp) > 65536:
                raise HandshakeError("handshake response too large")
        head, _, rest = resp.partition(b"\r\n\r\n")
        status, *header_lines = head.decode("latin-1").split("\r\n")
        parts = status.split(" ", 2)
        if len(parts) < 2 or parts[1] != "101":
            raise HandshakeError("upgrade refused: " + status)
        headers = {}
        for line in header_lines:
            name, _, value = line.partition(":")
            headers[name.strip().lower()] = value.strip()
        expected = base64.b64encode(hashlib.sha1(key.encode() + _GUID).digest()).decode()
        if headers.get("sec-websocket-accept") != expected:
            raise HandshakeError("invalid Sec-WebSocket-Accept header")
    except BaseException:
        sock.close()
        raise
    # Bytes after the headers already belong to the first frames.
    return Connection(sock, rest)
