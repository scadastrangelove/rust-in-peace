#!/usr/bin/env python3
# Copyright 2026 Anthropic PBC
# SPDX-License-Identifier: Apache-2.0
"""Allowlist CONNECT proxy for the agent sandbox.

Agent containers sit on the docker --internal vp-internal network with no
default route; this proxy is their only path out. Only CONNECT to allowlisted
host:port tuples is honoured, so the agent (and anything it spawns) can reach
the API and nothing else. Denied attempts are logged — useful signal if an
agent tries to phone home. The orchestrator stays on the trusted host.

Run as a sidecar container dual-homed on vp-internal and the default bridge.
"""

from __future__ import annotations

import os
import re
import select
import socket
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

ALLOW = {
    h.strip().lower()
    for h in (os.environ.get("VP_EGRESS_ALLOW") or "api.anthropic.com:443").split(",")
    if h.strip()
}
PORT = int(os.environ.get("VP_EGRESS_PORT") or 3128)

_HOST_RE = re.compile(r"^[a-z0-9.-]+:\d+$")


def _allowed(target: str, allow: set[str] = ALLOW) -> bool:
    # Keep in sync with harness/auth.py:_host_allowed
    t = target.lower()
    if not _HOST_RE.match(t):
        return False
    return any(t == e or (e.startswith("*.") and t.endswith(e[1:])) for e in allow)


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def do_CONNECT(self):  # noqa: N802 — http.server dispatch convention
        target = self.path
        if not _allowed(target):
            sys.stderr.write(f"[egress DENY] {self.client_address[0]} → {target}\n")
            self.send_error(403, f"egress denied: {target}")
            return
        host, _, port = target.rpartition(":")
        try:
            upstream = socket.create_connection((host, int(port)), timeout=10)
        except OSError as e:
            self.send_error(502, f"upstream connect failed: {e}")
            return
        self.send_response(200, "Connection Established")
        self.end_headers()
        client = self.connection
        sys.stderr.write(f"[egress ok]   {self.client_address[0]} → {target}\n")
        self._pump(client, upstream)

    @staticmethod
    def _pump(a: socket.socket, b: socket.socket) -> None:
        # Sockets stay *blocking*: `select` tells us when a side is readable,
        # then `sendall` applies backpressure until the peer drains. Setting
        # them non-blocking (the previous behaviour) made `sendall` raise
        # EAGAIN as soon as a large request body (e.g. the Claude CLI's ~100 KB
        # prompt/tools payload, forwarded in 64 KB chunks) filled the send
        # buffer, killing the tunnel with ECONNRESET. Half-close is propagated
        # so one direction finishing doesn't tear down the other.
        open_socks = {a, b}
        try:
            while open_socks:
                r, _, _ = select.select(list(open_socks), [], [], 120)
                if not r:
                    return
                for src in r:
                    dst = b if src is a else a
                    data = src.recv(65536)
                    if not data:
                        open_socks.discard(src)
                        try:
                            dst.shutdown(socket.SHUT_WR)
                        except OSError:
                            pass
                        continue
                    dst.sendall(data)
        except OSError:
            pass
        finally:
            for s in (a, b):
                try:
                    s.close()
                except OSError:
                    pass

    def log_message(self, format, *args):  # noqa: A002 — base sig
        pass


def main() -> None:
    sys.stderr.write(f"[egress] listening on :{PORT}, allow={sorted(ALLOW)}\n")
    ThreadingHTTPServer(("", PORT), Handler).serve_forever()


if __name__ == "__main__":
    main()
