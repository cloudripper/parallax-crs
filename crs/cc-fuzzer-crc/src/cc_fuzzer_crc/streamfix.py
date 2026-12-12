"""Repair LiteLLM's Anthropic stream before Claude Code reads it.

LiteLLM serves our models (OpenAI-compatible upstreams) through /v1/messages
by translating the OpenAI stream into Anthropic events, and the translation
sends `content_block_stop` twice for a tool_use block (and `message_start`
twice). Claude Code 2.1.285 rejects the whole response on the repeat:
"API Error: The response stream was malformed", for close to half of the
agent messages (38 of 81 on one run). Outside the CRS, with the same LiteLLM
image and config, it fails on every run, and dropping only the repeated
`content_block_stop` makes it clean (Claude Code 2.1.165 ignores the repeat).

The gateway is part of the OSS-CRS deployment, not of this CRS, so the
repair runs here: start() puts a loopback proxy in front of the LiteLLM URL.
It passes every request and response through unchanged, except that in an
event stream a `content_block_stop` for an index already stopped (and a
second `message_start`) is dropped. If the proxy cannot start, the caller
gets the original URL back and nothing changes. CRC_STREAM_FIX=0 turns it
off.
"""
from __future__ import annotations

import http.client
import http.server
import json
import logging
import os
import socketserver
import threading
import urllib.parse

logger = logging.getLogger(__name__)

ENV = "CRC_STREAM_FIX"
_HOP = {"connection", "keep-alive", "transfer-encoding", "te", "trailer", "upgrade",
        "proxy-authorization", "proxy-authenticate", "host", "content-length"}
STATS = {"streams": 0, "dropped_stops": 0, "dropped_starts": 0, "errors": 0}
_LOCK = threading.Lock()


def _count(key: str, n: int = 1) -> None:
    with _LOCK:
        STATS[key] += n


class Repair:
    """Filters one response's event stream, event by event."""

    def __init__(self):
        self.buf = b""
        self.started = False
        self.stopped: set = set()

    def _keep(self, event: bytes) -> bool:
        for line in event.split(b"\n"):
            if not line.startswith(b"data:"):
                continue
            try:
                d = json.loads(line[5:])
            except ValueError:
                return True
            t = d.get("type") if isinstance(d, dict) else None
            if t == "message_start":
                if self.started:
                    _count("dropped_starts")
                    return False
                self.started = True
            elif t == "content_block_start":
                self.stopped.discard(d.get("index"))
            elif t == "content_block_stop":
                if d.get("index") in self.stopped:
                    _count("dropped_stops")
                    return False
                self.stopped.add(d.get("index"))
            return True
        return True

    def feed(self, chunk: bytes) -> bytes:
        self.buf += chunk.replace(b"\r\n", b"\n")
        *events, self.buf = self.buf.split(b"\n\n")
        return b"".join(e + b"\n\n" for e in events if self._keep(e))

    def flush(self) -> bytes:
        rest, self.buf = self.buf, b""
        return rest if rest.strip() and self._keep(rest) else rest


def _handler(upstream: urllib.parse.SplitResult):
    base_path = upstream.path.rstrip("/")

    class H(http.server.BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, *a):
            pass

        def _proxy(self):
            body = self.rfile.read(int(self.headers.get("Content-Length") or 0))
            conn_cls = http.client.HTTPSConnection if upstream.scheme == "https" else http.client.HTTPConnection
            conn = conn_cls(upstream.netloc, timeout=3600)
            try:
                hdrs = {k: v for k, v in self.headers.items() if k.lower() not in _HOP}
                conn.request(self.command, base_path + self.path, body=body or None, headers=hdrs)
                r = conn.getresponse()
            except OSError as e:
                _count("errors")
                logger.warning("streamfix: upstream %s failed: %s", upstream.netloc, e)
                self.send_error(502, "streamfix: upstream unreachable")
                return
            sse = "text/event-stream" in (r.getheader("Content-Type") or "")
            self.send_response(r.status, r.reason)
            for k, v in r.getheaders():
                if k.lower() not in _HOP:
                    self.send_header(k, v)
            self.send_header("Transfer-Encoding", "chunked")
            self.send_header("Connection", "close")
            self.end_headers()
            rep = Repair() if sse else None
            if sse:
                _count("streams")
            try:
                while True:
                    chunk = r.read1(65536)
                    if not chunk:
                        break
                    out = rep.feed(chunk) if rep else chunk
                    if out:
                        self.wfile.write(b"%x\r\n%s\r\n" % (len(out), out))
                        self.wfile.flush()
                tail = rep.flush() if rep else b""
                if tail:
                    self.wfile.write(b"%x\r\n%s\r\n" % (len(tail), tail))
                self.wfile.write(b"0\r\n\r\n")
                self.wfile.flush()
            except OSError:
                pass                                # the client went away
            finally:
                conn.close()
                self.close_connection = True

        do_GET = do_POST = do_PUT = do_DELETE = do_PATCH = _proxy

    return H


class _Server(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True
    allow_reuse_address = True


_SERVER = None


def start(base_url: str) -> str:
    """The URL Claude Code should use: a loopback proxy in front of base_url
    that repairs event streams, or base_url itself when the repair is off or
    the proxy cannot start. Idempotent per process."""
    global _SERVER
    if os.environ.get(ENV, "1").strip() == "0" or not base_url:
        return base_url
    up = urllib.parse.urlsplit(base_url)
    if up.scheme not in ("http", "https") or not up.netloc:
        return base_url
    try:
        if _SERVER is None:
            _SERVER = _Server(("127.0.0.1", 0), _handler(up))
            threading.Thread(target=_SERVER.serve_forever, name="streamfix", daemon=True).start()
        url = f"http://127.0.0.1:{_SERVER.server_address[1]}"
        logger.info("streamfix: Claude Code -> %s -> %s (repairs repeated stream events; %s=0 turns it off)",
                    url, base_url, ENV)
        return url
    except OSError as e:
        logger.warning("streamfix: proxy did not start (%s); using %s directly", e, base_url)
        return base_url


def stats() -> dict:
    with _LOCK:
        return dict(STATS)
