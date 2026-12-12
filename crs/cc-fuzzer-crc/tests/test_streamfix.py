"""streamfix: LiteLLM repeats content_block_stop (and message_start) when it
translates an OpenAI stream to Anthropic events; Claude Code 2.1.285 then
reports "The response stream was malformed". The proxy must drop exactly the
repeats and pass everything else through."""
from __future__ import annotations

import http.server
import json
import threading
import urllib.request

import pytest

from cc_fuzzer_crc import streamfix


def ev(d):
    return f"event: {d['type']}\ndata: {json.dumps(d)}\n\n".encode()


# the event order captured from LiteLLM in front of GLM-5.3
LITELLM_TOOL_STREAM = b"".join([
    ev({"type": "message_start", "message": {"id": "m1", "content": []}}),
    ev({"type": "message_start", "message": {"id": "m1", "content": []}}),
    ev({"type": "content_block_start", "index": 0, "content_block": {"type": "thinking", "thinking": ""}}),
    ev({"type": "content_block_delta", "index": 0, "delta": {"type": "thinking_delta", "thinking": "hm"}}),
    ev({"type": "content_block_stop", "index": 0}),
    ev({"type": "content_block_start", "index": 1, "content_block": {"type": "tool_use", "id": "t", "name": "Read", "input": {}}}),
    ev({"type": "content_block_delta", "index": 1, "delta": {"type": "input_json_delta", "partial_json": "{\"p\":1}"}}),
    ev({"type": "content_block_stop", "index": 1}),
    ev({"type": "content_block_stop", "index": 1}),
    ev({"type": "message_delta", "delta": {"stop_reason": "tool_use"}}),
    ev({"type": "message_stop"}),
])


def types(raw: bytes):
    out = []
    for e in raw.replace(b"\r\n", b"\n").split(b"\n\n"):
        for line in e.split(b"\n"):
            if line.startswith(b"data:"):
                d = json.loads(line[5:])
                out.append((d["type"], d.get("index")))
    return out


def test_repair_drops_only_the_repeats():
    got = types(streamfix.Repair().feed(LITELLM_TOOL_STREAM))
    assert got.count(("message_start", None)) == 1
    assert got.count(("content_block_stop", 1)) == 1
    assert got.count(("content_block_stop", 0)) == 1
    assert got[-2:] == [("message_delta", None), ("message_stop", None)]
    assert len(got) == len(types(LITELLM_TOOL_STREAM)) - 2


def test_repair_handles_events_split_across_chunks_and_crlf():
    raw = LITELLM_TOOL_STREAM.replace(b"\n", b"\r\n")
    rep, out = streamfix.Repair(), b""
    for i in range(0, len(raw), 7):                     # 7-byte chunks split every event
        out += rep.feed(raw[i:i + 7])
    out += rep.flush()
    assert types(out) == types(streamfix.Repair().feed(LITELLM_TOOL_STREAM))


def test_a_well_formed_stream_is_unchanged():
    clean = b"".join([
        ev({"type": "message_start", "message": {"id": "m"}}),
        ev({"type": "content_block_start", "index": 0, "content_block": {"type": "text", "text": ""}}),
        ev({"type": "content_block_stop", "index": 0}),
        ev({"type": "content_block_start", "index": 1, "content_block": {"type": "tool_use"}}),
        ev({"type": "content_block_stop", "index": 1}),
        ev({"type": "message_stop"}),
    ])
    assert streamfix.Repair().feed(clean) == clean


class _Upstream(http.server.BaseHTTPRequestHandler):
    seen: list = []

    def log_message(self, *a):
        pass

    def do_POST(self):
        body = self.rfile.read(int(self.headers["Content-Length"]))
        _Upstream.seen.append((self.path, self.headers.get("Authorization"), json.loads(body)))
        if json.loads(body).get("stream"):
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream")
            self.end_headers()
            for i in range(0, len(LITELLM_TOOL_STREAM), 50):
                self.wfile.write(LITELLM_TOOL_STREAM[i:i + 50])
                self.wfile.flush()
        else:
            out = json.dumps({"id": "m", "content": [{"type": "text", "text": "ok"}]}).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(out)))
            self.end_headers()
            self.wfile.write(out)


@pytest.fixture
def upstream():
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Upstream)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    _Upstream.seen = []
    streamfix._SERVER = None
    yield f"http://127.0.0.1:{srv.server_address[1]}/litellm"
    srv.shutdown()
    if streamfix._SERVER:
        streamfix._SERVER.shutdown()
        streamfix._SERVER = None


def _post(url, payload):
    req = urllib.request.Request(url + "/v1/messages", data=json.dumps(payload).encode(),
                                 headers={"Authorization": "Bearer k", "Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=10) as r:
        return r.headers.get("Content-Type"), r.read()


def test_proxy_repairs_streams_and_passes_the_rest(upstream, monkeypatch):
    monkeypatch.delenv(streamfix.ENV, raising=False)
    url = streamfix.start(upstream)
    assert url.startswith("http://127.0.0.1:") and url != upstream
    assert streamfix.start(upstream) == url                      # one proxy per process
    ctype, raw = _post(url, {"stream": True, "model": "m"})
    assert "text/event-stream" in ctype
    assert types(raw) == types(streamfix.Repair().feed(LITELLM_TOOL_STREAM))
    ctype, raw = _post(url, {"stream": False})
    assert json.loads(raw)["content"][0]["text"] == "ok"
    # path prefix, auth header and body reach the upstream unchanged
    assert [s[0] for s in _Upstream.seen] == ["/litellm/v1/messages"] * 2
    assert _Upstream.seen[0][1] == "Bearer k" and _Upstream.seen[0][2]["model"] == "m"


def test_off_switch_and_bad_urls_return_the_url_unchanged(upstream, monkeypatch):
    monkeypatch.setenv(streamfix.ENV, "0")
    assert streamfix.start(upstream) == upstream
    monkeypatch.delenv(streamfix.ENV)
    assert streamfix.start("") == ""
    assert streamfix.start("not a url") == "not a url"
