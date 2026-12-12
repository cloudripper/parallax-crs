"""cardsweep: the fast model's first look at the head of the
full-mode queue. It orders and never drops; a failed window or sweep leaves
cull's order; it talks to the CRS's LiteLLM over the OpenAI stream."""
from __future__ import annotations

import http.server
import json
import threading

import pytest

from cc_fuzzer_crc import cardsweep, cullflow


def cand(i, fn=None):
    return {"candidate_id": f"k{i}", "reach_tier": "harness", "position": i + 1,
            "function": fn or f"fn{i}", "path": "p/a.c", "line": 3 + i,
            "function_span": {"start": 1, "end": 40}, "family": "CWE-787"}


@pytest.fixture
def src(tmp_path):
    (tmp_path / "p").mkdir()
    (tmp_path / "p" / "a.c").write_text("".join(f"int line{i};\n" for i in range(1, 60)))
    return tmp_path


def scorer(table, fail=()):
    """An asker that scores each card it is shown from `table` (by card number);
    windows whose first card is in `fail` raise."""
    seen = []

    def ask(text, timeout):
        nums = [int(x.split("\n")[0]) for x in text.split("### Candidate ")[1:]]
        seen.append(nums)
        if nums[0] in fail:
            raise OSError("gateway dropped the stream")
        return "".join(f'{{"card": {n}, "score": {table.get(n, 2)}, "why": "w"}}\n' for n in nums), \
            {"prompt_tokens": 10, "completion_tokens": 5, "cost": 0.01}
    ask.seen = seen
    return ask


def test_sweep_scores_the_head_and_the_queue_follows(src, tmp_path, monkeypatch):
    monkeypatch.setattr(cardsweep.time, "sleep", lambda s: None)
    cands = [cand(i) for i in range(25)]
    out = tmp_path / "w" / "cull" / "card-sweep.json"
    # card 14 a visible bug, card 3 clearly safe; the window 11-20 fails once
    # and is retried; cards past the head (n=20) are not looked at
    flaky = {"n": 0}
    base = scorer({14: 9, 3: 0})

    def ask(text, timeout):
        if "### Candidate 11\n" in text and not flaky["n"]:
            flaky["n"] = 1
            raise OSError("429")
        return base(text, timeout)
    doc = cardsweep.run(cands, config={}, source_root=src, out=out, n=20, jobs=2, asker=ask)
    assert doc["cards"] == 20 and doc["windows"] == 2 and doc["failed_windows"] == 0
    assert doc["scored"] == 20 and doc["promoted"] == 1 and doc["demoted"] == 1
    assert doc["usage"]["cost"] == pytest.approx(0.02)
    scores = cardsweep.load(out)
    assert scores["k13"] == 9 and scores["k2"] == 0 and "k20" not in scores
    q = [c["candidate_id"] for c in cullflow.ordered(cands, config={}, triage=scores)["queue"]]
    assert q[0] == "k13" and q.index("k2") == 19 and q[20:] == [f"k{i}" for i in range(20, 25)]
    assert sorted(q) == sorted(c["candidate_id"] for c in cands)
    # written in one step
    assert not out.with_suffix(".json.tmp").exists()


def test_a_failed_window_leaves_its_cards_unscored(src, tmp_path, monkeypatch):
    monkeypatch.setattr(cardsweep.time, "sleep", lambda s: None)
    cands = [cand(i) for i in range(20)]
    out = tmp_path / "s.json"
    doc = cardsweep.run(cands, config={}, source_root=src, out=out, n=20, asker=scorer({}, fail={1}))
    assert doc["failed_windows"] == 1 and doc["scored"] == 10
    assert [(w["cards"], w["attempts"], w["scored"]) for w in doc["window_log"]] == \
        [("1-10", cardsweep.RETRIES, 0), ("11-20", 1, 10)]
    s = cardsweep.load(out)
    assert set(s) == {f"k{i}" for i in range(10, 20)}


def test_an_empty_reply_logs_how_its_stream_ended():
    """A window can come back empty with a finish reason. ask() counts
    reasoning characters and keeps the last event with its text taken out,
    so the window log can tell a refusal, a length stop or a stream that
    reasoned and said nothing apart."""
    ev = {"choices": [{"delta": {"content": "secret", "reasoning_content": "abc"},
                       "finish_reason": "content_filter"}], "usage": {"completion_tokens": 3}}
    shaped = json.loads(cardsweep._shape(ev))
    assert shaped["choices"][0]["delta"] == {"content": "<6 chars>", "reasoning_content": "<3 chars>"}
    assert shaped["choices"][0]["finish_reason"] == "content_filter" and "secret" not in cardsweep._shape(ev)
    assert cardsweep._shape(None) == ""


def test_a_reply_with_no_scores_is_asked_again(src, tmp_path, monkeypatch):
    """A window can end with a finish reason, on one attempt with no error,
    and give no score. A reply that parses to nothing is retried like a
    stream cut short; each window's log says how its last reply finished and
    how long it was."""
    monkeypatch.setattr(cardsweep.time, "sleep", lambda s: None)
    good = scorer({})
    calls = []

    def ask(text, timeout):
        calls.append(1)
        if len(calls) == 1:
            return "", {"prompt_tokens": 10, "completion_tokens": 1, "cost": 0.0,
                        "finish_reason": "stop"}
        reply, u = good(text, timeout)
        return reply, {**u, "finish_reason": "stop"}
    doc = cardsweep.run([cand(i) for i in range(10)], config={}, source_root=src,
                        out=tmp_path / "s.json", jobs=1, asker=ask)
    assert doc["scored"] == 10 and doc["failed_windows"] == 0 and len(calls) == 2
    (w,) = doc["window_log"]
    assert (w["attempts"], w["scored"], w["finish"]) == (2, 10, "stop")
    assert w["error"] == "no scores in the reply (0 chars)" and w["reply_chars"] > 0


def test_progress_counts_the_windows_answered(src, tmp_path, monkeypatch):
    """Round 1 waits longer for a sweep only while it is getting answers;
    `progress` says how many windows have been scored so far."""
    monkeypatch.setattr(cardsweep.time, "sleep", lambda s: None)
    progress = {}
    cardsweep.run([cand(i) for i in range(30)], config={}, source_root=src,
                  out=tmp_path / "s.json", jobs=1, asker=scorer({}, fail={11}), progress=progress)
    assert progress == {"windows": 3, "answered": 2}


def test_nothing_scored_writes_nothing(src, tmp_path, monkeypatch):
    monkeypatch.setattr(cardsweep.time, "sleep", lambda s: None)
    out = tmp_path / "s.json"
    doc = cardsweep.run([cand(i) for i in range(5)], config={}, source_root=src, out=out,
                        asker=scorer({}, fail={1}))
    assert doc["scored"] == 0 and not out.exists()
    assert cardsweep.load(out) == {}
    # and the queue is cull's
    cands = [cand(i) for i in range(5)]
    assert cullflow.ordered(cands, config={}, triage=cardsweep.load(out))["queue"] == \
        cullflow.ordered(cands, config={})["queue"]


def test_stop_ends_the_sweep_without_calls(src, tmp_path):
    stop = threading.Event()
    stop.set()
    ask = scorer({})
    doc = cardsweep.run([cand(i) for i in range(30)], config={}, source_root=src,
                        out=tmp_path / "s.json", stop=stop, asker=ask)
    assert ask.seen == [] and doc["scored"] == 0


def test_no_gateway_skips(src, tmp_path, monkeypatch):
    for k in ("OSS_CRS_LLM_API_URL", "OSS_CRS_LLM_API_KEY", "OSS_CRS_LLM_API_KEY_FILE"):
        monkeypatch.delenv(k, raising=False)
    doc = cardsweep.run([cand(0)], config={}, source_root=src, out=tmp_path / "s.json")
    assert doc.get("skipped") and not (tmp_path / "s.json").exists()


def test_load_rejects_foreign_or_broken_files(tmp_path):
    p = tmp_path / "x.json"
    p.write_text("{not json")
    assert cardsweep.load(p) == {}
    p.write_text(json.dumps({"schema": "other", "scores": {"a": 9}}))
    assert cardsweep.load(p) == {}
    p.write_text(json.dumps({"schema": cardsweep.SCHEMA, "scores": {"a": 9, "b": "x"}}))
    assert cardsweep.load(p) == {"a": 9.0}
    assert cardsweep.load(tmp_path / "missing.json") == {}


def test_model_and_switch(monkeypatch):
    monkeypatch.delenv(cardsweep.MODEL_ENV, raising=False)
    monkeypatch.setenv("ANTHROPIC_DEFAULT_SONNET_MODEL", "z-ai/glm-5.3-flash")
    assert cardsweep.model() == "z-ai/glm-5.3-flash"
    monkeypatch.setenv(cardsweep.MODEL_ENV, "other")
    assert cardsweep.model() == "other"
    monkeypatch.setenv(cardsweep.SWEEP_ENV, "0")
    assert not cardsweep.enabled()
    monkeypatch.delenv(cardsweep.SWEEP_ENV)
    assert cardsweep.enabled()


def test_ask_streams_from_litellm(src, tmp_path, monkeypatch):
    """The OpenAI chat-completions stream LiteLLM serves, through gateway()."""
    got = {}

    class H(http.server.BaseHTTPRequestHandler):
        def do_POST(self):
            got["path"] = self.path
            got["auth"] = self.headers.get("Authorization")
            got["body"] = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream")
            self.end_headers()
            chunks = ['{"card": 1, "sc', 'ore": 7, "why": "w"}\n', '{"card": 2, "score": 0}']
            for i, ch in enumerate(chunks):
                fin = "stop" if i == len(chunks) - 1 else None
                self.wfile.write(f"data: {json.dumps({'choices': [{'delta': {'content': ch}, 'finish_reason': fin}]})}\n\n".encode())
            self.wfile.write(b'data: {"choices": [], "usage": {"prompt_tokens": 3, "completion_tokens": 4, "cost": 0.5}}\n\n')
            self.wfile.write(b"data: [DONE]\n\n")

        def log_message(self, *a):
            pass
    srv = http.server.HTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        monkeypatch.setenv("OSS_CRS_LLM_API_URL", f"http://127.0.0.1:{srv.server_port}/v1")
        monkeypatch.setenv(cardsweep.STREAM_ENV, "1")
        monkeypatch.delenv("OSS_CRS_LLM_API_KEY", raising=False)
        kf = tmp_path / "key"
        kf.write_text("sk-test\n")
        monkeypatch.setenv("OSS_CRS_LLM_API_KEY_FILE", str(kf))
        monkeypatch.setenv(cardsweep.MODEL_ENV, "z-ai/glm-5.3-flash")
        out = tmp_path / "s.json"
        doc = cardsweep.run([cand(0), cand(1)], config={}, source_root=src, out=out)
    finally:
        srv.shutdown()
    assert got["path"] == "/v1/chat/completions" and got["auth"] == "Bearer sk-test"
    assert got["body"]["model"] == "z-ai/glm-5.3-flash" and got["body"]["stream"] is True
    assert got["body"]["max_tokens"] == cardsweep.MAX_TOKENS
    w = doc["window_log"][0]
    assert w["reasoning_chars"] == 0 and w["prompt_chars"] > 0 and w["completion_tokens"] == 4
    assert doc["usage"] == {"prompt_tokens": 3, "completion_tokens": 4, "cost": 0.5,
                            "cost_source": "gateway"}
    assert doc["window_log"][0]["finish"] == "stop"
    assert cardsweep.load(out) == {"k0": 7.0, "k1": 0.0}


def test_a_sweep_the_gateway_sends_no_cost_for_is_priced_from_the_profile():
    """The CRS gateway's stream carries tokens but no cost, so the sweep's
    figure would read 0.0. The profile's pricing prices it then (Flash
    under its own key, not GLM-5.3's); a gateway cost stands as sent, and a
    model the pricing does not know stays unpriced rather than guessed."""
    from cc_fuzzer_crc import profile
    cfg = {"models": {"pricing": profile.PRICING}}
    u = {"prompt_tokens": 135528, "completion_tokens": 186427, "cost": 0.0}
    cardsweep._price(u, "z-ai/glm-5.3-flash", cfg)
    assert u == {"prompt_tokens": 135528, "completion_tokens": 186427, "cost": 0.1135,
                 "cost_source": "pricing:glm-5.3-flash"}
    u = {"prompt_tokens": 10, "completion_tokens": 10, "cost": 0.25}
    cardsweep._price(u, "z-ai/glm-5.3-flash", cfg)
    assert u["cost"] == 0.25 and u["cost_source"] == "gateway"
    u = {"prompt_tokens": 10, "completion_tokens": 10, "cost": 0.0}
    cardsweep._price(u, "test", {"models": {"pricing": {"zzz": {"input_per_mtok": 1,
                                                                 "output_per_mtok": 1}}}})
    assert u == {"prompt_tokens": 10, "completion_tokens": 10, "cost": 0.0}


def test_a_stream_cut_short_is_retried_not_taken_as_an_empty_reply(src, tmp_path, monkeypatch):
    """What a LiteLLM proxy sends when the upstream drops a long reasoning
    stream: a clean end with no content and no finish reason (or an error
    event). It is a failed attempt, so the window is asked again."""
    monkeypatch.setattr(cardsweep.time, "sleep", lambda s: None)
    calls = {"n": 0}

    class H(http.server.BaseHTTPRequestHandler):
        def do_POST(self):
            self.rfile.read(int(self.headers["Content-Length"]))
            calls["n"] += 1
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream")
            self.end_headers()
            if calls["n"] == 1:      # cut short: reasoning only, then [DONE]
                self.wfile.write(b'data: {"choices": [{"delta": {"reasoning_content": "hmm"}}]}\n\n')
            elif calls["n"] == 2:    # the proxy's error event
                self.wfile.write(b'data: {"error": {"message": "Response payload is not completed"}}\n\n')
            else:
                body = {"choices": [{"delta": {"content": '{"card": 1, "score": 9}'}, "finish_reason": "stop"}]}
                self.wfile.write(f"data: {json.dumps(body)}\n\n".encode())
            self.wfile.write(b"data: [DONE]\n\n")

        def log_message(self, *a):
            pass
    srv = http.server.HTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        monkeypatch.setenv("OSS_CRS_LLM_API_URL", f"http://127.0.0.1:{srv.server_port}")
        monkeypatch.setenv(cardsweep.STREAM_ENV, "1")
        monkeypatch.setenv("OSS_CRS_LLM_API_KEY", "sk-test")
        monkeypatch.setenv(cardsweep.MODEL_ENV, "m")
        url, key = cardsweep.gateway()
        with pytest.raises(OSError):
            cardsweep.ask(url, key, "m", "x")
        with pytest.raises(OSError):
            cardsweep.ask(url, key, "m", "x")
        calls["n"] = 0
        out = tmp_path / "s.json"
        doc = cardsweep.run([cand(0)], config={}, source_root=src, out=out, jobs=1)
    finally:
        srv.shutdown()
    assert calls["n"] == 3 and doc["failed_windows"] == 0 and doc["scored"] == 1
    w, = doc["window_log"]
    assert w["cards"] == "1-1" and w["attempts"] == 3 and w["scored"] == 1 and "stream error" in w["error"]
    assert cardsweep.load(out) == {"k0": 9.0}


def test_a_later_stage_scores_only_its_cards_and_merges_into_the_file(src, tmp_path, monkeypatch):
    """The wide stage: cards start+1..n only, merged with the head's scores
    already in the file (CPVs can sit at cull places 101-1000)."""
    monkeypatch.setattr(cardsweep.time, "sleep", lambda s: None)
    cands = [cand(i) for i in range(30)]
    out = tmp_path / "card-sweep.json"
    cardsweep.run(cands, config={}, source_root=src, out=out, n=10, jobs=1, asker=scorer({3: 9}))
    ask = scorer({4: 8})                     # card 4 of the slice = queue place 14
    doc = cardsweep.run(cands, config={}, source_root=src, out=out, n=20, start=10, jobs=1,
                        asker=ask, merge=True)
    assert doc["cards"] == 10 and doc["scored"] == 10
    assert [n for w in ask.seen for n in w] == list(range(1, 11))
    scores = cardsweep.load(out)
    assert len(scores) == 20 and scores["k2"] == 9 and scores["k13"] == 8 and "k20" not in scores
    # without merge, a stage replaces the file
    cardsweep.run(cands, config={}, source_root=src, out=out, n=20, start=10, jobs=1, asker=scorer({}))
    assert len(cardsweep.load(out)) == 10


def test_replies_are_not_streamed_by_default_and_a_reply_without_a_finish_is_retried(src, tmp_path, monkeypatch):
    """A streamed Flash window costs the LiteLLM proxy ~95% of a core, so a
    streamed sweep stalls the workers beside it. Not streamed by default; a
    reply with no finish reason or an error is a failed attempt."""
    monkeypatch.setattr(cardsweep.time, "sleep", lambda s: None)
    got, calls = {}, {"n": 0}

    class H(http.server.BaseHTTPRequestHandler):
        def do_POST(self):
            got["body"] = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            calls["n"] += 1
            if calls["n"] == 1:
                doc = {"choices": [{"message": {"content": ""}}]}              # no finish reason
            elif calls["n"] == 2:
                doc = {"error": {"message": "upstream timeout"}}
            else:
                doc = {"choices": [{"message": {"content": '{"card": 1, "score": 8}',
                                                "reasoning_content": "abc"}, "finish_reason": "stop"}],
                       "usage": {"prompt_tokens": 5, "completion_tokens": 6}}
            data = json.dumps(doc).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def log_message(self, *a):
            pass
    srv = http.server.HTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        monkeypatch.setenv("OSS_CRS_LLM_API_URL", f"http://127.0.0.1:{srv.server_port}")
        monkeypatch.setenv("OSS_CRS_LLM_API_KEY", "sk-test")
        monkeypatch.setenv(cardsweep.MODEL_ENV, "m")
        monkeypatch.delenv(cardsweep.STREAM_ENV, raising=False)
        out = tmp_path / "s.json"
        doc = cardsweep.run([cand(0)], config={}, source_root=src, out=out, jobs=1)
    finally:
        srv.shutdown()
    assert got["body"]["stream"] is False and "stream_options" not in got["body"]
    assert calls["n"] == 3 and doc["scored"] == 1 and cardsweep.load(out) == {"k0": 8.0}
    w, = doc["window_log"]
    assert w["attempts"] == 3 and w["reasoning_chars"] == 3 and w["completion_tokens"] == 6
