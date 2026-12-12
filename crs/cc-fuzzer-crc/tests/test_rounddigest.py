"""Cross-round memory: the round digest and its prompt block."""
from __future__ import annotations

import json

from cc_fuzzer_crc import rounddigest as rd


def _log(tmp_path, events):
    p = tmp_path / "round.jsonl"
    p.write_text("\n".join(json.dumps(e) for e in events) + "\n")
    return p


def _use(i, name, inp):
    return {"type": "assistant", "message": {"content": [{"type": "tool_use", "id": f"t{i}",
                                                          "name": name, "input": inp}]}}


def _res(i, text):
    return {"type": "user", "message": {"content": [{"type": "tool_result", "tool_use_id": f"t{i}",
                                                     "content": text}]}}


def test_digest_reads_runs_writes_and_last_words(tmp_path):
    log = _log(tmp_path, [
        _use(1, "Read", {"file_path": "/src/a.c", "offset": 10, "limit": 20}), _res(1, "..."),
        _use(2, "Bash", {"command": "sed -n '25,60p' /src/a.c"}), _res(2, "..."),
        _use(3, "Bash", {"command": "which crs-fuzz; crs-fuzz --help"}), _res(3, "usage ..."),
        _use(4, "Bash", {"command": "/out/h /work/in1"}), _res(4, "Running: /work/in1\nExecuted /work/in1 in 2 ms"),
        _use(5, "Bash", {"command": "/out/h /work/in2"}),
        _res(5, "==1==ERROR: AddressSanitizer: heap-buffer-overflow\nSUMMARY: AddressSanitizer: x"),
        _use(6, "Write", {"file_path": "/work/mk.py", "content": "x"}), _res(6, "ok"),
        {"type": "assistant", "message": {"content": [{"type": "text", "text": "a.c bounds look checked"}]}}])
    d = rd.digest(log, round_no=3)
    assert d["read"][0] == {"file": "/src/a.c", "times": 2, "ranges": [[10, 60]]}
    assert (d["runs"], d["crashes"]) == (2, 1)                  # `which`/`--help` is not a run
    assert d["wrote"] == ["/work/mk.py"] and d["last"] == "a.c bounds look checked"
    text = rd.render([d], "- a.c:40 ruled out, len checked\n")
    assert "Round 3" in text and "/src/a.c (10-60)" in text and "1 with a sanitizer report" in text
    assert "ruled out" in text


def test_render_newest_first_bounded_and_empty(tmp_path):
    ds = [{"round": n, "read": [], "files_read": 0, "ran": [], "runs": 0, "crashes": 0, "wrote": [],
           "last": "x" * 250} for n in range(1, 40)]
    text = rd.render(ds, max_chars=2000)
    assert text.index("Round 39") < text.index("Round 38") and len(text) < 2600
    assert "older rounds omitted" in text and "ran no input" in text
    assert rd.render([], "") == ""
    assert rd.digest(tmp_path / "missing.jsonl")["files_read"] == 0


def test_notes_tail(tmp_path):
    p = tmp_path / "notes.md"
    assert rd.notes_tail(p) == ""
    p.write_text("a" * 3000 + "END")
    assert rd.notes_tail(p).endswith("END") and len(rd.notes_tail(p)) <= rd.NOTES_CHARS + 1
