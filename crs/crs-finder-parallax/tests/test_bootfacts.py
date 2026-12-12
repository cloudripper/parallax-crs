"""Facts for the model, computed without one (crs/src/bootfacts.py)."""
from __future__ import annotations

import json
import threading

from crs.src import bootfacts as bf

SWEEP = {"items": [
    {"id": "h1", "file": "doc/magic.man", "lines": [1, 5], "function": None,
     "sinks": [{"id": "h1.s1", "classes": ["const-change"]}]},
    {"id": "h2", "file": "src/apprentice.c", "lines": [1137, 1145], "function": "apprentice_sort",
     "sinks": [{"id": "h2.s1", "classes": ["abort", "compare"]}]},
    {"id": "h3", "file": "src/apprentice.c", "lines": [1150, 1151], "function": "apprentice_sort",
     "sinks": [{"id": "h3.s1", "classes": ["compare"]}]},
    {"id": "h4", "file": "src/print.c", "lines": [40, 41], "function": "file_magwarn",
     "sinks": [{"id": "h4.s1", "classes": ["format"]}]},
    {"id": "h5", "file": "src/readelf.c", "lines": [10, 12], "function": "dophn_exec",
     "sinks": [{"id": "h5.s1", "classes": ["bounds"]}]}],
    "verdicts": {"h4.s1": {"verdict": "not-a-bug"}}}


def test_sweep_targets_are_open_code_items_one_per_function():
    ts = bf.from_sweep(SWEEP)
    assert [t.function for t in ts] == ["apprentice_sort", "dophn_exec"]   # doc skipped, h4 decided
    assert ts[0].file == "src/apprentice.c" and ts[0].line == 1137
    assert "sweep h2" in ts[0].why and "abort" in ts[0].why
    assert len(bf.from_sweep(SWEEP, limit=1)) == 1


def test_card_targets():
    batch = [{"function": "BuildAbsolutePath", "path": "src/cmscgats.c", "line": 7, "family": "write"},
             {"function": "BuildAbsolutePath", "path": "src/cmscgats.c", "line": 9},
             {"function": None}, {"function": "ReadTag", "path": "src/cmsio0.c", "line": 3}]
    ts = bf.from_cards(batch)
    assert [t.function for t in ts] == ["BuildAbsolutePath", "ReadTag"]
    assert ts[0].why == "cull card 1: write"


def test_coverage_matches_static_functions_by_bare_name(tmp_path):
    cov = tmp_path / "h.functions.json"
    cov.write_text(json.dumps({"ts": 0, "executed": [
        {"name": "apprentice.c:apprentice_sort", "file": "/src/file/src/apprentice.c", "count": 3},
        {"name": "file_magwarn", "count": 1}]}))
    names, ts = bf.executed(cov)
    assert "apprentice_sort" in names and "file_magwarn" in names and ts == 0
    assert bf.executed(tmp_path / "missing.json") == (None, None)


def test_compute_asks_once_per_function_and_survives_a_failing_question(tmp_path):
    asked = []

    def ask(kind, fn):
        asked.append((kind, fn))
        if fn == "dophn_exec" and kind == "sinks":
            raise RuntimeError("query failed")
        return f"{kind} of {fn}"
    f = bf.Facts(tmp_path, "magic_fuzzer_loaddb", ask=ask)
    ts = bf.from_sweep(SWEEP)
    assert f.compute(ts) == 2
    assert f.compute(ts) == 0                                   # cached
    assert asked == [("path", "apprentice_sort"), ("sinks", "apprentice_sort"),
                     ("path", "dophn_exec"), ("sinks", "dophn_exec")]
    d = json.loads((tmp_path / "boot-facts.json").read_text())
    assert d["functions"]["dophn_exec"]["sinks"].startswith("unavailable (RuntimeError")
    # a new Facts on the same work dir reuses the cache (a finder restart)
    assert bf.Facts(tmp_path, "h", ask=ask).compute(ts) == 0


def test_render_says_what_is_reached_and_shows_the_answers(tmp_path):
    f = bf.Facts(tmp_path, "h", ask=lambda k, fn: f"Shortest call paths …: 4 calls." if k == "path"
                 else "Memory-sink calls (1):\n  src/apprentice.c:1140  memcmp()  in apprentice_sort")
    ts = bf.from_sweep(SWEEP)
    f.compute(ts)
    assert "not measured yet" in f.render(ts)
    cov = tmp_path / "c.json"
    cov.write_text(json.dumps({"ts": 0, "executed": [{"name": "apprentice.c:apprentice_sort"}]}))
    text = f.render(ts, cov)
    assert text.startswith("Facts computed for you without a model")
    assert "`apprentice_sort` (src/apprentice.c:1137; sweep h2: abort, compare): the fuzzer **already executes it**" in text
    assert "`dophn_exec`" in text and "**not reached it** (coverage at 00:00 UTC)" in text
    assert "memcmp()" in text and "4 calls" in text
    (tmp_path / "empty").mkdir()
    assert bf.Facts(tmp_path / "empty", "h").render(ts) == ""          # nothing computed: no section


def test_round_one_waits_for_the_first_facts_but_not_forever(tmp_path):
    stop = threading.Event()
    f = bf.Facts(tmp_path, "h", ask=lambda k, fn: "x")
    ts = bf.from_sweep(SWEEP)
    f.targets = ts
    th = bf.start_worker(f, lambda: ts, stop, every_s=0.1)
    assert bf.wait_first(f, stop, n=2, timeout_s=10)
    stop.set()
    th.join(2)
    (tmp_path / "g").mkdir()
    g = bf.Facts(tmp_path / "g", "h", ask=lambda k, fn: "x")
    g.targets = [bf.Target("never_ready")]
    assert not bf.wait_first(g, threading.Event(), n=1, timeout_s=0.3)   # bounded


def test_sweep_items_name_the_function_by_its_hunk_context_line():
    """Real sweeps keep the diff's hunk context: a signature, or prose for docs
    (file's sweep: 71 items, most in doc/ and magic/Magdir)."""
    assert bf.function_name("apprentice_sort(const void *a, const void *b)", "src/apprentice.c") == "apprentice_sort"
    assert bf.function_name("static int file_magwarn(struct magic_set *ms, ...)", "src/print.c") == "file_magwarn"
    assert bf.function_name("dophn_exec(struct magic_set *ms, int clazz, int swap, int fd, off_t off,",
                            "src/readelf.c") == "dophn_exec"
    assert bf.function_name("The default type if one is not specified is long.", "doc/magic.man") == ""
    assert bf.function_name("struct foo {", "src/x.c") == ""
    assert bf.function_name(None, "src/x.c") == ""
    doc = {"items": [
        {"id": "h3", "file": "doc/magic.man", "lines": [651], "function": "The default type if one is not specified is long.",
         "sinks": [{"id": "h3.s1", "classes": ["div"]}]},
        {"id": "h67", "file": "src/apprentice.c", "lines": [1137], "function": "apprentice_sort(const void *a, const void *b)",
         "sinks": [{"id": "h67.s1", "classes": ["abort"]}]}]}
    assert [t.function for t in bf.from_sweep(doc)] == ["apprentice_sort"]


def test_reach_is_recorded_in_the_file_for_subagents(tmp_path):
    f = bf.Facts(tmp_path, "h", ask=lambda k, fn: "x")
    f.compute(bf.from_sweep(SWEEP))
    cov = tmp_path / "c.json"
    cov.write_text(json.dumps({"ts": 7, "executed": [{"name": "apprentice.c:apprentice_sort"}]}))
    f.note_reach(cov)
    d = json.loads((tmp_path / "boot-facts.json").read_text())["functions"]
    assert d["apprentice_sort"]["reached"] is True and d["dophn_exec"]["reached"] is False
    assert d["dophn_exec"]["coverage_at"] == 7
    f.note_reach(tmp_path / "missing.json")              # no snapshot: unchanged


NO_PATH = ("No call path from LLVMFuzzerTestOneInput to diffie_hellman_sha_algo within 14 calls in "
           "the call graph (direct calls, address-taken functions, global handler tables). It may be "
           "reached through dispatch this graph misses, or not at all.")


def test_no_call_path_is_not_shown_against_evidence_of_one(tmp_path):
    """The call graph can miss a dispatch through a method table (libssh2's
    kex methods). A function the fuzzer executed, or one cull's card gives
    the path to, is never reported as "No call path ... or not at all"."""
    f = bf.Facts(tmp_path, "h", ask=lambda k, fn: NO_PATH if k == "path" else "")
    ts = [bf.Target("diffie_hellman_sha_algo", "src/kex.c", 469, "sweep h1: removed-check"),
          bf.Target("never_called", "src/x.c", 1, "sweep h2: copy")]
    f.compute(ts)
    cov = tmp_path / "c.json"
    cov.write_text(json.dumps({"ts": 0, "executed": [{"name": "kex.c:diffie_hellman_sha_algo"}]}))
    chain = ["LLVMFuzzerTestOneInput", "libssh2_session_handshake", "session_startup",
             "_libssh2_kex_exchange", "kex_method_diffie_hellman_group14_sha1_key_exchange",
             "diffie_hellman_sha_algo"]
    # cull's chain wins
    text = f.render(ts, cov, chains={"diffie_hellman_sha_algo": chain})
    dh = text.split("`never_called`")[0]
    assert "or not at all" not in dh and "_libssh2_kex_exchange → kex_method_diffie" in dh
    # no chain, but executed: reached through dispatch, never "not at all"
    dh = f.render(ts, cov).split("`never_called`")[0]
    assert "or not at all" not in dh and "do not treat it as unreachable" in dh
    # neither: the trace's own answer stands
    assert "or not at all" in f.render(ts, cov).split("`never_called`")[1]
    assert "or not at all" in f.render(ts).split("`never_called`")[0]          # coverage unknown
