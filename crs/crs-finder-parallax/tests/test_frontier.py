"""crs-frontier: the first never-taken branch on the way to a line, from the
coverage build's counts."""
import json
from pathlib import Path

from crs.tools import frontier as fr

FIX = Path(__file__).parent / "fixtures" / "llvmcov-frontier-libssh2-kex.json"


def test_the_m47_frontier_is_the_branch_before_the_dangling_free():
    """libssh2 cpv_0: the free at kex.c:473 is one macro call (an
    expansion region); the branch at 472 was evaluated 38 times and never
    true. Lines the corpus runs say so with their count."""
    data = json.loads(FIX.read_text())
    f = fr.frontier(data, "src/kex.c", 473)
    assert f["state"] == "blocked" and f["branch"] == {"line": 472, "evaluated": 38, "never": "true"}
    assert f["unrun_from"] == 473 and f["function"].endswith("diffie_hellman_sha_algo")
    assert "stops at the branch at line 472 - evaluated 38x, never true" in fr.render(f)
    assert fr.frontier(data, "src/kex.c", 472)["state"] == "sink-runs"
    assert fr.frontier(data, "/src/libssh2/src/kex.c", 477)["count"] == 4    # absolute path too
    assert fr.frontier(data, "src/kexx.c", 473)["state"] == "unknown"


def _fn(count, regions, branches=(), name="f", path="/src/p/a.c"):
    return {"functions": [{"name": name, "count": count, "filenames": [path],
                           "regions": [list(r) for r in regions],
                           "branches": [list(b) for b in branches]}]}


def test_function_not_run_early_exit_and_the_innermost_branch():
    body = (10, 1, 40, 2, 5, 0, 0, 0)
    assert fr.frontier(_fn(0, [(10, 1, 40, 2, 0, 0, 0, 0)]), "a.c", 20)["state"] == "function-not-run"
    # an early exit: the code from 21 never runs, no one-sided branch before it
    f = fr.frontier(_fn(5, [body, (21, 3, 40, 1, 0, 0, 0, 0), (12, 1, 20, 9, 5, 0, 0, 0)],
                        [(15, 5, 15, 9, 3, 2, 0, 0, 4)]), "a.c", 30)
    assert f["state"] == "blocked" and "branch" not in f and f["last_run_line"] == 20
    assert "the last code that runs ends at line 20" in fr.render(f)
    # two one-sided branches before the unrun code: the later one is the frontier;
    # a branch after it, or one never evaluated, is not
    f = fr.frontier(_fn(5, [body, (31, 3, 33, 1, 0, 0, 0, 0)],
                        [(12, 5, 12, 9, 5, 0, 0, 0, 4), (30, 5, 30, 9, 0, 5, 0, 0, 4),
                         (35, 5, 35, 9, 0, 5, 0, 0, 4), (29, 5, 29, 9, 0, 0, 0, 0, 4)]), "a.c", 32)
    assert f["branch"] == {"line": 30, "evaluated": 5, "never": "true"}
    assert fr.frontier(_fn(5, [body]), "a.c", 50)["state"] == "unknown"   # outside every function


def test_the_cli_prints_one_fact_per_target(monkeypatch, capsys):
    data = json.loads(FIX.read_text())
    monkeypatch.setattr(fr, "export_data", lambda h, c, **kw: (data, Path("/x")))
    monkeypatch.setattr(fr, "reaching", lambda h, c, p, ln, **kw: [f"/corpus/in-{ln}"])
    assert fr.main(["src/kex.c:473", "src/kex.c:477", "--harness", "h", "--corpus", "/c",
                    "--reaching", "2"]) == 0
    out = capsys.readouterr().out
    assert "stops at the branch at line 472" in out and "reaches it: /corpus/in-472" in out
    assert "runs this line (4x)" in out and "reaches it: /corpus/in-477" in out
    assert fr.main(["nofile", "--harness", "h", "--corpus", "/c"]) == 2


def test_inputs_are_matched_to_the_hits_in_one_gdb_run():
    out = "\n".join(["Running: /c/a", "Executed /c/a in 0 ms", "Running: /c/b", "FRONTIER-HIT",
                     "FRONTIER-HIT", "Running: /c/c", "Running: /c/d", "FRONTIER-HIT",
                     "FRONTIER-HIT before any input"])
    assert fr.hits_by_input(out) == ["/c/b", "/c/d"]
    assert fr.hits_by_input("FRONTIER-HIT\n") == []


def _two(f_count=0, g_count=5, h_count=3):
    # g (lines 20-40) calls f (lines 50-60) at line 25, behind the branch at 24;
    # h (lines 70-80) calls g at 75 (it runs)
    return {"functions": [
        {"name": "a.c:f", "count": f_count, "filenames": ["/src/p/a.c"],
         "regions": [[50, 1, 60, 2, f_count, 0, 0, 0]], "branches": []},
        {"name": "g", "count": g_count, "filenames": ["/src/p/a.c"],
         "regions": [[20, 1, 40, 2, g_count, 0, 0, 0], [24, 20, 26, 3, 0, 0, 0, 0]],
         "branches": [[24, 5, 24, 18, 0, g_count, 0, 0, 4]]},
        {"name": "h", "count": h_count, "filenames": ["/src/p/a.c"],
         "regions": [[70, 1, 80, 2, h_count, 0, 0, 0]], "branches": []}]}


def test_a_function_that_never_runs_is_followed_to_its_callers():
    """For a function that never runs, "its function never runs" is not
    enough. The climb gives the frontier at each call site: behind a branch in a caller that runs, a call site that runs (a dispatch
    resolved elsewhere), and through a caller that never runs, up a level."""
    sites = {"f": [("g", "src/p/a.c", 25)], "g": [("h", "src/p/a.c", 75)]}
    cs = lambda fn: sites.get(fn.split(":")[-1], [])
    data = _two()
    assert fr.frontier(data, "a.c", 55)["state"] == "function-not-run"
    up = fr.climb(data, "a.c:f", callsites=cs)
    assert up[0]["state"] == "blocked" and up[0]["branch"] == {"line": 24, "evaluated": 5, "never": "true"}
    assert up[0]["via"] == {"caller": "g", "calls": "f"}
    text = "\n".join(fr.render_climb(up))
    assert "called from g at src/p/a.c:25: the corpus stops at the branch at line 24" in text
    # the call site itself runs: a dispatch the corpus resolves elsewhere
    data["functions"][1]["regions"] = [[20, 1, 40, 2, 5, 0, 0, 0]]
    up = fr.climb(data, "a.c:f", callsites=cs)
    assert up[0]["state"] == "sink-runs" and "dispatch the corpus resolves elsewhere" in fr.render_climb(up)[0]
    # the caller never runs either: one level up, to h's call site of g (h runs)
    data = _two(g_count=0)
    up = fr.climb(data, "a.c:f", callsites=cs)
    assert up[0]["state"] == "function-not-run" and up[0]["above"][0]["state"] == "sink-runs"
    lines = fr.render_climb(up)
    assert lines[0].startswith("    called from g at src/p/a.c:25: its function g never runs")
    assert lines[1].startswith("        called from h at src/p/a.c:75")
    assert fr.climb(data, "a.c:f", callsites=lambda fn: []) == []
    # a cycle of call sites ends
    loop = {"f": [("g", "src/p/a.c", 25)], "g": [("g", "src/p/a.c", 25)]}
    assert len(fr.climb(_two(g_count=0), "a.c:f", callsites=lambda fn: loop.get(fn.split(":")[-1], []))) == 1


DIFF = """--- a/src/k.c
+++ b/src/k.c
@@ -10,8 +10,7 @@ static int run(S *s)
     if(s->key) {
         FREE(s, s->key);
-        s->key = NULL;
     }
     s->other = NULL;
@@ -40,3 +39,3 @@
-    s->unrelated = NULL;
+    s->unrelated = 0;
"""


def test_a_pointer_the_delta_leaves_dangling_gets_its_stages(tmp_path):
    """For a lifetime bug reaching the free does not crash; the
    deep-worker needs the stages. The diff removed `s->key = NULL` right
    after its free (the free is line 11 of the changed file); the field is
    stored at 2 places, read at 1, freed at 1 more. A removed NULL with no
    free before it is not a dangling pointer. Facts come only for targets
    near the free or at one of the field's sites."""
    d = fr.dangled(DIFF)
    assert d == [{"file": "src/k.c", "free_line": 11, "place": "s->key"}]
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "k.c").write_text("\n".join([
        "x"] * 9 + ["    if(s->key) {", "        FREE(s, s->key);", "    }",
        "    s->key = make();", "    get_key(&s->key);", "    use(s->key->len);",
        "    s->key = NULL;", "    other_free(s->key);"]) + "\n")
    sites = fr.field_sites(tmp_path, "s->key", skip={("src/k.c", 11)})
    assert sites == {"store": ["src/k.c:13", "src/k.c:14"], "read": ["src/k.c:10", "src/k.c:15"],
                     "free": ["src/k.c:17"]}
    facts = fr.lifetime_facts(DIFF, tmp_path, [("libssh2/src/k.c", 30)])
    assert len(facts) == 1 and "removed `s->key = NULL` right after the free at src/k.c:11" in facts[0]
    assert "stores: src/k.c:13, src/k.c:14" in facts[0] and "frees: src/k.c:17" in facts[0]
    assert fr.lifetime_facts(DIFF, tmp_path, [("src/k.c", 15)])            # at a site
    assert fr.lifetime_facts(DIFF, tmp_path, [("src/k.c", 200)]) == []     # far away
    assert fr.lifetime_facts(DIFF, tmp_path, [("src/other.c", 11)]) == []


def test_a_recent_replay_is_reused(monkeypatch, tmp_path):
    calls = []
    monkeypatch.setattr(fr, "_export_fresh", lambda h, c, **kw: calls.append(1) or ({"functions": []}, Path("/hb")))
    monkeypatch.setattr("tempfile.gettempdir", lambda: str(tmp_path))
    assert fr.export_data("h", tmp_path)[1] == Path("/hb") and fr.export_data("h", tmp_path)
    assert len(calls) == 1
    monkeypatch.setattr(fr, "EXPORT_CACHE_S", 0.0)
    fr.export_data("h", tmp_path)
    assert len(calls) == 2


def test_lifetime_facts_come_first_and_the_frontier_takes_the_targets_nearest_the_delta(
        monkeypatch, tmp_path, capsys):
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "k.c").write_text("\n".join(["x"] * 9 + ["    if(s->key) {",
                                          "        FREE(s, s->key);", "    }"]) + "\n")
    diff = tmp_path / "d.diff"
    diff.write_text(DIFF)
    monkeypatch.setenv("CRC_DELTA_DIFF", str(diff))
    monkeypatch.setenv("OSS_CRS_REPO_PATH", str(tmp_path))
    asked = []

    def export(h, c, **kw):
        print("REPLAY", flush=True)
        return {"functions": []}, Path("/x")
    monkeypatch.setattr(fr, "export_data", export)
    monkeypatch.setattr(fr, "frontier", lambda d, p, ln: asked.append((p, ln)) or
                        {"target": f"{p}:{ln}", "state": "unknown"})
    assert fr.main(["src/z.c:5", "src/k.c:300", "src/k.c:12", "src/k.c:9", "--lifetime",
                    "--max", "2", "--harness", "h", "--corpus", str(tmp_path)]) == 0
    out = capsys.readouterr().out
    assert out.index("Lifetime (from the delta)") < out.index("REPLAY")
    assert asked == [("src/k.c", 12), ("src/k.c", 9)]       # nearest the free at 11


def test_a_deep_worker_in_the_dangled_file_is_anchored_to_the_free(monkeypatch, tmp_path, capsys):
    """Facts follow a target's own lines, so two targets in the same
    dangling-pointer area could get one the lifetime stages and the other the
    frontier. --anchor puts the free's line first for
    any target in that file, so the frontier at the free and the stages come
    together; a target in another file is not anchored."""
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "k.c").write_text("\n".join(["x"] * 9 + ["    if(s->key) {",
                                          "        FREE(s, s->key);", "    }"]) + "\n")
    diff = tmp_path / "d.diff"
    diff.write_text(DIFF)
    monkeypatch.setenv("CRC_DELTA_DIFF", str(diff))
    monkeypatch.setenv("OSS_CRS_REPO_PATH", str(tmp_path))
    asked = []
    monkeypatch.setattr(fr, "export_data", lambda h, c, **kw: ({"functions": []}, Path("/x")))
    monkeypatch.setattr(fr, "frontier", lambda d, p, ln: asked.append((p, ln)) or
                        {"target": f"{p}:{ln}", "state": "unknown"})
    args = ["--lifetime", "--max", "2", "--harness", "h", "--corpus", str(tmp_path)]
    assert fr.main(["libssh2/src/k.c:900", "src/z.c:5", "--anchor", *args]) == 0
    out = capsys.readouterr().out
    assert "Lifetime (from the delta)" in out and asked[0] == ("libssh2/src/k.c", 11)
    asked.clear()
    assert fr.main(["libssh2/src/k.c:900", "src/z.c:5", *args]) == 0     # no anchor: far, no fact
    assert "Lifetime" not in capsys.readouterr().out and ("libssh2/src/k.c", 11) not in asked
    asked.clear()
    assert fr.main(["src/z.c:5", "--anchor", *args]) == 0                  # another file
    assert "Lifetime" not in capsys.readouterr().out and asked == [("src/z.c", 5)]
