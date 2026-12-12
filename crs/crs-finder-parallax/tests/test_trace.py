"""crs-trace: ready-made call-graph questions (the trace-path skill)."""
from __future__ import annotations

import shutil
import subprocess
from pathlib import Path

import pytest

from crs.tools import trace

LIB_C = r"""
#include <string.h>
#include <stdlib.h>
#include <stdio.h>
typedef int (*handler)(const char *, size_t);
static int parse_hdr(const char *d, size_t n) { char b[8]; memcpy(b, d, n); return b[0]; }
static int parse_body(const char *d, size_t n) { char *p = malloc(n); strcpy(p, d); free(p); return 0; }
static int unused_fn(const char *d, size_t n) { printf(d); return 0; }
static const handler table[] = { parse_hdr, parse_body };
int dispatch(int k, const char *d, size_t n) { return table[k & 1](d, n); }
static int via_ptr(const char *d, size_t n) { handler h = parse_hdr; return h(d, n); }
/* two-level table: a table of methods, each a struct of function pointers
   (libssh2: libssh2_kex_methods[] -> kex_method_* -> *_key_exchange) */
struct method { const char *name; handler run; };
static int method_run(const char *d, size_t n) { char b[4]; memcpy(b, d, n); return b[0]; }
static const struct method m_one = { "one", method_run };
static const struct method *methods[] = { &m_one };
static int by_method(const char *d, size_t n) { return methods[0]->run(d, n); }
int process(const char *d, size_t n) {
  if (n > 9) return by_method(d, n);
  if (n > 2) return dispatch(d[0], d + 1, n - 1); return via_ptr(d, n); }
"""
OTHER_FUZZ_C = r"""
#include <stdint.h>
#include <stddef.h>
int dispatch(int k, const char *d, size_t n);
int LLVMFuzzerTestOneInput(const uint8_t *d, size_t n) { return dispatch(0, (const char *)d, n); }
"""
FUZZ_C = r"""
#include <stdint.h>
#include <stddef.h>
int process(const char *d, size_t n);
int LLVMFuzzerTestOneInput(const uint8_t *d, size_t n) { return process((const char *)d, n); }
"""


def test_queries_take_names_only():
    ql, ext = trace.query("path", target="parse_hdr", harness="fuzz")
    assert ext == {"srcName": ["LLVMFuzzerTestOneInput"], "dstName": ["parse_hdr"],
                   "harnessStem": ["fuzz"], "maxDepth": [14]}
    # the text is the same for every target, so CodeQL compiles it once
    assert ql == trace.query("path", target="other", src="main")[0] and "parse_hdr" not in ql
    assert trace.query("callers", target="a", depth=0)[1] == {"dstName": ["a"], "maxDepth": [1]}
    for bad in ("a b", 'x"; or any()', "", "1abc"):
        with pytest.raises(trace.TraceError):
            trace.query("path", target=bad)
    with pytest.raises(trace.TraceError):
        trace.query("sinks")
    assert trace.query("sinks", file="src/a.c")[1] == {"inFunc": [], "inFile": ["src/a.c"]}
    with pytest.raises(trace.TraceError):
        trace.query("sinks", file="a.c\") or any(")


def test_render():
    rows = [["0", "LLVMFuzzerTestOneInput", "fuzz.c", "4"], ["2", "parse_hdr", "lib.c", "5"],
            ["1", "process", "lib.c", "11"]]
    out = trace.render("path", rows, target="parse_hdr")
    assert out.splitlines()[0].endswith("2 calls. Every function on one, by step:")
    assert "   1: process (lib.c:11)" in out
    assert "No call path" in trace.render("path", [], target="x")
    assert "d2 process" in trace.render("callers", [["2", "process", "lib.c", "11"]], target="x")
    assert "lib.c:5  memcpy()  in parse_hdr" in trace.render("sinks", [["5", "memcpy", "lib.c", "parse_hdr"]])


CODEQL = shutil.which("codeql") or ("/opt/codeql/codeql" if Path("/opt/codeql/codeql").exists() else None)


@pytest.mark.skipif(not (CODEQL and shutil.which("clang")), reason="needs the CodeQL CLI and clang")
def test_against_a_real_database(tmp_path, capsys, monkeypatch):
    proj = tmp_path / "proj"
    proj.mkdir()
    (proj / "lib.c").write_text(LIB_C)
    (proj / "fuzz.c").write_text(FUZZ_C)
    (proj / "other_fuzz.c").write_text(OTHER_FUZZ_C)        # a second harness in the same database
    db = tmp_path / "db"
    subprocess.run([CODEQL, "database", "create", str(db), "--language=cpp", f"--source-root={proj}",
                    "--command=clang -c lib.c fuzz.c other_fuzz.c"], cwd=proj, check=True, capture_output=True)
    monkeypatch.setenv("OSS_CRS_TARGET_HARNESS", "fuzz")
    assert trace.main(["--db", str(db), "path", "--to", "parse_hdr"]) == 0
    out = capsys.readouterr().out
    assert "3 calls" in out and "dispatch" in out and "via_ptr" in out     # both pointer shapes
    assert "other_fuzz.c" not in out                                       # this harness's entry only
    monkeypatch.setenv("OSS_CRS_TARGET_HARNESS", "other_fuzz")
    trace.main(["--db", str(db), "path", "--to", "parse_hdr"])
    out = capsys.readouterr().out
    assert "2 calls" in out and "other_fuzz.c" in out
    trace.main(["--db", str(db), "path", "--to", "unused_fn"])
    assert "No call path" in capsys.readouterr().out
    monkeypatch.setenv("OSS_CRS_TARGET_HARNESS", "fuzz")
    trace.main(["--db", str(db), "path", "--to", "method_run"])
    out = capsys.readouterr().out
    assert "3 calls" in out and "by_method" in out                         # two-level table
    trace.main(["--db", str(db), "callers", "parse_body", "--depth", "3"])
    out = capsys.readouterr().out                 # other_fuzz.c calls dispatch directly
    assert "d2 process" in out and "d2 LLVMFuzzerTestOneInput (other_fuzz.c" in out
    trace.main(["--db", str(db), "sinks", "--in", "parse_body"])
    out = capsys.readouterr().out
    assert "strcpy()" in out and "malloc()" in out and "memcpy" not in out


def test_the_queries_ship_and_the_image_precompiles_them():
    """A new name must not recompile: the texts are fixed files, packaged,
    and compiled into CodeQL's cache in the cull bundle, which the runner
    copies."""
    root = Path(__file__).resolve().parents[1]
    for k in trace.KINDS:
        assert (trace.QL_DIR / f"{k}.ql").is_file()
    assert "tools/trace_ql/*.ql" in (root / "pyproject.toml").read_text()
    d = root.parents[1] / "oss-crs" / "dockerfiles"
    prep = (d / "cull-bundle.Dockerfile").read_text()
    copy = "COPY crs/crs-finder-parallax/crs/tools/trace_ql/"
    assert copy in prep and "query compile" in prep.split(copy)[1]
    assert "COPY --from=cull-bundle /root/.codeql /root/.codeql" in (d / "runner.Dockerfile").read_text()
    assert "amalgamated" in trace.render("sinks", [], target="src/vdbe.c")
    assert trace.render("sinks", [], target="parse") == "No memory-sink calls there."


def test_the_runtime_copy_keeps_the_shipped_file_name(tmp_path, monkeypatch):
    """The compile cache keys on the module (file) name: q-<hash>.ql missed
    the image's precompiled callees.ql (57 s vs 9 s)."""
    seen = {}
    monkeypatch.setattr(trace, "_resolve_db", lambda a: tmp_path)
    monkeypatch.setattr(trace, "_codeql_bin", lambda: "codeql")
    monkeypatch.setattr(trace, "_pack", lambda: tmp_path / "pack")
    (tmp_path / "pack").mkdir()

    def fake_run(cmd, timeout):
        seen["q"] = cmd[-1]
        return type("R", (), {"returncode": 1, "stderr": "stop", "stdout": ""})()
    monkeypatch.setattr(trace, "run", fake_run)
    ql, ext = trace.query("callees", target="f")
    with pytest.raises(trace.TraceError):
        trace.evaluate(ql, ext)
    assert Path(seen["q"]).name == "callees.ql"
