"""Reading what was submitted never waits for a triage."""
from __future__ import annotations

import subprocess
import sys
import threading
import time

from cc_fuzzer_crc import paths, promote


def _state_with_one_bug():
    promote._save_state({"seen": {"h1": 1}, "stack_site": {"h1": "heap-buffer-overflow at f"},
                         "site_best": {"heap-buffer-overflow at f": 42},
                         "site_count": {"heap-buffer-overflow at f": 1}})


def test_known_bugs_does_not_wait_for_a_triage_holding_the_lock(tmp_path, monkeypatch):
    """sqlite3: a minimization can hold the promote lock for the rest of the
    run; the finder's round loop (via known_bugs) must still start round 2."""
    monkeypatch.setattr(paths, "crc_dir", lambda: tmp_path)
    _state_with_one_bug()
    held, release = threading.Event(), threading.Event()

    def triage():                                   # what process() does for minutes
        with promote._locked():
            held.set()
            release.wait(30)
    th = threading.Thread(target=triage)
    th.start()
    try:
        assert held.wait(5)
        t0 = time.monotonic()
        bugs = promote.known_bugs()
        assert time.monotonic() - t0 < 2
        assert [(b["site"], b["smallest"]) for b in bugs] == [("heap-buffer-overflow at f", 42)]
    finally:
        release.set()
        th.join()


def test_a_reader_never_sees_half_a_write(tmp_path, monkeypatch):
    monkeypatch.setattr(paths, "crc_dir", lambda: tmp_path)
    _state_with_one_bug()
    stop = threading.Event()

    def writer():
        n = 0
        while not stop.is_set():
            n += 1
            promote._save_state({"seen": {"h1": n}, "stack_site": {"h1": "s"},
                                 "site_best": {"s": n}, "site_count": {"s": n},
                                 "pad": "x" * 200_000})
    th = threading.Thread(target=writer)
    th.start()
    try:
        for _ in range(200):
            bugs = promote.known_bugs()
            assert bugs == [] or bugs[0]["site"] in ("s", "heap-buffer-overflow at f")
    finally:
        stop.set()
        th.join()
