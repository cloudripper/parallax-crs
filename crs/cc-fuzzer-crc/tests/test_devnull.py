"""devnull: a target that deletes /dev/null (nasm's harness assembles to it and
nasm removes its output on error) must not break every later replay."""
from __future__ import annotations

import os
import stat
import threading
import time

from cc_fuzzer_crc import devnull


def _fake_mknod(monkeypatch, made):
    def mknod(path, mode, dev):
        assert stat.S_ISCHR(mode) and os.major(dev) == 1 and os.minor(dev) == 3
        made.append(path)
        open(path, "w").close()
    monkeypatch.setattr(devnull.os, "mknod", mknod)
    # the fake leaves a regular file; count it as the device from here on
    monkeypatch.setattr(devnull, "ok", lambda p=devnull.PATH: p in made and os.path.exists(p))


def test_restore_replaces_a_regular_file_or_a_missing_node(tmp_path, monkeypatch):
    made = []
    _fake_mknod(monkeypatch, made)
    p = tmp_path / "null"
    p.write_text("nasm output")                 # what the target left behind
    assert devnull.restore(str(p)) is True and made == [str(p)]
    assert p.read_text() == ""                  # the regular file was replaced
    assert devnull.restore(str(p)) is False     # already fine: nothing to do
    p.unlink()
    assert devnull.restore(str(p)) is True and len(made) == 2


def test_the_real_device_is_recognised():
    assert devnull.ok("/dev/null")
    assert not devnull.ok("/nonexistent/null")


def test_guard_falls_back_to_a_watchdog_when_it_cannot_mount(tmp_path, monkeypatch):
    made = []
    _fake_mknod(monkeypatch, made)
    p = tmp_path / "null"

    class R:
        returncode, stderr = 32, "mount: permission denied"
    monkeypatch.setattr(devnull.subprocess, "run", lambda *a, **kw: R())
    stop = threading.Event()
    try:
        assert devnull.guard(str(p), interval=0.01, stop=stop) == "watchdog"
        n = len(made)
        os.unlink(p)                            # the target deletes it again
        for _ in range(200):
            if len(made) > n:
                break
            time.sleep(0.01)
        assert len(made) > n and p.exists()
    finally:
        stop.set()


def test_guard_pins_with_a_bind_mount(tmp_path, monkeypatch):
    made, cmds = [], []
    _fake_mknod(monkeypatch, made)

    class R:
        returncode, stderr = 0, ""
    monkeypatch.setattr(devnull.subprocess, "run", lambda cmd, **kw: cmds.append(cmd) or R())
    p = str(tmp_path / "null")
    assert devnull.guard(p) == "pinned"
    assert cmds == [["mount", "--bind", p, p]]
