"""Keep /dev/null a character device the target cannot delete.

Our containers run the harness as root, and some targets remove their output
file on error: NASM's fuzz harness assembles to /dev/null and nasm calls
remove(outname), so the first bad input deletes /dev/null and the next run
recreates it as a regular file. From then on every subprocess.DEVNULL in the
CRS fails with FileNotFoundError and no crash can be replayed or promoted.

guard() at container start restores the device and pins it with a bind mount
onto itself (a mount point cannot be unlinked: EBUSY). Where mounting is not
allowed it starts a watchdog that restores the device instead. restore() is
cheap and is also called before each triage.
"""
from __future__ import annotations

import logging
import os
import stat
import subprocess
import threading

logger = logging.getLogger(__name__)

PATH = "/dev/null"
_NULL_DEV = (1, 3)          # Linux mem major 1, minor 3
WATCH_S = 1.0


def ok(path: str = PATH) -> bool:
    try:
        return stat.S_ISCHR(os.lstat(path).st_mode)
    except OSError:
        return False


def restore(path: str = PATH) -> bool:
    """Recreate the device if something replaced or removed it. True if it
    had to be restored."""
    if ok(path):
        return False
    try:
        if os.path.lexists(path):
            os.unlink(path)
        os.mknod(path, 0o666 | stat.S_IFCHR, os.makedev(*_NULL_DEV))
        os.chmod(path, 0o666)
    except OSError as e:
        logger.error("%s is not a character device and cannot be restored: %s", path, e)
        return False
    logger.warning("%s had been removed or replaced (a target deleting its output?); "
                   "restored", path)
    return True


def pinned(path: str = PATH) -> bool:
    try:
        with open("/proc/self/mountinfo") as f:
            return any(line.split()[4] == path for line in f if len(line.split()) > 4)
    except OSError:
        return False


def pin(path: str = PATH) -> bool:
    restore(path)
    if pinned(path):
        return True
    try:
        r = subprocess.run(["mount", "--bind", path, path], capture_output=True, text=True,
                           timeout=10)
    except (OSError, subprocess.TimeoutExpired) as e:
        logger.info("cannot bind-mount %s: %s", path, e)
        return False
    if r.returncode:
        logger.info("cannot bind-mount %s: %s", path, (r.stderr or "").strip()[:200])
        return False
    return True


def _watch(path: str, interval: float, stop: threading.Event | None) -> None:
    stop = stop or threading.Event()
    while not stop.wait(interval):
        restore(path)


def guard(path: str = PATH, *, interval: float = WATCH_S,
          stop: threading.Event | None = None) -> str:
    """"pinned" when the device cannot be removed any more, else "watchdog"
    (a daemon thread restores it every `interval` seconds)."""
    if pin(path):
        logger.info("%s pinned (bind mount): targets cannot remove it", path)
        return "pinned"
    threading.Thread(target=_watch, args=(path, interval, stop), name="crc-devnull",
                     daemon=True).start()
    logger.info("%s guarded by a watchdog (every %.1fs)", path, interval)
    return "watchdog"
