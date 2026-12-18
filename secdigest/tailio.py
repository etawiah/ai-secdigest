"""Bounded line I/O, input-file cursors, and heap trim helpers.

Lines longer than MAX_LINE are never fully loaded: we keep a prefix for type
detection and skip the remainder until the next newline.
"""
from __future__ import annotations

import gc
import gzip
import os
import sys

MAX_LINE = 65536  # 64 KiB
CHUNK = 8192
# Fallback tail window when binary search cannot find a timestamp.
DEFAULT_TAIL_BYTES = 32 * 1024 * 1024
PIHOLE_LOOKBEHIND_SEC = 120
LOOKBEHIND_FALLBACK_BYTES = 1_000_000


def vmrss_kib() -> int:
    try:
        with open("/proc/self/status", encoding="ascii") as fh:
            for line in fh:
                if line.startswith("VmRSS:"):
                    return int(line.split()[1])
    except (OSError, ValueError):
        pass
    return 0


class MemTracer:
    """Write RSS samples to stderr every ``every`` lines."""

    def __init__(self, enabled: bool = False, every: int = 250_000, stream=None):
        self.enabled = bool(enabled)
        self.every = max(1, int(every))
        self.stream = stream if stream is not None else sys.stderr
        self.total = 0
        self.peak_kib = vmrss_kib() if enabled else 0

    def emit(self, phase: str, path: str, lines: int) -> None:
        if not self.enabled:
            return
        rss = vmrss_kib()
        if rss > self.peak_kib:
            self.peak_kib = rss
        print(f"mem-trace phase={phase} file={path} lines={lines} rss_kib={rss}",
              file=self.stream, flush=True)

    def tick(self, phase: str, path: str, lines: int) -> None:
        self.total += 1
        if self.enabled and lines > 0 and lines % self.every == 0:
            self.emit(phase, path, lines)

    def phase_done(self, phase: str, path: str, lines: int) -> None:
        if self.enabled and (lines or path):
            self.emit(phase, path, lines)


def malloc_trim() -> bool:
    """Return pages to the OS after a source is finished. Guarded; may no-op."""
    gc.collect()
    try:
        import ctypes
        libc = ctypes.CDLL(None)
        fn = getattr(libc, "malloc_trim", None)
        if fn is None:
            return False
        fn.argtypes = [ctypes.c_size_t]
        fn.restype = ctypes.c_int
        fn(0)
        return True
    except (OSError, AttributeError, TypeError, ValueError):
        return False


def file_meta(path: str) -> dict:
    st = os.stat(path)
    return {"inode": int(st.st_ino), "dev": int(st.st_dev), "size": int(st.st_size)}


def cursor_stale(saved: dict | None, meta: dict) -> bool:
    """True if the file was rotated, replaced, or truncated."""
    if not saved:
        return True
    if int(saved.get("inode") or 0) != meta["inode"]:
        return True
    if int(saved.get("dev") or 0) and int(saved["dev"]) != meta["dev"]:
        return True
    if meta["size"] < int(saved.get("size") or 0):
        return True
    if int(saved.get("offset") or 0) > meta["size"]:
        return True
    return False


def _decode(data: bytes) -> str:
    return data.decode("utf-8", "replace").rstrip("\r")


def _skip_partial_and_replay(fh) -> None:
    """Advance to the start of the next line. Regular files only."""
    pos = fh.tell()
    if pos == 0:
        return
    try:
        fh.seek(pos - 1)
        prev = fh.read(1)
        if prev == b"\n":
            return
        while True:
            chunk = fh.read(CHUNK)
            if not chunk:
                return
            i = chunk.find(b"\n")
            if i >= 0:
                extra = len(chunk) - (i + 1)
                if extra:
                    fh.seek(fh.tell() - extra)
                return
    except OSError:
        return


def _bounded_loop(fh, max_line: int):
    buf = bytearray()
    skipping = False
    prefix = None
    while True:
        chunk = fh.read(CHUNK)
        if not chunk:
            break
        off = 0
        clen = len(chunk)
        while off < clen:
            nl = chunk.find(b"\n", off)
            if skipping:
                if nl < 0:
                    off = clen
                    break
                skipping = False
                if prefix is not None:
                    yield _decode(prefix), True
                    prefix = None
                off = nl + 1
                continue
            if nl < 0:
                buf.extend(chunk[off:])
                if len(buf) > max_line:
                    skipping = True
                    prefix = bytes(buf[:max_line])
                    del buf[:]
                off = clen
                break
            if buf:
                buf.extend(chunk[off:nl])
                if len(buf) > max_line:
                    yield _decode(bytes(buf[:max_line])), True
                else:
                    yield _decode(bytes(buf)), False
                del buf[:]
            else:
                piece = chunk[off:nl]
                if len(piece) > max_line:
                    yield _decode(piece[:max_line]), True
                else:
                    yield _decode(piece), False
            off = nl + 1
    if skipping and prefix is not None:
        yield _decode(prefix), True
    elif buf:
        if len(buf) > max_line:
            yield _decode(bytes(buf[:max_line])), True
        else:
            yield _decode(bytes(buf)), False


class BoundedReader:
    """Iterate a log path without ever holding more than ``max_line`` bytes of one line."""

    def __init__(self, path: str, *, start_offset: int = 0, max_line: int = MAX_LINE,
                 stats=None, tracer: MemTracer | None = None, phase: str = ""):
        self.path = path
        self.start_offset = max(0, int(start_offset or 0))
        self.max_line = max_line
        self.stats = stats
        self.tracer = tracer
        self.phase = phase or "read"
        self.offset = self.start_offset
        self.lines = 0
        self.complete = False
        self._gz = path.endswith(".gz")

    def __iter__(self):
        if self._gz:
            fh = gzip.open(self.path, "rb")
            start = 0
        else:
            fh = open(self.path, "rb")
            start = self.start_offset
        try:
            if start and not self._gz:
                fh.seek(start)
                if start > 0:
                    _skip_partial_and_replay(fh)
                self.offset = fh.tell()
            for line, truncated in _bounded_loop(fh, self.max_line):
                if truncated and self.stats is not None:
                    self.stats["line_too_long"] += 1
                self.lines += 1
                try:
                    self.offset = fh.tell()
                except (OSError, AttributeError):
                    pass
                if self.tracer is not None:
                    self.tracer.tick(self.phase, self.path, self.lines)
                yield line
            try:
                self.offset = fh.tell()
            except (OSError, AttributeError):
                pass
            self.complete = True
        finally:
            if self.tracer is not None:
                self.tracer.phase_done(self.phase, self.path, self.lines)
            fh.close()


def iter_bounded_lines(path: str, *, start_offset: int = 0, max_line: int = MAX_LINE,
                       stats=None, tracer: MemTracer | None = None, phase: str = ""):
    """Yield decoded lines, never holding more than ``max_line`` bytes of one line.

    Oversized lines increment ``stats['line_too_long']`` and yield only the prefix
    (so a leading event_type / syslog header can still be inspected).
    """
    yield from BoundedReader(path, start_offset=start_offset, max_line=max_line,
                             stats=stats, tracer=tracer, phase=phase)


def _read_ts_at(fh, pos: int, size: int, parse_ts) -> tuple[int, float | None]:
    """Seek to pos, skip partial line, return (line_start, ts_or_None)."""
    pos = max(0, min(pos, size))
    fh.seek(pos)
    if pos > 0:
        _skip_partial_and_replay(fh)
    line_start = fh.tell()
    if line_start >= size:
        return line_start, None
    raw = bytearray()
    while True:
        chunk = fh.read(CHUNK)
        if not chunk:
            break
        i = chunk.find(b"\n")
        if i >= 0:
            raw.extend(chunk[:i])
            break
        raw.extend(chunk)
        if len(raw) > MAX_LINE:
            del raw[MAX_LINE:]
            break
    if not raw:
        return line_start, None
    return line_start, parse_ts(_decode(bytes(raw)))


def seek_to_window(path: str, since_epoch: float, parse_ts, *, lookbehind_sec: float = 0,
                   fallback_bytes: int = DEFAULT_TAIL_BYTES) -> int:
    """Return a byte offset near the first line with ts >= since_epoch - lookbehind.

    Uses binary search on a regular file. ``.gz`` and unreadable files start at 0
    (caller may skip a gzip whose mtime is older than the window).
    """
    if path.endswith(".gz"):
        return 0
    try:
        size = os.path.getsize(path)
    except OSError:
        return 0
    if size <= 0:
        return 0
    target = since_epoch - max(0.0, float(lookbehind_sec))
    try:
        fh = open(path, "rb")
    except OSError:
        return 0
    try:
        lo, hi = 0, size
        found = None
        for _ in range(48):
            if lo >= hi:
                break
            mid = (lo + hi) // 2
            line_start, ts = _read_ts_at(fh, mid, size, parse_ts)
            if ts is None:
                if line_start >= size:
                    hi = mid
                else:
                    lo = min(size, line_start + 1)
                continue
            if ts < target:
                lo = min(size, line_start + 1)
            else:
                found = line_start
                hi = mid
        if found is not None:
            return found
        return max(0, size - int(fallback_bytes))
    finally:
        fh.close()


def rewind_lookbehind(path: str, offset: int, lookbehind_sec: float, parse_ts,
                      fallback_bytes: int = LOOKBEHIND_FALLBACK_BYTES) -> int:
    """Move ``offset`` back by ``lookbehind_sec`` of log time (Pi-hole / filterlog)."""
    if lookbehind_sec <= 0 or offset <= 0 or path.endswith(".gz"):
        return offset
    try:
        size = os.path.getsize(path)
    except OSError:
        return max(0, offset - fallback_bytes)
    pos = min(int(offset), size)
    if pos <= 0:
        return 0
    try:
        fh = open(path, "rb")
    except OSError:
        return max(0, offset - fallback_bytes)
    try:
        probe = max(0, pos - 4096)
        _, ts = _read_ts_at(fh, probe, pos, parse_ts)
    except OSError:
        ts = None
    finally:
        fh.close()
    if ts is None:
        return max(0, offset - fallback_bytes)
    return seek_to_window(path, ts, parse_ts, lookbehind_sec=lookbehind_sec,
                          fallback_bytes=fallback_bytes)


def resolve_start(path: str, saved: dict | None, *, incremental: bool, first_run_seek: bool,
                  since_epoch: float | None, parse_ts, lookbehind_sec: float = 0) -> tuple[int, dict]:
    """Return (start_offset, cursor_meta) for ``path``.

    Rotation / truncation restarts at 0. A missing cursor with ``first_run_seek``
    starts near the alert window rather than the beginning of a day-long file.
    """
    meta = file_meta(path)
    if path.endswith(".gz"):
        if incremental and saved and not cursor_stale(saved, meta):
            meta["offset"] = meta["size"]
            meta["skip"] = True
            return 0, meta
        meta["offset"] = 0
        return 0, meta
    if incremental and saved and not cursor_stale(saved, meta):
        off = int(saved.get("offset") or 0)
        meta["offset"] = off
        return off, meta
    if first_run_seek and parse_ts is not None and since_epoch is not None:
        off = seek_to_window(path, since_epoch, parse_ts, lookbehind_sec=lookbehind_sec)
        meta["offset"] = off
        return off, meta
    meta["offset"] = 0
    return 0, meta


def finish_cursor(path: str, meta: dict, offset=None, complete: bool = False) -> dict:
    """Refresh size/inode; record the last-read offset (or EOF if complete)."""
    try:
        m = file_meta(path)
    except OSError:
        m = {k: meta.get(k) for k in ("inode", "dev", "size") if k in meta}
    if path.endswith(".gz"):
        # Mid-file gzip offsets are decompressed positions and not reused.
        # Only skip the file next time when this pass consumed it fully.
        if complete:
            m["offset"] = m.get("size", 0)
        else:
            m["offset"] = 0
        return m
    if offset is not None:
        m["offset"] = int(offset)
    else:
        m["offset"] = m.get("size", meta.get("size", 0))
    return m


def gzip_mtime_older(path: str, since_epoch: float, slack: float = 3600) -> bool:
    try:
        return os.path.getmtime(path) < (since_epoch - slack)
    except OSError:
        return False
