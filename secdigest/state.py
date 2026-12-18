"""Small persisted JSON state (baselines, seen IPs, alert cooldowns). Atomic writes + lock."""
from __future__ import annotations

import fcntl
import json
import os
import tempfile
from contextlib import contextmanager
from pathlib import Path


class StateStore:
    def __init__(self, state_dir: str, name: str):
        self.dir = Path(state_dir)
        self.path = self.dir / f"{name}.json"
        self.lock_path = self.dir / f"{name}.lock"

    @contextmanager
    def locked(self):
        self.dir.mkdir(parents=True, exist_ok=True)
        with open(self.lock_path, "a+") as lf:
            fcntl.flock(lf, fcntl.LOCK_EX)
            try:
                yield
            finally:
                fcntl.flock(lf, fcntl.LOCK_UN)

    def load(self) -> dict:
        try:
            with open(self.path, encoding="utf-8") as fh:
                data = json.load(fh)
            return data if isinstance(data, dict) else {}
        except FileNotFoundError:
            return {}
        except (ValueError, OSError):
            # Corrupt state: keep a copy for inspection, start fresh (report-only tool).
            try:
                os.replace(self.path, str(self.path) + ".corrupt")
            except OSError:
                pass
            return {}

    def save(self, data: dict) -> None:
        self.dir.mkdir(parents=True, exist_ok=True)
        fd, tmp = tempfile.mkstemp(dir=self.dir, prefix=self.path.name, suffix=".tmp")
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(data, fh, sort_keys=True, separators=(",", ":"))
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, self.path)


RUN_LOCK_NAME = "secdigest.lock"


@contextmanager
def try_run_lock(state_dir: str):
    """Non-blocking exclusive lock shared by digest and alert. Yields False if busy."""
    d = Path(state_dir)
    d.mkdir(parents=True, exist_ok=True)
    path = d / RUN_LOCK_NAME
    lf = open(path, "a+")
    try:
        fcntl.flock(lf, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        lf.close()
        yield False
        return
    try:
        yield True
    finally:
        try:
            fcntl.flock(lf, fcntl.LOCK_UN)
        finally:
            lf.close()
