"""Incremental alert cursors, long-line skip, and skip-if-locked (v1.0.4)."""
from __future__ import annotations

import io
import json
import os
import signal
import time
from collections import Counter
from datetime import datetime, timedelta, timezone
from pathlib import Path
from zoneinfo import ZoneInfo

import make_fixtures as mf
import pytest

from secdigest import cli, parsers, tailio, telegram
from secdigest.collect import process_window
from secdigest.state import try_run_lock

ET = ZoneInfo("UTC")
ENV = {"TELEGRAM_BOT_TOKEN": "123456:SYNTHETIC-TOKEN-DO-NOT-PRINT", "TELEGRAM_CHAT_ID": "-1001"}


def _ts(dt: datetime) -> str:
    return dt.astimezone(ET).strftime("%Y-%m-%dT%H:%M:%S.%f%z")


def _flow(dt, src="10.20.30.50", dst="10.20.10.20", dport=80):
    return json.dumps({
        "timestamp": _ts(dt), "event_type": "flow",
        "src_ip": src, "src_port": 40000, "dest_ip": dst, "dest_port": dport, "proto": "TCP",
        "flow": {"bytes_toserver": 10, "bytes_toclient": 10, "state": "closed"},
    })


def _alert(dt, src="10.20.30.50", dst="45.67.89.10", sid=2999001):
    return json.dumps({
        "timestamp": _ts(dt), "event_type": "alert", "in_iface": "eth1.30",
        "src_ip": src, "src_port": 51000, "dest_ip": dst, "dest_port": 4444, "proto": "TCP",
        "alert": {"action": "allowed", "signature_id": sid, "severity": 1,
                  "signature": "ET MALWARE Synthetic Win32 CnC Beacon",
                  "category": "A Network Trojan was detected"},
    })


class Args:
    def __init__(self, **kw):
        self.now = mf.NOW.isoformat()
        self.dry_run = False
        self.no_llm = True
        self.output_json = None
        self.parse_only = False
        self.mem_trace = False
        self.__dict__.update(kw)


class FakeResp(io.BytesIO):
    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


def tg_ok(sent, message_id=42):
    def _open(req, timeout=None):
        sent.append(req)
        return FakeResp(json.dumps({"ok": True, "result": {"message_id": message_id}}).encode())
    return _open


def _write_eve(cfg, text: str, name="eve.json"):
    path = Path(cfg["inputs"]["suricata_eve"][0])
    path.write_text(text if text.endswith("\n") or text == "" else text + "\n")
    return path


def test_first_run_seeks_near_alert_window(cfg, now):
    old = now - timedelta(hours=12)
    recent = now - timedelta(minutes=5)
    lines = [_flow(old + timedelta(seconds=i), dport=1000 + (i % 50)) for i in range(4000)]
    lines += [_flow(recent, dport=2000 + i) for i in range(8)]
    path = _write_eve(cfg, "\n".join(lines) + "\n")
    result = process_window(cfg, now, timedelta(minutes=15), state=None, include_baseline=False,
                            incremental=True, cursors={}, first_run_seek=True)
    # Old flows must not be fully consumed; the window only has the 8 recent ones.
    assert result["stats"]["eve_flow"] <= 20
    assert result["stats"]["eve_flow"] >= 8
    cur = result["cursors"][str(path)]
    assert cur["offset"] == path.stat().st_size
    assert cur["inode"] == path.stat().st_ino


def test_second_run_reads_only_appended_lines(cfg, now):
    t0 = now - timedelta(minutes=10)
    path = _write_eve(cfg, "\n".join(_flow(t0, dport=80 + i) for i in range(20)) + "\n")
    r1 = process_window(cfg, now, timedelta(minutes=15), state=None, include_baseline=False,
                        incremental=True, cursors={}, first_run_seek=True)
    assert r1["stats"]["eve_flow"] == 20
    cursors = r1["cursors"]
    # Append two more in-window flows after the saved offset.
    with path.open("a") as fh:
        fh.write(_flow(now - timedelta(minutes=1), dport=65000) + "\n")
        fh.write(_flow(now - timedelta(seconds=30), dport=65001) + "\n")
    r2 = process_window(cfg, now, timedelta(minutes=15), state=None, include_baseline=False,
                        incremental=True, cursors=cursors, first_run_seek=True)
    assert r2["stats"]["eve_flow"] == 2
    assert r2["cursors"][str(path)]["offset"] == path.stat().st_size


def test_rotation_restarts_at_zero(cfg, now):
    t = now - timedelta(minutes=5)
    path = _write_eve(cfg, _flow(t, dport=1) + "\n")
    r1 = process_window(cfg, now, timedelta(minutes=15), state=None, include_baseline=False,
                        incremental=True, cursors={}, first_run_seek=True)
    old_inode = r1["cursors"][str(path)]["inode"]
    path.unlink()
    # Occupy the recycled inode so the replacement is guaranteed a new one.
    occupier = path.with_name("occupier")
    occupier.write_text("x")
    path.write_text(_flow(t, dport=2) + "\n" + _flow(t, dport=3) + "\n")
    occupier.unlink(missing_ok=True)
    assert path.stat().st_ino != old_inode
    r2 = process_window(cfg, now, timedelta(minutes=15), state=None, include_baseline=False,
                        incremental=True, cursors=r1["cursors"], first_run_seek=True)
    assert r2["stats"]["eve_flow"] == 2
    assert r2["cursors"][str(path)]["inode"] == path.stat().st_ino


def test_truncation_restarts_at_zero(cfg, now):
    t = now - timedelta(minutes=5)
    # Same path, same inode, smaller size (truncate in place).
    path = _write_eve(cfg, "\n".join(_flow(t, dport=10 + i) for i in range(30)) + "\n")
    r1 = process_window(cfg, now, timedelta(minutes=15), state=None, include_baseline=False,
                        incremental=True, cursors={}, first_run_seek=True)
    assert r1["stats"]["eve_flow"] == 30
    inode = path.stat().st_ino
    path.write_text(_flow(t, dport=99) + "\n")
    assert path.stat().st_ino == inode
    assert path.stat().st_size < r1["cursors"][str(path)]["size"]
    r2 = process_window(cfg, now, timedelta(minutes=15), state=None, include_baseline=False,
                        incremental=True, cursors=r1["cursors"], first_run_seek=True)
    assert r2["stats"]["eve_flow"] == 1


def test_long_lines_are_skipped_without_slurp(cfg, now, tmp_path):
    t = now - timedelta(minutes=5)
    pad = "x" * (128 * 1024)
    stats_line = json.dumps({"timestamp": _ts(t), "event_type": "stats", "stats": {"pad": pad}})
    fileinfo = json.dumps({"timestamp": _ts(t), "event_type": "fileinfo",
                           "src_ip": "10.20.10.20", "dest_ip": "23.45.67.89", "pad": "y" * 4096})
    anomaly = json.dumps({"timestamp": _ts(t), "event_type": "anomaly", "src_ip": "10.20.10.20"})
    # Overlong alert: event_type is at the start so the prefix is inspectable, but
    # the line itself must be counted as too long and never fully loaded.
    long_alert = _alert(t)[:-1] + ', "payload": "' + pad + '"}'
    short = _flow(t, dport=443)
    assert len(stats_line) > parsers.MAX_LINE
    assert len(long_alert) > parsers.MAX_LINE
    path = _write_eve(cfg, "\n".join([stats_line, fileinfo, anomaly, long_alert, short]) + "\n")
    # Direct reader never yields a string longer than MAX_LINE.
    n_long = 0
    for line in tailio.iter_bounded_lines(str(path), stats=Counter()):
        assert len(line.encode("utf-8")) <= parsers.MAX_LINE
        n_long += 1
    st = Counter()
    result = process_window(cfg, now, timedelta(hours=24), state=None, include_baseline=False)
    assert result["stats"]["line_too_long"] >= 2
    assert result["stats"]["eve_flow"] == 1
    assert result["stats"]["eve_other"] >= 2  # stats + anomaly (fileinfo too)
    # The short flow after the huge lines is still reached.


def test_cmd_alert_persists_cursors_and_skips_save_on_telegram_failure(cfg, now, capsys):
    t = now - timedelta(minutes=5)
    # In-window HIGH suricata alert so a send is attempted.
    _write_eve(cfg, _alert(t) + "\n")
    # empty other inputs so we only care about eve cursors
    Path(cfg["inputs"]["filterlog"][0]).write_text("")
    Path(cfg["inputs"]["pihole_log"][0]).write_text("")

    def err(req, timeout=None):
        raise telegram.urllib.error.URLError("down") if False else (_ for _ in ()).throw(
            __import__("urllib.error").URLError("down"))

    import urllib.error
    def boom(req, timeout=None):
        raise urllib.error.URLError("down")

    rc = cli.cmd_alert(cfg, Args(), tg_opener=boom, environ=ENV, out=io.StringIO())
    assert rc == 3
    st_path = Path(cfg["general"]["state_dir"], "alert_state.json")
    assert not st_path.exists()

    sent = []
    rc = cli.cmd_alert(cfg, Args(), tg_opener=tg_ok(sent), environ=ENV, out=io.StringIO())
    assert rc == 0 and sent
    err = capsys.readouterr().err
    assert "telegram ok=true message_id=42" in err
    assert "secdigest-run cmd=alert" in err
    assert ENV["TELEGRAM_BOT_TOKEN"] not in err
    assert ENV["TELEGRAM_CHAT_ID"] not in err
    st = json.loads(st_path.read_text())
    assert "input_cursors" in st
    eve = Path(cfg["inputs"]["suricata_eve"][0])
    cur = st["input_cursors"][str(eve)]
    assert cur["offset"] == eve.stat().st_size


def test_parse_only_and_mem_trace(cfg, capsys):
    rc = cli.cmd_digest(cfg, Args(parse_only=True, mem_trace=True, no_llm=True),
                        opener=None, tg_opener=None, out=io.StringIO())
    assert rc == 0
    err = capsys.readouterr().err
    assert "secdigest-parse-only" in err
    assert "mode=parse-only" in err
    assert not Path(cfg["general"]["state_dir"], "digest_state.json").exists()


def test_skip_if_locked(cfg, capsys):
    p = Path(cfg["general"]["state_dir"]).parent / "c.json"
    # cfg was produced by load_config from a json path we don't have; write one.
    # Reconstruct a minimal on-disk config: copy from state_dir's sibling via the fixture config
    # The cfg dict is already the loaded config; main() needs a file.
    # Use a throwaway json next to state_dir — load_config expects toml or json.
    import json as _json
    cfg_path = Path(cfg["general"]["state_dir"]).parent / "lockcfg.json"
    # load_config may need the original file format. Write JSON if supported.
    # Tests already use json configs via make_cfg.
    # Find the config by writing one with the same structure as conftest (already loaded).
    # Easier path: use the config file that load_config was given — we don't have it.
    # Serialize cfg? load_config might not accept the resolved dict as toml.
    from secdigest.config import load_config
    # Write a json file in the style of make_cfg — but cfg is already expanded.
    # main() calls load_config; the test conftest wrote tmp_path/config.json.
    state_dir = Path(cfg["general"]["state_dir"])
    cfg_path = state_dir.parent / "config.json"
    if not cfg_path.is_file():
        pytest.skip("origin config.json not found")
    rfd, wfd = os.pipe()
    pid = os.fork()
    if pid == 0:
        os.close(rfd)
        try:
            with try_run_lock(str(state_dir)) as got:
                os.write(wfd, b"1" if got else b"0")
                time.sleep(15)
        finally:
            os._exit(0)
    os.close(wfd)
    assert os.read(rfd, 1) == b"1"
    os.close(rfd)
    try:
        rc = cli.main(["alert", "-c", str(cfg_path), "--dry-run", "--now", mf.NOW.isoformat()])
        err = capsys.readouterr().err
        assert rc == 0
        assert "skipped" in err.lower() and "lock" in err.lower()
    finally:
        os.kill(pid, signal.SIGTERM)
        os.waitpid(pid, 0)
