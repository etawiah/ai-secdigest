"""Command line: `secdigest digest|alert|check-config`.

Report-only. No code path blocks, bans, or changes firewall/WiFi settings.
"""
from __future__ import annotations

import argparse
import json
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

from . import __version__
from .aggregate import seen_cap, update_seen
from .alerting import commit_alerts, plan_alerts
from .collect import process_window
from .config import ConfigError, load_config
from .detectors import HIGH
from .llm import LLMUnavailable, call_ollama
from .parsers import expand_paths
from .render import deterministic_blocks, deterministic_summary, render_alert, render_digest
from .segments import Allowlist, SegmentMap
from .state import StateStore, try_run_lock
from .tailio import MemTracer, vmrss_kib
from .telegram import TelegramError, credentials, send
from .validator import ValidationError, validate_block, validate_output


def _now(arg):
    if not arg:
        return datetime.now(timezone.utc)
    from .util import parse_iso
    dt = parse_iso(arg)
    if dt is None:
        raise SystemExit("--now must be ISO-8601")
    return dt


def digest_mode(status: str, parse_only: bool = False) -> str:
    if parse_only:
        return "parse-only"
    if "validated" in (status or ""):
        return "llm"
    if "disabled" in (status or ""):
        return "disabled"
    return "fallback"


def log_run_summary(*, cmd: str, mode: str = "", high: int = 0, other: int = 0,
                    sent: int = 0, overflow: int = 0, exit_code: int = 0,
                    extra: str = "") -> None:
    parts = [f"secdigest-run cmd={cmd}", f"version={__version__}"]
    if mode:
        parts.append(f"mode={mode}")
    parts.append(f"high={high}")
    if cmd == "digest":
        parts.append(f"other={other}")
    if cmd == "alert":
        parts.append(f"sent={sent}")
        parts.append(f"overflow={overflow}")
    parts.append(f"exit={exit_code}")
    if extra:
        parts.append(extra)
    print(" ".join(parts), file=sys.stderr, flush=True)


def log_parse_only(result: dict, tracer: MemTracer) -> None:
    stats = result.get("stats") or {}
    items = " ".join(f"{k}={v}" for k, v in sorted(stats.items()) if v)
    rss = tracer.peak_kib or vmrss_kib()
    print(f"secdigest-parse-only peak_rss_kib={rss} {items}", file=sys.stderr, flush=True)


def analyse(agg, refs, cfg, segmap, allow, use_llm: bool, opener=None):
    """Return (analysis, status). Falls back to deterministic output on any LLM problem."""
    status = "deterministic only (LLM disabled)"
    if use_llm and cfg["ollama"].get("enabled", True):
        try:
            raw = call_ollama(agg, cfg["ollama"], cfg["validator"], opener=opener,
                              llm_cfg=cfg.get("llm") or {})
            res = validate_output(raw, refs, cfg, allow, segmap)
            return res, f"local model {cfg['ollama']['model']} (validated)"
        except LLMUnavailable:
            status = "local model unavailable - deterministic digest only"
        except ValidationError as e:
            status = f"model output rejected by validator ({e}) - deterministic digest only"
    blocks = []
    for b in deterministic_blocks(agg, refs):
        try:
            validate_block(b["ip_or_domain"], b["evidence_ref"], refs, allow, segmap)
            blocks.append(b)
        except ValidationError:
            pass
    return {"summary": deterministic_summary(agg), "findings": [], "suggested_blocks": blocks,
            "rejected": []}, status


def _tracer(args) -> MemTracer:
    return MemTracer(bool(getattr(args, "mem_trace", False)))


def cmd_digest(cfg, args, opener=None, tg_opener=None, environ=None, out=None) -> int:
    out = out or sys.stdout
    now = _now(args.now)
    parse_only = bool(getattr(args, "parse_only", False))
    tracer = _tracer(args)
    hours = float(cfg["general"]["window_hours"])
    if parse_only:
        result = process_window(cfg, now, timedelta(hours=hours), state=None,
                                include_baseline=False, update_state=False,
                                mem_trace=tracer)
        log_parse_only(result, tracer)
        n_high = sum(1 for f in result["findings"] if f["severity"] == HIGH)
        log_run_summary(cmd="digest", mode="parse-only", high=n_high,
                        other=max(0, len(result["findings"]) - n_high), exit_code=0)
        return 0

    segmap, allow = SegmentMap(cfg["segments"]), Allowlist(cfg["allowlist"])
    store = StateStore(cfg["general"]["state_dir"], "digest_state")
    astore = StateStore(cfg["general"]["state_dir"], "alert_state")
    persist = not args.dry_run
    with store.locked():
        state = store.load()
        result = process_window(cfg, now, timedelta(hours=hours), state,
                                include_baseline=True, update_state=True,
                                mem_trace=tracer)
        agg, refs = result["aggregate"], result["refs"]
        agg["window_hours"] = hours
        update_seen(state, result["new_external"], int(now.timestamp()), cap=seen_cap(cfg))
        analysis, status = analyse(agg, refs, cfg, segmap, allow, use_llm=not args.no_llm, opener=opener)
        overflow = int(astore.load().get("overflow_since_digest", 0))
        text = render_digest(agg, analysis, now, cfg["general"]["timezone"], status,
                             cfg["telegram"]["prefix"], alert_overflow=overflow)
        report = {"version": __version__, "generated": now.isoformat(), "status": status,
                  "aggregate": agg, "analysis": analysis}
        n_high = sum(1 for f in result["findings"] if f["severity"] == HIGH)
        n_other = max(0, len(result["findings"]) - n_high)
        mode = digest_mode(status)
        print(f"digest mode={mode}", file=sys.stderr, flush=True)
        if args.output_json:
            Path(args.output_json).write_text(json.dumps(report, indent=1, default=str))
        if args.dry_run:
            print(text, file=out)
            print(f"\n[dry-run] not sent; state not saved. status: {status}", file=out)
            log_run_summary(cmd="digest", mode=mode, high=n_high, other=n_other, exit_code=0)
            return 0
        try:
            n = send(text, cfg["telegram"], environ=environ, opener=tg_opener)
        except TelegramError as e:
            print(f"error: {e}", file=sys.stderr)
            log_run_summary(cmd="digest", mode=mode, high=n_high, other=n_other, exit_code=3)
            return 3
        if persist:
            store.save(state)
            rep_dir = Path(cfg["general"]["state_dir"]) / "reports"
            rep_dir.mkdir(parents=True, exist_ok=True)
            (rep_dir / f"digest-{now:%Y%m%dT%H%M%SZ}.json").write_text(json.dumps(report, default=str))
            with astore.locked():
                ast = astore.load()
                ast["overflow_since_digest"] = 0
                astore.save(ast)
        print(f"digest sent ({n} message(s)); status: {status}", file=out)
        log_run_summary(cmd="digest", mode=mode, high=n_high, other=n_other, sent=n, exit_code=0)
    return 0


def cmd_alert(cfg, args, tg_opener=None, environ=None, out=None) -> int:
    out = out or sys.stdout
    now = _now(args.now)
    parse_only = bool(getattr(args, "parse_only", False))
    tracer = _tracer(args)
    store = StateStore(cfg["general"]["state_dir"], "alert_state")
    lookback = timedelta(minutes=int(cfg["alert_mode"]["lookback_minutes"]))
    cursors = store.load().get("input_cursors") or {}
    result = process_window(cfg, now, lookback, state=None, include_baseline=False,
                            incremental=True, cursors=cursors, first_run_seek=True,
                            mem_trace=tracer)
    if parse_only:
        log_parse_only(result, tracer)
        n_high = sum(1 for f in result["findings"] if f["severity"] == HIGH)
        log_run_summary(cmd="alert", mode="parse-only", high=n_high, exit_code=0)
        return 0

    high = [f for f in result["findings"] if f["severity"] == HIGH]
    now_ts = int(now.timestamp())
    with store.locked():
        state = store.load()
        plan = plan_alerts(high, state, now_ts, cfg)
        def _save(delivered: bool) -> None:
            st = commit_alerts(plan, state, now_ts, delivered=delivered)
            st["input_cursors"] = result.get("cursors") or {}
            store.save(st)

        if not plan["send"]:
            if not args.dry_run:
                _save(delivered=False)
            print(f"alert: {len(high)} high, {plan['deduped']} deduped, {len(plan['overflow'])} over cap; nothing sent",
                  file=out)
            log_run_summary(cmd="alert", mode="alert", high=len(high), sent=0,
                            overflow=len(plan["overflow"]), exit_code=0)
            return 0
        text = render_alert(plan["send"], plan["overflow"], plan["pending"], now, cfg["general"]["timezone"],
                            cfg["telegram"]["prefix"])
        if args.dry_run:
            print(text, file=out)
            print("\n[dry-run] not sent; state not saved.", file=out)
            log_run_summary(cmd="alert", mode="alert", high=len(high), sent=0,
                            overflow=len(plan["overflow"]), exit_code=0)
            return 0
        try:
            n = send(text, cfg["telegram"], environ=environ, opener=tg_opener)
        except TelegramError as e:
            print(f"error: {e}", file=sys.stderr)
            # Do not save cursors or alert state: detections retry on the next run.
            log_run_summary(cmd="alert", mode="alert", high=len(high), sent=0,
                            overflow=len(plan["overflow"]), exit_code=3)
            return 3
        _save(delivered=True)
        print(f"alert sent: {len(plan['send'])} detection(s), {len(plan['overflow'])} summarized", file=out)
        log_run_summary(cmd="alert", mode="alert", high=len(high), sent=n,
                        overflow=len(plan["overflow"]), exit_code=0)
    return 0


def cmd_check(cfg, args, out=None) -> int:
    out = out or sys.stdout
    inp = cfg["inputs"]
    print(f"secdigest {__version__}", file=out)
    for k in ("filterlog", "suricata_eve", "pihole_log"):
        print(f"input {k}: {len(expand_paths(inp[k]))} file(s) matched", file=out)
    db = inp.get("pihole_ftl_db")
    print(f"input pihole_ftl_db: {'present' if db and Path(db).is_file() else 'absent (optional)'}", file=out)
    print(f"segments: {', '.join(sorted(cfg['segments'])) or 'NONE CONFIGURED'}", file=out)
    for name, p in cfg["detectors"]["policy_dns"].get("categories", {}).items():
        print(f"category list {name}: {'ok' if Path(p).is_file() else 'MISSING'}", file=out)
    try:
        credentials(cfg["telegram"])
        print("telegram credentials: present (values not shown)", file=out)
    except TelegramError as e:
        print(f"telegram credentials: {e}", file=out)
    print(f"ollama: {cfg['ollama']['url']} model {cfg['ollama']['model']} (not contacted)", file=out)
    return 0


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="secdigest", description="Report-only home network security digest")
    ap.add_argument("--version", action="version", version=__version__)
    sub = ap.add_subparsers(dest="cmd", required=True)
    for name in ("digest", "alert", "check-config"):
        p = sub.add_parser(name)
        p.add_argument("--config", "-c", required=True)
        p.add_argument("--now", help="override current time (ISO-8601), for testing/backfill")
        if name in ("digest", "alert"):
            p.add_argument("--dry-run", action="store_true", help="print instead of sending; do not save state")
            p.add_argument("--parse-only", action="store_true",
                           help="parse inputs and print stats; skip LLM, Telegram, and state save")
            p.add_argument("--mem-trace", action="store_true",
                           help="log RSS, phase, source file and line count every 250k lines to stderr")
        if name == "digest":
            p.add_argument("--no-llm", action="store_true", help="deterministic digest only")
            p.add_argument("--output-json", help="also write the full report JSON here")
    args = ap.parse_args(argv)
    try:
        cfg = load_config(args.config)
    except (ConfigError, OSError, ValueError) as e:
        print(f"config error: {e}", file=sys.stderr)
        return 2
    if args.cmd == "check-config":
        return cmd_check(cfg, args)
    with try_run_lock(cfg["general"]["state_dir"]) as got:
        if not got:
            print("secdigest: skipped, another run holds the lock", file=sys.stderr, flush=True)
            return 0
        if args.cmd == "digest":
            return cmd_digest(cfg, args)
        return cmd_alert(cfg, args)


if __name__ == "__main__":
    sys.exit(main())
