"""Load and window events from all configured inputs.

The digest/alert CLI path uses `process_window`, which streams each line into
bounded counters and detectors and never materializes the full event lists.
`load_events` still returns in-memory lists for tests and debugging.
"""
from __future__ import annotations

from collections import Counter
from datetime import datetime, timedelta, timezone
from zoneinfo import ZoneInfo


from . import parsers, tailio
from .aggregate import EventAccumulator, section_limit
from .segments import SegmentMap


def source_path_lines(paths, stats, *, cursors=None, cursors_out=None, incremental=False,
                      first_run_seek=False, since_epoch=None, parse_ts=None,
                      lookbehind_sec=0.0, tracer=None, phase="", min_mtime: float | None = None):
    """Yield ``(path, line_iterator)`` honouring incremental cursors, file-age filter, and first-run seek."""
    cursors = cursors or {}
    for path in parsers.expand_paths(paths, min_mtime=min_mtime):
        saved = cursors.get(path)
        try:
            meta_now = tailio.file_meta(path)
        except OSError:
            continue
        if (path.endswith(".gz") and first_run_seek and since_epoch is not None
                and tailio.gzip_mtime_older(path, since_epoch)
                and (not saved or tailio.cursor_stale(saved, meta_now))):
            if cursors_out is not None:
                cursors_out[path] = tailio.finish_cursor(path, meta_now, complete=True)
            continue
        start, meta = tailio.resolve_start(
            path, saved, incremental=incremental, first_run_seek=first_run_seek,
            since_epoch=since_epoch, parse_ts=parse_ts, lookbehind_sec=lookbehind_sec)
        if meta.get("skip"):
            if cursors_out is not None:
                cursors_out[path] = meta
            continue
        if incremental and lookbehind_sec > 0 and start > 0 and parse_ts is not None:
            start = tailio.rewind_lookbehind(path, start, lookbehind_sec, parse_ts)

        def lines(path=path, start=start, meta=meta):
            reader = tailio.BoundedReader(path, start_offset=start, stats=stats,
                                          tracer=tracer, phase=phase)
            try:
                yield from reader
            finally:
                if cursors_out is not None:
                    cursors_out[path] = tailio.finish_cursor(
                        path, meta, offset=reader.offset, complete=reader.complete)
                tailio.malloc_trim()

        yield path, lines()


def _window(now: datetime, window: timedelta):
    since = now - window
    slack = now + timedelta(minutes=5)

    def in_window(ev):
        return ev["ts"] is not None and since <= ev["ts"] <= slack

    def ts_in_window(ts):
        return ts is not None and since <= ts <= slack

    return since, slack, in_window, ts_in_window


def iter_parsed(cfg: dict, now: datetime, window: timedelta):
    """Yield ``("fw"|"eve"|"dns", ev)`` for in-window events, streaming line by line."""
    g, inp = cfg["general"], cfg["inputs"]
    tz = ZoneInfo(g.get("log_timezone") or g["timezone"])
    since, slack, in_window, ts_in_window = _window(now, window)
    stats: Counter = Counter()
    limit = int(g["max_events_per_source"])
    kept = {"fw": 0, "eve": 0, "dns": 0}

    for ev in parsers.parse_filterlog(inp["filterlog"], now, tz, stats, limit):
        if not in_window(ev):
            continue
        yield "fw", ev, stats
        kept["fw"] += 1
        if kept["fw"] >= limit:
            stats["filterlog_truncated"] += 1
            break

    for ev in parsers.parse_eve(inp["suricata_eve"], stats, limit):
        if not in_window(ev):
            continue
        yield "eve", ev, stats
        kept["eve"] += 1
        if kept["eve"] >= limit:
            stats["eve_truncated"] += 1
            break

    dns_any = False
    for ev in parsers.parse_pihole_log(inp["pihole_log"], now, tz, stats, limit):
        if not in_window(ev):
            continue
        dns_any = True
        yield "dns", ev, stats
        kept["dns"] += 1
        if kept["dns"] >= limit:
            stats["pihole_truncated"] += 1
            break
    if not dns_any and inp.get("pihole_ftl_db"):
        for ev in parsers.parse_pihole_db(inp["pihole_ftl_db"], since, inp["pihole_blocked_status"],
                                          stats, limit):
            if not in_window(ev):
                continue
            yield "dns", ev, stats
            kept["dns"] += 1
            if kept["dns"] >= limit:
                stats["pihole_truncated"] += 1
                break

    sources = {
        "filterlog": bool(parsers.expand_paths(inp["filterlog"])),
        "suricata_eve": bool(parsers.expand_paths(inp["suricata_eve"])),
        "pihole": bool(parsers.expand_paths(inp["pihole_log"])) or stats["pihole_db_rows"] > 0,
    }
    # Final source/stat snapshot is also attached to the last yield? Callers read
    # stats/sources after exhausting the iterator via the mutable stats dict.
    yield "_meta", {"stats": stats, "sources": sources, "since": since, "now": now, "kept": kept}, stats


def load_events(cfg: dict, now: datetime, window: timedelta) -> dict:
    """Materialize in-window events into lists. Fine for tests; digest/alert avoid this."""
    fw, eve, dns = [], [], []
    meta = {"stats": Counter(), "sources": {}, "since": now - window, "now": now}
    for kind, ev, stats in iter_parsed(cfg, now, window):
        if kind == "fw":
            fw.append(ev)
        elif kind == "eve":
            eve.append(ev)
        elif kind == "dns":
            dns.append(ev)
        elif kind == "_meta":
            meta = ev
    return {"fw": fw, "eve": eve, "dns": dns, "stats": meta["stats"], "sources": meta["sources"],
            "since": meta["since"], "now": meta["now"]}


def process_window(cfg: dict, now: datetime, window: timedelta, state: dict | None = None,
                   include_baseline: bool = True, update_state: bool = True, geo=None,
                   collect_lists: bool = False, *, incremental: bool = False,
                   cursors: dict | None = None, first_run_seek: bool = False,
                   mem_trace=None) -> dict:
    """Stream inputs into bounded aggregate counters and detectors.

    Returns a dict with findings, aggregate, refs, stats, sources, and a Counter of
    newly observed external IPs for update_seen. Raw event lists are omitted unless
    collect_lists=True (tests).
    """
    import json
    from .detectors import (IotBaselineTracker, PolicyDnsTracker, ScanTracker,
                            detect_segment_alerts, HIGH, LOW, MEDIUM)
    from .parsers import (event_type_hint, expand_paths, parse_eve_line, parse_filterlog,
                          parse_pihole_db, parse_pihole_log, _parse_eve_light_flow_or_tls,
                          _looks_like_ip, extract_compact_addrs, _json_int_field,
                          eve_line_epoch, syslog_line_epoch)
    from .util import is_noise_dst, is_private, is_public_unicast, parse_iso, parse_iso_epoch

    g, inp = cfg["general"], cfg["inputs"]
    tz = ZoneInfo(g.get("log_timezone") or g["timezone"])
    since, slack, in_window, ts_in_window = _window(now, window)
    stats: Counter = Counter()
    limit = int(g["max_events_per_source"])
    kept = {"fw": 0, "eve": 0, "dns": 0}

    segmap = SegmentMap(cfg["segments"])
    det = cfg.get("detectors") or {}
    watched_alert = set((det.get("segment_alerts") or {}).get("segments") or [])
    watched_scan = set((det.get("scan") or {}).get("source_segments") or [])
    watched_iot = set((det.get("iot_baseline") or {}).get("segments") or [])
    watched_flow = watched_scan | watched_iot
    watched_prefixes = segmap.v4_dotted_prefixes(watched_flow)
    iot_prefixes = segmap.v4_dotted_prefixes(watched_iot)
    since_e, slack_e = since.timestamp(), slack.timestamp()
    scan_tracker = ScanTracker(cfg, segmap)
    iot_tracker = IotBaselineTracker(cfg, segmap, geo=geo)
    policy_tracker = PolicyDnsTracker(cfg, segmap)
    alert_eve = []
    acc = EventAccumulator(cfg, segmap, since, now)
    lists = {"fw": [], "eve": [], "dns": []} if collect_lists else None
    tracer = mem_trace if mem_trace is not None else tailio.MemTracer(False)
    cursors_in = dict(cursors or {})
    cursors_out: dict = {}
    since_e_seek = since.timestamp()
    max_age_h = float(inp.get('max_file_age_hours') or 0)
    min_mtime = (now.timestamp() - max_age_h * 3600.0) if (max_age_h > 0 and not incremental) else None

    def _fw_ts(line, _now=now, _tz=tz):
        return syslog_line_epoch(line, _now, _tz)

    for ev in parse_filterlog(
            inp["filterlog"], now, tz, stats, limit,
            path_lines=source_path_lines(
                inp["filterlog"], stats, cursors=cursors_in, cursors_out=cursors_out,
                incremental=incremental, first_run_seek=first_run_seek,
                since_epoch=since_e_seek, parse_ts=_fw_ts,
                lookbehind_sec=(tailio.PIHOLE_LOOKBEHIND_SEC if incremental else 0),
                tracer=tracer, phase="filterlog", min_mtime=min_mtime)):
        if not in_window(ev):
            continue
        acc.feed("fw", ev)
        scan_tracker.feed(ev)
        iot_tracker.feed(ev)
        if lists is not None:
            lists["fw"].append(ev)
        kept["fw"] += 1
        if kept["fw"] >= limit:
            stats["filterlog_truncated"] += 1
            break

    n_eve = 0
    eve_truncated = False
    for path, lines in source_path_lines(
            inp["suricata_eve"], stats, cursors=cursors_in, cursors_out=cursors_out,
            incremental=incremental, first_run_seek=first_run_seek,
            since_epoch=since_e_seek, parse_ts=eve_line_epoch, lookbehind_sec=0,
            tracer=tracer, phase="eve", min_mtime=min_mtime):
        if eve_truncated:
            break
        for line in lines:
            if not line:
                continue
            et = event_type_hint(line)
            if et is not None and et not in ("alert", "dns", "flow", "tls", "netflow"):
                stats["eve_other"] += 1
                continue
            if et in ("flow", "tls", "netflow"):
                ts_s, src_s, dst_s = extract_compact_addrs(line)
                # Compact dotted IPv4 is already a literal; skip parse_ip / split_v4.
                if src_s and dst_s and src_s.count(".") == 3 and dst_s.count(".") == 3:
                    src, dst = src_s, dst_s
                else:
                    src = _looks_like_ip(src_s)
                    dst = _looks_like_ip(dst_s)
                epoch = parse_iso_epoch(ts_s) if ts_s else None
                if epoch is None and ts_s:
                    ts_fallback = parse_iso(ts_s)
                    epoch = ts_fallback.timestamp() if ts_fallback is not None else None
                    ts = ts_fallback
                else:
                    ts = None  # built later only if a detector needs the event
                if epoch is None or src is None or dst is None:
                    # Unusual formatting: fall back to the full light/json parser.
                    ev = parse_eve_line(line)
                    if ev is None:
                        stats["eve_malformed"] += 1
                        continue
                    if ev.get("event_type") == "other":
                        stats["eve_other"] += 1
                        continue
                    stats[f"eve_{ev['event_type']}"] += 1
                    n_eve += 1
                    if n_eve >= limit:
                        stats["eve_truncated"] += 1
                        eve_truncated = True
                        break
                    if not in_window(ev):
                        continue
                    acc.feed("eve", ev)
                    if ev["event_type"] == "flow":
                        scan_tracker.feed(ev)
                        iot_tracker.feed(ev)
                    elif ev["event_type"] == "alert":
                        if (segmap.segment_of(ev["src_ip"]) in watched_alert
                                or segmap.segment_of(ev["dst_ip"]) in watched_alert):
                            alert_eve.append(ev)
                    if lists is not None:
                        lists["eve"].append(ev)
                    kept["eve"] += 1
                    if kept["eve"] >= limit:
                        stats["eve_truncated"] += 1
                        eve_truncated = True
                        break
                    continue
                kind = "flow" if et == "netflow" else et
                stats[f"eve_{kind}"] += 1
                n_eve += 1
                if n_eve >= limit:
                    stats["eve_truncated"] += 1
                    eve_truncated = True
                    break
                if not (since_e <= epoch <= slack_e):
                    continue
                kept["eve"] += 1
                src_watched = bool(watched_prefixes) and src.startswith(watched_prefixes)
                src_iot = bool(iot_prefixes) and src.startswith(iot_prefixes)
                if kind == "flow":
                    acc.note_flow_ips(src, dst)
                    # Scan only needs internal unicast dests; IoT baseline only
                    # needs public dests from IoT sources. Restricted/trusted outbound
                    # and multicast are counted above and then skipped.
                    dest_priv = is_private(dst)
                    need_scan = src_watched and dest_priv and not is_noise_dst(dst)
                    need_iot = src_iot and (not dest_priv) and is_public_unicast(dst)
                    if need_scan or need_iot or lists is not None:
                        dport = _json_int_field(line, "dest_port")
                        if need_scan:
                            scan_tracker.feed({
                                "source": "suricata", "event_type": "flow", "ts": epoch,
                                "src_ip": src, "dst_ip": dst, "dport": dport, "action": None,
                            })
                        if need_iot:
                            b1 = _json_int_field(line, "bytes_toserver") or 0
                            b2 = _json_int_field(line, "bytes_toclient") or 0
                            iot_tracker.feed_simple(src, dst, dport, b1 + b2)
                        if lists is not None:
                            if ts is None:
                                ts = datetime.fromtimestamp(epoch, timezone.utc)
                            ev = _parse_eve_light_flow_or_tls(line, et, ts=ts, src=src, dst=dst)
                            if ev:
                                lists["eve"].append(ev)
                else:
                    acc.note_tls_ips(src, dst)
                    if lists is not None:
                        if ts is None:
                            ts = datetime.fromtimestamp(epoch, timezone.utc)
                        ev = _parse_eve_light_flow_or_tls(line, et, ts=ts, src=src, dst=dst)
                        if ev:
                            lists["eve"].append(ev)
                if kept["eve"] >= limit:
                    stats["eve_truncated"] += 1
                    eve_truncated = True
                    break
                continue

            ev = parse_eve_line(line)
            if ev is None:
                stats["eve_malformed"] += 1
                continue
            if ev["event_type"] == "other":
                stats["eve_other"] += 1
                continue
            stats[f"eve_{ev['event_type']}"] += 1
            n_eve += 1
            if n_eve >= limit:
                stats["eve_truncated"] += 1
                eve_truncated = True
                break
            if not in_window(ev):
                continue
            acc.feed("eve", ev)
            if ev["event_type"] == "flow":
                scan_tracker.feed(ev)
                iot_tracker.feed(ev)
            elif ev["event_type"] == "alert":
                if (segmap.segment_of(ev["src_ip"]) in watched_alert
                        or segmap.segment_of(ev["dst_ip"]) in watched_alert):
                    alert_eve.append(ev)
            if lists is not None:
                lists["eve"].append(ev)
            kept["eve"] += 1
            if kept["eve"] >= limit:
                stats["eve_truncated"] += 1
                eve_truncated = True
                break

        try:
            lines.close()
        except Exception:
            pass
    dns_any = False
    for ev in parse_pihole_log(
            inp["pihole_log"], now, tz, stats, limit,
            path_lines=source_path_lines(
                inp["pihole_log"], stats, cursors=cursors_in, cursors_out=cursors_out,
                incremental=incremental, first_run_seek=first_run_seek,
                since_epoch=since_e_seek, parse_ts=_fw_ts,
                lookbehind_sec=(tailio.PIHOLE_LOOKBEHIND_SEC if incremental else 0),
                tracer=tracer, phase="pihole", min_mtime=min_mtime)):
        if not in_window(ev):
            continue
        dns_any = True
        acc.feed("dns", ev)
        policy_tracker.feed(ev)
        if lists is not None:
            lists["dns"].append(ev)
        kept["dns"] += 1
        if kept["dns"] >= limit:
            stats["pihole_truncated"] += 1
            break
    if not dns_any and inp.get("pihole_ftl_db"):
        for ev in parse_pihole_db(inp["pihole_ftl_db"], since, inp["pihole_blocked_status"],
                                  stats, limit):
            if not in_window(ev):
                continue
            acc.feed("dns", ev)
            policy_tracker.feed(ev)
            if lists is not None:
                lists["dns"].append(ev)
            kept["dns"] += 1
            if kept["dns"] >= limit:
                stats["pihole_truncated"] += 1
                break

    sources = {
        "filterlog": bool(expand_paths(inp["filterlog"])),
        "suricata_eve": bool(expand_paths(inp["suricata_eve"])),
        "pihole": bool(expand_paths(inp["pihole_log"])) or stats["pihole_db_rows"] > 0,
    }
    acc.since, acc.now = since, now
    acc.sources, acc.stats = sources, stats
    stats["scan_overflow_events"] = sum(st.n_overflow for st in scan_tracker.sources.values())
    stats["scan_overflow_sources"] = scan_tracker.overflow_sources
    stats["scan_unique_overflow"] = sum(st.n_unique_overflow for st in scan_tracker.sources.values())
    stats["iot_overflow_devices"] = iot_tracker.overflow_devices
    stats["policy_dns_overflow_groups"] = policy_tracker.overflow_groups
    stats["seen_external_overflow"] = acc._seen_overflow

    findings = []
    findings += scan_tracker.finish()
    findings += detect_segment_alerts(alert_eve, segmap, cfg)
    findings += policy_tracker.finish()
    if include_baseline and state is not None:
        findings += iot_tracker.finish(state, now, update=update_state)
    order = {HIGH: 0, MEDIUM: 1, LOW: 2}
    findings.sort(key=lambda x: (order[x["severity"]], x["detector"], x["device"]))

    seen_before = dict((state or {}).get("seen_external", {}))
    max_chars = int(cfg["general"]["max_aggregate_chars"])
    top_n = section_limit(cfg)
    det_detail = True
    while True:
        agg, refs = acc.finalize(findings, seen_before, top_n, 2, det_detail)
        size = len(json.dumps(agg, default=str))
        if size <= max_chars or (top_n <= 2 and not det_detail):
            agg["truncated_to_top_n"] = top_n
            break
        if det_detail and top_n <= 5:
            det_detail = False
        else:
            top_n = max(2, top_n // 2) if top_n > 2 else top_n
            if top_n == 2:
                det_detail = False

    out = {"findings": findings, "aggregate": agg, "refs": refs, "stats": stats,
           "sources": sources, "since": since, "now": now,
           "new_external": acc.candidate_counter(), "segmap": segmap,
           "cursors": cursors_out, "mem_peak_kib": tracer.peak_kib}
    if lists is not None:
        out["events"] = {"fw": lists["fw"], "eve": lists["eve"], "dns": lists["dns"],
                         "stats": stats, "sources": sources,
                         "since": since, "now": now}
    return out
