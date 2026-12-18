"""Deterministic, tolerant parsers. Every field is treated as untrusted data.

Each parser yields plain dicts and never raises on a malformed line; it counts
it in `stats` instead. Nothing here executes or interprets log content.
"""
from __future__ import annotations

import glob
import json
import os
import re
import sqlite3
from collections import Counter
from datetime import datetime, timezone

from . import tailio
from .util import normalize_domain, parse_bsd_syslog_ts, parse_ip, parse_iso, parse_iso_epoch

MAX_LINE = tailio.MAX_LINE

_ISO_HDR = re.compile(r"^(?:<\d{1,3}>)?(?:1\s+)?(\d{4}-\d{2}-\d{2}T[0-9:.]+(?:Z|[+-]\d{2}:?\d{2})?)\s+(\S+)\s+(.*)$")
_BSD_HDR = re.compile(r"^(?:<\d{1,3}>)?([A-Z][a-z]{2})\s+(\d{1,2})\s+(\d{2}:\d{2}:\d{2})\s+(?:(\S+)\s+)?(.*)$")
_FILTERLOG = re.compile(r"filterlog(?:\[\d+\])?:?\s+(?:\d+\s+-\s+-\s+|-\s+-\s+)?(?P<csv>\d+,.*)$")


def expand_paths(paths, *, min_mtime: float | None = None) -> list[str]:
    if isinstance(paths, str):
        paths = [paths] if paths else []
    out: list[str] = []
    for p in paths or []:
        matches = sorted(glob.glob(os.path.expanduser(p)))
        out.extend(matches if matches else [])
    seen, uniq = set(), []
    for p in out:
        if p not in seen and os.path.isfile(p):
            if min_mtime is not None:
                try:
                    if os.path.getmtime(p) < min_mtime:
                        continue
                except OSError:
                    continue
            seen.add(p)
            uniq.append(p)
    return uniq


def _open_lines(path: str, *, start_offset: int = 0, stats=None, tracer=None, phase: str = ""):
    yield from tailio.iter_bounded_lines(
        path, start_offset=start_offset, max_line=MAX_LINE,
        stats=stats, tracer=tracer, phase=phase)


def _syslog_ts(line: str, now: datetime, tz):
    m = _ISO_HDR.match(line)
    if m:
        return parse_iso(m.group(1))
    m = _BSD_HDR.match(line)
    if m:
        return parse_bsd_syslog_ts(m.group(1), m.group(2), m.group(3), now, tz)
    return None


def syslog_line_epoch(line: str, now: datetime, tz):
    """Epoch seconds from a syslog header, or None. Used for incremental seeks."""
    dt = _syslog_ts(line, now, tz)
    return dt.timestamp() if dt is not None else None


def eve_line_epoch(line: str):
    """Epoch seconds from a compact eve timestamp field, or None."""
    ts = _quoted_after(line, '"timestamp":"') or _quick_str(line, "timestamp")
    return parse_iso_epoch(ts) if ts else None


def _int(v):
    try:
        return int(v)
    except (TypeError, ValueError):
        return None


def event_type_hint(line: str):
    """Cheap substring probe for Suricata event_type. Avoids json.loads."""
    p = line.find('"event_type":"')
    if p >= 0:
        a = p + 14
        b = line.find('"', a)
        return line[a:b] if b > a else None
    p = line.find('"event_type": "')
    if p >= 0:
        a = p + 15
        b = line.find('"', a)
        return line[a:b] if b > a else None
    return None


def _quick_str(line: str, key: str):
    """Prefer compact \"key\":\"value\" extraction; fall back to the spaced parser."""
    needle = '"' + key + '":"'
    i = line.find(needle)
    if i >= 0:
        j = i + len(needle)
        k = line.find('"', j)
        if k >= j:
            return line[j:k]
    return _json_string_field(line, key)



def _quoted_after(line: str, needle: str):
    i = line.find(needle)
    if i < 0:
        return None
    j = i + len(needle)
    k = line.find('"', j)
    return line[j:k] if k >= j else None


def extract_compact_addrs(line: str):
    """Pull timestamp, src_ip, dest_ip from compact Suricata JSON. None if absent."""
    ts = _quoted_after(line, '"timestamp":"') or _quick_str(line, "timestamp")
    src = _quoted_after(line, '"src_ip":"') or _quick_str(line, "src_ip")
    dst = _quoted_after(line, '"dest_ip":"') or _quick_str(line, "dest_ip")
    return ts, src, dst


# --------------------------------------------------------------------------- pfSense
def parse_filterlog_line(line: str, now: datetime, tz):
    m = _FILTERLOG.search(line)
    if not m:
        return None
    f = m.group("csv").split(",")
    if len(f) < 9:
        return None
    ev = {
        "source": "filterlog",
        "ts": _syslog_ts(line, now, tz),
        "rule": f[0], "iface": f[4], "reason": f[5], "action": f[6].lower(), "dir": f[7],
    }
    ver = f[8]
    try:
        if ver == "4":
            ev["proto"] = f[16].lower()
            src, dst = f[18], f[19]
            ports = (f[20], f[21]) if ev["proto"] in ("tcp", "udp") and len(f) > 21 else (None, None)
        elif ver == "6":
            ev["proto"] = f[12].lower()
            src, dst = f[15], f[16]
            ports = (f[17], f[18]) if ev["proto"] in ("tcp", "udp") and len(f) > 18 else (None, None)
        else:
            return None
    except IndexError:
        return None
    s, d = parse_ip(src), parse_ip(dst)
    if s is None or d is None or ev["action"] not in ("pass", "block", "reject", "match"):
        return None
    ev.update(src_ip=str(s), dst_ip=str(d), sport=_int(ports[0]), dport=_int(ports[1]))
    return ev


def parse_filterlog(paths, now, tz, stats: Counter, limit: int, path_lines=None):
    n = 0
    items = path_lines if path_lines is not None else (
        (p, _open_lines(p, stats=stats, phase="filterlog")) for p in expand_paths(paths)
    )
    for p, lines in items:
        for line in lines:
            if "filterlog" not in line:
                continue
            ev = parse_filterlog_line(line, now, tz)
            if ev is None or ev["ts"] is None:
                stats["filterlog_malformed"] += 1
                continue
            stats["filterlog_lines"] += 1
            yield ev
            n += 1
            if n >= limit:
                stats["filterlog_truncated"] += 1
                return


# --------------------------------------------------------------------------- Suricata
def _json_string_field(line: str, key: str):
    """Return the first JSON string value for ``key`` without parsing the whole object."""
    pat = '"' + key + '"'
    i = 0
    plen = len(pat)
    while True:
        i = line.find(pat, i)
        if i < 0:
            return None
        j = i + plen
        while j < len(line) and line[j] in " \t":
            j += 1
        if j < len(line) and line[j] == ":":
            j += 1
            while j < len(line) and line[j] in " \t":
                j += 1
            if j < len(line) and line[j] == '"':
                k = j + 1
                while k < len(line):
                    if line[k] == "\\":
                        k += 2
                        continue
                    if line[k] == '"':
                        return line[j + 1:k]
                    k += 1
                return None
            return None
        i = j if j > i else i + 1


def _json_int_field(line: str, key: str):
    pat = '"' + key + '"'
    i = line.find(pat)
    if i < 0:
        return None
    j = i + len(pat)
    while j < len(line) and line[j] in " \t":
        j += 1
    if j >= len(line) or line[j] != ":":
        return None
    j += 1
    while j < len(line) and line[j] in " \t":
        j += 1
    k = j
    if k < len(line) and line[k] == "-":
        k += 1
    if k >= len(line) or not line[k].isdigit():
        return None
    while k < len(line) and line[k].isdigit():
        k += 1
    return _int(line[j:k])


def _looks_like_ip(s):
    from .util import split_v4
    if not s:
        return None
    if split_v4(s) is not None:
        return s
    if ":" in s and len(s) <= 45:
        obj = parse_ip(s)
        return str(obj) if obj is not None else None
    obj = parse_ip(s)
    return str(obj) if obj is not None else None


def _parse_eve_light_flow_or_tls(line: str, et: str, ts=None, src=None, dst=None):
    """Field-extract flow/tls/netflow lines; never materializes certs or unused objects."""
    if ts is None:
        ts = parse_iso(_quick_str(line, "timestamp"))
    if src is None:
        src = _looks_like_ip(_quick_str(line, "src_ip"))
    if dst is None:
        dst = _looks_like_ip(_quick_str(line, "dest_ip"))
    if ts is None or src is None or dst is None:
        return None
    ev = {
        "source": "suricata", "event_type": "flow" if et == "netflow" else et, "ts": ts,
        "src_ip": src, "dst_ip": dst,
        "sport": _json_int_field(line, "src_port"), "dport": _json_int_field(line, "dest_port"),
        "proto": (_quick_str(line, "proto") or "").lower()[:10], "iface": _quick_str(line, "in_iface"),
    }
    if ev["event_type"] == "flow":
        ev["bytes_toserver"] = _json_int_field(line, "bytes_toserver") or _json_int_field(line, "bytes") or 0
        ev["bytes_toclient"] = _json_int_field(line, "bytes_toclient") or 0
        ev["flow_state"] = _json_string_field(line, "state") or ""
    else:
        ev["sni"] = normalize_domain(_json_string_field(line, "sni"))
    return ev


def parse_eve_line(line: str):
    # Cheap type probe: skip stats/http/fileinfo/etc. without json.loads, and parse the
    # high-volume flow/tls records by field extraction so bulky certs never become objects.
    et = event_type_hint(line)
    if et is None:
        et = _json_string_field(line, "event_type")
    if et is not None and et not in ("alert", "dns", "flow", "tls", "netflow"):
        return {"event_type": "other"}
    if et in ("flow", "tls", "netflow"):
        ev = _parse_eve_light_flow_or_tls(line, et)
        if ev is not None:
            return ev
        # fall through to the full parser if a field was escaped/unusual
    try:
        o = json.loads(line)
    except (ValueError, RecursionError):
        return None
    if not isinstance(o, dict):
        return None
    et = o.get("event_type")
    if et not in ("alert", "dns", "flow", "tls", "netflow"):
        return {"event_type": "other"}
    ts = parse_iso(o.get("timestamp"))
    s, d = parse_ip(o.get("src_ip")), parse_ip(o.get("dest_ip"))
    if ts is None or s is None or d is None:
        return None
    ev = {
        "source": "suricata", "event_type": "flow" if et == "netflow" else et, "ts": ts,
        "src_ip": str(s), "dst_ip": str(d),
        "sport": _int(o.get("src_port")), "dport": _int(o.get("dest_port")),
        "proto": str(o.get("proto") or "").lower()[:10], "iface": o.get("in_iface"),
    }
    if et == "alert":
        a = o.get("alert") if isinstance(o.get("alert"), dict) else {}
        ev.update(sid=_int(a.get("signature_id")), signature=str(a.get("signature") or ""),
                  category=str(a.get("category") or ""), severity=_int(a.get("severity")),
                  action=str(a.get("action") or ""))
    elif et == "dns":
        dns = o.get("dns") if isinstance(o.get("dns"), dict) else {}
        q = dns.get("rrname")
        if q is None and isinstance(dns.get("queries"), list) and dns["queries"]:
            q0 = dns["queries"][0]
            q = q0.get("rrname") if isinstance(q0, dict) else None
        ev.update(rrname=normalize_domain(q), dns_type=str(dns.get("type") or ""))
    elif et in ("flow", "netflow"):
        fl = o.get("flow") if isinstance(o.get("flow"), dict) else o.get("netflow") or {}
        if not isinstance(fl, dict):
            fl = {}
        ev.update(bytes_toserver=_int(fl.get("bytes_toserver")) or _int(fl.get("bytes")) or 0,
                  bytes_toclient=_int(fl.get("bytes_toclient")) or 0,
                  flow_state=str(fl.get("state") or ""))
    elif et == "tls":
        tls = o.get("tls") if isinstance(o.get("tls"), dict) else {}
        ev.update(sni=normalize_domain(tls.get("sni")))
    return ev


def parse_eve(paths, stats: Counter, limit: int, path_lines=None):
    n = 0
    items = path_lines if path_lines is not None else (
        (p, _open_lines(p, stats=stats, phase="eve")) for p in expand_paths(paths)
    )
    for p, lines in items:
        for line in lines:
            if not line.strip():
                continue
            ev = parse_eve_line(line)
            if ev is None:
                stats["eve_malformed"] += 1
                continue
            if ev["event_type"] == "other":
                stats["eve_other"] += 1
                continue
            stats[f"eve_{ev['event_type']}"] += 1
            yield ev
            n += 1
            if n >= limit:
                stats["eve_truncated"] += 1
                return


# --------------------------------------------------------------------------- Pi-hole
_DNSMASQ = re.compile(r"dnsmasq\[\d+\]:\s+(?:\d+\s+\S+\s+)?(?P<kind>query\[(?P<qtype>[A-Za-z0-9]+)\]|gravity blocked|regex blocked|regex blacklisted|exactly blacklisted|exactly denied|regex denied|special domain|/etc/pihole/gravity\.db blocked|blacklisted|denied)\s+(?P<domain>\S+)(?:\s+(?:from|is)\s+(?P<tail>\S+))?")


def parse_pihole_log(paths, now, tz, stats: Counter, limit: int, path_lines=None):
    """dnsmasq/FTL query log. A 'blocked/denied' line marks the most recent query for
    the same domain as blocked (dnsmasq logs the client only on the query line).

    Yields events one at a time. Pending query lines are buffered per domain only
    until a later line for that domain arrives, or until timestamps move more than
    60s past them (the attribution window), so the file is never slurped into a list.
    """
    last: dict[str, dict] = {}
    n = 0
    pending_cap = 8192
    pending_overflow = 0
    oldest_ts = None

    def flush_stale(current_ts):
        nonlocal oldest_ts
        if not last or oldest_ts is None or (current_ts - oldest_ts).total_seconds() <= 60:
            return
        stale = [d for d, ev in last.items() if (current_ts - ev["ts"]).total_seconds() > 60]
        for d in stale:
            yield last.pop(d)
        oldest_ts = min((ev["ts"] for ev in last.values()), default=None) if last else None

    def flush_overflow():
        nonlocal pending_overflow
        while len(last) > pending_cap:
            oldest = min(last, key=lambda d: last[d]["ts"])
            pending_overflow += 1
            stats["pihole_pending_overflow"] += 1
            yield last.pop(oldest)

    items = path_lines if path_lines is not None else (
        (p, _open_lines(p, stats=stats, phase="pihole")) for p in expand_paths(paths)
    )
    for p, lines in items:
        for line in lines:
            m = _DNSMASQ.search(line)
            if not m:
                continue
            ts = _syslog_ts(line, now, tz)
            dom = normalize_domain(m.group("domain"))
            if ts is None or dom is None:
                stats["pihole_malformed"] += 1
                continue
            for ev in flush_stale(ts):
                yield ev
                n += 1
                if n >= limit:
                    stats["pihole_truncated"] += 1
                    return
            kind = m.group("kind")
            if kind.startswith("query["):
                client = parse_ip(m.group("tail"))
                if client is None:
                    stats["pihole_malformed"] += 1
                    continue
                ev = {"source": "pihole", "ts": ts, "domain": dom, "client": str(client),
                      "qtype": m.group("qtype"), "blocked": False}
                prev = last.get(dom)
                last[dom] = ev
                if oldest_ts is None or ev["ts"] < oldest_ts:
                    oldest_ts = ev["ts"]
                stats["pihole_queries"] += 1
                if prev is not None:
                    yield prev
                    n += 1
                    if n >= limit:
                        stats["pihole_truncated"] += 1
                        return
                for ev_o in flush_overflow():
                    yield ev_o
                    n += 1
                    if n >= limit:
                        stats["pihole_truncated"] += 1
                        return
            else:
                prev = last.get(dom)
                if prev is not None and not prev["blocked"] and abs((ts - prev["ts"]).total_seconds()) <= 60:
                    prev["blocked"] = True
                else:
                    yield {"source": "pihole", "ts": ts, "domain": dom, "client": None,
                           "qtype": None, "blocked": True}
                    n += 1
                    if n >= limit:
                        stats["pihole_truncated"] += 1
                        return
                stats["pihole_blocked_lines"] += 1
    for ev in last.values():
        if n >= limit:
            stats["pihole_truncated"] += 1
            return
        yield ev
        n += 1


def parse_pihole_db(db_path: str, since: datetime, blocked_status, stats: Counter, limit: int):
    """Optional: read pihole-FTL.db read-only. Absent/locked/odd schema -> skipped."""
    if not db_path or not os.path.isfile(db_path):
        if db_path:
            stats["pihole_db_absent"] += 1
        return
    blocked = set(int(x) for x in blocked_status)
    try:
        con = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True, timeout=5)
    except sqlite3.Error:
        stats["pihole_db_error"] += 1
        return
    try:
        cur = con.execute(
            "SELECT timestamp, domain, client, status FROM queries WHERE timestamp >= ? LIMIT ?",
            (int(since.timestamp()), int(limit)))
        for ts, dom, client, status in cur:
            d, c = normalize_domain(dom), parse_ip(client)
            if d is None:
                stats["pihole_db_malformed"] += 1
                continue
            stats["pihole_db_rows"] += 1
            yield {"source": "pihole", "ts": datetime.fromtimestamp(int(ts), timezone.utc),
                   "domain": d, "client": str(c) if c else None, "qtype": None,
                   "blocked": _int(status) in blocked}
    except sqlite3.Error:
        stats["pihole_db_error"] += 1
    finally:
        con.close()
