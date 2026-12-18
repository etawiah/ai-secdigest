"""Deterministic detectors (report-only). The LLM never decides detections.

Severity: HIGH = east-west scan from a watched segment, or a Suricata alert on a
watched-segment device that is malware/trojan/CnC class or severity 1.
Everything else is MEDIUM/LOW and goes to the nightly digest.
"""
from __future__ import annotations

import re
from collections import Counter, OrderedDict, defaultdict, deque
from datetime import datetime, timedelta
from zoneinfo import ZoneInfo

from .geo import Geo
from .segments import SegmentMap
from .util import BoundedCounter, domain_suffixes, is_noise_dst, is_private, is_public_unicast, normalize_domain, parse_ip, sanitize_text

HIGH, MEDIUM, LOW = "HIGH", "MEDIUM", "LOW"


def _evidence_cap(cfg: dict, section: str, fallback: int) -> int:
    """Per-detector evidence cap, falling back to aggregate.max_evidence_items."""
    det = (cfg.get("detectors") or {}).get(section) or {}
    if det.get("max_evidence_items") is not None:
        return max(1, int(det["max_evidence_items"]))
    agg = cfg.get("aggregate") or {}
    if agg.get("max_evidence_items") is not None:
        return max(1, int(agg["max_evidence_items"]))
    return max(1, int(fallback))


def _counter_cap(cfg: dict, fallback: int = 5000) -> int:
    agg = cfg.get("aggregate") or {}
    return max(8, int(agg.get("max_counter_keys", fallback)))



def _iso(dt):
    if dt is None:
        return None
    if isinstance(dt, (int, float)):
        from datetime import datetime, timezone
        dt = datetime.fromtimestamp(float(dt), timezone.utc)
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ")


def _finding(detector, severity, device, segment, title, details, entities=(), key_extra="", ts_first=None, ts_last=None):
    return {
        "detector": detector, "severity": severity, "device": device, "segment": segment,
        "title": title, "details": details, "entities": sorted(set(entities)),
        "dedupe_key": f"{detector}|{device}{('|' + key_extra) if key_extra else ''}",
        "ts_first": _iso(ts_first), "ts_last": _iso(ts_last),
    }


# ----------------------------------------------------------------------------- 1. east-west scans

class _ScanSrc:
    """Per-source scan state. Event storage and unique dest/port sets are hard-capped."""
    __slots__ = ("seg", "events", "n_events", "n_overflow", "dsts", "ports",
                 "n_unique_overflow", "n_denied", "denied_samples",
                 "denied_first", "denied_last", "flagged", "first_ts", "last_ts",
                 "best_h", "best_p", "best_at", "best_hosts", "best_ports",
                 "win_q", "win_hosts", "win_ports", "monotonic")

    def __init__(self, seg):
        self.seg = seg
        self.events = deque()
        self.n_events = 0
        self.n_overflow = 0
        self.dsts = set()
        self.ports = set()
        self.n_unique_overflow = 0
        self.n_denied = 0
        self.denied_samples = []
        self.denied_first = None
        self.denied_last = None
        self.flagged = False
        self.first_ts = None
        self.last_ts = None
        self.best_h = 0
        self.best_p = 0
        self.best_at = None
        self.best_hosts = set()
        self.best_ports = set()
        self.win_q = deque()
        self.win_hosts = Counter()
        self.win_ports = Counter()
        self.monotonic = True


class ScanTracker:
    """Incremental east-west scan detector with hard caps and an LRU over sources.

    Per source, unique dests/ports are capped (default 4096); crossing the cap
    marks the source as scanning and stops growing the sets. At most
    ``max_events_per_source`` compact (ts, dst, dport) tuples are retained (a
    ring of recent events once full). At most ``max_sources`` sources are
    tracked; evicted sources that already met a threshold keep their finding.
    Multicast, broadcast, loopback, and link-local dests are ignored.
    """

    def __init__(self, cfg: dict, segmap: SegmentMap):
        self.cfg = cfg
        self.segmap = segmap
        self.c = cfg["detectors"]["scan"]
        self.enabled = bool(self.c.get("enabled", True))
        self.watched = set(self.c.get("source_segments") or [])
        self.ignore_dst = (set(map(str, self.c.get("ignore_dst", [])))
                           | segmap.broadcast_addrs() | segmap.network_addrs())
        self.ignore_ports = set(int(p) for p in self.c.get("ignore_dst_ports", []))
        self.max_events = max(1, int(self.c.get("max_events_per_source", 4096)))
        self.max_sources = max(1, int(self.c.get("max_sources", 2048)))
        self.max_unique = max(1, int(self.c.get("max_unique_dsts", 4096)))
        self.ev_cap = _evidence_cap(cfg, "scan", 8)
        self._window_td = timedelta(minutes=int(self.c["window_minutes"]))
        self._window_secs = self._window_td.total_seconds()
        self.sources: OrderedDict = OrderedDict()
        self.overflow_sources = 0
        self._evicted_findings: list = []
        # Compatibility views used by tests; rebuilt from bounded source state.
        self._per_src_view = None
        self._denied_view = None

    @property
    def per_src(self):
        return {k: list(st.events) for k, st in self.sources.items() if st.events}

    @property
    def denied(self):
        return {k: list(st.denied_samples) for k, st in self.sources.items() if st.n_denied}

    def _evict_one(self):
        key, st = self.sources.popitem(last=False)
        self.overflow_sources += 1
        found = self._finish_one(key[0], st)
        if found:
            self._evicted_findings.extend(found)

    def feed(self, ev):
        if not self.enabled:
            return
        if ev.get("source") == "suricata" and ev.get("event_type") != "flow":
            return
        if ev.get("source") not in ("filterlog", "suricata"):
            return
        src, dst = ev["src_ip"], ev["dst_ip"]
        if src == dst or dst in self.ignore_dst or is_noise_dst(dst) or not is_private(dst):
            return
        if ev.get("dport") is not None and ev["dport"] in self.ignore_ports:
            return
        if ev["source"] == "filterlog" and ev["action"] == "match":
            return
        seg = self.segmap.segment_of(src)
        if seg not in self.watched:
            return
        key = (src, seg)
        st = self.sources.get(key)
        if st is None:
            while len(self.sources) >= self.max_sources:
                self._evict_one()
            st = _ScanSrc(seg)
            self.sources[key] = st
        else:
            self.sources.move_to_end(key)

        ts = ev["ts"]
        if not isinstance(ts, (int, float)) and ts is not None:
            ts = ts.timestamp()
        dport = ev.get("dport")
        st.n_events += 1
        if st.first_ts is None or (ts is not None and ts < st.first_ts):
            st.first_ts = ts
        if st.last_ts is None or (ts is not None and ts > st.last_ts):
            st.last_ts = ts

        if dst not in st.dsts:
            if len(st.dsts) >= self.max_unique:
                st.n_unique_overflow += 1
                st.flagged = True
            else:
                st.dsts.add(dst)
        if dport is not None and dport not in st.ports:
            if len(st.ports) >= self.max_unique:
                st.n_unique_overflow += 1
                st.flagged = True
            else:
                st.ports.add(dport)

        # Online sliding window when this source's timestamps are non-decreasing,
        # so a later drip cannot erase a burst that already met the threshold.
        if ts is not None and st.monotonic:
            prev = st.win_q[-1][0] if st.win_q else None
            if prev is not None and ts < prev:
                st.monotonic = False
            else:
                win = self._window_secs
                st.win_q.append((ts, dst, dport))
                st.win_hosts[dst] += 1
                if dport is not None:
                    st.win_ports[dport] += 1
                while st.win_q and ts - st.win_q[0][0] > win:
                    old = st.win_q.popleft()
                    st.win_hosts[old[1]] -= 1
                    if st.win_hosts[old[1]] <= 0:
                        del st.win_hosts[old[1]]
                    if old[2] is not None:
                        st.win_ports[old[2]] -= 1
                        if st.win_ports[old[2]] <= 0:
                            del st.win_ports[old[2]]
                # Bound the online window deque too (same cap).
                while len(st.win_q) > self.max_events:
                    old = st.win_q.popleft()
                    st.win_hosts[old[1]] -= 1
                    if st.win_hosts[old[1]] <= 0:
                        del st.win_hosts[old[1]]
                    if old[2] is not None:
                        st.win_ports[old[2]] -= 1
                        if st.win_ports[old[2]] <= 0:
                            del st.win_ports[old[2]]
                if len(st.win_hosts) > st.best_h:
                    st.best_h, st.best_hosts, st.best_at = len(st.win_hosts), set(st.win_hosts), st.win_q[0][0]
                if len(st.win_ports) > st.best_p:
                    st.best_p, st.best_ports = len(st.win_ports), set(st.win_ports)
                    st.best_at = st.best_at or st.win_q[0][0]

        # Once unique dests have overflowed the cap, the scan is proven; stop
        # growing the event ring. Do not freeze at the host/port threshold so
        # the reported peak can still rise (e.g. 14 hosts, threshold 12).
        proven = st.flagged and st.n_unique_overflow
        if not proven:
            st.events.append((ts, dst, dport))
            if len(st.events) > self.max_events:
                st.events.popleft()
                st.n_overflow += 1
        else:
            st.n_overflow += 1
            if st.events:
                st.events.clear()

        if ev["source"] == "filterlog" and ev.get("action") in ("block", "reject"):
            st.n_denied += 1
            if st.denied_first is None or (ts is not None and ts < st.denied_first):
                st.denied_first = ts
            if st.denied_last is None or (ts is not None and ts > st.denied_last):
                st.denied_last = ts
            if len(st.denied_samples) < self.ev_cap:
                st.denied_samples.append((ts, dst, dport))

    def finish(self) -> list[dict]:
        if not self.enabled:
            return []
        out = list(self._evicted_findings)
        for (src, _seg), st in self.sources.items():
            out.extend(self._finish_one(src, st))
        return out

    def _finish_one(self, src, st) -> list[dict]:
        c = self.c
        evs = list(st.events)
        evs.sort(key=lambda e: e[0] or 0)
        win = float(self._window_secs)
        hosts, ports = Counter(), Counter()
        q = deque()
        best_h = best_p = 0
        best_at = None
        best_hosts, best_ports = set(), set()
        for ev in evs:
            ts, dst, dport = ev[0], ev[1], ev[2]
            q.append(ev)
            hosts[dst] += 1
            if dport is not None:
                ports[dport] += 1
            while q and ts is not None and q[0][0] is not None and ts - q[0][0] > win:
                old = q.popleft()
                hosts[old[1]] -= 1
                if hosts[old[1]] <= 0:
                    del hosts[old[1]]
                if old[2] is not None:
                    ports[old[2]] -= 1
                    if ports[old[2]] <= 0:
                        del ports[old[2]]
            if len(hosts) > best_h:
                best_h, best_hosts, best_at = len(hosts), set(hosts), q[0][0]
            if len(ports) > best_p:
                best_p, best_ports = len(ports), set(ports)
                best_at = best_at or q[0][0]
        # Unique-set overflow (e.g. >= 4096 dests) is a scan even if the ring
        # no longer holds the densest window.
        if st.flagged and st.n_unique_overflow:
            if len(st.dsts) > best_h:
                best_h, best_hosts = len(st.dsts), set(list(st.dsts)[: self.ev_cap])
            if len(st.ports) > best_p:
                best_p, best_ports = len(st.ports), set(list(st.ports)[: self.ev_cap])
            best_at = best_at or st.first_ts
        if st.best_h > best_h:
            best_h, best_hosts, best_at = st.best_h, set(st.best_hosts), st.best_at or best_at
        if st.best_p > best_p:
            best_p, best_ports = st.best_p, set(st.best_ports)
            best_at = best_at or st.best_at
        nden = st.n_denied
        ev_cap = self.ev_cap
        if best_h >= int(c["distinct_hosts_threshold"]) or best_p >= int(c["distinct_ports_threshold"]):
            return [_finding(
                "east_west_scan", HIGH, src, st.seg,
                f"Possible internal scan from {st.seg} device",
                {"max_distinct_hosts_in_window": best_h, "max_distinct_ports_in_window": best_p,
                 "window_minutes": int(c["window_minutes"]), "denied_internal": nden,
                 "sample_dst_hosts": sorted(best_hosts)[:ev_cap],
                 "sample_dst_ports": sorted(best_ports)[:ev_cap]},
                ts_first=best_at or st.first_ts or (evs[0][0] if evs else None),
                ts_last=(evs[-1][0] if evs else None) or st.last_ts)]
        if nden >= int(c["denied_internal_threshold"]):
            d = st.denied_samples
            return [_finding(
                "east_west_denied", MEDIUM, src, st.seg,
                f"Denied internal connections from {st.seg} device",
                {"denied_internal": nden,
                 "sample_dst_hosts": sorted({row[1] for row in d})[:ev_cap],
                 "sample_dst_ports": sorted({row[2] for row in d if row[2] is not None})[:ev_cap]},
                ts_first=st.denied_first or (d[0][0] if d else st.first_ts),
                ts_last=st.denied_last or (d[-1][0] if d else st.last_ts))]
        return []


def detect_scans(fw, eve, segmap: SegmentMap, cfg: dict) -> list[dict]:
    tracker = ScanTracker(cfg, segmap)
    for ev in fw:
        tracker.feed(ev)
    for ev in eve:
        tracker.feed(ev)
    return tracker.finish()



# ----------------------------------------------------------------------------- 3. Suricata alerts on watched segments
def detect_segment_alerts(eve, segmap: SegmentMap, cfg: dict) -> list[dict]:
    c = cfg["detectors"]["segment_alerts"]
    if not c.get("enabled", True):
        return []
    watched = set(c["segments"])
    rx = re.compile(c["high_category_regex"])
    ev_cap = _evidence_cap(cfg, "segment_alerts", 8)
    groups = {}
    for ev in eve:
        if ev["event_type"] != "alert":
            continue
        sseg, dseg = segmap.segment_of(ev["src_ip"]), segmap.segment_of(ev["dst_ip"])
        if sseg in watched:
            dev, seg, peer = ev["src_ip"], sseg, ev["dst_ip"]
        elif dseg in watched:
            dev, seg, peer = ev["dst_ip"], dseg, ev["src_ip"]
        else:
            continue
        key = (dev, ev.get("sid"))
        g = groups.setdefault(key, {"seg": seg, "count": 0, "peers": Counter(),
                                    "first_ts": ev["ts"], "last_ts": ev["ts"],
                                    "signature": ev.get("signature"), "category": ev.get("category"),
                                    "min_severity": ev.get("severity")})
        g["count"] += 1
        g["peers"][peer] += 1
        if ev["ts"] < g["first_ts"]:
            g["first_ts"] = ev["ts"]
            g["signature"] = ev.get("signature")
            g["category"] = ev.get("category")
        if ev["ts"] > g["last_ts"]:
            g["last_ts"] = ev["ts"]
        sev = ev.get("severity")
        if sev is not None:
            g["min_severity"] = sev if g["min_severity"] is None else min(g["min_severity"], sev)
    out = []
    for (dev, sid), g in groups.items():
        sev_num = g["min_severity"]
        hi = (sev_num is not None and sev_num <= int(c["high_severity_max"])) or \
            bool(rx.search(g.get("category") or "")) or bool(rx.search(g.get("signature") or ""))
        ext = [p for p, _ in g["peers"].most_common() if is_public_unicast(p)][:ev_cap]
        out.append(_finding(
            "segment_suricata_alert", HIGH if hi else MEDIUM, dev, g["seg"],
            f"Suricata alert involving {g['seg']} device",
            {"sid": sid, "signature": sanitize_text(g.get("signature"), 120),
             "category": sanitize_text(g.get("category"), 80), "severity": sev_num,
             "count": g["count"], "peers": [p for p, _ in g["peers"].most_common(ev_cap)]},
            entities=ext, key_extra=str(sid), ts_first=g["first_ts"], ts_last=g["last_ts"]))
    return out



# ----------------------------------------------------------------------------- 4. policy DNS categories
def load_category_lists(categories: dict) -> dict[str, set[str]]:
    """name -> path. Accepts plain domains, hosts format ('0.0.0.0 dom'), and '||dom^'."""
    index: dict[str, set[str]] = defaultdict(set)
    for name, path in (categories or {}).items():
        try:
            fh = open(path, encoding="utf-8", errors="replace")
        except OSError:
            continue
        with fh:
            for line in fh:
                line = line.split("#", 1)[0].strip()
                if not line or line.startswith("!"):
                    continue
                parts = line.split()
                tok = parts[1] if len(parts) >= 2 and parse_ip(parts[0]) else parts[0]
                tok = tok.removeprefix("||").removeprefix("*.").split("^", 1)[0]
                d = normalize_domain(tok)
                if d and d not in ("localhost", "local"):
                    index[d].add(str(name))
    return dict(index)


class PolicyDnsTracker:
    """Incremental policy-DNS category detector. feed() then finish(); no event list."""

    def __init__(self, cfg: dict, segmap: SegmentMap, cat_index=None):
        self.cfg = cfg
        self.segmap = segmap
        self.c = cfg["detectors"]["policy_dns"]
        self.enabled = bool(self.c.get("enabled", True))
        self.cat_index = cat_index
        if self.cat_index is None and self.enabled:
            self.cat_index = load_category_lists(self.c.get("categories", {}))
        self.watched = set(self.c.get("segments") or [])
        self.high = set(self.c.get("high_categories") or [])
        self.samples_n = max(1, int(self.c.get("max_samples", 5)))
        self.cap = max(self.samples_n, _evidence_cap(cfg, "policy_dns", self.samples_n))
        self.key_cap = _counter_cap(cfg)
        self.max_groups = max(1, int(self.c.get("max_groups", 4096)))
        self.overflow_groups = 0
        self.groups = {}

    def feed(self, ev):
        if not self.enabled or not self.cat_index:
            return
        client = ev.get("client")
        seg = self.segmap.segment_of(client) if client else None
        if seg not in self.watched:
            return
        cats = set()
        for s in domain_suffixes(ev["domain"]):
            cats |= self.cat_index.get(s, set())
        for cat in cats:
            key = (client, cat)
            g = self.groups.get(key)
            if g is None:
                if len(self.groups) >= self.max_groups:
                    self.overflow_groups += 1
                    continue
                g = {"seg": seg, "n": 0, "blocked": 0,
                     "domains": BoundedCounter(self.key_cap),
                     "first": ev["ts"], "last": ev["ts"]}
                self.groups[key] = g
            g["n"] += 1
            g["blocked"] += 1 if ev.get("blocked") else 0
            g["domains"].add(ev["domain"])
            g["first"], g["last"] = min(g["first"], ev["ts"]), max(g["last"], ev["ts"])

    def finish(self) -> list[dict]:
        out = []
        for (client, cat), g in self.groups.items():
            samples = [sanitize_text(d, 80) for d, _ in g["domains"].most_common(self.samples_n)]
            entities = [d for d, _ in g["domains"].most_common(self.cap)]
            out.append(_finding(
                "policy_dns_category", HIGH if cat in self.high else MEDIUM, client, g["seg"],
                f"{g['seg']} device looked up {cat} domains",
                {"category": sanitize_text(cat, 40), "lookups": g["n"], "blocked_by_pihole": g["blocked"],
                 "distinct_domains": len(g["domains"]), "sample_domains": samples},
                entities=entities, key_extra=cat, ts_first=g["first"], ts_last=g["last"]))
        return out


def detect_policy_dns(dns, segmap: SegmentMap, cfg: dict, cat_index=None) -> list[dict]:
    tracker = PolicyDnsTracker(cfg, segmap, cat_index=cat_index)
    for ev in dns:
        tracker.feed(ev)
    return tracker.finish()



# ----------------------------------------------------------------------------- 2. IoT baseline
class IotBaselineTracker:
    """Incremental IoT new-dest / volume detector. No per-flow list is retained."""

    def __init__(self, cfg: dict, segmap: SegmentMap, geo: Geo | None = None):
        self.cfg = cfg
        self.segmap = segmap
        self.c = cfg["detectors"]["iot_baseline"]
        self.enabled = bool(self.c.get("enabled", True))
        self.watched = set(self.c.get("segments") or [])
        self.geo = geo
        dst_cap = max(int(self.c.get("max_dsts_per_device", 3000)), 8)
        self.dst_cap = dst_cap
        self.max_devices = max(1, int(self.c.get("max_devices", 1024)))
        self.overflow_devices = 0
        self.obs: OrderedDict = OrderedDict()

    def feed(self, ev):
        if not self.enabled:
            return
        if ev.get("source") == "filterlog" and ev.get("action") != "pass":
            return
        if ev.get("source") == "suricata" and ev.get("event_type") != "flow":
            return
        if ev.get("source") not in ("filterlog", "suricata"):
            return
        seg = self.segmap.segment_of(ev["src_ip"])
        if seg not in self.watched or not is_public_unicast(ev["dst_ip"]):
            return
        dev = ev["src_ip"]
        o = self.obs.get(dev)
        if o is None:
            while len(self.obs) >= self.max_devices:
                self.obs.popitem(last=False)
                self.overflow_devices += 1
            o = {"seg": seg, "dsts": BoundedCounter(self.dst_cap),
                 "ports": BoundedCounter(min(self.dst_cap, 2048)), "bytes": 0}
            self.obs[dev] = o
        else:
            self.obs.move_to_end(dev)
        o["seg"] = seg
        o["dsts"].add(ev["dst_ip"])
        if ev.get("dport") is not None:
            o["ports"].add(str(ev["dport"]))
        if ev["source"] == "suricata":
            o["bytes"] += int(ev.get("bytes_toserver") or 0) + int(ev.get("bytes_toclient") or 0)

    def feed_simple(self, src: str, dst: str, dport, bytes_total: int, seg: str | None = None):
        """Outbound IoT flow without building an event dict."""
        if not self.enabled:
            return
        if seg is None:
            seg = self.segmap.segment_of(src)
        if seg not in self.watched or not is_public_unicast(dst):
            return
        o = self.obs.get(src)
        if o is None:
            while len(self.obs) >= self.max_devices:
                self.obs.popitem(last=False)
                self.overflow_devices += 1
            o = {"seg": seg, "dsts": BoundedCounter(self.dst_cap),
                 "ports": BoundedCounter(min(self.dst_cap, 2048)), "bytes": 0}
            self.obs[src] = o
        else:
            self.obs.move_to_end(src)
        o["seg"] = seg
        o["dsts"].add(dst)
        if dport is not None:
            o["ports"].add(str(dport))
        o["bytes"] += int(bytes_total or 0)

    def finish(self, state: dict, now: datetime, update: bool = True) -> list[dict]:
        if not self.enabled:
            return []
        c = self.c
        cfg = self.cfg
        tz = ZoneInfo(cfg["general"]["timezone"])
        today = now.astimezone(tz).date().isoformat()
        geo = self.geo or Geo(c.get("geoip_country_mmdb", ""), c.get("geoip_asn_mmdb", ""))
        devices = state.setdefault("iot_devices", {})
        learn = timedelta(days=float(c["learning_days"]))
        cap = int(c["max_new_items_per_device"])
        out = []
        now_ts = int(now.timestamp())
        port_state_cap = min(self.dst_cap, 2048)
        for dev, o in sorted(self.obs.items()):
            st = devices.get(dev)
            new_device = st is None
            if new_device:
                st = {"first_seen": now_ts, "dsts": {}, "ports": {}, "asns": {}, "countries": {}, "daily_bytes": {}}
            learned = (now_ts - int(st["first_seen"])) >= learn.total_seconds()
            asns = {d: geo.asn(d) for d in o["dsts"]} if geo.available else {}
            ctry = {d: geo.country(d) for d in o["dsts"]} if geo.available else {}
            if learned:
                new_dsts = [d for d, _ in o["dsts"].most_common() if d not in st["dsts"]]
                new_ports = sorted((p for p in o["ports"] if p not in st["ports"]), key=lambda x: int(x))
                new_asns = sorted({a for a in asns.values() if a and a not in st["asns"]})
                new_ctry = sorted({x for x in ctry.values() if x and x not in st["countries"]})
                if new_dsts or new_ports or new_asns or new_ctry:
                    out.append(_finding(
                        "iot_new_outbound", MEDIUM, dev, o["seg"], "IoT device contacted new destinations",
                        {"new_dst_ips": len(new_dsts), "sample_new_dst_ips": new_dsts[:cap],
                         "new_ports": new_ports[:cap], "new_asns": new_asns[:cap], "new_countries": new_ctry[:cap],
                         "geoip": geo.available},
                        entities=new_dsts[:cap], key_extra=today))
                hist = [int(v) for k, v in st["daily_bytes"].items() if k != today]
                if len(hist) >= int(c["volume_min_history_days"]) and o["bytes"] > 0:
                    mean = sum(hist) / len(hist)
                    limit = max(float(c["volume_multiplier"]) * mean, float(c["volume_min_bytes"]))
                    if o["bytes"] > limit:
                        out.append(_finding(
                            "iot_volume_spike", MEDIUM, dev, o["seg"], "IoT device traffic volume spike",
                            {"bytes_window": o["bytes"], "baseline_daily_mean": int(mean),
                             "multiplier": round(o["bytes"] / mean, 1) if mean else None,
                             "top_dst_ips": [d for d, _ in o["dsts"].most_common(5)]},
                            key_extra=today))
            if update:
                for d in o["dsts"]:
                    st["dsts"][d] = now_ts
                for p in o["ports"]:
                    st["ports"][p] = now_ts
                for a in asns.values():
                    if a:
                        st["asns"][a] = now_ts
                for x in ctry.values():
                    if x:
                        st["countries"][x] = now_ts
                st["daily_bytes"][today] = o["bytes"]
                st["daily_bytes"] = dict(sorted(st["daily_bytes"].items())[-30:])
                mx = int(c["max_dsts_per_device"])
                if len(st["dsts"]) > mx:
                    st["dsts"] = dict(sorted(st["dsts"].items(), key=lambda kv: kv[1])[-mx:])
                if len(st["ports"]) > port_state_cap:
                    st["ports"] = dict(sorted(st["ports"].items(), key=lambda kv: kv[1])[-port_state_cap:])
                devices[dev] = st
        return out


def detect_iot_baseline(fw, eve, segmap: SegmentMap, cfg: dict, state: dict, now: datetime,
                        geo: Geo | None = None, update: bool = True) -> list[dict]:
    tracker = IotBaselineTracker(cfg, segmap, geo=geo)
    for ev in fw:
        tracker.feed(ev)
    for ev in eve:
        tracker.feed(ev)
    return tracker.finish(state, now, update=update)



def run_all(events: dict, segmap: SegmentMap, cfg: dict, state: dict | None, now: datetime,
            include_baseline: bool = True, update_state: bool = True, geo=None) -> list[dict]:
    fw, eve, dns = events["fw"], events["eve"], events["dns"]
    f = detect_scans(fw, eve, segmap, cfg)
    f += detect_segment_alerts(eve, segmap, cfg)
    f += detect_policy_dns(dns, segmap, cfg)
    if include_baseline and state is not None:
        f += detect_iot_baseline(fw, eve, segmap, cfg, state, now, geo=geo, update=update_state)
    order = {HIGH: 0, MEDIUM: 1, LOW: 2}
    f.sort(key=lambda x: (order[x["severity"]], x["detector"], x["device"]))
    return f
