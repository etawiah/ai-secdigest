"""Compact, bounded, structured 24h statistics. Every item carries an evidence ref
(e.g. FW-SRC-1) and the registry of which IPs/domains each ref vouches for is kept
*outside* the model input, for the validator.

Aggregation is incremental: callers can feed events one at a time via
EventAccumulator (the digest path) or pass in-memory lists to build_aggregate
(tests and compatibility). Counters are size-capped so a day's DNS cardinality
cannot inflate the process.
"""
from __future__ import annotations

import json
from collections import Counter, defaultdict

from .segments import Allowlist, SegmentMap
from .util import BoundedCounter, is_public_unicast, sanitize_text

# Hard cap on unique external IPs retained for the seen-baseline and this-window candidates.
SEEN_CAP = 32_768


def seen_cap(cfg: dict | None = None, fallback: int = SEEN_CAP) -> int:
    agg = (cfg or {}).get("aggregate") or {}
    return max(1, int(agg.get("max_seen_external", fallback)))


def _label(ip, segmap: SegmentMap):
    seg = segmap.segment_of(ip)
    if seg:
        return seg
    return "external" if is_public_unicast(ip) else "internal-other"


def section_limit(cfg: dict) -> int:
    agg = cfg.get("aggregate") or {}
    if agg.get("max_items_per_section") is not None:
        return max(2, int(agg["max_items_per_section"]))
    return max(2, int(cfg["general"]["top_n"]))


def counter_cap(cfg: dict, fallback: int = 5000) -> int:
    agg = cfg.get("aggregate") or {}
    return max(8, int(agg.get("max_counter_keys", fallback)))


def new_external_candidates(events, allow=None) -> Counter:
    """External IPs seen in Suricata alerts/flows or passed outbound by pf (allowlist excluded)."""
    c = Counter()
    for ev in events["eve"]:
        if ev["event_type"] in ("alert", "flow", "tls", "dns"):
            for ip in (ev["src_ip"], ev["dst_ip"]):
                if is_public_unicast(ip):
                    c[ip] += 1
    for ev in events["fw"]:
        if ev["action"] == "pass" and is_public_unicast(ev["dst_ip"]) and not is_public_unicast(ev["src_ip"]):
            c[ev["dst_ip"]] += 1
    if allow is not None:
        for ip in [ip for ip in c if allow.ip_allowed(ip)]:
            del c[ip]
    return c


def update_seen(state: dict, cand: Counter, now_ts: int, cap: int | None = None) -> None:
    seen = state.setdefault("seen_external", {})
    for ip in cand:
        seen[ip] = now_ts
    limit = SEEN_CAP if cap is None else max(1, int(cap))
    extra = len(seen) - limit
    if extra > 0:
        # Evict the oldest `extra` keys in place. The heap is size `extra`, not a
        # full sorted copy of the map (which used to allocate on every overflow).
        import heapq
        oldest = heapq.nsmallest(extra, seen.items(), key=lambda kv: kv[1])
        for ip, _ in oldest:
            del seen[ip]
        state["seen_external_overflow"] = int(state.get("seen_external_overflow") or 0) + extra


class EventAccumulator:
    """Incrementally consume firewall / eve / dns events into bounded counters."""

    def __init__(self, cfg: dict, segmap: SegmentMap, since, now, sources=None, stats=None):
        self.cfg = cfg
        self.segmap = segmap
        self.since = since
        self.now = now
        self.sources = sources or {}
        self.stats = stats or Counter()
        self.allow = Allowlist(cfg["allowlist"])
        cap = counter_cap(cfg)
        self.n_fw = self.n_blocked = self.n_passed = 0
        self.n_alerts = self.n_flows = self.n_dns_eve = self.n_tls = 0
        self.n_dns = self.n_dns_blocked = 0
        self.clients: set[str] = set()
        self.bsrc = BoundedCounter(cap)
        self.bdst = BoundedCounter(cap)
        self.bport = BoundedCounter(cap)
        self.sev: Counter = Counter()
        self.sig: Counter = Counter()
        self.sig_meta: dict = {}
        self.sig_peers: dict[object, BoundedCounter] = {}
        self.asrc = BoundedCounter(cap)
        self.asrc_sev: dict[str, int] = {}
        self.dblk = BoundedCounter(cap)
        self.dq = BoundedCounter(cap)
        self.cand = BoundedCounter(max(cap, 10_000))
        # Unique external IPs for the seen-baseline, capped separately (values are counts).
        self._seen_ips: dict[str, int] = {}
        self._seen_cap = seen_cap(cfg)
        self._seen_overflow = 0

    def _note_external(self, ip, n=1):
        if not ip or not is_public_unicast(ip) or self.allow.ip_allowed(ip):
            return
        self.cand.add(ip, n)
        if ip in self._seen_ips:
            self._seen_ips[ip] += n
        elif len(self._seen_ips) < self._seen_cap:
            self._seen_ips[ip] = n
        else:
            self._seen_overflow += 1

    def note_flow_ips(self, src, dst):
        """Count a flow and record public peers without building an event dict."""
        self.n_flows += 1
        self._note_external(src)
        self._note_external(dst)

    def note_tls_ips(self, src, dst):
        self.n_tls += 1
        self._note_external(src)
        self._note_external(dst)

    def note_dns_eve_ips(self, src, dst):
        self.n_dns_eve += 1
        self._note_external(src)
        self._note_external(dst)

    def feed_fw(self, ev):
        self.n_fw += 1
        if ev["action"] in ("block", "reject"):
            self.n_blocked += 1
            self.bsrc.add(ev["src_ip"])
            self.bdst.add(ev["dst_ip"])
            if ev.get("dport") is not None:
                self.bport.add((ev["proto"], ev["dport"]))
        elif ev["action"] == "pass":
            self.n_passed += 1
            if is_public_unicast(ev["dst_ip"]) and not is_public_unicast(ev["src_ip"]):
                self._note_external(ev["dst_ip"])

    def feed_eve(self, ev):
        et = ev["event_type"]
        if et == "alert":
            self.n_alerts += 1
            self.sev[str(ev.get("severity"))] += 1
            k = ev.get("sid")
            self.sig[k] += 1
            self.sig_meta.setdefault(k, ev)
            peers = self.sig_peers.get(k)
            if peers is None:
                peers = BoundedCounter(32)
                self.sig_peers[k] = peers
            for ip in (ev["src_ip"], ev["dst_ip"]):
                if is_public_unicast(ip):
                    peers.add(ip)
                    self._note_external(ip)
            if is_public_unicast(ev["src_ip"]):
                self.asrc.add(ev["src_ip"])
                s = ev.get("severity") or 9
                self.asrc_sev[ev["src_ip"]] = min(self.asrc_sev.get(ev["src_ip"], 9), s)
        elif et == "flow":
            self.n_flows += 1
            for ip in (ev["src_ip"], ev["dst_ip"]):
                self._note_external(ip)
        elif et == "tls":
            self.n_tls += 1
            for ip in (ev["src_ip"], ev["dst_ip"]):
                self._note_external(ip)
        elif et == "dns":
            self.n_dns_eve += 1
            for ip in (ev["src_ip"], ev["dst_ip"]):
                self._note_external(ip)

    def feed_dns(self, ev):
        self.n_dns += 1
        if ev["blocked"]:
            self.n_dns_blocked += 1
            self.dblk.add(ev["domain"])
        else:
            self.dq.add(ev["domain"])
        if ev.get("client"):
            if len(self.clients) < 4096:
                self.clients.add(ev["client"])

    def feed(self, kind: str, ev):
        if kind == "fw":
            self.feed_fw(ev)
        elif kind == "eve":
            self.feed_eve(ev)
        elif kind == "dns":
            self.feed_dns(ev)

    def candidate_counter(self) -> Counter:
        """Counter of external IPs for update_seen (capped)."""
        return Counter(self._seen_ips)

    def finalize(self, findings, seen_before: dict, top_n: int, rare_max: int, det_detail: bool):
        refs: dict[str, set[str]] = {}

        def reg(ref, *ents):
            refs[ref] = {e for e in ents if e and not (self.allow.ip_allowed(e) or self.allow.domain_allowed(e))}
            return ref

        cand = self.cand
        alert_ips = set(self.asrc) | {ip for p in self.sig_peers.values() for ip in p}
        new_ips = [ip for ip in cand if ip not in seen_before]
        new_ips.sort(key=lambda ip: (ip not in alert_ips, -cand[ip], ip))

        agg = {
            "window": {"start": self.since.strftime("%Y-%m-%dT%H:%M:%SZ"),
                       "end": self.now.strftime("%Y-%m-%dT%H:%M:%SZ")},
            "sources_present": self.sources,
            "counts": {
                "firewall_events": self.n_fw, "firewall_blocked": self.n_blocked,
                "firewall_passed": self.n_passed,
                "suricata_alerts": self.n_alerts,
                "suricata_flows": self.n_flows,
                "suricata_dns": self.n_dns_eve,
                "suricata_tls": self.n_tls,
                "dns_queries": self.n_dns, "dns_blocked": self.n_dns_blocked,
                "dns_clients": len(self.clients),
                "detections_high": sum(1 for f in findings if f["severity"] == "HIGH"),
                "detections_other": sum(1 for f in findings if f["severity"] != "HIGH"),
            },
            "firewall": {
                "top_blocked_src": [
                    {"ref": reg(f"FW-SRC-{i}", ip if is_public_unicast(ip) else None), "ip": ip,
                     "where": _label(ip, self.segmap), "count": n}
                    for i, (ip, n) in enumerate(self.bsrc.most_common(top_n), 1)],
                "top_blocked_dst": [
                    {"ref": reg(f"FW-DST-{i}", ip if is_public_unicast(ip) else None), "ip": ip,
                     "where": _label(ip, self.segmap), "count": n}
                    for i, (ip, n) in enumerate(self.bdst.most_common(top_n), 1)],
                "top_blocked_dst_ports": [
                    {"ref": reg(f"FW-PORT-{i}"), "proto": sanitize_text(p, 8), "port": port, "count": n}
                    for i, ((p, port), n) in enumerate(self.bport.most_common(top_n), 1)],
            },
            "suricata": {
                "severity_counts": dict(sorted(self.sev.items())),
                "top_signatures": [
                    {"ref": reg(f"SUR-SIG-{i}", *[ip for ip, _ in self.sig_peers[k].most_common(3)]),
                     "sid": k, "signature": sanitize_text(self.sig_meta[k].get("signature"), 100),
                     "category": sanitize_text(self.sig_meta[k].get("category"), 60),
                     "severity": self.sig_meta[k].get("severity"), "count": n,
                     "top_external_peers": [ip for ip, _ in self.sig_peers[k].most_common(3)]}
                    for i, (k, n) in enumerate(self.sig.most_common(top_n), 1)],
                "top_external_alert_sources": [
                    {"ref": reg(f"SUR-SRC-{i}", ip), "ip": ip, "count": n, "min_severity": self.asrc_sev.get(ip)}
                    for i, (ip, n) in enumerate(self.asrc.most_common(top_n), 1)],
            },
            "dns": {
                "top_blocked_domains": [
                    {"ref": reg(f"DNS-BLK-{i}", d), "domain": sanitize_text(d, 80), "count": n}
                    for i, (d, n) in enumerate(self.dblk.most_common(top_n), 1)],
                "top_queried_domains": [
                    {"ref": reg(f"DNS-Q-{i}", d), "domain": sanitize_text(d, 80), "count": n}
                    for i, (d, n) in enumerate(self.dq.most_common(top_n), 1)],
            },
            "new_external_ips": {
                "baseline_initializing": not seen_before,
                "total_new": len(new_ips),
                "items": [
                    {"ref": reg(f"NEW-{i}", ip), "ip": ip, "events": cand[ip], "rare": cand[ip] <= rare_max,
                     "in_suricata_alert": ip in alert_ips}
                    for i, ip in enumerate(new_ips[:top_n], 1)],
            },
            "detections": [],
            "parse_stats": dict(sorted(dict(self.stats).items())),
        }
        for i, f in enumerate(findings[: max(top_n * 2, 4)], 1):
            d = {"ref": reg(f"DET-{i}", *f["entities"]), "detector": f["detector"], "severity": f["severity"],
                 "device": f["device"], "segment": f["segment"], "title": f["title"]}
            if det_detail:
                d["details"] = f["details"]
            agg["detections"].append(d)
        agg["detections_omitted"] = max(0, len(findings) - len(agg["detections"]))
        return agg, refs


def _accumulate_from_lists(events, cfg, segmap) -> EventAccumulator:
    acc = EventAccumulator(cfg, segmap, events["since"], events["now"],
                           events.get("sources") or {}, events.get("stats") or Counter())
    for ev in events["fw"]:
        acc.feed_fw(ev)
    for ev in events["eve"]:
        acc.feed_eve(ev)
    for ev in events["dns"]:
        acc.feed_dns(ev)
    return acc


def build_aggregate(events, findings, segmap: SegmentMap, cfg: dict, state: dict | None):
    """Return (aggregate_dict, refs_registry). Size-bounded by general.max_aggregate_chars."""
    max_chars = int(cfg["general"]["max_aggregate_chars"])
    seen_before = dict((state or {}).get("seen_external", {}))
    top_n = section_limit(cfg)
    det_detail = True
    acc = _accumulate_from_lists(events, cfg, segmap)
    while True:
        agg, refs = acc.finalize(findings, seen_before, top_n, 2, det_detail)
        size = len(json.dumps(agg, default=str))
        if size <= max_chars or (top_n <= 2 and not det_detail):
            agg["truncated_to_top_n"] = top_n
            return agg, refs
        if det_detail and top_n <= 5:
            det_detail = False
        else:
            top_n = max(2, top_n // 2) if top_n > 2 else top_n
            if top_n == 2:
                det_detail = False
