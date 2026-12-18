"""Streaming parsers, bounded counters, and bounded LLM input (v1.0.1)."""
from __future__ import annotations

import inspect
import json
from collections import Counter
from datetime import timedelta
from pathlib import Path
from zoneinfo import ZoneInfo

import make_fixtures as mf
import pytest

from secdigest import llm, parsers
from secdigest.aggregate import build_aggregate, section_limit
from secdigest.cli import analyse
from secdigest.collect import iter_parsed, load_events, process_window
from secdigest.config import ConfigError, load_config
from secdigest.detectors import PolicyDnsTracker, detect_policy_dns, run_all
from secdigest.segments import Allowlist, SegmentMap
from secdigest.util import BoundedCounter


TZ = ZoneInfo("UTC")


def test_pihole_parser_is_a_generator(fx, now):
    st = Counter()
    gen = parsers.parse_pihole_log([fx["pihole"]], now, TZ, st, 10**6)
    assert inspect.isgenerator(gen)
    evs = list(gen)
    bad = [e for e in evs if e["domain"] == "cdn.badware.example"]
    assert len(bad) == 1 and bad[0]["blocked"] and bad[0]["client"] == mf.RESTRICTED


def test_parsers_do_not_call_readlines():
    import re
    root = Path(__file__).resolve().parents[1] / "secdigest"
    text = (root / "parsers.py").read_text() + "\n" + (root / "tailio.py").read_text()
    assert "readlines(" not in text
    # Bounded fh.read(n) is required so overlong lines are never slurped; forbid
    # zero-argument or read(-1) slurp reads.
    assert re.search(r"\.read\(\s*\)", text) is None
    assert re.search(r"\.read\(\s*-1\s*\)", text) is None


def test_process_window_matches_list_path(cfg, now):
    ev = load_events(cfg, now, timedelta(hours=24))
    findings = run_all(ev, SegmentMap(cfg["segments"]), cfg, {}, now)
    agg, refs = build_aggregate(ev, findings, SegmentMap(cfg["segments"]), cfg, {})
    result = process_window(cfg, now, timedelta(hours=24), state={}, include_baseline=True, update_state=True)
    assert result.get("events") is None  # lists not retained
    assert result["aggregate"]["counts"] == agg["counts"]
    keys = lambda fs: {(f["detector"], f["device"], f["severity"], f.get("details", {}).get("category"),
                        f.get("details", {}).get("sid")) for f in fs}
    assert keys(result["findings"]) == keys(findings)
    assert result["aggregate"]["dns"]["top_blocked_domains"][0]["domain"] == \
        agg["dns"]["top_blocked_domains"][0]["domain"]


def test_bounded_counter_evicts_low_frequency():
    c = BoundedCounter(cap=8)
    for i in range(40):
        c.add(f"rare-{i}", 1)
    c.add("hot", 50)
    c.trim()
    assert len(c) <= 8
    assert c["hot"] == 50


def test_section_and_evidence_caps_applied(cfg, now, tmp_path):
    cfg["aggregate"]["max_items_per_section"] = 3
    cfg["aggregate"]["max_evidence_items"] = 2
    cfg["detectors"]["policy_dns"]["max_samples"] = 2
    ev = load_events(cfg, now, timedelta(hours=24))
    findings = run_all(ev, SegmentMap(cfg["segments"]), cfg, {}, now)
    agg, _ = build_aggregate(ev, findings, SegmentMap(cfg["segments"]), cfg, {})
    assert section_limit(cfg) == 3
    assert len(agg["firewall"]["top_blocked_src"]) <= 3
    assert len(agg["dns"]["top_queried_domains"]) <= 3
    restricted = [f for f in findings if f["detector"] == "policy_dns_category"]
    assert restricted
    for f in restricted:
        assert len(f["details"]["sample_domains"]) <= 2
        assert len(f["entities"]) <= 2


def test_policy_dns_tracker_does_not_accumulate_events(cfg, now):
    ev = load_events(cfg, now, timedelta(hours=24))
    t = PolicyDnsTracker(cfg, SegmentMap(cfg["segments"]))
    for e in ev["dns"]:
        t.feed(e)
    # Tracker state is groups of counters, not the raw event list.
    assert not hasattr(t, "events")
    out = t.finish()
    listed = detect_policy_dns(ev["dns"], SegmentMap(cfg["segments"]), cfg)
    assert {(x["device"], x["details"]["category"], x["details"]["lookups"]) for x in out} == \
        {(x["device"], x["details"]["category"], x["details"]["lookups"]) for x in listed}


def test_llm_prompt_is_capped_and_contains_no_raw_logs(cfg, now, fx):
    ev = load_events(cfg, now, timedelta(hours=24))
    findings = run_all(ev, SegmentMap(cfg["segments"]), cfg, {}, now)
    agg, refs = build_aggregate(ev, findings, SegmentMap(cfg["segments"]), cfg, {})
    req = llm.build_request(agg, cfg["ollama"], cfg["validator"])
    user = req["messages"][1]["content"]
    raw_log = Path(fx["pihole"]).read_text().splitlines()[0]
    assert raw_log not in user
    # A raw dnsmasq/filterlog line must not appear; section names like "filterlog" may.
    assert "dnsmasq[" not in user
    assert "fw-gateway" not in user
    assert user.startswith(llm.BEGIN) and llm.END in user
    assert "tools" not in req and req["stream"] is False
    assert llm.prompt_chars(req) <= cfg["llm"]["max_input_chars"]
    assert len(json.dumps(agg, default=str)) <= cfg["general"]["max_aggregate_chars"]


def test_oversized_prompt_falls_back_to_deterministic(cfg, now):
    ev = load_events(cfg, now, timedelta(hours=24))
    findings = run_all(ev, SegmentMap(cfg["segments"]), cfg, {}, now)
    agg, refs = build_aggregate(ev, findings, SegmentMap(cfg["segments"]), cfg, {})
    cfg["llm"]["max_input_chars"] = 1000  # smaller than the real prompt, but validate_config requires >= 1000
    # validate_config already loaded; we mutate in memory. 1000 is the minimum allowed at load,
    # so drop further to force the runtime cap.
    cfg["llm"]["max_input_chars"] = 50
    def boom(*a, **k):
        raise AssertionError("model must not be called when the prompt is over budget")
    res, status = analyse(agg, refs, cfg, SegmentMap(cfg["segments"]), Allowlist(cfg["allowlist"]),
                          use_llm=True, opener=boom)
    assert "unavailable" in status and res["summary"].startswith("Firewall:")


def test_llm_max_input_chars_config_floor(tmp_path, fx):
    from conftest import make_cfg
    with pytest.raises(ConfigError):
        make_cfg(tmp_path, fx, llm={"max_input_chars": 10})


def test_streaming_many_pihole_lines_keeps_bounded_counters(cfg, now, tmp_path):
    """~8k unique DNS names must not inflate aggregate sections or tracker groups unboundedly."""
    log = tmp_path / "pihole-big.log"
    t0 = now - timedelta(hours=20)
    lines = []
    for i in range(8000):
        dt = t0 + timedelta(seconds=i * 2)
        l = dt.astimezone(TZ)
        dom = f"name-{i}.bulk.example"
        lines.append(f"{l:%b} {l.day:>2} {l:%H:%M:%S} fw-gateway dnsmasq[321]: query[A] {dom} from {mf.RESTRICTED}")
    # A couple of category hits so the tracker produces a finding
    dt = t0 + timedelta(seconds=10)
    l = dt.astimezone(TZ)
    lines.append(f"{l:%b} {l.day:>2} {l:%H:%M:%S} fw-gateway dnsmasq[321]: query[A] cdn.badware.example from {mf.RESTRICTED}")
    log.write_text("\n".join(lines) + "\n")
    cfg["inputs"]["pihole_log"] = [str(log)]
    cfg["inputs"]["filterlog"] = []
    cfg["inputs"]["suricata_eve"] = []
    cfg["aggregate"]["max_counter_keys"] = 200
    cfg["aggregate"]["max_items_per_section"] = 5
    cfg["aggregate"]["max_evidence_items"] = 3
    result = process_window(cfg, now, timedelta(hours=24), state={}, include_baseline=False)
    assert result["aggregate"]["counts"]["dns_queries"] == 8001
    assert len(result["aggregate"]["dns"]["top_queried_domains"]) <= 5
    acc_like = [len(s) for s in []]  # placeholder to keep lint quiet
    # restricted dns entities capped
    restricted = [f for f in result["findings"] if f["detector"] == "policy_dns_category"]
    assert restricted and all(len(f["entities"]) <= 3 for f in restricted)
    # iterator path never builds a 8000-event list on the result
    assert "events" not in result or "dns" not in result


def test_iter_parsed_skips_out_of_window(cfg, now):
    kinds = Counter()
    n_fw = 0
    old_src = None
    for kind, ev, _ in iter_parsed(cfg, now, timedelta(hours=24)):
        if kind == "_meta":
            continue
        kinds[kind] += 1
        if kind == "fw":
            n_fw += 1
            assert ev["src_ip"] != "31.41.59.26"
    assert kinds["fw"] > 0 and kinds["dns"] > 0


def test_scan_tracker_keeps_only_internal_dest_tuples(cfg, now):
    from datetime import datetime, timezone
    from secdigest.detectors import ScanTracker
    seg = SegmentMap(cfg["segments"])
    tr = ScanTracker(cfg, seg)
    ts = now
    # Outbound from restricted/iot must not be retained
    for i in range(500):
        tr.feed({"source": "suricata", "event_type": "flow", "ts": ts,
                 "src_ip": mf.RESTRICTED, "dst_ip": f"8.8.{i % 200}.1", "dport": 443, "action": None})
        tr.feed({"source": "suricata", "event_type": "flow", "ts": ts,
                 "src_ip": mf.IOT, "dst_ip": f"9.9.{i % 200}.1", "dport": 443, "action": None})
    # Internal dests from restricted are kept (compact tuples, not dicts)
    for h in range(10, 17):  # 10.20.10.2 is ignore_dst in the test config
        tr.feed({"source": "suricata", "event_type": "flow", "ts": ts,
                 "src_ip": mf.RESTRICTED, "dst_ip": f"10.20.10.{h}", "dport": 445, "action": None})
    stored = sum(len(v) for v in tr.per_src.values())
    assert stored == 7
    assert all(isinstance(row, tuple) for rows in tr.per_src.values() for row in rows)
    # TLS/dns eve must be ignored
    tr.feed({"source": "suricata", "event_type": "tls", "ts": ts,
             "src_ip": mf.RESTRICTED, "dst_ip": "10.20.10.9", "dport": 443})
    assert sum(len(v) for v in tr.per_src.values()) == 7


def test_iot_tracker_bounds_dests_and_has_no_event_list(cfg, now):
    from secdigest.detectors import IotBaselineTracker
    cfg["detectors"]["iot_baseline"]["max_dsts_per_device"] = 20
    tr = IotBaselineTracker(cfg, SegmentMap(cfg["segments"]))
    ts = now
    for i in range(500):
        tr.feed({"source": "suricata", "event_type": "flow", "ts": ts,
                 "src_ip": mf.IOT, "dst_ip": f"23.45.{i % 200}.{(i * 3) % 200}", "dport": 443,
                 "bytes_toserver": 100, "bytes_toclient": 200})
    assert not hasattr(tr, "events") and not hasattr(tr, "eve")
    o = tr.obs[mf.IOT]
    o["dsts"].trim()
    assert len(o["dsts"]) <= 20
    assert o["bytes"] == 500 * 300
    # Trusted-LAN flows must not enter the IoT observation set
    tr.feed({"source": "suricata", "event_type": "flow", "ts": ts,
             "src_ip": mf.TRUST, "dst_ip": "1.1.1.1", "dport": 443,
             "bytes_toserver": 9, "bytes_toclient": 9})
    assert mf.TRUST not in tr.obs


def test_light_eve_parser_skips_certs_and_matches_flow_bytes():
    from secdigest.parsers import parse_eve_line
    cert = "MIIFa" + ("B" * 800)
    tls = (
        '{"timestamp":"2026-11-10T05:00:00.000000-0500","event_type":"tls",'
        '"src_ip":"10.20.20.20","src_port":41000,"dest_ip":"23.45.67.89","dest_port":443,'
        '"proto":"TCP","tls":{"sni":"cdn.example","certificate":"%s"}}' % cert
    )
    ev = parse_eve_line(tls)
    assert ev["event_type"] == "tls" and ev["sni"] == "cdn.example"
    assert ev["src_ip"] == "10.20.20.20" and ev["dport"] == 443
    assert cert not in ev.values() and "certificate" not in ev
    flow = (
        '{"timestamp":"2026-11-10T05:00:00.000000-0500","event_type":"flow","in_iface":"eth1.20",'
        '"src_ip":"10.20.20.20","src_port":1,"dest_ip":"23.45.67.89","dest_port":4444,"proto":"TCP",'
        '"flow":{"bytes_toserver":150,"bytes_toclient":250,"state":"closed"},"unused":{"x": 1}}'
    )
    ev = parse_eve_line(flow)
    assert ev["event_type"] == "flow" and ev["bytes_toserver"] == 150 and ev["bytes_toclient"] == 250
    assert ev["dport"] == 4444
    other = parse_eve_line('{"timestamp":"2026-11-10T05:00:00.000000-0500","event_type":"http","src_ip":"1.1.1.1"}')
    assert other == {"event_type": "other"}


def test_process_window_does_not_retain_flows(cfg, now, tmp_path):
    """A few thousand restricted/iot outbound flows must not leak into tracker tuple stores."""
    eve = tmp_path / "eve-vol.json"
    lines = []
    base = now.timestamp()
    from datetime import datetime, timezone
    for i in range(3000):
        ts = (now - timedelta(hours=2, seconds=i)).astimezone(TZ).strftime("%Y-%m-%dT%H:%M:%S.%f%z")
        src = mf.IOT if i % 2 == 0 else mf.RESTRICTED
        lines.append(
            '{"timestamp":"%s","event_type":"flow","src_ip":"%s","src_port":%d,'
            '"dest_ip":"8.8.%d.1","dest_port":443,"proto":"TCP",'
            '"flow":{"bytes_toserver":10,"bytes_toclient":20,"state":"closed"}}' % (ts, src, 40000 + i, i % 200)
        )
    eve.write_text("\n".join(lines) + "\n")
    cfg["inputs"]["suricata_eve"] = [str(eve)]
    cfg["inputs"]["filterlog"] = []
    cfg["inputs"]["pihole_log"] = []
    result = process_window(cfg, now, timedelta(hours=24), state={}, include_baseline=True, collect_lists=False)
    assert "events" not in result
    assert result["aggregate"]["counts"]["suricata_flows"] == 3000
    # Outbound-only: no east-west scan tuples needed; IoT baseline is learning so no finding required
    assert all(f["detector"] != "east_west_scan" for f in result["findings"])


def test_scan_tracker_caps_events_and_counts_overflow(cfg, now):
    from secdigest.detectors import ScanTracker
    cfg["detectors"]["scan"]["max_events_per_source"] = 64
    cfg["detectors"]["scan"]["max_unique_dsts"] = 64
    cfg["detectors"]["scan"]["max_sources"] = 8
    tr = ScanTracker(cfg, SegmentMap(cfg["segments"]))
    ts = now
    # 200 distinct internal dests from one restricted host, all in the same second.
    for i in range(200):
        tr.feed({"source": "suricata", "event_type": "flow", "ts": ts,
                 "src_ip": mf.RESTRICTED, "dst_ip": f"10.20.10.{(i % 200) + 10}", "dport": 445, "action": None})
    stored = sum(len(v) for v in tr.per_src.values())
    assert stored <= 64
    st = next(iter(tr.sources.values()))
    assert st.n_overflow > 0 or st.n_unique_overflow > 0
    assert len(st.dsts) <= 64
    findings = tr.finish()
    assert any(f["detector"] == "east_west_scan" and f["severity"] == "HIGH" for f in findings)


def test_scan_tracker_lru_over_sources_preserves_finding(cfg, now):
    from secdigest.detectors import ScanTracker
    cfg["detectors"]["scan"]["max_sources"] = 4
    cfg["detectors"]["scan"]["distinct_hosts_threshold"] = 12
    tr = ScanTracker(cfg, SegmentMap(cfg["segments"]))
    ts = now
    # First source: a clear 20-host scan, then 8 later sources evict it from the LRU.
    scanner = "10.20.30.40"
    for h in range(20):
        tr.feed({"source": "suricata", "event_type": "flow", "ts": ts,
                 "src_ip": scanner, "dst_ip": f"10.20.10.{10 + h}", "dport": 22, "action": None})
    for s in range(8):
        src = f"10.20.30.{50 + s}"
        tr.feed({"source": "suricata", "event_type": "flow", "ts": ts,
                 "src_ip": src, "dst_ip": "10.20.10.10", "dport": 80, "action": None})
    assert len(tr.sources) <= 4
    assert tr.overflow_sources >= 1
    findings = tr.finish()
    assert any(f["detector"] == "east_west_scan" and f["device"] == scanner for f in findings)


def test_scan_tracker_ignores_multicast_and_broadcast(cfg, now):
    from secdigest.detectors import ScanTracker
    tr = ScanTracker(cfg, SegmentMap(cfg["segments"]))
    ts = now
    noise = ["224.0.0.251", "239.255.255.250", "10.20.10.255", "255.255.255.255",
             "10.20.10.0", "0.0.0.0", "127.0.0.1", "169.254.1.1"]
    for i, dst in enumerate(noise):
        tr.feed({"source": "suricata", "event_type": "flow", "ts": ts,
                 "src_ip": mf.RESTRICTED, "dst_ip": dst, "dport": 8000 + i, "action": None})
    assert sum(len(v) for v in tr.per_src.values()) == 0
    # A unicast internal dest is still kept
    tr.feed({"source": "suricata", "event_type": "flow", "ts": ts,
             "src_ip": mf.RESTRICTED, "dst_ip": "10.20.10.40", "dport": 445, "action": None})
    assert sum(len(v) for v in tr.per_src.values()) == 1


def test_seen_external_and_ip_cache_are_capped(cfg, now):
    from secdigest.aggregate import EventAccumulator, SEEN_CAP, seen_cap
    from secdigest.util import _parse_ip_str, _IP_CACHE_SIZE
    assert seen_cap(cfg) <= 32_768
    assert SEEN_CAP <= 32_768
    assert _IP_CACHE_SIZE <= 4096
    assert _parse_ip_str.cache_info().maxsize <= 4096
    cfg["aggregate"]["max_seen_external"] = 32
    acc = EventAccumulator(cfg, SegmentMap(cfg["segments"]), now - timedelta(hours=1), now)
    for i in range(200):
        acc.note_flow_ips("10.20.10.20", f"11.22.{i // 256}.{i % 256}")
    assert len(acc._seen_ips) <= 32
    assert acc._seen_overflow == 200 - 32
    assert acc.n_flows == 200


def test_structure_sizes_are_flat_at_4x_input(cfg, now):
    """Caps, not input size, bound tracker/accumulator structures (no 7.6M-line pytest)."""
    from secdigest.aggregate import EventAccumulator
    from secdigest.detectors import IotBaselineTracker, ScanTracker
    cfg["detectors"]["scan"]["max_events_per_source"] = 64
    cfg["detectors"]["scan"]["max_unique_dsts"] = 64
    cfg["detectors"]["scan"]["max_sources"] = 8
    cfg["detectors"]["iot_baseline"]["max_dsts_per_device"] = 16
    cfg["detectors"]["iot_baseline"]["max_devices"] = 8
    cfg["aggregate"]["max_seen_external"] = 32
    cfg["aggregate"]["max_counter_keys"] = 16
    seg = SegmentMap(cfg["segments"])

    def run(n_events, n_sources, n_ext):
        scan = ScanTracker(cfg, seg)
        iot = IotBaselineTracker(cfg, seg)
        acc = EventAccumulator(cfg, seg, now - timedelta(hours=1), now)
        for s in range(n_sources):
            src = f"10.20.30.{10 + (s % 40)}"
            iot_src = f"10.20.20.{10 + (s % 40)}"
            for i in range(n_events // max(n_sources, 1)):
                dst = f"10.20.10.{10 + (i % 200)}"
                scan.feed({"source": "suricata", "event_type": "flow", "ts": now,
                           "src_ip": src, "dst_ip": dst, "dport": 20 + (i % 80), "action": None})
                iot.feed({"source": "suricata", "event_type": "flow", "ts": now,
                          "src_ip": iot_src, "dst_ip": f"23.45.{(i + s) % 200}.1", "dport": 443,
                          "bytes_toserver": 10, "bytes_toclient": 10})
        for i in range(n_ext):
            acc.note_flow_ips("10.20.10.20", f"11.22.{i // 256}.{i % 256}")
        return {
            "scan_sources": len(scan.sources),
            "scan_events": sum(len(st.events) for st in scan.sources.values()),
            "scan_dsts": sum(len(st.dsts) for st in scan.sources.values()),
            "iot_devices": len(iot.obs),
            "iot_dsts": sum(len(o["dsts"]) for o in iot.obs.values()),
            "seen": len(acc._seen_ips),
        }

    one = run(400, 20, 200)
    four = run(1600, 80, 800)
    assert one["scan_sources"] <= 8 and four["scan_sources"] <= 8
    assert one["scan_events"] <= 8 * 64 and four["scan_events"] <= 8 * 64
    assert one["scan_dsts"] <= 8 * 64 and four["scan_dsts"] <= 8 * 64
    assert one["iot_devices"] <= 8 and four["iot_devices"] <= 8
    # dest counters may sit at cap or 2*cap before trim
    assert one["iot_dsts"] <= 8 * 16 * 2 and four["iot_dsts"] <= 8 * 16 * 2
    assert one["seen"] <= 32 and four["seen"] <= 32
    # 4x input does not grow past the same caps (flat curve at the cap).
    assert four["scan_sources"] == one["scan_sources"] == 8
    assert four["seen"] == one["seen"] == 32


def test_process_window_counts_skipped_trusted_flows(cfg, now, tmp_path):
    eve = tmp_path / "eve-skip.json"
    lines = []
    for i in range(50):
        ts = (now - timedelta(minutes=5, seconds=i)).astimezone(TZ).strftime("%Y-%m-%dT%H:%M:%S.%f%z")
        lines.append(
            '{"timestamp":"%s","event_type":"flow","src_ip":"%s","src_port":%d,'
            '"dest_ip":"8.8.8.%d","dest_port":443,"proto":"TCP",'
            '"flow":{"bytes_toserver":10,"bytes_toclient":20,"state":"closed"}}'
            % (ts, mf.TRUST, 40000 + i, 1 + (i % 50))
        )
    eve.write_text("\n".join(lines) + "\n")
    cfg["inputs"]["suricata_eve"] = [str(eve)]
    cfg["inputs"]["filterlog"] = []
    cfg["inputs"]["pihole_log"] = []
    result = process_window(cfg, now, timedelta(hours=24), state={}, include_baseline=True)
    assert result["aggregate"]["counts"]["suricata_flows"] == 50
    assert all(f["detector"] != "east_west_scan" for f in result["findings"])


def test_event_type_hint_and_parse_iso_suricata():
    from secdigest.parsers import event_type_hint
    from secdigest.util import parse_iso, parse_iso_epoch
    from datetime import timezone
    assert event_type_hint('{"event_type":"flow","src_ip":"1.1.1.1"}') == "flow"
    assert event_type_hint('{"event_type": "tls", "src_ip": "1.1.1.1"}') == "tls"
    assert event_type_hint('{"timestamp":"x"}') is None
    dt = parse_iso("2026-11-10T05:00:00.000000-0500")
    assert dt is not None and dt.tzinfo is not None
    assert dt.astimezone(timezone.utc).hour == 10

    epoch = parse_iso_epoch("2026-11-10T05:00:00.000000-0500")
    assert epoch is not None and abs(epoch - dt.timestamp()) < 1e-6
    assert parse_iso_epoch("2026-11-10T11:00:00+00:00") == parse_iso("2026-11-10T11:00:00+00:00").timestamp()


def test_max_file_age_hours_skips_stale_archives(cfg, now, tmp_path):
    import os
    from datetime import timedelta
    from secdigest.collect import process_window
    stale = tmp_path / "filter.log.old"
    fresh = tmp_path / "filter.log.current"
    line = mf.filterlog_lines(now)[0] + "\n"
    stale.write_text(line)
    fresh.write_text(line)
    old_epoch = (now - timedelta(hours=72)).timestamp()
    fresh_epoch = (now - timedelta(hours=1)).timestamp()
    os.utime(stale, (old_epoch, old_epoch))
    os.utime(fresh, (fresh_epoch, fresh_epoch))
    cfg["inputs"]["filterlog"] = [str(tmp_path / "filter.log.*")]
    cfg["inputs"]["suricata_eve"] = []
    cfg["inputs"]["pihole_log"] = []
    cfg["inputs"]["max_file_age_hours"] = 26
    res = process_window(cfg, now, timedelta(hours=24))
    assert res["stats"]["filterlog_lines"] == 1
