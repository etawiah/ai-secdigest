from datetime import timedelta

import make_fixtures as mf
from secdigest.collect import load_events
from secdigest.detectors import (detect_iot_baseline, detect_policy_dns, detect_scans, detect_segment_alerts,
                                 run_all)
from secdigest.geo import Geo
from secdigest.segments import SegmentMap


def _ev(cfg, now, minutes=24 * 60):
    return load_events(cfg, now, timedelta(minutes=minutes))


def test_scan_detector_high(cfg, now):
    e = _ev(cfg, now)
    f = detect_scans(e["fw"], e["eve"], SegmentMap(cfg["segments"]), cfg)
    scan = [x for x in f if x["detector"] == "east_west_scan"]
    assert len(scan) == 1 and scan[0]["device"] == mf.RESTRICTED and scan[0]["severity"] == "HIGH"
    assert scan[0]["details"]["max_distinct_hosts_in_window"] == 14     # .2 (ignore_dst) excluded
    assert "10.20.10.2" not in scan[0]["details"]["sample_dst_hosts"]


def test_denied_internal_medium(cfg, now):
    e = _ev(cfg, now)
    f = detect_scans(e["fw"], e["eve"], SegmentMap(cfg["segments"]), cfg)
    den = [x for x in f if x["detector"] == "east_west_denied"]
    assert len(den) == 1 and den[0]["device"] == mf.IOT and den[0]["severity"] == "MEDIUM"


def test_scan_threshold_configurable(cfg, now):
    cfg["detectors"]["scan"]["distinct_hosts_threshold"] = 50
    cfg["detectors"]["scan"]["denied_internal_threshold"] = 100
    e = _ev(cfg, now)
    assert detect_scans(e["fw"], e["eve"], SegmentMap(cfg["segments"]), cfg) == []


def test_scan_window_spreads_out(cfg, now):
    cfg["detectors"]["scan"]["window_minutes"] = 0   # events 6s apart never share a 0-minute window
    cfg["detectors"]["scan"]["denied_internal_threshold"] = 1000
    e = _ev(cfg, now)
    assert detect_scans(e["fw"], e["eve"], SegmentMap(cfg["segments"]), cfg) == []


def test_trusted_segment_not_watched_for_scans(cfg, now):
    cfg["detectors"]["scan"]["source_segments"] = ["iot"]
    e = _ev(cfg, now)
    f = detect_scans(e["fw"], e["eve"], SegmentMap(cfg["segments"]), cfg)
    assert all(x["device"] != mf.RESTRICTED for x in f)


def test_segment_suricata_alerts(cfg, now):
    e = _ev(cfg, now)
    f = detect_segment_alerts(e["eve"], SegmentMap(cfg["segments"]), cfg)
    by = {x["device"]: x for x in f}
    assert by[mf.RESTRICTED]["severity"] == "HIGH" and by[mf.RESTRICTED]["details"]["sid"] == 2999001
    assert by[mf.IOT]["severity"] == "MEDIUM"
    assert mf.EXT_SCANNER not in by                    # WAN alert on trusted host: not this detector
    assert by[mf.RESTRICTED]["entities"] == [mf.EXT_CNC]


def test_malware_category_without_sev1_is_high(cfg, now):
    e = _ev(cfg, now)
    for ev in e["eve"]:
        if ev.get("sid") == 2999001:
            ev["severity"] = 3
    f = detect_segment_alerts(e["eve"], SegmentMap(cfg["segments"]), cfg)
    assert [x for x in f if x["device"] == mf.RESTRICTED][0]["severity"] == "HIGH"


def test_policy_dns_categories_suffix_match(cfg, now):
    e = _ev(cfg, now)
    f = detect_policy_dns(e["dns"], SegmentMap(cfg["segments"]), cfg)
    cats = {x["details"]["category"]: x for x in f}
    assert set(cats) == {"malware", "phishing", "adult", "vpn_proxy"}
    assert all(x["device"] == mf.RESTRICTED for x in f)
    assert cats["malware"]["details"]["lookups"] == 1 and cats["malware"]["details"]["blocked_by_pihole"] == 1
    # notbadware.example must NOT match badware.example; trusted lookups are ignored
    assert "notbadware.example" not in cats["malware"]["details"]["sample_domains"]
    assert all(x["severity"] == "MEDIUM" for x in f)


def test_policy_dns_high_category_opt_in(cfg, now):
    cfg["detectors"]["policy_dns"]["high_categories"] = ["malware"]
    e = _ev(cfg, now)
    f = detect_policy_dns(e["dns"], SegmentMap(cfg["segments"]), cfg)
    assert [x["severity"] for x in f if x["details"]["category"] == "malware"] == ["HIGH"]


def test_policy_dns_no_lists_is_noop(cfg, now):
    cfg["detectors"]["policy_dns"]["categories"] = {"malware": "/nonexistent/list.txt"}
    e = _ev(cfg, now)
    assert detect_policy_dns(e["dns"], SegmentMap(cfg["segments"]), cfg) == []


def test_iot_baseline_learning_then_detect(cfg, now):
    e = _ev(cfg, now)
    seg = SegmentMap(cfg["segments"])
    state = {}
    # Learning period: nothing reported, baseline recorded
    assert detect_iot_baseline(e["fw"], e["eve"], seg, cfg, state, now) == []
    dev = state["iot_devices"][mf.IOT]
    assert mf.EXT_KNOWN in dev["dsts"] and mf.EXT_CNC in dev["dsts"]
    # Pretend device learned 10 days ago with a modest history and only EXT_KNOWN:443 known
    dev["first_seen"] = int((now - timedelta(days=10)).timestamp())
    dev["dsts"] = {mf.EXT_KNOWN: 1}
    dev["ports"] = {"443": 1}
    dev["daily_bytes"] = {f"2026-11-0{d}": 1_000_000 for d in range(3, 9)}
    f = detect_iot_baseline(e["fw"], e["eve"], seg, cfg, state, now, geo=Geo())
    kinds = {x["detector"]: x for x in f}
    assert kinds["iot_new_outbound"]["details"]["sample_new_dst_ips"] == [mf.EXT_CNC]
    assert kinds["iot_new_outbound"]["details"]["new_ports"] == ["4444"]
    assert kinds["iot_new_outbound"]["details"]["geoip"] is False       # no mmdb -> skipped gracefully
    assert kinds["iot_volume_spike"]["details"]["bytes_window"] == 550_000_000
    # Second run same day: now everything is known; today's bytes overwritten not appended
    f2 = detect_iot_baseline(e["fw"], e["eve"], seg, cfg, state, now)
    assert [x["detector"] for x in f2] == ["iot_volume_spike"]
    assert list(state["iot_devices"][mf.IOT]["daily_bytes"]).count("2026-11-10") == 1


def test_iot_baseline_no_update_flag(cfg, now):
    e = _ev(cfg, now)
    state = {}
    detect_iot_baseline(e["fw"], e["eve"], SegmentMap(cfg["segments"]), cfg, state, now, update=False)
    assert state["iot_devices"] == {}


def test_geo_missing_mmdb_is_graceful(tmp_path):
    g = Geo(str(tmp_path / "GeoLite2-Country.mmdb"), "")
    assert g.available is False and g.country("1.1.1.1") is None and g.asn("1.1.1.1") is None


def test_iot_geo_new_country_and_asn(cfg, now):
    class FakeGeo:
        available = True

        def country(self, ip):
            return {mf.EXT_KNOWN: "US", mf.EXT_CNC: "ZZ"}.get(ip)

        def asn(self, ip):
            return {mf.EXT_KNOWN: "AS1", mf.EXT_CNC: "AS64500"}.get(ip)
    e = _ev(cfg, now)
    state = {"iot_devices": {mf.IOT: {"first_seen": 0, "dsts": {mf.EXT_KNOWN: 1}, "ports": {"443": 1},
                                      "asns": {"AS1": 1}, "countries": {"US": 1}, "daily_bytes": {}}}}
    f = detect_iot_baseline(e["fw"], e["eve"], SegmentMap(cfg["segments"]), cfg, state, now, geo=FakeGeo())
    d = [x for x in f if x["detector"] == "iot_new_outbound"][0]["details"]
    assert d["new_asns"] == ["AS64500"] and d["new_countries"] == ["ZZ"]


def test_run_all_sorted_high_first(cfg, now):
    f = run_all(_ev(cfg, now), SegmentMap(cfg["segments"]), cfg, {}, now)
    sev = [x["severity"] for x in f]
    assert sev == sorted(sev, key=lambda s: {"HIGH": 0, "MEDIUM": 1, "LOW": 2}[s])
    assert sum(1 for s in sev if s == "HIGH") == 2
