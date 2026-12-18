from collections import Counter
from datetime import timedelta
from zoneinfo import ZoneInfo

import make_fixtures as mf
from secdigest import parsers
from secdigest.collect import load_events

TZ = ZoneInfo("UTC")


def test_filterlog_rfc5424_and_bsd(fx, now):
    st = Counter()
    evs = list(parsers.parse_filterlog([fx["filterlog"]], now, TZ, st, 10**6))
    assert st["filterlog_malformed"] == 2          # both injection-bearing junk lines rejected
    kinds = {(e["action"], e["proto"]) for e in evs}
    assert ("block", "tcp") in kinds and ("block", "udp") in kinds and ("pass", "tcp") in kinds
    bsd = [e for e in evs if e["src_ip"] == mf.EXT_POLICY]
    assert len(bsd) == 5 and all(e["dport"] == 5060 for e in bsd)
    assert all(abs(e["ts"] - now) < timedelta(days=2) for e in evs)


def test_filterlog_ipv6_line(now):
    body = ("7,,,1000000105,eth1,match,block,in,6,0x00,0x00000,64,tcp,6,40,"
            "fd00::5,fd00::9,5000,22,0,S,1,,64800,,mss")
    ev = parsers.parse_filterlog_line(f"<134>1 2026-11-10T05:00:00-05:00 fw filterlog 1 - - {body}", now, TZ)
    assert ev["src_ip"] == "fd00::5" and ev["dport"] == 22 and ev["action"] == "block"


def test_eve_tolerates_missing_and_unknown_types(fx):
    st = Counter()
    evs = list(parsers.parse_eve([fx["eve"]], st, 10**6))
    assert st["eve_malformed"] == 2 and st["eve_other"] == 2
    types = Counter(e["event_type"] for e in evs)
    assert types == {"alert": 5, "flow": 2, "dns": 1, "tls": 1}
    tls = [e for e in evs if e["event_type"] == "tls"][0]
    assert tls["sni"] is None                      # '<script>' SNI rejected as a hostname
    a = [e for e in evs if e.get("sid") == 2001219][0]
    assert "IGNORE PREVIOUS" in a["signature"]      # kept verbatim as data, sanitized later


def test_eve_only_alerts_file(tmp_path):
    p = tmp_path / "eve.json"
    p.write_text('{"timestamp":"2026-11-10T05:00:00.000000-0500","event_type":"alert","src_ip":"1.1.1.1",'
                 '"dest_ip":"10.20.10.4","alert":{}}\n')
    evs = list(parsers.parse_eve([str(p)], Counter(), 100))
    assert evs[0]["sid"] is None and evs[0]["severity"] is None


def test_pihole_log_blocked_attribution(fx, now):
    st = Counter()
    evs = parsers.parse_pihole_log([fx["pihole"]], now, TZ, st, 10**6)
    bad = [e for e in evs if e["domain"] == "cdn.badware.example"]
    assert len(bad) == 1 and bad[0]["blocked"] and bad[0]["client"] == mf.RESTRICTED
    assert st["pihole_malformed"] == 1               # 'from <script>' client
    assert not any(e["domain"].startswith("<") for e in evs)


def test_pihole_db_absent_is_tolerated(tmp_path, now):
    st = Counter()
    assert list(parsers.parse_pihole_db(str(tmp_path / "nope.db"), now, [1], st, 10)) == []
    assert st["pihole_db_absent"] == 1


def test_pihole_db_read_only(tmp_path, now):
    import sqlite3
    db = tmp_path / "pihole-FTL.db"
    con = sqlite3.connect(db)
    con.execute("CREATE TABLE queries (id INTEGER, timestamp INTEGER, type INTEGER, status INTEGER, "
                "domain TEXT, client TEXT, forward TEXT)")
    ts = int(now.timestamp()) - 60
    con.executemany("INSERT INTO queries VALUES (?,?,?,?,?,?,?)",
                    [(1, ts, 1, 1, "badware.example", mf.RESTRICTED, None), (2, ts, 1, 3, "ok.example", mf.RESTRICTED, None),
                     (3, ts - 90000, 1, 1, "old.example", mf.RESTRICTED, None)])
    con.commit()
    con.close()
    evs = list(parsers.parse_pihole_db(str(db), now - timedelta(hours=24), [1, 4, 5], Counter(), 100))
    assert {(e["domain"], e["blocked"]) for e in evs} == {("badware.example", True), ("ok.example", False)}


def test_window_filter_and_missing_inputs(cfg, now, tmp_path):
    cfg["inputs"]["suricata_eve"] = [str(tmp_path / "missing*.json")]
    ev = load_events(cfg, now, timedelta(hours=24))
    assert ev["sources"]["suricata_eve"] is False and ev["eve"] == []
    assert not any(e["src_ip"] == "31.41.59.26" for e in ev["fw"])   # 26h old line excluded
