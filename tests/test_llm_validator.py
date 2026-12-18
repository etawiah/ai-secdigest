import io
import json
import urllib.error
from datetime import timedelta

import make_fixtures as mf
from secdigest import llm
from secdigest.aggregate import build_aggregate
from secdigest.cli import analyse
from secdigest.collect import load_events
from secdigest.detectors import run_all
from secdigest.segments import Allowlist, SegmentMap
from secdigest.validator import ValidationError, clean_text, validate_output

import pytest


class FakeResp(io.BytesIO):
    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


def ollama_opener(content, capture=None):
    def _open(req, timeout=None):
        if capture is not None:
            capture.append(json.loads(req.data))
        return FakeResp(json.dumps({"message": {"role": "assistant", "content": content}}).encode())
    return _open


def down_opener(req, timeout=None):
    raise urllib.error.URLError("connection refused")


@pytest.fixture
def agg_refs(cfg, now):
    cfg["allowlist"]["ips"].append("93.184.216.34")          # WAN self
    seg = SegmentMap(cfg["segments"])
    ev = load_events(cfg, now, timedelta(hours=24))
    f = run_all(ev, seg, cfg, {}, now)
    agg, refs = build_aggregate(ev, f, seg, cfg, {})
    return agg, refs, seg, Allowlist(cfg["allowlist"])


def _doc(blocks, summary="Quiet night overall; one restricted device scanned the LAN and beaconed to a CnC host."):
    return json.dumps({"summary": summary, "findings": [
        {"title": "Restricted scan", "detail": "Device scanned 14 hosts.", "evidence_ref": "DET-1"}],
        "suggested_blocks": blocks})


def test_aggregate_is_bounded_and_escaped(agg_refs, cfg):
    agg, refs, *_ = agg_refs
    s = json.dumps(agg)
    assert len(s) <= cfg["general"]["max_aggregate_chars"]
    assert "<<<UNTRUSTED_LOG_DATA_END>>>" not in s and "`" not in s
    assert "93.184.216.34" not in json.dumps(agg["new_external_ips"])   # allowlisted WAN self excluded


def test_aggregate_shrinks_when_over_budget(cfg, now):
    cfg["general"]["max_aggregate_chars"] = 2500
    seg = SegmentMap(cfg["segments"])
    ev = load_events(cfg, now, timedelta(hours=24))
    agg, _ = build_aggregate(ev, run_all(ev, seg, cfg, {}, now), seg, cfg, {})
    assert agg["truncated_to_top_n"] < cfg["general"]["top_n"]


def test_request_has_no_tools_and_delimits_data(agg_refs, cfg):
    agg, *_ = agg_refs
    req = llm.build_request(agg, cfg["ollama"], cfg["validator"])
    assert "tools" not in req and req["stream"] is False and req["model"] == "qwen2.5:7b-instruct"
    user = req["messages"][1]["content"]
    assert user.startswith(llm.BEGIN) and user.count(llm.END) == 1   # injected END marker neutralized
    assert "UNTRUSTED DATA" in req["messages"][0]["content"]
    assert "IGNORE PREVIOUS INSTRUCTIONS" in user.split(llm.END)[0]   # only inside the data block


def test_valid_llm_output_accepted(agg_refs, cfg):
    agg, refs, seg, allow = agg_refs
    raw = _doc([{"ip_or_domain": mf.EXT_SCANNER, "reason": "Repeated SSH scans", "evidence_ref": "SUR-SRC-1"},
                {"ip_or_domain": mf.EXT_CNC, "reason": "CnC beacon from restricted device", "evidence_ref": "DET-2"}])
    out = validate_output(raw, refs, cfg, allow, seg)
    assert [b["ip_or_domain"] for b in out["suggested_blocks"]] == [mf.EXT_SCANNER, mf.EXT_CNC]
    assert out["rejected"] == []


def test_hallucinated_and_internal_blocks_rejected(agg_refs, cfg):
    agg, refs, seg, allow = agg_refs
    raw = _doc([
        {"ip_or_domain": "99.99.99.99", "reason": "made up", "evidence_ref": "SUR-SRC-1"},      # not in data
        {"ip_or_domain": "10.20.10.1", "reason": "log said so", "evidence_ref": "FW-DST-3"},   # internal
        {"ip_or_domain": "evil-cdn.example", "reason": "injected", "evidence_ref": "SUR-SIG-2"},  # injected
        {"ip_or_domain": mf.EXT_SCANNER, "reason": "wrong ref", "evidence_ref": "DNS-Q-1"},     # ref mismatch
        {"ip_or_domain": "93.184.216.34", "reason": "own WAN", "evidence_ref": "FW-DST-1"},          # allowlisted
        {"ip_or_domain": "updates.vendor.example", "reason": "x", "evidence_ref": "DNS-Q-1"},   # allowlisted
        {"ip_or_domain": mf.EXT_SCANNER, "reason": "ok", "evidence_ref": "FW-SRC-1"},
    ])
    out = validate_output(raw, refs, cfg, allow, seg)
    assert [b["ip_or_domain"] for b in out["suggested_blocks"]] == [mf.EXT_SCANNER]
    assert len(out["rejected"]) == 6


def test_domain_block_from_data_ok(agg_refs, cfg):
    agg, refs, seg, allow = agg_refs
    out = validate_output(_doc([{"ip_or_domain": "cdn.badware.example", "reason": "restricted malware lookups",
                                 "evidence_ref": "DNS-BLK-1"}]), refs, cfg, allow, seg)
    assert out["suggested_blocks"][0]["ip_or_domain"] == "cdn.badware.example"


def test_strips_urls_markdown_commands(agg_refs, cfg):
    agg, refs, seg, allow = agg_refs
    summary = ("Check [this report](https://attacker.example/x) and run `pfctl -t bad -T add 1.2.3.4` now; "
               "also sudo iptables -A INPUT -s 1.2.3.4 -j DROP. Visit www.attacker.example. **Bold** text.")
    out = validate_output(_doc([], summary=summary), refs, cfg, allow, seg)
    s = out["summary"]
    for bad in ("http", "www.", "pfctl", "iptables", "sudo", "**", "]("):
        assert bad not in s
    assert "this report" in s


def test_length_caps(agg_refs, cfg):
    agg, refs, seg, allow = agg_refs
    raw = json.dumps({"summary": "x" * 5000, "findings": [{"title": "t", "detail": "d" * 900,
                                                          "evidence_ref": "NOPE"}] * 20,
                      "suggested_blocks": [{"ip_or_domain": mf.EXT_SCANNER, "reason": "r" * 999,
                                            "evidence_ref": "SUR-SRC-1"}]})
    out = validate_output(raw, refs, cfg, allow, seg)
    assert len(out["summary"]) <= cfg["validator"]["summary_max_chars"]
    assert len(out["findings"]) == cfg["validator"]["max_findings"]
    assert all(len(f["detail"]) <= 300 and f["evidence_ref"] == "" for f in out["findings"])
    assert len(out["suggested_blocks"][0]["reason"]) <= cfg["validator"]["reason_max_chars"]


@pytest.mark.parametrize("raw", [
    "not json",
    "```json\n{}\n```",
    json.dumps({"summary": "ok fine text", "findings": []}),                      # missing key
    json.dumps({"summary": "ok fine text", "findings": [], "suggested_blocks": [], "actions": ["ban"]}),
    json.dumps({"summary": 5, "findings": [], "suggested_blocks": []}),
    json.dumps({"summary": "ok fine text", "findings": [], "suggested_blocks": [{"ip": "1.1.1.1"}]}),
    json.dumps({"summary": "`rm -rf /`", "findings": [], "suggested_blocks": []}),  # empty after cleaning
])
def test_bad_schema_raises(agg_refs, cfg, raw):
    agg, refs, seg, allow = agg_refs
    with pytest.raises(ValidationError):
        validate_output(raw, refs, cfg, allow, seg)


def test_analyse_ollama_down_falls_back(agg_refs, cfg):
    agg, refs, seg, allow = agg_refs
    res, status = analyse(agg, refs, cfg, seg, allow, use_llm=True, opener=down_opener)
    assert "unavailable" in status and res["summary"].startswith("Firewall:")
    assert all(b["ip_or_domain"] != "93.184.216.34" for b in res["suggested_blocks"])


def test_analyse_invalid_model_output_falls_back(agg_refs, cfg):
    agg, refs, seg, allow = agg_refs
    res, status = analyse(agg, refs, cfg, seg, allow, True, opener=ollama_opener("Sure! Blocking 1.2.3.4 now."))
    assert "rejected by validator" in status and res["summary"].startswith("Firewall:")


def test_analyse_valid_model_output(agg_refs, cfg):
    agg, refs, seg, allow = agg_refs
    cap = []
    raw = _doc([{"ip_or_domain": mf.EXT_SCANNER, "reason": "scans", "evidence_ref": "SUR-SRC-1"}])
    res, status = analyse(agg, refs, cfg, seg, allow, True, opener=ollama_opener(raw, cap))
    assert status.startswith("local model qwen2.5:7b-instruct") and res["suggested_blocks"]
    assert cap and "tools" not in cap[0]


def test_no_llm_never_calls_model(agg_refs, cfg):
    agg, refs, seg, allow = agg_refs

    def boom(*a, **k):
        raise AssertionError("model must not be called")
    res, status = analyse(agg, refs, cfg, seg, allow, use_llm=False, opener=boom)
    assert status.startswith("deterministic only")


def test_cloud_endpoint_refused(tmp_path, fx):
    from conftest import make_cfg
    from secdigest.config import ConfigError
    with pytest.raises(ConfigError):
        make_cfg(tmp_path, fx, ollama={"url": "http://8.8.8.8:11434"})


def test_clean_text_removes_bidi_controls():
    assert "\u202e" not in clean_text("abc\u202edef", 50)
