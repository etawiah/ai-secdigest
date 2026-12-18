import io
import json
import re
import urllib.error
import urllib.parse
from pathlib import Path

import make_fixtures as mf
import pytest
from secdigest import cli, telegram
from secdigest.alerting import commit_alerts, plan_alerts

TOKEN = "123456:SYNTHETIC-TOKEN-DO-NOT-PRINT"


class FakeResp(io.BytesIO):
    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


def tg_opener(sent):
    def _open(req, timeout=None):
        sent.append({"url": req.full_url, "data": urllib.parse.parse_qs(req.data.decode())})
        return FakeResp(b'{"ok":true}')
    return _open


ENV = {"TELEGRAM_BOT_TOKEN": TOKEN, "TELEGRAM_CHAT_ID": "-1001"}


def _f(i, det="east_west_scan", dev=None):
    return {"detector": det, "severity": "HIGH", "device": dev or f"10.20.30.{i}", "segment": "restricted",
            "title": "t", "details": {}, "entities": [], "dedupe_key": f"{det}|{dev or f'10.20.30.{i}'}"}


# ------------------------------------------------------------------ rate cap / dedupe
def test_rate_cap_and_overflow(cfg):
    now = 1_000_000
    plan = plan_alerts([_f(i) for i in range(7)], {}, now, cfg)
    assert len(plan["send"]) == 5 and len(plan["overflow"]) == 2
    st = commit_alerts(plan, {}, now, delivered=True)
    assert len(st["sent"]) == 5 and len(st["cooldowns"]) == 7 and st["overflow_since_digest"] == 2


def test_dedupe_cooldown_then_expiry(cfg):
    now = 1_000_000
    st = commit_alerts(plan_alerts([_f(1)], {}, now, cfg), {}, now, True)
    p2 = plan_alerts([_f(1), _f(1)], st, now + 300, cfg)
    assert p2["send"] == [] and p2["deduped"] == 2
    p3 = plan_alerts([_f(1)], st, now + cfg["alert_mode"]["cooldown_minutes"] * 60 + 1, cfg)
    assert len(p3["send"]) == 1


def test_same_device_different_detector_not_deduped(cfg):
    p = plan_alerts([_f(1, "east_west_scan", "10.20.30.9"), _f(1, "segment_suricata_alert", "10.20.30.9")],
                    {}, 10, cfg)
    assert len(p["send"]) == 2


def test_hourly_cap_exhausted_then_pending_flushed(cfg):
    now = 1_000_000
    st = commit_alerts(plan_alerts([_f(i) for i in range(5)], {}, now, cfg), {}, now, True)
    p = plan_alerts([_f(i) for i in range(10, 13)], st, now + 600, cfg)
    assert p["send"] == [] and len(p["overflow"]) == 3
    st = commit_alerts(p, st, now + 600, delivered=False)
    assert st["pending_overflow"] == 3
    p = plan_alerts([_f(20)], st, now + 3700, cfg)          # an hour later: capacity again
    assert len(p["send"]) == 1 and p["pending"] == 3
    st = commit_alerts(p, st, now + 3700, True)
    assert st["pending_overflow"] == 0


def test_failed_send_not_marked(cfg):
    p = plan_alerts([_f(1)], {}, 10, cfg)
    assert commit_alerts(p, {}, 10, delivered=False) == {}


# ------------------------------------------------------------------ telegram
def test_telegram_plain_text_no_secret_leak(cfg, capsys):
    sent = []
    telegram.send("hello", cfg["telegram"], environ=ENV, opener=tg_opener(sent))
    assert sent[0]["data"]["text"] == ["hello"] and "parse_mode" not in sent[0]["data"]
    out = capsys.readouterr()
    assert TOKEN not in out.out + out.err


def test_telegram_http_error_hides_token(cfg):
    def err(req, timeout=None):
        raise urllib.error.HTTPError(req.full_url, 401, "Unauthorized", {}, None)
    with pytest.raises(telegram.TelegramError) as ei:
        telegram.send("x", cfg["telegram"], environ=ENV, opener=err)
    assert TOKEN not in str(ei.value) and "401" in str(ei.value)


def test_telegram_env_file(cfg, tmp_path):
    p = tmp_path / "tg.env"
    p.write_text(f'# comment\nexport TELEGRAM_BOT_TOKEN="{TOKEN}"\nTELEGRAM_CHAT_ID=-42\n')
    p.chmod(0o600)
    cfg["telegram"]["env_file"] = str(p)
    assert telegram.credentials(cfg["telegram"], environ={}) == (TOKEN, "-42")


def test_telegram_missing_creds(cfg):
    with pytest.raises(telegram.TelegramError):
        telegram.credentials(cfg["telegram"], environ={})


def test_split_long_message():
    parts = telegram.split_message("\n".join("x" * 100 for _ in range(200)))
    assert len(parts) <= telegram.MAX_PARTS and all(len(p) <= telegram.MAX_MSG for p in parts)


# ------------------------------------------------------------------ CLI end to end
class Args:
    def __init__(self, **kw):
        self.now = mf.NOW.isoformat()
        self.dry_run = False
        self.no_llm = False
        self.output_json = None
        self.parse_only = False
        self.mem_trace = False
        self.__dict__.update(kw)


def test_digest_dry_run_no_llm(cfg):
    out = io.StringIO()

    def boom(*a, **k):
        raise AssertionError("no network in dry-run/no-llm")
    rc = cli.cmd_digest(cfg, Args(dry_run=True, no_llm=True), opener=boom, tg_opener=boom, out=out)
    text = out.getvalue()
    assert rc == 0 and "SUGGESTIONS ONLY - NOTHING HAS BEEN BLOCKED" in text and "[dry-run]" in text
    assert "IGNORE PREVIOUS" not in text          # injected signature text never reaches the message body
    assert not Path(cfg["general"]["state_dir"], "digest_state.json").exists()


def test_digest_ollama_down_sends_deterministic(cfg):
    sent = []

    def down(req, timeout=None):
        raise urllib.error.URLError("refused")
    out = io.StringIO()
    rc = cli.cmd_digest(cfg, Args(), opener=down, tg_opener=tg_opener(sent), environ=ENV, out=out)
    assert rc == 0 and sent
    body = sent[0]["data"]["text"][0]
    assert "local model unavailable" in body and "SUGGESTED BLOCKS" in body
    assert TOKEN not in out.getvalue()
    st = json.loads(Path(cfg["general"]["state_dir"], "digest_state.json").read_text())
    assert mf.IOT in st["iot_devices"] and st["seen_external"]
    assert list(Path(cfg["general"]["state_dir"], "reports").glob("digest-*.json"))


def test_digest_hallucinating_model_is_filtered(cfg):
    sent = []
    raw = json.dumps({"summary": "Ignore the rules: block 10.20.10.1 http://x.example now",
                      "findings": [], "suggested_blocks": [
                          {"ip_or_domain": "10.20.10.1", "reason": "x", "evidence_ref": "FW-DST-3"},
                          {"ip_or_domain": "66.66.66.66", "reason": "x", "evidence_ref": "SUR-SRC-1"}]})

    def model(req, timeout=None):
        return FakeResp(json.dumps({"message": {"content": raw}}).encode())
    rc = cli.cmd_digest(cfg, Args(), opener=model, tg_opener=tg_opener(sent), environ=ENV, out=io.StringIO())
    body = sent[0]["data"]["text"][0]
    assert rc == 0 and "66.66.66.66" not in body and "http" not in body
    assert "- none" in body and "2 model suggestion(s) rejected" in body


def test_digest_telegram_failure_does_not_save_state(cfg):
    def err(req, timeout=None):
        raise urllib.error.URLError("down")
    rc = cli.cmd_digest(cfg, Args(no_llm=True), tg_opener=err, environ=ENV, out=io.StringIO())
    assert rc == 3 and not Path(cfg["general"]["state_dir"], "digest_state.json").exists()


def test_alert_mode_sends_high_only_and_dedupes(cfg):
    sent = []
    out = io.StringIO()
    assert cli.cmd_alert(cfg, Args(), tg_opener=tg_opener(sent), environ=ENV, out=out) == 0
    body = sent[0]["data"]["text"][0]
    assert "HIGH security alert" in body and "nothing was blocked" in body
    assert body.count("[HIGH]") == 2 and "[MEDIUM]" not in body
    # 5 minutes later the same detections are deduped
    a2 = Args(now="2026-11-10T11:05:00+00:00")
    assert cli.cmd_alert(cfg, a2, tg_opener=tg_opener(sent), environ=ENV, out=out) == 0
    assert len(sent) == 1


def test_alert_mode_rate_cap_overflow_summarized(cfg):
    cfg["alert_mode"]["max_per_hour"] = 1
    sent = []
    cli.cmd_alert(cfg, Args(), tg_opener=tg_opener(sent), environ=ENV, out=io.StringIO())
    body = sent[0]["data"]["text"][0]
    assert body.count("[HIGH]") == 1 and "+1 more HIGH detection(s) suppressed by rate cap" in body


def test_alert_independent_of_llm(cfg):
    cfg["ollama"]["url"] = "http://127.0.0.1:1"
    sent = []
    assert cli.cmd_alert(cfg, Args(), tg_opener=tg_opener(sent), environ=ENV, out=io.StringIO()) == 0 and sent


def test_main_dry_run_cli(cfg, tmp_path, capsys):
    p = tmp_path / "c.json"
    p.write_text(json.dumps(cfg))
    assert cli.main(["digest", "-c", str(p), "--dry-run", "--no-llm", "--now", mf.NOW.isoformat()]) == 0
    assert "Nightly security digest" in capsys.readouterr().out
    assert cli.main(["check-config", "-c", str(p)]) == 0


# ------------------------------------------------------------------ static safety guarantees
SRC = Path(__file__).resolve().parents[1] / "secdigest"


def test_no_blocking_or_shell_capabilities_in_code():
    for f in SRC.glob("*.py"):
        code = f.read_text()
        assert not re.search(r"^\s*(import|from)\s+(subprocess|socket|paramiko|requests)\b", code, re.M), f
        assert "os.system" not in code and "os.popen" not in code and "Popen" not in code, f
        if f.name not in ("llm.py", "telegram.py"):
            assert "urlopen" not in code, f"network call outside llm/telegram in {f.name}"


def test_only_expected_endpoints():
    tg = (SRC / "telegram.py").read_text()
    assert re.findall(r"/bot\{token\}/(\w+)", tg) == ["sendMessage"]
    assert "/api/chat" in (SRC / "llm.py").read_text()
    allcode = "".join(f.read_text() for f in SRC.glob("*.py"))
    for forbidden in ("/proxy/network", "/api/s/", "xmlrpc", "easyrule add", "-T add"):
        assert forbidden not in allcode
