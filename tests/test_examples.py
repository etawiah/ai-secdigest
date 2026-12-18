from pathlib import Path

from secdigest.config import load_config
from secdigest.detectors import load_category_lists

ROOT = Path(__file__).resolve().parents[1]


def test_example_config_loads():
    cfg = load_config(ROOT / "config.example.toml")
    assert set(cfg["segments"]) == {"restricted", "iot", "trusted"}
    assert cfg["ollama"]["model"] == "qwen2.5:7b-instruct"
    assert cfg["general"]["timezone"] == "UTC"


def test_example_category_lists_all_formats():
    cats = {p.stem: str(p) for p in (ROOT / "examples" / "categories").glob("*.txt")}
    idx = load_category_lists(cats)
    assert idx == {"badware.example": {"malware"}, "phish.example": {"phishing"},
                   "adult-site.example": {"adult"}, "vpn-bypass.example": {"vpn_proxy"}}


def test_systemd_units_have_no_restart_or_privilege():
    for f in (ROOT / "systemd").glob("*.service"):
        t = f.read_text()
        assert "User=secdigest" in t and "NoNewPrivileges=yes" in t and "Restart=" not in t
        assert "MemoryMax=512M" in t and "MemoryHigh=400M" in t
    alert = (ROOT / "systemd" / "secdigest-alert.service").read_text()
    assert "TimeoutStartSec=120" in alert
    assert "UTC" in (ROOT / "systemd" / "secdigest-digest.timer").read_text()
