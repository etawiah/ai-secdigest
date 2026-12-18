import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tests" / "fixtures"))

import make_fixtures as mf  # noqa: E402
from secdigest.config import load_config  # noqa: E402


def make_cfg(tmp_path: Path, paths: dict, **over) -> dict:
    import json
    cfg = {
        "general": {"state_dir": str(tmp_path / "state"), "timezone": "UTC"},
        "inputs": {"filterlog": [paths["filterlog"]], "suricata_eve": [paths["eve"]],
                   "pihole_log": [paths["pihole"]]},
        "segments": {
            "restricted": {"subnets": ["10.20.30.0/24"], "interfaces": ["eth1.30"]},
            "iot": {"subnets": ["10.20.20.0/24"], "interfaces": ["eth1.20"]},
            "trusted": {"subnets": ["10.20.10.0/24"], "interfaces": ["eth1"]},
        },
        "allowlist": {"ips": ["10.20.10.1", "10.20.10.2"], "domains": ["vendor.example"]},
        "detectors": {"scan": {"ignore_dst": ["10.20.10.2"]},
                      "policy_dns": {"categories": paths["categories"]}},
        "ollama": {"url": "http://127.0.0.1:9", "timeout_seconds": 2},
        "telegram": {"env_file": "", "api_base": "https://telegram.invalid"},
    }
    for k, v in over.items():
        cfg.setdefault(k, {}).update(v)
    p = tmp_path / "config.json"
    p.write_text(json.dumps(cfg))
    return load_config(p)


@pytest.fixture
def fx(tmp_path):
    paths = mf.write_all(tmp_path / "logs")
    return paths


@pytest.fixture
def cfg(tmp_path, fx):
    return make_cfg(tmp_path, fx)


@pytest.fixture
def now():
    return mf.NOW
