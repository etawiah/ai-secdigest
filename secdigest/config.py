"""Configuration loading (TOML, or JSON for Python < 3.11 hosts)."""
from __future__ import annotations

import copy
import ipaddress
import json
import os
from pathlib import Path

try:  # Python 3.11+
    import tomllib  # type: ignore
except ModuleNotFoundError:  # pragma: no cover
    tomllib = None

DEFAULTS: dict = {
    "general": {
        "timezone": "UTC",   # used for display + BSD-syslog timestamps
        "log_timezone": "",               # tz of BSD syslog lines; "" = same as timezone
        "window_hours": 24,
        "state_dir": "/var/lib/secdigest",
        "top_n": 10,
        "max_aggregate_chars": 14000,
        "max_events_per_source": 50_000_000,  # 24h+ of eve flow+tls can exceed 8M; 4x that is ~34M
    },
    "aggregate": {
        "max_items_per_section": 10,   # top-N rows per aggregate section (overrides general.top_n)
        "max_counter_keys": 5000,      # eviction cap for streaming counters
        "max_evidence_items": 8,       # samples/entities retained per detection
        "max_seen_external": 32_768,   # unique external IPs kept for the seen-baseline
    },
    "inputs": {
        "filterlog": [],          # list of paths/globs (rotated files ok, .gz ok)
        "suricata_eve": [],       # list of eve.json paths/globs
        "pihole_log": [],         # list of pihole.log / dnsmasq paths/globs
        "pihole_ftl_db": "",      # optional pihole-FTL.db (opened read-only)
        "pihole_blocked_status": [1, 4, 5, 6, 7, 8, 9, 10, 11, 15, 16, 18],
        "max_file_age_hours": 0,  # >0 skips files whose mtime is older than now - max_file_age_hours
    },
    "segments": {},              # name -> {subnets=[...], interfaces=[...]}
    "allowlist": {"ips": [], "cidrs": [], "domains": []},
    "detectors": {
        "scan": {
            "enabled": True,
            "source_segments": ["restricted", "iot"],
            "window_minutes": 10,
            "distinct_hosts_threshold": 12,
            "distinct_ports_threshold": 20,
            "denied_internal_threshold": 10,
            "ignore_dst": [],          # e.g. gateway / Pi-hole IPs
            "ignore_dst_ports": [53, 67, 68, 123, 137, 138, 1900, 5353],
            "max_events_per_source": 4096,  # compact tuples retained per source (ring)
            "max_sources": 2048,            # LRU over scan sources
            "max_unique_dsts": 4096,        # unique dests/ports per source; then mark scanning
        },
        "iot_baseline": {
            "enabled": True,
            "segments": ["iot"],
            "learning_days": 7,
            "max_new_items_per_device": 10,
            "max_dsts_per_device": 3000,
            "max_devices": 1024,       # LRU over IoT devices observed in the window
            "volume_multiplier": 4.0,
            "volume_min_bytes": 200_000_000,
            "volume_min_history_days": 5,
            "geoip_country_mmdb": "",
            "geoip_asn_mmdb": "",
        },
        "segment_alerts": {
            "enabled": True,
            "segments": ["restricted", "iot"],
            "high_category_regex": r"(?i)(malware|trojan|command and control|\bcnc\b|\bc2\b|ransomware|exploit kit)",
            "high_severity_max": 1,
        },
        "policy_dns": {
            "enabled": True,
            "segments": ["restricted"],
            "categories": {},          # name -> path to domain list
            "high_categories": [],     # categories that page immediately (default: none)
            "max_samples": 5,
            "max_groups": 4096,        # cap on (client, category) groups
        },
    },
    "alert_mode": {
        "lookback_minutes": 15,
        "max_per_hour": 5,
        "cooldown_minutes": 360,
    },
    "ollama": {
        "enabled": True,
        "url": "http://127.0.0.1:11434",
        "model": "qwen2.5:7b-instruct",
        "timeout_seconds": 600,
        "num_ctx": 16384,
        "temperature": 0.0,
    },
    "llm": {
        "max_input_chars": 24_000,      # system + user prompt cap; never raw logs
        "max_response_bytes": 100_000,  # hard cap on the Ollama HTTP body
    },
    "validator": {
        "summary_max_chars": 900,
        "max_findings": 8,
        "finding_max_chars": 300,
        "max_suggested_blocks": 10,
        "reason_max_chars": 200,
    },
    "telegram": {
        "env_file": "",            # KEY=VALUE file with TELEGRAM_BOT_TOKEN / TELEGRAM_CHAT_ID
        "token_var": "TELEGRAM_BOT_TOKEN",
        "chat_id_var": "TELEGRAM_CHAT_ID",
        "api_base": "https://api.telegram.org",
        "prefix": "[SECDIGEST]",
        "timeout_seconds": 20,
    },
}


class ConfigError(Exception):
    pass


def _merge(base: dict, over: dict) -> dict:
    out = copy.deepcopy(base)
    for k, v in (over or {}).items():
        if isinstance(v, dict) and isinstance(out.get(k), dict) and k not in ("segments",):
            out[k] = _merge(out[k], v)
        else:
            out[k] = copy.deepcopy(v)
    return out


def load_config(path: str | os.PathLike | None) -> dict:
    data: dict = {}
    if path:
        p = Path(path)
        raw = p.read_bytes()
        if p.suffix == ".json":
            data = json.loads(raw)
        else:
            if tomllib is None:
                raise ConfigError("TOML needs Python 3.11+; use a .json config instead")
            data = tomllib.loads(raw.decode("utf-8"))
    cfg = _merge(DEFAULTS, data)
    validate_config(cfg)
    return cfg


def validate_config(cfg: dict) -> None:
    for name, seg in cfg["segments"].items():
        for c in seg.get("subnets", []):
            try:
                ipaddress.ip_network(c, strict=False)
            except ValueError as e:
                raise ConfigError(f"segment {name}: bad subnet {c!r}") from e
    # Local-model only: refuse a public IP literal as the Ollama endpoint.
    from urllib.parse import urlparse
    host = urlparse(cfg["ollama"]["url"]).hostname or ""
    try:
        ip = ipaddress.ip_address(host)
        if ip.is_global:
            raise ConfigError("ollama.url must be a local/LAN endpoint (no cloud models)")
    except ValueError:
        pass  # hostname; operator responsibility (documented)
    if cfg["alert_mode"]["max_per_hour"] < 1:
        raise ConfigError("alert_mode.max_per_hour must be >= 1")
    if int(cfg.get("llm", {}).get("max_input_chars", 24000)) < 1000:
        raise ConfigError("llm.max_input_chars must be >= 1000")
    if int(cfg.get("aggregate", {}).get("max_items_per_section", 10)) < 2:
        raise ConfigError("aggregate.max_items_per_section must be >= 2")
