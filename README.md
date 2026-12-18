# ai-secdigest

Lightweight, **report-only** security log analyzer and daily digest for **pfSense (`filterlog`)**, **Suricata (`eve.json`)**, and **Pi-hole (`pihole.log` / `pihole-FTL.db`)**, paired with **local Ollama** summarization and **Telegram** delivery.

Built for homelabs and small networks that want cross-source threat correlation in **under 512 MiB of RAM** using the Python 3.11+ standard library, without maintaining an Elasticsearch/OpenSearch cluster or sending firewall logs to third-party cloud models.

## Key Design Principles

- **Strictly report-only:** Zero code paths modify firewall rules, block hosts, or execute shell commands. Unit tests enforce that the only outbound network endpoints are your local/LAN Ollama server (`POST /api/chat`, public IP literals refused) and Telegram (`sendMessage`).
- **Deterministic detection, validated LLM summary:** Rules in Python detect east-west scans, Suricata alerts on watched VLANs, IoT new-destination and volume anomalies, and DNS category hits. The local model (`qwen2.5:7b-instruct` recommended) receives only a bounded JSON aggregate, never raw log lines. Every suggested block `evidence_ref` is checked against the aggregate; hallucinations or malformed outputs automatically fall back to a deterministic digest.
- **Prompt-injection hardened:** Log strings (Suricata signatures, SNI, DNS queries) are treated as untrusted input: control/bidirectional characters, backticks, markdown links, and delimiter tokens are stripped, tool calling is disabled, and outbound domains are defanged (`example[.]com`).
- **Bounded streaming memory:** Streams multi-gigabyte logs (including `.gz` archives) in 64 KiB chunks into LRU-capped counters (`~85 MiB` typical RSS on a 7.5M-flow synthetic dataset), skips stale rotated archives via `inputs.max_file_age_hours`, and uses incremental byte-offset cursors (`alert_state.json`) for 5-minute high-severity checks.

## Quick Start

```bash
# 1. Run the offline synthetic test suite (no external dependencies beyond Python 3.11+ and pytest)
python3 -m pytest -q tests

# 2. Validate your configuration (no network calls)
cp config.example.toml config.toml
python3 -m secdigest check-config -c config.toml

# 3. Preview a deterministic or local-Ollama digest without sending or saving state
python3 -m secdigest digest -c config.toml --dry-run --no-llm
python3 -m secdigest digest -c config.toml --dry-run

# 4. Run incremental HIGH-severity alert checks (e.g., every 5 minutes via systemd timer)
python3 -m secdigest alert -c config.toml --dry-run
```

## Built-in Deterministic Detectors

| Detector | Data Sources | Severity | Delivery |
| :--- | :--- | :--- | :--- |
| `east_west_scan` | `filterlog` + Suricata `flow` | **HIGH** | Immediate alert + daily digest |
| `east_west_denied` | `filterlog` blocked RFC1918 traffic | MEDIUM | Daily digest |
| `segment_suricata_alert` | Suricata `alert` on watched segments | **HIGH** (severity 1 or malware/C2 category) / MEDIUM | Immediate if HIGH + daily digest |
| `policy_dns_category` | Pi-hole log or FTL SQLite DB vs. domain lists | MEDIUM (optional HIGH via `high_categories`) | Daily digest (or immediate if opted in) |
| `iot_new_outbound` | Suricata `flow` + `filterlog` vs. learned per-device baseline | MEDIUM | Daily digest |
| `iot_volume_spike` | Suricata `flow` bytes vs. rolling daily mean | MEDIUM | Daily digest |

## Production Deployment (`systemd`)

1. Create a dedicated unprivileged service user:
   ```bash
   sudo useradd --system --home /var/lib/secdigest --shell /usr/sbin/nologin secdigest
   sudo install -d -m 750 -o root -g secdigest /etc/secdigest /etc/secdigest/categories
   ```
2. Install the package under `/opt/secdigest`, copy `config.example.toml` to `/etc/secdigest/config.toml`, and configure your VLAN subnets, allowlisted infrastructure IPs, log paths, and `inputs.max_file_age_hours = 26`.
3. Create `/etc/secdigest/telegram.env` (`chmod 640`, `root:secdigest`) from `examples/telegram.env.example`.
4. Populate `/etc/secdigest/categories/*.txt` from public blocklists (accepts plain domains, `0.0.0.0 domain` hosts format, `||domain^` AdGuard/ABP syntax, and `*.domain`).
5. Copy `systemd/secdigest-*.service` and `systemd/secdigest-*.timer` to `/etc/systemd/system/` (ships with `NoNewPrivileges=yes`, `ProtectSystem=strict`, `MemoryMax=512M`), then enable the timers:
   ```bash
   sudo systemctl daemon-reload
   sudo systemctl enable --now secdigest-alert.timer secdigest-digest.timer
   ```

## License

MIT License. See [LICENSE](LICENSE).
