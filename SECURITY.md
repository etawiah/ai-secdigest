# Security Model and Scope

## Design Guarantees

- **Report-only execution:** `ai-secdigest` contains no firewall mutation, IP blocking, or shell-execution paths. Outbound network connections are restricted to your configured local/LAN Ollama endpoint (`POST /api/chat`, global IP literals rejected) and Telegram (`sendMessage`).
- **Untrusted log containment:** Firewall, IDS, and DNS fields are attacker-influenced input. Parsers extract typed values where possible, sanitize surviving text (stripping control/bidirectional characters, markdown links, backticks, and delimiter markers), disable LLM tool calling, and validate every LLM-suggested block `evidence_ref` against the deterministic aggregate before rendering.
- **Bounded resource usage:** Log readers cap line lengths at 64 KiB and aggregate trackers use bounded LRU/counter structures so high-volume floods cannot exhaust host memory.

## Operational Responsibilities

- Mount incoming log directories read-only to the dedicated `secdigest` user and keep `/etc/secdigest/telegram.env` at mode `0640` (`root:secdigest`).
- Point `ollama.url` only at a local or private-LAN Ollama instance; if using a hostname rather than an IP literal, ensure DNS resolves exclusively to your private host.

## Reporting Vulnerabilities

Please report suspected security issues through GitHub's private vulnerability reporting tab on this repository rather than opening a public issue with exploit details.
