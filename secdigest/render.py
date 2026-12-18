"""Plain-text Telegram rendering (no parse_mode, so no markup is interpreted)."""
from __future__ import annotations

import re
from datetime import datetime
from zoneinfo import ZoneInfo

from .util import is_public_unicast

BANNER = "SUGGESTIONS ONLY - NOTHING HAS BEEN BLOCKED"
_DOMAINISH = re.compile(r"\b((?:[a-z0-9_-]+\.)+[a-z]{2,63})\b", re.I)


def defang(s: str) -> str:
    """example.com -> example[.]com so Telegram does not auto-link it."""
    return _DOMAINISH.sub(lambda m: m.group(1).replace(".", "[.]"), s)


def deterministic_summary(agg: dict) -> str:
    c = agg["counts"]
    parts = [
        f"Firewall: {c['firewall_blocked']} blocked / {c['firewall_events']} events.",
        f"Suricata: {c['suricata_alerts']} alerts"
        + (f" (by severity {agg['suricata']['severity_counts']})" if c["suricata_alerts"] else "") + ".",
        f"Pi-hole: {c['dns_blocked']} blocked / {c['dns_queries']} queries from {c['dns_clients']} clients.",
        f"Detections: {c['detections_high']} high, {c['detections_other']} other.",
        f"New external IPs: {agg['new_external_ips']['total_new']}"
        + (" (baseline still initializing)" if agg["new_external_ips"]["baseline_initializing"] else "") + ".",
    ]
    missing = [k for k, v in agg["sources_present"].items() if not v]
    if missing:
        parts.append("Missing inputs: " + ", ".join(missing) + ".")
    return " ".join(parts)


def deterministic_blocks(agg: dict, refs: dict, max_sev: int = 2, cap: int = 5) -> list[dict]:
    out = []
    for item in agg["suricata"]["top_external_alert_sources"]:
        if item.get("min_severity") is not None and item["min_severity"] <= max_sev and is_public_unicast(item["ip"]):
            out.append({"ip_or_domain": item["ip"], "evidence_ref": item["ref"],
                        "reason": f"source of {item['count']} Suricata alert(s), min severity {item['min_severity']}"})
        if len(out) >= cap:
            break
    return out


def _det_line(d: dict) -> str:
    det = d.get("details") or {}
    extra = ""
    if d["detector"] == "east_west_scan":
        extra = f"{det.get('max_distinct_hosts_in_window')} hosts/{det.get('max_distinct_ports_in_window')} ports in {det.get('window_minutes')}m"
    elif d["detector"] == "east_west_denied":
        extra = f"{det.get('denied_internal')} denied internal connections"
    elif d["detector"] == "segment_suricata_alert":
        extra = f"SID {det.get('sid')} sev {det.get('severity')} x{det.get('count')}: {det.get('signature')}"
    elif d["detector"] == "policy_dns_category":
        extra = f"{det.get('category')}: {det.get('lookups')} lookups ({det.get('blocked_by_pihole')} blocked), e.g. {', '.join(det.get('sample_domains', [])[:3])}"
    elif d["detector"] == "iot_new_outbound":
        extra = f"{det.get('new_dst_ips')} new IPs, ports {det.get('new_ports')}, ASNs {det.get('new_asns')}, countries {det.get('new_countries')}"
    elif d["detector"] == "iot_volume_spike":
        extra = f"{det.get('bytes_window')} bytes vs daily mean {det.get('baseline_daily_mean')}"
    return f"[{d['severity']}] {d['title']}: {d['device']} ({d['segment']}) {extra}".strip()


def render_digest(agg: dict, analysis: dict, now: datetime, tzname: str, model_status: str, prefix: str,
                  alert_overflow: int = 0) -> str:
    local = now.astimezone(ZoneInfo(tzname))
    lines = [f"{prefix} Nightly security digest {local:%a %b %d %H:%M %Z} (last {agg.get('window_hours', 24):g}h)",
             f"Analysis: {model_status}", "", "SUMMARY", defang(analysis["summary"])]
    dets = agg.get("detections", [])
    if dets:
        lines += ["", "DETECTIONS (deterministic, report-only)"]
        lines += [defang(_det_line(d)) for d in dets[:12]]
        if agg.get("detections_omitted"):
            lines.append(f"...and {agg['detections_omitted']} more")
    if alert_overflow:
        lines.append(f"High alerts suppressed by rate cap since last digest: {alert_overflow}")
    lines += ["", f"SUGGESTED BLOCKS ({BANNER})"]
    if analysis["suggested_blocks"]:
        for b in analysis["suggested_blocks"]:
            lines.append(defang(f"- {b['ip_or_domain']}: {b['reason']} [ref {b['evidence_ref']}]"))
    else:
        lines.append("- none")
    if analysis.get("rejected"):
        lines.append(f"({len(analysis['rejected'])} model suggestion(s) rejected by validator)")
    lines += ["", "Nothing was blocked and no network or WiFi settings were changed."]
    return "\n".join(lines)


def render_alert(findings: list[dict], overflow: list[dict], pending: int, now: datetime, tzname: str,
                 prefix: str) -> str:
    local = now.astimezone(ZoneInfo(tzname))
    lines = [f"{prefix} HIGH security alert {local:%a %b %d %H:%M %Z}", "Report-only: nothing was blocked."]
    for f in findings:
        lines.append(defang(_det_line(f)))
    n_over = len(overflow) + pending
    if n_over:
        by = {}
        for f in overflow:
            by[f["detector"]] = by.get(f["detector"], 0) + 1
        detail = ", ".join(f"{k} x{v}" for k, v in sorted(by.items()))
        lines.append(f"+{n_over} more HIGH detection(s) suppressed by rate cap" + (f" ({detail})" if detail else "")
                     + "; see nightly digest.")
    return "\n".join(lines)
