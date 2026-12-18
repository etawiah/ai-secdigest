"""Rate cap + per-(detector, device) dedupe with cooldown for immediate HIGH alerts."""
from __future__ import annotations


def plan_alerts(high: list[dict], state: dict, now_ts: int, cfg: dict) -> dict:
    """Pure function: decide what to send. Does not mutate `state`; see commit_alerts."""
    am = cfg["alert_mode"]
    cooldown = int(am["cooldown_minutes"]) * 60
    cool = {k: v for k, v in state.get("cooldowns", {}).items() if now_ts - int(v) < cooldown}
    sent_recent = [t for t in state.get("sent", []) if now_ts - int(t) < 3600]
    fresh, deduped, keys = [], 0, set()
    for f in high:
        k = f["dedupe_key"]
        if k in cool or k in keys:
            deduped += 1
            continue
        keys.add(k)
        fresh.append(f)
    avail = max(0, int(am["max_per_hour"]) - len(sent_recent))
    send, overflow = fresh[:avail], fresh[avail:]
    return {"send": send, "overflow": overflow, "deduped": deduped, "cool": cool,
            "sent_recent": sent_recent, "pending": int(state.get("pending_overflow", 0))}


def commit_alerts(plan: dict, state: dict, now_ts: int, delivered: bool) -> dict:
    """Update state after a run. If nothing could be delivered, overflow accumulates
    as 'pending_overflow' and is reported in the next message or the nightly digest."""
    st = dict(state)
    cool = dict(plan["cool"])
    sent = list(plan["sent_recent"])
    if plan["send"]:
        if not delivered:
            return state  # retry next run; nothing is marked as sent
        for f in plan["send"]:
            cool[f["dedupe_key"]] = now_ts
            sent.append(now_ts)
        st["pending_overflow"] = 0
    else:
        st["pending_overflow"] = plan["pending"] + len(plan["overflow"])
    for f in plan["overflow"]:
        cool[f["dedupe_key"]] = now_ts
    st["cooldowns"], st["sent"] = cool, sent
    st["overflow_since_digest"] = int(state.get("overflow_since_digest", 0)) + len(plan["overflow"])
    return st
