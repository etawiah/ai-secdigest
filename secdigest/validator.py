"""Code-side validator for model output. The model is never trusted."""
from __future__ import annotations

import json
import re

from .segments import Allowlist, SegmentMap
from .util import is_public_unicast, normalize_domain, parse_ip

_URL = re.compile(r"(?i)\b(?:[a-z][a-z0-9+.-]{1,15}://|www\.)\S+")
_MDLINK = re.compile(r"!?\[([^\]]{0,200})\]\([^)]*\)")
_CODE = re.compile(r"`[^`]*`|```.*?```", re.S)
_CMD = re.compile(
    r"(?i)(?:^|[\s;|&(])(?:(?:sudo|pfctl|easyrule|iptables|ip6tables|ufw|curl|wget|powershell|chmod|chown|systemctl)\b"
    r"|nft\s+(?:add|insert|delete|flush)\b|bash\s+-c|sh\s+-c|rm\s+-|nc\s+-|python3?\s+-c|ssh\s+(?:-|\S+@))[^.\n]*")
_SHELL_PROMPT = re.compile(r"(?m)^\s*[$#>]\s+.*$")
_MD = re.compile(r"[*_~#>|]{1,}")
_HTML = re.compile(r"<[^>]{0,200}>")


def clean_text(s: str, max_len: int) -> str:
    s = _CODE.sub(" ", s)
    s = _MDLINK.sub(r"\1", s)
    s = _URL.sub("[link removed]", s)
    s = _SHELL_PROMPT.sub(" ", s)
    s = _CMD.sub(" [command removed]", s)
    s = _HTML.sub(" ", s)
    s = _MD.sub(" ", s)
    s = re.sub(r"[\x00-\x08\x0b-\x1f\x7f\u200b-\u200f\u202a-\u202e\u2060-\u2064\ufeff]", " ", s)
    s = re.sub(r"[ \t]+", " ", s).strip()
    if len(s) > max_len:
        s = s[: max_len - 1].rstrip() + "\u2026"
    return s


class ValidationError(Exception):
    pass


def _str(obj, key):
    v = obj.get(key)
    if not isinstance(v, str):
        raise ValidationError(f"{key} must be a string")
    return v


def validate_block(value: str, ref: str, refs: dict, allow: Allowlist, segmap: SegmentMap):
    """Return normalized entity or raise ValidationError with a reason."""
    if ref not in refs:
        raise ValidationError("unknown evidence_ref")
    v = value.strip()
    ip = parse_ip(v)
    if ip is not None:
        v = str(ip)
        if not is_public_unicast(ip):
            raise ValidationError("not a public unicast IP")
        if allow.ip_allowed(v) or segmap.segment_of(v):
            raise ValidationError("allowlisted/internal IP")
    else:
        d = normalize_domain(v)
        if d is None or "." not in d:
            raise ValidationError("not an IP or domain")
        if allow.domain_allowed(d):
            raise ValidationError("allowlisted domain")
        v = d
    if v not in refs[ref]:
        raise ValidationError("value not present in referenced aggregate item (hallucinated)")
    return v


def validate_output(raw: str, refs: dict, cfg: dict, allow: Allowlist, segmap: SegmentMap) -> dict:
    """Strict schema check. Returns {'summary','findings','suggested_blocks','rejected':[...]}.
    Raises ValidationError if the document as a whole is unusable (caller falls back)."""
    vc = cfg["validator"]
    if not isinstance(raw, str) or len(raw) > 200_000:
        raise ValidationError("output missing or too large")
    try:
        doc = json.loads(raw.strip())
    except ValueError:
        raise ValidationError("not valid JSON") from None
    if not isinstance(doc, dict) or set(doc) != {"summary", "findings", "suggested_blocks"}:
        raise ValidationError("wrong top-level keys")
    summary = clean_text(_str(doc, "summary"), int(vc["summary_max_chars"]))
    if len(summary) < 10:
        raise ValidationError("summary empty after cleaning")
    if not isinstance(doc["findings"], list) or not isinstance(doc["suggested_blocks"], list):
        raise ValidationError("findings/suggested_blocks must be lists")
    findings = []
    for f in doc["findings"][: int(vc["max_findings"])]:
        if not isinstance(f, dict) or set(f) != {"title", "detail", "evidence_ref"}:
            raise ValidationError("finding has wrong shape")
        ref = _str(f, "evidence_ref").strip()
        findings.append({
            "title": clean_text(_str(f, "title"), 100),
            "detail": clean_text(_str(f, "detail"), int(vc["finding_max_chars"])),
            "evidence_ref": ref if ref in refs else "",
        })
    blocks, rejected, seen = [], [], set()
    for b in doc["suggested_blocks"]:
        if not isinstance(b, dict) or set(b) != {"ip_or_domain", "reason", "evidence_ref"}:
            raise ValidationError("suggested_block has wrong shape")
        val, ref = _str(b, "ip_or_domain"), _str(b, "evidence_ref").strip()
        try:
            v = validate_block(val, ref, refs, allow, segmap)
        except ValidationError as e:
            rejected.append({"value": val[:80], "evidence_ref": ref[:20], "why": str(e)})
            continue
        if v in seen:
            continue
        if len(blocks) >= int(vc["max_suggested_blocks"]):
            rejected.append({"value": v, "evidence_ref": ref, "why": "over cap"})
            continue
        seen.add(v)
        reason = clean_text(_str(b, "reason"), int(vc["reason_max_chars"])) or "see evidence"
        blocks.append({"ip_or_domain": v, "reason": reason, "evidence_ref": ref})
    return {"summary": summary, "findings": findings, "suggested_blocks": blocks, "rejected": rejected}
