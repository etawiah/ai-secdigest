"""Shared helpers: time parsing, IP classification, untrusted-string sanitizing."""
from __future__ import annotations

import ipaddress
import re
from collections import Counter
from functools import lru_cache
from calendar import timegm
from datetime import datetime, timedelta, timezone

_CTRL = re.compile(r"[\x00-\x08\x0b-\x1f\x7f-\x9f\u200b-\u200f\u202a-\u202e\u2060-\u2064\ufeff]")
_DOMAIN_OK = re.compile(r"^[a-z0-9_](?:[a-z0-9_-]{0,62})(?:\.[a-z0-9_](?:[a-z0-9_-]{0,62}))*\.?$")
_MONTHS = {m: i for i, m in enumerate(
    ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"], 1)}

# Parse-ip cache is a last resort (IPv6 / odd forms). Hot IPv4 paths do not use it.
_IP_CACHE_SIZE = 4096


def sanitize_text(value, max_len: int = 120) -> str:
    """Make an untrusted log-derived string inert for prompts and messages.

    Removes control / bidi / zero-width characters, collapses whitespace,
    neutralises our data-block delimiters and angle-bracket runs, and truncates.
    The result is still *data*; callers must keep it inside the data block.
    """
    if value is None:
        return ""
    s = str(value)
    s = _CTRL.sub(" ", s)
    s = re.sub(r"\s+", " ", s).strip()
    s = s.replace("<<<", "\u2039\u2039\u2039").replace(">>>", "\u203a\u203a\u203a")
    s = re.sub(r"(?i)untrusted_log_data", "untrusted-log-data", s)
    s = s.replace("`", "'")
    if len(s) > max_len:
        s = s[: max(0, max_len - 1)] + "\u2026"
    return s


def normalize_domain(value) -> str | None:
    """Return a lower-case DNS name if it is syntactically a hostname, else None."""
    if not value:
        return None
    d = str(value).strip().lower().rstrip(".")
    if len(d) > 253 or not d or not _DOMAIN_OK.match(d):
        return None
    return d


_PRIV4 = (ipaddress.ip_network("10.0.0.0/8"), ipaddress.ip_network("172.16.0.0/12"),
          ipaddress.ip_network("192.168.0.0/16"))
_PRIV6 = ipaddress.ip_network("fc00::/7")


def split_v4(s: str):
    """Return (a,b,c,d) for a dotted IPv4 literal, else None."""
    if not s:
        return None
    try:
        p0, p1, p2, p3 = s.split(".")
        a, b, c, d = int(p0), int(p1), int(p2), int(p3)
    except ValueError:
        return None
    if (a | b | c | d) > 255 or a < 0 or b < 0 or c < 0 or d < 0:
        return None
    return a, b, c, d


@lru_cache(maxsize=_IP_CACHE_SIZE)
def _parse_ip_str(value: str):
    try:
        return ipaddress.ip_address(value.strip().split("%")[0])
    except ValueError:
        return None


def parse_ip(value):
    if value is None:
        return None
    if isinstance(value, (ipaddress.IPv4Address, ipaddress.IPv6Address)):
        return value
    return _parse_ip_str(str(value))


def is_private(ip) -> bool:
    """RFC1918 / ULA (same rules as before; link-local and CGNAT are not included)."""
    if isinstance(ip, str):
        if ip.startswith(("192.168.", "10.")):
            return True
        p = split_v4(ip)
        if p is not None:
            a, b, _, _ = p
            return a == 10 or (a == 172 and 16 <= b <= 31) or (a == 192 and b == 168)
        if ":" in ip:
            s = ip.split("%", 1)[0].lstrip().lower()
            return s.startswith("fc") or s.startswith("fd")
        return False
    ip = parse_ip(ip) if not isinstance(ip, (ipaddress.IPv4Address, ipaddress.IPv6Address)) else ip
    if ip is None:
        return False
    if ip.version == 4:
        return any(ip in n for n in _PRIV4)
    return ip in _PRIV6


def _is_public_unicast_v4(a, b, c, d) -> bool:
    """Approximate ipaddress.IPv4Address.is_global, plus not multicast/reserved/unspecified."""
    if a == 0 or a == 10 or a == 127 or a >= 224:
        return False
    if a == 169 and b == 254:
        return False
    if a == 172 and 16 <= b <= 31:
        return False
    if a == 192 and b == 168:
        return False
    if a == 100 and 64 <= b <= 127:  # CGNAT; is_global is False
        return False
    if a == 198 and 18 <= b <= 19:  # benchmarking
        return False
    if a == 192 and b == 0 and c == 0:  # IETF protocol assignments (except .9/.10 anycast)
        return d in (9, 10)
    if a == 192 and b == 0 and c == 2:
        return False
    if a == 198 and b == 51 and c == 100:
        return False
    if a == 203 and b == 0 and c == 113:
        return False
    return True


def is_public_unicast(ip) -> bool:
    if isinstance(ip, str):
        if ip.startswith(("192.168.", "10.", "127.")):
            return False
        p = split_v4(ip)
        if p is not None:
            return _is_public_unicast_v4(*p)
        if ":" in ip:
            obj = _parse_ip_str(ip)
            if obj is None:
                return False
            return bool(obj.is_global) and not obj.is_multicast and not obj.is_reserved and not obj.is_unspecified
        return False
    ip = parse_ip(ip) if not isinstance(ip, (ipaddress.IPv4Address, ipaddress.IPv6Address)) else ip
    if ip is None:
        return False
    return bool(ip.is_global) and not ip.is_multicast and not ip.is_reserved and not ip.is_unspecified


def is_noise_dst(ip) -> bool:
    """True for multicast, broadcast, loopback, link-local, unspecified, or unparseable dests."""
    if isinstance(ip, str):
        p = split_v4(ip)
        if p is not None:
            a, b, c, d = p
            if d == 255 or (a, b, c, d) == (255, 255, 255, 255):
                return True
            if a >= 224:  # multicast 224-239 and reserved 240-255
                return True
            if a == 0 or a == 127 or (a == 169 and b == 254):
                return True
            return False
        if ":" in ip:
            s = ip.split("%", 1)[0].strip().lower()
            if s in (":", "::", "0:0:0:0:0:0:0:0"):
                return True
            if s.startswith("ff"):  # IPv6 multicast ff00::/8
                return True
            if s.startswith("fe80:"):  # link-local
                return True
            obj = _parse_ip_str(ip)
            if obj is None:
                return True
            return bool(obj.is_multicast or obj.is_unspecified or obj.is_loopback or obj.is_link_local)
        return True
    ip = parse_ip(ip) if not isinstance(ip, (ipaddress.IPv4Address, ipaddress.IPv6Address)) else ip
    if ip is None:
        return True
    if ip.is_multicast or ip.is_unspecified or ip.is_loopback or ip.is_link_local:
        return True
    if ip.version == 4 and (str(ip).endswith(".255") or str(ip) == "255.255.255.255"):
        return True
    return False


def parse_iso_epoch(ts: str):
    """Fast ISO-8601 / Suricata +HHMM parser returning a UTC unix timestamp, or None.

    Does not allocate datetime objects. Naive (no-offset) strings return None so
    the caller can fall back to parse_iso (host-local).
    """
    if not ts:
        return None
    s = ts if isinstance(ts, str) else str(ts)
    if s and (s[0] == " " or s[-1] == " " or s[0] == "\t"):
        s = s.strip()
    if len(s) < 19 or s[4] != "-" or s[7] != "-" or s[10] != "T" or s[13] != ":" or s[16] != ":":
        return None
    try:
        year = int(s[0:4]); month = int(s[5:7]); day = int(s[8:10])
        hh = int(s[11:13]); mm = int(s[14:16]); ss = int(s[17:19])
        i = 19
        us = 0
        if i < len(s) and s[i] in ".,":
            i += 1
            j = i
            while j < len(s) and s[j].isdigit():
                j += 1
            us = int(s[i:j].ljust(6, "0")[:6])
            i = j
        off = s[i:]
        if off in ("",):
            return None  # naive: host-local, use parse_iso
        extra = 0
        if off in ("Z", "z", "+00:00", "-00:00", "+0000", "-0000"):
            extra = 0
        elif len(off) >= 3 and off[0] in "+-":
            sign = 1 if off[0] == "+" else -1
            oh = int(off[1:3])
            om = 0
            rest = off[3:]
            if rest.startswith(":"):
                om = int(rest[1:3]) if len(rest) >= 3 else 0
            elif len(rest) >= 2 and rest[0].isdigit():
                om = int(rest[0:2])
            extra = -sign * (oh * 3600 + om * 60)
        else:
            return None
        return timegm((year, month, day, hh, mm, ss)) + extra + us / 1_000_000
    except (ValueError, IndexError, OverflowError):
        return None


def parse_iso(ts: str):
    """Parse ISO-8601 incl. Suricata's +HHMM offset. Returns aware UTC datetime or None."""
    if not ts:
        return None
    s = str(ts).strip()
    epoch = parse_iso_epoch(s)
    if epoch is not None:
        return datetime.fromtimestamp(epoch, timezone.utc)
    # Fast path already handled offset forms; remaining is naive or unusual.
    if len(s) >= 19 and s[4] == "-" and s[7] == "-" and s[10] == "T":
        # naive local (no offset): fall through
        pass
    m = re.match(r"^(.*?)([+-]\d{2})(\d{2})$", s)
    if m and ":" in m.group(1):
        s = f"{m.group(1)}{m.group(2)}:{m.group(3)}"
    if s.endswith("Z"):
        s = s[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(s)
    except ValueError:
        return None
    if dt.tzinfo is None:
        dt = dt.astimezone()  # box/host local time
    return dt.astimezone(timezone.utc)


def parse_bsd_syslog_ts(month: str, day: str, hms: str, now: datetime, tz) -> datetime | None:
    """'Nov 10 03:01:02' in host-local tz `tz`; infer the year relative to `now`."""
    mon = _MONTHS.get(month)
    if not mon:
        return None
    try:
        h, mi, se = (int(x) for x in hms.split(":"))
        local_now = now.astimezone(tz)
        dt = datetime(local_now.year, mon, int(day), h, mi, se, tzinfo=tz)
    except (ValueError, TypeError):
        return None
    if dt - local_now > timedelta(days=2):
        dt = dt.replace(year=dt.year - 1)
    return dt.astimezone(timezone.utc)


def domain_suffixes(domain: str):
    """example.a.b.com -> [example.a.b.com, a.b.com, b.com, com]"""
    parts = domain.split(".")
    return [".".join(parts[i:]) for i in range(len(parts))]


class BoundedCounter:
    """A Counter that evicts low-frequency keys when it grows past ``cap``.

    Used so a day's DNS/firewall cardinality cannot grow without bound. Exact
    top-N is preserved for keys that stay above the eviction cutoff; tests use
    data far smaller than the default cap, so results match an unbounded Counter.
    ``overflow`` counts keys evicted (or refused) after the cap.
    """

    def __init__(self, cap: int = 5000):
        self._c = Counter()
        self.cap = max(1, int(cap))
        self.overflow = 0

    def add(self, key, n: int = 1):
        if key is None:
            return
        self._c[key] += n
        if len(self._c) > self.cap * 2:
            before = len(self._c)
            self.trim()
            self.overflow += max(0, before - len(self._c))

    def trim(self):
        if len(self._c) > self.cap:
            self._c = Counter(dict(self._c.most_common(self.cap)))

    def most_common(self, n=None):
        return self._c.most_common(n)

    def items(self):
        return self._c.items()

    def keys(self):
        return self._c.keys()

    def values(self):
        return self._c.values()

    def __len__(self):
        return len(self._c)

    def __getitem__(self, key):
        return self._c[key]

    def __contains__(self, key):
        return key in self._c

    def __iter__(self):
        return iter(self._c)
