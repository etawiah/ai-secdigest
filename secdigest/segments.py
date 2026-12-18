"""Segment map: classify IPs / interfaces as restricted, iot, trusted, ..."""
from __future__ import annotations

import ipaddress

from .util import parse_ip, split_v4


_SEG_CACHE_CAP = 4096


class SegmentMap:
    def __init__(self, segments: dict):
        self._nets = []
        self._ifaces = {}
        self._v4_24: dict[tuple[int, int, int], str] = {}
        self._v4_16: dict[tuple[int, int], str] = {}
        self._v4_8: dict[int, str] = {}
        self._v4_other: list = []  # (prefixlen, net, name), most specific first
        self._v6: list = []
        for name, spec in (segments or {}).items():
            for c in spec.get("subnets", []):
                net = ipaddress.ip_network(c, strict=False)
                self._nets.append((net, name))
                if net.version == 4:
                    packed = int(net.network_address)
                    a, b, c4 = (packed >> 24) & 255, (packed >> 16) & 255, (packed >> 8) & 255
                    if net.prefixlen == 24:
                        self._v4_24[(a, b, c4)] = name
                    elif net.prefixlen == 16:
                        self._v4_16[(a, b)] = name
                    elif net.prefixlen == 8:
                        self._v4_8[a] = name
                    else:
                        self._v4_other.append((net.prefixlen, net, name))
                else:
                    self._v6.append((net, name))
            for i in spec.get("interfaces", []):
                self._ifaces[str(i)] = name
        # most specific first
        self._nets.sort(key=lambda t: t[0].prefixlen, reverse=True)
        self._v4_other.sort(key=lambda t: t[0], reverse=True)
        self._v6.sort(key=lambda t: t[0].prefixlen, reverse=True)
        self._seg_cache: dict[str, str | None] = {}

    def segment_of(self, ip) -> str | None:
        if isinstance(ip, str):
            p = split_v4(ip)
            if p is not None:
                a, b, c, d = p
                # more-specific-than-/24 first, then /24, /16, /8
                if self._v4_other:
                    packed = (a << 24) | (b << 16) | (c << 8) | d
                    addr = ipaddress.IPv4Address(packed)
                    for plen, net, name in self._v4_other:
                        if plen > 24 and addr in net:
                            return name
                    name = self._v4_24.get((a, b, c))
                    if name is not None:
                        return name
                    for plen, net, name in self._v4_other:
                        if plen < 24 and plen not in (8, 16) and addr in net:
                            return name
                    return self._v4_16.get((a, b)) or self._v4_8.get(a)
                return self._v4_24.get((a, b, c)) or self._v4_16.get((a, b)) or self._v4_8.get(a)
            if ip in self._seg_cache:
                return self._seg_cache[ip]
            key = ip
        else:
            key = None
        obj = parse_ip(ip) if not isinstance(ip, (ipaddress.IPv4Address, ipaddress.IPv6Address)) else ip
        if obj is None:
            if key is not None:
                self._cache_put(key, None)
            return None
        name = None
        for net, n in self._nets:
            if obj.version == net.version and obj in net:
                name = n
                break
        if key is not None:
            self._cache_put(key, name)
        return name

    def _cache_put(self, key: str, name):
        if len(self._seg_cache) < _SEG_CACHE_CAP:
            self._seg_cache[key] = name

    def segment_of_iface(self, iface) -> str | None:
        return self._ifaces.get(str(iface)) if iface else None

    def v4_dotted_prefixes(self, names) -> tuple[str, ...]:
        """Dotted prefixes (e.g. '10.20.30.') for IPv4 /8 /16 /24 segments in ``names``."""
        wanted = set(names or [])
        out = []
        for net, name in self._nets:
            if name not in wanted or net.version != 4:
                continue
            packed = int(net.network_address)
            a, b, c = (packed >> 24) & 255, (packed >> 16) & 255, (packed >> 8) & 255
            if net.prefixlen == 24:
                out.append(f"{a}.{b}.{c}.")
            elif net.prefixlen == 16:
                out.append(f"{a}.{b}.")
            elif net.prefixlen == 8:
                out.append(f"{a}.")
        return tuple(out)

    def broadcast_addrs(self) -> set[str]:
        return {str(n.broadcast_address) for n, _ in self._nets if n.version == 4}

    def network_addrs(self) -> set[str]:
        return {str(n.network_address) for n, _ in self._nets if n.version == 4}


class Allowlist:
    def __init__(self, spec: dict):
        self.ips = {str(x) for x in spec.get("ips", [])}
        self.nets = [ipaddress.ip_network(c, strict=False) for c in spec.get("cidrs", [])]
        self.domains = {d.lower().rstrip(".") for d in spec.get("domains", [])}

    def ip_allowed(self, ip: str) -> bool:
        if ip in self.ips:
            return True
        if not self.nets:
            return False
        p = parse_ip(ip)
        return bool(p) and any(p.version == n.version and p in n for n in self.nets)

    def domain_allowed(self, domain: str) -> bool:
        from .util import domain_suffixes
        return any(s in self.domains for s in domain_suffixes(domain))
