"""Optional local GeoLite2 lookups. Skips gracefully when the library or mmdb is absent."""
from __future__ import annotations

import os


class Geo:
    def __init__(self, country_mmdb: str = "", asn_mmdb: str = ""):
        self._c = self._open(country_mmdb)
        self._a = self._open(asn_mmdb)
        self.available = bool(self._c or self._a)

    @staticmethod
    def _open(path):
        if not path or not os.path.isfile(path):
            return None
        try:
            import maxminddb  # optional dependency
            return maxminddb.open_database(path)
        except Exception:  # library missing or unreadable db
            return None

    def country(self, ip: str):
        if not self._c:
            return None
        try:
            r = self._c.get(ip) or {}
            return (r.get("country") or r.get("registered_country") or {}).get("iso_code")
        except Exception:
            return None

    def asn(self, ip: str):
        if not self._a:
            return None
        try:
            r = self._a.get(ip) or {}
            n = r.get("autonomous_system_number")
            return f"AS{n}" if n else None
        except Exception:
            return None
