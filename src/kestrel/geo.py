"""IP geolocation behind a small interface.

`StaticGeo` maps the documentation address ranges used by the simulator to real cities so that
impossible-travel detection can be exercised without a commercial database. A production
deployment would implement `GeoResolver` on top of a MaxMind or similar database.
"""

from __future__ import annotations

import ipaddress
import math
from dataclasses import dataclass
from typing import Protocol


@dataclass(frozen=True)
class Geo:
    city: str
    country: str
    lat: float
    lon: float

    def as_dict(self) -> dict[str, object]:
        return {"city": self.city, "country": self.country, "lat": self.lat, "lon": self.lon}


class GeoResolver(Protocol):
    def lookup(self, ip: str) -> Geo | None: ...


_TABLE: tuple[tuple[str, Geo], ...] = (
    ("203.0.113.0/26", Geo("Mumbai", "IN", 19.0760, 72.8777)),
    ("203.0.113.64/26", Geo("Frankfurt", "DE", 50.1109, 8.6821)),
    ("203.0.113.128/26", Geo("São Paulo", "BR", -23.5505, -46.6333)),
    ("203.0.113.192/26", Geo("Johannesburg", "ZA", -26.2041, 28.0473)),
    ("198.51.100.0/26", Geo("Tokyo", "JP", 35.6762, 139.6503)),
    ("198.51.100.64/26", Geo("Singapore", "SG", 1.3521, 103.8198)),
    ("198.51.100.128/26", Geo("New York", "US", 40.7128, -74.0060)),
    ("192.0.2.0/26", Geo("Sydney", "AU", -33.8688, 151.2093)),
    ("192.0.2.64/26", Geo("Warsaw", "PL", 52.2297, 21.0122)),
    ("192.0.2.128/26", Geo("Lagos", "NG", 6.5244, 3.3792)),
)
_NETS = tuple((ipaddress.ip_network(cidr), geo) for cidr, geo in _TABLE)


class StaticGeo:
    def lookup(self, ip: str) -> Geo | None:
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            return None
        for net, geo in _NETS:
            if addr in net:
                return geo
        return None


def haversine_km(lat1: float, lon1: float, lat2: float, lon2: float) -> float:
    r = 6371.0088
    p1, p2 = math.radians(lat1), math.radians(lat2)
    dp = p2 - p1
    dl = math.radians(lon2 - lon1)
    a = math.sin(dp / 2) ** 2 + math.cos(p1) * math.cos(p2) * math.sin(dl / 2) ** 2
    return 2 * r * math.asin(min(1.0, math.sqrt(a)))
