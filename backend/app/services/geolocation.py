"""Resolve an endpoint's position from the signals it reported, across a tiered, fail-over pipeline.

Accuracy is never overstated: every result records its `source` and an `accuracy_m` radius, and VPN/proxy suspicion is
flagged so admins know when an IP-derived position shouldn't be trusted. The tiers, best first — each falls through to
the next when it is unavailable or returns nothing:

 1. "gps"  — the endpoint's OS-native fix (Windows Location / Linux GeoClue2). Most accurate; passed in `native`.
 2. "wifi" — Wi-Fi triangulation from the reported access points, via the Google Geolocation API when a key is set,
             else the key-less, self-hostable beaconDB (MLS-compatible). ~20–100 m in populated areas, VPN-proof.
 3. "ip"   — server-side IP geolocation: a local MaxMind GeoLite2-City .mmdb when configured (offline, no latency),
             else the free ip-api.com network lookup. City-level, and wrong behind a VPN — hence the VPN flag.

Every tier is best-effort: a failure falls through, and if nothing resolves the previous location is left untouched.
"""
from __future__ import annotations

import ipaddress
import logging
import math

import httpx
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.config import get_settings
from app.core.database import utcnow
from app.models import Device, DeviceLocation

log = logging.getLogger("app.geolocation")

_GOOGLE_URL = "https://www.googleapis.com/geolocation/v1/geolocate"
_IPAPI_URL = "http://ip-api.com/json/{ip}"

_IP_ACCURACY_M = 25_000  # IP geolocation is city-level; label it honestly
_mmdb_readers: dict[str, object] = {}  # cache geoip2 Readers by path (thread-safe for reads)


def _is_public(ip: str | None) -> bool:
    if not ip:
        return False
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return not (addr.is_private or addr.is_loopback or addr.is_link_local or addr.is_reserved)


def _mmdb_reader(path: str):
    """Open (and cache) a MaxMind .mmdb Reader; None if geoip2 is absent or the file can't be opened."""
    if path in _mmdb_readers:
        return _mmdb_readers[path]
    reader = None
    try:
        import geoip2.database  # optional dependency
        reader = geoip2.database.Reader(path)
    except Exception as exc:  # noqa: BLE001 — missing package / file → fall through to the network lookup
        log.debug("MaxMind DB %s unavailable: %s", path, exc)
    _mmdb_readers[path] = reader
    return reader


def _maxmind_city(ip: str) -> dict | None:
    settings = get_settings()
    if not settings.geoip_city_db:
        return None
    reader = _mmdb_reader(settings.geoip_city_db)
    if reader is None:
        return None
    try:
        import geoip2.errors
        c = reader.city(ip)
        radius_km = c.location.accuracy_radius
        return {"lat": c.location.latitude, "lon": c.location.longitude, "city": c.city.name,
                "region": c.subdivisions.most_specific.name, "country": c.country.name,
                "accuracy_m": int(radius_km * 1000) if radius_km else _IP_ACCURACY_M}
    except geoip2.errors.AddressNotFoundError:
        return None
    except Exception as exc:  # noqa: BLE001
        log.debug("MaxMind city lookup failed: %s", exc)
        return None


def _maxmind_vpn(ip: str) -> bool | None:
    settings = get_settings()
    if not settings.geoip_anonymous_db:
        return None
    reader = _mmdb_reader(settings.geoip_anonymous_db)
    if reader is None:
        return None
    try:
        import geoip2.errors
        a = reader.anonymous_ip(ip)
        return bool(a.is_anonymous or a.is_anonymous_vpn or a.is_public_proxy or a.is_tor_exit_node
                    or a.is_hosting_provider)
    except geoip2.errors.AddressNotFoundError:
        return False
    except Exception as exc:  # noqa: BLE001
        log.debug("MaxMind anonymous-IP lookup failed: %s", exc)
        return None


def _ipapi_lookup(ip: str) -> dict | None:
    """Free network IP geolocation (ip-api.com). Also returns `vpn` from its proxy/hosting flags."""
    try:
        r = httpx.get(_IPAPI_URL.format(ip=ip),
                      params={"fields": "status,country,regionName,city,lat,lon,proxy,hosting"}, timeout=8.0)
        d = r.json()
        if d.get("status") == "success":
            return {"lat": d.get("lat"), "lon": d.get("lon"), "city": d.get("city"),
                    "region": d.get("regionName"), "country": d.get("country"),
                    "accuracy_m": _IP_ACCURACY_M, "vpn": bool(d.get("proxy") or d.get("hosting"))}
    except Exception as exc:  # noqa: BLE001
        log.debug("ip geolocation failed: %s", exc)
    return None


def _ip_tier(ip: str) -> tuple[dict | None, bool | None]:
    """Tier 3: (position, vpn_suspected). Prefer the offline MaxMind City DB, else the ip-api network lookup."""
    info = _maxmind_city(ip)
    if info:
        return info, _maxmind_vpn(ip)
    info = _ipapi_lookup(ip)
    if info:
        return info, info.get("vpn")
    return None, None


def _ap_points(aps: list[dict]) -> list[dict]:
    return [
        {k: v for k, v in (
            ("macAddress", ap.get("mac")),
            ("signalStrength", ap.get("signal_dbm")),
            ("channel", ap.get("channel")),
        ) if v is not None}
        for ap in aps if ap.get("mac")
    ]


def _google_lookup(api_key: str, points: list[dict]) -> dict | None:
    try:
        r = httpx.post(_GOOGLE_URL, params={"key": api_key},
                       json={"considerIp": False, "wifiAccessPoints": points}, timeout=8.0)
        if r.status_code != 200:
            log.debug("google wifi geolocation HTTP %s: %s", r.status_code, r.text[:200])
            return None
        d = r.json()
        loc = d.get("location") or {}
        if loc.get("lat") is not None and loc.get("lng") is not None:
            return {"lat": loc["lat"], "lon": loc["lng"], "accuracy_m": int(d.get("accuracy") or 0) or None}
    except Exception as exc:  # noqa: BLE001
        log.debug("google wifi geolocation failed: %s", exc)
    return None


def _beacondb_lookup(url: str, points: list[dict]) -> dict | None:
    """Key-less Wi-Fi triangulation via beaconDB (MLS-compatible response: {location:{lat,lng}, accuracy})."""
    try:
        r = httpx.post(url, json={"considerIp": False, "wifiAccessPoints": points}, timeout=8.0)
        if r.status_code != 200:
            log.debug("beacondb HTTP %s: %s", r.status_code, r.text[:200])
            return None
        d = r.json()
        loc = d.get("location") or {}
        if loc.get("lat") is not None and loc.get("lng") is not None:
            return {"lat": loc["lat"], "lon": loc["lng"], "accuracy_m": int(d.get("accuracy") or 0) or None}
    except Exception as exc:  # noqa: BLE001
        log.debug("beacondb geolocation failed: %s", exc)
    return None


def _wifi_tier(aps: list[dict]) -> dict | None:
    """Tier 2: Wi-Fi triangulation — Google (if a key is set) then the key-less beaconDB fallback."""
    points = _ap_points(aps)
    if len(points) < 2:  # need ≥2 APs for a useful fix
        return None
    settings = get_settings()
    if settings.google_geolocation_api_key:
        fix = _google_lookup(settings.google_geolocation_api_key, points)
        if fix:
            return fix
    if settings.beacondb_url:
        return _beacondb_lookup(settings.beacondb_url, points)
    return None


def resolve_and_store(db: Session, device: Device, aps: list[dict], ip: str | None,
                      native: dict | None = None) -> DeviceLocation | None:
    """Resolve the best-available position for `device` across the tiers (gps → wifi → ip) and upsert its single
    location row. `native` is the endpoint's OS-native fix ({lat, lon, accuracy_m}) when it had one."""
    source, lat, lon, accuracy_m = "none", None, None, None
    city = region = country = None
    vpn_suspected = False

    # Tier 3 (IP): a city/region label + coarse position, and the VPN/proxy flag. Also the ultimate fallback.
    if _is_public(ip):
        ipinfo, vpn = _ip_tier(ip)
        if ipinfo:
            lat, lon = ipinfo["lat"], ipinfo["lon"]
            city, region, country = ipinfo.get("city"), ipinfo.get("region"), ipinfo.get("country")
            accuracy_m = ipinfo.get("accuracy_m") or _IP_ACCURACY_M
            source = "ip"
        if vpn is not None:
            vpn_suspected = bool(vpn)

    # Tier 2 (Wi-Fi): overrides the coordinates (keeps the IP-derived city label).
    if aps:
        wifi = _wifi_tier(aps)
        if wifi:
            lat, lon, accuracy_m = wifi["lat"], wifi["lon"], wifi["accuracy_m"]
            source = "wifi"

    # Tier 1 (native OS): the most accurate — overrides everything (still keeps the IP city label + VPN flag).
    if native and native.get("lat") is not None and native.get("lon") is not None:
        lat, lon = native["lat"], native["lon"]
        accuracy_m = native.get("accuracy_m")
        source = "gps"

    if source == "none":
        return None  # nothing usable; leave any previous location in place

    row = db.scalar(select(DeviceLocation).where(DeviceLocation.device_id == device.id))
    prev = (row.latitude, row.longitude, row.resolved_at) if row and row.latitude is not None else None
    if row is None:
        row = DeviceLocation(device_id=device.id)
        db.add(row)
    row.source = source
    row.latitude, row.longitude, row.accuracy_m = lat, lon, accuracy_m
    row.city, row.region, row.country = city, region, country
    row.ip = str(ip)[:64] if ip else None  # X-Forwarded-For may be a proxy chain; never overflow ip String(64)
    row.ap_count = len(aps)
    row.vpn_suspected = vpn_suspected
    row.resolved_at = utcnow()
    db.commit()
    try:
        _geo_security(db, device, prev, lat, lon, country)
    except Exception as exc:  # noqa: BLE001 — never fail location ingest on a detection error
        log.debug("geo-security checks skipped: %s", exc)
    return row


def _haversine_km(lat1: float, lon1: float, lat2: float, lon2: float) -> float:
    r = 6371.0
    p1, p2 = math.radians(lat1), math.radians(lat2)
    dp, dl = math.radians(lat2 - lat1), math.radians(lon2 - lon1)
    a = math.sin(dp / 2) ** 2 + math.cos(p1) * math.cos(p2) * math.sin(dl / 2) ** 2
    return 2 * r * math.asin(min(1.0, math.sqrt(a)))


def _geo_security(db: Session, device: Device, prev, lat, lon, country) -> None:
    """Evaluate geo-fencing + impossible-travel against the org's GeoSecurityPolicy (best-effort)."""
    from app.models import GeoSecurityPolicy
    from app.services import alerts

    policy = db.scalar(select(GeoSecurityPolicy).where(GeoSecurityPolicy.organization_id == device.organization_id))
    if policy is None:
        return
    org_id = device.organization_id

    # Impossible travel: distance / elapsed time implies a speed no aircraft could manage.
    if policy.impossible_travel and prev and lat is not None and lon is not None:
        plat, plon, pt = prev
        hours = max((utcnow() - pt).total_seconds() / 3600.0, 1e-6)
        km = _haversine_km(plat, plon, lat, lon)
        kmh = km / hours
        if km > 500 and kmh > 900:
            alerts.raise_alert(
                db, org_id, "impossible_travel", severity="high",
                title=f"Impossible travel for {device.hostname}",
                description=f"{device.hostname} moved {km:.0f} km in {hours:.1f} h (~{kmh:.0f} km/h) between location reports.",
                dedup_key=f"impossible_travel:{device.id}",
                device_id=device.id, evidence={"km": round(km), "hours": round(hours, 2), "kmh": round(kmh),
                                               "from": [round(plat, 3), round(plon, 3)], "to": [round(lat, 3), round(lon, 3)]})

    # Geo-fence: the endpoint resolved outside the allowed countries.
    if policy.geofence_enabled and policy.allowed_countries and country and country not in policy.allowed_countries:
        alerts.raise_alert(
            db, org_id, "geofence_violation", severity="high",
            title=f"{device.hostname} is outside allowed regions",
            description=f"{device.hostname} resolved to {country}, which is not in the allowed list "
                        f"({', '.join(policy.allowed_countries)}).",
            dedup_key=f"geofence:{device.id}:{country}",
            device_id=device.id, evidence={"country": country, "allowed": policy.allowed_countries})
        if policy.on_violation == "isolate":
            try:
                from app.services import audit, remote
                remote.create_action(db, device, "device.isolate", {},
                                     reason=f"Automatic geo-fence isolation ({country} not allowed)",
                                     actor=audit.Actor(type="system", user_id=None, label="geo-fence"))
            except Exception as exc:  # noqa: BLE001 — isolation is best-effort; the alert already fired
                log.warning("geo-fence auto-isolate failed for %s: %s", device.id, exc)
