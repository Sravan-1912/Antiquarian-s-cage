"""Best-effort endpoint geolocation signals for a tiered, fail-over position pipeline.

The agent gathers two kinds of signal and the backend resolves/merges them (keys and databases live server-side, never
on the endpoint):

  * Tier 1 — native OS position (`native_position`): the most accurate, straight from the OS location engine.
      - Windows: the `Windows.Devices.Geolocation` WinRT API (fuses GNSS + Wi-Fi + cellular), when the optional
        `winrt-Windows.Devices.Geolocation` package is installed AND Windows Location Services are enabled.
      - Linux: GeoClue2 over D-Bus (`gdbus`), when the service is present and authorises the agent.
      - macOS: not attempted from the root daemon (CoreLocation needs an authorised GUI session); falls through.
  * Tier 2 — nearby Wi-Fi access points (`scan_access_points`): MAC + signal, which the backend triangulates via a
    geolocation API (Google, or the key-less beaconDB) — VPN-proof and works when OS location is disabled.

Everything here is read-only, unprivileged, cross-platform, and never raises: a tier that is unavailable returns None /
an empty list and the pipeline falls through to the next (ending at server-side IP geolocation). No position is
computed on the endpoint and no API key ever reaches it.
"""
from __future__ import annotations

import logging
import re
import subprocess
import sys

log = logging.getLogger("cage_agent.geolocation")

_CREATE_NO_WINDOW = 0x08000000


def _run(args: list[str], timeout: int = 20) -> str:
    try:
        flags = _CREATE_NO_WINDOW if sys.platform == "win32" else 0
        r = subprocess.run(args, capture_output=True, text=True, timeout=timeout, creationflags=flags)
        return r.stdout or ""
    except Exception:  # noqa: BLE001 — scanning is best-effort; any failure → IP fallback server-side
        return ""


def _pct_to_dbm(pct: int | None) -> int | None:
    # Windows/nmcli report signal quality as 0–100%. Approximate dBm (what geolocation APIs expect).
    if pct is None:
        return None
    return max(-100, min(-20, pct // 2 - 100))


def _scan_windows() -> list[dict]:
    out = _run(["netsh", "wlan", "show", "networks", "mode=bssid"])
    aps: list[dict] = []
    mac: str | None = None
    signal: int | None = None
    chan: int | None = None
    for line in out.splitlines():
        m = re.search(r"BSSID\s*\d+\s*:\s*([0-9A-Fa-f:]{17})", line)
        if m:
            if mac:
                aps.append({"mac": mac, "signal_dbm": _pct_to_dbm(signal), "channel": chan})
            mac, signal, chan = m.group(1).lower(), None, None
            continue
        m = re.search(r"Signal\s*:\s*(\d+)%", line)
        if m:
            signal = int(m.group(1))
            continue
        m = re.search(r"Channel\s*:\s*(\d+)", line)
        if m:
            chan = int(m.group(1))
    if mac:
        aps.append({"mac": mac, "signal_dbm": _pct_to_dbm(signal), "channel": chan})
    return aps


def _scan_linux() -> list[dict]:
    # nmcli -t escapes the ':' inside the BSSID as '\:'; split on unescaped colons, then unescape.
    out = _run(["nmcli", "-t", "-f", "BSSID,SIGNAL,CHAN", "dev", "wifi"])
    aps: list[dict] = []
    for line in out.splitlines():
        parts = [p.replace("\\:", ":") for p in re.split(r"(?<!\\):", line.strip())]
        if not parts or not re.fullmatch(r"[0-9A-Fa-f:]{17}", parts[0]):
            continue
        signal = int(parts[1]) if len(parts) > 1 and parts[1].isdigit() else None
        chan = int(parts[2]) if len(parts) > 2 and parts[2].isdigit() else None
        aps.append({"mac": parts[0].lower(), "signal_dbm": _pct_to_dbm(signal), "channel": chan})
    return aps


def _scan_macos() -> list[dict]:
    # The legacy `airport -s` tool prints a table: SSID BSSID RSSI CHANNEL ... . It is deprecated (and BSSIDs are
    # hidden without Location permission on recent macOS), so this is best-effort and often empty → Wi-Fi tier skipped.
    out = _run(["/System/Library/PrivateFrameworks/Apple80211.framework/Versions/Current/Resources/airport", "-s"])
    aps: list[dict] = []
    for line in out.splitlines()[1:]:  # skip the header row
        m = re.search(r"([0-9a-fA-F]{2}(?::[0-9a-fA-F]{2}){5})\s+(-?\d+)\s+(\d+)", line)
        if m:
            aps.append({"mac": m.group(1).lower(), "signal_dbm": int(m.group(2)), "channel": int(m.group(3))})
    return aps


def scan_access_points(limit: int = 30) -> list[dict]:
    """Return nearby Wi-Fi access points as [{mac, signal_dbm, channel}], strongest first. Empty when no Wi-Fi."""
    try:
        if sys.platform == "win32":
            aps = _scan_windows()
        elif sys.platform.startswith("linux"):
            aps = _scan_linux()
        elif sys.platform == "darwin":
            aps = _scan_macos()
        else:
            aps = []
    except Exception:  # noqa: BLE001
        aps = []
    # de-dup by MAC, strongest signal wins, strongest first
    best: dict[str, dict] = {}
    for ap in aps:
        cur = best.get(ap["mac"])
        if cur is None or (ap["signal_dbm"] or -999) > (cur["signal_dbm"] or -999):
            best[ap["mac"]] = ap
    ordered = sorted(best.values(), key=lambda a: a["signal_dbm"] if a["signal_dbm"] is not None else -999, reverse=True)
    return ordered[:limit]


def _native_windows() -> dict | None:
    """Query the Windows location engine via WinRT. Needs the optional `winrt-Windows.Devices.Geolocation` package
    and Windows Location Services enabled; returns None (fall through to Wi-Fi/IP) if either is missing."""
    import asyncio

    async def _get() -> dict | None:
        from winrt.windows.devices.geolocation import GeolocationAccessStatus, Geolocator, PositionAccuracy
        status = await Geolocator.request_access_async()
        if status != GeolocationAccessStatus.ALLOWED:
            return None
        g = Geolocator()
        g.desired_accuracy = PositionAccuracy.HIGH
        pos = await g.get_geoposition_async()
        c = pos.coordinate
        acc = getattr(c, "accuracy", None)
        return {"lat": float(c.latitude), "lon": float(c.longitude),
                "accuracy_m": int(acc) if acc is not None else None}

    try:
        return asyncio.run(asyncio.wait_for(_get(), timeout=20))
    except Exception as exc:  # noqa: BLE001 — package absent, services off, or timed out → fall through
        log.debug("native Windows geolocation unavailable: %s", exc)
        return None


def _gdbus(*args: str, timeout: int = 8) -> str:
    try:
        r = subprocess.run(["gdbus", *args], capture_output=True, text=True, timeout=timeout)
        return r.stdout or ""
    except Exception:  # noqa: BLE001
        return ""


def _native_linux() -> dict | None:
    """Query GeoClue2 over D-Bus via `gdbus` (best-effort). GeoClue2 frequently refuses non-desktop clients, so any
    failure just returns None and the Wi-Fi/IP tiers take over."""
    svc = "org.freedesktop.GeoClue2"
    # 1) Manager.GetClient → a per-caller client object path.
    out = _gdbus("call", "--system", "-d", svc, "-o", "/org/freedesktop/GeoClue2/Manager",
                 "-m", f"{svc}.Manager.GetClient")
    m = re.search(r"objectpath '([^']+)'", out) or re.search(r"'(/org/freedesktop/GeoClue2/Client/\d+)'", out)
    if not m:
        return None
    client = m.group(1)
    # 2) A DesktopId is required before Start will produce a location.
    _gdbus("call", "--system", "-d", svc, "-o", client, "-m", "org.freedesktop.DBus.Properties.Set",
           f"{svc}.Client", "DesktopId", "<'antiquarians-cage-agent'>")
    _gdbus("call", "--system", "-d", svc, "-o", client, "-m", f"{svc}.Client.Start")
    try:
        loc_out = _gdbus("call", "--system", "-d", svc, "-o", client, "-m", "org.freedesktop.DBus.Properties.Get",
                         f"{svc}.Client", "Location")
        lm = re.search(r"'(/org/freedesktop/GeoClue2/Location/\d+)'", loc_out)
        if not lm:
            return None
        props = _gdbus("call", "--system", "-d", svc, "-o", lm.group(1), "-m",
                       "org.freedesktop.DBus.Properties.GetAll", f"{svc}.Location")
        lat = re.search(r"'Latitude':\s*<([-\d.]+)>", props)
        lon = re.search(r"'Longitude':\s*<([-\d.]+)>", props)
        acc = re.search(r"'Accuracy':\s*<([-\d.]+)>", props)
        if lat and lon:
            return {"lat": float(lat.group(1)), "lon": float(lon.group(1)),
                    "accuracy_m": int(float(acc.group(1))) if acc else None}
    finally:
        _gdbus("call", "--system", "-d", svc, "-o", "/org/freedesktop/GeoClue2/Manager",
               "-m", f"{svc}.Manager.DeleteClient", f"objectpath '{client}'")
    return None


def native_position() -> dict | None:
    """Tier 1: the OS-native position as {lat, lon, accuracy_m} if the OS location engine returns one, else None.
    Never raises — any unavailability (no package, services off, no authorisation) falls through to the Wi-Fi/IP tiers."""
    try:
        if sys.platform == "win32":
            return _native_windows()
        if sys.platform.startswith("linux"):
            return _native_linux()
        return None  # macOS: not attempted from the root daemon (see module docstring)
    except Exception as exc:  # noqa: BLE001
        log.debug("native geolocation failed: %s", exc)
        return None
