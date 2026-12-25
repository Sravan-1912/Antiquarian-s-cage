"""Tiered endpoint geolocation: native (gps) > Wi-Fi > IP, with fail-over and VPN flagging.

The external lookups (IP provider, Wi-Fi API) are monkeypatched so the tests are deterministic and offline; they
assert how `resolve_and_store` *chooses and merges* the tiers, which is the logic worth protecting.
"""
from __future__ import annotations

import app.core.database as database
from app.models import Device, DeviceLocation
from app.services import geolocation
from tests.conftest import bootstrap_admin, csrf, login
from tests.test_endpoints import FakeAgent


def _enroll(client, outbox) -> FakeAgent:
    bootstrap_admin(client, outbox)
    login(client, "root@example.com")
    tok = client.post("/api/v1/enrollment-tokens", json={"label": "Geo"}, headers=csrf(client)).json()
    agent = FakeAgent(client)
    assert agent.enroll(tok["token"]).status_code == 201
    return agent


def _device(agent: FakeAgent) -> Device:
    with database._SessionLocal() as s:
        return s.get(Device, __import__("uuid").UUID(agent.device_id))


def _location(agent: FakeAgent) -> DeviceLocation | None:
    import uuid
    from sqlalchemy import select
    with database._SessionLocal() as s:
        return s.scalar(select(DeviceLocation).where(DeviceLocation.device_id == uuid.UUID(agent.device_id)))


def _resolve(agent: FakeAgent, **kw):
    with database._SessionLocal() as s:
        dev = s.get(Device, __import__("uuid").UUID(agent.device_id))
        return geolocation.resolve_and_store(s, dev, kw.get("aps", []), kw.get("ip"), native=kw.get("native"))


def test_native_beats_wifi_beats_ip(client, outbox, monkeypatch):
    agent = _enroll(client, outbox)
    monkeypatch.setattr(geolocation, "_ip_tier", lambda ip: ({"lat": 1.0, "lon": 1.0, "city": "Townsville",
                        "region": "R", "country": "Land", "accuracy_m": 25_000}, False))
    monkeypatch.setattr(geolocation, "_wifi_tier", lambda aps: {"lat": 2.0, "lon": 2.0, "accuracy_m": 60})

    # IP only → source "ip", city label present.
    _resolve(agent, ip="8.8.8.8")
    row = _location(agent)
    assert row.source == "ip" and row.city == "Townsville" and row.accuracy_m == 25_000

    # Wi-Fi available → overrides coordinates but keeps the IP city label.
    _resolve(agent, aps=[{"mac": "aa:aa:aa:aa:aa:aa"}, {"mac": "bb:bb:bb:bb:bb:bb"}], ip="8.8.8.8")
    row = _location(agent)
    assert row.source == "wifi" and (row.latitude, row.longitude) == (2.0, 2.0) and row.city == "Townsville"

    # Native fix present → wins over both.
    _resolve(agent, aps=[{"mac": "aa:aa:aa:aa:aa:aa"}, {"mac": "bb:bb:bb:bb:bb:bb"}], ip="8.8.8.8",
             native={"lat": 3.5, "lon": 3.5, "accuracy_m": 8})
    row = _location(agent)
    assert row.source == "gps" and (row.latitude, row.longitude) == (3.5, 3.5) and row.accuracy_m == 8


def test_vpn_flag_from_ip_tier(client, outbox, monkeypatch):
    agent = _enroll(client, outbox)
    monkeypatch.setattr(geolocation, "_ip_tier", lambda ip: ({"lat": 1.0, "lon": 1.0, "accuracy_m": 25_000}, True))
    _resolve(agent, ip="8.8.8.8")
    assert _location(agent).vpn_suspected is True


def test_falls_through_to_none_when_nothing_resolves(client, outbox, monkeypatch):
    agent = _enroll(client, outbox)
    monkeypatch.setattr(geolocation, "_ip_tier", lambda ip: (None, None))
    monkeypatch.setattr(geolocation, "_wifi_tier", lambda aps: None)
    assert _resolve(agent, aps=[{"mac": "aa:aa:aa:aa:aa:aa"}], ip="8.8.8.8") is None
    assert _location(agent) is None  # no row written; any previous location left untouched
