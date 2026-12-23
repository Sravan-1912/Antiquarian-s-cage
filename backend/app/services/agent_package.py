"""Discovery + shareable download links for the latest prebuilt endpoint agent package.

The agent zips (``cage-agent-endpoint-<version>.zip``) are large and live outside the container image; in production a
host directory is mounted read-only at ``AGENT_DIST_DIR``. The console offers the newest one for download and mints
short-lived, HMAC-signed links so an admin can share it (WhatsApp/Telegram/email) with whoever installs the device.

A download token is intentionally low-value: the agent is client software (a public build), and a token only grants a
time-boxed download of it. It is signed with the audit HMAC secret purely so a link cannot be forged or kept forever.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import re
import time
from dataclasses import dataclass
from pathlib import Path

from app.core.config import Settings

# Only this exact naming is ever served — it also doubles as the anti-path-traversal check on download.
_NAME_RE = re.compile(r"^cage-agent-endpoint-(\d+(?:\.\d+)*)\.zip$")
_SIG_LEN = 32  # sha256 digest


@dataclass(frozen=True)
class PackageInfo:
    filename: str
    version: str
    size_bytes: int
    path: Path


def _dist_dir(settings: Settings) -> Path | None:
    if not settings.agent_dist_dir:
        return None
    d = Path(settings.agent_dist_dir)
    return d if d.is_dir() else None


def _version_key(v: str) -> tuple[int, ...]:
    try:
        return tuple(int(p) for p in v.split("."))
    except ValueError:
        return (0,)


def latest_package(settings: Settings) -> PackageInfo | None:
    """The highest-versioned cage-agent-endpoint-*.zip in the dist dir, or None if none is configured/present."""
    d = _dist_dir(settings)
    if d is None:
        return None
    best: PackageInfo | None = None
    for f in d.iterdir():
        m = _NAME_RE.match(f.name)
        if not m or not f.is_file():
            continue
        info = PackageInfo(f.name, m.group(1), f.stat().st_size, f)
        if best is None or _version_key(info.version) > _version_key(best.version):
            best = info
    return best


def _key(settings: Settings) -> bytes:
    return base64.b64decode(settings.audit_hmac_key)


def make_token(settings: Settings, filename: str) -> tuple[str, int]:
    """Return (url-safe token, expiry epoch-seconds) for a time-boxed download of ``filename``."""
    exp = int(time.time()) + settings.agent_package_link_ttl_minutes * 60
    payload = f"{exp}:{filename}".encode()
    sig = hmac.new(_key(settings), payload, hashlib.sha256).digest()
    token = base64.urlsafe_b64encode(payload + sig).decode().rstrip("=")
    return token, exp


def resolve_token(settings: Settings, token: str) -> Path | None:
    """Validate a download token; return the file path, or None if invalid / expired / missing."""
    d = _dist_dir(settings)
    if d is None:
        return None
    try:
        raw = base64.urlsafe_b64decode(token + "=" * (-len(token) % 4))
    except Exception:
        return None
    if len(raw) <= _SIG_LEN:
        return None
    payload, sig = raw[:-_SIG_LEN], raw[-_SIG_LEN:]
    expected = hmac.new(_key(settings), payload, hashlib.sha256).digest()
    if not hmac.compare_digest(sig, expected):
        return None
    try:
        exp_s, filename = payload.decode().split(":", 1)
        exp = int(exp_s)
    except ValueError:
        return None
    if time.time() > exp:
        return None
    if not _NAME_RE.match(filename):  # anti-traversal: only our package naming is ever served
        return None
    path = d / filename
    if path.parent != d or not path.is_file():
        return None
    return path
