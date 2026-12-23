"""Download + shareable links for the latest prebuilt endpoint agent package.

Two admin endpoints (``devices:manage``) return metadata and mint a short-lived link; the download endpoint itself is
public but token-gated, so a shared link opens for whoever installs the device without a console login. See
``services/agent_package.py`` for why a download token is intentionally low-value."""
from __future__ import annotations

from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from fastapi.responses import FileResponse
from sqlalchemy.orm import Session

from app.api.deps import AuthContext, rate_limit, require_permission
from app.core.config import get_settings
from app.core.database import get_db
from app.schemas import endpoints as s
from app.services import agent_package, audit

router = APIRouter(tags=["endpoints"])
MANAGE = require_permission("devices:manage")


@router.get("/agent-package", response_model=s.AgentPackageInfo)
def agent_package_info(_: AuthContext = Depends(MANAGE)):
    info = agent_package.latest_package(get_settings())
    if info is None:
        return s.AgentPackageInfo(available=False)
    return s.AgentPackageInfo(available=True, filename=info.filename, version=info.version,
                              size_bytes=info.size_bytes)


@router.post("/agent-package/link", response_model=s.AgentPackageLink)
def agent_package_link(request: Request, ctx: AuthContext = Depends(MANAGE), db: Session = Depends(get_db)):
    st = get_settings()
    info = agent_package.latest_package(st)
    if info is None:
        raise HTTPException(404, "No endpoint agent package is available on the server.")
    token, exp = agent_package.make_token(st, info.filename)
    url = f"{str(request.base_url).rstrip('/')}/api/v1/agent-package/download?token={token}"
    audit.record(db, ctx.user.organization_id, ctx.actor, "agent_package.link_issued",
                 target_type="agent_package", target_label=info.filename)
    db.commit()
    return s.AgentPackageLink(download_url=url, filename=info.filename, version=info.version,
                              size_bytes=info.size_bytes, expires_at=datetime.fromtimestamp(exp, tz=timezone.utc))


@router.get("/agent-package/download", dependencies=[Depends(rate_limit("agent-package-dl", 60))])
def agent_package_download(token: str = Query(..., max_length=512)):
    # Public on purpose: a shared link must open without a console session. The token is signed + time-boxed, and
    # resolve_token refuses anything but a cage-agent-endpoint-*.zip that actually exists in the dist dir.
    path = agent_package.resolve_token(get_settings(), token)
    if path is None:
        raise HTTPException(404, "This download link is invalid or has expired.")
    return FileResponse(path, media_type="application/zip", filename=path.name)
