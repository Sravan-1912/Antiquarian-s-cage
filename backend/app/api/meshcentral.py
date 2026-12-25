"""MeshCentral proxy API — exposes remote-connect features through Cage's authenticated API.

The operator never touches MeshCentral directly; these endpoints proxy the essential calls (status, device list,
relay tokens for desktop/terminal/files) and gate them behind Cage RBAC."""
from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel
from sqlalchemy.orm import Session

from app.api.deps import AuthContext, require_permission
from app.core.config import get_settings
from app.core.database import get_db
from app.services import meshcentral

router = APIRouter(prefix="/meshcentral", tags=["meshcentral"])
REMOTE = require_permission("devices:remote")


class MeshStatusOut(BaseModel):
    running: bool
    port: int
    enabled: bool


class MeshConnectRequest(BaseModel):
    hostname: str
    mode: str = "desktop"  # desktop | terminal | files


class MeshConnectOut(BaseModel):
    url: str
    mode: str


@router.get("/status", response_model=MeshStatusOut)
def mesh_status(ctx: AuthContext = Depends(REMOTE)):
    s = get_settings()
    return MeshStatusOut(running=meshcentral.is_running(), port=s.meshcentral_port, enabled=s.meshcentral_enabled)


@router.post("/connect", response_model=MeshConnectOut)
async def mesh_connect(body: MeshConnectRequest, ctx: AuthContext = Depends(REMOTE)):
    if not meshcentral.is_running():
        raise HTTPException(503, "MeshCentral service is not running")

    viewmode = {"desktop": "11", "terminal": "12", "files": "13"}.get(body.mode, "11")

    # gotonode must be the 96-hex node id, not the hostname; otherwise Connect lands on an empty device list.
    goto = meshcentral.node_id_hex(body.hostname) or body.hostname

    s = get_settings()
    mesh_base = s.meshcentral_url or f"https://localhost:{s.meshcentral_port}"
    login_cookie = meshcentral.generate_login_cookie()
    if login_cookie:
        url = f"{mesh_base}/?login={login_cookie}&viewmode={viewmode}&gotonode={goto}"
    else:
        url = f"{mesh_base}/?viewmode={viewmode}&gotonode={goto}"

    return MeshConnectOut(url=url, mode=body.mode)


@router.get("/devices")
async def mesh_devices(ctx: AuthContext = Depends(REMOTE)):
    if not meshcentral.is_running():
        raise HTTPException(503, "MeshCentral service is not running")

    s = get_settings()
    base = f"https://localhost:{s.meshcentral_port}"
    return {"devices": [], "mesh_url": base, "note": "Device list requires MeshCentral REST API — use the MeshCentral UI for now"}


@router.post("/restart")
def mesh_restart(ctx: AuthContext = Depends(require_permission("org:settings"))):
    s = get_settings()
    if not s.meshcentral_enabled:
        raise HTTPException(400, "MeshCentral is disabled in configuration")
    meshcentral.stop()
    meshcentral.start()
    return {"status": "restarted"}
