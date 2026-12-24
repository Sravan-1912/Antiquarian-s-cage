"""MeshCentral agent installer — provisions and silently installs the MeshCentral agent as its own service.

The MeshCentral agent is the engine behind the console "Connect" (remote desktop / terminal / files). The generic
``meshagent.exe`` is bundled with cage-agent; on its own it only shows an interactive install dialog. This module
writes a *valid* ``meshagent.msh`` (the server identity the agent pins) from provisioning the Cage backend supplies,
then runs ``meshagent.exe -fullinstall`` once so the agent installs as the hidden background "Mesh Agent" Windows
service and connects automatically. cage-agent does not keep it as a child process — the service runs independently and
is removed by uninstall.ps1 (``-fulluninstall``)."""
from __future__ import annotations

import logging
import os
import platform
import shutil
import subprocess
from pathlib import Path

log = logging.getLogger("cage_agent.remote.meshcentral")

_IS_WIN = platform.system() == "Windows"
_SERVICE_NAME = "Mesh Agent"


class MeshAgentManager:
    def __init__(self, data_dir: Path, mesh_ws_url: str | None, provisioning: dict | None = None):
        self.data_dir = data_dir / "meshagent"
        self.mesh_ws_url = (mesh_ws_url or "").rstrip("/")
        self.provisioning = dict(provisioning or {})
        self._installed = False

    # -- public API ---------------------------------------------------------

    def update_provisioning(self, provisioning: dict | None) -> None:
        self.provisioning = dict(provisioning or {})

    def ensure(self) -> bool:
        """Install the MeshCentral agent service if it isn't already. Idempotent; safe to call every heartbeat."""
        if self._installed:
            return True
        if not _IS_WIN:
            return self._ensure_unix()
        if not self._complete():
            log.debug("MeshCentral provisioning incomplete; waiting for server to supply mesh_id/mesh_server_id")
            return False
        if self._service_installed():
            self._installed = True
            log.info("MeshCentral agent service '%s' already installed", _SERVICE_NAME)
            return True
        return self._install_windows()

    # Back-compat alias: the agent loop used to call start().
    def start(self) -> bool:
        return self.ensure()

    def stop(self) -> None:
        # The MeshCentral agent runs as its own independent service, so cage-agent shutdown must NOT stop it.
        return None

    @property
    def running(self) -> bool:
        return self._installed

    # -- internals ----------------------------------------------------------

    def _complete(self) -> bool:
        return bool(self.mesh_ws_url and self.provisioning.get("mesh_id") and self.provisioning.get("mesh_server_id"))

    def _find_binary(self) -> Path | None:
        bundle_dir = Path(__file__).parent.parent / "bin"
        name = "meshagent.exe" if _IS_WIN else "meshagent"
        for c in (bundle_dir / name, self.data_dir / name):
            if c.is_file():
                return c
        which = shutil.which("meshagent")
        return Path(which) if which else None

    def _write_msh(self, path: Path) -> None:
        name = self.provisioning.get("mesh_name") or "AntiquariansCage"
        path.write_text(
            f"MeshName={name}\n"
            f"MeshType=2\n"
            f"MeshID={self.provisioning['mesh_id']}\n"
            f"ServerID={self.provisioning['mesh_server_id']}\n"
            f"MeshServer={self.mesh_ws_url}/agent.ashx\n",
            encoding="utf-8",
        )

    def _service_installed(self) -> bool:
        try:
            r = subprocess.run(["sc", "query", _SERVICE_NAME], capture_output=True, text=True,
                               creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
            return r.returncode == 0
        except Exception:
            return False

    def _install_windows(self) -> bool:
        binary = self._find_binary()
        if not binary:
            log.warning("MeshCentral agent binary not found; remote-connect disabled")
            return False
        self.data_dir.mkdir(parents=True, exist_ok=True)
        # Stage the exe + its .msh together: -fullinstall reads <exe>.msh from the exe's own directory.
        staged = self.data_dir / "meshagent.exe"
        try:
            if not staged.exists() or staged.stat().st_size != binary.stat().st_size:
                shutil.copy2(binary, staged)
        except Exception:
            log.exception("failed to stage meshagent.exe")
            return False
        self._write_msh(self.data_dir / "meshagent.msh")
        try:
            r = subprocess.run(
                [str(staged), "-fullinstall"],
                cwd=str(self.data_dir),
                capture_output=True, text=True, timeout=180,
                env={**os.environ},
                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
            )
        except Exception:
            log.exception("MeshCentral agent -fullinstall failed to run")
            return False
        out = ((r.stdout or "") + (r.stderr or "")).strip()
        if r.returncode == 0 or self._service_installed():
            self._installed = True
            log.info("MeshCentral agent installed silently as service '%s' -> %s/agent.ashx",
                     _SERVICE_NAME, self.mesh_ws_url)
            return True
        log.warning("MeshCentral agent -fullinstall exited %d: %s", r.returncode, out[:500])
        return False

    def _ensure_unix(self) -> bool:
        if not self._complete():
            return False
        if self._installed:
            return True
        binary = self._find_binary()
        if not binary:
            log.warning("MeshCentral agent binary not found; remote-connect disabled")
            return False
        self.data_dir.mkdir(parents=True, exist_ok=True)
        staged = self.data_dir / "meshagent"
        try:
            if not staged.exists():
                shutil.copy2(binary, staged)
                staged.chmod(0o755)
        except Exception:
            log.exception("failed to stage meshagent")
            return False
        self._write_msh(self.data_dir / "meshagent.msh")
        try:
            r = subprocess.run([str(staged), "-fullinstall"], cwd=str(self.data_dir),
                               capture_output=True, text=True, timeout=180)
        except Exception:
            log.exception("MeshCentral agent -fullinstall failed to run")
            return False
        if r.returncode == 0:
            self._installed = True
            log.info("MeshCentral agent installed as service -> %s/agent.ashx", self.mesh_ws_url)
            return True
        log.warning("MeshCentral agent -fullinstall exited %d: %s", r.returncode,
                    ((r.stdout or "") + (r.stderr or "")).strip()[:500])
        return False
