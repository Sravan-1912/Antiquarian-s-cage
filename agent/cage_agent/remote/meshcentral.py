"""MeshCentral agent installer — downloads and silently installs the configured MeshCentral agent.

The configured agent binary is downloaded from the Cage backend, which proxies it from MeshCentral's
``/meshagents?id=4&meshid=<b64>`` endpoint. This binary has the server cert, ServerID, and MeshID embedded
in its PE certificate table, so it connects on first run without needing a sidecar ``.msh`` file.
The generic ``meshagent.exe`` that was bundled previously does NOT work — it installs as a service but
never opens a socket to the MeshCentral server."""
from __future__ import annotations

import logging
import os
import platform
import subprocess
import time
from pathlib import Path
from urllib.parse import urlparse

log = logging.getLogger("cage_agent.remote.meshcentral")

_IS_WIN = platform.system() == "Windows"
_SERVICE_NAME = "Mesh Agent"


class MeshAgentManager:
    def __init__(self, data_dir: Path, mesh_ws_url: str | None, provisioning: dict | None = None,
                 *, backend_url: str | None = None, client=None, key=None):
        self.data_dir = data_dir / "meshagent"
        self.mesh_ws_url = (mesh_ws_url or "").rstrip("/")
        self.provisioning = dict(provisioning or {})
        self._installed = False
        self._backend_url = backend_url
        self._client = client
        self._key = key

    def update_provisioning(self, provisioning: dict | None) -> None:
        self.provisioning = dict(provisioning or {})

    def ensure(self) -> bool:
        """Install the MeshCentral agent service if it isn't already. Idempotent; safe to call every heartbeat."""
        if self._installed:
            return True
        if not _IS_WIN:
            return self._ensure_unix()
        if not self._has_download_url():
            log.debug("MeshCentral configured agent URL not available yet; waiting for server")
            return False
        if self._service_installed():
            self._installed = True
            log.info("MeshCentral agent service '%s' already installed", _SERVICE_NAME)
            return True
        return self._install_windows()

    def start(self) -> bool:
        return self.ensure()

    def stop(self) -> None:
        return None

    @property
    def running(self) -> bool:
        return self._installed

    def _has_download_url(self) -> bool:
        return bool(self.provisioning.get("mesh_agent_url") and self._client)

    def _download_agent(self, dest: Path) -> bool:
        """Download the configured agent binary from the backend."""
        url_path = self.provisioning.get("mesh_agent_url")
        if not url_path or not self._client:
            return False
        try:
            full_path = urlparse((self._backend_url or "").rstrip("/") + url_path).path
            headers = {}
            if self._key is not None and self._client.cfg.device_id:
                from cage_agent.security.signatures import sign_headers
                headers = sign_headers(self._key, self._client.cfg.device_id, "GET", full_path, b"")
            r = self._client.http.get(url_path, headers=headers, timeout=120.0)
            if r.status_code != 200:
                log.warning("mesh agent download returned %d: %s", r.status_code, r.text[:200])
                return False
            if len(r.content) < 100_000:
                log.warning("mesh agent download too small (%d bytes), likely not a valid binary", len(r.content))
                return False
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_bytes(r.content)
            log.info("downloaded configured mesh agent (%d bytes) to %s", len(r.content), dest)
            return True
        except Exception:
            log.exception("failed to download configured mesh agent")
            return False

    def _service_installed(self) -> bool:
        try:
            r = subprocess.run(["sc", "query", _SERVICE_NAME], capture_output=True, text=True,
                               creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
            return r.returncode == 0
        except Exception:
            return False

    def _clean_stale_install(self) -> None:
        """Remove a stale Mesh Agent install directory so -fullinstall starts clean."""
        install_dir = Path(os.environ.get("ProgramFiles", r"C:\Program Files")) / "Mesh Agent"
        if install_dir.is_dir():
            try:
                subprocess.run(
                    [str(install_dir / "MeshAgent.exe"), "-fulluninstall"],
                    capture_output=True, timeout=30,
                    creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
                )
                time.sleep(2)
            except Exception:
                pass
            try:
                import shutil
                shutil.rmtree(install_dir, ignore_errors=True)
            except Exception:
                pass

    def _install_windows(self) -> bool:
        self.data_dir.mkdir(parents=True, exist_ok=True)
        staged = self.data_dir / "meshagent.exe"
        if not staged.exists() or staged.stat().st_size < 100_000:
            if not self._download_agent(staged):
                log.warning("could not obtain configured mesh agent; remote-connect disabled")
                return False
        self._clean_stale_install()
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
        if r.returncode == 0 or self._service_installed():
            self._installed = True
            log.info("MeshCentral agent installed silently as service '%s'", _SERVICE_NAME)
            return True
        out = ((r.stdout or "") + (r.stderr or "")).strip()
        log.warning("MeshCentral agent -fullinstall exited %d: %s", r.returncode, out[:500])
        return False

    def _ensure_unix(self) -> bool:
        if not self._has_download_url():
            return False
        if self._installed:
            return True
        self.data_dir.mkdir(parents=True, exist_ok=True)
        staged = self.data_dir / "meshagent"
        if not staged.exists():
            if not self._download_agent(staged):
                log.warning("could not obtain configured mesh agent; remote-connect disabled")
                return False
            staged.chmod(0o755)
        try:
            r = subprocess.run([str(staged), "-fullinstall"], cwd=str(self.data_dir),
                               capture_output=True, text=True, timeout=180)
        except Exception:
            log.exception("MeshCentral agent -fullinstall failed to run")
            return False
        if r.returncode == 0:
            self._installed = True
            log.info("MeshCentral agent installed as service")
            return True
        log.warning("MeshCentral agent -fullinstall exited %d: %s", r.returncode,
                    ((r.stdout or "") + (r.stderr or "")).strip()[:500])
        return False
