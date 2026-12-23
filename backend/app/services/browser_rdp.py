"""Lifecycle for the GPLv3 browser RDP gateway used by the operator WebSocket proxy."""
from __future__ import annotations

import logging
import os
import shutil
import subprocess
from pathlib import Path

log = logging.getLogger(__name__)
_process: subprocess.Popen | None = None


def start() -> None:
    global _process
    root = Path(os.getenv("CAGE_RDP_GATEWAY_HOME") or (Path(__file__).resolve().parents[2] / "browser_rdp"))
    script = root / "gateway.js"
    node = shutil.which(os.getenv("CAGE_NODE_EXECUTABLE", "node"))
    if not script.is_file() or not node:
        log.warning("browser RDP gateway unavailable (Node runtime or gateway files not installed)")
        return
    env = os.environ.copy()
    env.setdefault("CAGE_RDP_GATEWAY_PORT", "8765")
    relay_base = os.getenv("PUBLIC_BASE_URL", f"http://127.0.0.1:{os.getenv('PORT', '8000')}").rstrip("/")
    relay_base = relay_base.replace("https://", "wss://", 1).replace("http://", "ws://", 1)
    env.setdefault("CAGE_RDP_RELAY_URL", f"{relay_base}/api/v1/rdp/tunnel")
    if env.get("CAGE_NODE_MODE") == "electron":
        env["ELECTRON_RUN_AS_NODE"] = "1"
    _process = subprocess.Popen([node, str(script)], cwd=root, env=env, stdin=subprocess.DEVNULL,
                                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    log.info("browser RDP gateway started (pid=%s)", _process.pid)


def stop() -> None:
    global _process
    if _process is None:
        return
    _process.terminate()
    try:
        _process.wait(timeout=5)
    except subprocess.TimeoutExpired:
        _process.kill()
    _process = None
