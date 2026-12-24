"""MeshCentral subprocess manager — runs MeshCentral as a headless service alongside the Cage backend.

MeshCentral provides the WebRTC-based remote desktop, terminal, and file transfer that the Cage "Connect" button uses.
The backend starts it on boot, proxies its API, and stops it on shutdown. The MeshCentral UI is never exposed; all
operator interaction goes through Cage's own frontend."""
from __future__ import annotations

import asyncio
import base64
import hashlib
import json
import logging
import os
import re
import shutil
import socket
import ssl
import subprocess
import threading
import time
from pathlib import Path
from typing import Any

import httpx
from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from app.core.config import get_settings

log = logging.getLogger(__name__)

_process: subprocess.Popen | None = None
_lock = threading.Lock()
_http: httpx.AsyncClient | None = None


def _mesh_root() -> Path:
    s = get_settings()
    p = Path(s.meshcentral_data_dir)
    return p if p.is_absolute() else Path.cwd() / p


def _config_path() -> Path:
    return _mesh_root() / "config.json"


def _ensure_config() -> None:
    root = _mesh_root()
    root.mkdir(parents=True, exist_ok=True)
    cfg_path = _config_path()
    s = get_settings()
    cfg = {
        "$schema": "https://raw.githubusercontent.com/Ylianst/MeshCentral/master/meshcentral-config-schema.json",
        "settings": {
            "cert": "antiquarians-cage-mesh",
            "port": s.meshcentral_port,
            "aliasPort": s.meshcentral_port,
            "redirPort": s.meshcentral_port + 80,
            "agentPort": s.meshcentral_port,
            "exactPorts": False,
            "tlsOffload": False,
            "selfUpdate": False,
            "allowFraming": True,
            "webRTC": True,
            "compression": True,
            "wsCompression": True,
            "agentCoreDump": False,
            "allowLoginToken": True,
            "allowHighQualityDesktop": True,
        },
        "domains": {
            "": {
                "allowedorigin": ["localhost", "127.0.0.1"],
                "title": "Antiquarian's Cage Remote",
                "title2": "Managed by Cage",
                "newAccounts": False,
                "minify": True,
                "allowSavingDeviceCredentials": True,
                "agentConfig": {"deviceGroup": "Default"},
            }
        },
    }
    if not cfg_path.exists():
        cfg_path.write_text(json.dumps(cfg, indent=2), encoding="utf-8")
        log.info("wrote initial MeshCentral config to %s", cfg_path)
    else:
        log.info("MeshCentral config already exists at %s", cfg_path)


def _port_in_use(port: int) -> bool:
    """True if something is already listening on 127.0.0.1:<port> (e.g. a MeshCentral instance already up).

    Guards against spawning overlapping MeshCentral instances: every duplicate races on cert generation and
    port binding, which is how the agent-server certificate on disk drifts out of sync with the live server."""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sk:
            sk.settimeout(1.0)
            return sk.connect_ex(("127.0.0.1", port)) == 0
    except OSError:
        return False


def _find_meshcentral_bin() -> str | None:
    s = get_settings()
    if s.meshcentral_bin:
        return s.meshcentral_bin
    node = shutil.which("node")
    if not node:
        return None
    mesh_js = _mesh_root().parent / "node_modules" / "meshcentral" / "meshcentral.js"
    if mesh_js.is_file():
        return str(mesh_js)
    for candidate in [
        Path(os.environ.get("APPDATA", "")) / "npm" / "node_modules" / "meshcentral" / "meshcentral.js",
        Path.home() / "node_modules" / "meshcentral" / "meshcentral.js",
    ]:
        if candidate.is_file():
            return str(candidate)
    return None


def start() -> None:
    global _process
    with _lock:
        if _process and _process.poll() is None:
            log.info("MeshCentral already running (pid %d)", _process.pid)
            return
        s = get_settings()
        if _port_in_use(s.meshcentral_port):
            # A MeshCentral instance (this backend's previous run, or an externally started one) is already
            # serving the port. Spawning another would race on certs/ports — adopt the running one instead.
            log.info("MeshCentral already listening on port %d; adopting it, not spawning a duplicate",
                     s.meshcentral_port)
            return
        _ensure_config()
        mesh_bin = _find_meshcentral_bin()
        if not mesh_bin:
            log.warning("MeshCentral binary not found; remote-connect feature disabled")
            return
        env = {**os.environ, "MESHCENTRAL_DATA": str(_mesh_root())}
        cmd = ["node", mesh_bin, "--datapath", str(_mesh_root())]
        log.info("starting MeshCentral: %s", " ".join(cmd))
        _process = subprocess.Popen(
            cmd,
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
        threading.Thread(target=_tail_logs, daemon=True).start()
        log.info("MeshCentral started (pid %d) on port %d", _process.pid, s.meshcentral_port)


_max_restarts = 5


def _tail_logs() -> None:
    global _process
    restarts = 0
    while True:
        proc = _process
        if proc is None or proc.stdout is None:
            return
        for line in iter(proc.stdout.readline, b""):
            text = line.decode("utf-8", errors="replace").rstrip()
            if text:
                log.debug("[meshcentral] %s", text)
        rc = proc.wait()
        if rc == 0 or rc == 3:
            # MeshCentral exits with 0 or 3 after first-run cert gen / code signing — auto-restart.
            restarts += 1
            if restarts > _max_restarts:
                log.error("MeshCentral exited %d times, giving up", restarts)
                _process = None
                return
            log.info("MeshCentral exited (code %d), auto-restarting (%d/%d)…", rc, restarts, _max_restarts)
            time.sleep(2)
            with _lock:
                if _port_in_use(get_settings().meshcentral_port):
                    # Another MeshCentral instance already grabbed the port (e.g. the self-relaunched child);
                    # respawning now would just storm duplicates. Stop supervising and let it serve.
                    log.info("MeshCentral port already served after exit; not respawning a duplicate")
                    _process = None
                    return
                mesh_bin = _find_meshcentral_bin()
                if not mesh_bin:
                    _process = None
                    return
                env = {**os.environ, "MESHCENTRAL_DATA": str(_mesh_root())}
                cmd = ["node", mesh_bin, "--datapath", str(_mesh_root())]
                _process = subprocess.Popen(
                    cmd, env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                    creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
                )
                log.info("MeshCentral restarted (pid %d)", _process.pid)
        else:
            log.error("MeshCentral exited with code %d, not restarting", rc)
            _process = None
            return


def stop() -> None:
    global _process
    with _lock:
        if _process is None:
            return
        log.info("stopping MeshCentral (pid %d)", _process.pid)
        _process.terminate()
        try:
            _process.wait(timeout=10)
        except subprocess.TimeoutExpired:
            _process.kill()
            _process.wait(timeout=5)
        _process = None
        log.info("MeshCentral stopped")


def is_running() -> bool:
    with _lock:
        if _process is not None and _process.poll() is None:
            return True
    # Fallback: check if MeshCentral is reachable (external instance)
    try:
        import urllib.request, ssl
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        url = f"https://localhost:{get_settings().meshcentral_port}/"
        req = urllib.request.urlopen(url, timeout=3, context=ctx)
        return req.status == 200
    except Exception:
        return False


def _get_client() -> httpx.AsyncClient:
    global _http
    if _http is None or _http.is_closed:
        _http = httpx.AsyncClient(
            base_url=f"https://localhost:{get_settings().meshcentral_port}",
            verify=False,
            timeout=30.0,
        )
    return _http


async def api_call(method: str, path: str, *, token: str | None = None, json_body: Any = None) -> httpx.Response:
    client = _get_client()
    headers: dict[str, str] = {}
    if token:
        headers["x-meshauth"] = token
    return await client.request(method, path, headers=headers, json=json_body)


async def login(username: str, password: str) -> dict:
    resp = await api_call("POST", "/api/login", json_body={"username": username, "password": password})
    return resp.json()


async def list_devices(token: str) -> list[dict]:
    resp = await api_call("GET", "/api/meshes", token=token)
    data = resp.json()
    devices = []
    for mesh in data.get("meshes", {}).values():
        resp2 = await api_call("GET", f"/api/nodes?meshid={mesh['_id']}", token=token)
        nodes = resp2.json()
        for node in nodes.get("nodes", {}).values():
            if isinstance(node, list):
                devices.extend(node)
            elif isinstance(node, dict):
                devices.append(node)
    return devices


async def get_relay_info(token: str, node_id: str) -> dict:
    resp = await api_call("GET", f"/api/nodeinfo?nodeid={node_id}", token=token)
    return resp.json()


async def create_login_token(username: str, password: str) -> str | None:
    resp = await login(username, password)
    return resp.get("token")


_login_cookie_key: bytes | None = None


def _read_encryption_key() -> bytes | None:
    global _login_cookie_key
    if _login_cookie_key is not None:
        return _login_cookie_key
    db_path = _mesh_root() / "meshcentral.db"
    if not db_path.exists():
        return None
    for line in db_path.read_text(encoding="utf-8", errors="replace").splitlines():
        if '"LoginCookieEncryptionKey"' in line:
            try:
                data = json.loads(line)
                _login_cookie_key = bytes.fromhex(data["key"])
                return _login_cookie_key
            except Exception:
                return None
    return None


def _find_admin_user() -> str | None:
    db_path = _mesh_root() / "meshcentral.db"
    if not db_path.exists():
        return None
    for line in db_path.read_text(encoding="utf-8", errors="replace").splitlines():
        if '"type":"user"' in line and '"siteadmin"' in line:
            try:
                data = json.loads(line)
                if data.get("siteadmin", 0) > 0:
                    return data["_id"]
            except Exception:
                continue
    return None


_server_id_cache: str | None = None


def _server_id() -> str | None:
    """ServerID for the agent .msh — the hash the endpoint agent pins to trust the server over its self-signed
    wss:// link (no public CA needed).

    This MUST match MeshCentral's own value (``serverinfo.agentCertHash``), which ``webserver.js`` computes as
    ``getPublicKeyHash(certificates.agent.cert)`` -> ``forge.pki.getPublicKeyFingerprint(publicKey, {md: sha384})``.
    forge's fingerprint defaults to the **PKCS#1 RSAPublicKey** DER encoding of the public key — so this is the
    SHA-384 of the agent cert's PKCS#1 public key, NOT the SHA-384 of the certificate DER (a subtle but total
    difference: hashing the cert DER yields a ServerID the agent can never verify, so it silently disconnects)."""
    global _server_id_cache
    if _server_id_cache:
        return _server_id_cache
    crt = _mesh_root() / "agentserver-cert-public.crt"
    if not crt.exists():
        return None
    try:
        cert = x509.load_pem_x509_certificate(crt.read_bytes())
        pub_der = cert.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.PKCS1)
        _server_id_cache = hashlib.sha384(pub_der).hexdigest().upper()
        return _server_id_cache
    except Exception:
        log.exception("failed to compute MeshCentral ServerID")
        return None


def _meshid_hex(mesh_id: str) -> str | None:
    """Convert a MeshCentral group id ("mesh//<b64>") to the 0x-hex MeshID the .msh file wants."""
    try:
        b64 = mesh_id.split("//", 1)[1].replace("@", "+").replace("$", "/")
        b64 += "=" * ((4 - len(b64) % 4) % 4)
        return "0x" + base64.b64decode(b64).hex()
    except Exception:
        return None


def _first_device_group() -> tuple[str, str] | None:
    """(_id, name) of the first agent-managed device group (mtype 2) in the MeshCentral db, if any."""
    db_path = _mesh_root() / "meshcentral.db"
    if not db_path.exists():
        return None
    for line in db_path.read_text(encoding="utf-8", errors="replace").splitlines():
        if '"type":"mesh"' in line and '"mtype":2' in line:
            try:
                data = json.loads(line)
            except Exception:
                continue
            if data.get("mtype") == 2 and str(data.get("_id", "")).startswith("mesh//"):
                return data["_id"], data.get("name") or "AntiquariansCage"
    return None


def configured_agent_download_url() -> str | None:
    """Internal HTTPS URL to download the Windows x64 configured agent binary from MeshCentral.

    The configured binary has server identity (cert, ServerID, MeshID) embedded in its PE certificate table,
    so it connects on first run without needing a sidecar .msh file — unlike the generic meshagent.exe."""
    grp = _first_device_group()
    if not grp:
        return None
    b64_part = grp[0].split("//", 1)[1] if "//" in grp[0] else grp[0]
    s = get_settings()
    return f"https://localhost:{s.meshcentral_port}/meshagents?id=4&meshid={b64_part}"


async def stream_configured_agent():
    """Async generator that streams the configured agent binary from MeshCentral."""
    grp = _first_device_group()
    if not grp:
        return
    b64_part = grp[0].split("//", 1)[1] if "//" in grp[0] else grp[0]
    path = f"/meshagents?id=4&meshid={b64_part}"
    cookie = generate_login_cookie()
    client = _get_client()
    cookies = {"meshcentral": cookie} if cookie else {}
    async with client.stream("GET", path, timeout=120.0, cookies=cookies) as resp:
        resp.raise_for_status()
        async for chunk in resp.aiter_bytes(chunk_size=65536):
            yield chunk


def agent_provisioning() -> dict | None:
    """MeshID + ServerID + group name an endpoint agent needs to build a valid meshagent.msh and connect silently.

    Returns None when MeshCentral has no device group yet — create one once in MeshCentral and agents self-provision."""
    grp = _first_device_group()
    sid = _server_id()
    if not grp or not sid:
        if not grp:
            log.warning("MeshCentral has no device group yet; create one so endpoint agents can self-provision")
        return None
    mesh_id = _meshid_hex(grp[0])
    if not mesh_id:
        return None
    return {"mesh_id": mesh_id, "mesh_server_id": sid, "mesh_name": grp[1]}


def node_id_hex(hostname: str) -> str | None:
    """The 96-char hex node id MeshCentral's ``gotonode`` deep-link expects, resolved from a device hostname.

    MeshCentral's web app accepts gotonode as 96 hex chars (the 48-byte node id) and resolves it internally;
    passing the hostname instead just lands on the device list, which is why Connect showed a blank screen."""
    db_path = _mesh_root() / "meshcentral.db"
    if not db_path.exists():
        return None
    target = (hostname or "").strip().lower()
    if not target:
        return None
    for line in db_path.read_text(encoding="utf-8", errors="replace").splitlines():
        if '"type":"node"' not in line:
            continue
        try:
            data = json.loads(line)
        except Exception:
            continue
        if data.get("type") == "node" and str(data.get("name", "")).strip().lower() == target:
            nid = str(data.get("_id", ""))
            if nid.startswith("node//"):
                try:
                    b64 = nid.split("//", 1)[1].replace("@", "+").replace("$", "/")
                    b64 += "=" * ((4 - len(b64) % 4) % 4)
                    return base64.b64decode(b64).hex()
                except Exception:
                    return None
    return None


def generate_login_cookie() -> str | None:
    """Generate a MeshCentral AES-256-GCM login cookie for the site admin user."""
    key = _read_encryption_key()
    if key is None:
        log.warning("No MeshCentral encryption key found")
        return None
    admin_id = _find_admin_user()
    if admin_id is None:
        log.warning("No MeshCentral admin user found")
        return None
    payload = json.dumps({"u": admin_id, "a": 3, "time": int(time.time())}).encode("utf-8")
    iv = os.urandom(12)
    aes = AESGCM(key[:32])
    ct_with_tag = aes.encrypt(iv, payload, None)
    ciphertext = ct_with_tag[:-16]
    auth_tag = ct_with_tag[-16:]
    raw = iv + auth_tag + ciphertext
    encoded = base64.b64encode(raw).decode("ascii")
    encoded = encoded.replace("+", "@").replace("/", "$")
    return encoded
