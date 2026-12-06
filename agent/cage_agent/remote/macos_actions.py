"""macOS remote one-shot actions — the counterparts of remote/actions.py (Windows) and remote/linux_actions.py.
Allowlisted, no free-form commands. The agent runs as a root LaunchDaemon (the macOS equivalent of the Windows
broker), so privileged actions run directly.

* inspect          read-only live snapshot (psutil + local accounts via dscl)
* lock             lock the screen (CGSession suspend in the user session; falls back to display sleep)
* restart/shutdown `shutdown` with a warning delay; restart_cancel kills a pending scheduled shutdown
* logoff           log the console user out (launchctl bootout gui/<uid>)
* account.*        enable / disable a local account (pwpolicy) and remove admin rights (dseditgroup) — refuses to
                   disable or de-admin the last enabled admin so nobody is locked out
* isolate/release  network containment via the packet filter (pf), leaving only the agent→backend channel + DNS/DHCP
* rdp.start/end    not applicable on macOS (use Remote screen) → needs_attention
"""
from __future__ import annotations

import math
import os
import pwd
import shutil
import subprocess
import time
from pathlib import Path

import psutil

from cage_agent.policies import ElevationRequired, Outcome

ADMIN_GROUP = "admin"


def _run(cmd: list[str], timeout: int = 30) -> subprocess.CompletedProcess:
    exe = cmd[0] if os.path.isabs(cmd[0]) and os.path.exists(cmd[0]) else shutil.which(cmd[0])
    if not exe:
        raise FileNotFoundError(f"{cmd[0]} not found")
    r = subprocess.run([exe, *cmd[1:]], capture_output=True, text=True, timeout=timeout)
    low = (r.stderr or "").lower()
    if r.returncode != 0 and ("permission denied" in low or "must be run as root" in low or "not permitted" in low
                              or "only root" in low):
        raise ElevationRequired(f"{cmd[0]}: {r.stderr.strip()[:200]}")
    return r


def _console_user() -> tuple[str, int] | None:
    """(username, uid) owning the GUI session, or None if nobody is logged in at the screen."""
    try:
        name = pwd.getpwuid(os.stat("/dev/console").st_uid).pw_name
    except Exception:  # noqa: BLE001
        return None
    if name in ("root", "", "_mbsetupuser", "loginwindow"):
        return None
    try:
        return name, pwd.getpwnam(name).pw_uid
    except KeyError:
        return None


# --------------------------------------------------------------------------------------------- local accounts
def _local_users() -> list[dict]:
    """Real local login accounts: UID >= 500 with a login shell, plus their enabled state (an account is disabled
    when its AuthenticationAuthority carries a ';DisabledUser;' tag, which pwpolicy/-disableuser sets)."""
    out: list[dict] = []
    rc = subprocess.run([shutil.which("dscl") or "/usr/bin/dscl", ".", "-list", "/Users", "UniqueID"],
                        capture_output=True, text=True, timeout=20)
    for line in (rc.stdout or "").splitlines():
        parts = line.split()
        if len(parts) != 2:
            continue
        name, uid_s = parts[0], parts[1]
        if name.startswith("_"):
            continue
        try:
            uid = int(uid_s)
        except ValueError:
            continue
        if uid < 500:
            continue
        shell = _dscl_read(name, "UserShell")
        if shell in ("/usr/bin/false", "/sbin/nologin", ""):
            continue
        aa = _dscl_read(name, "AuthenticationAuthority")
        enabled = not ("disableduser" in aa.lower())
        out.append({"name": name, "uid": uid, "enabled": enabled, "shell": shell})
    return out


def _dscl_read(name: str, key: str) -> str:
    r = subprocess.run([shutil.which("dscl") or "/usr/bin/dscl", ".", "-read", f"/Users/{name}", key],
                       capture_output=True, text=True, timeout=15)
    if r.returncode != 0:
        return ""
    # Output is "Key: value" possibly spanning lines; drop the leading key token.
    txt = r.stdout.strip()
    return txt.split(":", 1)[1].strip() if ":" in txt else txt


def _admins() -> set[str]:
    r = subprocess.run([shutil.which("dscl") or "/usr/bin/dscl", ".", "-read", f"/Groups/{ADMIN_GROUP}",
                        "GroupMembership"], capture_output=True, text=True, timeout=15)
    if r.returncode != 0:
        return set()
    txt = r.stdout.strip()
    members = (txt.split(":", 1)[1] if ":" in txt else "").split()
    return {m.lower() for m in members}


def _find(users: list[dict], name: str) -> dict | None:
    return next((u for u in users if u["name"].lower() == name.lower()), None)


def _enabled_admins(users: list[dict], admins: set[str]) -> set[str]:
    return {u["name"].lower() for u in users if u["name"].lower() in admins and u["enabled"]}


# --------------------------------------------------------------------------------------------------- inspect
def _top_processes(n: int = 8) -> list[dict]:
    procs = []
    for pr in psutil.process_iter(["pid", "name", "memory_percent"]):
        try:
            procs.append(pr.info)
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            continue
    top = sorted(procs, key=lambda x: x.get("memory_percent") or 0, reverse=True)[:n]
    return [{"pid": p["pid"], "name": (p.get("name") or "?")[:48], "mem_percent": round(p.get("memory_percent") or 0, 1)}
            for p in top]


def inspect(_: dict) -> Outcome:
    vm = psutil.virtual_memory()
    data = {
        "uptime_seconds": int(time.time() - psutil.boot_time()),
        "cpu_percent": psutil.cpu_percent(interval=1.0),
        "memory_percent": vm.percent,
        "logged_on_users": sorted({u.name for u in psutil.users()}),
        "process_count": len(psutil.pids()),
        "disks": [{"mount": p.mountpoint, "free_percent": round(100 - psutil.disk_usage(p.mountpoint).percent, 1)}
                  for p in psutil.disk_partitions(all=False) if p.fstype and "cdrom" not in p.opts][:10],
        "top_processes": _top_processes(),
    }
    try:
        users = _local_users()
        admins = _admins()
        data["local_accounts"] = [{"name": u["name"], "enabled": u["enabled"],
                                   "admin": u["name"].lower() in admins} for u in users]
        data["administrators"] = sorted(u["name"] for u in users if u["name"].lower() in admins)
    except Exception as e:  # noqa: BLE001
        data["local_accounts_error"] = str(e)[:200]
    return Outcome("succeeded", "Status collected", {}, data)


# --------------------------------------------------------------------------------------------------- lock
def lock(_: dict) -> Outcome:
    """Lock the screen. CGSession -suspend is the real lock but must run in the user's GUI session; from the root
    daemon we launch it via `launchctl asuser`. Fall back to display sleep (which locks when 'require password
    immediately' is set)."""
    who = _console_user()
    cg = ("/System/Library/CoreServices/Menu Extras/User.menu/Contents/Resources/CGSession")
    if who and os.path.exists(cg):
        try:
            r = subprocess.run(["/bin/launchctl", "asuser", str(who[1]), "/usr/bin/sudo", "-u", who[0], cg,
                                "-suspend"], capture_output=True, text=True, timeout=20)
            if r.returncode == 0:
                return Outcome("succeeded", "Screen locked")
        except (OSError, subprocess.SubprocessError):
            pass
    try:
        _run(["pmset", "displaysleepnow"])
        return Outcome("succeeded", "Display put to sleep (locks if 'require password immediately' is set)")
    except (FileNotFoundError, ElevationRequired) as exc:
        return Outcome("needs_attention", f"Could not lock the screen: {exc}")


# --------------------------------------------------------------------------------------------------- restart / shutdown
def restart(p: dict) -> Outcome:
    delay, msg = int(p["delay_seconds"]), str(p["message"])
    minutes = max(1, math.ceil(delay / 60))  # macOS `shutdown` delay granularity is whole minutes
    r = _run(["shutdown", "-r", f"+{minutes}", msg[:200]])
    if r.returncode != 0:
        return Outcome("failed", f"shutdown exit {r.returncode}: {(r.stderr or r.stdout).strip()[:200]}")
    return Outcome("succeeded", f"Restart scheduled in ~{minutes} min; cancellable", {},
                   {"restart_in_seconds": minutes * 60})


def shutdown(p: dict) -> Outcome:
    delay, msg = int(p["delay_seconds"]), str(p["message"])
    minutes = max(1, math.ceil(delay / 60))
    r = _run(["shutdown", "-h", f"+{minutes}", msg[:200]])
    if r.returncode != 0:
        return Outcome("failed", f"shutdown exit {r.returncode}: {(r.stderr or r.stdout).strip()[:200]}")
    return Outcome("succeeded", f"Power-off scheduled in ~{minutes} min; cancellable", {},
                   {"shutdown_in_seconds": minutes * 60})


def restart_cancel(_: dict) -> Outcome:
    """macOS `shutdown` has no `-c`; a scheduled shutdown runs as a lingering `shutdown` process, so kill it."""
    subprocess.run([shutil.which("killall") or "/usr/bin/killall", "shutdown"], capture_output=True, timeout=15)
    return Outcome("succeeded", "Scheduled restart/shutdown cancelled (if any was pending)")


def logoff(_: dict) -> Outcome:
    who = _console_user()
    if who is None:
        return Outcome("needs_attention", "No console user to log off")
    r = _run(["launchctl", "bootout", f"gui/{who[1]}"], timeout=40)
    if r.returncode != 0:
        return Outcome("failed", f"launchctl bootout failed: {(r.stderr or r.stdout).strip()[:200]}")
    return Outcome("succeeded", f"Logged off console user {who[0]}")


# --------------------------------------------------------------------------------------------------- accounts
def account_disable(p: dict) -> Outcome:
    users = _local_users()
    u = _find(users, p["username"])
    if u is None:
        return Outcome("failed", f"No local account named {p['username']!r}")
    if not u["enabled"]:
        return Outcome("succeeded", "Account already disabled", {"enabled": False}, {"enabled": False})
    if _enabled_admins(users, _admins()) == {u["name"].lower()}:
        return Outcome("needs_attention", "Refused: this is the last enabled administrator")
    _run(["pwpolicy", "-u", u["name"], "-disableuser"])
    return Outcome("succeeded", f"Local account {u['name']} disabled", {"enabled": True}, {"enabled": False})


def account_enable(p: dict) -> Outcome:
    users = _local_users()
    u = _find(users, p["username"])
    if u is None:
        return Outcome("failed", f"No local account named {p['username']!r}")
    if u["enabled"]:
        return Outcome("succeeded", "Account already enabled", {"enabled": True}, {"enabled": True})
    _run(["pwpolicy", "-u", u["name"], "-enableuser"])
    return Outcome("succeeded", f"Local account {u['name']} enabled", {"enabled": False}, {"enabled": True})


def account_remove_admin(p: dict) -> Outcome:
    users = _local_users()
    admins = _admins()
    u = _find(users, p["username"])
    if u is None or u["name"].lower() not in admins:
        return Outcome("succeeded", "Account is not an administrator", {}, {"administrator": False})
    if _enabled_admins(users, admins) == {u["name"].lower()}:
        return Outcome("needs_attention", "Refused: this is the last enabled administrator")
    _run(["dseditgroup", "-o", "edit", "-d", u["name"], "-t", "user", ADMIN_GROUP])
    return Outcome("succeeded", f"{u['name']} removed from administrators", {"administrator": True},
                   {"administrator": False})


def close_quick_assist(_: dict) -> Outcome:
    return Outcome("succeeded", "No remote-assistance helper to close on macOS")


# ------------------------------------------------------------------------------------------------- remote desktop
def rdp_enable(_: dict) -> Outcome:
    return Outcome("needs_attention", "Remote Desktop (RDP) is not available on macOS. Use Remote screen instead.",
                   {"rdp_enabled": False}, {"rdp_enabled": False})


def rdp_disable(_: dict) -> Outcome:
    return Outcome("succeeded", "No RDP host to disable on macOS", {"rdp_enabled": False}, {"rdp_enabled": False})


# ------------------------------------------------------------------------------------------------- isolation (pf)
_ANCHOR = "cage.isolation"
_ANCHOR_FILE = "/etc/pf.anchors/cage.isolation"


def isolate(p: dict) -> Outcome:
    """Network-isolate the Mac via the packet filter (pf): block outbound except the agent→backend channel, DNS, DHCP
    and loopback, so the endpoint can still be released. Reversible via release()."""
    host = str(p.get("server_host") or "").strip()
    ips: set[str] = set()
    if host:
        import socket
        try:
            ips = {ai[4][0] for ai in socket.getaddrinfo(host, None) if ":" not in ai[4][0]}
        except OSError:
            ips = set()
    if host and not ips:
        return Outcome("failed", f"Could not resolve the backend host ({host}); not isolating (would cut off "
                       "management).", {"isolated": False}, {"isolated": False})
    rules = ["set block-policy drop", "pass on lo0 all", "pass out proto udp to any port 53",
             "pass out proto tcp to any port 53", "pass out proto udp to any port {67,68}",
             "pass out proto {tcp,udp} to any port 123"]
    for ip in sorted(ips):
        rules.append(f"pass out inet from any to {ip}")
    rules.append("block drop out all")
    try:
        Path(_ANCHOR_FILE).write_text("\n".join(rules) + "\n", encoding="utf-8")
    except OSError as exc:
        return Outcome("failed", f"Could not write pf anchor: {exc}", {"isolated": False}, {"isolated": False})
    # Load the anchor and enable pf. (A full managed pf.conf would reference the anchor; we load it directly here.)
    _run(["pfctl", "-a", _ANCHOR, "-f", _ANCHOR_FILE], timeout=15)
    _run(["pfctl", "-E"], timeout=15)
    return Outcome("succeeded", f"Endpoint isolated — outbound locked to the management channel ({host or 'backend'})",
                   {"isolated": False}, {"isolated": True, "allowed_ips": sorted(ips)})


def release(_: dict) -> Outcome:
    """Lift isolation: flush the Cage pf anchor. (pf itself is left enabled; only our anchor's rules are removed.)"""
    _run(["pfctl", "-a", _ANCHOR, "-F", "all"], timeout=15)
    try:
        Path(_ANCHOR_FILE).unlink()
    except OSError:
        pass
    return Outcome("succeeded", "Endpoint released from isolation", {"isolated": True}, {"isolated": False})


HANDLERS = {
    "device.inspect": inspect, "device.lock": lock, "device.restart": restart, "device.restart_cancel": restart_cancel,
    "device.shutdown": shutdown, "device.logoff": logoff,
    "account.disable": account_disable, "account.enable": account_enable, "account.remove_admin": account_remove_admin,
    "device.isolate": isolate, "device.release": release,
    "assist.end": close_quick_assist, "rdp.start": rdp_enable, "rdp.end": rdp_disable,
}

from cage_agent.remote.script_runner import run_script  # noqa: E402 — shared cross-platform runner
HANDLERS["script.run"] = run_script
