"""macOS OS and security-configuration facts. Read-only; no changes to the system. Every security check returns an
explicit state (enabled | disabled | partial | unknown | not_applicable); anything the agent cannot determine without
a privilege it lacks is reported "unknown", never compliant. The check names match the Windows/Linux collectors so a
single endpoint model covers all three platforms (the server's compliance engine interprets them)."""
from __future__ import annotations

import os
import plistlib
import platform
import re
import shutil
import subprocess
from datetime import datetime, timezone
from pathlib import Path


def _run(cmd: list[str], timeout: int = 15) -> tuple[int, str, str]:
    """Run a read-only command. The first element is resolved via PATH (or used as-is if absolute); a missing tool
    returns (127, '', 'not found')."""
    exe = cmd[0] if os.path.isabs(cmd[0]) and os.path.exists(cmd[0]) else shutil.which(cmd[0])
    if not exe:
        return 127, "", f"{cmd[0]} not found"
    try:
        r = subprocess.run([exe, *cmd[1:]], capture_output=True, text=True, timeout=timeout)
        return r.returncode, (r.stdout or "").strip(), (r.stderr or "").strip()
    except (OSError, subprocess.TimeoutExpired) as e:
        return 1, "", str(e)


def _unknown(detail: str) -> dict:
    return {"state": "unknown", "detail": detail[:512], "data": {}}


def _na(detail: str) -> dict:
    return {"state": "not_applicable", "detail": detail[:512], "data": {}}


def _sysctl(key: str) -> str | None:
    rc, out, _ = _run(["/usr/sbin/sysctl", "-n", key])
    return out.strip() if rc == 0 and out.strip() else None


# --------------------------------------------------------------------------------------------------- OS inventory
def _sw_vers() -> dict:
    out: dict[str, str] = {}
    for key in ("productName", "productVersion", "buildVersion"):
        rc, val, _ = _run(["/usr/bin/sw_vers", f"--{key}"])
        if rc == 0 and val:
            out[key] = val.strip()
    return out


def os_info() -> dict:
    sw = _sw_vers()
    uname = platform.uname()
    name = sw.get("productName") or "macOS"
    version = sw.get("productVersion") or platform.mac_ver()[0] or uname.release
    last_boot = None
    bt = _sysctl("kern.boottime")  # e.g. "{ sec = 1700000000, usec = 0 } ..."
    if bt:
        m = re.search(r"sec\s*=\s*(\d+)", bt)
        if m:
            last_boot = datetime.fromtimestamp(int(m.group(1)), tz=timezone.utc).isoformat()
    install_date = None
    try:  # root filesystem birth time ≈ install date (best effort)
        st = os.stat("/")
        b = getattr(st, "st_birthtime", None) or st.st_ctime
        install_date = datetime.fromtimestamp(b, tz=timezone.utc).isoformat()
    except OSError:
        pass
    return {
        "name": f"{name} {version}".strip()[:128],
        "version": str(version)[:64],
        "build": (sw.get("buildVersion") or uname.release)[:64],
        "edition": "macOS",
        "architecture": (uname.machine or platform.machine())[:64],
        "install_date": install_date[:32] if install_date else None,
        "last_boot": last_boot[:32] if last_boot else None,
    }


def hardware_firmware() -> dict:
    """Manufacturer / model / serial. Apple hardware → manufacturer is Apple; model + serial from system_profiler
    (falls back to `sysctl hw.model` for the model when system_profiler is slow/unavailable)."""
    model = serial = None
    rc, out, _ = _run(["/usr/sbin/system_profiler", "-xml", "SPHardwareDataType"], timeout=30)
    if rc == 0 and out:
        try:
            doc = plistlib.loads(out.encode("utf-8"))
            items = (doc[0].get("_items") or []) if doc else []
            if items:
                it = items[0]
                model = it.get("machine_model") or it.get("machine_name")
                serial = it.get("serial_number")
        except Exception:  # noqa: BLE001
            pass
    if not model:
        model = _sysctl("hw.model")
    return {"manufacturer": "Apple Inc.", "model": (model or None), "serial": (serial or None)}


def cpu_name() -> str | None:
    return _sysctl("machdep.cpu.brand_string") or _sysctl("hw.model")


# ------------------------------------------------------------------------------------------------- security checks
def firewall() -> dict:
    """macOS application firewall (socketfilterfw)."""
    fw = "/usr/libexec/ApplicationFirewall/socketfilterfw"
    rc, out, _ = _run([fw, "--getglobalstate"])
    if rc != 0:
        return _unknown("socketfilterfw unavailable")
    low = out.lower()
    enabled = "enabled" in low and "disabled" not in low
    rc2, so, _ = _run([fw, "--getstealthmode"])
    stealth = rc2 == 0 and "enabled" in so.lower()
    return {"state": "enabled" if enabled else "disabled", "detail": "Application Firewall",
            "data": {"backend": "socketfilterfw", "stealth_mode": stealth}}


def antivirus() -> dict:
    """Map to the server's 'defender' concept: the always-on built-in protection. macOS ships XProtect (signature
    malware blocking) + Gatekeeper (code signing / quarantine). Report Gatekeeper's assessment state as the proxy."""
    rc, out, _ = _run(["/usr/sbin/spctl", "--status"])
    if rc != 0:
        return _unknown("spctl unavailable (cannot read Gatekeeper state)")
    enabled = "assessments enabled" in out.lower()
    return {"state": "enabled" if enabled else "disabled", "detail": "Gatekeeper / XProtect",
            "data": {"antivirus_enabled": enabled, "real_time_protection": enabled, "service_enabled": enabled,
                     "signature_age_days": None, "signature_version": None, "mechanism": "gatekeeper+xprotect"}}


def secure_boot() -> dict:
    """System Integrity Protection (SIP) is the closest always-on platform-integrity control; report it here. (On
    Apple Silicon, Secure Boot proper defaults to Full and is managed by `bputil`, which needs Recovery.)"""
    rc, out, _ = _run(["/usr/bin/csrutil", "status"])
    if rc != 0 or not out:
        return _unknown("csrutil unavailable (cannot read System Integrity Protection state)")
    low = out.lower()
    if "enabled" in low:
        return {"state": "enabled", "detail": "System Integrity Protection (SIP) enabled", "data": {"mechanism": "sip"}}
    if "disabled" in low:
        return {"state": "disabled", "detail": "System Integrity Protection (SIP) disabled", "data": {"mechanism": "sip"}}
    return _unknown("could not parse csrutil output")


def disk_encryption() -> dict:
    """Server 'bitlocker' concept → FileVault full-disk encryption on macOS."""
    rc, out, _ = _run(["/usr/bin/fdesetup", "status"])
    if rc != 0 or not out:
        return _unknown("fdesetup unavailable (cannot read FileVault state)")
    on = "filevault is on" in out.lower()
    return {"state": "enabled" if on else "disabled", "detail": "FileVault",
            "data": {"encrypted": on, "raw": out.splitlines()[0][:128] if out else None}}


def guest_account() -> dict:
    enabled = None
    try:
        data = plistlib.loads(Path("/Library/Preferences/com.apple.loginwindow.plist").read_bytes())
        enabled = bool(data.get("GuestEnabled"))
    except Exception:  # noqa: BLE001
        rc, out, _ = _run(["/usr/bin/defaults", "read", "/Library/Preferences/com.apple.loginwindow", "GuestEnabled"])
        if rc == 0:
            enabled = out.strip() in ("1", "true", "YES")
    if enabled is None:
        return _unknown("could not read guest-account state")
    return {"state": "enabled" if enabled else "disabled", "detail": None, "data": {"name": "Guest"}}


def remote_access() -> dict:
    """Server 'remote_desktop' concept → SSH (Remote Login) on macOS, plus whether Screen Sharing is loaded."""
    rc, out, _ = _run(["/usr/sbin/systemsetup", "-getremotelogin"])  # needs root; else returns an error
    ssh_on = rc == 0 and "on" in out.lower()
    rc2, out2, _ = _run(["/bin/launchctl", "print", "system/com.apple.screensharing"])
    screensharing = rc2 == 0
    if rc != 0:
        return {**_unknown("systemsetup -getremotelogin needs root"), "data": {"screen_sharing": screensharing}}
    return {"state": "enabled" if ssh_on else "disabled", "detail": "Remote Login (SSH)",
            "data": {"nla_required": None, "ssh_enabled": ssh_on, "screen_sharing": screensharing}}


def screen_lock() -> dict:
    """Ask-for-password-after-screensaver and the system idle sleep delay. Per-user screen-saver settings are not
    centrally readable from the daemon, so this reports what the system scope exposes (best-effort)."""
    rc, out, _ = _run(["/usr/bin/pmset", "-g"])
    displaysleep = None
    if rc == 0:
        m = re.search(r"^\s*displaysleep\s+(\d+)", out, re.MULTILINE)
        if m:
            displaysleep = int(m.group(1))  # minutes
    ask = None
    rc2, out2, _ = _run(["/usr/bin/defaults", "read", "com.apple.screensaver", "askForPassword"])
    if rc2 == 0:
        ask = out2.strip() in ("1", "true", "YES")
    data = {"display_sleep_minutes": displaysleep, "ask_for_password": ask}
    if ask and displaysleep is not None and 0 < displaysleep <= 60:
        return {"state": "enabled", "detail": "password required after display sleep", "data": data}
    if ask is None and displaysleep is None:
        return _unknown("could not read screen-lock settings from the system scope")
    return {"state": "disabled", "detail": "no enforced idle lock detected", "data": data}


def os_updates() -> dict:
    """Server 'windows_update' concept → macOS Software Update: last successful check + available updates."""
    last = None
    try:
        data = plistlib.loads(Path("/Library/Preferences/com.apple.SoftwareUpdate.plist").read_bytes())
        d = data.get("LastFullSuccessfulDate") or data.get("LastSuccessfulDate")
        if isinstance(d, datetime):
            last = d if d.tzinfo else d.replace(tzinfo=timezone.utc)
    except Exception:  # noqa: BLE001
        pass
    if last is None:
        return {**_unknown("no Software Update history found"), "data": {"pending_reboot": None}}
    days = max((datetime.now(timezone.utc) - last).days, 0)
    return {"state": "enabled", "detail": "last successful Software Update check",
            "data": {"days_since_last_update": days, "last_update": last.isoformat()[:32],
                     "last_hotfix": None, "pending_reboot": None}}


def account_policy() -> dict:
    """Password policy via pwpolicy (global). Lockout/length where the policy exposes them; unknown otherwise."""
    rc, out, _ = _run(["/usr/bin/pwpolicy", "-getaccountpolicies"], timeout=20)
    if rc != 0 or not out:
        return _unknown("pwpolicy unavailable or no global policy set")
    min_len = None
    m = re.search(r"policyAttributePassword\s+matches\s+'.*\.{(\d+),", out)
    if not m:
        m = re.search(r"minimumLength[^0-9]{0,20}(\d+)", out)
    if m:
        min_len = int(m.group(1))
    threshold = 0
    m2 = re.search(r"maximumFailedAuthentications\s*(?:<|&lt;)\s*(\d+)", out) or re.search(r"maxFailedLoginAttempts[^0-9]{0,20}(\d+)", out)
    if m2:
        threshold = int(m2.group(1))
    return {"state": "enabled" if threshold > 0 else "disabled", "detail": "pwpolicy",
            "data": {"lockout_threshold": threshold, "lockout_duration_minutes": None, "lockout_window_minutes": None,
                     "min_password_length": min_len, "max_password_age_days": 0}}


def audit_policy() -> dict:
    """macOS BSM audit (auditd / security_auditd). Report whether auditing is configured and running."""
    control = Path("/etc/security/audit_control")
    configured = control.exists()
    rc, out, _ = _run(["/bin/launchctl", "print", "system/com.apple.auditd"])
    running = rc == 0
    if not configured and not running:
        return _unknown("BSM audit not configured")
    return {"state": "enabled" if (configured and running) else "partial", "detail": "BSM audit (auditd)",
            "data": {"audit_control_present": configured, "auditd_running": running}}


def usb_storage() -> dict:
    """There is no simple on/off toggle for USB mass storage on stock macOS (it is controlled via configuration
    profiles / MDM restrictions). Report connected USB mass-storage presence; 'enabled' means storage is allowed."""
    rc, out, _ = _run(["/usr/sbin/system_profiler", "-xml", "SPUSBDataType"], timeout=30)
    count = 0
    if rc == 0 and out:
        count = out.lower().count("mass storage")
    return {"state": "enabled", "detail": "USB mass storage (no system-level block on stock macOS; use an MDM profile)",
            "data": {"connected_mass_storage": count, "mdm_restricted": None}}


def collect_security(errors: list[str]) -> dict:  # noqa: ARG001 - errors kept for signature parity
    return {
        "firewall": firewall(),
        "defender": antivirus(),
        "secure_boot": secure_boot(),
        "bitlocker": disk_encryption(),
        "guest_account": guest_account(),
        "smb1": _na("SMBv1 is not applicable on macOS"),
        "remote_desktop": remote_access(),
        "credential_guard": _na("Credential Guard is Windows-only"),
        "screen_lock": screen_lock(),
        "windows_update": os_updates(),
        "account_policy": account_policy(),
        "audit_policy": audit_policy(),
        "usb_storage": usb_storage(),
    }
