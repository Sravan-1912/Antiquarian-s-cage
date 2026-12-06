# Cage endpoint agent — macOS

The same `cage-agent` application runs on macOS (Intel and Apple Silicon). It enrols with a one-time token, reports
inventory and security/compliance state, sends heartbeats, runs signed remote one-shot actions, and supports the
cross-platform **Remote screen** feature (view + control). It installs as a root **LaunchDaemon**.

## Quick start

From source (any Mac with Python 3.11+):
```bash
cd agent
python3 -m cage_agent collect     # dry run: prints what this Mac would report, no network
```

Build a single-file binary and install as a service (do this **on macOS**):
```bash
cd agent
./installer/macos/build-macos.sh                       # -> dist/cage-agent
sudo ./installer/macos/install.sh \
     --server https://your-cage-server \
     --token  XXXXX-XXXXX-XXXXX-XXXXX-XXXXX             # one-time token from the console
```
The device appears in the console under **Endpoints** within a heartbeat interval.

- Logs: `tail -f "/Library/Application Support/AntiquariansCage/logs/agent.log"`
- Remove: revoke in the console, then `sudo ./installer/macos/uninstall.sh [--purge]`

## Grant the privacy permissions (required for Remote screen)

macOS gates screen capture and input injection behind TCC. After install, in **System Settings → Privacy &
Security**, allow `/usr/local/cage-agent/cage-agent` under:
- **Screen Recording** — so the agent can capture the display.
- **Accessibility** — so the agent can inject the operator's mouse/keyboard.

On a managed fleet, grant both with a **PPPC (Privacy Preferences Policy Control) configuration profile** via MDM so no
end-user click is needed. Without these grants the agent still enrols, reports inventory and runs one-shot actions —
only Remote screen is unavailable.

## What maps to what

| Area | macOS implementation |
|---|---|
| Device key at rest | AES-256-GCM wrapped with a key derived from the Mac's hardware UUID (`IOPlatformUUID`), file mode `0600` |
| Data dir | `/Library/Application Support/AntiquariansCage` (daemon) or `~/Library/Application Support/AntiquariansCage` (user scope) |
| Service | LaunchDaemon `com.antiquarianscage.agent` (runs as root at boot) |
| Inventory | psutil + `sw_vers`, `sysctl`, `system_profiler` |
| Firewall | Application Firewall (`socketfilterfw --getglobalstate`) |
| Disk encryption (BitLocker) | FileVault (`fdesetup status`) |
| Secure Boot | System Integrity Protection (`csrutil status`) as the always-on integrity proxy |
| Antivirus (Defender) | Gatekeeper / XProtect (`spctl --status`) |
| Remote access (RDP) | Remote Login / SSH (`systemsetup -getremotelogin`) + Screen Sharing presence |
| Screen lock | `pmset` display-sleep + `com.apple.screensaver askForPassword` |
| Updates | Software Update last successful check (`com.apple.SoftwareUpdate.plist`) |
| Account/password policy | `pwpolicy -getaccountpolicies` |
| Audit | BSM audit (`/etc/security/audit_control` + `auditd`) |
| Remote one-shot actions | lock (CGSession/pmset), restart/shutdown (`shutdown`), logoff (`launchctl bootout gui/<uid>`), account enable/disable (`pwpolicy`), de-admin (`dseditgroup`), isolate/release (`pfctl`) |
| Remote screen | capture (mss) + input injection (Quartz CGEvent) in the **console user's session**, launched via `launchctl asuser`; banner shown first (fail-closed) |

## Notes & limits
- The service runs **as root** (the macOS equivalent of the Windows SYSTEM broker); there is no separate broker process.
- **Remote Desktop (RDP) is not applicable on macOS** — `rdp.start` returns *needs attention*; use **Remote screen** instead.
- **Policy *enforcement*** is not implemented on macOS (use a configuration profile / MDM); inventory still reports the
  Mac's full security posture so the compliance scorecard works.
- Checks that need a privilege the agent lacks are reported **unknown**, never compliant (same tri-state as Windows/Linux).
- For distribution, the binary must be **codesigned + notarized** (see `documentation/15-macos-agent.md`); an unsigned
  binary is blocked by Gatekeeper and cannot be granted TCC permissions reliably.
- **Not yet verified end-to-end on a live Mac** — the Windows path is unchanged and still fully tested.
