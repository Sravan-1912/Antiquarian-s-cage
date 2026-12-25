# 16 — macOS endpoint agent

The macOS agent is the same `cage_agent` Python application that runs on Windows and Linux, with macOS-specific
platform branches. It brings Macs into the fleet: enrolment, heartbeat, inventory + security posture, signed remote
one-shot actions, and the cross-platform **Remote screen** (view + control) feature. It installs as a root
**LaunchDaemon** and stores its device key under `/Library/Application Support/AntiquariansCage`.

> Status: implemented, **not yet verified on a live Mac** (this repo is developed on Windows). The Windows and Linux
> code paths are unchanged. Build + test on a Mac before fleet rollout.

## Architecture (how macOS differs)

| Concern | Windows | Linux | macOS |
|---|---|---|---|
| Service | SYSTEM service + privileged broker | root systemd service (no broker) | root **LaunchDaemon** (no broker) |
| Data dir | `%ProgramData%\AntiquariansCage` | `/var/lib/cage-agent` | `/Library/Application Support/AntiquariansCage` |
| Key at rest | DPAPI + ACL | AES-GCM via `/etc/machine-id`, `0600` | AES-GCM via **hardware UUID** (`IOPlatformUUID`), `0600` |
| Inventory / posture | WMI / PowerShell / registry | psutil + `/proc`, `/sys`, distro tools | psutil + `sw_vers`/`sysctl`/`system_profiler` + security CLIs |
| Remote one-shot actions | broker | root in-process | root in-process (`remote/macos_actions.py`) |
| Input injection | SendInput (ctypes) | xdotool (X11) | **Quartz CGEvent** (`remote/winput.py`) |
| Screen capture | mss (bind input desktop) | mss (X11) | mss — **in the console user's Aqua session** |
| Remote Desktop (RDP) | native RDP via broker | xrdp | **not applicable** → *needs attention*, use Remote screen |
| Policy enforcement | broker policy modules | in-process policy modules | **not implemented** (use an MDM profile); posture still reported |

### Why Remote screen runs in the user session

A root LaunchDaemon has **no window-server connection**, so CoreGraphics screen capture returns black and `CGEventPost`
goes nowhere — the macOS analogue of the Windows "session 0 / black desktop" problem, but without an `OpenInputDesktop`
escape hatch. So on macOS the agent launches a **`remote-screen-worker`** as the logged-in GUI user via
`launchctl asuser <uid> sudo -u <user> …` (`remote/rdp.py:_mac_asuser_argv`). That worker:

1. shows the mandatory on-screen banner (fail-closed: if nobody is logged in at the screen, remote screen is refused);
2. runs the capture → JPEG → relay stream and injects the operator's mouse/keyboard (Quartz);
3. receives the per-session relay token + server URL over **stdin** (never argv/`ps`);
4. exits — taking the banner and stream with it — when the user clicks **End**, the timer expires, or the parent agent
   closes its stdin (admin-initiated end).

Everything stays gated server-side by RBAC and is audited, exactly like the Windows/Linux remote-screen path.

## Privacy permissions (TCC) — required for Remote screen

macOS gates capture and injection behind TCC. Allow `/usr/local/cage-agent/cage-agent` under **System Settings →
Privacy & Security**:

- **Screen Recording** — capture the display.
- **Accessibility** — inject mouse/keyboard.

On a managed fleet, push these with a **PPPC configuration profile** via MDM (keyed to the binary's code-signing
identity) so no end-user interaction is needed. Without the grants the agent still enrols, reports inventory and runs
one-shot actions; only Remote screen is unavailable.

## Build

Run **on macOS** (the Mach-O binary and the bundled pyobjc/Quartz frameworks are native). Build on the oldest macOS you
must support; for a universal binary, build per-arch and `lipo` them, or use a universal2 Python.

```bash
cd agent
./installer/macos/build-macos.sh        # -> dist/cage-agent  (PyInstaller --onefile, bundles Quartz + tkinter)
```

## Code-sign + notarize (required for distribution)

An unsigned binary is blocked by Gatekeeper and cannot be reliably granted TCC permissions. Sign with a **Developer ID
Application** certificate, enable the hardened runtime, then notarize:

```bash
# 1) sign (hardened runtime + secure timestamp)
codesign --force --options runtime --timestamp \
    --sign "Developer ID Application: Your Org (TEAMID)" dist/cage-agent

# 2) notarize (zip the binary, submit, wait)
ditto -c -k --keepParent dist/cage-agent cage-agent.zip
xcrun notarytool submit cage-agent.zip --apple-id you@org.com --team-id TEAMID --password APP_SPECIFIC_PW --wait

# 3) (optional) staple — stapling applies to bundles/pkg/dmg; for a bare binary, ship it inside a signed .pkg and
#    staple the .pkg instead.
```

For end-user installs, wrap the binary + LaunchDaemon in a signed, notarized **.pkg** (`productbuild`/`pkgbuild`) so
Gatekeeper admits it and MDM can deploy it. Entitlements to include for the hardened runtime: allow unsigned memory is
NOT needed; the agent only needs network + the TCC grants above.

## Install / enrol / remove

```bash
sudo ./installer/macos/install.sh --server https://your-cage-server --token XXXXX-XXXXX-XXXXX-XXXXX-XXXXX
# ... grant Screen Recording + Accessibility ...
sudo ./installer/macos/uninstall.sh [--purge]     # --purge also deletes the device key + config
```

The installer copies the binary to `/usr/local/cage-agent/`, enrols into
`/Library/Application Support/AntiquariansCage`, installs the LaunchDaemon plist to `/Library/LaunchDaemons/`, and
`launchctl bootstrap`s it. Logs: `tail -f "/Library/Application Support/AntiquariansCage/logs/agent.log"`.

## Backup / restore

Back up = copy the data directory `/Library/Application Support/AntiquariansCage` (holds `config.json`, the wrapped
`device.key.enc`, the device cert/CA). Because the key is wrapped with the Mac's **hardware UUID**, the backup only
restores on the *same* Mac; on a different machine, re-enrol with a fresh token.

## Known limits / follow-ups

- **Unverified on a live Mac** — build + run through the console (enrol → inventory → Remote screen) before rollout.
- **Policy enforcement** is reporting-only on macOS; compliance *remediation* would need configuration profiles / an
  MDM channel (future work).
- **`lock`** relies on CGSession in the user session (falls back to display sleep); verify your "require password
  immediately after sleep" setting so sleep actually locks.
- **Universal binary / older-macOS floor** not yet pinned — decide the minimum supported macOS and build accordingly.
- No **FileVault enable / escrow** remediation yet (reported only).
