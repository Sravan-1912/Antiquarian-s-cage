# Remote administration

## Actions

| Action | Runs in | Needs | Behaviour |
|---|---|---|---|
| Status inspection | Agent (read-only) | `devices:remote`, reason | Uptime, CPU/memory, signed-in users, process count, disk free, local accounts, Administrators members |
| Lock | Agent in user session (`LockWorkStation`); broker in session 0 (`WTSDisconnectSession`) | reason | Immediate lock; unsaved work is kept |
| Restart | Broker | reason + **password re-entry** | `shutdown /r` with 60–3600 s on-screen warning and message; cancellable |
| Cancel restart | Broker | reason | `shutdown /a` |
| Power off | Broker | reason | `shutdown /s` (cross-platform; `shutdown -h`/`-P` on Linux) |
| Log off user | Broker (session 0 → `WTSLogoffSession`) | reason | Signs the active user out |
| Disable / enable local account | Broker | reason + password | Refuses to disable the last enabled local administrator |
| Remove from Administrators | Broker | reason + password | Refuses to demote the last enabled local administrator |

All actions are Ed25519-signed, single-use, short-lived jobs (10–60 min) with a fixed parameter schema validated
three times (server, agent, broker). There is no arbitrary command or script execution path.

## Remote assistance

1. An operator with `devices:remote` (Admin, or IT Support for endpoints assigned to them if the organisation allows)
   requests a session with a reason and a maximum duration, confirming with their password. The endpoint must be online.
2. A signed `assist.start` job reaches the agent. **By default the person at the endpoint sees a consent prompt**
   (requester, reason, duration) that declines automatically after 2 minutes. Consent can only be disabled
   organisation-wide by a Super Admin (audited); the indicator is shown regardless.
3. On consent, a red always-on-top **"REMOTE ASSISTANCE ACTIVE"** banner with a countdown and an **End session**
   button stays on screen for the whole session, and Windows **Quick Assist** opens for the actual screen sharing
   (the helper and user exchange the Quick Assist code as usual).
4. The session ends when: the user clicks *End session*; the operator ends it in the console (signed `assist.end`);
   the endpoint's own timer or the server's expiry is reached; or the agent stops. Each path closes the banner and
   Quick Assist and is audited.
5. Quick Assist runs at high integrity, so the unprivileged agent cannot always close it. The agent then forwards
   the signed `assist.end` to the privileged broker, whose only effect for that command is closing `QuickAssist.exe`.
   When the session ended on the endpoint side, the server issues that signed cleanup job automatically. If cleanup
   still fails, the session is marked *cleanup incomplete* and operators get a high-severity notification — it is
   never reported as cleanly closed.

What is deliberately **not** implemented: hidden screen capture, keylogging, microphone access, silent sessions,
or any custom remote-control protocol.

## Remote desktop (RDP)

For full remote control, a Super Admin or assigned Admin can start an **unattended Remote Desktop** session from the
endpoint's page (**Remote desktop**). Unlike remote assistance it needs **no consent prompt and no password step-up** —
but it is *not* silent:

1. The console issues a signed `rdp.start` job (allowlisted, short-lived) carrying a one-time relay token. RBAC
   (`devices:remote`) and admin isolation still apply; the request is audited and notifies endpoint managers.
2. On the endpoint the agent **shows the mandatory banner first** ("● REMOTE DESKTOP ACTIVE", always-on-top, cannot be
   minimised, with an *End session* button). Only once the banner is on screen does the privileged broker enable native
   Windows Remote Desktop (`fDenyTSConnections=0`) and open the firewall. **If the banner cannot be shown, RDP is never
   enabled** — the session fails closed. There is no silent mode.
3. The agent then opens an **outbound WebSocket tunnel to the backend** (`/agent/v1/rdp/tunnel`) and bridges it to its
   local `127.0.0.1:3389`.
4. In the console, **Connect in browser** mints a short-lived operator token (`/remote-sessions/{id}/rdp-connect`).
   The browser opens the same-origin `/api/v1/rdp/browser` WebSocket. The local browser RDP gateway joins the endpoint
   relay with that token and uses the GPLv3 node-rdpjs engine to decode the RDP stream into the canvas viewer.
5. The backend relay copies bytes between the endpoint and the gateway. Because **both ends dial out**,
   this works across any network — home Wi-Fi, mobile, another office — with **no VPN and no inbound firewall rule** on
   either side.
6. The session ends when: the person at the endpoint clicks *End session*; the operator ends it in the console (signed
   `rdp.end`); the timer/expiry is reached; or the agent stops. Every path closes the banner + both tunnels, has the
   broker **disable Remote Desktop and close the firewall again**, and is audited.

### Cross-network requirements

* The endpoints and the operator must reach the **same backend**. For devices on different networks that means a
  **publicly reachable (cloud) backend** (see `13-cloud-deployment.md`) — the agents dial out to it for heartbeats and
  for the RDP tunnel. The desktop app's default **loopback** backend is for a single local machine only.
* The admin can connect from the **browser console or installed desktop app**. The app's local backend bundles the
  gateway alongside Electron's Node runtime. For cloud deployments, the API container installs Node.js and runs the
  gateway beside the Python API.
* The relay pairs the two tunnels **in one process**, so run a single backend instance (or sticky-route the two
  `/rdp/tunnel` paths of a session to the same instance).

### Host support & limitations

* **Windows Pro/Enterprise:** the broker enables native RDP, then **verifies a listener comes up on `:3389`**. If none
  does — notably on **Windows Home, which cannot host Remote Desktop at all** — the broker reverts its changes and
  returns a clear *"this endpoint can't host Remote Desktop — use Remote Assistance instead"* message, rather than
  letting the operator's `mstsc` hit a cryptic "can't connect" dialog.
* **Linux:** the host is **xrdp**. The root agent enables it directly (`systemctl enable --now xrdp` + firewall) — there
  is no separate broker on Linux — and shows the banner **in the logged-in desktop user's session**. It needs `xrdp`
  installed and an active graphical session; with none it refuses (fail closed). *(Implemented; verify on a real Linux
  desktop endpoint with xrdp before relying on it.)*
* **Session-0 caveat:** if the agent cannot show the banner (a Windows **service** in session 0, or no graphical session
  on Linux), no RDP session starts. The auto-start installer runs the agent as an **elevated logon task** in the user
  session precisely so the banner works — see [`14-desktop-app.md`](14-desktop-app.md).
* The full path (enable → banner → tunnel → relay → browser RDP → disable) is **security-sensitive** (it toggles RDP and the
  firewall) and should be tested on isolated VMs before relying on it.
* Between the banner closing and the server-issued `rdp.end` there is a brief window before RDP is disabled (seconds),
  the same round-trip the assistance cleanup uses.

## Remote screen (agent-captured, works on any edition)

Unlike RDP, **Remote screen** does not use the Windows RDP host. The agent itself captures the screen (mss → JPEG) and
injects the operator's mouse/keyboard, tunnelling frames over the same backend relay as RDP. Because nothing depends on
a `:3389` listener, it works on **Windows Home** and across **any network**, and on Linux (X11) and macOS (the capture +
injection run in the console user's session). A banner is shown on the endpoint for the whole session (fail-closed: no
graphical session → refused), and every session is RBAC-gated and audited, exactly like RDP/assist.

The relay copies bytes verbatim and never interprets them, so all of the capabilities below are **transparent to the
backend — they needed no backend changes** (the wire protocol lives entirely in `agent/.../remote/screen.py` and
`frontend/.../remote/ScreenViewer.tsx`).

### Multi-monitor select

The agent enumerates the endpoint's physical monitors and advertises them in the stream's meta frame; the operator
picks one from a dropdown. Switching re-sends the meta frame (the viewer resizes) and offsets injected input by the
chosen monitor's virtual-desktop origin, so clicks land on the display being viewed. Single-monitor endpoints show no
dropdown.

### Clipboard sync

Plain-text clipboard, both directions, over the same socket:

* **Endpoint → operator:** the agent watches its clipboard and pushes changes to the viewer, which offers a one-click
  *Copy endpoint clipboard*. (Automatic write into the browser clipboard is subject to the browser's gesture/permission
  rules, hence the explicit button.)
* **Operator → endpoint:** *Send clipboard →* reads the operator's clipboard and sets the endpoint's.

Per OS: Windows Win32 clipboard (`CF_UNICODETEXT`), Linux `xclip`, macOS `pbcopy`/`pbpaste`. Text only (no images/files),
capped at 256 KiB. A missing tool or transient failure is a no-op — it never tears down the stream.

### File transfer

Operator ⇄ endpoint file copy, gated by the screen session itself (the operator already proved, via RBAC, that it may
drive this endpoint). Payload bytes are base64-framed inside JSON so one send path covers input, clipboard and files.
Security (`agent/.../remote/filetransfer.py`): **uploads land only** in a `CageTransfer` folder under the signed-in
user's Downloads — the operator never chooses the path, and the filename is reduced to a sanitised basename (no
traversal/separators/NUL); a **100 MiB cap** applies to both directions; **downloads** read an operator-supplied path
but only regular files within the cap (the operator can already open any file via the live screen, so read is bounded,
not path-restricted); every completed/aborted transfer is **logged** to the agent log (which is itself collected).

> **Follow-ups / unverified:** capture, input injection, clipboard and transfer run on the endpoint, so they can only be
> fully exercised against a **live enrolled endpoint** — monitor *enumeration* and the Windows clipboard round-trip were
> verified on the dev box, but multi-monitor switching, cross-OS clipboard and end-to-end transfer need a real endpoint.
> A richer **server-side audit event** per transfer (beyond the agent log) is a sensible next step.

## Limitations

* When the agent runs as a Windows service (session 0) it cannot show the consent prompt or banner; launching the
  helper into the user's session from the broker is not implemented, so requests fail closed ("needs attention").
* Commands are delivered on the agent's next poll (heartbeat interval, default 60 s).
* Quick Assist is Microsoft's tool: the platform controls *when* it may run and closes it, but does not see the
  session contents and cannot restrict what the helper does inside an approved session.
