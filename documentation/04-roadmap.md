# Development Roadmap, Risks & Testing

## Phases

| Phase | Scope | Exit criteria |
|---|---|---|
| 1 Foundation | Repo, design system, admin auth, RBAC, audit chain, dashboard (real queries), employees + JML | Backend + frontend run against PostgreSQL; pytest green; registration/sign-in/RBAC verified manually |
| 2 Endpoint mgmt | Agent skeleton, enrollment tokens, device CA, mTLS, heartbeat, inventory, lifecycle ops | Agent enrolled on a Windows VM; heartbeat/offline transitions observed; cert revocation blocks agent |
| 3 Security mgmt | Policy engine, 7 policy categories, signed jobs, broker service, compliance engine (12 checks) | Each policy applied & rolled back on a VM; UNKNOWN never counted compliant |
| 4 Remote admin | Lock, restart, consented assistance sessions, session expiry | Consent prompt + indicator verified; denial path verified |
| 5 Identity security | Employee sign-in, WebAuthn passkeys, OIDC provider, app assignments | Passkey round trip in Chrome/Edge; OIDC login tested against a sample relying party |
| 6 SecOps | Alert rules, alert workflow, notifications (in-app/email/WS), reports CSV/PDF | Each detection triggered by a reproducible scenario |
| 7 Hardening | DB roles/RLS, audit anchor export, load tests, backup/restore drill, threat-model review, pentest checklist | Documented results |
| 8 Phone authenticator | Cage Authenticator Android app; biometric-bound key pairing | Pairing + signed approval verified; APK built and installed |
| 9 Fleet overview | Real network-usage counters from the agent; dashboard redesign | Byte counters and overview render from live agent data |
| 10 Windows phone unlock | Windows credential provider + SYSTEM broker relay; approve laptop unlock from the phone | Built and tested off the lock screen; awaiting Windows 10/11 test-VM verification |
| 11 Admin isolation | Super Admin unrestricted; Admin scoped to assigned users/endpoints via `owner_admin_id` + `tenant:global` | Two admins proven isolated; Super Admin sees all (pytest) |
| 12 Subscriptions & quotas | Subscription tiers; `max_device_slots` enforced at enrollment (HTTP 402) | Quota blocks over-enrolment; Super Admin org-level unlimited |
| 13 Passkey-only auth | Remove passwords (Argon2id) and TOTP; passkeys the only sign-in; token-driven onboarding/recovery; break-glass CLI | Full suite migrated to passkey login; passwords/TOTP columns dropped (migration 0013) |
| 14 Password auth | Revert to password-based auth (PBKDF2-HMAC-SHA256); Super-Admin provisioning with temp-password handover; Electron desktop app; cross-network RDP relay; cross-platform agent; auto-start installers | Desktop app + cloud deployment verified |
| Post-14 | E2E encrypted relay, live-response shell, EDR, SIEM/webhook egress, SOAR playbooks, continuous risk scoring, geolocation, theme engine, remote screen, MeshCentral KVM, scripts library, dynamic groups, activity timeline, patches, USB logging, posture-gated SSO, device sleep/WoL, endpoint deletion, cloud deployment | Features implemented and verified on real endpoints |

## Status (2026-12-25)

* **Phase 1 — complete**, verified on PostgreSQL 16.
* **Phase 2 — implemented**, verified on one real Windows 11 Home machine (see `test-log.md`). Open items before
  calling it production-ready: service install as `NT SERVICE\CageAgent` with machine-scope key, mTLS through Nginx,
  Windows 10 / Pro / Enterprise / domain-joined devices, signed agent binaries and secure self-update.
* **Phase 3 — implemented**, chain verified live; screen-lock apply + exact rollback verified with an elevated broker on
  Windows 11 Home. Before calling it production-ready: verify the other six policies' apply + rollback with an elevated
  broker on an isolated VM (Home, Pro and Enterprise editions), USB allowlist on Pro/Enterprise, broker/agent as services, signed key rotation.
* **Phase 4 — implemented**; status inspection and the consented assistance flow verified live (consent →
  indicator → Quick Assist → console termination), which exposed and led to fixing the Quick Assist cleanup. Before
  production: verify broker cleanup, lock, restart and account actions on an isolated VM, and implement the
  user-session helper launch for service mode.
* **Phase 5 — implemented**; real SSO verified live against an independent relying party; passkeys verified by
  automated tests with a software authenticator, but a live Windows Hello registration has not been completed yet.
  SAML not implemented. (Superseded by Phase 14: sign-in is now password-based; passkeys remain for SSO/MFA.)
* **Phase 6 — implemented**; alert detection, email outbox delivery and reports verified live on real endpoint data.
  The agent-silence alert and the heartbeat-retention purge (previously deferred) now run in the scheduler.
* **Phase 7 — complete** for everything verifiable on this machine: security review, audit anchoring, N+1 fixes
  with a scaling test, Playwright E2E, encrypted backup + restore drill, production guards + preflight, runbook,
  OpenAPI export. Not verifiable here: Docker stack, Nginx mTLS, Redis, SMTP (see `10-operations-runbook.md`).
* **Phase 8 — implemented**; the Cage Authenticator Android app pairs a biometric-bound key and signs approvals. A
  signed APK is built locally (`mobile/build-android.ps1`); the iOS project is written but `.ipa` needs a Mac/Apple
  account. _The phone-approval **console sign-in** this phase introduced was removed in Phase 13 (passkey-only); phone
  pairing is kept for Windows unlock._
* **Phase 9 — implemented**; real network-usage counters from the agent and the redesigned fleet overview render on
  live data.
* **Phase 10 — built, awaiting VM verification**; Windows credential provider + SYSTEM broker relay approve a laptop
  unlock from the paired phone. Tested off the lock screen; still to be verified on a Windows 10/11 test VM
  (`12-windows-phone-unlock.md`).
* **Phase 11 — implemented**; admin isolation (`owner_admin_id` + `tenant:global`): Super Admin unrestricted, Admin
  scoped to assigned users/endpoints, standard users have no console. Proven by `test_admin_isolation.py`.
* **Phase 12 — implemented**; subscription tiers and per-org device-slot quotas enforced at enrollment (HTTP 402),
  Super Admin org-level unlimited. Covered by `test_subscriptions.py`.
* **Phase 13 — superseded by Phase 14**; passkey-only authentication was implemented but replaced by password-based
  auth in Phase 14. The passkey infrastructure remains for SSO/MFA step-up.
* **Phase 14 — implemented (current)**; **password-based authentication** (PBKDF2-HMAC-SHA256). Super Admin creates
  orgs and admins with one-time temporary passwords; forced reset on first login. Break-glass CLI resets passwords.
  Electron desktop app packages backend + frontend. Cross-network RDP relay. Cross-platform agents (Windows, Linux,
  macOS). Auto-start installers (Windows Scheduled Task + broker service, Linux systemd, macOS LaunchDaemon).
  Desktop app supports remote-backend mode (`CAGE_REMOTE_BACKEND_URL`). Cloud deployment on Vultr VPS verified.
* **Post-Phase 14 — implemented**:
  - **E2E encrypted relay** (X25519 + ChaCha20-Poly1305) for RDP and shell tunnels
  - **Live-response shell** (xterm.js console terminal, break-glass remote PowerShell/bash)
  - **EDR telemetry** with Sigma-style detection engine
  - **Host isolation** / network killswitch
  - **Continuous per-endpoint risk scoring**
  - **SIEM/webhook egress** (Slack, Teams, Discord, generic webhook)
  - **SOAR automated-response playbooks**
  - **Geolocation** (tiered native → Wi-Fi → IP, VPN detection, geo-fencing, impossible-travel)
  - **Theme engine** (15 themes including Liquid Glass, Wallpaper Studio with live video)
  - **Remote screen control** (agent-driven, any Windows edition; multi-monitor, clipboard, file transfer; Linux X11; macOS)
  - **MeshCentral KVM** (integrated MeshCentral for unattended remote desktop; mesh agent provisioned from backend)
  - **Scripts library** (reusable scripts, import from file, endpoint deployment)
  - **Dynamic endpoint groups** with bulk actions
  - **Per-endpoint activity timeline**
  - **Patch & vulnerability status** (OS update scorecard)
  - **USB / removable-media logging**
  - **Posture-gated SSO** (device-trust for OIDC applications)
  - **Device sleep, wake-on-LAN** (magic packet), faster heartbeat
  - **Delete unenrolled endpoints** from the console (cascading cleanup)
  - **Cloud deployment** (Docker + Caddy on VPS, edge TLS, Let's Encrypt; `ALLOW_EDGE_TLS`)
  - **Browser-based RDP gateway** bundled with WebSocket runtime
  - **Brand icon** and console emblem
  - Strict **Content-Security-Policy** and CORP header hardening
* **Remaining from the signing/hardening spec:** #4 Windows EV code signing of the agent binaries and #5 legitimate
  Android APK signing (Play Protect / AV-evasion was declined and will not be done).

## Key risks

| Risk | Impact | Mitigation |
|---|---|---|
| Agent running with excessive privilege | Endpoint takeover if agent exploited | Split agent/broker, LocalService, allowlist |
| Server compromise used to push malicious commands | Fleet-wide compromise | Offline/HSM-held command signing key, allowlist on agent, no shell execution |
| Unknown checks treated as pass | False sense of security | Tri-state + explicit tests |
| Scope creep (full RDP stack, SAML IdP) | Delivery slip | Integrate standards/OS tooling, phase gates |
| Insider admin abuse | Data/device misuse | RBAC + admin isolation, audit chain with external key, fresh-passkey step-up for sensitive ops |
| Python agent footprint | Performance, AV false positives | PyInstaller signed builds; consider Rust/Go rewrite of broker later |

## Testing requirements

* **Backend (pytest)**: unit tests for password auth (PBKDF2-HMAC-SHA256), WebAuthn passkey verification (real
  py_webauthn via a software authenticator), AES-GCM crypto, CSRF, permission resolution, audit chain verification;
  API tests for password sign-in / enrolment / recovery, rate limiting, admin isolation, device quotas, RBAC denial
  matrix, employee JML.
* **Frontend (Vitest)**: API client CSRF injection, permission gating helpers, form validation.
* **E2E (Playwright)**: bootstrap → password sign-in → create employee → RBAC denial as analyst.
* **Agent**: unit tests with mocked WMI/registry; integration on Windows VM with recorded evidence.
* **Security**: rate-limit tests, CSRF negative tests, header checks, dependency audit (`pip-audit`, `npm audit`).
