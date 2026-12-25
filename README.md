# Antiquarian's Cage

Endpoint management and workforce security platform: employee identity, cross-platform endpoint
administration (Windows, Linux, macOS agents), security policy & compliance, remote desktop/screen,
EDR, SIEM, SOAR, and tamper-evident security operations.

> **New here?** Read [`documentation/00-complete-guide.md`](documentation/00-complete-guide.md) for the prose tour, or
> [`documentation/15-architecture-and-flows.md`](documentation/15-architecture-and-flows.md) for a **diagram-first**
> walkthrough (architecture, enrollment, the signing chain, the animated cross-network RDP relay, compliance, auto-start).

> **Status:** Foundation through advanced security operations are implemented: endpoint management, security
> policies + compliance, remote administration, identity security, security operations, hardening, fleet overview,
> admin isolation and subscription/device quotas. Built on top: **password authentication** with Super-Admin
> provisioning, **cross-network Remote Desktop + Remote Assistance** over a relay (no VPN), a **privileged broker**,
> **cross-platform agents** (Windows + Linux + macOS), **MeshCentral KVM** for unattended remote screen,
> **EDR telemetry** with Sigma-style detection, **SIEM/webhook egress**, **SOAR playbooks**, **live-response shell**,
> **E2E encrypted relay**, **geolocation** with geo-fencing and impossible-travel, **15 console themes** including
> Liquid Glass, **device sleep/wake-on-LAN**, **endpoint deletion**, an **Electron desktop app**, and
> **cloud deployment** (Docker + Caddy). What has actually been verified is in `documentation/test-log.md`;
> operating procedures are in `documentation/10-operations-runbook.md`.
>
> **Console sign-in is password-based** (PBKDF2-HMAC-SHA256). A **Super Admin** creates organizations and admins; each
> new admin receives a **one-time temporary password** and is forced to reset it on first login. A break-glass CLI
> (`python -m app.recover <email>`) recovers a sole Super Admin. WebAuthn passkeys remain available for SSO/MFA. See
> `documentation/08-identity-and-sso.md`.

## Repository layout

```
backend/          FastAPI + SQLAlchemy 2 + Alembic (Python 3.13+)
  app/core/       config, DB, logging, security headers, rate limiting
  app/security/   WebAuthn passkeys, AES-256-GCM, tokens, permission catalogue
  app/models/     ORM models          app/services/  business logic + audit
  app/api/        routers (thin)      app/schemas/   Pydantic models
  migrations/     Alembic migrations  tests/         pytest suite
frontend/         React 19 + TypeScript + Vite + Tailwind 4 + shadcn-style UI + Recharts
infrastructure/   Dockerfiles, Nginx/Caddy config, DB init/hardening, secret generator
documentation/    architecture, schema, security boundaries, deployment, roadmap
agent/            Cross-platform endpoint agent (Windows/Linux/macOS, Python) — see agent/README.md
desktop/          Electron desktop app (packages backend + frontend as a Windows installer)
mobile/           Cage Authenticator (Expo/React Native) for phone-based Windows unlock
```

## Phase 1 features (implemented and tested)

| Area | What works |
|---|---|
| Bootstrap | First-run organisation + Super Admin registration; closes automatically once a user exists |
| Authentication | **Password** (PBKDF2-HMAC-SHA256). Super-Admin-created orgs and admins; one-time **temporary password** handover with forced reset on first login (`must_change_password`); logout; break-glass CLI (`python -m app.recover`) |
| MFA / passkeys | WebAuthn passkeys available for step-up and SSO (user verification combines possession + biometric/PIN) |
| Sessions | Opaque server-side sessions (hashed), idle + absolute expiry, list/revoke, revoke others |
| Brute force | Per-IP rate limits, per-account lockout, lockout notifications, uniform error responses |
| RBAC | 23 permissions, 5 built-in roles, enforced in backend dependencies; denials audited |
| Administrators | Invite, change role, disable/enable, unlock, revoke sessions; last Super Admin protected |
| Employees | Create, edit, joiner/mover/leaver workflows, suspend/reactivate/offboard, history, CSV export |
| Audit | Append-only hash chain + HMAC, integrity verification, filters, CSV export, PG trigger blocks UPDATE/DELETE |
| Dashboard | Real DB aggregates: workforce, sign-ins, passkey coverage, departments, joiners, activity timeline |
| Shell | Sidebar, global search (Ctrl K, permission-filtered), notification centre, profile menu |

## Phase 2 features (implemented)

| Area | What works |
|---|---|
| Enrollment | Single-use tokens (shown once, stored hashed, optional employee pre-assignment, revocable); validity 15 min–24 h **or "Never (indefinite)"** so you don't lose the ability to (re)enrol |
| Device identity | Agent-generated P-256 key (DPAPI-protected), CSR → certificate from internal device CA, CN = server UUID |
| Agent auth | Every request signed (timestamp ±5 min, single-use nonce, body hash) + mTLS at Nginx in production |
| Heartbeat | Online/offline derived only from authenticated heartbeats with configurable interval/threshold |
| Inventory | OS/build/edition, manufacturer/model/serial, CPU, RAM, disks, NICs/IPs/MACs, security-state reporting |
| Lifecycle | Suspend, reactivate, revoke credentials (immediate), unenrol, assign employee / IT-support owner, history |
| Certificates | List per device, automatic renewal within 30 days of expiry, old key rejected after renewal |
| Console | Endpoints list/filters/CSV, device detail (hardware, disks, network, security, certs, heartbeats, history), dashboard endpoint KPIs + enrollment, online/offline and OS charts, employee → device links |

## Phase 3 features (implemented)

| Area | What works |
|---|---|
| Policy engine | 7 categories (firewall, BitLocker, USB, antivirus, screen lock, Windows Update, password) with strict schemas, versions, revision history, one policy per category per endpoint |
| Deployment | Signed (Ed25519), expiring, single-use command jobs; pull delivery; statuses pending / in progress / applied / failed / offline / needs attention / revoked; retry; automatic redeploy on new version |
| Safety | Agent + broker each validate signature, device, expiry, nonce, allowlist, version and configuration; no shell execution; previous state recorded; rollback via signed `policy.remove`; emergency revocation |
| Privileged broker | Separate process/service, named pipe with restrictive DACL, owns rollback state, idempotent results |
| Compliance | 12 checks (PASS/FAIL/UNKNOWN/N/A), configurable severity/enablement, device + org scores, history, remediation advice; UNKNOWN never counts as compliant |
| Console | Policies list/create/edit/assign/unassign/rollback/retry/revoke, deployment details, Compliance overview/history/settings, device compliance + deployments, dashboard compliance distribution, deployment outcomes and security trend |

See `documentation/06-policy-recovery.md` for rollback and manual recovery per policy.

## Phase 4 features (implemented)

| Area | What works |
|---|---|
| Remote actions | Status inspection, lock, restart (warned, cancellable), cancel restart, **power off**, **log off**, disable/enable local account, remove from Administrators — signed, allowlisted, schema-checked by server, agent and broker; last-admin protection |
| Remote Desktop | **Unattended browser RDP tunnelled over the relay — works across any network, no VPN, no inbound hole.** Mandatory on-screen banner (fail closed); broker enables native Windows RDP (or **xrdp** on Linux) and verifies the host; the GPLv3 browser gateway handles RDP inside the audited session |
| Remote assistance | Consent prompt by default, always-on-top indicator with End button, Quick Assist launched only after consent, maximum duration, termination from either side, server + endpoint expiry, verified cleanup with privileged fallback, full audit trail |
| Console | Remote administration panel and local-accounts view per endpoint, action and session history, Remote sessions page, organisation remote-assistance policy (consent, max duration, IT Support access) |

Details and limitations: `documentation/07-remote-administration.md`.

## Phase 5 features (implemented)

| Area | What works |
|---|---|
| Employee accounts | Workspace invitation (Employee role), My workspace (apps + devices), suspend/reactivate, leaver revokes sessions, SSO grants and passkeys |
| Passkeys | WebAuthn registration/sign-in (usernameless, user verification required, satisfies MFA), naming, removal, admin revocation, rate-limited sign-in; available as an optional per-account method alongside password auth |
| SSO (OIDC provider) | Discovery, JWKS, authorization code + mandatory PKCE, RS256 ID/access tokens, userinfo, per-app MFA step-up, exact redirect matching, assignment checks at every step, authentication events per app |
| Applications | Register confidential/public clients, secret shown once and stored hashed, rotation, enable/disable, assignments, "verified" only after a real sign-in |

Details: `documentation/08-identity-and-sso.md`. A sample relying party for testing lives in `infrastructure/samples/`.

## Phase 6 features (implemented)

| Area | What works |
|---|---|
| Alerts | 12 detection rules (sign-in bursts, password spraying, success after failures, firewall/antivirus/BitLocker, USB storage, agent silence, deployment failures, admin bursts, permission denials, remote-access anomalies); kinds configuration/operational/suspicious; de-duplication; auto-resolution |
| Investigation | Queue with filters, assignment to analysts, status workflow, required resolution notes, history, audit |
| Notifications | Categories with per-user in-app/email thresholds, durable email outbox with retries, scheduler (advisory-locked) |
| Reports | 8 reports as CSV or PDF from live data, permission-scoped, exports audited |
| Dashboard | Critical/open alert KPIs, severity distribution, alerts per day |

Details: `documentation/09-security-operations.md`.

## Phase 7 features (hardening)

| Area | What works |
|---|---|
| Audit anchoring | Signed chain heads (Ed25519) in an append-only table + external file; detects tail truncation and rewrites; critical alert; offline verifier |
| Performance | Constant query count on every list/summary/report endpoint (scaling test with 310 devices) |
| E2E | Playwright suite (Edge) on an isolated stack: `cd frontend && npm run e2e` |
| Backup/restore | `infrastructure/scripts/cage_backup.py backup|restore|drill` — encrypted, checksummed, drill verifies chain + anchors |
| Production | Startup guards, `python -m app.preflight`, offline key creation, persistent key/anchor volumes, `.dockerignore` |
| Docs | Runbook (`documentation/10-operations-runbook.md`), OpenAPI (`documentation/api/openapi.json`) |

## Phases 8–9 (implemented)

| Area | What works |
|---|---|
| Phone sign-in | _Console phone-approval sign-in was removed with the move to passkey-only._ A phone is still a first-class console passkey via standard WebAuthn (platform or cross-device/hybrid). The paired Cage Authenticator now covers Windows laptop unlock only — `documentation/12-windows-phone-unlock.md` |
| Cage Authenticator | Expo/React Native app in `mobile/`; signed Android APK built locally (`mobile/build-android.ps1`); iOS project config ready, `.ipa` needs a Mac/EAS. Pairs a biometric-bound key for Windows laptop unlock |
| Fleet overview | Health chip, users/devices/policies cards, platform and last-contact rings, network usage from agent byte counters |

## Phases 10–12 (implemented)

| Area | What works |
|---|---|
| Windows phone unlock | Windows credential provider + SYSTEM broker relay; approve laptop unlock from paired Cage Authenticator phone app. Built, awaiting Windows 10/11 test-VM verification |
| Admin isolation | Super Admin unrestricted; Admin scoped to assigned users/endpoints via `owner_admin_id` + `tenant:global`; proven by tests |
| Subscriptions & quotas | Subscription tiers, `max_device_slots` enforced at enrollment (HTTP 402); Super Admin org-level unlimited |

## Phase 14 features (password auth — current)

| Area | What works |
|---|---|
| Authentication | **Password** (PBKDF2-HMAC-SHA256) replaces the earlier passkey-only Phase 13. Super Admin creates orgs and admins; one-time **temporary password** handover with forced reset. Break-glass CLI (`python -m app.recover`). Passkeys remain available for SSO/MFA step-up |
| Desktop app | Electron desktop app packages backend + frontend as a Windows installer; supports **remote-backend mode** (`CAGE_REMOTE_BACKEND_URL`) to connect to a shared/cloud backend |
| Cross-network RDP | Browser-based RDP relay tunnelled over WebSocket; works across any network, no VPN. Mandatory on-screen banner (fail closed) |
| Auto-start installers | Windows (Scheduled Task + LocalSystem broker service) and Linux (systemd) auto-start on boot |
| Cross-platform agent | Windows, Linux (root systemd service), and macOS (LaunchDaemon) endpoint agents |

Details: `documentation/14-desktop-app.md`.

## Post-Phase 14 features (implemented)

| Area | What works |
|---|---|
| E2E encrypted relay | X25519 + ChaCha20-Poly1305 zero-knowledge relay for RDP/shell tunnels; operator and backend cannot read payload |
| Live-response shell | Console terminal (xterm.js) for break-glass remote PowerShell/bash; banner + full audit trail |
| EDR telemetry | Sigma-style detection engine with endpoint telemetry; host isolation / network killswitch |
| SIEM egress | Webhook/Slack/Teams/Discord alert channels for security events |
| SOAR playbooks | Automated-response playbooks triggered by alert conditions |
| Continuous risk scoring | Per-endpoint risk score updated in real time |
| Geolocation | Tiered native → Wi-Fi → IP positioning with VPN detection; geo-fencing + impossible-travel detection |
| Theme engine | 15 single-click console themes (including Liquid Glass, iOS-26 glass, dark/light variants) + Wallpaper Studio |
| Remote screen | Agent-driven remote screen control (works on any Windows edition); multi-monitor select, clipboard sync, file transfer; Linux X11 input injection; macOS support |
| MeshCentral KVM | Integrated MeshCentral for unattended KVM remote desktop; mesh agent provisioned and downloaded from backend |
| Scripts library | Reusable PowerShell/bash scripts deployed to endpoints; import from file |
| Dynamic groups | Rule-based endpoint groups with bulk actions |
| Activity timeline | Per-endpoint activity timeline |
| Patches & vulnerabilities | OS update scorecard per endpoint |
| USB logging | Removable-media event logging |
| Posture-gated SSO | Device-trust checks before granting OIDC access |
| Device sleep/wake | Sleep, wake-on-LAN (magic packet), power off; faster heartbeat interval |
| Delete endpoints | Delete unenrolled devices from the console (cascading cleanup) |
| Cloud deployment | Docker + Caddy on VPS with edge TLS, Let's Encrypt; `ALLOW_EDGE_TLS` for reverse-proxy deployments |

## Local development

Prerequisites: Python 3.13+ (3.14 tested), Node 22+ (26 tested), **PostgreSQL 16** (or SQLite for a quick look).

```bash
cd backend
python -m venv .venv
.venv/Scripts/pip install -r requirements-dev.txt     # Windows; use .venv/bin on Linux/macOS
cp ../.env.example .env                                 # then fill in the values
python ../infrastructure/scripts/generate_secrets.py   # paste DATA_ENCRYPTION_KEY / AUDIT_HMAC_KEY into .env
.venv/Scripts/alembic upgrade head
.venv/Scripts/uvicorn app.main:app --reload --port 8000
```

```bash
cd frontend
npm install
npm run dev        # http://localhost:5173 (proxies /api to :8000)
```

Open http://localhost:5173 — the first visit goes to **Set up your organisation**. Without SMTP configured,
development mode writes emails (verification / reset / invite links) as `.eml` files to `backend/var/outbox/`.

### Tests

```bash
cd backend && .venv/Scripts/python -m pytest -q          # SQLite by default
TEST_DATABASE_URL=postgresql+psycopg://user:pw@localhost/cage_test pytest -q   # same suite on PostgreSQL
cd frontend && npm test && npm run typecheck && npm run build
```

## Docker deployment

```bash
cp .env.example .env && python infrastructure/scripts/generate_secrets.py >> .env   # edit duplicates
# place TLS cert/key at infrastructure/nginx/certs/console.crt|console.key
docker compose up -d --build
docker compose exec postgres psql -U cage_owner -d antiquarians_cage -f /dev/stdin < infrastructure/scripts/harden_db.sql
```

The API connects as the least-privilege `cage_app` role; migrations run as `cage_owner`.

## Current verification status (2026-12-25)

* PostgreSQL 16.15 installed locally; dev DB `antiquarians_cage` and test DB `cage_test`, schema owned by
  `cage_owner`, API running as least-privilege `cage_app` (INSERT/SELECT only on `audit_logs`).
* Backend: pytest tests pass on SQLite and PostgreSQL (migrations as owner, API as `cage_app`), including the
  append-only audit trigger test.
* Frontend: typecheck, Vitest tests and production build pass.
* Agent: pytest tests pass (validator, broker core, named pipe, registry rollback, remote actions, assistance
  lifecycle, real collection on Windows 11).
* Phase 3 chain verified live on Windows 11 Home with an **unelevated** broker (no system changes) — see test log.
* Phase 2 verified on a real Windows 11 Home machine (enrol, heartbeat, inventory, suspend, revoke, re-enrol).
* Electron desktop app verified: backend spawn, SPA load, remote-backend mode, MeshCentral KVM connect,
  device actions (sleep, wake-on-LAN, shutdown), endpoint deletion.
* Cloud deployment verified on Vultr VPS (Docker + Caddy, edge TLS, Let's Encrypt).
* MeshCentral KVM: mesh agent install, remote desktop connect verified on a real endpoint.
* **Not yet verified:** broker/agent as Windows services / virtual service account, mTLS through Nginx,
  Docker Compose stack, Redis-backed rate limiting, real SMTP delivery, Windows 10/Pro/domain-joined devices.
* Full details and gaps in `documentation/test-log.md`.

Run the suite against PostgreSQL:

```bash
TEST_DATABASE_URL=postgresql+psycopg://cage_app:...@localhost:5432/cage_test TEST_MIGRATION_DATABASE_URL=postgresql+psycopg://cage_owner:...@localhost:5432/cage_test backend/.venv/Scripts/python -m pytest -q
```

See `SECURITY.md` for the security model and known limitations.
