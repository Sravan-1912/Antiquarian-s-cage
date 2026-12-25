# Antiquarian's Cage — security hardening & OWASP posture

Scope: the hosted deployment (FastAPI backend on Render, React console SPA, agent channel, remote-session relay)
and the self-hosted path (behind nginx). This is a review of the controls that exist, the gaps, and the hardening
added in this pass. It is a design/code review, not a substitute for a full penetration test.

## 1. Controls already in place (verified in code)

| Area | Control | Where |
|---|---|---|
| Security headers | nosniff, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, `Permissions-Policy` (camera/mic/geo off), COOP `same-origin`, CSP on `/api/`, HSTS when `cookie_secure` | `backend/app/core/middleware.py` |
| CSRF | Double-submit token (`cage_csrf` cookie + `x-csrf-token` header), checked on unsafe methods | `backend/app/api/deps.py`, `auth.py` |
| Session cookies | `HttpOnly`, `Secure` (prod), `SameSite=Strict` | `backend/app/api/auth.py` |
| Origin pinning | Unsafe methods rejected if `Origin` not in `ALLOWED_ORIGINS` (defense-in-depth on CSRF) | `middleware.py` |
| CORS | Restricted to `ALLOWED_ORIGINS` | `backend/app/main.py` |
| Rate limiting | Redis-backed fixed-window, **fail-closed in production**; per-IP agent limit; tight limit on enrollment | `backend/app/core/rate_limit.py`, `api/agent.py` |
| AuthZ | RBAC + Super-Admin/Admin isolation | `backend/app/services/rbac.py` |
| Agent channel | No cookies/CSRF; every request **Ed25519-signed** + replay-protected; mTLS unless `ALLOW_EDGE_TLS` | `api/agent.py`, `security/pki.py` |
| Remote control | Signed `CommandJob` envelopes, allowlisted, TTL'd; **mandatory on-screen banner**, RBAC-gated, audited | `agent/cage_agent/commands/`, `remote/` |
| Command signing | Ed25519; **deterministic key on edge hosts** so it never rotates & breaks agents | `security/command_signing.py` |
| Relay tokens | Per-session HMAC, short TTL, separate operator/endpoint tokens | `services/rdp_relay.py` |
| Audit | HMAC-chained audit log | audit service |
| Secrets | Generated per deploy, never committed; `.env` only | `infrastructure/scripts/generate_secrets.py` |

## 2. OWASP Top 10 (2021) — posture

- **A01 Broken Access Control** — RBAC + admin isolation; agent commands allowlisted + signed. OK.
- **A02 Cryptographic Failures** — Ed25519 signing, ChaCha20/AES E2E option, HMAC audit, HTTPS/HSTS, encrypted device keys. OK.
- **A03 Injection** — SQLAlchemy (parameterized), no shell string-building; the Linux input injector uses a fixed
  `xdotool` arg list (`shell=False`) with allowlisted keysyms and a `--` char guard; geolocation calls fixed URLs
  (no user-controlled host → no SSRF). OK.
- **A04 Insecure Design** — remote control is fail-closed (no banner → no session), audited, time-boxed. OK.
- **A05 Security Misconfiguration** — strong headers; **gap: no CSP on the console SPA document** (see §3). Prod
  guards (mTLS/SMTP/DB-role) relaxed only under `ALLOW_EDGE_TLS`. Mostly OK.
- **A06 Vulnerable Components** — pin and run `pip-audit` / `npm audit` in CI (recommended, see §4).
- **A07 Identification & Auth Failures** — password auth with rate limiting (fail-closed); recommend account
  lockout/backoff and MFA review (see §4).
- **A08 Software & Data Integrity** — signed agent commands + deterministic signing key. Agent binaries are
  **unsigned** → recommend Authenticode (Windows) / codesign (macOS) before wide distribution.
- **A09 Logging & Monitoring** — HMAC-chained audit log; ship logs off-box for tamper-evidence (recommended).
- **A10 SSRF** — outbound only to fixed geolocation endpoints; no user-supplied URLs fetched. OK.

## 3. Gaps closed / recommended in this pass

**Closed now**
- `Cross-Origin-Resource-Policy: same-origin` added to all responses (`middleware.py`) — single-origin app, blocks
  cross-origin reads of API/asset bytes. No breakage risk.
- Hardened **reverse-proxy config** added for the self-host path: `infrastructure/nginx/cage-hardened.conf`
  (TLS-only, HSTS, `server_tokens off`, tight auth rate-limit, slowloris timeouts, body-size cap, per-IP connection
  cap, correct WebSocket proxying for the relay).

**Recommended (needs a build + test, not shipped blind)**
- **CSP on the console SPA.** The SPA document currently has no `Content-Security-Policy`. It can't be added as a
  blind header because `frontend/index.html` has an inline theme-bootstrap `<script>`. Do it cleanly:
  1. Move that inline script to an external file (e.g. `public/theme-boot.js`, loaded `<script src="/theme-boot.js">`).
  2. Then serve the SPA with:
     `default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:;`
     `connect-src 'self'; font-src 'self' data:; object-src 'none'; base-uri 'none'; frame-ancestors 'none'`
     (`connect-src 'self'` covers same-origin `wss://` for the relay; `style-src 'unsafe-inline'` is needed for
     Radix/inline styles). Set it for non-`/api`, non-`/agent` document responses.
  3. Build, load the console, and confirm zero CSP violations in the devtools console before deploying.

## 4. Attacks & scaling

- **Brute force / credential stuffing** → nginx `cage_auth` zone (5 req/min/IP) + the app's fail-closed limiter.
  Recommend adding per-account backoff/lockout in the auth service.
- **DoS / slowloris** → nginx short header/body timeouts + body-size cap + per-IP connection cap.
- **Dependency CVEs** → add `pip-audit` (backend) and `npm audit --production` (frontend) to CI.
- **"Load balancing" the relay** — the RDP/shell/screen relay pairs the operator and endpoint WebSockets **inside
  one process** (`rdp_relay.py`; Render runs `numInstances: 1`, one uvicorn worker). You **cannot** round-robin it.
  To scale horizontally: (a) sticky routing so both sides hit the same instance (nginx `ip_hash` / cookie hash),
  **and** (b) a shared backplane (Redis pub/sub) so the relay can pair across instances — an app change, not a
  config toggle. A reverse proxy in front for TLS/headers/rate-limiting is independent and already provided.
