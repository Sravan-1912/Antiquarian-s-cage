# Deploying Antiquarian's Cage on an Oracle Cloud "Always Free" VPS

A single always-on box runs the whole stack behind Caddy (automatic HTTPS). Unlike the Render free tier it
never sleeps, imposes no WebSocket idle cap, and keeps its database and signing keys on persistent volumes —
so the RDP relay, enrolled endpoints, and audit history all survive restarts.

```
Internet ──TLS──▶ Caddy (:443) ──http──▶ web (uvicorn :8000)  ──▶ postgres
                                           console SPA + /api       └▶ redis
                                           + /agent + relay WS
```

## 0. Provision the VM
- Create an **Always Free** instance. The Ampere **Arm (A1)** shape is roomiest (up to 4 vCPU / 24 GB) — the images
  here are multi-arch, so Arm is fine. (The AMD micro shape works too, just tighter on RAM.)
- OS: Ubuntu 22.04/24.04.
- **Open the firewall in BOTH layers** (the #1 Oracle gotcha):
  1. Console → VCN → the subnet's **Security List** → add Ingress rules for TCP **80** and **443** from `0.0.0.0/0`.
  2. On the VM, the OS firewall is also restrictive by default:
     ```bash
     sudo iptables -I INPUT 6 -m state --state NEW -p tcp --dport 80  -j ACCEPT
     sudo iptables -I INPUT 6 -m state --state NEW -p tcp --dport 443 -j ACCEPT
     sudo netfilter-persistent save      # or: sudo apt install iptables-persistent
     ```
     (On Ubuntu with `ufw`: `sudo ufw allow 80,443/tcp`.)

## 1. Install Docker
```bash
curl -fsSL https://get.docker.com | sudo sh
sudo usermod -aG docker $USER && newgrp docker
```

## 2. Point a hostname at the VM (REQUIRED for passkeys)
WebAuthn/Windows Hello need a real hostname + valid cert — a bare IP will not work. Free path:
create a **DuckDNS** subdomain and set its IP to the VM's **public** IP. Then put that subdomain in `.env` as
`CAGE_DOMAIN`.

## 3. Get the code and configure
```bash
git clone https://github.com/Sravan-1912/Cage-cloud.git
cd Cage-cloud
cp infrastructure/oracle/.env.example infrastructure/oracle/.env
# Edit infrastructure/oracle/.env: set CAGE_DOMAIN, and the POSTGRES/REDIS passwords and the three app secrets.
```
> If you are migrating from the old Render deploy, **reuse** the old `DATA_ENCRYPTION_KEY`, `AUDIT_HMAC_KEY` and
> `DEVICE_CA_KEY_PASSPHRASE` (otherwise migrated data can't be decrypted and endpoints must re-enrol).

## 4. Bring it up
```bash
docker compose -f infrastructure/oracle/docker-compose.yml up -d --build
docker compose -f infrastructure/oracle/docker-compose.yml logs -f web caddy
```
The `web` container runs `alembic upgrade head` on start, then serves everything. Caddy fetches a Let's Encrypt
cert for `CAGE_DOMAIN` automatically (give it a few seconds; watch the caddy logs).

Verify: `https://<CAGE_DOMAIN>/api/v1/health` → `{"status":"ok"}`, then open `https://<CAGE_DOMAIN>/` and
bootstrap the first Super Admin with a passkey.

## 5. (Optional) migrate the old database
Only if you resumed the suspended Render `cage-db` and want its data. From the VM (psql installed, or run it in a
throwaway `postgres:16-alpine` container):
```bash
# dump from the OLD Render DB (use its EXTERNAL connection string, not the internal dpg-... host)
pg_dump "postgresql://<old-external-connection-string>" -Fc -f old.dump
# restore into the new local DB (password = POSTGRES_PASSWORD from .env; port published only if you add one,
# otherwise run pg_restore inside the compose network)
docker compose -f infrastructure/oracle/docker-compose.yml exec -T postgres \
  pg_restore -U cage -d antiquarians_cage --clean --if-exists < old.dump
```
Then restart `web` so it re-checks migrations: `docker compose ... restart web`.

## 6. Re-point endpoints
Each enrolled endpoint still trusts the pinned command key (unchanged, because you reused
`DEVICE_CA_KEY_PASSPHRASE`). It only needs the new server URL — re-run enrol against the new host:
```powershell
cage-agent.exe enroll --server https://<CAGE_DOMAIN> --token XXXXX-XXXXX-XXXXX-XXXXX-XXXXX
```

## Operations
- **Back up the keys volume** (`cagekeys` → `/app/var`): losing it invalidates the device CA. Also back up the DB.
  ```bash
  docker run --rm -v antiquarians-cage_cagekeys:/v -v "$PWD":/out alpine tar czf /out/cagekeys.tgz -C /v .
  docker compose -f infrastructure/oracle/docker-compose.yml exec -T postgres pg_dump -U cage -Fc antiquarians_cage > cage-db.dump
  ```
- **Update to new code:** `git pull && docker compose -f infrastructure/oracle/docker-compose.yml up -d --build`
- **Email** (invites/alerts) needs an external SMTP relay — Oracle blocks outbound port 25. Add `SMTP_HOST`,
  `SMTP_PORT=587`, `SMTP_USERNAME`, `SMTP_PASSWORD`, `SMTP_FROM` to `.env` (a provider like SendGrid/Mailgun).
  Without it, email is simply disabled (allowed under `ALLOW_EDGE_TLS`).

## MeshCentral KVM service

The separate upstream MeshCentral service is available at `https://mesh.antiquariancage.duckdns.org`. It uses its own persistent volumes and runs behind Caddy; it does not use the customized reference agent. New account registration, plugins, WebRTC, and local session recording are disabled in the service configuration.

Create the initial MeshCentral administrator account at that URL. Then create a separate operator account and assign it to a device group with remote control allowed and terminal/file access denied. Use that operator account for screen control. MeshCentral administrator accounts retain full server/device management rights, so do not use the initial administrator for ordinary remote sessions. Generate endpoint agents only from this Cage-owned MeshCentral server.
