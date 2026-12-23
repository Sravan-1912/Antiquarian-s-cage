# All-in-one web service: ONE uvicorn process serves the console SPA, the /api and /agent channels, and the
# RDP-relay WebSockets on a single origin. uvicorn[standard] handles WebSockets natively, so no nginx is needed.
# This is the edge-TLS topology (a reverse proxy such as Caddy terminates TLS in front of it) used by both the
# Render blueprint and the Oracle docker-compose kit (infrastructure/oracle/).
#
# Build context: the repository ROOT (so it can see both frontend/ and backend/).

# 1) Build the React console
FROM node:22-alpine AS frontend
WORKDIR /src
COPY frontend/package.json frontend/package-lock.json ./
RUN npm ci --no-audit --no-fund
COPY frontend/ .
RUN npm run build

# 2) Backend image that also serves the built SPA
FROM python:3.13-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PIP_NO_CACHE_DIR=1 SPA_DIR=/app/spa
WORKDIR /app
RUN apt-get update && apt-get install -y --no-install-recommends nodejs npm && rm -rf /var/lib/apt/lists/* \
    && useradd --system --uid 10001 --home /app cage
COPY backend/requirements.txt .
RUN pip install -r requirements.txt
COPY --chown=cage:cage backend/app ./app
COPY --chown=cage:cage backend/migrations ./migrations
COPY --chown=cage:cage backend/alembic.ini .
COPY --chown=cage:cage backend/browser_rdp ./browser_rdp
RUN cd /app/browser_rdp && npm install --omit=dev --no-audit --no-fund
COPY --from=frontend --chown=cage:cage /src/dist ./spa
# Device CA, command-signing and OIDC keys live here. Mount a PERSISTENT, backed-up volume (see the compose file)
# so enrolled endpoints survive restarts and redeploys.
RUN mkdir -p /app/var /app/anchors && chown cage:cage /app/var /app/anchors && chmod 700 /app/var /app/anchors
USER cage
EXPOSE 8000
# Run migrations, then serve everything (SPA + API + agent + WS relay) from one uvicorn. $PORT defaults to 8000.
CMD ["sh", "-c", "alembic upgrade head && uvicorn app.main:app --host 0.0.0.0 --port ${PORT:-8000} --proxy-headers --forwarded-allow-ips '*' --no-server-header"]
