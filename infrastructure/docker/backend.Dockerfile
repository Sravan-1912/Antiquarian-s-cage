FROM python:3.13-slim AS base
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PIP_NO_CACHE_DIR=1
WORKDIR /app
RUN apt-get update && apt-get install -y --no-install-recommends nodejs npm && rm -rf /var/lib/apt/lists/* \
    && useradd --system --uid 10001 --home /app cage
COPY requirements.txt .
RUN pip install -r requirements.txt
COPY --chown=cage:cage app ./app
COPY --chown=cage:cage migrations ./migrations
COPY --chown=cage:cage alembic.ini .
COPY --chown=cage:cage browser_rdp ./browser_rdp
RUN cd /app/browser_rdp && npm install --omit=dev --no-audit --no-fund
# Device CA, command-signing and OIDC keys live here; mount a persistent, backed-up volume (see docker-compose.yml).
RUN mkdir -p /app/var /app/anchors && chown cage:cage /app/var /app/anchors && chmod 700 /app/var /app/anchors
USER cage
EXPOSE 8000
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000", "--proxy-headers", "--forwarded-allow-ips", "*", "--no-server-header"]
