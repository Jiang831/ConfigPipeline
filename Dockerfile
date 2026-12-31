ARG MIHOMO_TAG=latest
FROM metacubex/mihomo:${MIHOMO_TAG} AS mihomo
FROM python:3.11-slim-bookworm

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    TZ=Asia/Shanghai

LABEL org.opencontainers.image.title="ConfigPipeline" \
      org.opencontainers.image.version="1.0.0" \
      org.opencontainers.image.revision="20261231.1"

RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates curl tzdata openssl \
    && rm -rf /var/lib/apt/lists/*

COPY --from=mihomo /mihomo /usr/local/bin/mihomo

WORKDIR /srv
COPY requirements.txt /srv/requirements.txt
RUN pip install --no-cache-dir -r /srv/requirements.txt

COPY app /srv/app
COPY templates /srv/templates
COPY vendor_assets /srv/vendor_assets

# Tabler Core 1.6.0 served locally (fail-closed if unavailable)
RUN python /srv/vendor_assets/vendor_tabler.py --output /srv/app/static --version 1.6.0

# Optional verified custom/enhanced Mihomo Linux core (URL + SHA-256)
ARG MIHOMO_CORE_URL=""
ARG MIHOMO_CORE_FALLBACK_URL=""
ARG MIHOMO_CORE_SHA256=""
ARG MIHOMO_CORE_BIN_SHA256=""
RUN python /srv/vendor_assets/vendor_mihomo.py \
      --target /usr/local/bin/mihomo \
      --url "${MIHOMO_CORE_URL}" \
      --fallback-url "${MIHOMO_CORE_FALLBACK_URL}" \
      --sha256 "${MIHOMO_CORE_SHA256}" \
      --bin-sha256 "${MIHOMO_CORE_BIN_SHA256}"

RUN mkdir -p /data /publish /inbox /private \
    && chmod 755 /data /publish /inbox /private \
    && chmod +x /usr/local/bin/mihomo \
    && chmod -R a+rX /srv

EXPOSE 58095
HEALTHCHECK --interval=35s --timeout=5s --start-period=20s --retries=3 \
    CMD curl -fsS http://127.0.0.1:58095/healthz || exit 1

CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "58095", "--workers", "1"]
