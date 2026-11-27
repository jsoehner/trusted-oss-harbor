# ==============================================================================
# Trusted OSS Gatekeeper v2.0.0 - Multi-Target Chainguard/Wolfi Zero-CVE Image
# Targets:
#   - runtime-base : Shared hardened non-root Wolfi Python 3.13 + GPG base
#   - scanner      : Stateless AV / Archive / CVE / Cyclonedx BOM microservice
#   - signer       : Isolated Cryptographic Signing Authority microservice
#   - worker       : Horizontally scalable Valkey Streams background worker
#   - scheduler    : Leader-elected / CronJob maintenance scheduler
#   - proxy        : Default HTTP/OCI/Maven/PyPI gateway microservice (default)
# ==============================================================================
ARG BASE_IMAGE=cgr.dev/chainguard/wolfi-base:latest
FROM ${BASE_IMAGE} AS builder

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1

RUN apk add --no-cache \
    python-3.13 \
    py3.13-pip

WORKDIR /build
COPY requirements.txt /build/requirements.txt

RUN python3 -m venv /opt/venv && \
    /opt/venv/bin/pip install --no-cache-dir -r /build/requirements.txt

# ------------------------------------------------------------------------------
# Shared Minimal Non-Root Runtime Stage
# ------------------------------------------------------------------------------
FROM ${BASE_IMAGE} AS runtime-base

ARG APP_VERSION=2.0.0

LABEL org.opencontainers.image.title="Trusted OSS Gatekeeper" \
      org.opencontainers.image.description="Multi-microservice Chainguard/Wolfi Zero-CVE OSS Supply Chain Gatekeeper" \
      org.opencontainers.image.version="${APP_VERSION}" \
      org.opencontainers.image.source="https://github.com/jsoehner/trusted-oss-harbor" \
      org.opencontainers.image.licenses="Apache-2.0"

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    APP_VERSION="${APP_VERSION}" \
    PATH="/opt/venv/bin:${PATH}"

RUN apk add --no-cache \
    ca-certificates \
    curl \
    gpg \
    gpg-agent \
    python-3.13 && \
    addgroup -g 10001 -S gatekeeper && \
    adduser -u 10001 -S -G gatekeeper -h /home/gatekeeper -s /sbin/nologin gatekeeper

WORKDIR /app
COPY --from=builder /opt/venv /opt/venv
COPY app /app/app

USER gatekeeper

# ------------------------------------------------------------------------------
# Microservice Target: gatekeeper-scanner
# ------------------------------------------------------------------------------
FROM runtime-base AS scanner
ENV GATEKEEPER_ROLE=scanner
EXPOSE 8001
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD curl -fsS http://127.0.0.1:8001/healthz || exit 1
CMD ["uvicorn", "app.scanner_service:scanner_app", "--host", "0.0.0.0", "--port", "8001"]

# ------------------------------------------------------------------------------
# Microservice Target: gatekeeper-signer (Zero-Egress Signing Enclave)
# ------------------------------------------------------------------------------
FROM runtime-base AS signer
ENV GATEKEEPER_ROLE=signer \
    GNUPG_EPHEMERAL_COPY=true
EXPOSE 8002
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD curl -fsS http://127.0.0.1:8002/healthz || exit 1
CMD ["uvicorn", "app.signer_service:signer_app", "--host", "0.0.0.0", "--port", "8002"]

# ------------------------------------------------------------------------------
# Microservice Target: gatekeeper-worker
# ------------------------------------------------------------------------------
FROM runtime-base AS worker
ENV GATEKEEPER_ROLE=worker \
    SCHEDULER_ENABLED=false \
    WORKER_HEALTH_PORT=8003
EXPOSE 8003
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD curl -fsS http://127.0.0.1:8003/healthz || exit 1
CMD ["python", "-m", "app.worker"]

# ------------------------------------------------------------------------------
# Microservice Target: gatekeeper-scheduler
# ------------------------------------------------------------------------------
FROM runtime-base AS scheduler
ENV GATEKEEPER_ROLE=scheduler \
    SCHEDULER_ENABLED=true
CMD ["python", "-m", "app.scheduler"]

# ------------------------------------------------------------------------------
# Microservice Target: gatekeeper-proxy (Default image stage)
# ------------------------------------------------------------------------------
FROM runtime-base AS proxy
ENV GATEKEEPER_ROLE=proxy
EXPOSE 8000
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD curl -fsS http://127.0.0.1:8000/healthz || exit 1
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000"]
