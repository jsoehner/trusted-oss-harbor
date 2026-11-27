#!/usr/bin/env bash
# ==============================================================================
# Trusted OSS Container Entrypoint (Single-Container Appliance & K8s Role Mode)
#
# Modes (controlled via GATEKEEPER_ROLE):
#   - all / appliance (default): Full single-container NAS appliance
#       (Nginx + ClamAV clamd + freshclam + Gatekeeper via supervisord)
#   - proxy / frontend : Stateless HTTP/OCI/Maven/PyPI gateway (:8000)
#   - scanner          : Stateless ClamAV/Archive/CVE/BOM scanner (:8001)
#   - signer           : Zero-egress GPG/ML-DSA-65/HMAC signing authority (:8002)
#   - worker / engine  : Valkey Streams async background worker
#   - scheduler        : Leader-elected or CronJob maintenance scheduler
# ==============================================================================
set -euo pipefail

OSS_DATA_ROOT="${OSS_DATA_ROOT:-/data}"
GATEKEEPER_ROLE_RAW="${GATEKEEPER_ROLE:-all}"
GATEKEEPER_ROLE="$(printf '%s' "${GATEKEEPER_ROLE_RAW}" | tr '[:upper:]' '[:lower:]')"
ENTRYPOINT_DRY_RUN="${ENTRYPOINT_DRY_RUN:-false}"

export PYTHONPATH="/app:${PYTHONPATH:-}"
export OSS_DATA_ROOT="${OSS_DATA_ROOT}"

# ------------------------------------------------------------------------------
# Role-Activated Microservice Mode (Kubernetes Restricted Pod Security Standard)
# Skips root-only chown, /var/lib/clamav symlink, freshclam, and supervisord.
# ------------------------------------------------------------------------------
case "${GATEKEEPER_ROLE}" in
  proxy|frontend|scanner|signer|worker|engine|scheduler)
    CMD=()
    if [[ $# -gt 0 && "${1}" != *"supervisord"* && "${1}" != -* ]]; then
      CMD=("$@")
    else
      case "${GATEKEEPER_ROLE}" in
        proxy|frontend)
          CMD=(uvicorn app.main:app --host 0.0.0.0 --port "${GATEKEEPER_PORT:-8000}")
          ;;
        scanner)
          CMD=(uvicorn app.scanner_service:scanner_app --host 0.0.0.0 --port "${GATEKEEPER_PORT:-8001}")
          ;;
        signer)
          CMD=(uvicorn app.signer_service:signer_app --host 0.0.0.0 --port "${GATEKEEPER_PORT:-8002}")
          ;;
        worker|engine)
          CMD=(python -m app.worker)
          ;;
        scheduler)
          if [[ $# -gt 0 && "${1}" == -* ]]; then
            CMD=(python -m app.scheduler "$@")
          else
            CMD=(python -m app.scheduler)
          fi
          ;;
      esac
    fi

    if [[ "${ENTRYPOINT_DRY_RUN}" == "true" ]]; then
      echo "${CMD[*]}"
      exit 0
    fi
    echo "[GATEKEEPER] Starting role=${GATEKEEPER_ROLE} cmd=${CMD[*]}"
    exec "${CMD[@]}"
    ;;
  all|appliance)
    if [[ "${ENTRYPOINT_DRY_RUN}" == "true" ]]; then
      if [[ $# -gt 0 ]]; then
        echo "$*"
      else
        echo "supervisord -c /etc/supervisor/conf.d/supervisord.conf"
      fi
      exit 0
    fi
    ;;
  *)
    echo "[ERROR] Unsupported GATEKEEPER_ROLE: ${GATEKEEPER_ROLE_RAW}" >&2
    exit 2
    ;;
esac

echo "[NAS-APPLIANCE] ========================================================"
echo "[NAS-APPLIANCE] Starting Trusted OSS Supply Chain Appliance"
echo "[NAS-APPLIANCE] Data Root: ${OSS_DATA_ROOT}"
echo "[NAS-APPLIANCE] ========================================================"

# 1. Initialize persistent storage hierarchy under OSS_DATA_ROOT
mkdir -p \
  "${OSS_DATA_ROOT}/packages/quarantine" \
  "${OSS_DATA_ROOT}/packages/trusted-maven" \
  "${OSS_DATA_ROOT}/packages/trusted-pypi" \
  "${OSS_DATA_ROOT}/harbor/registry/chainguard-cache" \
  "${OSS_DATA_ROOT}/scanners/clamav" \
  "${OSS_DATA_ROOT}/keys/gnupg" \
  "${OSS_DATA_ROOT}/keys/mldsa" \
  "${OSS_DATA_ROOT}/keys/public" \
  "${OSS_DATA_ROOT}/keys/cosign" \
  "${OSS_DATA_ROOT}/audit" \
  "${OSS_DATA_ROOT}/catalog" \
  /var/log/supervisor \
  /var/run/clamav \
  /var/log/clamav

# 2. Enforce strict permissions on private key directories and gatekeeper ownership
chown -R gatekeeper:gatekeeper \
  "${OSS_DATA_ROOT}/packages" \
  "${OSS_DATA_ROOT}/harbor" \
  "${OSS_DATA_ROOT}/keys" \
  "${OSS_DATA_ROOT}/audit" \
  "${OSS_DATA_ROOT}/catalog" 2>/dev/null || true
chmod 0700 \
  "${OSS_DATA_ROOT}/keys/gnupg" \
  "${OSS_DATA_ROOT}/keys/mldsa" \
  "${OSS_DATA_ROOT}/keys/cosign" 2>/dev/null || true

# 3. ClamAV runtime permissions & persistence symlink
chown -R clamav:clamav /var/run/clamav /var/log/clamav 2>/dev/null || true

if [[ ! -L /var/lib/clamav ]]; then
  if [[ -d /var/lib/clamav ]] && [[ ! -e "${OSS_DATA_ROOT}/scanners/clamav/main.cvd" ]]; then
    cp -rn /var/lib/clamav/* "${OSS_DATA_ROOT}/scanners/clamav/" 2>/dev/null || true
  fi
  rm -rf /var/lib/clamav
  ln -sf "${OSS_DATA_ROOT}/scanners/clamav" /var/lib/clamav
fi
chown -R clamav:clamav "${OSS_DATA_ROOT}/scanners/clamav" /var/lib/clamav 2>/dev/null || true

# 4. Check for existing ClamAV definitions; run initial freshclam if starting supervisor and completely unseeded
if [[ "${1:-}" == *"supervisord"* ]]; then
  HAS_CLAM_DB=false
  for dbfile in "${OSS_DATA_ROOT}/scanners/clamav"/*.{cvd,cld}; do
    if [[ -f "${dbfile}" ]]; then
      HAS_CLAM_DB=true
      break
    fi
  done

  if [[ "${HAS_CLAM_DB}" == "false" ]]; then
    echo "[NAS-APPLIANCE] No virus definitions found in ${OSS_DATA_ROOT}/scanners/clamav."
    echo "[NAS-APPLIANCE] Attempting initial database sync via freshclam..."
    freshclam --stdout || echo "[NAS-APPLIANCE] Notice: initial freshclam sync returned non-zero, freshclam daemon will retry in background."
  fi
fi

# 5. Export environment variables for child processes
export GNUPGHOME="${GNUPGHOME:-${OSS_DATA_ROOT}/keys/gnupg}"
export COSIGN_PRIVATE_KEY_PATH="${COSIGN_PRIVATE_KEY_PATH:-${OSS_DATA_ROOT}/keys/cosign/cosign.key}"
export COSIGN_PUBLIC_KEY_PATH="${COSIGN_PUBLIC_KEY_PATH:-${OSS_DATA_ROOT}/keys/cosign/cosign.pub}"
export CLAMAV_HOST="${CLAMAV_HOST:-127.0.0.1}"
export CLAMAV_PORT="${CLAMAV_PORT:-3310}"

echo "[NAS-APPLIANCE] Storage and daemon prerequisites verified. Executing supervisor..."
exec "$@"
