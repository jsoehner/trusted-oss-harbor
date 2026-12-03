# ==============================================================================
# Trusted OSS Harbor — macOS Homebrew Client Configuration Template
# ==============================================================================
# Source this file from ~/.zshrc (or ~/.bash_profile) on macOS to route all
# Homebrew formula/cask JSON API metadata and binary bottle downloads through
# your self-hosted Trusted OSS Harbor & Gatekeeper cache.
#
# Every bottle cache miss is quarantined, scanned by ClamAV + OSV/Trivy
# (CVSS < 7.0), attested with CycloneDX 1.6 SBOM/CBOM, dual-signed with
# RSA-3072 GPG and NIST FIPS 204 ML-DSA-65, and logged to /audit/provenance.
#
# Usage:
#   source ./client-templates/homebrew-trusted-oss.zsh
#   brew install jq
# ==============================================================================

# LAN default (direct HTTP to TrueNAS Gatekeeper appliance)
# For WAN behind pfSense HAProxy mTLS, switch to https://oss.yourdomain.com
export TRUSTED_OSS_URL="${TRUSTED_OSS_URL:-http://oss.jsigroup.local:8080}"

# 1. Route Homebrew JSON API metadata (formula.jws.json, formula/<pkg>.json)
export HOMEBREW_API_DOMAIN="${TRUSTED_OSS_URL%/}/homebrew/api"

# 2. Route Homebrew binary bottles (OCI blobs on ghcr.io/v2/homebrew/core)
export HOMEBREW_BOTTLE_DOMAIN="${TRUSTED_OSS_URL%/}/homebrew/bottles"

# 3. Prefer API installs (Homebrew 4.x default) and avoid noisy auto-updates
export HOMEBREW_NO_INSTALL_FROM_API=0
export HOMEBREW_NO_AUTO_UPDATE=1

# Optional: For WAN mTLS behind pfSense HAProxy, point Homebrew's curl at a
# dedicated ~/.brew-curlrc containing:
#   cert = /Users/<you>/.oss-tls/client.crt
#   key  = /Users/<you>/.oss-tls/client.key
# Uncomment the line below when using WAN mTLS:
# export HOMEBREW_CURLRC="${HOME}/.brew-curlrc"

# Helper: Verify a cached Homebrew formula's posture, quarantine state & BOMs
brew_trusted_verify() {
  local formula="${1:?Usage: brew_trusted_verify <formula>}"
  echo "==> Checking Trusted OSS posture for Homebrew formula: ${formula}"
  curl -fsSL "${TRUSTED_OSS_URL%/}/catalog/vulnerabilities?ecosystem=homebrew&components=${formula}" \
    | jq '{
        ecosystem: .ecosystem_filter,
        clean_versions: [.components[] | {component, version, clamav_status, vulnerability_status, max_cvss, pqc_signed}],
        quarantined: [.quarantined[] | {component, version, max_cvss, cve_ids, safe_replacement: .superseded_by}]
      }'
}

echo "[trusted-oss] Homebrew configured -> API: ${HOMEBREW_API_DOMAIN} | Bottles: ${HOMEBREW_BOTTLE_DOMAIN}"
