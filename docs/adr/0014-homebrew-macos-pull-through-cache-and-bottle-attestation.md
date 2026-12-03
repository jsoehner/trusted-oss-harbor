# ADR-0014: Homebrew on macOS Pull-Through Cache, OCI Bottle Quarantine & Dual-Signed Attestations

- **Status:** Accepted
- **Date:** 2026-12-03
- **Deciders:** Security Architecture & Platform Engineering
- **Extends:** [ADR-0003](0003-chainguard-wolfi-virtual-repo-and-observability.md) and [ADR-0010](0010-signed-artifact-cbom-attestations-and-purl-batch-api.md)

## Context

macOS developer workstations rely heavily on **Homebrew** (`brew`) for CLI tools, language runtimes, and local build dependencies (`jq`, `oras`, `openssl@3`, `python@3.12`, `openjdk@21`). By default, Homebrew pulls formula JSON metadata directly from `https://formulae.brew.sh/api` and prebuilt binary bottles directly from GitHub Container Registry (`https://ghcr.io/v2/homebrew/core`), bypassing enterprise malware scanning, CVSS policy thresholds, SBOM/CBOM attestation, and dual-signature provenance.

Because modern Homebrew (v4+) distributes bottles as standard **OCI blobs** on `ghcr.io` and natively honors `HOMEBREW_API_DOMAIN` and `HOMEBREW_BOTTLE_DOMAIN`, `trusted-oss-harbor` (built on open-source **CNCF Harbor** + Gatekeeper) can intercept, quarantine, scan, attest, and dual-sign Homebrew bottles with zero client-side forks.

## Decision

1. **Homebrew JSON API Proxy Cache (`GET/HEAD /homebrew/api/{api_path:path}`):**
   - Proxy and cache `formula.jws.json`, `cask.jws.json`, `formula/<pkg>.json`, and related API files from `UPSTREAM_HOMEBREW_API_URL` (`https://formulae.brew.sh/api`) under `packages/trusted-homebrew/api/` with a configurable TTL (`HOMEBREW_API_CACHE_TTL_SECONDS`, default `3600` seconds) and stale-if-error fallback for air-gapped resilience.
2. **Homebrew Bottle Pull-Through Quarantine & Dual Signing (`GET/HEAD /homebrew/bottles/{bottle_path:path}`):**
   - Support both `HOMEBREW_BOTTLE_DOMAIN` paths (`/<formula>/blobs/sha256:<digest>`) and `HOMEBREW_ARTIFACT_DOMAIN` paths (`/v2/homebrew/core/<formula>/blobs/sha256:<digest>`), plus versioned formulae containing `@` (e.g., `openssl@3`, `python@3.12`) via hardened `SAFE_SEGMENT_RE`.
   - On cache miss, authenticate anonymously to GHCR using RFC 6750 `WWW-Authenticate: Bearer` token exchange, stream the bottle into `packages/quarantine/homebrew/` (enforcing `MAX_ARTIFACT_BYTES`), run **ClamAV + Zip-Slip/archive guard + OSV/Trivy CVE gate (`CVSS < 7.0`)**, generate **CycloneDX 1.6 SBOM/CBOM**, dual-sign with **RSA-3072 GPG (`.asc`)** and **NIST FIPS 204 ML-DSA-65 (`.mldsa65`)**, log to `/audit/provenance`, and atomically promote to `packages/trusted-homebrew/bottles/`.
   - Block infected or `CVSS >= 7.0` bottles fail-closed with `HTTP 451 Unavailable For Legal Reasons`.
3. **Unified Ecosystem Integration & macOS Client Template:**
   - Integrate `homebrew` into `/catalog/vulnerabilities`, `/catalog/advisories`, `/catalog/retention`, `/catalog/gc`, `/catalog/backfill-boms`, `/ingest/homebrew/*`, and `/bom/lookup?purl=pkg:brew/<formula>` (plus Nginx `location /homebrew/` in `oss-gateway.conf` and `appliance-gateway.conf`).
   - Provide [`client-templates/homebrew-trusted-oss.zsh`](../../client-templates/homebrew-trusted-oss.zsh) for one-line macOS onboarding (`HOMEBREW_API_DOMAIN`, `HOMEBREW_BOTTLE_DOMAIN`, optional WAN mTLS `HOMEBREW_CURLRC`, and `brew_trusted_verify`).

## Consequences

- **Positive:**
  - macOS engineers gain LAN-speed Homebrew installs with full ClamAV, CVSS `< 7.0`, CycloneDX 1.6 SBOM/CBOM, and dual GPG + ML-DSA-65 provenance without modifying Homebrew itself.
  - Quarantined Homebrew bottles surface in the same **Security Advisory Center UI**, RSS feed, and `/catalog/vulnerabilities` API as PyPI, Maven, and OCI containers.
- **Negative / Trade-offs:**
  - First-time pulls of large bottles incur a brief quarantine scan; subsequent macOS machines on the LAN receive instant `X-Cache-Status: HIT` responses.
  - Homebrew Casks that download external `.dmg`/`.pkg` installers from arbitrary vendor CDNs bypass `HOMEBREW_BOTTLE_DOMAIN` unless mirrored separately; bottle caching covers all core formula bottles.
