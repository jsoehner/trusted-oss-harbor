# SecADR 0022: Piolium Balanced Security Assessment Remediation & Defense-in-Depth Hardening

- **Status**: Accepted
- **Date**: 2026-12-16
- **Deciders**: Platform Security & Maintainers (`jsoehner`)
- **Supersedes / Extends**: [SecADR-0011](0011-security-assessment-remediation-and-governance.md), [SecADR-0015](0015-vvah-local-llm-security-assessment-and-ssrf-rate-limit-hardening.md), [ADR-0021](0021-hardening-unauthenticated-api-surface-and-removing-debug-channels.md)

## Context

A balanced Piolium security assessment (`piolium/attack-surface/balanced-chamber-summary.md`, `2026-12-16`) evaluated `trusted-oss-harbor` across trust boundaries, outbound HTTP flows, policy gates, cryptographic verification paths, and deployment manifests. After adversarial chamber review and false-positive filtering, **11 valid security findings** survived (`3 High`, `5 Medium`, `3 Low` — `p8-001` through `p8-011`):

1. **Unauthenticated Valkey Job Bus (`p8-001`, High)**: `oss-bus` lacked `requirepass` and job envelopes were unsigned, allowing any container on `oss-trust-net` to inject privileged engine jobs (`gc`, `warm`, `remediate`).
2. **SSRF via Unvalidated `WWW-Authenticate` Realm (`p8-002`, High)**: `_acquire_oci_bearer_token()` fetched upstream-controlled `realm` URLs without `_validate_http_url()`.
3. **Fail-Open Trivy CVE Gate (`p8-003`, High)**: `TRIVY_REQUIRED` defaulted to `False`, causing artifacts to be promoted as `CLEAN` when `trivy` was absent.
4. **Unauthenticated Disk-Walk & Crypto Amplification (`p8-004`, Medium)**: `/catalog/vulnerabilities` permitted anonymous `verify_signatures=true` calls and unbounded repeated full-tree `rglob("*")` walks.
5. **Homebrew HIT Path Lacked Signature Re-Verification (`p8-005`, Medium)**: `serve_homebrew_bottle()` returned cached bottles without re-verifying detached `.asc`/`.mldsa65` signatures (asymmetric with OCI blobs).
6. **`follow_redirects=True` Without Per-Hop SSRF Validation (`p8-006`, Medium)**: Six upstream fetch clients across `main.py`, `remediation.py`, `virtual_repo.py`, and `discovery.py` followed 3xx redirects without validating each hop.
7. **Mutable `:latest` Image Tags (`p8-007`, Medium)**: Both compose files referenced `:latest` tags.
8. **TrueNAS Single-Container Deployment Posture (`p8-008`, Medium)**: `config/truenas/docker-compose.yml` lacked required `GATEKEEPER_ADMIN_TOKEN`, `TRIVY_REQUIRED`, `GPG_ALLOW_AUTOGEN`, and localhost-default bind guidance.
9. **Missing Gateway Rate Limits on `/homebrew/` and `/bom/` (`p8-009`, Low)**: `oss-gateway.conf` and `appliance-gateway.conf` had gaps in `limit_req` coverage.
10. **Unbounded `scan_roots` List (`p8-010`, Low)**: `DiscoverRequest`/`WarmRequest` accepted unbounded `scan_roots` lists without `WORKSPACE_SCAN_ROOTS` containment.
11. **Unprotected GPG Key Auto-Generation (`p8-011`, Low)**: `ensure_gpg_signing_key()` silently generated `%no-protection` keys when unprovisioned.

## Decision

We remediate all 11 findings in code, configuration, and deployment manifests with fail-closed defaults:

```mermaid
flowchart TD
    Client["Client / CI / Developer"] --> GW["Nginx Gateway\n(limit_req on /homebrew/, /bom/, /catalog/, /v2/)"]
    GW --> FE["oss-frontend (FastAPI)"]
    FE -->|"verify_signatures=true -> require_admin_token\n15s O(1)-invalidated TTL cache"| Cat["/catalog/vulnerabilities & /advisories*"]
    FE -->|"Re-verify .asc + .mldsa65 on HIT"| HB["/homebrew/bottles/*"]
    FE -->|"BUS_PASSWORD + HMAC-SHA256 envelope"| Bus["oss-bus (Valkey --requirepass)"]
    Bus -->|"Verify HMAC + ALLOWED_JOB_TYPES"| Eng["oss-engine Worker"]
    FE & Eng -->|"follow_redirects=False\nper-hop validate_http_url()"| HTTP["app/http_security.py\n(ssrf_safe_get / ssrf_safe_stream)"]
    HTTP -->|"Validated realm + hops"| Up["Upstream Registries"]
    FE & Eng -->|"TRIVY_REQUIRED=true default\n(fail-closed if absent)"| Gate["ClamAV + Trivy + OSV Gate"]
    Gate -->|"GPG_ALLOW_AUTOGEN=false in prod\nPassphrase-protected autogen in dev"| Sign["Dual GPG + ML-DSA-65 Signer"]
```

1. **Authenticated & Signed Job Bus**: `ValkeyJobBus` authenticates via `BUS_PASSWORD` (`--requirepass` in `docker-compose.yml`), signs every `XADD` stream envelope with HMAC-SHA256 (`BUS_SIGNING_KEY` or `GATEKEEPER_ADMIN_TOKEN`), verifies signatures on `XREADGROUP`, and restricts execution to `ALLOWED_JOB_TYPES`.
2. **Centralized Per-Hop SSRF Guard (`gatekeeper/app/http_security.py`)**: Extracted `validate_http_url()`, `ssrf_safe_get()`, and `ssrf_safe_stream()` with `follow_redirects=False` and per-hop `Location` validation (stripping `Authorization` on cross-origin redirects). Wired into `_acquire_oci_bearer_token()`, `_fetch_oci_bearer_token()`, OCI manifest/layer/blob fetches, Homebrew bottle fetches, Maven version checks, PyPI Simple API fetches, and GitHub discovery.
3. **Fail-Closed CVE Gate**: Defaulted `TRIVY_REQUIRED=True` in `Settings` and `evaluate_artifact_security()`. When explicitly opted out (`TRIVY_REQUIRED=false`), artifacts that receive no CVE scan are marked `UNSCANNED (...)` instead of `CLEAN` with a warning log.
4. **Homebrew HIT Integrity Re-Verification**: Added `_verify_homebrew_bottle_integrity()` to verify `.asc` and `.mldsa65` signatures on both HIT paths in `serve_homebrew_bottle()`.
5. **Catalog DoS & Discovery Bounds**: Gated `verify_signatures=true` behind `require_admin_token()`, added an O(1)-stat-invalidated 15s TTL cache on `/catalog/vulnerabilities`, bounded advisory `limit` to `1..500`, bounded `scan_roots` (`max_length=20`) and `max_projects` (`1..200`), and enforced `WORKSPACE_SCAN_ROOTS` containment.
6. **Signing Key & Manifest Hardening**: Added `GPG_ALLOW_AUTOGEN` (set `false` in production compose files), supported passphrase-protected auto-generation, pinned image tags (removing `:latest`), hardened `config/truenas/docker-compose.yml`, and added `limit_req` to `/homebrew/` and `/bom/` in both nginx gateway configs.

## Consequences

- **Positive**: Closes all 3 High, 5 Medium, and 3 Low findings from the Piolium balanced audit with defense-in-depth across bus, SSRF, CVE policy, signature verification, and deployment manifests.
- **Operational Migration**: Multi-container deployments using `docker-compose.yml` must set `BUS_PASSWORD` in `.env`. Deployments without the `trivy` binary installed must either install Trivy or explicitly set `TRIVY_REQUIRED=false` (accepting `UNSCANNED` status). Production deployments must provision a GPG key or explicitly set `GPG_ALLOW_AUTOGEN=true`.
- **Verification**: Covered by `gatekeeper/tests/test_piolium_security_fixes.py` and `gatekeeper/tests/test_security_assessment_fixes.py` (25/25 passing).
