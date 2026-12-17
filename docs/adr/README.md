# Architectural Decision Records (ADRs)

| ADR | Title | Status | Date |
| :--- | :--- | :--- | :--- |
| [0001](0001-trusted-oss-harbor-supply-chain-architecture.md) | Self-Hosted Trusted OSS Supply Chain Platform with Harbor, ClamAV, Trivy, and Cryptographic Signing | Accepted | 2026-10-16 |
| [0002](0002-gatekeeper-security-hardening-and-fail-closed-controls.md) | Gatekeeper Security Hardening and Fail-Closed Controls | Accepted | 2026-11-12 |
| [0003](0003-chainguard-wolfi-virtual-repo-and-observability.md) | Chainguard Wolfi Zero-CVE Containers, Virtual Pull-Through, and Cache Telemetry | Accepted | 2026-11-14 |
| [0004](0004-frontend-engine-message-bus-architecture.md) | Decoupled Frontend, Engine Worker, and Valkey Message Bus Architecture | Accepted | 2026-11-14 |
| [0005](0005-daily-digest-oauth2-notifications.md) | Standalone and Engine-Scheduled Daily Digest Notifications via Microsoft Graph OAuth2 | Accepted | 2026-11-15 |
| [0006](0006-inactivity-ttl-cache-retention-and-runway-digest.md) | Inactivity-TTL Cache Retention (90-Day) and Capacity Runway Digest | Accepted | 2026-11-15 |
| [0007](0007-pfsense-github-mtls-and-opt-in-cache-routing.md) | pfSense GitHub-Only mTLS Ingress and Opt-In Per-Repo Cache Routing | Accepted | 2026-11-15 |
| [0008](0008-digest-artifact-telemetry-and-scheduled-lan-priming.md) | Daily Digest Artifact Activity Telemetry and Scheduled LAN Cache Priming | Accepted | 2026-11-17 |
| [0009](0009-standardized-html-email-notifications.md) | Standardized HTML Email Notifications Across Operational Digests | Accepted | 2026-11-20 |
| [0010](0010-signed-artifact-cbom-attestations-and-purl-batch-api.md) | Per-Artifact Dual-Signed CycloneDX 1.6 SBOM/CBOM Attestations, PURL Batch API, and OCI 1.1 Referrers | Accepted | 2026-11-20 |
| [0011](0011-security-assessment-remediation-and-governance.md) | Comprehensive Security Assessment Remediation & Governance Hardening | Accepted | 2026-11-22 |
| [0012](0012-selectable-signature-verification-modes-and-oci-container-demo.md) | Selectable Signature Verification Modes (`classic` / `pqc` / `both`), Multi-Registry OCI Pull-Through & Signed-Only Container Demo | Accepted | 2026-11-23 |
| [0013](0013-oci-layer-cbom-risk-posture-and-oras-catalog-reporting.md) | OCI Layer CBOM Risk Posture, X.509 Certificate Auditing, and ORAS/Catalog Reporting | Accepted | 2026-11-26 |
| [0014](0014-homebrew-macos-pull-through-cache-and-bottle-attestation.md) | Homebrew on macOS Pull-Through Cache, OCI Bottle Quarantine & Dual-Signed Attestations | Accepted | 2026-12-03 |
| [0015](0015-vvah-local-llm-security-assessment-and-ssrf-rate-limit-hardening.md) | Local-LLM Agentic SAST Assessment (VVAH) & Defense-in-Depth SSRF / Gateway Hardening | Accepted | 2026-12-06 |
| [0016](0016-oci-virtual-pull-through-blob-proxy-and-media-type-fidelity.md) | Virtual OCI Pull-Through Blob Proxy, Manifest `mediaType` Fidelity & Docker Hub `library/` Normalization | Accepted | 2026-12-11 |
| [0017](0017-oci-blob-scan-backpressure-and-retry-after-throttling.md) | Bounded OCI Blob Scan Concurrency & `HTTP 429 Retry-After` Backpressure | Accepted | 2026-12-11 |
| [0018](0018-sbom-driven-vulnerability-drift-and-oci-scan-report-referrers.md) | SBOM-Driven Vulnerability Drift Scanning, ClamAV DB-Version Rescanning & Dual-Signed OCI 1.1 Scan Report Referrers | Accepted | 2026-12-13 |
| [0019](0019-two-phase-remediation-and-clean-only-digest-recommendations.md) | Two-Phase Remediation Quarantine & CLEAN-Only Digest/Advisory Recommendations | Accepted | 2026-12-14 |
| [0020](0020-single-container-nas-pacing-and-clamav-rescan-budgeting.md) | Single-Container NAS Resource Pacing, O(N) Scan-Report Backfill & ClamAV Rescan Budgeting | Accepted | 2026-12-14 |
| [0021](0021-hardening-unauthenticated-api-surface-and-removing-debug-channels.md) | Hardening Unauthenticated API Surface and Removing Debug Channels | Accepted | 2026-12-16 |
| [0022](0022-piolium-balanced-security-assessment-remediation.md) | Piolium Balanced Security Assessment Remediation & Defense-in-Depth Hardening | Accepted | 2026-12-16 |
| [0023](0023-security-posture-re-review-bus-signing-and-governance-alignment.md) | Security Posture Re-Review — Bus Signing Fail-Closed, Governance Alignment & Audit Artifact Hygiene | Accepted | 2026-12-16 |
