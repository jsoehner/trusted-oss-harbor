# Security Posture Report — `trusted-oss-harbor`

- **Assessment Date**: 2026-11-22
- **Methodology**: `security-agent-orchestrator` + `security-governance-orchestrator` (STRIDE Threat Modeling, Semgrep SAST, Bandit SAST, `pip-audit`, Manual Security Code Review, CI/CD Governance Audit)
- **Architectural Record**: [SecADR-0011](docs/adr/0011-security-assessment-remediation-and-governance.md)

## Executive Summary

A full-lifecycle security assessment of `trusted-oss-harbor` identified **13 security defects** (6 High, 7 Medium/Governance), including path traversal in OCI Referrers/PURL resolution, archive decompression bomb & backslash Zip-Slip gaps, SSRF in dynamic OCI warmup, unauthenticated job-queue triggering, ephemeral provenance HMAC keys, untrusted stdlib XML parsing, and CI/CD governance gaps. **All 13 defects have been remediated** and verified with regression tests and zero remaining High/Medium Bandit findings, zero Semgrep ERROR findings, and zero `pip-audit` CVEs.

## Findings & Remediation Matrix

| ID | Severity | CWE | Component | Defect Summary | Remediation | Status |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| SEC-01 | **High** | CWE-22 | `gatekeeper/app/main.py` | Unvalidated `namespace` in `/v2/{namespace}/{repo_path}/referrers/{digest}` & `/blobs/{digest}` allowed directory traversal outside `harbor/registry`. | Added `_resolve_oci_manifests_dir()` using `resolve_safe_relative_path()` returning HTTP 400 on invalid paths. | **Fixed** |
| SEC-02 | **High** | CWE-22 | `gatekeeper/app/bom_generator.py` | `resolve_purl_to_bom_file()` joined OCI `ref` and Maven segments without containment or symlink checks. | Enforced `SAFE_SEGMENT_RE`, `resolve_safe_relative_path()`, and symlink rejection across all ecosystems. | **Fixed** |
| SEC-03 | **High** | CWE-409 / CWE-22 | `gatekeeper/app/scanner.py`, `bom_generator.py`, `main.py`, `config.py` | Unbounded memory reads on upload/download/scan, missing archive member/uncompressed caps, unbounded `zf.read()`, and missing Windows backslash/drive-letter Zip-Slip checks. | Restored `MAX_ARTIFACT_BYTES` (250 MB, HTTP 413), `MAX_ARCHIVE_MEMBERS` (10,000), `MAX_UNCOMPRESSED_BYTES` (512 MB), streaming reads, and backslash/drive-letter rejection. | **Fixed** |
| SEC-04 | **High** | CWE-918 | `gatekeeper/app/main.py` | `_execute_catalog_warmup()` fetched `https://{registry}` from discovered Dockerfiles without `trusted_sources` validation. | Enforced `settings.trusted_sources` allowlist and strict `http`/`https` scheme validation. | **Fixed** |
| SEC-05 | **High** | CWE-306 / CWE-770 | `gatekeeper/app/main.py` | `POST /bom/batch` had no PURL count cap and allowed unauthenticated callers to enqueue `"warm"` jobs via `trigger_pull_on_miss=True`. | Capped batch size to 500 PURLs (HTTP 400) and gated `trigger_pull_on_miss=True` behind `require_admin_token()`. | **Fixed** |
| SEC-06 | **High** | CWE-306 / CWE-770 | `gatekeeper/app/main.py` | Duplicate `/request-artifact` & `/status/{job_id}` route definitions; `/status/{job_id}` lacked admin auth; `JIT_PROMOTION_JOBS` was unbounded. | Removed duplicate definitions, added `require_admin_token()` to `/status/{job_id}`, bounded dict to 500 entries, and validated JSON body. | **Fixed** |
| SEC-07 | **Medium** | CWE-321 | `gatekeeper/app/main.py`, `config.py` | `append_provenance_record()` was called without `hmac_key`, generating throwaway ephemeral keys per record (ADR 0002 regression). | Wired `ensure_provenance_hmac_key()` into startup and all provenance writes (`keys/provenance.hmac.key`, `0o600`). | **Fixed** |
| SEC-08 | **Medium** | CWE-611 | `bom_generator.py`, `discovery.py`, `remediation.py`, `requirements.txt` | Untrusted XML (`pom.xml`, `maven-metadata.xml`) parsed with stdlib `xml.etree.ElementTree`. | Migrated to `defusedxml.ElementTree` and added `defusedxml>=0.7.1` to `gatekeeper/requirements.txt`. | **Fixed** |
| SEC-09 | **Medium** | CWE-91 / CWE-22 | `gatekeeper/app/remediation.py` | `update_latest_tag()` wrote unescaped XML and unvalidated filesystem paths. | Added `resolve_safe_relative_path()` and `xml.sax.saxutils.escape()`. | **Fixed** |
| SEC-10 | **Medium** | CWE-214 / CWE-377 | `gatekeeper/app/signer.py`, `notifications.py` | GPG passphrase passed via CLI `--passphrase` argv; secret files created before `chmod 0600`. | Switched to `--passphrase-fd 0` stdin and atomic `os.open(..., 0o600)` secret writes. | **Fixed** |
| SEC-11 | **Medium** | CWE-347 / CWE-770 | `gatekeeper/app/main.py`, `scanner.py` | OCI `.mldsa65` verification broke on BOM sidecars; `TRIVY_REQUIRED` fail-closed mode and `/audit/provenance` pagination were missing; `backfill-boms` nested job dict under `job_id`. | Fixed OCI `.mldsa65` target resolution, restored `TRIVY_REQUIRED` and `/audit/provenance` pagination, and fixed `backfill-boms` response. | **Fixed** |
| SEC-12 | **Medium** | CWE-22 | `scripts/catalog_frontend.py`, `daily_digest.py`, `prime_cache.py` | Dynamic `urllib.request.urlopen()` calls lacked scheme validation (`file://` risk). | Added strict `http`/`https` scheme validation before all `urlopen()` calls. | **Fixed** |
| SEC-13 | **Medium** | Supply Chain | `.github/`, `client-templates/`, `config/nginx/` | Missing Dependabot 7-day cooldown & `pip`/`docker` ecosystems; missing `security-governance.yml`; missing `permissions` in `probe-wan-connectivity.yml`; mutable `@v1` tag in `github-actions-verify-component.yml`; missing Nginx CSP/Permissions-Policy/`server_tokens off`. | Updated `dependabot.yml`, added SHA-pinned `security-governance.yml`, added least-privilege `permissions`, pinned `oras-project/setup-oras` SHA, and hardened Nginx configs. | **Fixed** |

## Verification Status

- **Unit & Security Regression Tests**: `gatekeeper/tests/` (including `test_security_assessment_fixes.py`)
- **Bandit SAST (`-ll`)**: 0 Medium/High findings
- **Semgrep SAST (`p/security-audit`, `p/owasp-top-ten`, `--severity ERROR`)**: 0 ERROR findings
- **Dependency Audit (`pip-audit`)**: 0 known vulnerabilities

---

## Follow-Up Agentic SAST Assessment (2026-12-06)

- **Assessment Date**: 2026-12-06
- **Methodology**: Visa Vulnerability Agentic Harness (`vvaharness 1.6.0`, `S0–S9` detection-only) powered 100% locally via `llama.cpp` (`gemma-4-12b-it-Q6_K`)
- **Architectural Record**: [SecADR-0015](docs/adr/0015-vvah-local-llm-security-assessment-and-ssrf-rate-limit-hardening.md)
- **Result**: **0 verified true positives** (`0` SARIF findings, `0` exploit chains; 1 deterministic candidate at `gatekeeper/app/notifications.py:436` adversarially verified as `FALSE_POSITIVE` with 9/10 confidence).

### Defense-in-Depth Hardening Applied

| ID | Area | CWE | Component | Hardening Summary | Status |
| :--- | :--- | :--- | :--- | :--- | :--- |
| SEC-14 | **SSRF & Redirect Guard** | CWE-918 | `gatekeeper/app/main.py` | Enforced operator-derived upstream host allowlist, non-global IP / DNS rebinding rejection, credential-in-URL rejection, and per-hop HTTP 30x redirect re-validation in `_validate_http_url()` and `_stream_download_to_file()`. | **Fixed** |
| SEC-15 | **Gateway Rate Limiting** | CWE-770 | `config/nginx/appliance-gateway.conf` | Applied the previously unused `gatekeeper_pull` (`30r/s`, `burst=60`) rate-limit zone across `/maven/`, `/pypi/`, `/v2/`, `/bom/`, `/keys/`, and `/audit/`, and `gatekeeper_admin` (`10r/s`, `burst=5`) to `/oci/` and `/jobs`. | **Fixed** |
| SEC-16 | **SAST Signal Hygiene** | CWE-79 (FP) | `gatekeeper/app/notifications.py` | Explicitly normalized `safe_hours = html.escape(str(int(hours)))` and removed `+ "".join(ev_rows)` string concatenation in `render_daily_digest_html()`. | **Fixed** |

---

## Follow-Up Piolium Balanced Security Assessment (2026-12-16)

- **Assessment Date**: 2026-12-16
- **Methodology**: Piolium Balanced Security Audit (Adversarial Ideator / Devil's-Advocate / Synthesizer chamber review + Semgrep custom rules + manual source-to-sink verification)
- **Architectural Record**: [SecADR-0022](docs/adr/0022-piolium-balanced-security-assessment-remediation.md)
- **Result**: **11 valid defects** (`3 High`, `5 Medium`, `3 Low`, `p8-001`..`p8-011`) identified and **all 11 remediated** with regression coverage in `gatekeeper/tests/test_piolium_security_fixes.py`.

| ID | Severity | CWE | Component | Defect Summary | Remediation | Status |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| p8-001 | **High** | CWE-306 / CWE-862 | `bus.py`, `docker-compose.yml` | Unauthenticated Valkey job bus allowed privileged engine job injection (`gc`, `warm`, `remediate`). | Added `BUS_PASSWORD` (`--requirepass`), HMAC-SHA256 job envelope signing/verification, and `ALLOWED_JOB_TYPES` allowlist. | **Fixed** |
| p8-002 | **High** | CWE-918 | `gatekeeper/app/main.py` | `_acquire_oci_bearer_token()` fetched upstream-controlled `WWW-Authenticate` `realm` URL without `_validate_http_url()`. | Added `_validate_http_url()` + per-hop `ssrf_safe_get()` validation on `realm` token exchange. | **Fixed** |
| p8-003 | **High** | CWE-636 | `config.py`, `scanner.py` | `TRIVY_REQUIRED=false` default caused fail-open CVE gating when `trivy` binary was absent. | Defaulted `TRIVY_REQUIRED=true` (fail closed); explicit opt-out labels unscanned artifacts `UNSCANNED (...)` with warning log. | **Fixed** |
| p8-004 | **Medium** | CWE-770 | `gatekeeper/app/main.py` | Unauthenticated disk-walk and `verify_signatures=true` crypto amplification on `/catalog/vulnerabilities` and advisory feeds. | Gated `verify_signatures=true` with `require_admin_token()`, added O(1)-invalidated 15s TTL cache, and bounded advisory `limit <= 500`. | **Fixed** |
| p8-005 | **Medium** | CWE-353 / CWE-347 | `gatekeeper/app/main.py` | Homebrew HIT path served cached bottles without signature re-verification. | Added `_verify_homebrew_bottle_integrity()` verifying `.asc` and `.mldsa65` on both HIT branches (HTTP 403 on tamper). | **Fixed** |
| p8-006 | **Medium** | CWE-918 | `http_security.py`, `main.py`, `remediation.py`, `virtual_repo.py`, `discovery.py` | Six upstream fetch clients used `follow_redirects=True` without per-hop SSRF validation. | Switched to `follow_redirects=False` with shared per-hop SSRF-validated `ssrf_safe_get()` / `ssrf_safe_stream()`. | **Fixed** |
| p8-007 | **Medium** | CWE-1104 | `docker-compose.yml`, `config/truenas/docker-compose.yml` | Mutable `:latest` image tags in deployment manifests. | Pinned explicit version tags (`v0.2.0`, `1.7.0`) in both compose files. | **Fixed** |
| p8-008 | **Medium** | CWE-693 / CWE-770 | `config/truenas/docker-compose.yml` | TrueNAS compose omitted required admin token, strict Trivy/GPG defaults, and bind restriction. | Required `GATEKEEPER_ADMIN_TOKEN`, enabled `TRIVY_REQUIRED=true` and `GPG_ALLOW_AUTOGEN=false`, and defaulted bind to `127.0.0.1:8080`. | **Fixed** |
| p8-009 | **Low** | CWE-770 | `oss-gateway.conf`, `appliance-gateway.conf` | Missing `limit_req` on `/homebrew/` and `/bom/` locations. | Added `limit_req` zones across `/homebrew/`, `/bom/`, and remaining gateway routes in both configs. | **Fixed** |
| p8-010 | **Low** | CWE-770 | `gatekeeper/app/main.py` | Unbounded `scan_roots` list in `DiscoverRequest` / `WarmRequest`. | Capped `scan_roots` (`max_length=20`), bounded `max_projects` (`1..200`), and enforced `WORKSPACE_SCAN_ROOTS` containment. | **Fixed** |
| p8-011 | **Low** | CWE-321 / CWE-311 | `signer.py`, `config.py` | GPG signing key silently auto-generated with `%no-protection` when unprovisioned. | Added `GPG_ALLOW_AUTOGEN` guard (`false` in prod manifests), passphrase-protected autogen support, and loud warning log. | **Fixed** |
---

## Follow-Up Security Posture Re-Review & Remediation (2026-12-16)

- **Assessment Date**: 2026-12-16
- **Methodology**: Fresh Bandit, Semgrep (`p/security-audit`, `p/owasp-top-ten`, `p/secrets`, `p/cwe-top-25`), `pip-audit`, Trivy 0.77.0 filesystem scan, manual source review, CI/CD governance audit vs OKF policies
- **Architectural Record**: [SecADR-0023](docs/adr/0023-security-posture-re-review-bus-signing-and-governance-alignment.md)
- **Result**: All 24 previously remediated defects verified still fixed; **7 new findings** (`3 Medium`, `3 Low`, `1 Info`) identified and **all remediated** (`F-1`..`F-7`, plus `T-1` stale-test alignment).

| ID | Severity | Component | Defect Summary | Remediation | Status |
| :--- | :--- | :--- | :--- | :--- | :--- |
| F-1 | **Medium** | `docker-compose.yml`, `bus.py` | `BUS_SIGNING_KEY` defaulted empty; HMAC job-envelope verification silently disabled. | Compose hard-fails (`:?`) for frontend & engine; loud `SECURITY WARNING` when bus constructed without a signing key. | **Fixed** |
| F-2 | **Medium** | `.env`, `.env.example` | Bus credentials undocumented; `.env.example` shipped `TRIVY_REQUIRED=false`. | Added `BUS_PASSWORD`/`BUS_SIGNING_KEY` to both templates; `.env.example` now defaults `TRIVY_REQUIRED=true`. | **Fixed** |
| F-3 | **Medium** | `.github/dependabot.yml` | Cooldown missing/deviating from OKF §5 (7-day all ecosystems). | `cooldown: default-days: 7` on all four ecosystems. | **Fixed** |
| F-4 | **Medium** | `.github/workflows/security-governance.yml` | Missing Trivy, ADR gate, `p/secrets`/`p/cwe-top-25`; unpinned scanners. | Added SHA-pinned Trivy fs job + SARIF upload, PR-only ADR Gatekeeper (`scripts/adr_gate.py`), extra rulesets, pinned scanners. | **Fixed** |
| F-5 | **Low** | repo root | Stray `nul` device-name file broke `git add -A`. | Deleted via `\\?\` extended path. | **Fixed** |
| F-6 | **Low** | `.gitignore` | Audit/runtime artifacts (PoCs, test keys, transcripts) stageable by `git add -A`. | Ignored `security-scan/`, `piolium/*` (except `piolium/semgrep-rules/`), `.vscode/`, `.trivy-cache/`. | **Fixed** |
| F-7 | **Info** | 7 app modules | 25 Bandit LOW findings (B107/B110/B112/B404/B603/B607). | Triaged each site; justified `# nosec` annotations. Bandit: **0 findings**. | **Fixed** |
| T-1 | **Low** | `gatekeeper/tests/test_gatekeeper.py` | Stale tests called `/audit/provenance` without admin token (403). | Tests now send `X-Gatekeeper-Token`, aligned with SEC-11/p8-004. | **Fixed** |

### Verification Status

- **Test Suite** (with `trivy` on PATH): **51 passed, 1 failed** — sole failure requires a live Harbor instance + upstream network (confirmed pre-existing via `git stash` comparison).
- **Bandit SAST**: **0 findings** (was 25 LOW).
- **Semgrep SAST** (4 rulesets, `--error --severity ERROR`): **0 findings**.
- **Trivy 0.77.0 fs scan** (HIGH/CRITICAL, ignore-unfixed): **0 dependency vulnerabilities**; one local-only secret in gitignored `mtls-pki/client.key` (dev mTLS key, never committed).
- **`pip-audit`**: 0 CVEs in direct dependencies.
