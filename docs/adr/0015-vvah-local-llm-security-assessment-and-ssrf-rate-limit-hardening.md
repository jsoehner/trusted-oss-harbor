# SecADR-0015: Local-LLM Agentic SAST Assessment (VVAH) & Defense-in-Depth SSRF / Gateway Hardening

- **Status**: Accepted
- **Date**: 2026-12-06
- **Security Classification**: Internal
- **Decision Makers**: Security Governance & Platform Engineering
- **Consulted / Informed**: DevSecOps, Supply Chain Owners
- **Supersedes**: None (extends [SecADR-0011](0011-security-assessment-remediation-and-governance.md) and [ADR 0002](0002-gatekeeper-security-hardening-and-fail-closed-controls.md))

---

## 1. Context and Problem Statement

An independent detection-only (`S0–S9`) agentic SAST assessment was executed against `trusted-oss-harbor` using the **Visa Vulnerability Agentic Harness (`vvaharness 1.6.0`)** routed 100% locally to a `llama.cpp` OpenAI-compatible server (`gemma-4-12b-it-Q6_K`, single-slot concurrency).

The scan built a 11-threat STRIDE/OWASP threat model (`T1–T11`), completed deep-dive analysis on all 11 threat units (`4,611` Python LOC + `config/nginx/appliance-gateway.conf`), and confirmed **0 exploitable true positives** (`0` SARIF results, `0` exploit chains). One deterministic candidate finding (`gatekeeper/app/notifications.py:436`, `detector-html-string-concat`) was adversarially verified as a **false positive (9/10 confidence)** because `hours` is an integer derived from `DIGEST_INTERVAL_SECONDS`.

However, code inspection of the threat-model entries marked `controls: none` and the scan diagnostics identified three defense-in-depth hardening opportunities:

1. **Upstream Download SSRF & Redirect Surface (`T8`, CWE-918)**: `_validate_http_url()` in `gatekeeper/app/main.py` only validated `http`/`https` schemes and non-empty `netloc`, and `_stream_download_to_file()` used `httpx.AsyncClient(follow_redirects=True)`. A poisoned upstream PEP 503/691 index response or malicious HTTP 30x redirect could steer Gatekeeper toward internal/LAN or cloud metadata (`169.254.169.254`) endpoints.
2. **Unapplied Nginx Pull Rate-Limit Zone (`T1`, `T5`, CWE-770)**: `config/nginx/appliance-gateway.conf` declared `limit_req_zone ... zone=gatekeeper_pull:10m rate=30r/s;` but never applied it to any `location` block; `/maven/`, `/pypi/`, `/v2/`, `/bom/`, `/keys/`, `/audit/`, `/oci/`, and `/jobs` lacked `limit_req` enforcement.
3. **Static-Detector HTML Concatenation Hygiene (`T9`)**: `gatekeeper/app/notifications.py` assembled the activity section via `+ "".join(ev_rows)` adjacent to an interpolated `{hours}` header, triggering deterministic `detector-html-string-concat` noise during SAST runs.

### 1.1 Threat & Vulnerability Context
- **Threat Vectors (STRIDE)**: Server-Side Request Forgery (Information Disclosure / Tampering), Denial of Service, and SAST signal-to-noise degradation.
- **Compliance Traceability**: OWASP Top 10 (A04, A05, A10), CWE-918, CWE-770, SOC2 CC6.6 / CC7.2.

---

## 2. Decision Outcome

We hardened the three defense-in-depth surfaces in-place and added dedicated regression tests:

1. **SSRF Host Allowlist, Non-Global IP Blocking & Per-Hop Redirect Validation (`gatekeeper/app/main.py`)**:
   - Added `_allowed_upstream_hosts(settings)` to derive the allowed host set strictly from operator-configured `UPSTREAM_MAVEN_URL`, `UPSTREAM_PYPI_SIMPLE_URL`, `UPSTREAM_CHAINGUARD_URL`, and their known CDN companions (`files.pythonhosted.org`, Maven Central hosts).
   - Hardened `_validate_http_url()` to reject embedded URL credentials, untrusted hosts, `localhost`/`.local` hostnames, non-global IP literals (`private`, `loopback`, `link-local`, `multicast`, `reserved`, `unspecified`), and hostnames resolving via DNS to non-global IPs (while continuing to permit explicitly configured internal mirrors and local test upstreams).
   - Updated `_stream_download_to_file()` and both upstream download callers (`ensure_maven_artifact_cached`, `ensure_pypi_artifact_cached`) to disable blind `follow_redirects=True` and instead validate every HTTP `301`/`302`/`303`/`307`/`308` `Location` hop (up to `max_redirects=5`) via `_validate_http_url()`.
2. **Nginx Appliance Gateway Rate Limiting (`config/nginx/appliance-gateway.conf`)**:
   - Applied `limit_req zone=gatekeeper_pull burst=60 nodelay;` to `/keys/`, `/audit/`, `/maven/trusted/`, `/maven/virtual/`, `/pypi/trusted/`, `/pypi/virtual/`, `/v2/`, and `/bom/`.
   - Applied `limit_req zone=gatekeeper_admin burst=5 nodelay;` to `/oci/` and `/jobs` (matching `/catalog/` and `/ingest/`).
3. **Notification HTML Escaping Hygiene (`gatekeeper/app/notifications.py`)**:
   - Explicitly normalized `safe_hours = html.escape(str(int(hours)))` and eliminated `+ "".join(ev_rows)` string concatenation in `render_daily_digest_html()`.

### 2.1 Trade-offs & Negative Consequences
- **Explicit Upstream Configuration Required**: If an operator points Maven or PyPI upstreams to a custom mirror that redirects to a separate CDN hostname not listed in `UPSTREAM_MAVEN_URL` / `UPSTREAM_PYPI_SIMPLE_URL`, that CDN host must be added to the upstream setting; otherwise `_validate_http_url()` will fail closed.
- **Burst Throttling on High-Concurrency Pulls**: Applying `zone=gatekeeper_pull` (`30r/s`, `burst=60 nodelay`) protects the NAS appliance from request floods, though very large parallel CI fan-outs against a single IP could see HTTP `503` if sustained above `30r/s`.

---

## 3. Residual Risk & Compensating Controls

- **Residual Risk**: VVAH's threat-driven decomposition scanned the core Python Gatekeeper application and Nginx gateway (`7` files, `38.6%` of Python LOC) but did not assign deep-dive units to auxiliary shell/PowerShell operational scripts (`scripts/`, `config/pfsense/`, `mtls-pki/`).
- **Compensating Controls**: Auxiliary scripts are covered by CI governance workflows (`.github/workflows/security-governance.yml` running Gitleaks, Bandit, Semgrep, and `pip-audit`), and WAN ingress remains isolated behind pfSense GitHub-only CIDR filtering and HAProxy mTLS ([ADR 0007](0007-pfsense-github-mtls-and-opt-in-cache-routing.md)).

---

## 4. Verification

- `python -m py_compile gatekeeper/app/main.py gatekeeper/app/notifications.py gatekeeper/tests/test_security_assessment_fixes.py`
- `pytest gatekeeper/tests/test_security_assessment_fixes.py` — 13 passed, including:
  - `test_validate_http_url_blocks_ssrf_and_untrusted_hosts`
  - `test_stream_download_blocks_ssrf_redirect`
  - `test_nginx_gateway_applies_pull_and_admin_rate_limits`
- `pytest gatekeeper/tests/test_virtual_and_warmup.py` — all functional virtual-repo, warmup, and digest tests passing (0 regressions).
