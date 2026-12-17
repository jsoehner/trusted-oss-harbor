# SecADR 0023: Security Posture Re-Review — Bus Signing Fail-Closed, Governance Alignment & Audit Artifact Hygiene

- **Status**: Accepted
- **Date**: 2026-12-16
- **Deciders**: Platform Security & Maintainers (`jsoehner`)
- **Supersedes / Extends**: [SecADR-0011](0011-security-assessment-remediation-and-governance.md), [SecADR-0015](0015-vvah-local-llm-security-assessment-and-ssrf-rate-limit-hardening.md), [SecADR-0022](0022-piolium-balanced-security-assessment-remediation.md)

## Context

A fresh security posture re-review (fresh Bandit, Semgrep, `pip-audit`, Trivy 0.77.0 filesystem scan, manual source review, and CI/CD governance audit against the organizational OKF policies) confirmed that all 24 previously remediated defects (SEC-01..13, SEC-14..16, p8-001..011) remain fixed: 25/25 security regression tests pass, 0 Medium/High Bandit findings, 0 ERROR Semgrep findings, and 0 `pip-audit` CVEs. The review surfaced **7 new findings**:

1. **F-1 (Medium) — `BUS_SIGNING_KEY` silently optional**: `docker-compose.yml` defaulted `BUS_SIGNING_KEY` to empty and `ValkeyJobBus._verify_envelope()` returned `True` when no signing key was set, silently disabling the HMAC-SHA256 job-envelope layer introduced by p8-001.
2. **F-2 (Medium) — env templates missing bus credentials**: neither `.env` nor `.env.example` documented `BUS_PASSWORD` / `BUS_SIGNING_KEY`, even though compose hard-fails (`:?`) without them.
3. **F-3 (Medium) — Dependabot cooldown deviation**: OKF `github_actions_security_governance_standard` §5 requires `cooldown: default-days: 7` on **all** package ecosystems; the repo had pip=4 and no cooldown on github-actions/docker/docker-compose.
4. **F-4 (Medium) — governance workflow incomplete vs OKF §1**: `security-governance.yml` lacked the mandated Trivy filesystem scan, ADR Gatekeeper enforcement, `p/secrets` + `p/cwe-top-25` Semgrep rulesets, and installed scanners unpinned.
5. **F-5 (Low) — stray `nul` artifact**: a Windows reserved-device-name file broke `git add -A` (`short read while indexing nul`).
6. **F-6 (Low) — untracked audit artifacts not ignored**: `piolium/` runtime trees (including test private keys under `data/`), `security-scan/`, and `.vscode/` were untracked-but-not-ignored, so `git add -A` would stage PoCs, transcripts, and key material.
7. **F-7 (Info) — 25 Bandit LOW findings**: `B107/B110/B112/B404/B603/B607` across `signer.py`, `bom_generator.py`, `crypto_risk.py`, `discovery.py`, `main.py`, `remediation.py`, `virtual_repo.py` — all triaged as intentional patterns.

Additionally, two stale tests in `test_gatekeeper.py` called `/audit/provenance` without the admin token that SEC-11/p8-004 hardening now requires (403), contradicting the hardened behavior.

## Decision

We remediate all findings with fail-closed defaults and align CI/CD governance with the OKF standard:

```mermaid
flowchart TD
    Dev["Developer / CI"] -->|"git push / PR"| GH["GitHub Actions"]
    GH --> SG["security-governance.yml\n(sole authoritative workflow)"]
    SG --> GZ["Gitleaks secret scan\n(fetch-depth: 0)"]
    SG --> SAST["Bandit 1.9.4 + Semgrep 1.171.0\np/security-audit, p/owasp-top-ten,\np/secrets, p/cwe-top-25\n(--error --severity ERROR)"]
    SG --> TV["Trivy 0.33.1 fs scan\nHIGH,CRITICAL ignore-unfixed\nSARIF -> Security Tab"]
    GH -->|"pull_request only"| ADR["adr_gate.py\nprotected paths require docs/adr/ change"]
    Dev -->|"compose up"| CMP["docker-compose.yml\nBUS_PASSWORD:? + BUS_SIGNING_KEY:?"]
    CMP --> BUS["oss-bus (Valkey --requirepass)"]
    BUS -->|"HMAC-SHA256 envelope\n(loud warning if key absent)"| ENG["oss-engine worker"]
    ADR -->|"fail closed"| PR["PR blocked until ADR updated"]
```

### Remediation Matrix

| ID | Severity | Component | Defect | Remediation | Status |
| :--- | :--- | :--- | :--- | :--- | :--- |
| F-1 | **Medium** | `docker-compose.yml`, `gatekeeper/app/bus.py` | `BUS_SIGNING_KEY` defaulted empty; HMAC verification silently disabled. | Compose now hard-fails (`${BUS_SIGNING_KEY:?...}`) for both frontend and engine; `ValkeyJobBus.__init__` logs a loud `SECURITY WARNING` when constructed without a signing key. | **Fixed** |
| F-2 | **Medium** | `.env`, `.env.example` | Bus credentials undocumented; `.env.example` shipped `TRIVY_REQUIRED=false`. | Added `BUS_PASSWORD` / `BUS_SIGNING_KEY` (randomly generated in `.env`, placeholders in `.env.example`); `.env.example` now defaults `TRIVY_REQUIRED=true`. | **Fixed** |
| F-3 | **Medium** | `.github/dependabot.yml` | Cooldown missing/deviating from OKF §5. | `cooldown: default-days: 7` on github-actions, docker, docker-compose, and pip. | **Fixed** |
| F-4 | **Medium** | `.github/workflows/security-governance.yml` | Missing Trivy, ADR gate, `p/secrets`/`p/cwe-top-25`; unpinned scanners. | Added SHA-pinned Trivy fs job (SARIF upload), PR-only ADR Gatekeeper job (`scripts/adr_gate.py`), `p/secrets` + `p/cwe-top-25` rulesets, pinned `bandit==1.9.4 pip-audit==2.10.1 semgrep==1.171.0`. | **Fixed** |
| F-5 | **Low** | repo root | Stray `nul` device-name file broke bulk staging. | Deleted via `\\?\` extended path. | **Fixed** |
| F-6 | **Low** | `.gitignore` | Audit/runtime artifacts stageable by `git add -A`. | Ignored `security-scan/`, `piolium/*` (except curated `piolium/semgrep-rules/`), `.vscode/`, `.trivy-cache/`. | **Fixed** |
| F-7 | **Info** | 7 app modules | 25 Bandit LOW findings. | Triaged each site; added justified `# nosec` annotations (B107/B110/B112/B404/B603/B607). Bandit now reports **0 findings**. | **Fixed** |
| T-1 | **Low** | `gatekeeper/tests/test_gatekeeper.py` | Two stale tests called `/audit/provenance` without the admin token (403). | Tests now send `X-Gatekeeper-Token`, aligning with SEC-11/p8-004 hardening. | **Fixed** |

### Verification

- `pytest gatekeeper/tests/` (with `c:\tools\trivy\trivy.exe` on PATH): **51 passed, 1 failed** — the sole failure (`test_operational_harbor_warms_spring_boot_collection_and_chainguard_before_teardown`) requires a live Harbor instance and upstream network access; confirmed pre-existing via `git stash` comparison.
- Bandit (`gatekeeper/app`): **0 findings** (was 25 LOW).
- Semgrep (`p/security-audit`, `p/owasp-top-ten`, `p/secrets`, `p/cwe-top-25`, `--error --severity ERROR`): **0 findings**.
- Trivy 0.77.0 fs scan (HIGH/CRITICAL, ignore-unfixed): **0 dependency vulnerabilities**; one local-only secret detection in gitignored `mtls-pki/client.key` (dev mTLS key, never committed).
- `py_compile` clean across all edited modules; all YAML manifests parse.
- `scripts/adr_gate.py` exercised against `origin/main`.

## Consequences

- **Positive**: Bus signing can no longer be silently disabled; governance workflow now matches OKF §1/§2/§4/§5 in full; audit artifacts (PoCs, key material, transcripts) are structurally unstageable; static-analysis signal is at zero.
- **Negative / accepted**: Compose deployments without `BUS_SIGNING_KEY` now fail to start (intentional fail-closed); operators must generate a signing key once (documented in FAQ). The ADR gate adds a PR check that requires an ADR update whenever protected paths change.
- **Operational**: `.env` now contains generated `BUS_PASSWORD` / `BUS_SIGNING_KEY` values; rotate them if this file is ever shared.

## References

- OKF: `github_actions_security_governance_standard` (single authoritative workflow, SHA pinning, injection prevention, non-root, 7-day cooldown)
- OKF: `enterprise_production_security_hardening_standard`
- [SecADR-0022](0022-piolium-balanced-security-assessment-remediation.md) — p8-001 job-bus hardening (extended here)
- [SECURITY_POSTURE.md](../SECURITY_POSTURE.md) — full findings matrix