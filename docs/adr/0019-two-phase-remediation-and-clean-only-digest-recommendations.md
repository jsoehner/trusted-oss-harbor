# ADR-0019: Two-Phase Remediation Quarantine & CLEAN-Only Digest/Advisory Recommendations

- **Status:** Accepted
- **Date:** 2026-12-14
- **Context:** Daily Digest (`gatekeeper/app/notifications.py`), Vulnerability Advisories (`gatekeeper/app/advisories.py`), Remediation Sweep (`gatekeeper/app/main.py`) — Backported from `trusted-oss-k8s` ADR-0018

## Context

When multiple cached versions of the same package share a vulnerable transitive dependency (for example, `pypi:starlette@1.9.0` and `pypi:starlette@1.10.0` both pulling in a vulnerable `anyio < 4.14.2` release), two compounding issues caused circular upgrade recommendations in the Daily Digest (`1.9.0` recommending `✓ 1.10.0` while `1.10.0` recommended `✓ 1.9.0`):

1. **Concurrent remediation race condition**: During `remediate_vulnerable_components()`, targets were scanned concurrently via `asyncio.gather()` and immediately called `_try_upgrade_component()` before sibling vulnerable versions were moved out of trusted storage into quarantine. When `starlette@1.9.0` attempted to upgrade to `1.10.0` (and vice versa), `ensure_pypi_artifact_cached()` observed the sibling wheel still on disk and returned an immediate cache hit without rescanning, persisting mutual `superseded_by` pointers in `.quarantine.json`.
2. **Unfiltered `superseded_by` trust in digest & advisory views**: `_build_vulnerable_upgrade_rows()` in `gatekeeper/app/notifications.py` and `build_vulnerability_advisories()` in `gatekeeper/app/advisories.py` trusted persisted `superseded_by` values without verifying that the recommended version was currently `CLEAN` and not present in the quarantined/vulnerable set of the same snapshot.

## Decision

1. **Two-Phase Remediation in `remediate_vulnerable_components()`**:
   - **Phase 1 (Scan & Quarantine):** Scan all cached targets concurrently and immediately move every vulnerable artifact (and its sidecars) into quarantine, recording all newly vulnerable `(ecosystem, component) -> version` entries.
   - **Phase 2 (Upgrade Resolution):** After `asyncio.gather()` completes, build the complete exclusion set of all known-quarantined and sweep-vulnerable versions per `(ecosystem, component)`. Invoke `_try_upgrade_component(..., excluded_versions=...)` at most once per affected component, preventing both stale cache-hit cross-recommendations and redundant upstream fetches.
2. **CLEAN-Only Snapshot Filtering in Digest & Advisories**:
   - `_build_vulnerable_upgrade_rows()` collects all `blocked` `(ecosystem, component, version)` tuples (quarantined or non-`CLEAN` components) and only accepts a `superseded_by` or fallback recommendation if it is strictly `CLEAN` in the current snapshot and not in `blocked`. Otherwise it renders `None cached yet`.
   - `build_vulnerability_advisories()` strips any `superseded_by` value that matches the current version or appears in the quarantined/non-`CLEAN` set.

## Architecture Flow

```mermaid
flowchart TD
    A["Scheduled / On-Demand Remediation Sweep"] --> B["Phase 1: Concurrent Scan (asyncio.gather)"]
    B --> C{"CVSS >= Threshold?"}
    C -- "No (CLEAN)" --> D["Keep in Trusted Cache"]
    C -- "Yes (VULNERABLE)" --> E["Quarantine Artifact & Sidecars Immediately"]
    E --> F["Record (eco, component, version) in sweep_vulnerable_versions"]
    F --> G["Phase 2: After All Targets Finish"]
    G --> H["Union Persisted Quarantine + Sweep Vulnerable Versions"]
    H --> I["_try_upgrade_component(excluded_versions=blocked)"]
    I --> J{"Clean Upstream Version Found?"}
    J -- "Yes" --> K["Cache, Sign & Set superseded_by in .quarantine.json"]
    J -- "No" --> L["Leave superseded_by Empty"]

    M["Daily Digest / Advisories Snapshot"] --> N["Build blocked set (QUARANTINED + non-CLEAN)"]
    N --> O["Filter superseded_by & latest_tags against CLEAN set"]
    O --> P{"Valid CLEAN Candidate?"}
    P -- "Yes" --> Q["Display Green Pill (✓ version)"]
    P -- "No" --> R["Display 'None cached yet'"]
```

## Consequences

- **Positive:** Circular upgrade recommendations (`1.9.0 <-> 1.10.0`) are eliminated both at write-time (remediation) and read-time (digest and advisories, including pre-existing `.quarantine.json` files on disk).
- **Positive:** Maintains architectural and behavioral parity with `trusted-oss-k8s` (`okf:trusted_oss_k8s_v2_microservices_and_workspace_standard`).
- **Trade-off:** When all cached versions of a package share a transitive vulnerability (e.g., `anyio < 4.14.2` under `starlette`), the digest accurately displays `None cached yet` until a clean upstream release or transitive override resolves the underlying advisory.
