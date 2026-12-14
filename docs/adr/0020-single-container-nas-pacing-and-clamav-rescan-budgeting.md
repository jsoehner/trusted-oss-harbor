# ADR-0020: Single-Container NAS Resource Pacing, O(N) Scan-Report Backfill & ClamAV Rescan Budgeting

- **Status**: Accepted
- **Date**: 2026-12-14
- **Context**: `trusted-oss-harbor` (Single-Container TrueNAS SCALE / Low-Power Celeron NAS Appliance) vs. `trusted-oss-k8s` (Horizontally Scalable Multi-Pod Microservices)

## Context & Problem Statement

In Kubernetes (`trusted-oss-k8s`), the Gatekeeper frontend, engine worker, ClamAV scanner, and Valkey bus run as separate pods with independent CPU/memory requests, limits, and horizontal pod autoscaling. By contrast, the single-container NAS appliance (`ghcr.io/jsoehner/trusted-oss-gatekeeper:latest` deployed on TrueNAS SCALE via `config/truenas/docker-compose.yml`) co-locates **`clamd`, `freshclam`, `uvicorn`/FastAPI, and `nginx`** under `supervisord` on low-core-count NAS CPUs (such as Intel Celeron).

After introducing SBOM-driven vulnerability drift scanning, ClamAV DB-version rescanning, and idle-time retroactive scan-report backfill ([ADR 0018](0018-sbom-driven-vulnerability-drift-and-oci-scan-report-referrers.md)), four compounding behaviors caused severe CPU, RAM, and ZFS I/O spikes on single-container NAS hosts:

1. **O(N²) Idle Scan-Report Backfill**: `backfill_missing_scan_reports()` walked all ecosystems with `rglob("*")` and then invoked `remediate_vulnerable_components(comp_filters=[component])` once per item (up to 25 items every 15 seconds), causing up to **25 full directory walks and 25 full `provenance.jsonl` parses per 15-second poll**.
2. **Repeated Hourly ClamAV Rescans on Deferred Pre-Upgrade Artifacts**: When `_hourly_cve_rescan_loop()` ran with `defer_missing_reports=True`, pre-upgrade artifacts lacking `.scan-report.cdx.json` still triggered `CLAMAV_DB_RESCAN` every hour without persisting the updated ClamAV DB version.
3. **Unbounded ClamAV Reload & Full-Cache Rescan Storms**: `freshclam.conf` checked hourly (`Checks 24`) and `clamd.conf` defaulted to `ConcurrentDatabaseReload yes` + `MaxThreads 12`, briefly doubling `clamd` RAM (~1.3 GB → ~2.6 GB) on every signature update and immediately streaming 100% of cached artifacts through `clamd` at concurrency 4.
4. **Event-Loop Blocking on Synchronous Crypto/Archive Work**: `inspect_archive_safety()`, `compute_digests()`, and `write_and_sign_scan_report()` (GPG + ML-DSA-65 signing) executed synchronously on the asyncio event loop, starving live HTTP pull-through requests on 2-core CPUs.

## Decision

Keep full-throughput defaults (`0` = unlimited / `0.0s` delay) for multi-core and Kubernetes deployments while introducing **O(N) backfill, event-loop offloading, budgeted ClamAV trickle rescanning, and NAS-tuned defaults** for single-container appliances:

1. **O(N) Backfill Execution (`gatekeeper/app/main.py`)**:
   - `remediate_vulnerable_components()` accepts `explicit_targets`, `prov_index_override`, and `item_delay_seconds`.
   - `backfill_missing_scan_reports()` parses `provenance.jsonl` **once** per batch and passes each discovered target directly via `explicit_targets=[target]`, eliminating repeated `rglob("*")` walks and provenance re-parses.
   - `_idle_scan_report_backfill_loop()` backs off (`>= 300s`) if a batch makes zero progress (`created == 0 and quarantined == 0`).
2. **Deferred-Report ClamAV Skip & Trickle Budgeting (`gatekeeper/app/config.py`, `gatekeeper/app/main.py`)**:
   - Skip ClamAV DB-version rescans during hourly sweeps for pre-upgrade artifacts where `defer_missing_reports=True` and `prev_report is None` (delegated cleanly to idle backfill).
   - Add `CLAMAV_RESCAN_MAX_PER_SWEEP` (default `0` = unlimited; `25` on TrueNAS) to trickle ClamAV DB rescans across sweeps instead of storming the entire cache at once, reporting `clamav_rescan_deferred_count`.
   - Add `RESCAN_CONCURRENCY` (default `0` = fallback to `WARMUP_CONCURRENCY`; `1` on TrueNAS) and `RESCAN_ITEM_DELAY_SECONDS` (default `0.0`; `0.5` on TrueNAS).
3. **Non-Blocking Thread Offloading (`gatekeeper/app/scanner.py`, `gatekeeper/app/main.py`)**:
   - Offload `inspect_archive_safety()`, `compute_digests()`, `compute_file_sha256()`, and `write_and_sign_scan_report()` to worker threads via `asyncio.to_thread(...)`.
4. **Low-RAM / Low-CPU ClamAV & TrueNAS Compose Tuning**:
   - `config/clamav/clamd.conf`: `MaxThreads 4` and `ConcurrentDatabaseReload no` (cuts peak reload RAM in half).
   - `config/clamav/freshclam.conf`: `Checks 4` (every 6 hours instead of hourly).
   - `config/truenas/docker-compose.yml`: Add `deploy.resources.limits` (`cpus: "1.5"`, `memory: 2560M`) and single-concurrency/paced environment defaults.

```mermaid
flowchart TD
    A["Scheduled Sweep / Idle Backfill"] --> B{"Pre-Upgrade Missing Report & defer_missing_reports?"}
    B -->|"Yes"| C["Skip ClamAV Rescan in Sweep (Delegate to Idle Backfill)"]
    B -->|"No"| D{"ClamAV DB Advanced?"}
    D -->|"No"| E["SBOM PURL OSV/Trivy Drift Check Only"]
    D -->|"Yes"| F{"Under CLAMAV_RESCAN_MAX_PER_SWEEP Budget?"}
    F -->|"No"| G["Defer to Next Sweep (clamav_rescan_deferred_count++)"]
    F -->|"Yes"| H["Offload Archive Check (asyncio.to_thread) + clamd INSTREAM"]
    H --> E
    E --> I["Offload SHA Digests + Dual GPG/ML-DSA-65 Sign (asyncio.to_thread)"]
    I --> J["Pace with RESCAN_ITEM_DELAY_SECONDS"]
```

## Consequences

- **Positive**:
  - Eliminates sustained CPU saturation and ZFS metadata thrashing on Celeron/TrueNAS single-container hosts while preserving 100% of ClamAV, OSV/Trivy, and dual GPG/ML-DSA-65 security controls.
  - Cuts ClamAV signature-reload RAM spikes in half (`ConcurrentDatabaseReload no`) and spreads post-`freshclam` virus rescans smoothly across sweeps.
  - Keeps FastAPI/Nginx pull-through latency low by offloading archive decompression, hashing, and signing off the asyncio event loop.
  - Preserves backward compatibility and full-speed defaults for Kubernetes (`trusted-oss-k8s`) and multi-core servers.
- **Trade-offs**:
  - With `ConcurrentDatabaseReload no`, `clamd` briefly pauses accepting new scans for a few seconds while reloading definitions (tolerated by `ReadTimeout 300` and `CommandReadTimeout 30`).
  - With `CLAMAV_RESCAN_MAX_PER_SWEEP=25` and `CVE_RESCAN_INTERVAL_SECONDS=21600`, a very large cache takes multiple sweeps to complete a full virus-DB re-verification after a `freshclam` update, trading immediate burst scanning for steady NAS responsiveness.
