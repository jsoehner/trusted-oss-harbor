# ADR-0017: Bounded OCI Blob Scan Concurrency & `HTTP 429 Retry-After` Backpressure

- **Status**: Accepted
- **Date**: 2026-12-11
- **Deciders**: Security Architecture & Platform Engineering
- **Extends**: [ADR-0016](0016-oci-virtual-pull-through-blob-proxy-and-media-type-fidelity.md)

---

## 1. Context

When `docker compose up` or `docker pull` requests multiple uncached container images concurrently against a single-container `trusted-oss-harbor` NAS appliance, Docker's containerd client opens 3+ parallel layer blob downloads per image. Because each cold blob miss runs upstream download, ClamAV `INSTREAM`, CVE gating, and dual GPG/ML-DSA-65 signing synchronously before returning HTTP response headers, CPU/scanner contention on large layers (~30–100 MB) can exceed containerd's ~60-second `ResponseHeaderTimeout` and abort the pull.

---

## 2. Decision

1. **Bounded Scan Semaphore (`MAX_CONCURRENT_OCI_BLOB_SCANS`, default `2`)**:
   - Cap concurrent cold-miss OCI blob download/scan/sign pipelines per Gatekeeper instance via an `asyncio.Semaphore` so ClamAV and CPU resources are never saturated during burst pulls.
2. **Single-Flight Background Warming + `HTTP 429 Retry-After` Backpressure (`OCI_BLOB_SYNC_WAIT_SECONDS=15`, `OCI_BLOB_RETRY_AFTER_SECONDS=5`)**:
   - Fast/small blobs completing within `OCI_BLOB_SYNC_WAIT_SECONDS` return `200 OK` (`X-Cache-Status: MISS`) immediately on the first request.
   - If the scan semaphore is already saturated (`X-Cache-Status: QUEUED`) or a large layer takes longer than `OCI_BLOB_SYNC_WAIT_SECONDS` (`X-Cache-Status: WARMING`), keep the single-flight background task running (`asyncio.shield`) and immediately return `HTTP 429 Too Many Requests` with `Retry-After: 5`.
   - Docker/containerd natively honors `429` + `Retry-After` with automatic backoff, retrying cleanly until the promoted blob is served at LAN speed (`200 OK`, `X-Cache-Status: HIT`).
   - Fail-closed errors (`HTTP 451` malware/CVE rejection, `HTTP 502` digest mismatch) are propagated on the next retry without promoting tampered or infected blobs.

---

## 3. Consequences

- **Positive**:
  - Eliminates `net/http: timeout awaiting response headers` during cold multi-image `docker compose up` pulls on single-container NAS appliances while keeping per-pod concurrency bounded in Kubernetes deployments.
  - Zero weakening of ClamAV, CVE, SHA-256, or GPG/ML-DSA-65 gates.
