# ADR 0014: Kubernetes Multi-Microservice, Zonal HA & Multi-Region Scalable Architecture

- **Status:** Accepted
- **Date:** 2026-11-27
- **Version:** 2.0.0

## Context and Problem Statement

In v1.x (`ADR-0004`), `trusted-oss-harbor` decoupled HTTP serving (`oss-frontend`) from background remediation (`oss-engine`) using a single-node Valkey instance and shared host filesystem storage (`OSS_DATA_ROOT`). While effective for single-node Docker Compose and TrueNAS SCALE NAS appliances, running at Kubernetes cluster scale across multiple Availability Zones (AZs) and Regions exposed five architectural bottlenecks:

1. **Blast Radius & Key Exposure**: `oss-frontend` and `oss-engine` both held direct read/write access to RSA-3072 GPG, NIST FIPS 204 ML-DSA-65, and Provenance HMAC-SHA384 private keys alongside external upstream internet access and untrusted archive unpacking.
2. **In-Memory Single-Pod State & Locking**: Per-artifact pull-through locks (`asyncio.Lock`) and `JIT_PROMOTION_JOBS` existed only in process memory, causing duplicate upstream fetches or `404` status polls across horizontally scaled pods.
3. **Single-Node Bus & Duplicate Schedulers**: A single `valkey` instance lacked Sentinel failover and stalled-message recovery (`XAUTOCLAIM` / DLQ), while scaling `oss-engine` replicas would trigger duplicate hourly CVE rescans and daily digests.
4. **Local POSIX Non-Atomic Contention**: `atomic_promote_artifact()` used `.tmp.<pid>` filenames (all K8s containers run as `PID 1`), and JSONL audit appends lacked advisory file locks (`fcntl.flock`).
5. **Cross-AZ & Multi-Region Storage Limits**: ReadWriteMany (RWX) POSIX mounts do not span cloud regions, preventing active-active regional scaling.

## Decision

We upgrade `trusted-oss-harbor` to **v2.0.0** by decomposing Gatekeeper into **five independently scalable, least-privilege Kubernetes microservices** while preserving **100% single-container all-in-one compatibility (`GATEKEEPER_ROLE=all`)** and supporting **both** a role-activated unified image (`ghcr.io/jsoehner/trusted-oss-gatekeeper:2.0.0`) and optional minimal per-role images (`gatekeeper/Dockerfile`):

1. **Single-Container Mode (`GATEKEEPER_ROLE=all`, default)**: The unified container (`Dockerfile` + `scripts/nas_entrypoint.sh`) boots `Nginx + ClamAV + freshclam + Gatekeeper` via `supervisord`, behaving identically to v1.7.0 for single-node Docker / TrueNAS SCALE deployments.
2. **Role-Activated Unified Image vs. Dedicated Images**: Setting `GATEKEEPER_ROLE` to `proxy`, `scanner`, `signer`, `worker`, or `scheduler` inside the same unified container skips `supervisord`/`freshclam`/root `chown` and launches only that microservice under Kubernetes `restricted` Pod Security Standard. Teams may alternatively build minimal per-role images from `gatekeeper/Dockerfile` (`make build-microservices`).

1. **`gatekeeper-proxy` (`GATEKEEPER_ROLE=proxy`)**: Stateless HTTP/OCI/Maven/PyPI/BOM gateway (`PreferClose` zone-local routing, HPA, PDB). Holds zero private signing keys; fetches public keys from `gatekeeper-signer` for local read-time verification.
2. **`gatekeeper-scanner` (`GATEKEEPER_ROLE=scanner`)**: CPU/memory-isolated scanning microservice running Zip-Slip/DoS archive guards, ClamAV `INSTREAM`, Trivy/OSV CVE gates, and CycloneDX 1.6 SBOM/CBOM generation. Holds zero private keys.
3. **`gatekeeper-signer` (`GATEKEEPER_ROLE=signer`)**: Dedicated **Zero-Egress Cryptographic Signing Enclave** (`NetworkPolicy` `egress: []`) holding exclusive access to RSA-3072 GPG, ML-DSA-65, and HMAC-SHA384 keys, with `GNUPG_EPHEMERAL_COPY=true` for lock-free horizontal scaling over read-only Secret keyrings.
4. **`gatekeeper-worker` (`GATEKEEPER_ROLE=worker`, `SCHEDULER_ENABLED=false`)**: Horizontally scalable Valkey Streams consumer (`XREADGROUP`, `XAUTOCLAIM` orphan recovery, Dead-Letter Stream `trusted_oss:jobs:dlq`) scaled via CPU HPA or KEDA stream lag.
5. **`gatekeeper-scheduler` (`GATEKEEPER_ROLE=scheduler`)**: Runs either as Valkey-lease **Leader-Elected Deployment** (`DistributedLeaderElector`) or **Kubernetes `CronJob`s** (`--once rescan|gc|digest`).

### Zonal HA & Multi-Region Active-Active Mechanisms

- **Distributed Coordination (`gatekeeper/app/coordination.py`)**: Valkey `SET NX PX` + atomic Lua compare-and-delete locks (`LockManager`), leader leases (`DistributedLeaderElector`), and cross-pod JIT state (`DistributedStateStore`).
- **Pluggable S3 Object Storage (`gatekeeper/app/object_store.py`)**: Pure-Python AWS SigV4 `S3ObjectStore` with L1 local pod hydration and L2 S3 Cross-Region Replication (CRR), enabling active-active multi-region clusters without cross-region NFS.
- **Zonal & Regional Kubernetes Primitives (`deploy/helm/trusted-oss-harbor/`, `deploy/kustomize/`)**: `topologySpreadConstraints` (`topology.kubernetes.io/zone`), zone-aware `trafficDistribution: PreferClose`, `PodDisruptionBudget`s, HPA/KEDA, `restricted` Pod Security Standard (`readOnlyRootFilesystem: true`, `runAsNonRoot: true`, `drop: ["ALL"]`), graceful shutdown draining, and `/startupz`, `/readyz`, `/healthz`, `/metrics` probes.

```mermaid
flowchart TB
    Clients["CI / Maven / uv / ORAS"] --> Ingress["Global DNS / Regional Ingress (TLS 1.3 + mTLS)"]
    Ingress --> Proxy["gatekeeper-proxy (HPA + PDB + PreferClose)"]
    Proxy -->|"X-Internal-Service-Token"| Scanner["gatekeeper-scanner (HPA + PDB)"]
    Scanner --> ClamAV["clamav Pool (Zone-Local)"]
    Proxy -->|"Zero-Egress Enclave"| Signer["gatekeeper-signer (Ephemeral GPG + ML-DSA-65 + HMAC)"]
    Proxy <-->|"SET NX Locks / Streams"| Valkey["Valkey 3-AZ Sentinel HA"]
    Scheduler["gatekeeper-scheduler (Leader-Elected / CronJob)"] -->|"XADD"| Valkey
    Valkey -->|"XREADGROUP / XAUTOCLAIM"| Worker["gatekeeper-worker (KEDA / HPA)"]
    Worker --> Scanner
    Worker --> Signer
    Proxy <-->|"L1 Cache + L2 CRR"| S3[("S3 Object Store / RWX PVC")]
    Worker --> S3
```

## Consequences

- **Positive**:
  - Private cryptographic keys are isolated inside a zero-egress enclave (`gatekeeper-signer`) that cannot be reached externally or exfiltrate secrets over the network.
  - Every tier scales independently across Availability Zones (`scanner` scales on archive CPU; `proxy` scales on read traffic; `worker` scales on Valkey stream lag).
  - Active-active multi-region clusters hydrate signed artifacts directly from S3 CRR without cross-region POSIX mounts.
- **Negative / Trade-offs**:
  - Multi-microservice mode requires `INTERNAL_SERVICE_TOKEN` and Valkey Sentinel (3 pods) in production clusters.
  - Read-only `proxy` / `worker` deployments rely on `gatekeeper-signer` availability during cache misses (existing cached reads remain available via synced public keys).
