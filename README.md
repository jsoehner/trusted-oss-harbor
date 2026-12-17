# Trusted OSS Supply Chain Platform (`trusted-oss-harbor`)

> **Build & Functional Verification**: Verified functional on `2026-11-20` by **Jeffs' Automated build and deploy agent** (44/44 unit & integration tests, Trusted OSS PyPI install, live browser & `curl` API checks) — see [`docs/BUILD_VERIFICATION.md`](docs/BUILD_VERIFICATION.md).

Self-hosted, containerized **Trusted Open-Source Software (OSS) Supply Chain Platform** combining **CNCF Harbor** (for OCI containers, Helm charts, and ORAS artifacts) with an automated **Quarantine $\rightarrow$ ClamAV Antivirus $\rightarrow$ Trivy/NVD Vulnerability Gate $\rightarrow$ GPG/Cosign Cryptographic Signer** for **Java (Maven)**, **Python (PyPI)**, and **macOS (Homebrew)** packages, designed to run behind a **pfSense** firewall backed by a **TrueNAS SCALE native ZFS dataset** (`/mnt/Pool1/trusted-oss-data`, with optional **TrueNAS iSCSI** block mount for external Linux hosts or **S3** object store).

---

## Architecture Overview

![Trusted OSS Harbor Unified Registry for AI Models, Software & Containers](docs/images/trusted-registry-unified-ecosystem-infographic.png)

![Trusted OSS Harbor Hardware & Data Flow Architecture](docs/images/trusted-oss-dataflow-hardware-infographic.png)

![Trusted OSS Harbor End-to-End Architecture Infographic](docs/images/trusted-oss-architecture-infographic.png)

![Trusted OSS Harbor Security Capabilities & Pluggable Service Map](docs/images/trusted-oss-security-capabilities-map.png)

![Trusted OSS Harbor Unified Software, Homebrew & Container Pipeline](docs/images/trusted-oss-verification-flow.png)

```mermaid
flowchart LR
    Client["Developer / CI Client / LAN Primer (06:00)"] -->|":443 mTLS (WAN) / :8080 (LAN)"| Edge["pfSense WAN Allowlist + HAProxy mTLS"]
    Edge --> Gateway["Nginx Gateway (Wolfi, rate-limited)"]
    Gateway -->|"/maven, /pypi, /v2, /bom, /jobs"| Frontend["oss-frontend (FastAPI, GATEKEEPER_ROLE=frontend)"]
    Frontend -->|"Cache HIT + BOM / OCI 1.1 Referrers"| Store["TrueNAS Native ZFS Trusted Store (.asc + .mldsa65 + .cdx.json)"]
    Frontend -->|"Enqueue warm / remediate / backfill_boms (202)"| Bus["oss-bus (Valkey Streams / InMemoryJobBus)"]
    Bus -->|"XREADGROUP (bounded concurrency)"| Engine["oss-engine (python -m app.worker)"]
    Engine -->|"Upstream Pull / Auto-Upgrade"| Upstream["Maven Central / PyPI / cgr.dev"]
    Upstream --> Quarantine["Quarantine + Archive/DoS Guard (250 MB)"]
    Quarantine --> ClamAV["ClamAV 1.5 (:3310 INSTREAM)"]
    ClamAV --> CVE["OSV / Trivy / NVD Gate (CVSS >= 7.0)"]
    CVE -->|"Clean"| BOM["CycloneDX 1.6 SBOM/CBOM Generator (VERIFIED_INERT)"]
    BOM --> Signer["Dual Signer (GPG RSA-3072 + ML-DSA-65 + SHA-384)"]
    CVE -->|"Infected or High/Crit CVE"| Reject["Quarantined / HTTP 451"]
    Signer -->|"Atomic Promote + HMAC-SHA384 Provenance"| Store
    Frontend & Engine -->|"stdout [CACHE] / [ENGINE] + activity.jsonl"| Digest["Daily HTML Digest (Graph OAuth2 / SMTP / SMS)"]
    Store --> VulnAPI["GET /catalog/vulnerabilities & POST /bom/batch"]
```

```mermaid
sequenceDiagram
    participant C as Client / CI / jsi-bom-actions
    participant Edge as pfSense HAProxy (mTLS)
    participant FE as oss-frontend (:8080)
    participant Bus as oss-bus (Valkey)
    participant Eng as oss-engine (Worker)
    participant S as Archive Guard + ClamAV + OSV/Trivy
    participant K as CycloneDX 1.6 + GPG/ML-DSA-65
    C->>Edge: GET /pypi/virtual/packages/pkg/pkg-1.0.whl (TLS 1.3 + Client Cert)
    Edge->>FE: Forward verified route
    alt Cache HIT
        FE-->>C: 200 OK (X-Cache-Status: HIT) + log [CACHE] HIT
    else Cache MISS (single-flight asyncio.Lock)
        FE->>S: Stream to quarantine -> Archive Guard -> ClamAV -> OSV/Trivy
        alt CVSS >= 7.0 or Malware or Zip-Slip
            FE-->>C: 451 Unavailable For Legal Reasons + log [CACHE] BLOCKED
        else Clean
            FE->>K: Generate .sbom/.cbom.cdx.json + Dual-sign (.asc + .mldsa65) & promote
            FE-->>C: 200 OK (X-Cache-Status: MISS) + log [CACHE] PROMOTED
        end
    end
    C->>FE: POST /bom/batch (PURLs) or GET /v2/{ns}/{repo}/referrers/{digest}
    FE-->>C: 200 OK (Dual-signed CycloneDX 1.6 SBOM/CBOM + detached .asc/.mldsa65)
    C->>FE: POST /catalog/remediate or /catalog/backfill-boms
    FE->>Bus: XADD trusted_oss:jobs:stream
    FE-->>C: 202 Accepted {job_id, status: "queued"}
    Eng->>Bus: XREADGROUP (bounded ENGINE_MAX_CONCURRENCY)
    Eng->>S: Hourly rescan & quarantine failing CVEs (90d TTL GC)
    Eng->>K: Fetch clean replacement, sign BOMs & tag 'latest'
    C->>FE: GET /jobs/{job_id} (--wait)
    FE-->>C: 200 OK {status: "completed"}
```

## Architecture Highlights

1. **Persistent Storage Mount (`OSS_DATA_ROOT`, live on TrueNAS `/mnt/Pool1/trusted-oss-data`)**:
   - `harbor/`: Harbor OCI blobs, PostgreSQL metadata, Redis cache, and job logs.
   - `packages/quarantine/`: Lightweight staging area for dynamically fetched upstream Maven/PyPI artifacts.
   - `packages/trusted-maven/` & `packages/trusted-pypi/`: Immutable, ClamAV-scanned, CVE-verified, and GPG-signed (`.asc`) package repositories (with `AUTO_PROMOTE_CLEAN_ARTIFACTS=true`).
   - `scanners/`: Persistent ClamAV virus definitions (`freshclam`), Trivy DB, and OWASP NVD H2 cache (`jsoehner/nvd-cache`).
   - `audit/provenance.jsonl`: Append-only cryptographic provenance log for every promoted component.
2. **Decoupled Frontend, Engine Worker & Valkey Message Bus (`oss-frontend`, `oss-engine`, `oss-bus`)**:
   - **Frontend (`oss-frontend`, `GATEKEEPER_ROLE=frontend`)**: Serves HTTP requests, artifact reads, `maven-metadata.xml`, PEP 503 indices, `/catalog/vulnerabilities`, and `/jobs/{job_id}` without blocking on heavy scans.
   - **Message Bus (`oss-bus`, `valkey/valkey:8-alpine`)**: Queues `remediate` and `warm` jobs via Redis/Valkey Streams (`BUS_URL=redis://oss-bus:6379/0`), with an automatic `InMemoryJobBus` fallback for single-container NAS appliance deployments (`GATEKEEPER_ROLE=all`).
   - **Engine Worker (`oss-engine`, `python -m app.worker`)**: Executes ClamAV/Trivy/OSV scans, hourly CVE rescans, auto-quarantine, `'latest'` tagging, and GPG/ML-DSA-65 signing with bounded concurrency (`ENGINE_MAX_CONCURRENCY=2`).
   - **Cryptographic Signing & Read-Time Verification**: Signs every promoted artifact with your **Trusted OSS GPG Key** (`.asc`) and **NIST FIPS 204 ML-DSA-65** (`.mldsa65`).
   - **Signed CycloneDX 1.6 SBOM/CBOM Attestations, OCI Layer Risk Posture & SBOM-Driven Drift Scan Reports ([ADR 0010](docs/adr/0010-signed-artifact-cbom-attestations-and-purl-batch-api.md), [ADR 0013](docs/adr/0013-oci-layer-cbom-risk-posture-and-oras-catalog-reporting.md), [ADR 0018](docs/adr/0018-sbom-driven-vulnerability-drift-and-oci-scan-report-referrers.md))**: Inspects PyPI/Maven/Homebrew archives and OCI container layers to emit dual-signed `.sbom.cdx.json`, `.cbom.cdx.json`, and `.scan-report.cdx.json` sidecars with Active vs. Passive crypto risk classification, X.509/JKS certificate auditing, SBOM-driven OSV/NVD/Trivy vulnerability drift tracking, and ClamAV `zVERSION` DB-version-gated malware rescanning. Exposes `trusted-oss.crypto.*` and `trusted-oss.scan.*` annotations on OCI 1.1 Referrers (`/v2/<ns>/<repo>/referrers/<digest>`), `GET /catalog/crypto-risk`, `GET /catalog/vulnerabilities`, `GET /bom/lookup`, `GET /bom/scan-report`, and `POST /bom/batch`.
3. **pfSense Edge Security (`config/pfsense/`)**:
   - Terminates TLS + Client Certificate Authentication (**mTLS**) at **pfSense HAProxy** and restricts WAN ingress to GitHub Actions IP ranges (`config/pfsense/update-github-cidrs.sh`).
4. **TrueNAS ZFS, iSCSI Block & Object Storage Roadmap (`docs/roadmap/truenas-iscsi-storage-roadmap.md`)**:
   - Production appliance runs directly on **TrueNAS SCALE** bound to native ZFS dataset `Pool1/trusted-oss-data` (`/mnt/Pool1/trusted-oss-data`, `LZ4`, `atime=OFF`, `500 GiB` `refquota`, daily 30-day ZFS snapshots).
   - Also includes [`scripts/setup_truenas_iscsi_mount.sh`](scripts/setup_truenas_iscsi_mount.sh) and [`docs/roadmap/truenas-iscsi-storage-roadmap.md`](docs/roadmap/truenas-iscsi-storage-roadmap.md) for external Linux Docker/Harbor hosts attaching a **TrueNAS iSCSI Zvol LUN** at `/mnt/truenas-iscsi-oss` (or configuring Harbor `storage_service.s3` against TrueNAS MinIO/S3).
5. **Chainguard Zero-CVE Containers (`jre` & `python`) + Shared Spring Boot Catalog Cache**:
   - **Harbor Chainguard Proxy Cache**: [`scripts/configure_harbor_projects.sh`](scripts/configure_harbor_projects.sh) provisions the `chainguard-cache` Proxy Cache project in Harbor backed by `https://cgr.dev`, and [`containers/chainguard-jre-python/Dockerfile`](containers/chainguard-jre-python/Dockerfile) demonstrates building a polyglot Spring Boot JRE + Python runtime from `${HARBOR_REGISTRY}/chainguard-cache/chainguard/jre:latest` and `${HARBOR_REGISTRY}/chainguard-cache/chainguard/python:latest`.
   - **Shared Spring Boot Component Collection**: [`config/catalog/trusted-seed-catalog.json`](config/catalog/trusted-seed-catalog.json) and the `POST /catalog/warm` / `GET /catalog/status` endpoints pre-warm, ClamAV-scan, and GPG-sign the core Spring Boot starters shared across `enterprise-command-center` and `spring-ai-blog-agent` (`spring-boot-starter-web`, `actuator`, `security`, `validation`, `data-jpa`, `amqp`, `test`, and `slf4j-api`).

---

## Quick Start

```bash
# 1. Copy and customize environment configuration (defaults to /home/jsoehner/trusted-oss-data)
cp .env.example .env

# 2. Initialize persistent storage, seed NVD cache from jsoehner/nvd-cache, and prepare Harbor
make bootstrap-harbor

# 3. Generate Trusted OSS GPG Signing Authority & export public key
make generate-keys

# 4. Launch ClamAV, Harbor Scanner Adapter, OSS Gatekeeper, and Unified Gateway
make up

# 5. Run the 5-stage automated verification & live Chainguard/Spring Boot cache suite
make verify-e2e

# 6. (Roadmap) Preview TrueNAS iSCSI external block storage mount & migration
make iscsi-roadmap-dryrun
```

---

## NAS Appliance Deployment (TrueNAS SCALE / Synology / Unraid)

To run the entire platform as a 24/7 self-contained appliance on your NAS without maintaining multiple daemon containers:

### 1. Pull the Published Image
```bash
docker pull ghcr.io/jsoehner/trusted-oss-gatekeeper:latest
```

### 2. Run via Docker CLI on your NAS
```bash
# Generate a strong admin token first: openssl rand -hex 32
docker run -d \
  --name trusted-oss-gatekeeper \
  --restart unless-stopped \
  -p 8080:8080 \
  -v /mnt/tank/trusted-oss-data:/data \
  -e CVSS_FAIL_THRESHOLD=7.0 \
  -e AUTO_PROMOTE_CLEAN_ARTIFACTS=true \
  -e GATEKEEPER_ADMIN_TOKEN="<your-generated-token>" \
  ghcr.io/jsoehner/trusted-oss-gatekeeper:latest
```

### 3. Or Deploy via Docker Compose on your NAS
```yaml
services:
  trusted-oss-gatekeeper:
    image: ghcr.io/jsoehner/trusted-oss-gatekeeper:latest
    container_name: trusted-oss-gatekeeper
    restart: unless-stopped
    ports:
      - "8080:8080"
    volumes:
      - /mnt/tank/trusted-oss-data:/data
    environment:
      OSS_DATA_ROOT: /data
      CVSS_FAIL_THRESHOLD: 7.0
      AUTO_PROMOTE_CLEAN_ARTIFACTS: "true"
      GATEKEEPER_ADMIN_TOKEN: "${GATEKEEPER_ADMIN_TOKEN:?set a strong token}"
```

The appliance automatically:
- Initializes the `/data` directory hierarchy on your NAS ZFS pool and runs the `gatekeeper` API as a non-root user (`10001`).
- Auto-generates RSA-3072 GPG, NIST FIPS 204 ML-DSA-65 PQC signing authorities, and an instance-unique provenance HMAC key on first boot.
- Auto-downloads and updates ClamAV virus signatures with persistent caching in `/data/scanners/clamav`.
- Serves the unified rate-limited gateway on port `8080`.

- **Chainguard Wolfi Zero-CVE Base (`cgr.dev/chainguard/wolfi-base:latest`, Python 3.13)**: Multi-stage build strips `pip` and build tooling from the runtime image (317 MB vs. 467 MB Debian), bundling `clamav-1.5`, `nginx-stable`, `gpg`, `supervisor`, and `gatekeeper` (`1.6.0`).
- **Public-by-Default, Single-Variable Cache Opt-In (`scripts/configure_trusted_cache.py`)**: Cloned repositories default to public upstream registries (Maven Central, PyPI, `cgr.dev`). Run `python3 scripts/configure_trusted_cache.py --interactive` (or `--url https://oss.yourdomain.com`) to redirect Maven, `uv`/`pip`, `.env`, Docker, and GitHub Actions (`vars.TRUSTED_OSS_CACHE_URL`) to your Trusted OSS Cache, or `--public` to revert.
- **pfSense GitHub-Only mTLS Edge ([`docs/pfsense-haproxy-mtls-guide.md`](docs/pfsense-haproxy-mtls-guide.md))**: Step-by-step illustrated guide (`pfSense 2.9.0-RELEASE`) for restricting WAN `:443` access strictly to GitHub Actions CIDRs + mTLS client certificates forwarding to `trusted-oss-gatekeeper:8080`.
- **Operations Manual & ADRs**: See [`docs/operations-manual.md`](docs/operations-manual.md) for live command screenshots, maintenance runbooks, and project integration guides, and [`docs/adr/0004-frontend-engine-message-bus-architecture.md`](docs/adr/0004-frontend-engine-message-bus-architecture.md) for the Frontend / Engine / Valkey Bus ADR.
- **TrueNAS Container App Cache Logging**: `gatekeeper` emits structured `[CACHE]` telemetry (`HIT`, `PROMOTED`, `BLOCKED`, `WARMUP_SUMMARY`) to container `stdout` so all caching and security gate activity is visible directly in TrueNAS SCALE's App Logs UI (`docker logs -f trusted-oss-gatekeeper`).
- **Low-Power Single-Container NAS Pacing ([ADR 0020](docs/adr/0020-single-container-nas-pacing-and-clamav-rescan-budgeting.md))**: For Celeron / low-core NAS hosts running all 4 daemons (`clamd`, `freshclam`, `uvicorn`, `nginx`) in one container, [`config/truenas/docker-compose.yml`](config/truenas/docker-compose.yml) sets `deploy.resources.limits` (`1.5` CPU, `2560M` RAM), single-worker background concurrency (`RESCAN_CONCURRENCY=1`, `ENGINE_MAX_CONCURRENCY=1`, `MAX_CONCURRENT_OCI_BLOB_SCANS=1`), budgeted ClamAV DB rescans (`CLAMAV_RESCAN_MAX_PER_SWEEP=25`), and `ConcurrentDatabaseReload no` in [`config/clamav/clamd.conf`](config/clamav/clamd.conf) to cut peak signature-reload RAM in half.
- **Virtual Repository Pull-Through ([ADR 0016](docs/adr/0016-oci-virtual-pull-through-blob-proxy-and-media-type-fidelity.md), [ADR 0017](docs/adr/0017-oci-blob-scan-backpressure-and-retry-after-throttling.md))**: Configure clients against `/maven/virtual/`, `/pypi/virtual/simple/`, or `/v2/virtual/{docker-cache,ghcr-cache,quay-cache,chainguard-cache}/` for automatic upstream fetch, ClamAV + OSV/Trivy CVE gating (`CVSS >= 7.0`), dual GPG/ML-DSA-65 signing, exact OCI/Docker manifest `mediaType` fidelity, Docker Hub `library/` short-name normalization, and bounded-concurrency `HTTP 429 Retry-After` image blob pull-through.

### 4. Dynamic Discovery, Warmup & Per-Version Vulnerability Catalog
```bash
# Discover dependencies from local projects + GitHub and warm the appliance cache
GATEKEEPER_ADMIN_TOKEN="<your-token>" \
  python3 scripts/dynamic_warmup.py --roots "$HOME" --github --warm --gatekeeper-url http://oss.jsigroup.local:8080

# Catalog all cached components and per-version vulnerability status via frontend HTTP endpoints
GATEKEEPER_ADMIN_TOKEN="<your-token>" \
  python3 scripts/catalog_frontend.py --url http://oss.jsigroup.local:8080

# Inspect newly vulnerable / quarantined components with OSV/NVD links and newest passing upgrades
python3 scripts/catalog_frontend.py --url http://oss.jsigroup.local:8080 --advisories
```

---

## Scan Report Reassessment Cadence, Sidecar Replacement & Instant Cache Reads

![Trusted OSS Scan Report Lifecycle: Acquisition, Hourly Reassessment & Instant Cache Reads](docs/images/trusted-oss-scan-report-lifecycle-cadence.png)

When a component is first acquired (`T=0`), Gatekeeper scans it, writes the **immutable artifact**, `.sbom.cdx.json`, `.cbom.cdx.json`, and initial `.scan-report.cdx.json` (`v1`), and dual-signs every file with **GPG (`.asc`)** and **ML-DSA-65 (`.mldsa65`)** ([ADR 0018](docs/adr/0018-sbom-driven-vulnerability-drift-and-oci-scan-report-referrers.md)). On subsequent hourly sweeps (`CVE_RESCAN_INTERVAL_SECONDS=3600`), the artifact and SBOM/CBOM layers are **never mutated or re-unpacked**—only the detached `.scan-report.cdx.json` sidecar is atomically replaced (`v1 → v2`) and re-signed when CVE findings drift or `freshclam` advances the ClamAV virus DB revision:

| Cache Object | Created At | Reassessed / Updated | Mutability Behavior | How Future Downloads Read It |
| :--- | :--- | :--- | :--- | :--- |
| **Artifact Blob** (`.whl`, `.jar`, OCI layer, bottle) | **T=0** (first pull) | Never mutated | **Immutable** (quarantined & removed if CVSS ≥ 7.0 or malware) | Served directly from local ZFS/disk cache (`<10ms`) |
| **`.sbom.cdx.json` & `.cbom.cdx.json`** (`+.asc`, `+.mldsa65`) | **T=0** (first pull) | Never re-unpacked | **Immutable** (content-addressed OCI 1.1 Referrers) | `/v2/.../referrers/<digest>` & `GET /bom/lookup` |
| **`.scan-report.cdx.json`** (`+.asc`, `+.mldsa65`) | **T=0** (`v1`) | **Every 1 hour** (`CVE_RESCAN_INTERVAL_SECONDS=3600`) | **NO-OP** if unchanged; **atomically replaced** (`v1 → v2`) & re-signed on CVE drift or ClamAV DB bump | Instant cache hit via `/v2/.../referrers/<digest>` (`trusted-oss.scan.*`) & `GET /bom/scan-report?purl=...` |

```mermaid
sequenceDiagram
    autonumber
    participant Client as Developer / CI Runner
    participant Frontend as Gatekeeper Frontend / Cache
    participant Engine as Engine Worker + Scanner
    participant Feeds as OSV.dev / NVD / ClamAV DB

    rect rgb(15, 23, 42)
        Note over Client,Feeds: T=0 — Initial Component Acquisition (Once)
        Client->>Frontend: Pull component (pip / mvn / brew / docker)
        Frontend->>Engine: Scan artifact (ClamAV + Trivy/OSV) + generate SBOM/CBOM + Scan Report v1
        Engine->>Frontend: Store immutable Artifact + SBOM + CBOM + signed Scan Report v1 (.asc + .mldsa65)
        Frontend-->>Client: 200 OK (verified artifact + OCI 1.1 Referrers)
    end

    rect rgb(30, 41, 59)
        Note over Engine,Feeds: Every 1 Hour (CVE_RESCAN_INTERVAL_SECONDS=3600) — Zero Re-Unpacking
        Engine->>Feeds: Batch cached SBOM PURLs -> OSV/NVD + check ClamAV zVERSION
        alt No CVE Drift & Same ClamAV DB
            Note over Engine,Frontend: NO-OP — Zero digest churn; existing signed v1 scan report kept
        else CVE Drift (CVSS < 7.0) or ClamAV DB Rev Incremented
            Engine->>Frontend: Atomically replace .scan-report.cdx.json (v1 -> v2) + re-sign (.asc + .mldsa65)
            Note over Frontend: Artifact blob, SBOM & CBOM remain 100% UNTOUCHED
        else CVSS >= 7.0 or Malware Detected
            Engine->>Frontend: Move artifact & sidecars to Quarantine (HTTP 451) + trigger Phase-2 clean upgrade
        end
    end

    rect rgb(6, 78, 59)
        Note over Client,Frontend: Future Downloads — Instant (<10ms) Zero-Rescan Read
        Client->>Frontend: Pull component or query /v2/.../referrers/<digest> / GET /bom/scan-report
        Frontend-->>Client: Instant Cache Hit — Immutable Artifact + Latest Signed Scan Report v2 & Annotations
    end
```

---

## Security Capabilities & Pluggable Service Map

Every security control in `trusted-oss-harbor` is decoupled behind standard protocols (HTTPS/mTLS, TCP `INSTREAM`, OSV/Trivy JSON, OpenPGP/ML-DSA-65, CycloneDX 1.6, OCI 1.1 Referrers, Redis/Valkey Streams, OAuth2/SMTP) so teams can substitute existing enterprise tools or team-managed services without redesigning the supply chain flow:

| Tier | Security Capability | Provided By (This Reference Stack) | Bring-Your-Own / Enterprise Team Equivalent |
| :--- | :--- | :--- | :--- |
| **Perimeter & Access** | **WAN IP Allowlisting** | pfSense 2.9.0 WAN rule + dynamic `github_actions_cidrs` table (`:443` only) | AWS WAF, GCP Cloud Armor, Palo Alto, Cloudflare Zero Trust |
| **Perimeter & Access** | **TLS 1.3 + Mutual TLS (mTLS)** | pfSense HAProxy + ACME DNS-01 TLS + private `Trusted-OSS-GitHub-Client-CA` + strict path ACLs | Envoy / Istio, F5 BIG-IP, HashiCorp Vault PKI, EJBCA, AD CS |
| **Perimeter & Access** | **API Gateway & Rate Limiting** | Nginx on Chainguard Wolfi (`limit_req_zone` across `/ingest/`, `/catalog/`, `/bom/`, `/homebrew/`, `/maven/`, `/pypi/`, `/v2/`) | Kong, Traefik, Apigee, AWS API Gateway |
| **Perimeter & Access** | **Fail-Closed Admin Auth & Bus Auth** | FastAPI `X-Gatekeeper-Token` (`secrets.compare_digest`, HTTP `503` if unset), Valkey `--requirepass` (`BUS_PASSWORD`), and HMAC-SHA256 signed job envelopes | Entra ID OIDC, Okta, Keycloak, SPIFFE/SPIRE |
| **Ingestion & Scanning** | **Archive, Zip-Slip, SSRF & DoS Guard** | Gatekeeper inspector (`MAX_ARTIFACT_BYTES=250 MB` HTTP `413`, 10k-member & 512 MB caps, Zip-Slip/symlink/encrypted-ZIP rejection) + `app/http_security.py` per-hop SSRF redirect & OCI realm validation | JFrog Artifactory / Sonatype Nexus content policies, OPA admission |
| **Ingestion & Scanning** | **Malware & AV Inspection** | ClamAV 1.5 (`clamd` TCP `INSTREAM :3310` + `freshclam`), fail-closed HTTP `451` | CrowdStrike, Microsoft Defender for Storage, MetaDefender, VirusTotal |
| **Ingestion & Scanning** | **CVE Gating & Auto-Quarantine** | OSV + Trivy (`trivy fs`, `TRIVY_REQUIRED=true` fail-closed default) + NVD H2 (`CVSS >= 7.0` -> `451`, `ALLOW_SIMULATED_CVSS=false`); hourly `oss-engine` rescan auto-quarantines & tags clean `latest` | Snyk, JFrog Xray, Sonatype IQ, Wiz, Anchore Grype |
| **Integrity & BOMs** | **Dual Classical + PQC Signing** | GPG RSA-3072 (`.asc`, `GPG_ALLOW_AUTOGEN=false` in prod) + NIST FIPS 204 ML-DSA-65 (`.mldsa65`) + SHA-256/384/512; read-time verification on OCI blobs & Homebrew HITs | Sigstore Cosign, Thales Luna HSM, AWS KMS/CloudHSM, Notary/Notation |
| **Integrity & BOMs** | **Signed SBOM/CBOM & OCI 1.1** | Pure-Python `app/bom_generator.py` emitting dual-signed CycloneDX 1.6 `.sbom.cdx.json`/`.cbom.cdx.json` (`VERIFIED_INERT`), `/bom/lookup`, `/bom/batch`, OCI 1.1 Referrers | Syft, cdxgen, Dependency-Track, ORAS + Harbor, GitHub Attestations |
| **Integrity & BOMs** | **Tamper-Evident Provenance** | Append-only `audit/provenance.jsonl` signed with instance-unique `0o600` HMAC-SHA384 key (`PROVENANCE_HMAC_KEY`) + paginated `/audit/provenance` & `activity.jsonl` | Sigstore Rekor, Splunk, Datadog, Microsoft Sentinel, WORM Object Lock |
| **Runtime & Storage** | **Zero-CVE Least-Privilege Runtime** | Chainguard Wolfi multi-stage build (no `pip`/build tools), non-root `uid 10001`, `0o700` key dirs, Valkey worker isolation | Distroless, Red Hat UBI Minimal, Kubernetes `restricted` PSS, gVisor |
| **Runtime & Storage** | **Immutable Storage & TTL GC** | TrueNAS SCALE Native ZFS (`Pool1/trusted-oss-data`: LZ4, 500 GiB quota, daily 30d snapshots) + 90-day Inactivity-TTL GC (`audit/last_accessed.json`) | AWS S3 Object Lock + Lifecycle, Azure Immutable Blob, NetApp ONTAP, Ceph |
| **Governance & Alerting** | **Security Advisories, Digests & CI Gates** | Real-time Vulnerability Advisory Center (`/catalog/advisories`, `.rss`, `/dashboard`), HMAC-signed webhooks (`VULN_ALERT_WEBHOOK_URL`), Daily Standardized HTML Digest ([ADR 0009](docs/adr/0009-standardized-html-email-notifications.md), [SecADR 0011](docs/adr/0011-security-assessment-remediation-and-governance.md), [ADR 0019](docs/adr/0019-two-phase-remediation-and-clean-only-digest-recommendations.md)) pairing vulnerable versions exclusively with verified CLEAN upgrades, and automated Gitleaks/Bandit/Semgrep CI ([SECURITY_POSTURE.md](SECURITY_POSTURE.md)) | PagerDuty, Slack, Microsoft Teams, ServiceNow, Opsgenie |


---

## Recent Architectural Decision Records (ADRs)

Full catalog: [`docs/adr/README.md`](docs/adr/README.md) (22 ADRs) · Security posture: [`SECURITY_POSTURE.md`](SECURITY_POSTURE.md)

| ADR | Title | Status | Date |
| :--- | :--- | :--- | :--- |
| [0022](docs/adr/0022-piolium-balanced-security-assessment-remediation.md) | Piolium Balanced Security Assessment Remediation & Defense-in-Depth Hardening | Accepted | 2026-12-16 |
| [0021](docs/adr/0021-hardening-unauthenticated-api-surface-and-removing-debug-channels.md) | Hardening Unauthenticated API Surface and Removing Debug Channels | Accepted | 2026-12-16 |
| [0020](docs/adr/0020-single-container-nas-pacing-and-clamav-rescan-budgeting.md) | Single-Container NAS Resource Pacing, O(N) Scan-Report Backfill & ClamAV Rescan Budgeting | Accepted | 2026-12-14 |
| [0019](docs/adr/0019-two-phase-remediation-and-clean-only-digest-recommendations.md) | Two-Phase Remediation Quarantine & CLEAN-Only Digest/Advisory Recommendations | Accepted | 2026-12-14 |

---

## Locking GitHub Projects to Signed-Only Components

Drop the templates in [`client-templates/`](client-templates/) into your GitHub repositories:
- **Java / Maven**: [`client-templates/maven-settings.xml`](client-templates/maven-settings.xml) (`<mirrorOf>*</mirrorOf>`) + [`client-templates/pgpverify-plugin-snippet.xml`](client-templates/pgpverify-plugin-snippet.xml) (`<failNoSignature>true</failNoSignature>` verified against `https://${HARBOR_DOMAIN}/keys/trusted-oss-pubkey.asc`).
- **Python (`uv` / `pip`)**: [`client-templates/uv.toml`](client-templates/uv.toml) pointing exclusively to `https://${HARBOR_DOMAIN}/pypi/trusted/simple` (which only indexes wheels carrying a valid `.asc` signature and `#sha256=` digest).
- **GitHub Actions Opt-In Cache Setup**: [`client-templates/github-actions-trusted-oss.yml`](client-templates/github-actions-trusted-oss.yml).
- **GitHub Actions Component Health & Signed SBOM/CBOM Gate (ORAS + PURL API)**: [`client-templates/github-actions-verify-component.yml`](client-templates/github-actions-verify-component.yml) — reusable workflow that discovers attached CycloneDX 1.6 SBOM/CBOM referrers via **ORAS** (`oras discover --artifact-type application/vnd.cyclonedx+json`), cryptographically verifies detached GPG + ML-DSA-65 signatures (`/bom/lookup`), checks the live malware/CVE health record (`/catalog/vulnerabilities?verify_signatures=true`), and outputs `approved=true|false` (plus a `$GITHUB_STEP_SUMMARY` decision table) to gate downstream build/deploy jobs.
- **End-to-End Signed Container & Software Component Demos (`oras`, `curl`, Layer/BOM/Signature Tree) & Unified FAQ**: Run [`scripts/trusted_container_demo.sh`](scripts/trusted_container_demo.sh) or [`scripts/demo_container_acquisition_oras.sh`](scripts/demo_container_acquisition_oras.sh) (`.ps1`) for containers, and [`scripts/demo_software_component_oras.sh`](scripts/demo_software_component_oras.sh) (`.ps1`) for **FAQ #10** software component queries, quarantine reasons, safe local package bumps, and launching the Security Advisory Center browser UI (`--open-dashboard` / `-OpenDashboard`)—built on open-source **CNCF Harbor** + Gatekeeper. Read the full walkthrough in [`docs/operations-manual.md` Section 7](docs/operations-manual.md#7-end-to-end-trusted-container-demo--inspecting-layers-sbomcbom-signatures--provenance-with-curl), the standalone [`docs/FAQ.md`](docs/FAQ.md), [Section 4.6](docs/operations-manual.md#46-pulling-signed-components--supporting-artifacts-with-oras-and-validating-the-proof) for ORAS CLI proofs, and [Section 5](docs/operations-manual.md#5-troubleshooting-http-451--debugging-component-lifecycle) for HTTP `451` troubleshooting.
- **Uncached Container Acquisition Report & Paginated ORAS Demos (PowerShell & Bash)**: Read [`docs/reports/container-artifact-acquisition-and-oras-verification.md`](docs/reports/container-artifact-acquisition-and-oras-verification.md) and run [`scripts/demo_container_acquisition_oras.ps1`](scripts/demo_container_acquisition_oras.ps1) or [`scripts/demo_container_acquisition_oras.sh`](scripts/demo_container_acquisition_oras.sh) (e.g., `./scripts/demo_container_acquisition_oras.sh "chainguard/jre:latest"` or `.\scripts\demo_container_acquisition_oras.ps1 "chainguard/jre:latest" -Detailed -NoPause -TranscriptPath ".\demo-detailed.log"`). Both scripts paginate across 8 interactive talk-track pages with Operations Team backstory banners (**Platform Ops/SRE**, **Developers**, **Orchestrators/Pipeline Owners**, and **Governance/GRC**), covering the 15-second `HTTP 451` retry loop, registry-host normalization (`ghcr.io`, `docker.io`, `cgr.dev`, `quay.io`), `oras` digest pinning and SBOM/CBOM referrer verification, dual GPG + ML-DSA-65 checks, vulnerability/provenance audits, and ANSI-colored transcript logging.
