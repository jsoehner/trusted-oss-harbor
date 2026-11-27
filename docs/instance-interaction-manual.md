# Direct Instance Interaction Manual (`v2.0.0`)

Use this manual to query, pull from, sign with, monitor, and administer running **Trusted OSS Harbor (`v2.0.0`)** instances directly over HTTP or `kubectl`.

---

## 1. Connect to a Running Instance

Set `BASE_URL` and load `ADMIN_TOKEN` into shell memory before running authenticated commands. Never write tokens to files or commit them to Git.

### A. Staged Kubernetes Instance (`ejbca-srv`, NodePort)
```bash
export BASE_URL="http://192.168.100.68:30080"
export ADMIN_TOKEN="$(ssh -o BatchMode=yes jsoehner@192.168.100.68 \
  "kubectl get secret trusted-oss-secrets -n trusted-oss -o jsonpath='{.data.GATEKEEPER_ADMIN_TOKEN}' | base64 -d")"
```

### B. Any Kubernetes Cluster (`port-forward`)
```bash
kubectl -n trusted-oss port-forward svc/trusted-oss-proxy 8000:8000 >/tmp/pf-proxy.log 2>&1 &
export BASE_URL="http://127.0.0.1:8000"
export ADMIN_TOKEN="$(kubectl get secret trusted-oss-secrets -n trusted-oss -o jsonpath='{.data.GATEKEEPER_ADMIN_TOKEN}' | base64 -d)"
```

### C. Single-Container Appliance (`GATEKEEPER_ROLE=all`)
```bash
export BASE_URL="http://127.0.0.1:8080"
export ADMIN_TOKEN="<your-GATEKEEPER_ADMIN_TOKEN>"
```

> [!IMPORTANT]
> Protected write, job, and ingest endpoints read `X-Gatekeeper-Token: ${ADMIN_TOKEN}`. Unauthenticated calls return `HTTP 403`.

---

## 2. Check Health, Readiness, Topology & Metrics

Every HTTP service exposes `/healthz`, `/startupz`, `/readyz`, and `/metrics`.

```bash
# Public proxy status, version, bus/storage backends, and pod topology
curl -fsS "${BASE_URL}/healthz" | python3 -m json.tool

# Dependency gate (signing authority, Valkey bus, scanner, signer, storage)
curl -fsS "${BASE_URL}/readyz" | python3 -m json.tool

# Startup gate
curl -fsS "${BASE_URL}/startupz" | python3 -m json.tool

# Prometheus 0.0.4 metrics (blocked externally by Ingress; available on Service/NodePort)
curl -fsS "${BASE_URL}/metrics" | head -n 40
```

### Inspect Internal Microservices (`scanner`, `signer`, `worker`)
Use `kubectl -n trusted-oss port-forward` to inspect internal roles that lack public Ingress exposure:

```bash
kubectl -n trusted-oss port-forward svc/trusted-oss-scanner 8001:8001 &
kubectl -n trusted-oss port-forward svc/trusted-oss-signer  8002:8002 &
kubectl -n trusted-oss port-forward svc/trusted-oss-worker  8003:8003 &

curl -fsS http://127.0.0.1:8001/readyz | python3 -m json.tool
curl -fsS http://127.0.0.1:8002/readyz | python3 -m json.tool
curl -fsS http://127.0.0.1:8003/readyz | python3 -m json.tool
```

Internal endpoints (`/internal/v2/scan`, `/internal/v2/public-keys`, `/internal/v2/sign`, `/internal/v2/provenance`) require `X-Internal-Service-Token`. Proxy and worker pods call them automatically.

---

## 3. Fetch Public Keys & Verify Signatures

Download the instance's GPG RSA-3072 and NIST FIPS 204 ML-DSA-65 public keys:

```bash
curl -fsS "${BASE_URL}/keys/trusted-oss-pubkey.asc" -o trusted-oss-pubkey.asc
curl -fsS "${BASE_URL}/keys/trusted-oss-mldsa65.pub" -o trusted-oss-mldsa65.pub
curl -fsS "${BASE_URL}/keys/trusted-oss-mldsa65.fingerprint"
```

Verify a downloaded artifact against both signatures:

```bash
# 1. Classical GPG RSA-3072 verification
gpg --batch --import trusted-oss-pubkey.asc
gpg --batch --verify slf4j-api-2.0.16.jar.asc slf4j-api-2.0.16.jar

# 2. Post-quantum ML-DSA-65 verification (requires `pip install dilithium-py`)
python3 client-templates/pqc-verify.py \
  slf4j-api-2.0.16.jar \
  slf4j-api-2.0.16.jar.mldsa65 \
  trusted-oss-mldsa65.pub
```

---

## 4. Pull & Ingest Packages (Maven, PyPI, OCI)

Gatekeeper serves two namespaces per ecosystem:
- **Virtual (`.../virtual/...`)**: Pulls upstream on cache miss, scans with ClamAV + OSV/Trivy, generates SBOM/CBOM, signs with GPG + ML-DSA-65, promotes, and serves. Blocks malware, Zip-Slip archives, or `CVSS >= 7.0` artifacts with **`HTTP 451 Unavailable For Legal Reasons`**.
- **Trusted (`.../trusted/...`)**: Serves only promoted artifacts carrying valid signatures. Returns `HTTP 404` for unpromoted packages and fails closed on tampered files or signatures.

### 4.1 Maven
```bash
# Pull through virtual repository (triggers scan + sign on first fetch)
curl -fsSL "${BASE_URL}/maven/virtual/org/slf4j/slf4j-api/2.0.16/slf4j-api-2.0.16.jar" -o slf4j-api-2.0.16.jar

# Fetch promoted artifact and detached attestations from trusted repository
curl -fsSL "${BASE_URL}/maven/trusted/org/slf4j/slf4j-api/2.0.16/slf4j-api-2.0.16.jar" -o slf4j-api-2.0.16.jar
curl -fsSL "${BASE_URL}/maven/trusted/org/slf4j/slf4j-api/2.0.16/slf4j-api-2.0.16.jar.asc" -o slf4j-api-2.0.16.jar.asc
curl -fsSL "${BASE_URL}/maven/trusted/org/slf4j/slf4j-api/2.0.16/slf4j-api-2.0.16.jar.mldsa65" -o slf4j-api-2.0.16.jar.mldsa65
curl -fsSL "${BASE_URL}/maven/trusted/org/slf4j/slf4j-api/2.0.16/slf4j-api-2.0.16.jar.sha256"
curl -fsSL "${BASE_URL}/maven/trusted/org/slf4j/slf4j-api/2.0.16/slf4j-api-2.0.16.jar.sbom.cdx.json" -o slf4j-api.sbom.cdx.json
curl -fsSL "${BASE_URL}/maven/trusted/org/slf4j/slf4j-api/2.0.16/slf4j-api-2.0.16.jar.cbom.cdx.json" -o slf4j-api.cbom.cdx.json
```

Use [`client-templates/maven-settings.xml`](../client-templates/maven-settings.xml) with `HARBOR_DOMAIN` (and HTTP vs HTTPS for local staging) to route Maven builds exclusively through `/maven/trusted`.

### 4.2 Python (PEP 503 for `pip` and `uv`)
```bash
# Inspect PEP 503 simple index (pull-through vs trusted-only)
curl -fsS "${BASE_URL}/pypi/virtual/simple/certifi/"
curl -fsS "${BASE_URL}/pypi/trusted/simple/certifi/"

# Install via pip against the virtual pull-through index
pip install --index-url "${BASE_URL}/pypi/virtual/simple" --trusted-host 192.168.100.68 certifi

# Or point uv to trusted-only (see client-templates/uv.toml)
uv pip install --index-url "${BASE_URL}/pypi/trusted/simple" certifi
```

### 4.3 OCI Images, JIT Promotion & Referrers
```bash
# Check OCI v2 distribution ping
curl -i "${BASE_URL}/v2/"

# Fetch manifest via virtual registry proxy (chainguard, docker, ghcr, quay aliases)
curl -fsS "${BASE_URL}/v2/virtual/chainguard/chainguard/wolfi-base/manifests/latest" | python3 -m json.tool

# Queue Just-In-Time (JIT) OCI container promotion on Valkey worker
curl -fsS -X POST "${BASE_URL}/request-artifact" \
  -H "X-Gatekeeper-Token: ${ADMIN_TOKEN}" \
  -H "Content-Type: application/json" \
  -d '{"image":"cgr.dev/chainguard/wolfi-base:latest"}' | python3 -m json.tool

# Poll JIT promotion status
curl -fsS "${BASE_URL}/status/<job_id>" -H "X-Gatekeeper-Token: ${ADMIN_TOKEN}" | python3 -m json.tool

# Discover OCI 1.1 CycloneDX SBOM/CBOM Referrers for a cached digest
curl -fsS "${BASE_URL}/v2/chainguard-cache/chainguard/wolfi-base/referrers/<sha256:digest>" | python3 -m json.tool
```

### 4.4 Manual Artifact Ingestion
```bash
curl -fsS -X POST "${BASE_URL}/ingest/maven/com/example/demo/1.0.0/demo-1.0.0.jar" \
  -H "X-Gatekeeper-Token: ${ADMIN_TOKEN}" \
  -F "file=@./demo-1.0.0.jar" | python3 -m json.tool
```

---

## 5. Query SBOMs, CBOMs, Provenance & Vulnerability Catalogs

### Signed BOM Lookups by Package URL (PURL)
```bash
# Single PURL lookup (?bom_type=cbom|sbom)
curl -fsSG "${BASE_URL}/bom/lookup" \
  --data-urlencode "purl=pkg:maven/org.slf4j/slf4j-api@2.0.16" \
  --data-urlencode "bom_type=cbom" | python3 -m json.tool

# Batch PURL lookup (up to 500 PURLs; set trigger_pull_on_miss=true with admin token to queue warm)
curl -fsS -X POST "${BASE_URL}/bom/batch" \
  -H "Content-Type: application/json" \
  -d '{
    "purls": ["pkg:maven/org.slf4j/slf4j-api@2.0.16"],
    "bom_type": "cbom",
    "include_signatures": true,
    "trigger_pull_on_miss": false
  }' | python3 -m json.tool
```

### Provenance, Activity & Vulnerability Inventory
```bash
# Signed provenance records (each entry includes "artifact", "clamav_status", "cve_status", "pqc_status", "attestation_hmac")
curl -fsS "${BASE_URL}/audit/provenance?limit=50&offset=0" | python3 -m json.tool

# Recent activity events (filterable with ?event=...&source=...)
curl -fsS "${BASE_URL}/audit/activity?limit=25" | python3 -m json.tool

# Catalog summary, per-version CVEs, crypto risk, and TTL retention
curl -fsS "${BASE_URL}/catalog/status" | python3 -m json.tool
curl -fsS "${BASE_URL}/catalog/vulnerabilities" | python3 -m json.tool
curl -fsS "${BASE_URL}/catalog/crypto-risk" | python3 -m json.tool
curl -fsS "${BASE_URL}/catalog/retention" | python3 -m json.tool

# Advisories (JSON, RSS, and HTML dashboard)
curl -fsS "${BASE_URL}/catalog/advisories" | python3 -m json.tool
curl -fsS "${BASE_URL}/catalog/advisories.rss"
```

Format inventory tables from the CLI with [`scripts/catalog_frontend.py`](../scripts/catalog_frontend.py):

```bash
GATEKEEPER_ADMIN_TOKEN="${ADMIN_TOKEN}" \
  python3 scripts/catalog_frontend.py --url "${BASE_URL}" --ecosystem maven --components slf4j-api
```

---

## 6. Run Admin Operations & Track Valkey Streams Jobs

In split Kubernetes microservice mode (`GATEKEEPER_ROLE=proxy`), maintenance endpoints enqueue jobs onto `trusted_oss:jobs:stream`, return `HTTP 202` with a `job_id`, and execute asynchronously on `gatekeeper-worker`.

```bash
# Trigger 90-day unused TTL garbage collection (preview first with ?dry_run=true)
JOB_JSON="$(curl -fsS -X POST -H "X-Gatekeeper-Token: ${ADMIN_TOKEN}" "${BASE_URL}/catalog/gc")"
echo "${JOB_JSON}" | python3 -m json.tool
JOB_ID="$(printf '%s' "${JOB_JSON}" | python3 -c 'import sys,json; print(json.load(sys.stdin)["job_id"])')"

# Poll specific job and list recent jobs
curl -fsS -H "X-Gatekeeper-Token: ${ADMIN_TOKEN}" "${BASE_URL}/jobs/${JOB_ID}" | python3 -m json.tool
curl -fsS -H "X-Gatekeeper-Token: ${ADMIN_TOKEN}" "${BASE_URL}/jobs?limit=20" | python3 -m json.tool

# Warm seed catalog or remediate cached vulnerable packages
curl -fsS -X POST -H "X-Gatekeeper-Token: ${ADMIN_TOKEN}" -H "Content-Type: application/json" \
  -d '{"ecosystems":["maven","pypi"]}' "${BASE_URL}/catalog/warm" | python3 -m json.tool

curl -fsS -X POST -H "X-Gatekeeper-Token: ${ADMIN_TOKEN}" "${BASE_URL}/catalog/remediate" | python3 -m json.tool

# Backfill CycloneDX 1.6 SBOM/CBOM sidecars for previously cached artifacts
curl -fsS -X POST -H "X-Gatekeeper-Token: ${ADMIN_TOKEN}" "${BASE_URL}/catalog/backfill-boms?wait=false" | python3 -m json.tool
```

---

## 7. Operate Kubernetes, Valkey & Security Controls Directly

Run these commands directly against Kubernetes (or prefix with `ssh -o BatchMode=yes jsoehner@192.168.100.68 '...'` from a remote workstation).

### 7.1 Inspect Workloads, Logs & Policies
```bash
kubectl get pods,svc,hpa,pdb,networkpolicy -n trusted-oss -o wide
kubectl logs -n trusted-oss deploy/trusted-oss-proxy --tail=50
kubectl logs -n trusted-oss deploy/trusted-oss-scanner --tail=50
kubectl logs -n trusted-oss deploy/trusted-oss-signer --tail=50
kubectl logs -n trusted-oss deploy/trusted-oss-worker --tail=50
kubectl logs -n trusted-oss deploy/trusted-oss-clamav --tail=50
```

### 7.2 Inspect Valkey Streams Queue, DLQ & Leader Lease
```bash
kubectl exec -n trusted-oss trusted-oss-valkey-0 -c valkey -- sh -c '
  REDISCLI_AUTH="$BUS_PASSWORD" valkey-cli XLEN trusted_oss:jobs:stream
  REDISCLI_AUTH="$BUS_PASSWORD" valkey-cli XINFO GROUPS trusted_oss:jobs:stream
  REDISCLI_AUTH="$BUS_PASSWORD" valkey-cli XLEN trusted_oss:jobs:dlq
  REDISCLI_AUTH="$BUS_PASSWORD" valkey-cli GET trusted_oss:leader:scheduler
'
```

### 7.3 Verify Zero-Trust Key Isolation & Zero-Egress Signing Enclave
```bash
# Confirm proxy holds ONLY public keys (empty secret-key listing)
kubectl exec -n trusted-oss deploy/trusted-oss-proxy -- sh -c '
  ls -laR /data/trusted-oss/keys && GNUPGHOME=/data/trusted-oss/keys/gnupg gpg --batch --list-secret-keys
'

# Confirm Cilium blocks DNS and HTTPS egress from signer (expect gaierror / curl timeout)
kubectl exec -n trusted-oss deploy/trusted-oss-signer -- python3 -c \
  "import socket; print(socket.getaddrinfo('example.com', 443))"
```

### 7.4 Run One-Shot Scheduler Tasks & Helm v4 Upgrades
```bash
# Dispatch one-shot maintenance from the scheduler pod
kubectl exec -n trusted-oss deploy/trusted-oss-scheduler -- python -m app.scheduler --once rescan
kubectl exec -n trusted-oss deploy/trusted-oss-scheduler -- python -m app.scheduler --once gc

# Check Helm release status (Helm v4 supports `helm status`, not `helm list -a`)
helm status trusted-oss -n trusted-oss

# Upgrade staging with explicit values file (avoid --reuse-values on Helm v4)
helm upgrade trusted-oss ~/trusted-oss-staging/chart \
  -n trusted-oss \
  -f ~/trusted-oss-staging/chart/values-staging-single-node.yaml \
  --set secrets.existingSecret=trusted-oss-secrets \
  --wait --timeout 8m
```

---

## 8. Troubleshoot Common Errors

| Symptom | Cause | Action |
| :--- | :--- | :--- |
| **`HTTP 403`** on `/catalog/gc`, `/jobs`, `/ingest` | Missing or wrong `X-Gatekeeper-Token` header (`Authorization: Bearer` does not authenticate admin routes) | Pass `-H "X-Gatekeeper-Token: ${ADMIN_TOKEN}"` |
| **`HTTP 404`** on `/maven/<path>` | Missing virtual/trusted prefix | Use `/maven/virtual/<path>` (pull-through) or `/maven/trusted/<path>` (pre-signed) |
| **`HTTP 451 Unavailable For Legal Reasons`** | Artifact blocked by ClamAV, Zip-Slip check, or `CVSS >= 7.0` | Inspect `/catalog/vulnerabilities` and `/audit/activity` for the blocked CVE or signature |
| **`HTTP 503`** on `/readyz` | Dependency unready or pod draining | Check `/readyz` JSON fields and logs of `clamav`, `valkey-0`, `scanner`, or `signer` |
| **`ImageInspectError: short-name ...`** on Fedora 45 CRI-O | Unqualified container image without registry host | Use full registry prefixes (`docker.io/...`, `ghcr.io/...`, `cgr.dev/...`) |
| **`clamav` `Permission denied` on `/run/clamav`** | Upstream `/init` entrypoint requires root under `restricted` PSS | Keep the custom non-root `/tmp` config command in [`deploy/helm/trusted-oss-harbor/templates/clamav.yaml`](../deploy/helm/trusted-oss-harbor/templates/clamav.yaml) |
| **Pod disk pressure on single-node `ejbca-srv`** | Image pulls or `/var/lib/clamav` filling `15 GiB` `/` | Check `df -h /`, verify `clamav.memoryBackedDb: true`, prune unused images via `crictl rmi --prune` |
