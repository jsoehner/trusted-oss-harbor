# Kubernetes Multi-Microservice, Zonal HA & Multi-Region Guide (v2.0.0)

`trusted-oss-harbor` **v2.0.0** supports **both** single-container all-in-one operation (`Nginx + ClamAV + freshclam + Gatekeeper` under `GATEKEEPER_ROLE=all`, default) and five horizontally scalable, zero-trust Kubernetes microservices capable of running in single-region **3-AZ High Availability** or **Active-Active Multi-Region** topologies.

### Container Deployment Strategy: One Unified Image or Dedicated Per-Role Images
- **Option 1 — Single Unified Image (`ghcr.io/jsoehner/trusted-oss-gatekeeper:2.0.0`, Default)**: The same image runs the all-in-one NAS appliance by default (`GATEKEEPER_ROLE=all`) **and** activates individual Kubernetes microservices when `GATEKEEPER_ROLE` is set to `proxy`, `scanner`, `signer`, `worker`, or `scheduler` (skipping `supervisord`, `freshclam`, and root `chown` so it passes `restricted` Pod Security Standard).
- **Option 2 — Dedicated Minimal Per-Role Images (`gatekeeper/Dockerfile`)**: Run `make build-microservices` to produce 5 minimal images (`trusted-oss-gatekeeper-{proxy,scanner,signer,worker,scheduler}`) and override `image.repository` in Helm/Kustomize when minimal per-pod footprint is desired.

---

## 1. Microservice Topology

| Microservice | Role (`GATEKEEPER_ROLE`) | Port | Scaling Driver | Key / Network Privilege |
| :--- | :--- | :--- | :--- | :--- |
| **`gatekeeper-proxy`** | `proxy` | `8000` | HTTP / OCI / PyPI / Maven read traffic (HPA) | Public keys only; RWX/S3 cache; Ingress + internal egress |
| **`gatekeeper-scanner`** | `scanner` | `8001` | CPU / Archive inspection / BOM generation (HPA) | **Zero keys**; Egress only to `clamav` + OSV HTTPS |
| **`gatekeeper-signer`** | `signer` | `8002` | Signing QPS (HPA + `GNUPG_EPHEMERAL_COPY=true`) | **Exclusive private GPG / ML-DSA-65 / HMAC keys**; **Zero egress (`egress: []`)** |
| **`gatekeeper-worker`** | `worker` | `8003` | Valkey stream lag (KEDA `ScaledObject` / HPA) | Public keys only; consumes `remediate`, `warm`, `gc`, `backfill_boms`, `jit_promote` |
| **`gatekeeper-scheduler`** | `scheduler` | — | Active-passive Valkey lease or K8s `CronJob` | Dispatches hourly rescan, TTL GC, and daily digest |

---

## 2. Deployment Options

### Option A: Helm — 3-AZ Single-Region High Availability
Uses `deploy/helm/trusted-oss-harbor/values-zonal-ha.yaml`:
- `minReplicas: 3` per tier with `topologySpreadConstraints` (`topology.kubernetes.io/zone`, `maxSkew: 1`, `DoNotSchedule`).
- Zone-aware service routing (`trafficDistribution: PreferClose`) to minimize cross-AZ traffic between `proxy`, `scanner`, `signer`, and `clamav`.
- `PodDisruptionBudget` (`minAvailable: 2`) for voluntary node drains/upgrades.
- 3-node Valkey + Sentinel HA (`valkey-ha.yaml`) with `XAUTOCLAIM` orphan recovery and Dead-Letter Queue (`trusted_oss:jobs:dlq`).

```bash
helm upgrade --install trusted-oss ./deploy/helm/trusted-oss-harbor \
  --namespace trusted-oss --create-namespace \
  -f deploy/helm/trusted-oss-harbor/values-zonal-ha.yaml \
  --set secrets.gatekeeperAdminToken="$(openssl rand -hex 32)" \
  --set secrets.internalServiceToken="$(openssl rand -hex 32)"
```

### Option B: Helm — Active-Active Multi-Region (`S3 CRR` + `KEDA` + `CronJob`)
Uses `deploy/helm/trusted-oss-harbor/values-multi-region.yaml`:
- Switches durable storage from RWX PVC to `STORAGE_BACKEND=s3` (`gatekeeper/app/object_store.py` pure-Python SigV4 client).
- On a local pod miss, `proxy` hydrates the signed artifact + `.asc`/`.mldsa65`/`.cdx.json` bundle from the regional S3 bucket (populated via S3 Cross-Region Replication) before hitting upstream registries.
- Scales `gatekeeper-worker` directly on `trusted_oss:jobs:stream` pending lag via KEDA `ScaledObject`.
- Runs scheduled maintenance via Kubernetes `CronJob`s (`scheduler.mode=cronjob`).

```bash
# Region 1 (us-east-1)
helm upgrade --install trusted-oss ./deploy/helm/trusted-oss-harbor \
  --namespace trusted-oss --create-namespace \
  -f deploy/helm/trusted-oss-harbor/values-multi-region.yaml \
  --set global.topology.region=us-east-1 \
  --set storage.s3.bucket=trusted-oss-artifacts-us-east-1 \
  --set storage.s3.region=us-east-1 \
  --set secrets.existingSecret=trusted-oss-external-secrets

# Region 2 (eu-west-1)
helm upgrade --install trusted-oss ./deploy/helm/trusted-oss-harbor \
  --namespace trusted-oss --create-namespace \
  -f deploy/helm/trusted-oss-harbor/values-multi-region.yaml \
  --set global.topology.region=eu-west-1 \
  --set storage.s3.bucket=trusted-oss-artifacts-eu-west-1 \
  --set storage.s3.region=eu-west-1 \
  --set secrets.existingSecret=trusted-oss-external-secrets
```

### Option C: Kustomize GitOps Overlays
```bash
kubectl apply -k deploy/kustomize/overlays/zonal-ha
# or regional active-active:
kubectl apply -k deploy/kustomize/overlays/regional-us-east-1
kubectl apply -k deploy/kustomize/overlays/regional-eu-west-1
```

---

## 3. Local 5-Microservice Testing via Docker Compose

```bash
export GATEKEEPER_ADMIN_TOKEN="$(openssl rand -hex 32)"
export INTERNAL_SERVICE_TOKEN="$(openssl rand -hex 32)"
make up-microservices
```

---

## 4. Probes, Metrics, & Graceful Drain

Every HTTP microservice (`proxy`, `scanner`, `signer`, and `worker` with `WORKER_HEALTH_PORT=8003`) exposes:
- `GET /startupz`: Startup gate.
- `GET /readyz`: Returns `503` during `SHUTDOWN_DRAIN_SECONDS` or if Valkey, ClamAV, Signer, Scanner, or S3 are unreachable.
- `GET /healthz`: Returns version (`2.0.0`), role, backend info, and Downward API `topology` (`region`, `zone`, `pod`, `node`).
- `GET /metrics`: Prometheus `0.0.4` exposition (`gatekeeper_requests_total`, `gatekeeper_cache_events_total`, `gatekeeper_scans_total`, `gatekeeper_signatures_total`, `gatekeeper_bus_stream_length`, `gatekeeper_bus_dlq_length`, `gatekeeper_leader`).

---

## 5. Upgrading from v1.x to v2.0.0

- **Backwards Compatibility**: Single-node Docker Compose (`docker-compose.yml`) and NAS appliance (`Dockerfile`) deployments continue to work unmodified with `GATEKEEPER_ROLE=all` and `STORAGE_BACKEND=filesystem`.
- **New Required Secret in Microservice Mode**: `INTERNAL_SERVICE_TOKEN` must be configured across `proxy`, `scanner`, `signer`, and `worker` (fail-closed `503` if unset).
- **Split Roles**: Kubernetes deployments must set `GATEKEEPER_ROLE` to `proxy`, `scanner`, `signer`, `worker`, or `scheduler`, and set `SCHEDULER_ENABLED=false` on `worker` replicas.
