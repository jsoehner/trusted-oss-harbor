# ADR-0016: Virtual OCI Pull-Through Blob Proxy, Manifest `mediaType` Fidelity & Docker Hub `library/` Normalization

- **Status**: Accepted
- **Date**: 2026-12-11
- **Deciders**: Security Architecture & Platform Engineering
- **Extends**: [ADR-0012](0012-selectable-signature-verification-modes-and-oci-container-demo.md), [ADR-0013](0013-oci-layer-cbom-risk-posture-and-oras-catalog-reporting.md)

---

## 1. Context

When standard container runtimes (`docker pull`, `docker compose up`, `docker manifest inspect`, `podman pull`) attempted to pull Docker Hub images directly through the Trusted OSS virtual OCI endpoint (`/v2/virtual/docker-cache/...`), three protocol gaps blocked full client compatibility:

1. **Manifest `Content-Type` Mismatch**:
   Both `get_chainguard_cached_manifest()` and `get_virtual_oci_manifest()` hardcoded `Content-Type: application/vnd.oci.image.index.v1+json` regardless of the manifest's actual JSON `mediaType`. Strict OCI/Docker clients reject Docker-schema manifest lists (`application/vnd.docker.distribution.manifest.list.v2+json`) when the HTTP `Content-Type` header contradicts the JSON `mediaType` field.
2. **Missing Virtual OCI `/blobs/{digest}` Endpoint**:
   While `/v2/{namespace}/{repo_path}/blobs/{digest}` served attached CycloneDX SBOM/CBOM referrer blobs, `/v2/virtual/{registry_alias}/{repo_path}/blobs/{digest}` was not implemented for container image config and layer tarballs. Clients could inspect manifests but could not pull runnable images through Gatekeeper.
3. **Docker Hub Official Short-Name Resolution**:
   Requests for official Docker Hub images without the `library/` prefix (e.g., `nginx:latest`, `node:alpine`) under `docker-cache` were forwarded verbatim to `registry-1.docker.io/v2/nginx/...`, returning `HTTP 404` instead of resolving to `library/nginx`.

---

## 2. Decision

1. **Exact Manifest `mediaType` Fidelity (`_detect_oci_manifest_media_type`)**:
   - Inspect the cached manifest JSON and return its declared `mediaType` as the HTTP `Content-Type` header across both `/v2/chainguard-cache/` and `/v2/virtual/{registry_alias}/`.
   - Serve companion `.sbom.cdx.json`/`.cbom.cdx.json` files as `application/vnd.cyclonedx+json` and `.asc`/`.mldsa65`/checksum files as `text/plain; charset=utf-8`.
2. **Fail-Closed Virtual OCI Blob Pull-Through (`GET/HEAD /v2/virtual/{registry_alias}/{repo_path}/blobs/{digest}`)**:
   - Stream image config and layer blobs from upstream registries using RFC 6750 Bearer token negotiation (`_acquire_oci_bearer_token`) and redirect following (`httpx.AsyncClient(follow_redirects=True)`).
   - Enforce strict digest syntax (`^sha256:[0-9a-f]{64}$`), canonical path containment (`resolve_safe_relative_path`), per-blob single-flight async locking, and **fail-closed SHA-256 verification** against the requested digest prior to atomic promotion from quarantine to cache (returning `HTTP 502` and deleting any tampered staging file on mismatch).
   - Register the `/v2/virtual/.../blobs/{digest}` route ahead of the OCI 1.1 Referrers `/v2/{namespace}/.../blobs/{digest}` route so both endpoints coexist cleanly.
3. **Docker Hub Official Short-Name Normalization (`_normalize_oci_repo_path`)**:
   - For `registry_alias == "docker-cache"`, automatically normalize single-segment repository paths (e.g., `nginx` -> `library/nginx`, `node` -> `library/node`) across both manifest and blob pull-through routes.

---

## 3. Consequences

- **Positive**:
  - Standard `docker pull`, `docker compose`, and `docker manifest inspect` clients can pull multi-arch Docker Hub, GHCR, Quay, and Chainguard images directly through `/v2/virtual/<alias>/` with zero manifest `mediaType` errors.
  - Every cached container config and layer blob is cryptographically verified against its content-addressable `sha256:` digest before promotion and served with `X-Cache-Status: HIT|MISS` and `Docker-Content-Digest` headers.
- **Operational Note**:
  - Workstations pulling over LAN HTTP (`http://oss.jsigroup.local:8080`) must configure `"insecure-registries": ["oss.jsigroup.local:8080"]` in `/etc/docker/daemon.json` (or pull via TLS/HTTPS on the WAN/HAProxy endpoint).
