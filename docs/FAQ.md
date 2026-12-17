# Trusted OSS Harbor — Frequently Asked Questions (FAQ)

![Trusted OSS Harbor Unified Registry for AI Models, Software & Containers](images/trusted-registry-unified-ecosystem-infographic.png)

![Trusted OSS Harbor Unified Software, Homebrew & Container Pipeline](images/trusted-oss-verification-flow.png)

This standalone FAQ covers software component (PyPI, Maven, Homebrew on macOS) and OCI container verification, ORAS OCI 1.1 Referrers (SBOM/CBOM), dual-signature validation (GPG + NIST FIPS 204 ML-DSA-65), quarantine diagnostics, safe package upgrades, and signed-only pipeline enforcement in `trusted-oss-harbor`. For runnable walkthroughs, see [Section 4.6](operations-manual.md#46-pulling-signed-components--supporting-artifacts-with-oras-and-validating-the-proof), [Section 4.7](operations-manual.md#47-configuring-homebrew-on-macos-homebrew_api_domain--homebrew_bottle_domain--adr-0014), [Section 5](operations-manual.md#5-troubleshooting-http-451--debugging-component-lifecycle), and [Section 7](operations-manual.md#7-end-to-end-trusted-container-demo--inspecting-layers-sbomcbom-signatures--provenance-with-curl) of the Operations Manual, or run [`scripts/trusted_container_demo.sh`](../scripts/trusted_container_demo.sh), [`scripts/demo_container_acquisition_oras.sh`](../scripts/demo_container_acquisition_oras.sh), and [`scripts/demo_software_component_oras.sh`](../scripts/demo_software_component_oras.sh).

---

## 1. Why use a Trusted OSS Registry instead of pulling directly from Docker Hub, PyPI, or Maven Central?

Pulling directly from public registries exposes builds to three risks:
1. **Mutable tags**: Tags like `apache/airflow:slim-latest-python3.12` can change upstream without any change in your repository.
2. **Unscanned binaries**: Public registries do not enforce your organization's ClamAV malware policy or CVSS fail threshold (`CVSS < 7.0`).
3. **Missing cryptographic lineage**: Upstream artifacts lack your organization's dual signatures and signed CycloneDX 1.6 SBOM/CBOM attestations.

`trusted-oss-harbor` intercepts every cache miss in `packages/quarantine/`, scans it for malware and CVEs, generates CycloneDX 1.6 SBOM and CBOM manifests, dual-signs everything with **RSA-3072 GPG** and **NIST FIPS 204 ML-DSA-65**, records an HMAC-authenticated provenance entry, and promotes only clean artifacts to the trusted store.

---

## 2. How do I inspect a container's layers, SBOM, CBOM, and signature hashes using only `curl`?

Run the automated demo script against your Gatekeeper instance:

```bash
GATEKEEPER_URL=http://oss.jsigroup.local:8080 \
  NAMESPACE=docker-cache \
  REPO=apache/airflow \
  TAG=slim-latest-python3.12 \
  bash scripts/trusted_container_demo.sh
```

The script queries:
- `GET /v2/virtual/docker-cache/apache/airflow/manifests/slim-latest-python3.12` (OCI Image Index)
- `GET /v2/virtual/docker-cache/apache/airflow/manifests/sha256:<platform_digest>` (`linux/amd64` manifest containing the image config and all 24 layer digests)
- `GET /v2/docker-cache/apache/airflow/referrers/sha256:<platform_digest>` (OCI 1.1 Referrers returning CycloneDX 1.6 SBOM and CBOM digests)
- `GET /v2/docker-cache/apache/airflow/blobs/sha256:<bom_digest>` (content-addressed SBOM/CBOM JSON)
- `GET /v2/virtual/docker-cache/apache/airflow/manifests/sha256:<platform_digest>.asc` and `.mldsa65` (detached signature layers)

### Example Verified Output Tree (`apache/airflow:slim-latest-python3.12`)

```text
docker-cache/apache/airflow:slim-latest-python3.12  [OCI Image Index]
│  Digest: sha256:2d3e42b9de0eca948b9a869817068fedcb8a8eac9827b1e6215de3329d59335f
└── Platform Manifest (linux/amd64)
    │  Digest: sha256:f22518ba835f4b73d6b75ff32c6b4eda10a5ef0abac18f2d7c11ceced8b651b2  (4.7 KiB)
    ├── Image Config  (application/vnd.oci.image.config.v1+json, 22.7 KiB)
    │   └── sha256:09f01fae61878a378966ef7c9472ee388af4216560c3c0435056a573ff522cef
    ├── Container Layers (24 immutable filesystem layers)
    │   ├── Layer 01  177.1 KiB   sha256:c76ff3643382044a6a6dd7a482343bd6ae88018536beaccec1196a79768c7294  (tar+zstd)
    │   ├── Layer 02  37.66 MiB   sha256:2c92ce0a794ae71790367b8331d4f27171f920e302e6d5304165dc5439221697  (tar+zstd)
    │   │   ... (Layers 03–23 pinned by individual SHA-256 digests) ...
    │   └── Layer 24  32 B        sha256:4f4fb700ef54461cfa02571ae0db9a0dc1e0cdb5577484a6d75e68dc38e8acc1  (tar+gzip)
    ├── SBOM Manifest  (CycloneDX 1.6 — application/vnd.cyclonedx+json, 1.7 KiB)
    │   └── sha256:daa50ec6997f5c2da71081a35f780c3cfc488470a2bacd1777e3efd958dcde50
    ├── CBOM Manifest  (CycloneDX 1.6 — application/vnd.cyclonedx+json, 1.8 KiB)
    │   ├── Digest : sha256:c2c5b97348299c90a270d69595e3f603e35fa82368fba4e66efc2904a3ed7670
    │   └── Status : VERIFIED_INERT  [Assets: none (VERIFIED_INERT)]
    └── Signature Layers  (Registry Dual-Signed Proof)
        ├── Classical GPG (RSA-3072 .asc, 695 B)
        │   └── sha256:2468bc29afc104d7e1b14008628fe0a49d62a422c8905c2bf7657c6202142582
        └── Post-Quantum (NIST FIPS 204 ML-DSA-65 .mldsa65, 4.4 KiB)
            └── sha256:b6ab189fd1b084a4fa6007d885ddc0684e3288dedf0332343c526d7e330807ba
```

---

## 3. How do I fetch the Registry's public keys and prove an image is unaltered?

Fetch both public keys and the PQC fingerprint directly from Gatekeeper:

```bash
curl -fsSL http://oss.jsigroup.local:8080/keys/trusted-oss-pubkey.asc          -o trusted-oss-pubkey.asc
curl -fsSL http://oss.jsigroup.local:8080/keys/trusted-oss-mldsa65.pub         -o trusted-oss-mldsa65.pub
curl -fsSL http://oss.jsigroup.local:8080/keys/trusted-oss-mldsa65.fingerprint -o trusted-oss-mldsa65.fingerprint
```

Then verify the manifest, SBOM, and CBOM against both keys:

```bash
gpg --batch --import trusted-oss-pubkey.asc
GPG_FPR=$(gpg --with-colons --fingerprint | awk -F: '$1=="fpr"{print $10; exit}')
printf '%s:6:\n' "${GPG_FPR}" | gpg --batch --import-ownertrust
gpg --verify manifest.json.asc manifest.json
python3 client-templates/pqc-verify.py manifest.json manifest.json.mldsa65 trusted-oss-mldsa65.pub
```

Because the OCI manifest embeds the SHA-256 digest of the image config and every filesystem layer, verifying the manifest signature proves no layer was modified. Changing even 1 byte causes both `gpg --verify` and `pqc-verify.py` to fail closed and reject execution.

---

## 4. Why does Gatekeeper dual-sign with both GPG (RSA-3072) and NIST FIPS 204 ML-DSA-65?

- **RSA-3072 GPG (`.asc`)** integrates directly with existing build tools (`gpg`, Maven `pgpverify-maven-plugin`, standard Linux package tooling).
- **NIST FIPS 204 ML-DSA-65 (`.mldsa65`)** provides post-quantum lattice-based signatures immune to Shor's algorithm, protecting long-lived provenance records and container attestations from "Harvest Now, Forge Later" threats.

You can select which signature mode your client verifies via `--sig-mode` in [`scripts/trusted_container_demo.sh`](../scripts/trusted_container_demo.sh) (see [ADR-0012](adr/0012-selectable-signature-verification-modes-and-oci-container-demo.md)):
- `--sig-mode classic` — verifies **only** RSA-3072 GPG (`.asc`, no `dilithium-py` required)
- `--sig-mode pqc` — verifies **only** NIST FIPS 204 ML-DSA-65 (`.mldsa65`, no `gpg` required)
- `--sig-mode both` *(default)* — verifies **both** classical GPG (`[ultimate]`) and ML-DSA-65, with optional `EXPECTED_GPG_FPR` / `EXPECTED_PQC_FPR` pinning.

---

## 5. What is the difference between the SBOM and CBOM referrers?

- **SBOM (`sbom.cdx.json`)**: Software Bill of Materials listing component identity, PURL, version, and dependencies (including Wolfi APK OS packages extracted from OCI layers) in CycloneDX 1.6 format.
- **CBOM (`cbom.cdx.json`)**: Cryptographic Bill of Materials listing algorithms, key sizes, TLS protocols, X.509/JKS certificates, and PQC primitives discovered inside container layers or package archives. Gatekeeper classifies **Active Risks** (expired/weak/non-CA certificates, non-root SHA-1 chains, activated OpenSSL legacy providers, weak code calls) separately from **Passive Risks** (self-signed SHA-1 root CAs in truststores, policy-disabled runtime symbols, quantum-vulnerable classical anchors), tracks **Compiled Risk vs. Coding Risk** (`PQC_COMPILED_BUT_UNUSED` when PQC-ready libraries ship unused by application code), and surfaces `trusted-oss.crypto.*` annotations on OCI 1.1 Referrers and `GET /catalog/crypto-risk`. Only inspected artifacts with zero primitives and zero risks receive `VERIFIED_INERT`; manifest-only OCI scans without layers report `MANIFEST_ONLY_UNINSPECTED`.

---

## 6. How do I verify that the Registry scanned the container for malware and CVEs?

Query the HMAC-authenticated provenance log (`GET /audit/provenance`) filtered by the manifest's SHA-256 hex digest:

```bash
TOKEN="<your_gatekeeper_admin_token>"
TOTAL=$(curl -fsSL -H "X-Gatekeeper-Token: ${TOKEN}" "http://oss.jsigroup.local:8080/audit/provenance?limit=1" | jq -r '.total')
OFFSET=$(( TOTAL > 500 ? TOTAL - 500 : 0 ))
curl -fsSL -H "X-Gatekeeper-Token: ${TOKEN}" "http://oss.jsigroup.local:8080/audit/provenance?offset=${OFFSET}&limit=500" | jq --arg sha "<manifest_sha256_hex>" '
  [.records[] | select(.sha256 == $sha)] | last
  | {timestamp, ecosystem, artifact, sha256, clamav_status, cve_status, max_cvss, cbom_scan_status, pqc_status, attestation_hmac}
'
```

Every record is signed with the Registry's persistent HMAC key (`/data/keys/provenance.hmac.key`) and records the exact ClamAV verdict (`CLAMD_OK`), CVE verdict (`CLEAN (max CVSS < 7.0)`), and dual-signature paths.

---

## 7. What happens if an artifact contains malware or a High/Critical CVE (`CVSS >= 7.0`)?

Gatekeeper aborts promotion, deletes the quarantined file, logs a `BLOCKED` event to `/audit/activity`, and responds with **`HTTP 451 Unavailable For Legal Reasons`**. Because Gatekeeper never signs blocked artifacts, a signed-only pipeline cannot run them. Use [Section 5 of the Operations Manual](operations-manual.md#5-troubleshooting-http-451--debugging-component-lifecycle) to inspect the block reason and find the newest clean replacement.

---

## 8. How do we enforce signed-only execution in CI/CD and production?

1. **Pre-flight CI Gate**: Require [`client-templates/github-actions-verify-component.yml`](../client-templates/github-actions-verify-component.yml) before build or deploy jobs (`if: ${{ needs.verify-base-image.outputs.approved == 'true' }}`).
2. **Pin by Immutable Digest**: Never execute mutable tags (`docker run apache/airflow:slim-latest-python3.12`). Always execute the verified digest:
   ```bash
   docker run --rm apache/airflow@sha256:f22518ba835f4b73d6b75ff32c6b4eda10a5ef0abac18f2d7c11ceced8b651b2 airflow version
   ```
3. **WAN mTLS Defense-in-Depth**: Over WAN, pfSense IP filtering (`github_actions_cidrs`) + HAProxy mutual TLS (`Trusted-OSS-GitHub-Client-CA`) ensure only authorized runners can query the Registry.

---

## 9. What if I want to continue using my existing pipeline to pull just the container image—won't pulling take longer, or will the image hash change compared to the public repo?

- **The image hash never changes.** `trusted-oss-harbor` does not rebuild, repackage, or mutate the upstream container manifest or any of its filesystem layers. The CycloneDX 1.6 SBOM, CBOM, GPG `.asc`, and ML-DSA-65 `.mldsa65` signatures attach externally via **OCI 1.1 Referrers** and sidecars—never inside the image manifest. For example, `apache/airflow:slim-latest-python3.12` (`linux/amd64`) keeps the exact same digest (`sha256:f22518ba835f4b73d6b75ff32c6b4eda10a5ef0abac18f2d7c11ceced8b651b2`) and all 24 layer digests as Docker Hub.
- **Pulls are faster after the first cache miss, not slower.** Only the first pull of a new tag incurs a brief quarantine scan (ClamAV + OSV/Trivy + SBOM/CBOM + dual signing). Every subsequent pull hits the local TrueNAS ZFS cache (`X-Cache-Status: HIT`), avoiding internet latency and Docker Hub pull rate limits (`HTTP 429`).
- **Existing pipelines pull only the image.** Standard `docker pull`, `podman pull`, or Kubernetes pulls fetch only the container manifest and layers—they do not download the SBOM, CBOM, or signature artifacts unless a verification step explicitly requests them. Your existing pipeline keeps working unchanged while still gaining fail-closed `HTTP 451` protection against malware and High/Critical CVEs.

---

## 10. How do I use `oras` to query a software component, see which versions are quarantined (and why), and get known-safe versions to bump my local packages?

The underlying OCI registry, content-addressable storage, and OCI 1.1 Referrers capability come from the open-source **CNCF Harbor** project. Gatekeeper sits in front of Harbor to unify **PyPI, Maven, and OCI** quarantine scanning, dual signing, and advisory reporting. Pair **`oras`** with Gatekeeper's catalog APIs—or run the interactive FAQ #10 demo scripts—to query components, inspect quarantined versions with their block reasons, and bump local packages to verified safe versions.

### Quick Interactive Demo (Bash & PowerShell)

Run the paginated walkthrough (mirrors the container ORAS demos, with `--open-dashboard` / `-OpenDashboard` to launch the browser UI automatically):

```bash
# Linux / macOS (Bash)
./scripts/demo_software_component_oras.sh "pypi:requests" --oci-image "chainguard/jre:latest" --open-dashboard

# Windows / Cross-Platform (PowerShell)
.\scripts\demo_software_component_oras.ps1 "pypi:requests" -OciImage "chainguard/jre:latest" -OpenDashboard
```

### Step 1 — Query a Component and Its Embedded Software Packages with `oras`

For OCI containers or ORAS-stored software bundles, use `oras` to resolve the immutable digest, discover attached CycloneDX 1.6 SBOM/CBOM referrers (including `trusted-oss.crypto.*` risk annotations), and fetch the SBOM to list every embedded software package:

```bash
export REGISTRY="oss.jsigroup.local:8080"
export COMPONENT="chainguard-cache/chainguard/jre:latest"

# 1. Resolve the immutable digest and view attached SBOM/CBOM referrers
oras resolve --plain-http "${REGISTRY}/${COMPONENT}"
oras discover --plain-http \
  --artifact-type application/vnd.cyclonedx+json \
  --format tree \
  "${REGISTRY}/${COMPONENT}"

# 2. Fetch the CycloneDX 1.6 SBOM blob and list embedded software components
SBOM_DIGEST=$(oras discover --plain-http \
  --artifact-type application/vnd.cyclonedx+json \
  --format json "${REGISTRY}/${COMPONENT}" \
  | jq -r '.referrers[] | select(.annotations["io.cyclonedx.type"]=="sbom") | .digest')

oras blob fetch --plain-http --output ./sbom.cdx.json \
  "${REGISTRY}/chainguard-cache/chainguard/jre@${SBOM_DIGEST}"

jq -r '.components[]? | "\(.name)@\(.version) (\(.purl // "n/a"))"' ./sbom.cdx.json
```

For native **PyPI** or **Maven** packages (served over `/pypi/` and `/maven/` rather than OCI `/v2/`), query `/bom/lookup` by Package URL (PURL) to retrieve the same signed CycloneDX 1.6 SBOM/CBOM and detached signatures:

```bash
curl -fsSL "http://${REGISTRY}/bom/lookup?purl=pkg:pypi/requests@2.32.3&bom_type=sbom&include_signatures=true" \
  | jq '{purl, artifact_sha256, has_gpg_sig: (.signature_gpg | length > 0), has_pqc_sig: (.signature_mldsa65 | length > 0)}'
```

### Step 2 — List Quarantined Components and Why Gatekeeper Blocked Them

Query `/catalog/advisories` to see every `QUARANTINED` or `VULNERABLE` component across `pypi`, `maven`, and `oci` (or filter to one ecosystem/component). Each record includes the exact **CVE IDs**, **CVSS score**, **severity**, clickable **OSV/NVD links**, the **safe replacement version** (`superseded_by`), and ready-to-run **`remediation_guidance`**:

```bash
# All quarantined/vulnerable components across PyPI, Maven, and OCI
curl -fsSL "http://${REGISTRY}/catalog/advisories" | jq '.advisories[] | {
  ecosystem,
  component,
  quarantined_version: .version,
  status,
  severity,
  max_cvss,
  cve_ids,
  suggested_safe_version: (.superseded_by | if . == "" then "none cached yet" else . end),
  remediation_guidance
}'

# Filter to a single software package (e.g., PyPI 'requests' or Maven 'spring-boot-starter-web')
curl -fsSL "http://${REGISTRY}/catalog/advisories?ecosystem=pypi&component=requests" | jq '.advisories'
```

To inspect real-time pull-through blocks that never entered the trusted cache—such as **ClamAV malware detections**, **Zip-Slip / encrypted archive violations**, or **`CVSS >= 7.0` rejects**—check `/audit/activity`:

```bash
curl -fsSL -H "X-Gatekeeper-Token: <token>" "http://${REGISTRY}/audit/activity?limit=25" \
  | jq '.events[] | select(.event | test("BLOCKED|QUARANTINED")) | {timestamp, event, ecosystem, component, version, details}'
```

### Step 3 — Find Updated Known-Safe Versions and Bump Local Packages

Query `/catalog/vulnerabilities` to compare quarantined versions against every currently cached `CLEAN` version and the active `serving_latest_version`:

```bash
curl -fsSL "http://${REGISTRY}/catalog/vulnerabilities?ecosystem=pypi&components=requests" | jq '{
  cvss_threshold: .cvss_fail_threshold,
  recommended_safe_version: (.history[0].serving_latest_version // "none"),
  clean_cached_versions: [.components[] | select(.vulnerability_status == "CLEAN") | {version, tags, max_cvss}],
  quarantined_versions: [.quarantined[] | {version, max_cvss, cve_ids, reason: .cve_status, safe_replacement: .superseded_by}]
}'
```

For a formatted terminal table—or to have `oss-engine` automatically pull, scan, dual-sign, and tag the newest clean upstream release when no safe version is cached yet—run [`scripts/catalog_frontend.py`](../scripts/catalog_frontend.py):

```bash
# View Cached (Releasable), Quarantined (Blocked + Reasons), and Active 'latest' tables
python3 scripts/catalog_frontend.py --url "http://${REGISTRY}" --ecosystem pypi --components requests --advisories

# If no clean replacement is cached yet, fetch, scan, and tag the newest safe upstream release
GATEKEEPER_ADMIN_TOKEN="<token>" \
  python3 scripts/catalog_frontend.py --url "http://${REGISTRY}" --ecosystem pypi --components requests --remediate --wait
```

Once you have the `recommended_safe_version` (or `superseded_by`), apply the suggested bump in your local project manifest:
- **Python (`pyproject.toml` / `requirements.txt`)**: `uv add 'requests>=<safe_version>'` or `pip install 'requests==<safe_version>'`
- **Java (`pom.xml` / `build.gradle`)**: update `<version>` to `<safe_version>`
- **Containers (`Dockerfile` / Helm)**: pull the clean tag, resolve its digest with `oras resolve`, and pin `FROM <repo>@sha256:<digest>`

### Step 4 — Launch the Security Advisory Center UI in a Browser (Operator Triage)

Any operator can inspect quarantined packages, severity badges (`CRITICAL`/`HIGH`), clickable **OSV.dev / NVD** links, and clean **`UPGRADE_TO`** versions in the zero-JS HTML **Security Advisory Center** (and subscribe via RSS 2.0 at `/catalog/advisories.rss`):

```bash
# Linux
xdg-open "http://oss.jsigroup.local:8080/catalog/advisories/dashboard"

# macOS
open "http://oss.jsigroup.local:8080/catalog/advisories/dashboard"

# Windows PowerShell
Start-Process "http://oss.jsigroup.local:8080/catalog/advisories/dashboard"
```

When full **CNCF Harbor** is deployed, operators can also open the Harbor Web Portal (`https://<harbor-host>/harbor/projects`) to browse OCI/Helm/ORAS repositories, Trivy scan summaries, and attached SBOM/CBOM accessories directly.

---

## 11. How do I configure Homebrew on macOS to pull, cache, scan, and dual-sign packages through `trusted-oss-harbor`?

Modern Homebrew (v4+) downloads formula metadata from a JSON API and prebuilt binary bottles as OCI blobs from `ghcr.io/v2/homebrew/core`. Gatekeeper caches both under `/homebrew/api/` and `/homebrew/bottles/` (see [ADR-0014](adr/0014-homebrew-macos-pull-through-cache-and-bottle-attestation.md)):

1. **Configure your macOS shell** by sourcing [`client-templates/homebrew-trusted-oss.zsh`](../client-templates/homebrew-trusted-oss.zsh) (or adding these exports to `~/.zshrc`):
   ```zsh
   export HOMEBREW_API_DOMAIN="http://oss.jsigroup.local:8080/homebrew/api"
   export HOMEBREW_BOTTLE_DOMAIN="http://oss.jsigroup.local:8080/homebrew/bottles"
   export HOMEBREW_NO_INSTALL_FROM_API=0
   export HOMEBREW_NO_AUTO_UPDATE=1
   ```
   *(Over WAN behind pfSense HAProxy mTLS, switch the URL to `https://oss.yourdomain.com` and set `export HOMEBREW_CURLRC="$HOME/.brew-curlrc"` with your `cert` and `key` paths.)*
2. **Install packages normally**:
   ```zsh
   brew install jq oras openssl@3
   ```
   On the first pull (`X-Cache-Status: MISS`), Gatekeeper streams the bottle into `packages/quarantine/homebrew/`, scans it with **ClamAV + Zip-Slip/archive guard + OSV/Trivy (`CVSS < 7.0`)**, generates **CycloneDX 1.6 SBOM/CBOM**, dual-signs with **RSA-3072 GPG (`.asc`) + NIST FIPS 204 ML-DSA-65 (`.mldsa65`)**, and promotes it to `packages/trusted-homebrew/bottles/`. Infected or `CVSS >= 7.0` bottles fail closed with `HTTP 451`. Every subsequent Mac on the LAN gets an instant `X-Cache-Status: HIT`.
3. **Verify posture, BOMs, and signatures**:
   ```zsh
   # Check cached clean vs. quarantined Homebrew bottles
   curl -fsSL "http://oss.jsigroup.local:8080/catalog/vulnerabilities?ecosystem=homebrew&components=openssl@3" | jq '.summary, .components'

   # Fetch signed CycloneDX 1.6 SBOM/CBOM by canonical Homebrew PURL
   curl -fsSL "http://oss.jsigroup.local:8080/bom/lookup?purl=pkg:brew/openssl@3&bom_type=sbom&include_signatures=true" | jq '{purl, artifact_sha256, has_gpg: (.signature_gpg|length>0), has_pqc: (.signature_mldsa65|length>0)}'
   ```

---

## 12. How do I use `oras` to query a Homebrew software component, see which Homebrew bottles are quarantined (and why), and get known-safe versions to bump my local macOS packages?

Because modern Homebrew (v4+) packages binary bottles as **OCI artifacts** on `ghcr.io/v2/homebrew/core/<formula>`—and `trusted-oss-harbor` builds on open-source **CNCF Harbor** + Gatekeeper—you can inspect Homebrew bottle manifests and attached CycloneDX 1.6 SBOM/CBOM attestations with **`oras`**, then query Gatekeeper's advisory and catalog APIs to list quarantined bottles, inspect exact block reasons, and bump local macOS packages to verified safe versions.

### Step 1 — Query a Homebrew Component and Its Signed BOMs with `oras` + `/bom/lookup`

Use `oras` against Gatekeeper's GHCR virtual OCI cache to resolve a Homebrew formula's immutable bottle index digest, inspect per-macOS-architecture bottle blobs (`arm64_sequoia`, `sonoma`, etc.), and discover attached CycloneDX 1.6 SBOM/CBOM referrers:

```bash
export REGISTRY="oss.jsigroup.local:8080"
export BREW_OCI="virtual/ghcr-cache/homebrew/core/openssl@3:3.4.0"

# 1. Resolve the immutable OCI digest for the Homebrew bottle index
oras resolve --plain-http "${REGISTRY}/${BREW_OCI}"

# 2. Fetch the OCI index manifest to inspect platform bottle digests & annotations
oras manifest fetch --plain-http "${REGISTRY}/${BREW_OCI}" \
  | jq '{mediaType, manifests: [.manifests[] | {platform: .annotations["sh.brew.bottle.tag"], digest}]}'

# 3. Discover attached CycloneDX 1.6 SBOM/CBOM referrers (including trusted-oss.crypto.* posture)
oras discover --plain-http \
  --artifact-type application/vnd.cyclonedx+json \
  --format tree \
  "${REGISTRY}/${BREW_OCI}"
```

For bottles pulled through `HOMEBREW_BOTTLE_DOMAIN` (`/homebrew/bottles/`), retrieve the same signed CycloneDX 1.6 SBOM/CBOM and detached GPG + ML-DSA-65 signatures by canonical Homebrew PURL (`pkg:brew/<formula>`):

```bash
curl -fsSL "http://${REGISTRY}/bom/lookup?purl=pkg:brew/openssl@3&bom_type=sbom&include_signatures=true" \
  | jq '{purl, artifact_sha256, has_gpg_sig: (.signature_gpg | length > 0), has_pqc_sig: (.signature_mldsa65 | length > 0)}'
```

### Step 2 — See Which Homebrew Bottles Are Quarantined and Why

Query `/catalog/advisories?ecosystem=homebrew` to list every `QUARANTINED` or `VULNERABLE` Homebrew formula with its **CVE IDs**, **CVSS score**, **severity**, clickable **OSV/NVD links**, **safe replacement version** (`superseded_by`), and ready-to-run **`remediation_guidance`**:

```bash
# List all quarantined Homebrew components and why Gatekeeper blocked them
curl -fsSL "http://${REGISTRY}/catalog/advisories?ecosystem=homebrew" | jq '.advisories[] | {
  formula: .component,
  quarantined_version: .version,
  status,
  severity,
  max_cvss,
  cve_ids,
  suggested_safe_version: (.superseded_by | if . == "" then "none cached yet" else . end),
  remediation_guidance
}'

# Filter to a single Homebrew formula (e.g., openssl@3 or jq)
curl -fsSL "http://${REGISTRY}/catalog/advisories?ecosystem=homebrew&component=openssl@3" | jq '.advisories'
```

To inspect real-time pull-through blocks (ClamAV malware detections, Zip-Slip/encrypted archive violations, or `CVSS >= 7.0` rejects that returned `HTTP 451`), filter `/audit/activity` for `homebrew`:

```bash
curl -fsSL -H "X-Gatekeeper-Token: <token>" "http://${REGISTRY}/audit/activity?limit=25" \
  | jq '.events[] | select(.ecosystem == "homebrew" and (.event | test("BLOCKED|QUARANTINED"))) | {timestamp, event, component, version, details}'
```

### Step 3 — Find Updated Known-Safe Versions and Bump Local macOS Packages

Query `/catalog/vulnerabilities?ecosystem=homebrew` to compare quarantined bottles against currently cached `CLEAN` versions and the active `serving_latest_version`:

```bash
curl -fsSL "http://${REGISTRY}/catalog/vulnerabilities?ecosystem=homebrew&components=openssl@3" | jq '{
  cvss_threshold: .cvss_fail_threshold,
  recommended_safe_version: (.history[0].serving_latest_version // "none"),
  clean_cached_versions: [.components[] | select(.vulnerability_status == "CLEAN") | {version, tags, max_cvss, pqc_signed}],
  quarantined_versions: [.quarantined[] | {version, max_cvss, cve_ids, reason: .cve_status, safe_replacement: .superseded_by}]
}'
```

Then bump your local macOS packages using the verified safe version (with [`client-templates/homebrew-trusted-oss.zsh`](../client-templates/homebrew-trusted-oss.zsh) sourced so `HOMEBREW_API_DOMAIN` and `HOMEBREW_BOTTLE_DOMAIN` point at Gatekeeper):

```zsh
# Upgrade a single formula to the verified safe cached bottle
brew upgrade openssl@3

# Verify the formula's Trusted OSS posture after upgrading
brew_trusted_verify openssl@3

# Or open the Security Advisory Center UI in macOS Safari/Chrome to review all Homebrew advisories
open "http://oss.jsigroup.local:8080/catalog/advisories/dashboard"
```

Operators can also subscribe to Homebrew-only alerts via RSS 2.0 at `http://oss.jsigroup.local:8080/catalog/advisories.rss?ecosystem=homebrew`.

---

## 13. How do I use the Trusted Registry with LLMs (and harnesses like Pi) and change `llama.cpp` to pull from the Trusted Registry via `oras` instead of Hugging Face directly?

Pulling GGUF or Safetensors weights directly from `huggingface.co` (for example with `llama-server -hf ...`) bypasses antivirus scanning, CycloneDX SBOM/CBOM lineage, and dual-signature verification—and exposes workstations to mutable upstream branches. Instead, store vetted model weights as **OCI artifacts** in **CNCF Harbor** via **`oras`**, verify their attached SBOM/CBOM and dual signatures, and point `llama.cpp` and agent harnesses like **Pi** at the verified local model.

### Step 1 — Publish a Vetted Model & Attestations into Harbor with `oras` (One-Time Ingest)

After scanning the GGUF model with ClamAV and generating its CycloneDX 1.6 SBOM/CBOM and dual signatures (`.asc` + `.mldsa65`), push the model and attach its OCI 1.1 Referrers to Harbor:

```bash
export HARBOR_REGISTRY="oss.jsigroup.local:8880"
export MODEL_REPO="${HARBOR_REGISTRY}/ai-models/qwen2.5-coder-14b"

# 1. Push the vetted GGUF weights and model card as an OCI artifact
oras push --plain-http "${MODEL_REPO}:q4_k_m" \
  --artifact-type application/vnd.gguf.model \
  qwen2.5-coder-14b-instruct-q4_k_m.gguf:application/octet-stream \
  model-card.json:application/json

# 2. Attach CycloneDX 1.6 SBOM/CBOM and NIST FIPS 204 ML-DSA-65 attestation via OCI 1.1 Referrers
oras attach --plain-http \
  --artifact-type application/vnd.cyclonedx+json \
  "${MODEL_REPO}:q4_k_m" \
  ./qwen2.5-coder-14b.sbom.cdx.json

oras attach --plain-http \
  --artifact-type application/vnd.fips204.attestation \
  "${MODEL_REPO}:q4_k_m" \
  ./qwen2.5-coder-14b.mldsa65
```

### Step 2 — Replace Direct Hugging Face Pulls in `llama.cpp` with `oras` Digest-Pinned Pulls

Stop passing `-hf` / `--hf-repo` to `llama-server` or `llama-cli` (which downloads directly from `huggingface.co`):

```bash
# BEFORE — pulls directly from Hugging Face (unscanned, mutable tag, external WAN traffic)
# llama-server -hf Qwen/Qwen2.5-Coder-14B-Instruct-GGUF:Q4_K_M --port 8081
```

Instead, resolve the immutable digest with `oras`, inspect its attached SBOM/signature referrers, pull the verified GGUF file from your local Harbor cache, and launch `llama-server` offline (`HF_HUB_OFFLINE=1` prevents any fallback to Hugging Face):

```bash
# AFTER — pull from Trusted OSS Harbor via ORAS, verify referrers, and run llama-server offline
export HARBOR_REGISTRY="oss.jsigroup.local:8880"
export MODEL_REPO="${HARBOR_REGISTRY}/ai-models/qwen2.5-coder-14b"
export MODEL_DIR="${HOME}/.cache/trusted-models/qwen2.5-coder-14b"
export HF_HUB_OFFLINE=1
mkdir -p "${MODEL_DIR}"

# 1. Resolve the tag to an immutable SHA-256 digest
MODEL_DIGEST=$(oras resolve --plain-http "${MODEL_REPO}:q4_k_m")
echo "Pinned model digest: ${MODEL_DIGEST}"

# 2. Inspect attached SBOM/CBOM and post-quantum signature referrers
oras discover --plain-http --format tree "${MODEL_REPO}@${MODEL_DIGEST}"

# 3. Pull the verified GGUF weights from the local ZFS-backed Harbor cache
oras pull --plain-http "${MODEL_REPO}@${MODEL_DIGEST}" -o "${MODEL_DIR}"

# 4. Serve the verified local GGUF with llama.cpp (OpenAI-compatible /v1 API)
llama-server \
  -m "${MODEL_DIR}/qwen2.5-coder-14b-instruct-q4_k_m.gguf" \
  --alias "trusted/qwen2.5-coder-14b" \
  --host 127.0.0.1 \
  --port 8081 \
  --ctx-size 32768
```

*(Optionally pull and verify the detached `.asc` and `.mldsa65` signatures against `/keys/trusted-oss-pubkey.asc` and `/keys/trusted-oss-mldsa65.pub` using `gpg --verify` and `python3 client-templates/pqc-verify.py` before starting `llama-server`.)*

### Step 3 — Point an Agent Harness Like Pi (`pi`) at the Trusted Local `llama-server`

Register your local `llama-server` endpoint as an OpenAI-compatible provider in `~/.pi/agent/models.json`:

```json
{
  "providers": {
    "trusted-llama": {
      "baseUrl": "http://127.0.0.1:8081/v1",
      "api": "openai-completions",
      "apiKey": "trusted-local",
      "models": [
        {
          "id": "trusted/qwen2.5-coder-14b",
          "name": "Qwen 2.5 Coder 14B (Trusted OSS Harbor)",
          "contextWindow": 32768,
          "maxTokens": 8192
        }
      ]
    }
  }
}
```

Then launch **Pi** against the verified local model:

```bash
pi --provider trusted-llama --model trusted/qwen2.5-coder-14b
```

Every inference request now runs against an immutable, virus-scanned, SBOM-attested, dual-signed model pulled via `oras` from your local Trusted OSS Harbor registry—with zero runtime calls to Hugging Face.

---

## How are cached components kept up to date against newly disclosed CVEs and updated ClamAV virus signatures?

Harbor natively updates its Trivy database for OCI images stored in Harbor's internal DB, but does **not** perform SBOM-based drift tracking, non-OCI scanning, ClamAV virus rescanning, or signed OCI 1.1 scan report referrer updates. Gatekeeper handles this directly ([ADR 0018](adr/0018-sbom-driven-vulnerability-drift-and-oci-scan-report-referrers.md)):

1. **Generate SBOM once, track CVE drift continuously**: During scheduled sweeps (`CVE_RESCAN_INTERVAL_SECONDS=3600`, every 1 hour), Gatekeeper reads each cached component's `.sbom.cdx.json`, batches its canonical PURLs against **OSV.dev / NVD** (and optional `trivy sbom`), and computes a structured drift delta (`added_cves`, `removed_cves`, `severity_changed`, `new_fixes_available`).
2. **ClamAV DB-version-gated malware rescanning**: Gatekeeper queries `clamd` via `zVERSION` and only re-streams cached artifacts when `freshclam` advances the live virus signature database revision. Any artifact newly flagged as malware is immediately quarantined (`QUARANTINED_MALWARE`).
3. **Atomic In-Place Replacement of Dual-Signed OCI 1.1 Scan Report Referrers**: The cached artifact blob, `.sbom.cdx.json`, and `.cbom.cdx.json` are **never mutated**. On no-op sweeps, nothing is rewritten. Whenever findings or ClamAV DB versions change, Gatekeeper atomically replaces `<artifact>.scan-report.cdx.json` (`v1 → v2`), re-signs it with **GPG (`.asc`)** and **ML-DSA-65 (`.mldsa65`)**, and immediately serves the updated content-addressed digest via `/v2/{namespace}/{repo}/referrers/{digest}` (with `trusted-oss.scan.*` annotations) and `GET /bom/scan-report?purl=...` in `<10ms` with zero rescan latency on future downloads.
4. **Idle-Time Retroactive Backfill**: Pre-existing cached components missing `.scan-report.cdx.json` are backfilled automatically during quiet windows (`IDLE_SCAN_REPORT_BACKFILL_ENABLED=true`, quiet for `30s`, `concurrency=1`, micro-batches of `25`, prioritized `oci -> homebrew -> pypi -> maven`), yielding immediately to live developer/CI traffic. Track coverage via `GET /catalog/vulnerabilities` (`scan_report_coverage_pct`) or trigger an on-demand batch via `POST /catalog/backfill-scan-reports?ecosystem=oci&limit=50`.

![Trusted OSS Scan Report Lifecycle: Acquisition, Hourly Reassessment & Instant Cache Reads](images/trusted-oss-scan-report-lifecycle-cadence.png)

---

## How often is an updated scan report provided, and why do I **only** need to re-pull the scan report (not the component) to see CVE posture changes?

Gatekeeper reassesses every cached component's vulnerability posture **every 1 hour** (`CVE_RESCAN_INTERVAL_SECONDS=3600`, or on-demand via `POST /catalog/remediate`) by batch-querying the component's immutable `.sbom.cdx.json` PURLs against **OSV.dev / NVD / Trivy SBOM** and checking ClamAV's live `zVERSION` database revision.

- **When nothing changed**: The sweep is a **NO-OP**—zero files are rewritten and the existing signed `.scan-report.cdx.json` digest stays identical.
- **When CVEs or ClamAV signatures change**: Gatekeeper atomically replaces **only** `<artifact>.scan-report.cdx.json` (`v1 → v2`), re-signs it with **GPG (`.asc`)** and **ML-DSA-65 (`.mldsa65`)**, and updates the OCI 1.1 Referrer index (`/v2/{ns}/{repo}/referrers/{digest}`).

Because the underlying software artifact, `.sbom.cdx.json`, and `.cbom.cdx.json` are **cryptographically immutable**, their contents never change when a new CVE is disclosed. Therefore, CI/CD gates, security dashboards, and developers **only** need to re-fetch the tiny, detached `.scan-report.cdx.json` referrer (`GET /bom/scan-report?purl=...` or `oras discover`) whenever they want the latest vulnerability posture—getting an instant `<10ms` cache hit with fresh dual-signed proof without ever re-downloading the artifact, SBOM, or CBOM. If a newly disclosed CVE crosses the policy threshold (`CVSS >= 7.0`) or malware is detected, the artifact is quarantined and any download attempt immediately returns a **customized `HTTP 451`** containing the security posture, advisory links, and a direct link (`Link: <...>; rel="successor-version"`) to the newest `CLEAN` version available in the cache.

---

## Why did multiple quarantined versions of a package share identical GHSAs, and how are circular digest recommendations prevented?

When a vulnerability resides in a **transitive dependency** (for example, `anyio < 4.14.2` pulled in via broad version ranges by both `pypi:starlette@1.9.0` and `pypi:starlette@1.10.0`), every cached version of the parent package inherits the same advisories until the transitive dependency is upgraded or pinned. Per [ADR 0019](adr/0019-two-phase-remediation-and-clean-only-digest-recommendations.md), Gatekeeper prevents circular upgrade recommendations (`1.9.0 <-> 1.10.0`) at two layers:

1. **Two-phase remediation**: `remediate_vulnerable_components()` quarantines all newly vulnerable artifacts across the sweep *before* invoking `_try_upgrade_component()` with an exclusion set of all quarantined/vulnerable versions, eliminating concurrent cache-hit cross-recommendations.
2. **CLEAN-only digest & advisory filtering**: Both the Daily Digest (`gatekeeper/app/notifications.py`) and the Advisories feed (`gatekeeper/app/advisories.py`) validate every `superseded_by` candidate against the current snapshot's `CLEAN` set and exclude all quarantined/non-`CLEAN` versions—displaying `None cached yet` instead of recommending another vulnerable version.

---

## Why can a single-container TrueNAS (Celeron) appliance spike CPU/RAM, and how is it tuned differently from Kubernetes?

In Kubernetes (`trusted-oss-k8s`), `oss-frontend`, `oss-engine`, `clamav`, and `oss-bus` run as separate pods that scale independently. On a single-container NAS appliance (`config/truenas/docker-compose.yml`), all four daemons (`clamd`, `freshclam`, `uvicorn`, and `nginx`) share one container and a low-core-count NAS CPU. Per [ADR 0020](adr/0020-single-container-nas-pacing-and-clamav-rescan-budgeting.md), `trusted-oss-harbor` prevents resource spikes through four controls:

1. **O(N) Idle Backfill & Deferred-Report ClamAV Skip**: `backfill_missing_scan_reports()` loads `provenance.jsonl` once per batch and targets only the discovered missing artifacts directly (no repeated directory walks), while hourly sweeps skip ClamAV DB rescans on pre-upgrade artifacts deferred to idle backfill.
2. **Budgeted ClamAV DB Rescans (`CLAMAV_RESCAN_MAX_PER_SWEEP`)**: When `freshclam` updates virus signatures, Gatekeeper trickles rescans across sweeps (e.g., `25` per sweep on TrueNAS) instead of re-streaming 100% of cached artifacts at once.
3. **Half-RAM ClamAV Reloads & Calmer Cadence**: `config/clamav/clamd.conf` sets `ConcurrentDatabaseReload no` (cutting reload RAM from ~2.6 GB to ~1.3 GB) and `MaxThreads 4`, while `config/clamav/freshclam.conf` checks every 6 hours (`Checks 4`).
4. **Non-Blocking Event Loop & Compose Limits**: Archive inspection (`inspect_archive_safety`), SHA hashing, and dual GPG/ML-DSA-65 signing run in worker threads (`asyncio.to_thread`), and `config/truenas/docker-compose.yml` enforces `cpus: "1.5"`, `memory: 2560M`, and `RESCAN_CONCURRENCY=1` / `RESCAN_ITEM_DELAY_SECONDS=0.5`.

```mermaid
flowchart LR
    FC["freshclam (Checks 4 / 6h)"] -->|"Reload (ConcurrentDatabaseReload no)"| CL["clamd (MaxThreads 4, ~1.3 GB)"]
    SW["Sweep (6h) / Idle Backfill (O(N))"] -->|"Budget <= 25/sweep"| TH["Worker Thread (Archive + SHA + GPG/ML-DSA)"]
    TH -->|"INSTREAM"| CL
    TH -->|"Paced (0.5s-1.5s)"| ZFS["TrueNAS ZFS (/data)"]
```


## 11. How do I query audit logs and catalog status after the security hardening update?

Per [ADR 0021](adr/0021-hardening-unauthenticated-api-surface-and-removing-debug-channels.md), internal operational endpoints (`/audit/provenance`, `/audit/activity`, `/catalog/status`, `/catalog/retention`) are now gated behind the `X-Gatekeeper-Token` header to prevent unauthenticated information disclosure and resource exhaustion.

To query these endpoints, you must provide the admin token:

```bash
# Set your token (replace with your actual GATEKEEPER_ADMIN_TOKEN)
export TOKEN="<your_gatekeeper_admin_token>"

# Query provenance log
curl -fsSL -H "X-Gatekeeper-Token: ${TOKEN}" \
  "http://oss.jsigroup.local:8080/audit/provenance?limit=10" | jq

# Query activity log
curl -fsSL -H "X-Gatekeeper-Token: ${TOKEN}" \
  "http://oss.jsigroup.local:8080/audit/activity?limit=25" | jq

# Query catalog status
curl -fsSL -H "X-Gatekeeper-Token: ${TOKEN}" \
  "http://oss.jsigroup.local:8080/catalog/status" | jq
```

**Note**: The public advisory feed (`/catalog/advisories`, `/catalog/vulnerabilities`) remains unauthenticated for CI/CD integration and developer visibility (with a 15s O(1)-invalidated cache and `verify_signatures=true` gated behind `X-Gatekeeper-Token`). Only internal operational and audit endpoints require the token.

---

## 14. What changed in the Piolium security hardening update (SecADR-0022), and how do I configure `BUS_PASSWORD`, `TRIVY_REQUIRED`, and `GPG_ALLOW_AUTOGEN`?

Per [SecADR 0022](adr/0022-piolium-balanced-security-assessment-remediation.md), `trusted-oss-harbor` now enforces **fail-closed defaults** across the Valkey job bus, Trivy CVE gate, outbound SSRF redirects, Homebrew HIT verification, and GPG key provisioning:

```mermaid
flowchart LR
    FE["oss-frontend"] -->|"BUS_PASSWORD + HMAC-SHA256"| Bus["oss-bus (Valkey --requirepass)"]
    Bus -->|"Verify sig + ALLOWED_JOB_TYPES"| Eng["oss-engine"]
    FE & Eng -->|"follow_redirects=False\nper-hop validate_http_url"| Up["Upstream Registries"]
    FE & Eng -->|"TRIVY_REQUIRED=true"| Trivy["Trivy CVE Gate (fail-closed)"]
    FE -->|"Re-verify .asc + .mldsa65"| HB["Homebrew HIT Response"]
```

- **Valkey Job Bus (`BUS_PASSWORD` / `BUS_SIGNING_KEY`)**: Multi-container deployments (`docker-compose.yml`) now require **both** `BUS_PASSWORD` and `BUS_SIGNING_KEY` in `.env` (compose fails closed with `:?` if either is missing), so `oss-bus` runs with `--requirepass`. Every enqueued job is also HMAC-SHA256 signed (using `BUS_SIGNING_KEY`, or falling back to `GATEKEEPER_ADMIN_TOKEN`), and unsigned/forged jobs or unknown `job_type` values are rejected by `oss-engine`. Generate strong values once, e.g. `openssl rand -hex 32`.
- **Fail-Closed Trivy CVE Gate (`TRIVY_REQUIRED=true`)**: `TRIVY_REQUIRED` now defaults to `true` so artifacts are never silently promoted as `CLEAN` when `trivy` is absent. In local dev environments without `trivy`, set `TRIVY_REQUIRED=false` explicitly — unscanned artifacts will be labeled `UNSCANNED (TRIVY_NOT_INSTALLED)` instead of `CLEAN`.
- **GPG Key Provisioning (`GPG_ALLOW_AUTOGEN=false` in production)**: Both `docker-compose.yml` and `config/truenas/docker-compose.yml` default `GPG_ALLOW_AUTOGEN=false` so production deployments fail closed if no signing key is provisioned (`make generate-keys`). For local dev/testing, set `GPG_ALLOW_AUTOGEN=true` (and optionally `GPG_PASSPHRASE` to generate a passphrase-protected key).
- **Catalog Signature Verification & Homebrew HIT Integrity**: Passing `?verify_signatures=true` on `GET /catalog/vulnerabilities` now requires `X-Gatekeeper-Token`, and cached Homebrew bottles (`/homebrew/bottles/*`) re-verify their detached `.asc`/`.mldsa65` signatures on every HIT (returning `HTTP 403` on tamper).


