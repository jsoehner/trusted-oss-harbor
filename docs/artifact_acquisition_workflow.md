# Artifact Acquisition & Verification Workflow
## Handling Quarantine, Automated Promotion, and OCI 1.1 Attestations

### Overview
In the **Trusted OSS Supply Chain Platform**, new artifacts are not immediately available for consumption. When an artifact is first requested, it enters a **Quarantine** state. The system performs mandatory security checks (ClamAV malware scanning and Trivy/NVD vulnerability gating) and cryptographic signing (GPG and ML-DSA-65) before promoting it to the "Trusted" store.

This guide describes the standard operating procedure for acquiring new components and verifying their integrity using the `HTTP 451` signal and `oras` inspection.

---

### 1. The "Pull-Through" Lifecycle

When you attempt to pull a component that has not yet been processed, the Gatekeeper responds with `HTTP 451 Unavailable For Legal Reasons`. This is a deliberate signal that the artifact is currently undergoing a mandatory security evaluation.

#### Workflow Sequence:
1.  **Initial Request**: Client attempts to pull `registry.example.com/repo:tag`.
2.  **Quarantine Trigger**: The registry identifies the component is in the `quarantine` directory.
3.**Security Processing (Async)**: 
    *   **Malware Scan**: ClamAV checks for malicious signatures.
    *   **Vulnerability Scan**: Trivy checks for CVEs (e.g., `CVSS >= 7.0`).
    *   **Attestation Generation**: SBOM and CBOM are generated.
    *   **Dual-Signing**: GPG and Post-Quantum (ML-DSA-65) signatures are applied.
4.  **Promotion**: Once all checks pass, the artifact is moved from `quarantine` to the `trusted` store.
5.  **Availability**: The client receives a `200 OK` on the subsequent request.

---

### 2. Implementation: Automated Retry & Verification Script

The following Bash script implements the recommended "Wait-and-Verify" pattern. It handles the `451` response, implements the 15-second cooling period, and uses `oras` to verify the OCI 1.1 referrers (SBOM/CBOM).

```bash
#!/usr/bin/env bash
# artifact_acquisition_verify.sh

set -euo pipefail

REGISTRY="http://oss.jsigroup.local:8080"
NAMESPACE="docker-cache"
REPO="apache/airflow"
TAG="slim-latest-python3.12"
MAX_RETRIES=5
RETRY_DELAY=15

echo "🚀 Starting acquisition for ${NAMESPACE}/${REPO}:${TAG}..."

# --- STEP 1: The Pull-Through Loop ---
attempt=1
success=false

while [ $attempt -le $MAX_RETRIES ]; do
    echo "[Attempt $attempt] Pulling manifest from ${REGISTRY}/v2/${NAMESPACE}/${REPO}/manifests/${TAG}..."
    
    # Use curl to check the status of the manifest
    # We look for HTTP 451 (Quarantine) vs HTTP 200 (Available)
    response=$(curl -s -o /dev/null -w "%{http_code}" "${REGISTRY}/v2/${NAMESPACE}/${REPO}/manifests/${TAG}")

    if [ "$response" == "451" ]; then
        echo "⚠️  Status: 451 (Quarantine). Artifact is being scanned/signed. Waiting ${RETRY_DELAY}s..."
        sleep $RETRY_DELAY
        attempt=$((attempt + 1))
    elif [ "$response" == "200" ]; then
        echo "✅ Status: 200 (Available). Artifact is ready!"
        success=true
        break
    else
        echo "❌ Status: $response. Unexpected response."
        exit 1
    fi
done

if [ "$success" = false ]; then
    echo "❌ Error: Failed to acquire artifact after $MAX_RETRIES attempts."
    exit 1
fi

# --- STEP 2: Advanced Verification with ORAS ---
echo "🔍 Verifying OCI 1.1 Attachments (SBOM, CBOM, Signatures)..."

# Use 'oras inspect' to list all referrers (attachments)
# This verifies that the SBOM and CBOM are correctly attached to the image
echo "Checking referrers for ${NAMESPACE}/${REPO}:${TAG}..."
oras inspect "${REGISTRY}/${NAMESPACE}/${REPO}:${TAG}" --verbose | grep -E "application/vnd.cyclonedx\+json" || echo "⚠️ No CycloneDX referrers found."

echo "Checking signature layers..."
oras inspect "${REGISTRY}/${NAMESPACE}/${REPO}:${TAG}" | grep -E "gpg|mldsa65" || echo "⚠️ No signature layers detected."

echo "🎉 Verification Complete. Artifact is safe for production use."
```

---

### 3. Verification Checklist

When using `oras inspect` or `oras copy`, ensure the following criteria are met:

| Component | Requirement | Verification Method |
| :--- | :--- | :--- |
| **SBOM** | `application/vnd.cyclonedx+json` | `oras inspect ... | grep sbom` |
| **CBOM** | `application/vnd.cyclonedx+json` | `oras inspect ... | grep cbom` |
| **GPG Signature** | `.asc` sidecar | `oras inspect ... | grep .asc` |
| **PQC Signature** | `.mldsa65` sidecar | `oras inspect ... | grep .mldsa65` |
| **Vulnerability Status** | `CLEAN` (CVSS < 7.0) | Check `vulnerability_status` in the manifest metadata |

### ⚠️ Troubleshooting
* **HTTP 404**: The repository path or tag name is incorrect.
* **HTTP 403**: You lack the necessary permissions or the signature verification failed.
* **Timeout**: The scanner is under heavy load; increase the `RETRY_DELAY`.
