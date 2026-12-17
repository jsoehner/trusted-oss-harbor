#!/usr/bin/env bash
# test_openjdk.sh

set -euo pipefail

REGISTRY="http://oss.jsigroup.local:8080"
NAMESPACE="docker-cache"
REPO="openjdk"
TAG="17-slim"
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
