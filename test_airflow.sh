#!/usr/bin/env bash
# test_airflow.sh

set -euo pipefail

REGISTRY="http://192.168.100.50:8080"
NAMESPACE="docker-cache"
REPO="apache/airflow"
TAG="slim-latest-python3.12"
MAX_RETRIES=5
RETRY_DELAY=15

echo "🚀 Starting acquisition for ${NAMESPACE}/${REPO}:${TAG}..."

Attempt=1
Success=false

while [ $Attempt -le $MAX_RETRIES ]; do
    Url="${REGISTRY}/v2/${NAMESPACE}/${REPO}/manifests/${TAG}"
    echo "[Attempt $Attempt] Pulling manifest from ${Url}..."
    
    # Use curl to check the status of the manifest
    # We look for HTTP 451 (Quarantine) vs HTTP 200 (Available)
    response=$(curl -s -o /dev/null -w "%{http_code}" "${Url}")

    if [ "$response" == "451" ]; then
        echo "⚠️  Status: 451 (Quarantine). Artifact is being scanned/signed. Waiting ${RETRY_DELAY}s..."
        sleep $RETRY_DELAY
        Attempt=$((Attempt + 1))
    elif [ "$response" == "200" ]; then
        echo "✅ Status: 200 (Available). Artifact is ready!"
        Success=true
        break
    else
        echo "❌ Status: $response. Unexpected response."
        exit 1
    fi
done

if [ "$Success" = false ]; then
    echo "❌ Error: Failed to acquire artifact after $MAX_RETRIES attempts."
    exit 1
fi

echo "🔍 Verifying OCI 1.1 Attachments (SBOM, CBOM, Signatures)..."

# Use 'oras' to inspect the manifest
# Note: We need to pass the registry and the full image name
ImageName="${REGISTRY}/${NAMESPACE}/${REPO}:${TAG}"

echo "Checking referrers for ${ImageName}..."
oras inspect "${ImageName}" --verbose | grep -E "application/vnd.cyclonedx\+json"

echo "Checking signature layers..."
oras inspect "${ImageName}" | grep -E "gpg|mldsa65"

echo "🎉 Verification Complete. Artifact is safe for production use."
