"""Unit tests for virtual OCI pull-through mediaType fidelity, library/ normalization, and blob proxying."""

import hashlib
import json
from pathlib import Path

from fastapi.testclient import TestClient

from app.config import Settings
from app.main import (
    _detect_oci_manifest_media_type,
    _normalize_oci_repo_path,
    app,
    initialize_storage_and_keys,
)


def _configure_app(tmp_path: Path) -> Settings:
    settings = Settings(
        oss_data_root=tmp_path,
        auto_promote_clean_artifacts=True,
        trivy_required=False,
        pqc_signing_enabled=False,
        gatekeeper_admin_token="test-admin-token-1234567890",
    )
    initialize_storage_and_keys(settings)
    app.state.settings = settings
    return settings


def test_normalize_oci_repo_path_docker_official_short_names():
    assert _normalize_oci_repo_path("docker-cache", "nginx") == "library/nginx"
    assert _normalize_oci_repo_path("docker-cache", "/node/") == "library/node"
    assert _normalize_oci_repo_path("docker-cache", "hashicorp/vault") == "hashicorp/vault"
    assert _normalize_oci_repo_path("docker-cache", "library/nginx") == "library/nginx"
    assert _normalize_oci_repo_path("ghcr-cache", "nginx") == "nginx"


def test_detect_oci_manifest_media_type_preserves_docker_and_oci_types(tmp_path: Path):
    docker_list = tmp_path / "latest"
    docker_list.write_text(
        json.dumps(
            {
                "schemaVersion": 2,
                "mediaType": "application/vnd.docker.distribution.manifest.list.v2+json",
                "manifests": [],
            }
        ),
        encoding="utf-8",
    )
    assert (
        _detect_oci_manifest_media_type(docker_list, "latest")
        == "application/vnd.docker.distribution.manifest.list.v2+json"
    )
    assert _detect_oci_manifest_media_type(docker_list, "latest.asc") == "text/plain; charset=utf-8"
    assert (
        _detect_oci_manifest_media_type(docker_list, "latest.sbom.cdx.json")
        == "application/vnd.cyclonedx+json"
    )

    oci_manifest_no_field = tmp_path / "single"
    oci_manifest_no_field.write_text(
        json.dumps({"schemaVersion": 2, "layers": []}),
        encoding="utf-8",
    )
    assert (
        _detect_oci_manifest_media_type(oci_manifest_no_field, "single")
        == "application/vnd.oci.image.manifest.v1+json"
    )


def test_virtual_oci_manifest_preserves_media_type_and_normalizes_short_name(
    tmp_path: Path, monkeypatch
):
    _configure_app(tmp_path)
    called_repos: list[str] = []

    manifest_bytes = json.dumps(
        {
            "schemaVersion": 2,
            "mediaType": "application/vnd.docker.distribution.manifest.list.v2+json",
            "manifests": [],
        }
    ).encode("utf-8")

    async def fake_fetch_manifest(upstream_base_url: str, repo_path: str, reference: str) -> bytes:
        called_repos.append(repo_path)
        return manifest_bytes

    async def fake_fetch_layers(*args, **kwargs):
        return []

    from app.scanner import ScanVerdict

    async def fake_scan(*args, **kwargs):
        return ScanVerdict(
            passed=True,
            clamav_status="CLEAN",
            cve_status="CLEAN",
            max_cvss=0.0,
            reason="OK",
        )

    monkeypatch.setattr("app.main.fetch_upstream_oci_manifest", fake_fetch_manifest)
    monkeypatch.setattr("app.main.fetch_upstream_oci_layers_for_bom", fake_fetch_layers)
    monkeypatch.setattr("app.main.evaluate_artifact_security", fake_scan)

    with TestClient(app) as client:
        resp = client.get("/v2/virtual/docker-cache/nginx/manifests/latest")
        assert resp.status_code == 200
        assert called_repos == ["library/nginx"]
        assert resp.headers["content-type"].startswith(
            "application/vnd.docker.distribution.manifest.list.v2+json"
        )
        assert resp.headers["x-cache-status"] == "MISS"

        resp_hit = client.get("/v2/virtual/docker-cache/library/nginx/manifests/latest")
        assert resp_hit.status_code == 200
        assert resp_hit.headers["x-cache-status"] == "HIT"
        assert resp_hit.headers["content-type"].startswith(
            "application/vnd.docker.distribution.manifest.list.v2+json"
        )


def test_virtual_oci_blob_pull_through_cache_and_digest_verification(tmp_path: Path, monkeypatch):
    _configure_app(tmp_path)

    payload = b"synthetic-oci-layer-tar-gz-bytes"
    valid_digest = f"sha256:{hashlib.sha256(payload).hexdigest()}"
    fetch_calls: list[tuple[str, str]] = []

    from app.scanner import ScanVerdict

    async def fake_fetch_blob(
        upstream_base_url: str,
        repo_path: str,
        digest: str,
        staged_file: Path,
        max_bytes: int = 0,
    ) -> None:
        fetch_calls.append((repo_path, digest))
        staged_file.parent.mkdir(parents=True, exist_ok=True)
        staged_file.write_bytes(payload)

    async def fake_scan(*args, **kwargs):
        return ScanVerdict(
            passed=True,
            clamav_status="CLEAN",
            cve_status="CLEAN",
            max_cvss=0.0,
            reason="OK",
        )

    monkeypatch.setattr("app.main.fetch_upstream_oci_blob", fake_fetch_blob)
    monkeypatch.setattr("app.main.evaluate_artifact_security", fake_scan)

    with TestClient(app) as client:
        # MISS -> fetches upstream, verifies SHA-256, caches, returns 200
        r1 = client.get(f"/v2/virtual/docker-cache/nginx/blobs/{valid_digest}")
        assert r1.status_code == 200
        assert r1.content == payload
        assert r1.headers["x-cache-status"] == "MISS"
        assert r1.headers["docker-content-digest"] == valid_digest
        assert fetch_calls == [("library/nginx", valid_digest)]

        # HIT -> serves from cache without calling upstream again
        r2 = client.get(f"/v2/virtual/docker-cache/library/nginx/blobs/{valid_digest}")
        assert r2.status_code == 200
        assert r2.content == payload
        assert r2.headers["x-cache-status"] == "HIT"
        assert len(fetch_calls) == 1

        # Invalid digest format rejected with 400
        r_bad = client.get("/v2/virtual/docker-cache/nginx/blobs/sha256:not-a-valid-digest")
        assert r_bad.status_code == 400

        # Unknown registry alias rejected with 404
        r_unknown = client.get(f"/v2/virtual/unknown-cache/nginx/blobs/{valid_digest}")
        assert r_unknown.status_code == 404


def test_virtual_oci_blob_fails_closed_on_digest_mismatch(tmp_path: Path, monkeypatch):
    _configure_app(tmp_path)

    expected_digest = f"sha256:{hashlib.sha256(b'expected-clean-bytes').hexdigest()}"

    from fastapi import HTTPException

    async def fake_fetch_tampered_blob(
        upstream_base_url: str,
        repo_path: str,
        digest: str,
        staged_file: Path,
        max_bytes: int = 0,
    ) -> None:
        raise HTTPException(status_code=502, detail="Upstream OCI blob digest mismatch")

    monkeypatch.setattr("app.main.fetch_upstream_oci_blob", fake_fetch_tampered_blob)

    with TestClient(app) as client:
        resp = client.get(f"/v2/virtual/docker-cache/hashicorp/vault/blobs/{expected_digest}")
        assert resp.status_code == 502
        assert "digest mismatch" in resp.json()["detail"].lower()
        cached_blob = (
            tmp_path
            / "harbor"
            / "registry"
            / "docker-cache"
            / "hashicorp"
            / "vault"
            / "blobs"
            / expected_digest
        )
        assert not cached_blob.exists()


def test_virtual_oci_blob_returns_429_retry_after_on_slow_scan_then_serves_hit(
    tmp_path: Path, monkeypatch
):
    import asyncio
    import time
    from app.scanner import ScanVerdict

    settings = _configure_app(tmp_path)
    settings.oci_blob_sync_wait_seconds = 0.08
    settings.oci_blob_retry_after_seconds = 3
    settings.max_concurrent_oci_blob_scans = 1

    payload = b"large-oci-layer-tar-gz-slow-scan-bytes"
    valid_digest = f"sha256:{hashlib.sha256(payload).hexdigest()}"

    async def slow_fetch_blob(
        upstream_base_url: str,
        repo_path: str,
        digest: str,
        staged_file: Path,
        max_bytes: int = 0,
    ) -> None:
        await asyncio.sleep(0.25)
        staged_file.parent.mkdir(parents=True, exist_ok=True)
        staged_file.write_bytes(payload)

    async def fake_scan(*args, **kwargs):
        return ScanVerdict(
            passed=True,
            clamav_status="CLEAN",
            cve_status="CLEAN",
            max_cvss=0.0,
            reason="OK",
        )

    monkeypatch.setattr("app.main.fetch_upstream_oci_blob", slow_fetch_blob)
    monkeypatch.setattr("app.main.evaluate_artifact_security", fake_scan)

    with TestClient(app) as client:
        # First pull exceeds sync wait -> returns 429 Retry-After while warming in background
        r1 = client.get(f"/v2/virtual/docker-cache/nginx/blobs/{valid_digest}")
        assert r1.status_code == 429
        assert r1.headers["retry-after"] == "3"
        assert r1.headers["x-cache-status"] == "WARMING"

        # Retry after background scan finishes -> instant 200 OK HIT
        for _ in range(20):
            time.sleep(0.05)
            r2 = client.get(f"/v2/virtual/docker-cache/library/nginx/blobs/{valid_digest}")
            if r2.status_code == 200:
                break
        assert r2.status_code == 200
        assert r2.content == payload
        assert r2.headers["x-cache-status"] == "HIT"
