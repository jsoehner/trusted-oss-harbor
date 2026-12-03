"""Tests for Homebrew on macOS JSON API cache, OCI bottle pull-through, and BOM/catalog integration."""

from __future__ import annotations

import hashlib
import io
import json
import tarfile
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient

from app.config import Settings
from app.main import (
    _build_homebrew_upstream_bottle_url,
    app,
    get_settings,
    initialize_storage_and_keys,
)
from app.virtual_repo import extract_package_coordinates


def _make_bottle_tar_gz(filename: str = "jq/1.7.1/bin/jq", payload: bytes = b"#!/bin/sh\necho ok\n") -> bytes:
    """Create a minimal valid .tar.gz Homebrew bottle archive."""
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tf:
        info = tarfile.TarInfo(name=filename)
        info.size = len(payload)
        tf.addfile(info, io.BytesIO(payload))
    return buf.getvalue()


@pytest.fixture()
def homebrew_client(tmp_path: Path):
    """Create an isolated Gatekeeper TestClient with Homebrew storage enabled."""
    settings = Settings(
        OSS_DATA_ROOT=tmp_path / "oss-data",
        CLAMAV_REQUIRED=False,
        PQC_SIGNING_ENABLED=True,
        BOM_GENERATION_ENABLED=True,
        AUTO_PROMOTE_CLEAN_ARTIFACTS=True,
        ALLOW_SIMULATED_CVSS=True,
        GATEKEEPER_ADMIN_TOKEN="test-admin-token-homebrew-123456",
        UPSTREAM_HOMEBREW_API_URL="https://formulae.brew.sh/api",
        UPSTREAM_HOMEBREW_BOTTLE_URL="https://ghcr.io/v2/homebrew/core",
        HOMEBREW_API_CACHE_TTL_SECONDS=3600,
    )
    initialize_storage_and_keys(settings)
    app.dependency_overrides[get_settings] = lambda: settings
    try:
        yield TestClient(app), settings
    finally:
        app.dependency_overrides.clear()


def test_homebrew_coordinate_extraction_and_url_normalization():
    """Verify coordinate extraction and GHCR URL normalization for all Homebrew path layouts."""
    sha = "sha256:" + "a" * 64
    assert extract_package_coordinates("homebrew", f"jq/blobs/{sha}") == ("jq", sha[:19])
    assert extract_package_coordinates("homebrew", f"v2/homebrew/core/openssl@3/blobs/{sha}") == (
        "openssl@3",
        sha[:19],
    )
    assert extract_package_coordinates("homebrew", "jq/manifests/1.7.1") == ("jq", "1.7.1")
    assert extract_package_coordinates("homebrew", "jq-1.7.1.arm64_sequoia.bottle.tar.gz") == (
        "jq",
        "1.7.1",
    )

    u1, scope1 = _build_homebrew_upstream_bottle_url(
        "https://ghcr.io/v2/homebrew/core", f"jq/blobs/{sha}"
    )
    assert u1 == f"https://ghcr.io/v2/homebrew/core/jq/blobs/{sha}"
    assert scope1 == "homebrew/core/jq"

    u2, scope2 = _build_homebrew_upstream_bottle_url(
        "https://ghcr.io/v2/homebrew/core", f"v2/homebrew/core/openssl@3/blobs/{sha}"
    )
    assert u2 == f"https://ghcr.io/v2/homebrew/core/openssl@3/blobs/{sha}"
    assert scope2 == "homebrew/core/openssl@3"


def test_homebrew_api_proxy_cache_miss_then_hit_and_path_traversal(
    homebrew_client, monkeypatch: pytest.MonkeyPatch
):
    """Verify /homebrew/api/{path} caches JSON metadata (MISS -> HIT) and blocks traversal."""
    client, _settings = homebrew_client
    fetch_calls: list[str] = []
    sample_doc = {"name": "jq", "versions": {"stable": "1.7.1"}}

    async def fake_fetch_api(upstream_url: str, dest_file: Path, max_bytes: int) -> bool:
        fetch_calls.append(upstream_url)
        dest_file.parent.mkdir(parents=True, exist_ok=True)
        dest_file.write_text(json.dumps(sample_doc), encoding="utf-8")
        return True

    monkeypatch.setattr("app.main.fetch_upstream_homebrew_api", fake_fetch_api)

    # First request -> MISS
    r1 = client.get("/homebrew/api/formula/jq.json")
    assert r1.status_code == 200
    assert r1.headers.get("x-cache-status") == "MISS"
    assert r1.json()["name"] == "jq"
    assert len(fetch_calls) == 1

    # Second request -> HIT (no upstream call)
    r2 = client.get("/homebrew/api/formula/jq.json")
    assert r2.status_code == 200
    assert r2.headers.get("x-cache-status") == "HIT"
    assert r2.json()["versions"]["stable"] == "1.7.1"
    assert len(fetch_calls) == 1

    # Path traversal rejected
    r_bad = client.get("/homebrew/api/..%2F..%2Fetc/passwd")
    assert r_bad.status_code in (400, 404)


def test_homebrew_bottle_quarantine_scan_sign_promote_and_bom_lookup(
    homebrew_client, monkeypatch: pytest.MonkeyPatch
):
    """Verify clean Homebrew bottles (including versioned '@') are scanned, dual-signed, cached, and queryable."""
    client, settings = homebrew_client
    bottle_bytes = _make_bottle_tar_gz("openssl@3/3.4.0/bin/openssl", b"clean-binary-data")
    digest_hex = hashlib.sha256(bottle_bytes).hexdigest()
    bottle_rel = f"openssl@3/blobs/sha256:{digest_hex}"

    async def fake_fetch_bottle(
        upstream_base_url: str,
        bottle_rel_path: str,
        dest_file: Path,
        max_bytes: int,
    ) -> bool:
        dest_file.parent.mkdir(parents=True, exist_ok=True)
        dest_file.write_bytes(bottle_bytes)
        return True

    monkeypatch.setattr("app.main.fetch_upstream_homebrew_bottle", fake_fetch_bottle)

    # 1. Pull-through MISS -> quarantine -> scan -> CycloneDX 1.6 BOM -> dual GPG + ML-DSA-65 sign -> promote
    r1 = client.get(f"/homebrew/bottles/{bottle_rel}")
    assert r1.status_code == 200
    assert r1.headers.get("x-cache-status") == "MISS"
    assert r1.content == bottle_bytes

    # 2. Repeat pull -> HIT
    r2 = client.get(f"/homebrew/bottles/{bottle_rel}")
    assert r2.status_code == 200
    assert r2.headers.get("x-cache-status") == "HIT"
    assert r2.content == bottle_bytes

    # 3. Verify sidecars (.asc, .mldsa65, .sha256, .sbom.cdx.json, .cbom.cdx.json) are served
    for suffix in (".asc", ".mldsa65", ".sha256", ".sbom.cdx.json", ".cbom.cdx.json"):
        rs = client.get(f"/homebrew/bottles/{bottle_rel}{suffix}")
        assert rs.status_code == 200, f"Missing sidecar {suffix}"
        assert len(rs.content) > 0

    # 4. Verify /bom/lookup by canonical Homebrew PURL (pkg:brew/openssl@3)
    rbom = client.get("/bom/lookup", params={"purl": "pkg:brew/openssl@3", "bom_type": "sbom"})
    assert rbom.status_code == 200
    bom_payload: dict[str, Any] = rbom.json()
    assert bom_payload["artifact_sha256"] == digest_hex
    assert bom_payload["signature_gpg"]
    assert bom_payload["signature_mldsa65"]
    assert bom_payload["sbom"]["bomFormat"] == "CycloneDX"

    # 5. Verify /catalog/vulnerabilities?ecosystem=homebrew lists the promoted bottle
    rvuln = client.get("/catalog/vulnerabilities", params={"ecosystem": "homebrew", "components": "openssl@3"})
    assert rvuln.status_code == 200
    vdata = rvuln.json()
    assert vdata["summary"]["total"] >= 1
    assert any(c["ecosystem"] == "homebrew" and c["component"] == "openssl@3" for c in vdata["components"])


def test_homebrew_bottle_blocks_high_cvss_fail_closed_451(
    homebrew_client, monkeypatch: pytest.MonkeyPatch
):
    """Verify a Homebrew bottle with CVSS >= 7.0 is blocked with HTTP 451 and never promoted."""
    client, settings = homebrew_client
    bottle_bytes = _make_bottle_tar_gz("vulnerable-tool/1.0.0/bin/tool", b"vuln-payload")
    digest_hex = hashlib.sha256(bottle_bytes).hexdigest()
    bottle_rel = f"vulnerable-tool/blobs/sha256:{digest_hex}"

    async def fake_fetch_bottle(
        upstream_base_url: str,
        bottle_rel_path: str,
        dest_file: Path,
        max_bytes: int,
    ) -> bool:
        dest_file.parent.mkdir(parents=True, exist_ok=True)
        dest_file.write_bytes(bottle_bytes)
        return True

    monkeypatch.setattr("app.main.fetch_upstream_homebrew_bottle", fake_fetch_bottle)

    r_blocked = client.get(
        f"/homebrew/bottles/{bottle_rel}",
        headers={"X-Simulated-CVSS": "8.8"},
    )
    assert r_blocked.status_code == 451

    # Confirm artifact and signatures were NOT promoted into trusted storage
    dest = settings.trusted_homebrew_bottles_dir / bottle_rel
    assert not dest.exists()
    assert not dest.with_name(f"{dest.name}.asc").exists()
    assert not dest.with_name(f"{dest.name}.mldsa65").exists()
