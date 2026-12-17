"""Regression tests for all 11 Piolium balanced security assessment findings (p8-001..p8-011)."""

from __future__ import annotations

from pathlib import Path
from unittest.mock import AsyncMock

import httpx
import pytest
from fastapi.testclient import TestClient
from pydantic import ValidationError

from app.bus import ValkeyJobBus
from app.config import Settings
from app.http_security import ssrf_safe_get, ssrf_safe_stream
from app.main import (
    DiscoverRequest,
    WarmRequest,
    _acquire_oci_bearer_token,
    _build_dynamic_catalog,
    app,
    initialize_storage_and_keys,
)
from app.scanner import evaluate_artifact_security
from app.signer import SigningError, ensure_gpg_signing_key

REPO_ROOT = Path(__file__).resolve().parents[2]


def test_p8_001_valkey_bus_signs_and_rejects_forged_envelopes() -> None:
    """p8-001: ValkeyJobBus must sign envelopes and reject forged/unsigned jobs."""
    bus = ValkeyJobBus("redis://127.0.0.1:6379/0", password="secret", signing_key="hmac-key")
    payload_json = '{"only_unscanned": false}'
    sig = bus._sign_envelope("job-1", "gc", payload_json)
    assert sig
    assert bus._verify_envelope("job-1", "gc", payload_json, sig) is True
    # Tampered payload or missing signature must fail verification
    assert bus._verify_envelope("job-1", "gc", '{"only_unscanned": true}', sig) is False
    assert bus._verify_envelope("job-1", "gc", payload_json, "") is False
    assert bus._verify_envelope("job-1", "gc", payload_json, "deadbeef") is False

    compose_text = (REPO_ROOT / "docker-compose.yml").read_text(encoding="utf-8")
    assert "--requirepass" in compose_text
    assert "BUS_PASSWORD" in compose_text


@pytest.mark.asyncio
async def test_p8_002_acquire_oci_bearer_token_blocks_ssrf_realm() -> None:
    """p8-002: _acquire_oci_bearer_token must validate upstream WWW-Authenticate realm URL."""
    called = False

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal called
        called = True
        return httpx.Response(200, json={"token": "leaked"})

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        with pytest.raises(ValueError, match="Blocked non-global upstream IP|Blocked local"):
            await _acquire_oci_bearer_token(
                client,
                "https://cgr.dev",
                "chainguard/python",
                'Bearer realm="http://169.254.169.254/latest/meta-data/",service="cgr.dev"',
            )
    assert called is False


@pytest.mark.asyncio
async def test_p8_003_trivy_required_defaults_true_and_fails_closed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """p8-003: TRIVY_REQUIRED defaults to True and fails closed when Trivy binary is absent."""
    default_settings = Settings(_env_file=None, OSS_DATA_ROOT=tmp_path)
    assert default_settings.trivy_required is True

    sample = tmp_path / "sample.bin"
    sample.write_bytes(b"hello")
    monkeypatch.setattr("app.scanner.shutil.which", lambda _: None)

    verdict = await evaluate_artifact_security(
        file_path=sample,
        clamav_host="127.0.0.1",
        clamav_port=1,
        clamav_required=False,
        cve_scanner_mode="auto",
    )
    assert verdict.passed is False
    assert "failed closed" in verdict.reason.lower()

    # When explicitly opted out, unscanned artifacts must not be labeled CLEAN
    verdict_opt_out = await evaluate_artifact_security(
        file_path=sample,
        clamav_host="127.0.0.1",
        clamav_port=1,
        clamav_required=False,
        cve_scanner_mode="auto",
        trivy_required=False,
    )
    assert verdict_opt_out.passed is True
    assert verdict_opt_out.cve_status.startswith("UNSCANNED")


def test_p8_004_catalog_vulnerabilities_gates_verify_signatures(tmp_path: Path) -> None:
    """p8-004: Anonymous callers cannot trigger verify_signatures=true crypto amplification."""
    settings = Settings(
        OSS_DATA_ROOT=tmp_path,
        CLAMAV_REQUIRED=False,
        CVE_SCANNER_MODE="none",
        GATEKEEPER_ADMIN_TOKEN="admin-secret-token",
        CVE_RESCAN_INTERVAL_SECONDS=0,
    )
    app.state.settings = settings
    client = TestClient(app)

    unauth = client.get("/catalog/vulnerabilities", params={"verify_signatures": "true"})
    assert unauth.status_code == 403

    auth = client.get(
        "/catalog/vulnerabilities",
        params={"verify_signatures": "true"},
        headers={"X-Gatekeeper-Token": "admin-secret-token"},
    )
    assert auth.status_code == 200


def test_p8_005_homebrew_hit_path_rejects_unsigned_or_tampered_bottle(tmp_path: Path) -> None:
    """p8-005: Homebrew HIT path must re-verify detached GPG signature before serving."""
    settings = Settings(
        OSS_DATA_ROOT=tmp_path,
        CLAMAV_REQUIRED=False,
        CVE_SCANNER_MODE="none",
        PQC_SIGNING_ENABLED=False,
        BOM_GENERATION_ENABLED=False,
        CVE_RESCAN_INTERVAL_SECONDS=0,
    )
    initialize_storage_and_keys(settings)
    app.state.settings = settings
    client = TestClient(app)

    # Plant an unsigned/tampered bottle directly in the trusted homebrew bottles dir
    bottle = settings.trusted_homebrew_bottles_dir / "openssl@3" / "openssl@3-3.4.0.arm64_sonoma.bottle.tar.gz"
    bottle.parent.mkdir(parents=True, exist_ok=True)
    bottle.write_bytes(b"tampered-bottle-bytes")

    resp = client.get("/homebrew/bottles/openssl@3/openssl@3-3.4.0.arm64_sonoma.bottle.tar.gz")
    assert resp.status_code == 403
    assert "integrity violation" in resp.text.lower()


@pytest.mark.asyncio
async def test_p8_006_ssrf_safe_helpers_block_redirect_to_metadata() -> None:
    """p8-006: ssrf_safe_get and ssrf_safe_stream block 302 redirects to internal/metadata IPs."""

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.host == "cgr.dev":
            return httpx.Response(
                302,
                headers={"Location": "http://169.254.169.254/latest/meta-data/"},
            )
        return httpx.Response(200, content=b"should-not-reach")

    async with httpx.AsyncClient(
        follow_redirects=False, transport=httpx.MockTransport(handler)
    ) as client:
        with pytest.raises(ValueError, match="Blocked non-global upstream IP"):
            await ssrf_safe_get(
                client, "https://cgr.dev/v2/chainguard/python/manifests/latest", configured_hosts={"cgr.dev"}
            )
        with pytest.raises(ValueError, match="Blocked non-global upstream IP"):
            async with ssrf_safe_stream(
                client, "https://cgr.dev/v2/chainguard/python/blobs/sha256:00", configured_hosts={"cgr.dev"}
            ):
                pass


def test_p8_007_008_009_compose_and_nginx_hardening() -> None:
    """p8-007/008/009: No mutable :latest tags, TrueNAS hardened, nginx rate-limits /homebrew/ and /bom/."""
    root_compose = (REPO_ROOT / "docker-compose.yml").read_text(encoding="utf-8")
    truenas_compose = (REPO_ROOT / "config" / "truenas" / "docker-compose.yml").read_text(encoding="utf-8")
    oss_gw = (REPO_ROOT / "config" / "nginx" / "oss-gateway.conf").read_text(encoding="utf-8")
    app_gw = (REPO_ROOT / "config" / "nginx" / "appliance-gateway.conf").read_text(encoding="utf-8")

    # p8-007: no :latest tags in either compose file
    assert ":latest" not in root_compose
    assert ":latest" not in truenas_compose

    # p8-008: TrueNAS compose sets admin token, TRIVY_REQUIRED, GPG_ALLOW_AUTOGEN, and localhost default bind
    assert "GATEKEEPER_ADMIN_TOKEN" in truenas_compose
    assert "TRIVY_REQUIRED" in truenas_compose
    assert "GPG_ALLOW_AUTOGEN" in truenas_compose
    assert "${TRUENAS_BIND_IP:-127.0.0.1}:8080:8080" in truenas_compose

    # p8-009: both nginx configs rate-limit /homebrew/ and /bom/
    for conf in (oss_gw, app_gw):
        hb_block = conf.split("location /homebrew/", 1)[1].split("}", 1)[0]
        bom_block = conf.split("location /bom/", 1)[1].split("}", 1)[0]
        assert "limit_req " in hb_block
        assert "limit_req " in bom_block


@pytest.mark.asyncio
async def test_p8_010_scan_roots_bounded_and_allowlist_enforced(tmp_path: Path) -> None:
    """p8-010: scan_roots is length-bounded in Pydantic and restricted to WORKSPACE_SCAN_ROOTS."""
    with pytest.raises(ValidationError):
        DiscoverRequest(scan_roots=[str(tmp_path)] * 21)
    with pytest.raises(ValidationError):
        WarmRequest(scan_roots=[str(tmp_path)] * 21)

    allowed_dir = tmp_path / "allowed"
    forbidden_dir = tmp_path / "forbidden"
    allowed_dir.mkdir()
    forbidden_dir.mkdir()

    settings = Settings(
        OSS_DATA_ROOT=tmp_path,
        WORKSPACE_SCAN_ROOTS=str(allowed_dir),
    )
    with pytest.raises(ValueError, match="outside allowed WORKSPACE_SCAN_ROOTS"):
        await _build_dynamic_catalog(settings=settings, scan_roots=[str(forbidden_dir)])


def test_p8_011_gpg_autogen_refused_when_disabled(tmp_path: Path) -> None:
    """p8-011: ensure_gpg_signing_key fails closed when no key is provisioned and allow_autogen=False."""
    with pytest.raises(SigningError, match="GPG_ALLOW_AUTOGEN=false"):
        ensure_gpg_signing_key(
            gnupghome=tmp_path / "gnupg",
            public_keys_dir=tmp_path / "public",
            allow_autogen=False,
        )
