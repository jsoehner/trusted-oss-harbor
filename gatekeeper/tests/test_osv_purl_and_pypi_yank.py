"""Tests for unversioned SBOM PURL filtering, PEP 592 yanking of quarantined PyPI versions, and quarantine re-evaluation."""

from __future__ import annotations

import json
import zipfile
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

import app.scanner as scanner_mod
from app.config import Settings
from app.main import app, initialize_storage_and_keys, quarantine_scan_sign_and_promote
from app.policy_errors import find_newest_clean_cached_upgrade
from app.remediation import quarantine_artifact_with_sidecars
from app.scanner import is_versioned_purl, query_osv_batch_purls
from app.virtual_repo import render_virtual_pep503_index


def _make_wheel(path: Path, pkg_name: str, version: str = "1.0.0", requires: list[str] | None = None) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(path, "w") as zf:
        zf.writestr(f"{pkg_name.replace('-', '_')}/__init__.py", "__version__ = %r\n" % version)
        meta = f"Metadata-Version: 2.1\nName: {pkg_name}\nVersion: {version}\n"
        for req in requires or []:
            meta += f"Requires-Dist: {req}\n"
        zf.writestr(f"{pkg_name.replace('-', '_')}-{version}.dist-info/METADATA", meta)
    return path


def _make_test_settings(tmp_path: Path) -> Settings:
    settings = Settings(
        OSS_DATA_ROOT=tmp_path / "data",
        CLAMAV_REQUIRED=False,
        PQC_SIGNING_ENABLED=True,
        BOM_GENERATION_ENABLED=True,
        SCAN_REPORT_ENABLED=True,
        SBOM_DRIFT_SCAN_ENABLED=True,
        CLAMAV_RESCAN_ON_DB_UPDATE=False,
        CVE_SCANNER_MODE="osv",
        GATEKEEPER_ADMIN_TOKEN="test-admin-token",
    )
    initialize_storage_and_keys(settings)
    app.state.settings = settings
    return settings


def test_is_versioned_purl():
    assert is_versioned_purl("pkg:pypi/requests@2.34.2") is True
    assert is_versioned_purl("pkg:pypi/urllib3@2.2.3?repository_url=https://pypi.org") is True
    assert is_versioned_purl("pkg:apk/alpine/openssl@3.3.2-r0") is True
    assert is_versioned_purl("pkg:deb/debian/curl@8.5.0-2ubuntu10") is True
    assert is_versioned_purl("pkg:maven/org.springframework/spring-core@6.1.14") is True

    assert is_versioned_purl("") is False
    assert is_versioned_purl("not-a-purl") is False
    assert is_versioned_purl("pkg:pypi/urllib3") is False
    assert is_versioned_purl("pkg:pypi/foo@") is False
    assert is_versioned_purl("pkg:pypi/foo@unknown") is False
    assert is_versioned_purl("pkg:pypi/foo@latest") is False
    assert is_versioned_purl("pkg:pypi/foo@N/A") is False
    assert is_versioned_purl("pkg:pypi/foo@none") is False
    assert is_versioned_purl("pkg:maven/com.example/app@${project.version}") is False
    assert is_versioned_purl("pkg:pypi/requests?qualifier=1") is False


@pytest.mark.asyncio
async def test_query_osv_batch_purls_skips_unversioned(monkeypatch: pytest.MonkeyPatch):
    posted_payloads: list[dict] = []

    class _FakeResp:
        status_code = 200

        def json(self):
            return {"results": [{"vulns": []} for _ in posted_payloads[-1]["queries"]]}

    class _FakeClient:
        def __init__(self, *args, **kwargs):
            pass

        async def __aenter__(self):
            return self

        async def __aexit__(self, *args):
            return False

        async def post(self, url, json=None):
            posted_payloads.append(json)
            return _FakeResp()

    monkeypatch.setattr(scanner_mod.httpx, "AsyncClient", _FakeClient)

    # All unversioned -> no HTTP call at all
    ran, max_cvss, ids, findings, status = await query_osv_batch_purls(
        ["pkg:pypi/urllib3", "pkg:pypi/certifi@unknown", "pkg:maven/g/a@${ver}"]
    )
    assert ran is False
    assert status == "OSV_BATCH_SKIPPED"
    assert posted_payloads == []

    # Mixed -> only pinned PURL sent
    ran2, max_cvss2, ids2, findings2, status2 = await query_osv_batch_purls(
        ["pkg:pypi/urllib3", "pkg:pypi/requests@2.34.2", "pkg:pypi/idna@N/A"]
    )
    assert ran2 is True
    assert status2 == "OSV_BATCH_OK"
    assert len(posted_payloads) == 1
    assert posted_payloads[0] == {"queries": [{"package": {"purl": "pkg:pypi/requests@2.34.2"}}]}


def test_virtual_pypi_simple_index_yanks_quarantined_versions(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    settings = _make_test_settings(tmp_path)

    # Create a quarantined metadata entry for requests 2.34.2 (one wheel filename)
    q_dir = settings.quarantine_dir / "cve-quarantined" / "pypi" / "requests"
    q_dir.mkdir(parents=True, exist_ok=True)
    (q_dir / "requests-2.34.2-py3-none-any.whl.quarantine.json").write_text(
        json.dumps(
            {
                "ecosystem": "pypi",
                "component": "requests",
                "version": "2.34.2",
                "artifact": "requests/requests-2.34.2-py3-none-any.whl",
                "status": "QUARANTINED",
                "max_cvss": 9.0,
                "cve_ids": ["GHSA-1111-aaaa", "GHSA-2222-bbbb", "GHSA-3333-cccc", "GHSA-4444-dddd"],
            }
        ),
        encoding="utf-8",
    )

    import app.main as main_mod

    async def _fake_fetch(upstream_urls, norm_pkg):
        return [
            {
                "filename": "requests-2.32.5-py3-none-any.whl",
                "url": "https://upstream.example/requests-2.32.5-py3-none-any.whl",
                "sha256": "aaa",
                "requires_python": ">=3.8",
                "yanked": "",
            },
            {
                "filename": "requests-2.34.2-py3-none-any.whl",
                "url": "https://upstream.example/requests-2.34.2-py3-none-any.whl",
                "sha256": "bbb",
                "requires_python": ">=3.10",
                "yanked": "",
            },
            {
                "filename": "requests-2.34.2.tar.gz",
                "url": "https://upstream.example/requests-2.34.2.tar.gz",
                "sha256": "ccc",
                "requires_python": ">=3.10",
                "yanked": "",
            },
        ]

    monkeypatch.setattr(main_mod, "fetch_upstream_pypi_distributions", _fake_fetch)

    client = TestClient(app)
    resp = client.get("/pypi/virtual/simple/requests/")
    assert resp.status_code == 200
    lines = resp.text.splitlines()
    clean_line = [ln for ln in lines if "requests-2.32.5-py3-none-any.whl" in ln][0]
    whl_q_line = [ln for ln in lines if "requests-2.34.2-py3-none-any.whl" in ln][0]
    sdist_q_line = [ln for ln in lines if "requests-2.34.2.tar.gz" in ln][0]

    assert "data-yanked=" not in clean_line
    assert 'data-yanked="Quarantined by Trusted OSS Gatekeeper' in whl_q_line
    assert "CVSS 9.0" in whl_q_line
    assert "GHSA-1111-aaaa" in whl_q_line
    assert 'data-yanked="Quarantined by Trusted OSS Gatekeeper' in sdist_q_line

    # Direct download of the quarantined wheel must still fail closed with HTTP 451
    dl_resp = client.get("/pypi/virtual/packages/requests/requests-2.34.2-py3-none-any.whl")
    assert dl_resp.status_code == 451

    # Also verify upstream yanked preservation in render helper
    rendered = render_virtual_pep503_index(
        "demo",
        [{"filename": "demo-1.0.0-py3-none-any.whl", "url": "https://x/y", "sha256": "", "yanked": "Broken release"}],
    )
    assert 'data-yanked="Broken release"' in rendered


def test_find_newest_clean_cached_upgrade_skips_egg(tmp_path: Path):
    settings = _make_test_settings(tmp_path)
    req_dir = settings.trusted_pypi_dir / "requests"
    req_dir.mkdir(parents=True, exist_ok=True)
    (req_dir / "requests-2.23.0-py2.7.egg").write_bytes(b"legacy-egg")

    assert (
        find_newest_clean_cached_upgrade(settings, "pypi", "requests", blocked_version="2.34.2")
        is None
    )


@pytest.mark.asyncio
async def test_reevaluate_quarantine_restores_clean_and_keeps_vulnerable(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    settings = _make_test_settings(tmp_path)

    async def _fake_clamd_ok(file_path, host, port, required=True):
        return True, "CLAMD_OK"

    async def _fake_osv_single(eco, name, ver):
        if name == "badpkg":
            return True, 8.8, ["GHSA-real-vuln"], "OSV_OK"
        return True, 0.0, [], "OSV_OK"

    async def _fake_osv_batch(purls, chunk_size=100):
        return True, 0.0, [], [], "OSV_BATCH_OK"

    monkeypatch.setattr(scanner_mod, "scan_with_clamd_instream", _fake_clamd_ok)
    monkeypatch.setattr(scanner_mod, "query_osv_vulnerabilities", _fake_osv_single)
    monkeypatch.setattr(scanner_mod, "query_osv_batch_purls", _fake_osv_batch)

    # Promote a clean wheel that declares an unversioned dependency (mimicking real wheels), then quarantine it
    good_src = _make_wheel(
        tmp_path / "goodpkg-2.0.0-py3-none-any.whl",
        "goodpkg",
        version="2.0.0",
        requires=["urllib3>=2.0"],
    )
    good_dest = settings.trusted_pypi_dir / "goodpkg" / "goodpkg-2.0.0-py3-none-any.whl"
    await quarantine_scan_sign_and_promote(
        staged_file=good_src,
        dest_file=good_dest,
        ecosystem="pypi",
        artifact_rel_path="goodpkg/goodpkg-2.0.0-py3-none-any.whl",
        settings=settings,
    )
    quarantine_artifact_with_sidecars(
        artifact_path=good_dest,
        root_dir=settings.trusted_pypi_dir,
        quarantine_root=settings.quarantine_dir,
        ecosystem="pypi",
        component="goodpkg",
        version="2.0.0",
        max_cvss=9.0,
        cve_ids=["GHSA-false-positive"],
        cve_status="VULNERABLE",
    )

    # Promote and quarantine a genuinely vulnerable wheel
    bad_src = _make_wheel(tmp_path / "badpkg-1.0.0-py3-none-any.whl", "badpkg", version="1.0.0")
    bad_dest = settings.trusted_pypi_dir / "badpkg" / "badpkg-1.0.0-py3-none-any.whl"
    # Bypass initial check by temporarily stubbing clean during initial promote
    async def _always_clean(eco, name, ver):
        return True, 0.0, [], "OSV_OK"

    monkeypatch.setattr(scanner_mod, "query_osv_vulnerabilities", _always_clean)
    await quarantine_scan_sign_and_promote(
        staged_file=bad_src,
        dest_file=bad_dest,
        ecosystem="pypi",
        artifact_rel_path="badpkg/badpkg-1.0.0-py3-none-any.whl",
        settings=settings,
    )
    quarantine_artifact_with_sidecars(
        artifact_path=bad_dest,
        root_dir=settings.trusted_pypi_dir,
        quarantine_root=settings.quarantine_dir,
        ecosystem="pypi",
        component="badpkg",
        version="1.0.0",
        max_cvss=8.8,
        cve_ids=["GHSA-real-vuln"],
        cve_status="VULNERABLE",
    )
    monkeypatch.setattr(scanner_mod, "query_osv_vulnerabilities", _fake_osv_single)

    client = TestClient(app)
    resp = client.post(
        "/catalog/remediate",
        params={"reevaluate_quarantine": "true", "ecosystem": "pypi", "wait": "true"},
        headers={"X-Gatekeeper-Token": "test-admin-token"},
    )
    assert resp.status_code == 200
    body = resp.json()
    assert body["restored_count"] == 1
    assert body["restored"][0]["component"] == "goodpkg"
    assert body["quarantine_reevaluation"]["still_quarantined_count"] == 1

    # Restored wheel is back in trusted storage and serves 200 OK
    assert good_dest.is_file()
    assert client.get("/pypi/trusted/packages/goodpkg/goodpkg-2.0.0-py3-none-any.whl").status_code == 200

    # Genuinely vulnerable wheel stays quarantined and returns 451
    assert not bad_dest.exists()
    assert client.get("/pypi/trusted/packages/badpkg/badpkg-1.0.0-py3-none-any.whl").status_code == 451

    # Activity log records UNQUARANTINED event
    activity_text = settings.activity_log_path.read_text(encoding="utf-8")
    assert "UNQUARANTINED" in activity_text
    assert "goodpkg" in activity_text
