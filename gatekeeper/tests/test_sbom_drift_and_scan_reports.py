"""Unit, integration, and UAT tests for SBOM-driven vulnerability drift, ClamAV DB-version rescanning, and OCI 1.1 Scan Report Referrers."""

from __future__ import annotations

import datetime
import json
import zipfile
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app.bom_generator import compute_file_sha256, generate_artifact_boms
from app.config import Settings
from app.main import (
    app,
    backfill_missing_scan_reports,
    initialize_storage_and_keys,
    is_gateway_idle,
    quarantine_scan_sign_and_promote,
    remediate_vulnerable_components,
)
from app.notifications import build_daily_digest, render_daily_digest_html
from app.scan_report import (
    SCAN_REPORT_SUFFIX,
    build_scan_report_document,
    compute_scan_drift,
    extract_sbom_purls,
    extract_scan_report_summary,
)
from app.scanner import parse_clamd_db_version
from app.signer import verify_artifact_mldsa65, verify_artifact_signature
from app.storage import compute_digests


def _make_wheel(path: Path, pkg_name: str, version: str = "1.2.3", requires: str = "") -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(path, "w") as zf:
        zf.writestr(f"{pkg_name}/__init__.py", "def hello():\n    return 'ok'\n")
        meta = f"Metadata-Version: 2.1\nName: {pkg_name}\nVersion: {version}\n"
        if requires:
            meta += f"Requires-Dist: {requires}\n"
        zf.writestr(f"{pkg_name}-{version}.dist-info/METADATA", meta)
    return path


def _make_test_settings(tmp_path: Path) -> Settings:
    settings = Settings(
        OSS_DATA_ROOT=tmp_path / "data",
        CLAMAV_REQUIRED=False,
        PQC_SIGNING_ENABLED=True,
        BOM_GENERATION_ENABLED=True,
        SCAN_REPORT_ENABLED=True,
        SBOM_DRIFT_SCAN_ENABLED=True,
        CLAMAV_RESCAN_ON_DB_UPDATE=True,
        CVE_SCANNER_MODE="osv",
        GATEKEEPER_ADMIN_TOKEN="test-admin-token",
    )
    initialize_storage_and_keys(settings)
    app.state.settings = settings
    return settings


def test_parse_clamd_db_version():
    assert parse_clamd_db_version("ClamAV 1.4.2/27541/Thu Dec 12 08:23:14 2026") == "27541"
    assert parse_clamd_db_version("ClamAV 1.4.2/27542/Fri Dec 13 01:00:00 2026\x00") == "27542"
    assert parse_clamd_db_version("") == ""


def test_extract_sbom_purls_and_drift_computation(tmp_path: Path):
    whl = _make_wheel(
        tmp_path / "driftdemo-1.0.0-py3-none-any.whl",
        "driftdemo",
        version="1.0.0",
        requires="requests>=2.31.0",
    )
    digests = compute_digests(whl)
    sbom_p, _, _, _ = generate_artifact_boms(
        staged_file=whl,
        ecosystem="pypi",
        pkg_name="driftdemo",
        pkg_version="1.0.0",
        artifact_rel_path="driftdemo/driftdemo-1.0.0-py3-none-any.whl",
        digests=digests,
    )
    purls = extract_sbom_purls(sbom_p)
    assert "pkg:pypi/driftdemo@1.0.0" in purls
    assert any(p.startswith("pkg:pypi/requests") for p in purls)

    # Initial report (no findings, ClamAV DB 27540)
    doc_v1 = build_scan_report_document(
        ecosystem="pypi",
        pkg_name="driftdemo",
        pkg_version="1.0.0",
        artifact_rel_path="driftdemo/driftdemo-1.0.0-py3-none-any.whl",
        digests=digests,
        findings=[],
        max_cvss=0.0,
        cve_status="CLEAN",
        scanner_sources=["OSV-SBOM"],
        clamav_status="CLAMD_OK",
        clamav_db_version="27540",
        sbom_sha256=compute_file_sha256(sbom_p),
    )
    assert doc_v1["version"] == 1
    assert doc_v1["vulnerabilities"] == []

    # No-op check (same DB, still 0 findings)
    noop = compute_scan_drift(
        doc_v1, [], current_clamav_db_version="27540", current_clamav_status="CLAMD_OK"
    )
    assert noop["changed"] is False

    # Drift: new CVE disclosed
    finding_v2 = {
        "id": "GHSA-test-0001",
        "aliases": ["CVE-2026-99991"],
        "severity": "MEDIUM",
        "cvss": 5.3,
        "affected_purl": "pkg:pypi/driftdemo@1.0.0",
        "fixed_versions": ["1.0.1"],
        "source": "OSV",
        "summary": "Test medium vulnerability",
    }
    drift_v2 = compute_scan_drift(
        doc_v1,
        [finding_v2],
        current_clamav_db_version="27540",
        current_clamav_status="CLAMD_OK",
    )
    assert drift_v2["changed"] is True
    assert drift_v2["added_cves"] == ["GHSA-test-0001"]
    assert drift_v2["removed_cves"] == []

    doc_v2 = build_scan_report_document(
        ecosystem="pypi",
        pkg_name="driftdemo",
        pkg_version="1.0.0",
        artifact_rel_path="driftdemo/driftdemo-1.0.0-py3-none-any.whl",
        digests=digests,
        findings=[finding_v2],
        max_cvss=5.3,
        cve_status="CLEAN (max CVSS 5.3 < 7.0)",
        scanner_sources=["OSV-SBOM"],
        clamav_status="CLAMD_OK",
        clamav_db_version="27540",
        sbom_sha256=compute_file_sha256(sbom_p),
        previous_report=doc_v1,
        drift=drift_v2,
    )
    assert doc_v2["version"] == 2
    assert len(doc_v2["vulnerabilities"]) == 1
    assert doc_v2["vulnerabilities"][0]["id"] == "GHSA-test-0001"

    # Drift: CVSS upgraded from 5.3 -> 6.8 + new fix version
    finding_v3 = dict(finding_v2, cvss=6.8, fixed_versions=["1.0.1", "1.0.2"])
    drift_v3 = compute_scan_drift(
        doc_v2, [finding_v3], current_clamav_db_version="27540", current_clamav_status="CLAMD_OK"
    )
    assert drift_v3["changed"] is True
    assert len(drift_v3["severity_changed"]) == 1
    assert drift_v3["severity_changed"][0]["new_cvss"] == 6.8
    assert drift_v3["new_fixes_available"] == [{"id": "GHSA-test-0001", "fixed_versions": ["1.0.2"]}]


@pytest.mark.asyncio
async def test_sbom_drift_rescan_updates_oci_referrer_without_noop_churn(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    settings = _make_test_settings(tmp_path)

    # Mock initial ClamAV + OSV
    async def _fake_clamd_ok(file_path, host, port, required=True):
        return True, "CLAMD_OK"

    current_db = {"ver": "27540"}

    async def _fake_clamd_ver(host, port, timeout=5.0):
        return True, current_db["ver"], f"ClamAV 1.4.2/{current_db['ver']}/2026"

    async def _fake_osv_single(eco, name, ver):
        return True, 0.0, [], "OSV_OK"

    import app.scanner as scanner_mod

    monkeypatch.setattr(scanner_mod, "scan_with_clamd_instream", _fake_clamd_ok)
    monkeypatch.setattr(scanner_mod, "query_clamd_version", _fake_clamd_ver)
    monkeypatch.setattr(scanner_mod, "query_osv_vulnerabilities", _fake_osv_single)

    # Promote an OCI manifest into chainguard-cache
    manifest_src = tmp_path / "manifest.json"
    manifest_src.write_text(
        json.dumps({"schemaVersion": 2, "mediaType": "application/vnd.oci.image.manifest.v1+json", "layers": []}),
        encoding="utf-8",
    )
    dest_manifest = (
        settings.oss_data_root
        / "harbor"
        / "registry"
        / "chainguard-cache"
        / "chainguard"
        / "python"
        / "manifests"
        / "3.12"
    )
    record = await quarantine_scan_sign_and_promote(
        staged_file=manifest_src,
        dest_file=dest_manifest,
        ecosystem="oci",
        artifact_rel_path="chainguard-cache/chainguard/python/manifests/3.12",
        settings=settings,
    )
    assert record["clamav_db_version"] == "27540"
    report_file = dest_manifest.with_name(f"{dest_manifest.name}{SCAN_REPORT_SUFFIX}")
    assert report_file.is_file()
    assert report_file.with_name(f"{report_file.name}.asc").is_file()
    assert report_file.with_name(f"{report_file.name}.mldsa65").is_file()
    assert verify_artifact_signature(report_file, report_file.with_name(f"{report_file.name}.asc"), settings.gnupghome)
    assert verify_artifact_mldsa65(report_file, report_file.with_name(f"{report_file.name}.mldsa65"), settings.mldsa_public_key_path)

    manifest_sha = dest_manifest.with_name(f"{dest_manifest.name}.sha256").read_text(encoding="utf-8").strip()
    client = TestClient(app)

    # Check initial OCI 1.1 Referrers API includes scan-report
    ref_resp = client.get(f"/v2/chainguard-cache/chainguard/python/referrers/sha256:{manifest_sha}")
    assert ref_resp.status_code == 200
    manifests = ref_resp.json()["manifests"]
    sr_descs = [m for m in manifests if m["annotations"].get("io.cyclonedx.type") == "vex-scan-report"]
    assert len(sr_descs) == 1
    initial_digest = sr_descs[0]["digest"]
    assert sr_descs[0]["annotations"]["trusted-oss.scan.version"] == "1"
    assert sr_descs[0]["annotations"]["trusted-oss.scan.clamav-db-version"] == "27540"

    # Fetch the scan report blob via OCI 1.1 /blobs/{digest}
    blob_resp = client.get(f"/v2/chainguard-cache/chainguard/python/blobs/{initial_digest}")
    assert blob_resp.status_code == 200
    assert blob_resp.json()["version"] == 1

    # Pass 1: No-op rescan (no CVE drift, same ClamAV DB 27540) -> zero report churn
    async def _fake_osv_batch_clean(purls, chunk_size=100):
        return True, 0.0, [], [], "OSV_BATCH_OK"

    monkeypatch.setattr(scanner_mod, "query_osv_batch_purls", _fake_osv_batch_clean)
    res_noop = await remediate_vulnerable_components(
        settings=settings, app_instance=app, ecosystems={"oci"}
    )
    assert res_noop["scanned"] == 1
    assert res_noop["drift_updated_count"] == 0
    assert res_noop["clamav_rescanned_count"] == 0
    assert extract_scan_report_summary(report_file)["version"] == 1

    # Pass 2: New MEDIUM vulnerability (CVSS 5.3, below quarantine threshold 7.0) disclosed via SBOM PURL
    async def _fake_osv_batch_drift(purls, chunk_size=100):
        finding = {
            "id": "CVE-2026-55555",
            "aliases": [],
            "severity": "MEDIUM",
            "cvss": 5.3,
            "affected_purl": purls[0] if purls else "",
            "fixed_versions": ["3.12.9"],
            "source": "OSV",
            "summary": "Newly disclosed medium issue",
        }
        return True, 5.3, [], [finding], "OSV_BATCH_OK"

    monkeypatch.setattr(scanner_mod, "query_osv_batch_purls", _fake_osv_batch_drift)
    res_drift = await remediate_vulnerable_components(
        settings=settings, app_instance=app, ecosystems={"oci"}
    )
    assert res_drift["drift_updated_count"] == 1
    assert res_drift["quarantined_count"] == 0

    # Verify OCI 1.1 Referrers now exposes v2 with updated digest, annotations, and valid dual signatures
    ref_resp_v2 = client.get(f"/v2/chainguard-cache/chainguard/python/referrers/sha256:{manifest_sha}")
    assert ref_resp_v2.status_code == 200
    sr_v2 = [
        m for m in ref_resp_v2.json()["manifests"]
        if m["annotations"].get("io.cyclonedx.type") == "vex-scan-report"
    ][0]
    assert sr_v2["digest"] != initial_digest
    assert sr_v2["annotations"]["trusted-oss.scan.version"] == "2"
    assert sr_v2["annotations"]["trusted-oss.scan.max-cvss"] == "5.3"
    assert sr_v2["annotations"]["trusted-oss.scan.cve-count"] == "1"
    assert sr_v2["annotations"]["trusted-oss.scan.drift-added"] == "1"
    assert verify_artifact_signature(report_file, report_file.with_name(f"{report_file.name}.asc"), settings.gnupghome)
    assert verify_artifact_mldsa65(report_file, report_file.with_name(f"{report_file.name}.mldsa65"), settings.mldsa_public_key_path)

    # Fetch updated blob and verify CVE-2026-55555 is present
    blob_v2 = client.get(f"/v2/chainguard-cache/chainguard/python/blobs/{sr_v2['digest']}")
    assert blob_v2.status_code == 200
    assert blob_v2.json()["vulnerabilities"][0]["id"] == "CVE-2026-55555"


@pytest.mark.asyncio
async def test_clamav_db_version_bump_triggers_rescan_and_quarantines_malware(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    settings = _make_test_settings(tmp_path)
    import app.scanner as scanner_mod

    state = {"db": "27540", "infected": False}

    async def _fake_clamd_scan(file_path, host, port, required=True):
        if state["infected"]:
            return False, "stream: Trojan.ZeroDay.Test FOUND"
        return True, "CLAMD_OK"

    async def _fake_clamd_ver(host, port, timeout=5.0):
        return True, state["db"], f"ClamAV 1.4.2/{state['db']}/2026"

    async def _fake_osv_batch_clean(purls, chunk_size=100):
        return True, 0.0, [], [], "OSV_BATCH_OK"

    async def _fake_osv_single(eco, name, ver):
        return True, 0.0, [], "OSV_OK"

    monkeypatch.setattr(scanner_mod, "scan_with_clamd_instream", _fake_clamd_scan)
    monkeypatch.setattr(scanner_mod, "query_clamd_version", _fake_clamd_ver)
    monkeypatch.setattr(scanner_mod, "query_osv_batch_purls", _fake_osv_batch_clean)
    monkeypatch.setattr(scanner_mod, "query_osv_vulnerabilities", _fake_osv_single)

    whl_src = _make_wheel(tmp_path / "avdemo-1.0.0-py3-none-any.whl", "avdemo", version="1.0.0")
    dest_whl = settings.trusted_pypi_dir / "avdemo" / "avdemo-1.0.0-py3-none-any.whl"
    await quarantine_scan_sign_and_promote(
        staged_file=whl_src,
        dest_file=dest_whl,
        ecosystem="pypi",
        artifact_rel_path="avdemo/avdemo-1.0.0-py3-none-any.whl",
        settings=settings,
    )

    # Verify /bom/scan-report works for PyPI PURL
    client = TestClient(app)
    sr_api = client.get("/bom/scan-report", params={"purl": "pkg:pypi/avdemo@1.0.0"})
    assert sr_api.status_code == 200
    assert sr_api.json()["scan_summary"]["clamav_db_version"] == "27540"

    # Bump ClamAV DB to 27541 (still clean) -> triggers DB-version rescan and updates report to v2
    state["db"] = "27541"
    res1 = await remediate_vulnerable_components(
        settings=settings, app_instance=app, ecosystems={"pypi"}
    )
    assert res1["clamav_rescanned_count"] == 1
    assert res1["drift_updated_count"] == 1
    assert res1["quarantined_count"] == 0
    report_path = dest_whl.with_name(f"{dest_whl.name}{SCAN_REPORT_SUFFIX}")
    assert extract_scan_report_summary(report_path)["clamav_db_version"] == "27541"

    # Bump ClamAV DB to 27542 (newly detects malware!) -> quarantines artifact + sidecars immediately
    state["db"] = "27542"
    state["infected"] = True
    res2 = await remediate_vulnerable_components(
        settings=settings, app_instance=app, ecosystems={"pypi"}
    )
    assert res2["clamav_rescanned_count"] == 1
    assert res2["quarantined_count"] == 1
    assert res2["quarantined"][0]["cve_ids"] == ["MALWARE-CLAMAV"]
    assert not dest_whl.exists()
    assert not report_path.exists()
    q_report = (
        settings.quarantine_dir
        / "cve-quarantined"
        / "pypi"
        / "avdemo"
        / f"avdemo-1.0.0-py3-none-any.whl{SCAN_REPORT_SUFFIX}"
    )
    assert q_report.is_file()


def test_daily_digest_renders_sbom_drift_and_clamav_freshness():
    now_iso = datetime.datetime.now(datetime.timezone.utc).isoformat()
    events = [
        {"timestamp": now_iso, "source": "scheduler", "event": "HOURLY_CVE_RESCAN", "ecosystem": "all", "details": "scanned=5 drift_updated=1 clamav_rescanned=2"},
        {"timestamp": now_iso, "source": "remediation", "event": "VULNERABILITY_DRIFT_DETECTED", "ecosystem": "oci", "component": "chainguard/python", "version": "3.12", "details": "added=CVE-2026-55555"},
        {"timestamp": now_iso, "source": "remediation", "event": "SCAN_REPORT_UPDATED", "ecosystem": "oci", "component": "chainguard/python", "version": "3.12", "details": "report_v=2"},
        {"timestamp": now_iso, "source": "remediation", "event": "CLAMAV_DB_RESCAN", "ecosystem": "pypi", "component": "avdemo", "version": "1.0.0", "details": "clamav_db=27540->27541"},
    ]
    health = {"status": "ok", "role": "all", "cvss_fail_threshold": 7.0}
    vuln_data = {"summary": {"total": 5, "clean": 5, "unscanned": 0, "quarantined": 0}, "quarantined": [], "components": []}

    subject, body_text, _ = build_daily_digest(
        health=health, vuln_data=vuln_data, activity_events=events
    )
    assert "SBOM Drift Sweeps=1" in body_text
    assert "Vulnerability Drift=1" in body_text
    assert "OCI 1.1 Scan Reports Updated=1" in body_text
    assert "ClamAV DB Rescans=1" in body_text

    html_out = render_daily_digest_html(
        subject=subject,
        body_text=body_text,
        health=health,
        vuln_data=vuln_data,
        activity_events=events,
    )
    assert "SBOM Vulnerability Drift" in html_out
    assert "OCI 1.1 Scan Reports Refreshed" in html_out
    assert "ClamAV Signature DB Rescans" in html_out


@pytest.mark.asyncio
async def test_idle_backfill_yields_to_live_traffic_and_prioritizes_oci_first(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    settings = _make_test_settings(tmp_path)
    settings.scan_report_enabled = False  # Simulate pre-upgrade cached artifacts without scan reports
    settings.idle_backfill_quiet_seconds = 10.0

    import app.scanner as scanner_mod

    async def _fake_clamd_ok(file_path, host, port, required=True):
        return True, "CLAMD_OK"

    async def _fake_clamd_ver(host, port, timeout=5.0):
        return True, "27545", "ClamAV 1.4.2/27545/2026"

    async def _fake_osv_batch_clean(purls, chunk_size=100):
        return True, 0.0, [], [], "OSV_BATCH_OK"

    async def _fake_osv_single(eco, name, ver):
        return True, 0.0, [], "OSV_OK"

    monkeypatch.setattr(scanner_mod, "scan_with_clamd_instream", _fake_clamd_ok)
    monkeypatch.setattr(scanner_mod, "query_clamd_version", _fake_clamd_ver)
    monkeypatch.setattr(scanner_mod, "query_osv_batch_purls", _fake_osv_batch_clean)
    monkeypatch.setattr(scanner_mod, "query_osv_vulnerabilities", _fake_osv_single)

    # Promote 1 OCI manifest and 1 PyPI wheel without scan reports
    manifest_src = tmp_path / "oci-manifest.json"
    manifest_src.write_text(
        json.dumps({"schemaVersion": 2, "mediaType": "application/vnd.oci.image.manifest.v1+json", "layers": []}),
        encoding="utf-8",
    )
    dest_manifest = (
        settings.oss_data_root
        / "harbor"
        / "registry"
        / "chainguard-cache"
        / "chainguard"
        / "jre"
        / "manifests"
        / "21"
    )
    await quarantine_scan_sign_and_promote(
        staged_file=manifest_src,
        dest_file=dest_manifest,
        ecosystem="oci",
        artifact_rel_path="chainguard-cache/chainguard/jre/manifests/21",
        settings=settings,
    )

    whl_src = _make_wheel(tmp_path / "idlepkg-2.0.0-py3-none-any.whl", "idlepkg", version="2.0.0")
    dest_whl = settings.trusted_pypi_dir / "idlepkg" / "idlepkg-2.0.0-py3-none-any.whl"
    await quarantine_scan_sign_and_promote(
        staged_file=whl_src,
        dest_file=dest_whl,
        ecosystem="pypi",
        artifact_rel_path="idlepkg/idlepkg-2.0.0-py3-none-any.whl",
        settings=settings,
    )

    # Enable scan reports after "upgrade"
    settings.scan_report_enabled = True
    client = TestClient(app)

    # Verify coverage starts at 0%
    v0 = client.get("/catalog/vulnerabilities").json()["summary"]
    assert v0["scan_reports_present"] == 0
    assert v0["scan_reports_missing"] == 2
    assert v0["scan_report_coverage_pct"] == 0.0

    # Verify hourly sweep with defer_missing_reports=True does NOT stampede missing reports
    res_defer = await remediate_vulnerable_components(
        settings=settings, app_instance=app, defer_missing_reports=True
    )
    assert res_defer["drift_updated_count"] == 0

    # Simulate live pull traffic -> idle backfill MUST yield immediately
    app.state.active_pull_requests = 1
    assert is_gateway_idle(app, 10.0) is False
    res_busy = await backfill_missing_scan_reports(
        settings=settings, app_instance=app, limit=5, item_delay_seconds=0.0, respect_idle=True
    )
    assert res_busy["yielded_for_traffic"] is True
    assert res_busy["created"] == 0

    # Clear traffic -> idle backfill runs with limit=1 and prioritizes OCI first
    app.state.active_pull_requests = 0
    app.state.last_pull_traffic_ts = 0.0
    assert is_gateway_idle(app, 10.0) is True
    res_oci = await backfill_missing_scan_reports(
        settings=settings, app_instance=app, limit=1, item_delay_seconds=0.0, respect_idle=True
    )
    assert res_oci["created"] == 1
    assert res_oci["remaining_missing"] == 1
    assert dest_manifest.with_name(f"{dest_manifest.name}{SCAN_REPORT_SUFFIX}").is_file()
    assert not dest_whl.with_name(f"{dest_whl.name}{SCAN_REPORT_SUFFIX}").is_file()

    # Use admin endpoint POST /catalog/backfill-scan-reports to finish the remaining PyPI artifact
    resp_api = client.post(
        "/catalog/backfill-scan-reports?limit=5",
        headers={"X-Gatekeeper-Token": "test-admin-token"},
    )
    assert resp_api.status_code == 200
    body = resp_api.json()
    assert body["created"] == 1
    assert body["remaining_missing"] == 0
    assert dest_whl.with_name(f"{dest_whl.name}{SCAN_REPORT_SUFFIX}").is_file()

    # Coverage is now 100%
    v1 = client.get("/catalog/vulnerabilities").json()["summary"]
    assert v1["scan_reports_present"] == 2
    assert v1["scan_reports_missing"] == 0
    assert v1["scan_report_coverage_pct"] == 100.0


@pytest.mark.asyncio
async def test_clamav_rescan_budget_and_deferred_missing_report_skip(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    settings = _make_test_settings(tmp_path)
    import app.scanner as scanner_mod

    state = {"db": "27540", "clamd_calls": 0}

    async def _fake_clamd_ok(file_path, host, port, required=True):
        state["clamd_calls"] += 1
        return True, "CLAMD_OK"

    async def _fake_clamd_ver(host, port, timeout=5.0):
        return True, state["db"], f"ClamAV 1.4.2/{state['db']}/2026"

    async def _fake_osv_batch_clean(purls, chunk_size=100):
        return True, 0.0, [], [], "OSV_BATCH_OK"

    async def _fake_osv_single(eco, name, ver):
        return True, 0.0, [], "OSV_OK"

    monkeypatch.setattr(scanner_mod, "scan_with_clamd_instream", _fake_clamd_ok)
    monkeypatch.setattr(scanner_mod, "query_clamd_version", _fake_clamd_ver)
    monkeypatch.setattr(scanner_mod, "query_osv_batch_purls", _fake_osv_batch_clean)
    monkeypatch.setattr(scanner_mod, "query_osv_vulnerabilities", _fake_osv_single)

    # 1. Promote two wheels with scan reports at DB 27540
    for pkg in ("budgeta", "budgetb"):
        whl_src = _make_wheel(tmp_path / f"{pkg}-1.0.0-py3-none-any.whl", pkg, version="1.0.0")
        dest_whl = settings.trusted_pypi_dir / pkg / f"{pkg}-1.0.0-py3-none-any.whl"
        await quarantine_scan_sign_and_promote(
            staged_file=whl_src,
            dest_file=dest_whl,
            ecosystem="pypi",
            artifact_rel_path=f"{pkg}/{pkg}-1.0.0-py3-none-any.whl",
            settings=settings,
        )

    # 2. Promote one pre-upgrade wheel WITHOUT a scan report
    settings.scan_report_enabled = False
    whl_pre = _make_wheel(tmp_path / "preupg-1.0.0-py3-none-any.whl", "preupg", version="1.0.0")
    dest_pre = settings.trusted_pypi_dir / "preupg" / "preupg-1.0.0-py3-none-any.whl"
    await quarantine_scan_sign_and_promote(
        staged_file=whl_pre,
        dest_file=dest_pre,
        ecosystem="pypi",
        artifact_rel_path="preupg/preupg-1.0.0-py3-none-any.whl",
        settings=settings,
    )
    settings.scan_report_enabled = True

    # Bump ClamAV DB to 27541 and cap rescans to 1 per sweep
    state["db"] = "27541"
    state["clamd_calls"] = 0
    settings.clamav_rescan_max_per_sweep = 1
    settings.rescan_concurrency = 1

    # Sweep 1 with defer_missing_reports=True:
    # - preupg (no report) MUST NOT be rescanned by ClamAV in the hourly sweep
    # - budgeta is rescanned (1), budgetb is deferred (1)
    res1 = await remediate_vulnerable_components(
        settings=settings,
        app_instance=app,
        ecosystems={"pypi"},
        defer_missing_reports=True,
    )
    assert res1["clamav_rescanned_count"] == 1
    assert res1["clamav_rescan_deferred_count"] == 1
    assert state["clamd_calls"] == 1

    # Sweep 2 catches up on budgetb without touching budgeta or preupg
    res2 = await remediate_vulnerable_components(
        settings=settings,
        app_instance=app,
        ecosystems={"pypi"},
        defer_missing_reports=True,
    )
    assert res2["clamav_rescanned_count"] == 1
    assert res2["clamav_rescan_deferred_count"] == 0
    assert state["clamd_calls"] == 2
