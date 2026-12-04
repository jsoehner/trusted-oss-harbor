"""Tests for dynamic project discovery, catalog warmup, and virtual repo pull-through."""

from http.server import BaseHTTPRequestHandler, HTTPServer, ThreadingHTTPServer
import io
import json
import socketserver
import struct
import threading
import zipfile
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app.config import Settings
from app.discovery import discover_local_projects
from app.main import app, initialize_storage_and_keys
from app.scanner import evaluate_artifact_security


CLAMD_CUSTOM_MALWARE_MARKER = b"MALICIOUS-BYTECODE-SIGNATURE-2026"


def _build_zip(entries: dict[str, bytes]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_STORED) as zf:
        for name, data in entries.items():
            zf.writestr(name, data)
    return buf.getvalue()


class _MockClamdHandler(socketserver.BaseRequestHandler):
    def handle(self) -> None:
        header = self.request.recv(10)
        if header != b"zINSTREAM\x00":
            self.request.sendall(b"stream: ERROR\x00")
            return
        buf = bytearray()
        while True:
            raw_len = self.request.recv(4)
            if not raw_len:
                break
            (chunk_len,) = struct.unpack("!I", raw_len)
            if chunk_len == 0:
                break
            while len(buf) < len(buf) + chunk_len:
                chunk = self.request.recv(chunk_len)
                buf.extend(chunk)
                chunk_len -= len(chunk)
                if chunk_len <= 0:
                    break
        if CLAMD_CUSTOM_MALWARE_MARKER in bytes(buf):
            self.request.sendall(b"stream: Trojan.Test FOUND\x00")
        else:
            self.request.sendall(b"stream: OK\x00")


class _ThreadedTCPServer(socketserver.ThreadingMixIn, socketserver.TCPServer):
    allow_reuse_address = True


def _start_mock_clamd():
    server = _ThreadedTCPServer(("127.0.0.1", 0), _MockClamdHandler)
    t = threading.Thread(target=server.serve_forever, daemon=True)
    t.start()
    return server


def test_discovery_parses_pom_gradle_requirements_pyproject_and_dockerfile(tmp_path: Path) -> None:
    proj_java = tmp_path / "demo-spring-app"
    proj_java.mkdir()
    (proj_java / "pom.xml").write_text(
        """<project>
  <parent>
    <groupId>org.springframework.boot</groupId>
    <artifactId>spring-boot-starter-parent</artifactId>
    <version>3.5.16</version>
  </parent>
  <dependencies>
    <dependency>
      <groupId>org.springframework.boot</groupId>
      <artifactId>spring-boot-starter-web</artifactId>
    </dependency>
    <dependency>
      <groupId>org.postgresql</groupId>
      <artifactId>postgresql</artifactId>
      <version>42.7.14</version>
    </dependency>
  </dependencies>
</project>""",
        encoding="utf-8",
    )
    (proj_java / "Dockerfile").write_text(
        "FROM cgr.dev/chainguard/jre:latest\nCOPY app.jar /app.jar\n",
        encoding="utf-8",
    )

    proj_py = tmp_path / "demo-py-agent"
    proj_py.mkdir()
    (proj_py / "requirements.txt").write_text(
        "# comment\nrequests==2.32.3\nFlask>=3.1.0\n",
        encoding="utf-8",
    )
    (proj_py / "pyproject.toml").write_text(
        '[project]\nname = "demo"\ndependencies = ["pydantic>=2.9.0", "httpx==0.28.1"]\n',
        encoding="utf-8",
    )

    discovered = discover_local_projects([tmp_path], max_projects=10)
    assert set(discovered["source_projects"]) == {"demo-spring-app", "demo-py-agent"}
    maven_coords = {
        (c["groupId"], c["artifactId"], c["version"])
        for c in discovered["spring_boot_maven_components"]
    }
    assert ("org.springframework.boot", "spring-boot-starter-web", "3.5.16") in maven_coords
    assert ("org.postgresql", "postgresql", "42.7.14") in maven_coords

    pypi_names = {c["name"] for c in discovered["pypi_components"]}
    assert {"requests", "flask", "pydantic", "httpx"}.issubset(pypi_names)
    assert any(c["repository"] == "chainguard/jre" for c in discovered["chainguard_containers"])


def test_virtual_repo_pypi_maven_and_dynamic_warmup_e2e(tmp_path: Path) -> None:
    clamd = _start_mock_clamd()
    clamd_host, clamd_port = clamd.server_address

    clean_wheel = _build_zip({"requests/__init__.py": b"__version__ = '2.32.3'\n"})
    clean_jar = _build_zip({"META-INF/MANIFEST.MF": b"Manifest-Version: 1.0\n"})
    evil_jar = _build_zip({"org/evil/Exploit.class": CLAMD_CUSTOM_MALWARE_MARKER})
    clean_pom = b"<project><groupId>org.postgresql</groupId><artifactId>postgresql</artifactId><version>42.7.14</version></project>\n"
    cg_manifest = json.dumps({"schemaVersion": 2, "mediaType": "application/vnd.oci.image.index.v1+json"}).encode("utf-8")

    base_url_holder: dict[str, str] = {}

    class MockUpstream(BaseHTTPRequestHandler):
        def do_GET(self) -> None:  # noqa: N802
            path = self.path.split("?", 1)[0]
            base = base_url_holder["url"]
            if path == "/simple/requests/":
                html_body = (
                    f'<html><body><a href="{base}/files/requests-2.32.3-py3-none-any.whl">'
                    "requests-2.32.3-py3-none-any.whl</a></body></html>"
                ).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "text/html")
                self.send_header("Content-Length", str(len(html_body)))
                self.end_headers()
                self.wfile.write(html_body)
                return

            payloads = {
                "/files/requests-2.32.3-py3-none-any.whl": clean_wheel,
                "/maven2/org/postgresql/postgresql/42.7.14/postgresql-42.7.14.pom": clean_pom,
                "/maven2/org/postgresql/postgresql/42.7.14/postgresql-42.7.14.jar": clean_jar,
                "/maven2/org/evil/malware/1.0.0/malware-1.0.0.jar": evil_jar,
                "/v2/chainguard/jre/manifests/latest": cg_manifest,
            }
            data = payloads.get(path)
            if data is None:
                self.send_response(404)
                self.end_headers()
                return
            self.send_response(200)
            self.send_header("Content-Type", "application/octet-stream")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def log_message(self, format: str, *args) -> None:  # noqa: A002
            return

    http_srv = HTTPServer(("127.0.0.1", 0), MockUpstream)
    http_port = http_srv.server_address[1]
    base_url_holder["url"] = f"http://127.0.0.1:{http_port}"
    t = threading.Thread(target=http_srv.serve_forever, daemon=True)
    t.start()

    try:
        workspace = tmp_path / "projects"
        proj = workspace / "sample-app"
        proj.mkdir(parents=True)
        (proj / "requirements.txt").write_text("requests==2.32.3\n", encoding="utf-8")
        (proj / "pom.xml").write_text(
            "<project><dependencies><dependency><groupId>org.postgresql</groupId>"
            "<artifactId>postgresql</artifactId><version>42.7.14</version>"
            "</dependency></dependencies></project>",
            encoding="utf-8",
        )
        (proj / "Dockerfile").write_text("FROM cgr.dev/chainguard/jre:latest\n", encoding="utf-8")

        data_root = tmp_path / "oss-data"
        seed_cat = tmp_path / "seed.json"
        seed_cat.write_text(
            json.dumps({"chainguard_containers": [], "spring_boot_maven_components": []}),
            encoding="utf-8",
        )

        settings = Settings(
            OSS_DATA_ROOT=data_root,
            CLAMAV_HOST=clamd_host,
            CLAMAV_PORT=clamd_port,
            CLAMAV_REQUIRED=True,
            CVE_SCANNER_MODE="none",
            UPSTREAM_MAVEN_URL=f"{base_url_holder['url']}/maven2",
            UPSTREAM_PYPI_SIMPLE_URL=f"{base_url_holder['url']}/simple",
            UPSTREAM_CHAINGUARD_URL=base_url_holder["url"],
            SEED_CATALOG_PATH=seed_cat,
            GATEKEEPER_ADMIN_TOKEN="test-admin-token",
        )
        initialize_storage_and_keys(settings)
        app.state.settings = settings
        app.state.pypi_upstream_map = {}

        with TestClient(app) as client:
            # 1. Virtual PyPI Simple index rewrites upstream links to /pypi/virtual/packages/...
            idx_resp = client.get("/pypi/virtual/simple/requests/")
            assert idx_resp.status_code == 200
            assert "/pypi/virtual/packages/requests/requests-2.32.3-py3-none-any.whl" in idx_resp.text

            # 2. Virtual PyPI package pull-through: MISS -> scan -> sign -> serve -> HIT
            pkg_miss = client.get("/pypi/virtual/packages/requests/requests-2.32.3-py3-none-any.whl")
            assert pkg_miss.status_code == 200
            assert pkg_miss.headers["X-Cache-Status"] == "MISS"
            assert pkg_miss.content == clean_wheel
            assert (data_root / "packages" / "trusted-pypi" / "requests" / "requests-2.32.3-py3-none-any.whl.asc").exists()
            assert (data_root / "packages" / "trusted-pypi" / "requests" / "requests-2.32.3-py3-none-any.whl.mldsa65").exists()

            pkg_hit = client.get("/pypi/virtual/packages/requests/requests-2.32.3-py3-none-any.whl")
            assert pkg_hit.status_code == 200
            assert pkg_hit.headers["X-Cache-Status"] == "HIT"

            # 3. Virtual Maven rejects malware with 451 and never promotes it
            evil_resp = client.get("/maven/virtual/org/evil/malware/1.0.0/malware-1.0.0.jar")
            assert evil_resp.status_code == 451
            assert not (data_root / "packages" / "trusted-maven" / "org/evil/malware/1.0.0/malware-1.0.0.jar").exists()

            # 4. Dynamic discovery + warmup from local workspace
            disc_resp = client.post(
                "/catalog/discover",
                headers={"X-Gatekeeper-Token": "test-admin-token"},
                json={"scan_roots": [str(workspace)], "save_to_catalog": True, "warm": True},
            )
            assert disc_resp.status_code == 200
            body = disc_resp.json()
            assert body["source_projects"] == ["sample-app"]
            assert body["saved_catalog_path"].endswith("dynamic-catalog.json")
            assert Path(body["saved_catalog_path"]).is_file()
            assert body["warmup"]["chainguard_containers_cached"] == 1
            assert body["warmup"]["spring_boot_artifacts_cached"] == 2
            assert body["warmup"]["pypi_artifacts_cached"] == 1
            assert body["warmup"]["failures_count"] == 0

            status_resp = client.get("/catalog/status")
            assert status_resp.status_code == 200
            st = status_resp.json()
            assert len(st["pypi_components"]) == 1
            assert st["pypi_components"][0]["cached"] is True
            assert st["pypi_components"][0]["signature_valid"] is True

            vuln_resp = client.get("/catalog/vulnerabilities")
            assert vuln_resp.status_code == 200
            vbody = vuln_resp.json()
            assert vbody["summary"]["total"] >= 4
            assert vbody["summary"]["vulnerable"] == 0
            ecos = {item["ecosystem"] for item in vbody["components"]}
            assert {"oci", "maven", "pypi"} <= ecos
            assert all(item["signature_valid"] for item in vbody["components"])
    finally:
        http_srv.shutdown()
        http_srv.server_close()
        clamd.shutdown()
        clamd.server_close()


@pytest.mark.asyncio
async def test_cve_gate_rejects_high_and_critical_defects(tmp_path: Path, monkeypatch) -> None:
    artifact = tmp_path / "vuln.jar"
    artifact.write_bytes(_build_zip({"META-INF/MANIFEST.MF": b"Manifest-Version: 1.0\n"}))

    async def fake_osv(eco: str, pkg: str, ver: str):
        return True, 9.8, ["CVE-2026-99999"], "OSV_OK"

    monkeypatch.setattr("app.scanner.query_osv_vulnerabilities", fake_osv)

    verdict = await evaluate_artifact_security(
        file_path=artifact,
        clamav_host="127.0.0.1",
        clamav_port=1,
        clamav_required=False,
        cvss_threshold=7.0,
        cve_scanner_mode="osv",
        package_ecosystem="maven",
        package_name="org.example:vuln",
        package_version="1.0.0",
    )
    assert verdict.passed is False
    assert verdict.max_cvss == 9.8
    assert "CVE-2026-99999" in verdict.cve_ids


def test_remediation_quarantines_vulnerable_version_and_tags_latest(tmp_path: Path, monkeypatch) -> None:
    """When a cached version fails a new CVE >= 7.0, fetch clean newer version, tag 'latest', and quarantine old."""
    old_whl = _build_zip({"requests/__init__.py": b"__version__ = '2.32.3'\n"})
    new_whl = _build_zip({"requests/__init__.py": b"__version__ = '2.32.4'\n"})

    class _RemediationHTTPHandler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args) -> None:
            return

        def do_GET(self) -> None:
            if self.path == "/simple/requests/":
                html = (
                    "<html><body>"
                    "<a href='/files/requests-2.32.3-py3-none-any.whl'>requests-2.32.3-py3-none-any.whl</a>"
                    "<a href='/files/requests-2.32.4-py3-none-any.whl'>requests-2.32.4-py3-none-any.whl</a>"
                    "</body></html>"
                ).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "text/html")
                self.end_headers()
                self.wfile.write(html)
                return
            if self.path == "/files/requests-2.32.3-py3-none-any.whl":
                self.send_response(200)
                self.end_headers()
                self.wfile.write(old_whl)
                return
            if self.path == "/files/requests-2.32.4-py3-none-any.whl":
                self.send_response(200)
                self.end_headers()
                self.wfile.write(new_whl)
                return
            self.send_response(404)
            self.end_headers()

    srv = ThreadingHTTPServer(("127.0.0.1", 0), _RemediationHTTPHandler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{srv.server_port}"

    data_root = tmp_path / "oss-data"
    settings = Settings(
        OSS_DATA_ROOT=data_root,
        CLAMAV_REQUIRED=False,
        CVSS_FAIL_THRESHOLD=7.0,
        AUTO_PROMOTE_CLEAN_ARTIFACTS=True,
        PQC_SIGNING_ENABLED=True,
        CVE_SCANNER_MODE="osv",
        CVE_RESCAN_INTERVAL_SECONDS=0,
        UPSTREAM_PYPI_SIMPLE_URL=f"{base}/simple/",
        GATEKEEPER_ADMIN_TOKEN="test-admin-token",
    )
    app.state.settings = settings
    app.state.pypi_upstream_map = {}

    async def fake_osv_initial(eco: str, pkg: str, ver: str):
        return False, 0.0, [], "OSV_OK"

    monkeypatch.setattr("app.scanner.query_osv_vulnerabilities", fake_osv_initial)

    try:
        with TestClient(app) as client:
            # 1. Cache 2.32.3 while it is clean
            r1 = client.get("/pypi/virtual/packages/requests/requests-2.32.3-py3-none-any.whl")
            assert r1.status_code == 200

            # 2. Simulate new CVE published for 2.32.3 (CVSS 8.5 >= 7.0), while 2.32.4 is clean
            async def fake_osv_after_cve(eco: str, pkg: str, ver: str):
                if "2.32.3" in ver:
                    return True, 8.5, ["CVE-2026-88888"], "OSV_OK"
                return False, 0.0, [], "OSV_OK"

            monkeypatch.setattr("app.scanner.query_osv_vulnerabilities", fake_osv_after_cve)

            # 3. Trigger scoped remediation by ecosystem
            rem = client.post("/catalog/remediate?ecosystem=pypi", headers={"X-Gatekeeper-Token": "test-admin-token"})
            assert rem.status_code == 200
            rem_body = rem.json()
            assert rem_body["quarantined_count"] == 1
            assert rem_body["upgraded_count"] == 1
            assert rem_body["upgraded"][0]["latest_version"] == "2.32.4"

            # 4. Verify /catalog/vulnerabilities shows 2.32.4 as 'latest', 2.32.3 as quarantined, and history
            vulns = client.get("/catalog/vulnerabilities?ecosystem=pypi&components=requests").json()
            assert vulns["summary"]["quarantined"] == 1
            assert len(vulns["components"]) == 1
            assert vulns["components"][0]["version"] == "2.32.4"
            assert "latest" in vulns["components"][0]["tags"]
            assert vulns["components"][0]["vulnerability_status"] == "CLEAN"

            q_item = vulns["quarantined"][0]
            assert q_item["status"] == "QUARANTINED"
            assert q_item["version"] == "2.32.3"
            assert q_item["max_cvss"] == 8.5
            assert "CVE-2026-88888" in q_item["cve_ids"]
            assert q_item["superseded_by"] == "2.32.4"

            hist = vulns["history"][0]
            assert hist["serving_latest_version"] == "2.32.4"
            states = {v["version"]: v["state"] for v in hist["versions"]}
            assert states == {"2.32.4": "SERVING_LATEST", "2.32.3": "QUARANTINED"}
    finally:
        srv.shutdown()
        srv.server_close()


def test_job_bus_async_remediation_and_frontend_role(tmp_path, monkeypatch):
    """Verify frontend role enqueues remediation jobs onto the bus (202) and GET /jobs reports status."""
    settings = Settings(
        oss_data_root=tmp_path,
        gatekeeper_admin_token="test-admin-token",
        clamav_required=False,
        pqc_signing_enabled=False,
        cve_scanner_mode="osv",
        cve_rescan_interval_seconds=0,
        gatekeeper_role="frontend",
    )
    app.state.settings = settings
    if hasattr(app.state, "job_bus"):
        delattr(app.state, "job_bus")

    with TestClient(app) as client:
        hz = client.get("/healthz")
        assert hz.status_code == 200
        hz_body = hz.json()
        expected_version = (Path(__file__).resolve().parents[2] / "VERSION").read_text(encoding="utf-8").strip()
        assert hz_body["version"] == app.version == expected_version
        assert hz_body["role"] == "frontend"
        assert hz_body["bus_backend"] == "memory"

        rem = client.post(
            "/catalog/remediate?ecosystem=pypi&components=requests",
            headers={"X-Gatekeeper-Token": "test-admin-token"},
        )
        assert rem.status_code == 202
        job = rem.json()
        assert job["status"] == "queued"
        assert job["job_type"] == "remediate"
        assert job["payload"]["ecosystem"] == "pypi"
        assert job["payload"]["components"] == "requests"
        job_id = job["job_id"]

        job_get = client.get(f"/jobs/{job_id}", headers={"X-Gatekeeper-Token": "test-admin-token"})
        assert job_get.status_code == 200
        assert job_get.json()["job_id"] == job_id

        jobs_list = client.get("/jobs", headers={"X-Gatekeeper-Token": "test-admin-token"})
        assert jobs_list.status_code == 200
        assert jobs_list.json()["count"] >= 1
        assert jobs_list.json()["bus_backend"] == "memory"


def test_unscanned_component_scan_and_n_minus_2_garbage_collection(tmp_path, monkeypatch):
    """Verify unscanned components are scanned/recorded as CLEAN and N-2+ old versions are garbage-collected."""
    from app.main import remediate_vulnerable_components
    import asyncio

    settings = Settings(
        oss_data_root=tmp_path,
        gatekeeper_admin_token="test-admin-token",
        clamav_required=False,
        pqc_signing_enabled=False,
        cve_scanner_mode="osv",
        cve_rescan_interval_seconds=0,
        gc_retention_versions=2,
    )
    app.state.settings = settings

    # Seed 4 cached versions of a PyPI package directly on disk without provenance (UNSCANNED)
    pkg_dir = settings.trusted_pypi_dir / "demo-gc-pkg"
    pkg_dir.mkdir(parents=True, exist_ok=True)
    for ver in ("1.0.0", "1.1.0", "1.2.0", "1.3.0"):
        whl = pkg_dir / f"demo_gc_pkg-{ver}-py3-none-any.whl"
        whl.write_bytes(b"PK\x03\x04dummy-wheel-" + ver.encode())
        whl.with_name(f"{whl.name}.asc").write_text("-----BEGIN PGP SIGNATURE-----\n", encoding="utf-8")

    # Also seed a provenance record with legacy non-CLEAN status ("OSV_SKIPPED") for 1.3.0
    from app.signer import append_provenance_record
    from app.storage import compute_digests

    whl_130 = pkg_dir / "demo_gc_pkg-1.3.0-py3-none-any.whl"
    append_provenance_record(
        provenance_log_path=settings.provenance_log_path,
        ecosystem="pypi",
        artifact_rel_path="demo-gc-pkg/demo_gc_pkg-1.3.0-py3-none-any.whl",
        sha256=compute_digests(whl_130).sha256,
        sha384=compute_digests(whl_130).sha384,
        sha512=compute_digests(whl_130).sha512,
        clamav_status="LOCAL_ARCHIVE_OK",
        cve_status="OSV_SKIPPED",
        signature_file="demo-gc-pkg/demo_gc_pkg-1.3.0-py3-none-any.whl.asc",
    )

    async def fake_osv_clean(eco: str, pkg: str, ver: str):
        return False, 0.0, [], "OSV_OK"

    monkeypatch.setattr("app.scanner.query_osv_vulnerabilities", fake_osv_clean)

    with TestClient(app) as client:
        # Before scheduled scan, all 4 versions are UNSCANNED
        before = client.get("/catalog/vulnerabilities?ecosystem=pypi&components=demo_gc_pkg").json()
        assert before["summary"]["unscanned"] == 4

        # Force only_unscanned sweep via HTTP -> transitions all 4 to CLEAN
        rem_resp = client.post(
            "/catalog/remediate?ecosystem=pypi&components=demo_gc_pkg&only_unscanned=true",
            headers={"X-Gatekeeper-Token": "test-admin-token"},
        )
        assert rem_resp.status_code == 200
        summary = rem_resp.json()
        assert summary["scanned"] == 4
        assert summary["clean_count"] == 4

        after_scan = client.get("/catalog/vulnerabilities?ecosystem=pypi&components=demo_gc_pkg").json()
        assert after_scan["summary"]["unscanned"] == 0
        assert after_scan["summary"]["clean"] == 4

        # Run N-2 garbage collection -> keeps 1.3.0 (N) and 1.2.0 (N-1), removes 1.1.0 and 1.0.0 (N-2+)
        gc_resp = client.post("/catalog/gc?ecosystem=pypi", headers={"X-Gatekeeper-Token": "test-admin-token"})
        assert gc_resp.status_code == 200
        gc_body = gc_resp.json()
        assert gc_body["removed_count"] == 2
        removed_vers = {item["version"] for item in gc_body["removed"]}
        assert removed_vers == {"1.0.0", "1.1.0"}

        assert not (pkg_dir / "demo_gc_pkg-1.0.0-py3-none-any.whl").exists()
        assert not (pkg_dir / "demo_gc_pkg-1.0.0-py3-none-any.whl.asc").exists()
        assert not (pkg_dir / "demo_gc_pkg-1.1.0-py3-none-any.whl").exists()
        assert (pkg_dir / "demo_gc_pkg-1.2.0-py3-none-any.whl").exists()
        assert (pkg_dir / "demo_gc_pkg-1.3.0-py3-none-any.whl").exists()

        # Verify GET /audit/activity recorded GC_REMOVED events
        act_resp = client.get("/audit/activity?event=GC_REMOVED&limit=10")
        assert act_resp.status_code == 200
        act_body = act_resp.json()
        assert act_body["count"] == 2
        assert {ev["version"] for ev in act_body["events"]} == {"1.0.0", "1.1.0"}


def test_daily_digest_formatting_and_smtp_starttls():
    """Verify daily digest formatting and Outlook port 587 STARTTLS dispatch."""
    from datetime import datetime, timezone
    from unittest.mock import MagicMock, patch

    from app.notifications import build_daily_digest, send_smtp_starttls

    now_iso = datetime.now(timezone.utc).isoformat()
    health = {
        "status": "ok",
        "total_components": 765,
        "quarantined_count": 32,
        "provenance_count": 943,
        "signing_keys": {"gpg_ready": True, "pqc_ready": True},
    }
    vuln_data = {
        "summary": {
            "total": 765,
            "clean": 476,
            "unscanned": 289,
            "quarantined": 32,
        },
        "quarantined": [],
    }
    events = [
        {
            "timestamp": now_iso,
            "source": "scheduler",
            "event": "UNSCANNED_SCAN",
            "ecosystem": "maven",
            "component": "org.example/demo",
            "version": "1.2.3",
            "details": "status=CLEAN",
        },
        {
            "timestamp": "2020-01-01T00:00:00+00:00",
            "source": "scheduler",
            "event": "OLD_EVENT",
            "ecosystem": "pypi",
            "component": "old",
            "version": "0.0.1",
            "details": "should be excluded",
        },
    ]

    subject, body, sms = build_daily_digest(
        health=health, vuln_data=vuln_data, activity_events=events, hours=24
    )
    assert "[Trusted-OSS] Daily Digest" in subject
    assert "UNSCANNED_SCAN=1" in body
    assert "OLD_EVENT" not in body
    assert "UNSCANNED=289" in body
    assert len(sms) <= 160
    assert "UNSCANNED=289" in sms
    assert "Events(24h)=1" in sms

    mock_smtp_instance = MagicMock()
    with patch("app.notifications.smtplib.SMTP") as mock_smtp_cls:
        mock_smtp_cls.return_value.__enter__.return_value = mock_smtp_instance
        send_smtp_starttls(
            smtp_host="smtp-mail.outlook.com",
            smtp_port=587,
            username="harbor@outlook.com",
            password="app-password",
            sender="harbor@outlook.com",
            recipients=["ops@example.com"],
            subject=subject,
            body=body,
        )

    mock_smtp_cls.assert_called_once_with("smtp-mail.outlook.com", 587, timeout=20.0)
    mock_smtp_instance.ehlo.assert_called()
    mock_smtp_instance.starttls.assert_called_once()
    mock_smtp_instance.login.assert_called_once_with("harbor@outlook.com", "app-password")
    mock_smtp_instance.send_message.assert_called_once()


def test_msgraph_refresh_token_rotation_and_mail_send(tmp_path):
    """Verify MFA-compatible Microsoft Graph refresh token rotation and HTTPS mail send."""
    import json
    from unittest.mock import MagicMock, patch

    from app.notifications import (
        resolve_msgraph_access_token,
        save_msgraph_token_cache,
        send_graph_mail,
    )

    cache_path = tmp_path / "msgraph_token.json"
    save_msgraph_token_cache(
        cache_path,
        {
            "client_id": "client-123",
            "tenant_id": "common",
            "refresh_token": "refresh-old",
        },
    )
    assert (cache_path.stat().st_mode & 0o777) == 0o600

    refresh_resp = MagicMock()
    refresh_resp.status_code = 200
    refresh_resp.json.return_value = {
        "access_token": "access-new",
        "refresh_token": "refresh-rotated",
        "expires_in": 3600,
    }
    mail_resp = MagicMock()
    mail_resp.raise_for_status.return_value = None

    with patch("app.notifications.httpx.post", side_effect=[refresh_resp, mail_resp]) as mock_post:
        access_token = resolve_msgraph_access_token(token_file=cache_path)
        assert access_token == "access-new"
        send_graph_mail(
            access_token=access_token,
            recipients=["ops@example.com"],
            subject="Digest",
            body="All clean",
        )

    assert mock_post.call_count == 2
    saved = json.loads(cache_path.read_text(encoding="utf-8"))
    assert saved["refresh_token"] == "refresh-rotated"
    assert saved["access_token"] == "access-new"


def test_component_history_deduplicates_multi_file_maven_versions(tmp_path):
    """Multiple Maven artifacts (.jar, .pom, .module) for one version emit a single history row."""
    from app.main import _build_component_history

    components = [
        {
            "ecosystem": "maven",
            "component": "org.apache.velocity.tools:velocity-tools-generic",
            "version": "3.1",
            "tags": [],
            "vulnerability_status": "CLEAN",
            "max_cvss": 0.0,
            "cve_ids": [],
            "last_scanned_at": "2026-11-14T16:16:18+00:00",
            "artifact": f"org/apache/velocity/tools/velocity-tools-generic/3.1/{fname}",
        }
        for fname in (
            "velocity-tools-generic-3.1.jar",
            "velocity-tools-generic-3.1.pom",
            "velocity-tools-generic-3.1-sources.jar",
            "velocity-tools-generic-3.1.module",
        )
    ]

    history = _build_component_history(
        components=components,
        quarantined=[],
        provenance_log_path=tmp_path / "missing.jsonl",
        latest_tags={},
    )
    assert len(history) == 1
    assert len(history[0]["versions"]) == 1
    assert history[0]["versions"][0]["version"] == "3.1"


def test_lifespan_with_digest_enabled_starts_cleanly(tmp_path, monkeypatch):
    """Verify FastAPI lifespan starts and shuts down cleanly when DIGEST_ENABLED=true."""
    from fastapi.testclient import TestClient

    from app.config import Settings
    from app.main import app

    monkeypatch.setenv("DIGEST_ENABLED", "true")
    monkeypatch.setenv("DIGEST_TO", "ops@example.com")

    settings = Settings(
        oss_data_root=tmp_path,
        gatekeeper_admin_token="test-admin-token",
        clamav_required=False,
        pqc_signing_enabled=False,
        cve_scanner_mode="osv",
        cve_rescan_interval_seconds=0,
        gatekeeper_role="all",
    )
    app.state.settings = settings
    if hasattr(app.state, "job_bus"):
        delattr(app.state, "job_bus")

    with TestClient(app) as client:
        resp = client.get("/healthz")
        assert resp.status_code == 200
        expected_version = (Path(__file__).resolve().parents[2] / "VERSION").read_text(encoding="utf-8").strip()
        assert resp.json()["version"] == app.version == expected_version


def test_keep_clean_versions_and_90_day_unused_ttl_gc_and_retention_digest(tmp_path):
    """Keep all clean versions until vulnerable or unused > 90 days; report runway in digest."""
    import time
    from datetime import datetime, timezone
    from fastapi.testclient import TestClient

    from app.config import Settings
    from app.main import app, initialize_storage_and_keys
    from app.notifications import build_daily_digest
    from app.remediation import record_component_access

    settings = Settings(
        oss_data_root=tmp_path,
        gatekeeper_admin_token="test-admin-token",
        clamav_required=False,
        pqc_signing_enabled=False,
        cve_scanner_mode="osv",
        cve_rescan_interval_seconds=0,
        gc_retention_versions=0,
        gc_max_unused_days=90,
        gc_warn_unused_days=75,
        gatekeeper_role="all",
    )
    app.state.settings = settings
    initialize_storage_and_keys(settings)

    now = time.time()
    versions = {
        "1.0.0": now - (95 * 86400),  # > 90d unused -> removed
        "1.1.0": now - (80 * 86400),  # 75-90d unused -> expiring_soon
        "1.2.0": now - (5 * 86400),   # active -> kept
        "1.3.0": now - (1 * 86400),   # active -> kept
    }
    for ver, ts in versions.items():
        rel = f"com/example/keepme/{ver}/keepme-{ver}.jar"
        p = settings.trusted_maven_dir / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(b"clean-jar-" + ver.encode())
        record_component_access(settings, "maven", rel, timestamp=ts)

    with TestClient(app) as client:
        ret_resp = client.get("/catalog/retention")
        assert ret_resp.status_code == 200
        ret_body = ret_resp.json()
        assert ret_body["max_unused_days"] == 90
        assert [x["version"] for x in ret_body["expired"]] == ["1.0.0"]
        assert [x["version"] for x in ret_body["expiring_soon"]] == ["1.1.0"]

        gc_resp = client.post(
            "/catalog/gc?wait=true",
            headers={"X-Gatekeeper-Token": "test-admin-token"},
        )
        assert gc_resp.status_code == 200
        gc_body = gc_resp.json()
        assert gc_body["policy"] == "unused_ttl"
        assert gc_body["removed_count"] == 1
        assert gc_body["removed"][0]["version"] == "1.0.0"

    assert not (settings.trusted_maven_dir / "com/example/keepme/1.0.0/keepme-1.0.0.jar").exists()
    for kept_ver in ("1.1.0", "1.2.0", "1.3.0"):
        assert (settings.trusted_maven_dir / f"com/example/keepme/{kept_ver}/keepme-{kept_ver}.jar").exists()

    now_iso = datetime.now(timezone.utc).isoformat()
    _, body, _ = build_daily_digest(
        health={"status": "ok", "role": "all", "cvss_fail_threshold": 7.0},
        vuln_data={"summary": {"total": 3, "clean": 3, "unscanned": 0, "quarantined": 0}, "quarantined": []},
        activity_events=[
            {
                "timestamp": now_iso,
                "source": "scheduler",
                "event": "QUARANTINED",
                "ecosystem": "maven",
                "component": "org.example/bad",
                "version": "1.0.0",
                "details": "replaced_by=1.0.1",
            },
            {
                "timestamp": now_iso,
                "source": "gc",
                "event": "GC_UNUSED_REMOVED",
                "ecosystem": "maven",
                "component": "com.example:keepme",
                "version": "1.0.0",
                "details": "unused_days=95.0 ttl=90d",
            },
        ],
        retention_data=ret_body,
        hours=24,
    )
    assert "Cache Capacity & Runway:" in body
    assert "Replaced / Upgraded Vulnerable Components" in body
    assert "90-Day Inactivity Space Recovery:" in body
    assert "[EXPIRING SOON] maven:com.example:keepme@1.1.0" in body
    assert "[REMOVED] gc" not in body and "com.example:keepme@1.0.0" in body


def test_prime_cache_identifies_cached_vs_missing_components(monkeypatch, capsys) -> None:
    import importlib.util
    import sys

    script_path = Path(__file__).resolve().parents[2] / "scripts" / "prime_cache.py"
    spec = importlib.util.spec_from_file_location("prime_cache", script_path)
    assert spec and spec.loader
    prime_cache = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(prime_cache)

    fake_discovery = {
        "source_projects": [{"name": "demo-app", "root": "/tmp/demo-app"}],
        "spring_boot_maven_components": [
            {"groupId": "com.example", "artifactId": "cached-lib", "version": "1.0.0", "projects": ["demo-app"]},
            {"groupId": "com.example", "artifactId": "missing-lib", "version": "2.0.0", "projects": ["demo-app"]},
        ],
        "pypi_components": [
            {"name": "fastapi", "spec": "==0.115.0", "pinned_version": "0.115.0", "projects": ["demo-app"]},
            {"name": "httpx", "spec": ">=0.27.0", "pinned_version": None, "projects": ["demo-app"]},
        ],
        "chainguard_containers": [
            {"registry": "cgr.dev", "repository": "chainguard/wolfi-base", "reference": "latest", "projects": ["demo-app"]},
        ],
        "oci_containers": [],
    }
    fake_vuln_catalog = {
        "components": [
            {"ecosystem": "maven", "component": "com.example:cached-lib", "version": "1.0.0", "vulnerability_status": "CLEAN"},
            {"ecosystem": "pypi", "component": "fastapi", "version": "0.115.0", "vulnerability_status": "CLEAN"},
        ]
    }

    exact, latest = prime_cache._build_cached_index(fake_vuln_catalog)
    assert ("maven", "com.example:cached-lib", "1.0.0") in exact
    assert latest[("pypi", "fastapi")][0] == "0.115.0"

    monkeypatch.setattr(prime_cache, "discover_local_projects", lambda *a, **kw: fake_discovery)
    monkeypatch.setattr(prime_cache, "_http_json", lambda url, **kw: (200, fake_vuln_catalog))
    monkeypatch.setattr(sys, "argv", ["prime_cache.py", "--url", "http://localhost:8080", "--dry-run", "--json"])

    rc = prime_cache.main()
    assert rc == 0

    payload = json.loads(capsys.readouterr().out)
    assert payload["already_cached_count"] == 2
    assert payload["to_fetch_count"] == 3
    cached_names = {item["component"] for item in payload["already_cached"]}
    queued_names = {item["component"] for item in payload["to_fetch"]}
    assert cached_names == {"com.example:cached-lib", "fastapi"}
    assert queued_names == {"com.example:missing-lib", "httpx", "cgr.dev/chainguard/wolfi-base"}


def test_configure_trusted_cache_switches_between_public_and_trusted_url(tmp_path) -> None:
    import importlib.util

    script_path = Path(__file__).resolve().parents[2] / "scripts" / "configure_trusted_cache.py"
    spec = importlib.util.spec_from_file_location("configure_trusted_cache", script_path)
    assert spec and spec.loader
    cfg = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(cfg)

    repo = tmp_path / "sample-repo"
    repo.mkdir()
    (repo / "pom.xml").write_text("<project/>", encoding="utf-8")
    (repo / "pyproject.toml").write_text("[project]\nname='demo'\n", encoding="utf-8")
    (repo / "Dockerfile").write_text("FROM cgr.dev/chainguard/wolfi-base:latest\n", encoding="utf-8")

    # 1. Default / --public leaves public upstream repos untouched
    res_pub_init = cfg.configure_repository(repo, cache_url="")
    assert res_pub_init["target"] == "public"
    assert not (repo / ".mvn" / "settings.xml").exists()
    assert not (repo / "uv.toml").exists()

    # 2. Switch all ecosystems to Trusted OSS Cache via single URL
    res_trusted = cfg.configure_repository(repo, cache_url="https://oss.example.com/", mode="virtual")
    assert res_trusted["target"] == "trusted_cache"
    assert "https://oss.example.com/maven/virtual" in (repo / ".mvn" / "settings.xml").read_text(encoding="utf-8")
    assert (repo / ".mvn" / "maven.config").read_text(encoding="utf-8").strip() == "-s .mvn/settings.xml"
    assert "https://oss.example.com/pypi/virtual/simple" in (repo / "uv.toml").read_text(encoding="utf-8")
    env_text = (repo / ".env").read_text(encoding="utf-8")
    assert "TRUSTED_OSS_CACHE_URL=https://oss.example.com" in env_text
    assert "PIP_INDEX_URL=https://oss.example.com/pypi/virtual/simple" in env_text
    assert "BASE_IMAGE=oss.example.com/v2/virtual/chainguard/wolfi-base:latest" in env_text

    # 3. Revert back to public upstream repositories
    res_reverted = cfg.configure_repository(repo, cache_url="")
    assert res_reverted["target"] == "public"
    assert not (repo / ".mvn" / "settings.xml").exists()
    assert not (repo / ".mvn" / "maven.config").exists()
    assert not (repo / "uv.toml").exists()
    reverted_env = (repo / ".env").read_text(encoding="utf-8")
    assert "TRUSTED_OSS_CACHE_URL=" not in reverted_env
    assert "PIP_INDEX_URL=" not in reverted_env
    assert "BASE_IMAGE=cgr.dev/chainguard/wolfi-base:latest" in reverted_env


def test_digest_reports_requested_new_artifacts_and_new_versions(tmp_path) -> None:
    from datetime import datetime, timezone
    from app.main import _has_existing_component_versions, _record_artifact_requested
    from app.notifications import build_daily_digest
    from app.activity import read_activity_events

    settings = Settings(oss_data_root=tmp_path)
    first_whl = settings.trusted_pypi_dir / "demo-pkg" / "demo_pkg-1.0.0-py3-none-any.whl"
    first_whl.parent.mkdir(parents=True, exist_ok=True)
    assert _has_existing_component_versions(first_whl, "pypi") is False
    first_whl.write_bytes(b"whl-v1")

    second_whl = settings.trusted_pypi_dir / "demo-pkg" / "demo_pkg-1.1.0-py3-none-any.whl"
    assert _has_existing_component_versions(second_whl, "pypi") is True

    _record_artifact_requested(settings, "pypi", "demo-pkg/demo_pkg-1.0.0-py3-none-any.whl", "HIT")
    _record_artifact_requested(settings, "pypi", "demo-pkg/demo_pkg-1.1.0-py3-none-any.whl", "MISS")
    events = read_activity_events(settings.activity_log_path)
    assert len(events) == 2

    now_iso = datetime.now(timezone.utc).isoformat()
    sample_events = events + [
        {"timestamp": now_iso, "event": "NEW_ARTIFACT_ADDED", "ecosystem": "pypi", "component": "demo-pkg", "version": "1.0.0"},
        {"timestamp": now_iso, "event": "NEW_VERSION_ADDED", "ecosystem": "pypi", "component": "demo-pkg", "version": "1.1.0"},
    ]
    subject, body, sms = build_daily_digest(
        health={"status": "ok", "role": "all", "cvss_fail_threshold": 7.0},
        vuln_data={"summary": {"total": 2, "clean": 2, "unscanned": 0, "quarantined": 0}, "quarantined": []},
        activity_events=sample_events,
    )
    assert "REQ=2 NEW=1 NEW_VER=1" in subject
    assert "Artifact Activity (last 24h): Requested=2 (hits=1, misses=1) | New Artifacts=1 | New Versions=1" in body
    assert "[NEW ARTIFACT] pypi:demo-pkg@1.0.0" in body
    assert "[NEW VERSION]  pypi:demo-pkg@1.1.0" in body
    assert "REQ=2 NEW=1+1v" in sms


def test_virtual_oci_blob_proxy_homebrew_bottles(tmp_path: Path, monkeypatch) -> None:
    """Verify /v2/virtual/ghcr-cache/.../blobs/sha256:... pulls, verifies digest, scans, signs, and caches."""
    import hashlib
    from app import main as main_mod

    get_settings = main_mod.get_settings

    clean_bottle = b"homebrew-bottle-tar-gz-clean-payload-v1"
    clean_digest = f"sha256:{hashlib.sha256(clean_bottle).hexdigest()}"

    infected_bottle = b"homebrew-bottle-" + CLAMD_CUSTOM_MALWARE_MARKER
    infected_digest = f"sha256:{hashlib.sha256(infected_bottle).hexdigest()}"

    tampered_expected = f"sha256:{'a' * 64}"
    upstream_hits: list[str] = []

    class _MockGHCRHandler(BaseHTTPRequestHandler):
        def log_message(self, fmt: str, *args) -> None:
            pass

        def do_GET(self) -> None:
            if self.path.startswith("/token"):
                body = json.dumps({"token": "mock-ghcr-token"}).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return

            if self.headers.get("Authorization") != "Bearer mock-ghcr-token":
                port = self.server.server_port
                self.send_response(401)
                self.send_header(
                    "WWW-Authenticate",
                    f'Bearer realm="http://127.0.0.1:{port}/token",service="ghcr.io",scope="repository:homebrew/core/jq:pull"',
                )
                self.end_headers()
                return

            upstream_hits.append(self.path)
            blobs = {
                f"/v2/homebrew/core/jq/blobs/{clean_digest}": clean_bottle,
                f"/v2/homebrew/core/jq/blobs/{infected_digest}": infected_bottle,
                f"/v2/homebrew/core/jq/blobs/{tampered_expected}": b"tampered-bytes",
            }
            payload = blobs.get(self.path)
            if payload is None:
                self.send_response(404)
                self.end_headers()
                return

            self.send_response(200)
            self.send_header("Content-Type", "application/octet-stream")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)

    mock_clamd = _start_mock_clamd()
    mock_ghcr = ThreadingHTTPServer(("127.0.0.1", 0), _MockGHCRHandler)
    ghcr_thread = threading.Thread(target=mock_ghcr.serve_forever, daemon=True)
    ghcr_thread.start()

    try:
        import shutil

        ghcr_url = f"http://127.0.0.1:{mock_ghcr.server_port}"
        monkeypatch.setitem(main_mod.OCI_REGISTRY_ALIASES, "ghcr-cache", ghcr_url)

        if shutil.which("gpg") is None:
            def _fake_ensure_gpg(gnupghome, public_keys_dir, **kwargs):
                gnupghome.mkdir(parents=True, exist_ok=True)
                public_keys_dir.mkdir(parents=True, exist_ok=True)
                pub = public_keys_dir / "trusted-oss-pubkey.asc"
                pub.write_text("-----BEGIN PGP PUBLIC KEY BLOCK-----\nMOCK\n-----END PGP PUBLIC KEY BLOCK-----\n", encoding="utf-8")
                return pub

            def _fake_sign_gpg(artifact_path, **kwargs):
                sig = artifact_path.with_name(f"{artifact_path.name}.asc")
                sig.write_text("-----BEGIN PGP SIGNATURE-----\nMOCK\n-----END PGP SIGNATURE-----\n", encoding="utf-8")
                return sig

            monkeypatch.setattr(main_mod, "ensure_gpg_signing_key", _fake_ensure_gpg)
            monkeypatch.setattr(main_mod, "sign_artifact_detached_gpg", _fake_sign_gpg)
            monkeypatch.setattr(main_mod, "verify_artifact_signature", lambda f, s, g: f.exists() and s.exists())

        settings = Settings(
            oss_data_root=tmp_path,
            clamav_host="127.0.0.1",
            clamav_port=mock_clamd.server_address[1],
            cve_scanner_mode="mock",
            allow_simulated_cvss=True,
            auto_promote_clean_artifacts=True,
            bom_generation_enabled=False,
        )
        initialize_storage_and_keys(settings)
        app.state.settings = settings
        app.dependency_overrides[get_settings] = lambda: settings

        with TestClient(app) as client:
            # 1. Cache MISS: Bearer auth -> stream -> SHA-256 verify -> ClamAV -> dual-sign -> serve
            resp = client.get(f"/v2/virtual/ghcr-cache/homebrew/core/jq/blobs/{clean_digest}")
            assert resp.status_code == 200, resp.text
            assert resp.content == clean_bottle
            assert resp.headers["X-Cache-Status"] == "MISS"
            assert resp.headers["Docker-Content-Digest"] == clean_digest
            assert resp.headers["Docker-Distribution-API-Version"] == "registry/2.0"

            # 2. Companion GPG & ML-DSA-65 signatures are served and verified
            asc_resp = client.get(f"/v2/virtual/ghcr-cache/homebrew/core/jq/blobs/{clean_digest}.asc")
            assert asc_resp.status_code == 200
            assert "BEGIN PGP SIGNATURE" in asc_resp.text

            pqc_resp = client.get(f"/v2/virtual/ghcr-cache/homebrew/core/jq/blobs/{clean_digest}.mldsa65")
            assert pqc_resp.status_code == 200
            assert len(pqc_resp.text.strip()) > 0

            # 3. Cache HIT: served from local signed cache without hitting upstream again
            hits_before = len(upstream_hits)
            hit_resp = client.get(f"/v2/virtual/ghcr-cache/homebrew/core/jq/blobs/{clean_digest}")
            assert hit_resp.status_code == 200
            assert hit_resp.content == clean_bottle
            assert hit_resp.headers["X-Cache-Status"] == "HIT"
            assert len(upstream_hits) == hits_before

            # 4. Malware-infected bottle is blocked fail-closed (HTTP 451)
            inf_resp = client.get(f"/v2/virtual/ghcr-cache/homebrew/core/jq/blobs/{infected_digest}")
            assert inf_resp.status_code == 451

            # 5. Upstream digest mismatch is rejected (HTTP 502)
            bad_resp = client.get(f"/v2/virtual/ghcr-cache/homebrew/core/jq/blobs/{tampered_expected}")
            assert bad_resp.status_code == 502

            # 6. Invalid digest format -> 400; unknown alias -> 404
            assert client.get("/v2/virtual/ghcr-cache/homebrew/core/jq/blobs/not-a-digest").status_code == 400
            assert client.get(f"/v2/virtual/unknown-cache/homebrew/core/jq/blobs/{clean_digest}").status_code == 404
    finally:
        app.dependency_overrides.clear()
        mock_ghcr.shutdown()
        mock_ghcr.server_close()
        mock_clamd.shutdown()
        mock_clamd.server_close()


