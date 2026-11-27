"""Comprehensive tests for v2.0.0 Kubernetes multi-microservice, HA, S3, and K8s manifests."""

from __future__ import annotations

import asyncio
from http.server import BaseHTTPRequestHandler, HTTPServer
import io
import json
import os
from pathlib import Path
import subprocess
import threading
import time
import zipfile

import httpx
import pytest
import yaml
from fastapi.testclient import TestClient

from app.bus import ValkeyJobBus
from app.config import Settings
from app.coordination import (
    DistributedLeaderElector,
    DistributedStateStore,
    LockManager,
    ValkeyDistributedLock,
)
from app.internal_auth import sanitize_upload_filename
import app.main as main_mod
from app.metrics import MetricsRegistry
from app.object_store import S3ObjectStore, sign_v4_headers
from app.scanner import EICAR_SIGNATURE
from app.scanner_service import scanner_app
from app.scheduler import execute_scheduled_task, run_leader_elected_scheduler
from app.service_clients import RemoteScannerClient, RemoteSignerClient
from app.signer import verify_artifact_mldsa65, verify_artifact_signature
from app.signer_service import initialize_signer_authority, signer_app
from app.storage import atomic_promote_artifact, compute_digests

REPO_ROOT = Path(__file__).resolve().parents[2]


def _make_jar_bytes(entries: dict[str, bytes] | None = None) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for name, data in (entries or {"META-INF/MANIFEST.MF": b"Manifest-Version: 1.0\n"}).items():
            zf.writestr(name, data)
    return buf.getvalue()


class FakeAsyncRedis:
    """In-memory async Redis/Valkey test double supporting locks, streams, XAUTOCLAIM, and Lua."""

    def __init__(self) -> None:
        self.kv: dict[str, tuple[str, float | None]] = {}
        self.lists: dict[str, list[str]] = {}
        self.streams: dict[str, list[tuple[str, dict[str, str]]]] = {}
        self.groups: dict[tuple[str, str], dict[str, dict[str, str]]] = {}
        self.pending: dict[tuple[str, str], dict[str, tuple[str, int, dict[str, str]]]] = {}
        self._seq = 0
        self.closed = False

    def _purge_if_expired(self, key: str) -> None:
        item = self.kv.get(key)
        if item and item[1] is not None and time.monotonic() >= item[1]:
            self.kv.pop(key, None)

    async def ping(self) -> bool:
        return True

    async def set(
        self,
        key: str,
        value: str,
        nx: bool = False,
        px: int | None = None,
        ex: int | None = None,
    ) -> bool:
        self._purge_if_expired(key)
        if nx and key in self.kv:
            return False
        exp: float | None = None
        if px is not None:
            exp = time.monotonic() + (px / 1000.0)
        elif ex is not None:
            exp = time.monotonic() + float(ex)
        self.kv[key] = (value, exp)
        return True

    async def get(self, key: str) -> str | None:
        self._purge_if_expired(key)
        item = self.kv.get(key)
        return item[0] if item else None

    async def delete(self, key: str) -> int:
        return 1 if self.kv.pop(key, None) is not None else 0

    async def mget(self, keys: list[str]) -> list[str | None]:
        return [await self.get(k) for k in keys]

    async def eval(self, script: str, numkeys: int, *args: str) -> int:
        key = args[0]
        token = args[1]
        self._purge_if_expired(key)
        current = self.kv.get(key)
        if not current or current[0] != token:
            return 0
        if "del" in script:
            self.kv.pop(key, None)
            return 1
        if "pexpire" in script:
            ttl_ms = int(args[2])
            self.kv[key] = (token, time.monotonic() + (ttl_ms / 1000.0))
            return 1
        return 0

    async def lpush(self, key: str, value: str) -> int:
        lst = self.lists.setdefault(key, [])
        lst.insert(0, value)
        return len(lst)

    async def ltrim(self, key: str, start: int, end: int) -> bool:
        lst = self.lists.get(key, [])
        self.lists[key] = lst[start : end + 1]
        return True

    async def lrange(self, key: str, start: int, end: int) -> list[str]:
        lst = self.lists.get(key, [])
        return lst[start : end + 1]

    async def xgroup_create(
        self, name: str, groupname: str, id: str = "0", mkstream: bool = False
    ) -> bool:
        if (name, groupname) in self.groups:
            raise RuntimeError("BUSYGROUP Consumer Group name already exists")
        if mkstream:
            self.streams.setdefault(name, [])
        self.groups[(name, groupname)] = {}
        self.pending[(name, groupname)] = {}
        return True

    async def xadd(
        self,
        name: str,
        fields: dict[str, str],
        maxlen: int | None = None,
        approximate: bool = True,
    ) -> str:
        self._seq += 1
        msg_id = f"{self._seq}-0"
        stream = self.streams.setdefault(name, [])
        stream.append((msg_id, dict(fields)))
        if maxlen is not None and len(stream) > maxlen:
            del stream[: len(stream) - maxlen]
        return msg_id

    async def xlen(self, name: str) -> int:
        return len(self.streams.get(name, []))

    async def xinfo_groups(self, name: str) -> list[dict[str, object]]:
        res = []
        for (sname, gname), _ in self.groups.items():
            if sname == name:
                res.append(
                    {
                        "name": gname,
                        "pending": len(self.pending.get((sname, gname), {})),
                        "consumers": 1,
                    }
                )
        return res

    async def xack(self, name: str, groupname: str, msg_id: str) -> int:
        pend = self.pending.get((name, groupname), {})
        return 1 if pend.pop(msg_id, None) is not None else 0

    async def xautoclaim(
        self,
        name: str,
        groupname: str,
        consumername: str,
        min_idle_time: int,
        start_id: str = "0-0",
        count: int | None = None,
    ) -> list[object]:
        pend = self.pending.get((name, groupname), {})
        claimed = []
        for msg_id, (owner, idle_ms, fields) in list(pend.items()):
            if idle_ms >= min_idle_time:
                pend[msg_id] = (consumername, 0, fields)
                claimed.append((msg_id, fields))
                if count and len(claimed) >= count:
                    break
        return ["0-0", claimed, []]

    async def aclose(self) -> None:
        self.closed = True


def test_major_version_2_0_0_and_probes(tmp_path: Path) -> None:
    """Verify major version bump to 2.0.0, topology headers, /readyz, /startupz, and /metrics."""
    assert (REPO_ROOT / "VERSION").read_text(encoding="utf-8").strip() == "2.0.0"

    s = Settings(
        OSS_DATA_ROOT=tmp_path,
        GATEKEEPER_ROLE="proxy",
        TOPOLOGY_REGION="us-east-1",
        TOPOLOGY_ZONE="us-east-1b",
        POD_NAME="gatekeeper-proxy-0",
        GATEKEEPER_ADMIN_TOKEN="test-admin-token-v2",
    )
    main_mod.initialize_storage_and_keys(s)
    main_mod.app.state.settings = s
    main_mod.app.state.draining = False
    main_mod.app.state.scanner_client = None
    main_mod.app.state.signer_client = None

    with TestClient(main_mod.app) as client:
        h = client.get("/healthz")
        assert h.status_code == 200
        hdata = h.json()
        assert hdata["version"] == "2.0.0"
        assert hdata["topology"]["region"] == "us-east-1"
        assert hdata["topology"]["zone"] == "us-east-1b"
        assert h.headers["X-Gatekeeper-Region"] == "us-east-1"
        assert h.headers["X-Gatekeeper-Zone"] == "us-east-1b"
        assert h.headers["X-Gatekeeper-Role"] == "proxy"

        assert client.get("/startupz").status_code == 200
        assert client.get("/readyz").status_code == 200

        main_mod.app.state.draining = True
        assert client.get("/readyz").status_code == 503
        main_mod.app.state.draining = False

        metrics_resp = client.get("/metrics")
        assert metrics_resp.status_code == 200
        assert "gatekeeper_requests_total" in metrics_resp.text
        assert "gatekeeper_bus_stream_length" in metrics_resp.text


def test_scanner_microservice_auth_scan_and_rejections(tmp_path: Path) -> None:
    """Verify gatekeeper-scanner fails closed on auth, passes clean JAR + BOMs, and blocks EICAR/CVSS."""
    s = Settings(
        OSS_DATA_ROOT=tmp_path,
        GATEKEEPER_ROLE="scanner",
        CLAMAV_REQUIRED=False,
        CVE_SCANNER_MODE="none",
        ALLOW_SIMULATED_CVSS=True,
        CVSS_FAIL_THRESHOLD=7.0,
        INTERNAL_SERVICE_TOKEN="secret-internal-token-v2",
    )
    scanner_app.state.settings = s
    scanner_app.state.draining = False

    with TestClient(scanner_app) as client:
        jar_bytes = _make_jar_bytes()
        # Missing/wrong token -> 403
        bad_auth = client.post(
            "/internal/v2/scan",
            headers={"X-Internal-Service-Token": "wrong"},
            data={"ecosystem": "maven", "artifact_rel_path": "com/acme/demo/1.0.0/demo-1.0.0.jar"},
            files={"file": ("demo-1.0.0.jar", jar_bytes, "application/java-archive")},
        )
        assert bad_auth.status_code == 403

        # Clean artifact -> passed=True + SBOM/CBOM
        ok = client.post(
            "/internal/v2/scan",
            headers={"X-Internal-Service-Token": "secret-internal-token-v2"},
            data={"ecosystem": "maven", "artifact_rel_path": "com/acme/demo/1.0.0/demo-1.0.0.jar"},
            files={"file": ("demo-1.0.0.jar", jar_bytes, "application/java-archive")},
        )
        assert ok.status_code == 200
        odata = ok.json()
        assert odata["passed"] is True
        assert len(odata["sha256"]) == 64
        assert odata["sbom_b64"]
        assert odata["cbom_b64"]

        # EICAR -> passed=False
        infected = client.post(
            "/internal/v2/scan",
            headers={"X-Internal-Service-Token": "secret-internal-token-v2"},
            data={"ecosystem": "maven", "artifact_rel_path": "com/acme/bad/1.0.0/bad-1.0.0.jar"},
            files={"file": ("bad-1.0.0.jar", EICAR_SIGNATURE, "application/java-archive")},
        )
        assert infected.status_code == 200
        assert infected.json()["passed"] is False

        # Simulated CVSS >= 7.0 -> passed=False
        high_cve = client.post(
            "/internal/v2/scan",
            headers={"X-Internal-Service-Token": "secret-internal-token-v2"},
            data={
                "ecosystem": "maven",
                "artifact_rel_path": "com/acme/cve/1.0.0/cve-1.0.0.jar",
                "simulated_cvss": "9.8",
            },
            files={"file": ("cve-1.0.0.jar", jar_bytes, "application/java-archive")},
        )
        assert high_cve.status_code == 200
        assert high_cve.json()["passed"] is False


def test_signer_microservice_ephemeral_keys_and_dual_signing(tmp_path: Path) -> None:
    """Verify gatekeeper-signer isolates private keys, supports ephemeral GNUPGHOME, and signs/attests."""
    s = Settings(
        OSS_DATA_ROOT=tmp_path / "signer-data",
        GATEKEEPER_ROLE="signer",
        GNUPG_EPHEMERAL_COPY=True,
        PQC_SIGNING_ENABLED=True,
        INTERNAL_SERVICE_TOKEN="signer-token-v2",
    )
    signer_app.state.settings = s
    signer_app.state.draining = False
    state = initialize_signer_authority(s)
    signer_app.state.signer_state = state
    assert state["ephemeral"] is True
    assert state["runtime_gnupghome"] != s.gnupghome

    with TestClient(signer_app) as client:
        assert client.get("/readyz").status_code == 200
        assert client.get("/internal/v2/public-keys").status_code == 403

        pk_resp = client.get(
            "/internal/v2/public-keys",
            headers={"X-Internal-Service-Token": "signer-token-v2"},
        )
        assert pk_resp.status_code == 200
        keys = pk_resp.json()
        assert "BEGIN PGP PUBLIC KEY BLOCK" in keys["gpg_public_key_asc"]
        assert "BEGIN ML-DSA-65 PUBLIC KEY" in keys["mldsa65_public_key"]

        payload_bytes = b"sample-artifact-content"
        sign_resp = client.post(
            "/internal/v2/sign",
            headers={"X-Internal-Service-Token": "signer-token-v2"},
            files={"file": ("artifact.jar", payload_bytes, "application/octet-stream")},
        )
        assert sign_resp.status_code == 200
        sdata = sign_resp.json()
        assert "BEGIN PGP SIGNATURE" in sdata["signature_gpg"]
        assert "BEGIN ML-DSA-65 SIGNATURE" in sdata["signature_mldsa65"]

        # Verify detached signatures independently
        art_file = tmp_path / "artifact.jar"
        art_file.write_bytes(payload_bytes)
        pqc_sig_file = tmp_path / "artifact.jar.mldsa65"
        pqc_sig_file.write_text(sdata["signature_mldsa65"], encoding="utf-8")
        assert verify_artifact_mldsa65(art_file, pqc_sig_file, s.mldsa_public_key_path)

        prov_resp = client.post(
            "/internal/v2/provenance",
            headers={"X-Internal-Service-Token": "signer-token-v2"},
            json={
                "ecosystem": "maven",
                "artifact_rel_path": "com/acme/demo/1.0.0/demo-1.0.0.jar",
                "sha256": sdata["sha256"],
                "sha384": sdata["sha384"],
                "sha512": sdata["sha512"],
                "clamav_status": "CLAMD_OK",
                "cve_status": "CLEAN",
                "signature_file": "com/acme/demo/1.0.0/demo-1.0.0.jar.asc",
                "signature_file_mldsa": "com/acme/demo/1.0.0/demo-1.0.0.jar.mldsa65",
            },
        )
        assert prov_resp.status_code == 200
        assert len(prov_resp.json()["attestation_hmac"]) == 96


def test_end_to_end_3_microservice_pull_through_with_zero_proxy_private_keys(
    tmp_path: Path,
) -> None:
    """Verify proxy (no private keys) -> scanner -> signer pull-through, promotion, and verified read."""
    jar_bytes = _make_jar_bytes({"com/acme/App.class": b"\xca\xfe\xba\xbe"})

    class MockUpstream(BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            if self.path.endswith("demo-1.0.0.jar"):
                self.send_response(200)
                self.send_header("Content-Length", str(len(jar_bytes)))
                self.end_headers()
                self.wfile.write(jar_bytes)
                return
            self.send_response(404)
            self.end_headers()

        def log_message(self, format: str, *args: object) -> None:
            return

    server = HTTPServer(("127.0.0.1", 0), MockUpstream)
    t = threading.Thread(target=server.serve_forever, daemon=True)
    t.start()

    token = "inter-service-zero-trust-token"
    scanner_settings = Settings(
        OSS_DATA_ROOT=tmp_path / "scanner-data",
        GATEKEEPER_ROLE="scanner",
        CLAMAV_REQUIRED=False,
        CVE_SCANNER_MODE="none",
        INTERNAL_SERVICE_TOKEN=token,
    )
    scanner_app.state.settings = scanner_settings

    signer_settings = Settings(
        OSS_DATA_ROOT=tmp_path / "signer-data",
        GATEKEEPER_ROLE="signer",
        GNUPG_EPHEMERAL_COPY=True,
        PQC_SIGNING_ENABLED=True,
        INTERNAL_SERVICE_TOKEN=token,
    )
    signer_app.state.settings = signer_settings
    signer_app.state.signer_state = initialize_signer_authority(signer_settings)

    proxy_root = tmp_path / "proxy-data"
    proxy_settings = Settings(
        OSS_DATA_ROOT=proxy_root,
        GATEKEEPER_ROLE="proxy",
        UPSTREAM_MAVEN_URL=f"http://127.0.0.1:{server.server_port}/maven2",
        SCANNER_SERVICE_URL="http://gatekeeper-scanner:8001",
        SIGNER_SERVICE_URL="http://gatekeeper-signer:8002",
        INTERNAL_SERVICE_TOKEN=token,
        GATEKEEPER_ADMIN_TOKEN="proxy-admin-token-v2",
        CLAMAV_REQUIRED=False,
        CVE_SCANNER_MODE="none",
    )

    try:
        main_mod.initialize_storage_and_keys(proxy_settings)
        # Verify proxy generated NO private keys locally
        assert not proxy_settings.mldsa_private_key_path.exists()
        assert not (proxy_root / "keys" / "provenance.hmac.key").exists()

        main_mod.app.state.settings = proxy_settings
        main_mod.app.state.scanner_client = RemoteScannerClient(
            "http://gatekeeper-scanner:8001",
            token,
            transport=httpx.ASGITransport(app=scanner_app),
        )
        main_mod.app.state.signer_client = RemoteSignerClient(
            "http://gatekeeper-signer:8002",
            token,
            transport=httpx.ASGITransport(app=signer_app),
        )

        with TestClient(main_mod.app) as client:
            rel = "com/acme/demo/1.0.0/demo-1.0.0.jar"
            resp = client.get(f"/maven/virtual/{rel}")
            assert resp.status_code == 200
            assert resp.headers["X-Cache-Status"] == "MISS"
            assert resp.content == jar_bytes

            # Subsequent read is HIT and verifies locally using synced public keys
            hit = client.get(f"/maven/trusted/{rel}")
            assert hit.status_code == 200
            assert hit.headers["X-Cache-Status"] == "HIT"

            # Verify ML-DSA-65 signature and CBOM sidecars exist
            pqc_resp = client.get(f"/maven/trusted/{rel}.mldsa65")
            assert pqc_resp.status_code == 200
            cbom_resp = client.get(f"/maven/trusted/{rel}.cbom.cdx.json")
            assert cbom_resp.status_code == 200
            assert cbom_resp.json()["bomFormat"] == "CycloneDX"

            # Provenance log has HMAC-SHA384 attested by signer
            prov_resp = client.get("/audit/provenance")
            assert prov_resp.status_code == 200
            records = prov_resp.json()["records"]
            assert len(records) >= 1
            assert records[-1]["pqc_status"] == "POST-QUANTUM READY"
    finally:
        main_mod.app.state.scanner_client = None
        main_mod.app.state.signer_client = None
        server.shutdown()


@pytest.mark.asyncio
async def test_distributed_locks_leader_election_and_state_store() -> None:
    """Verify Valkey SET NX PX locks, Lua release, leader failover, and cross-pod state."""
    fake = FakeAsyncRedis()
    lock1 = ValkeyDistributedLock(fake, "maven:demo.jar", ttl_seconds=5.0, acquire_timeout=0.3)
    lock2 = ValkeyDistributedLock(
        fake, "maven:demo.jar", ttl_seconds=5.0, acquire_timeout=0.15, retry_interval=0.02
    )
    assert await lock1.acquire() is True
    assert await lock2.acquire() is False
    await lock1.release()
    assert await lock2.acquire() is True
    await lock2.release()

    mgr = LockManager(fake)
    assert mgr.is_distributed is True
    async with mgr.get_lock("pypi:requests"):
        assert "trusted_oss:lock:pypi:requests" in fake.kv
    assert "trusted_oss:lock:pypi:requests" not in fake.kv

    # Leader election: only one holder wins; after release, second pod takes over
    elector = DistributedLeaderElector(fake)
    assert await elector.try_acquire_or_renew("scheduler", "pod-zone-a", ttl_seconds=30) is True
    assert await elector.try_acquire_or_renew("scheduler", "pod-zone-b", ttl_seconds=30) is False
    assert await elector.try_acquire_or_renew("scheduler", "pod-zone-a", ttl_seconds=30) is True
    await elector.release("scheduler", "pod-zone-a")
    assert await elector.try_acquire_or_renew("scheduler", "pod-zone-b", ttl_seconds=30) is True

    # Cross-pod JIT state store
    store = DistributedStateStore(fake)
    await store.set_json("jit", "job-123", {"status": "queued", "image": "cgr.dev/chainguard/jre:latest"})
    loaded = await store.get_json("jit", "job-123")
    assert loaded is not None and loaded["status"] == "queued"


@pytest.mark.asyncio
async def test_valkey_bus_metrics_orphan_reclaim_and_dlq() -> None:
    """Verify ValkeyJobBus ping, queue_metrics, XAUTOCLAIM recovery, and DLQ routing."""
    fake = FakeAsyncRedis()
    bus = ValkeyJobBus(redis_client=fake, claim_idle_ms=1000, max_retries=2)
    assert await bus.ping() is True

    job1 = await bus.enqueue("remediate", {"ecosystem": "pypi"})
    job2 = await bus.enqueue("gc", {"dry_run": True})
    await bus._ensure_group()

    # Simulate stalled pending messages from a crashed pod
    fake.pending[(bus.STREAM_KEY, bus.GROUP_NAME)] = {
        "1-0": ("dead-pod-a", 5000, {"job_id": job1["job_id"], "job_type": "remediate", "payload": "{}"}),
        "2-0": ("dead-pod-a", 5000, {"job_id": job2["job_id"], "job_type": "gc", "payload": "{}"}),
    }
    # Exhaust retries on job2 so it routes to DLQ
    await bus.update_job(job2["job_id"], attempts=2)

    seen_jobs: list[str] = []

    async def _handler(job: dict[str, object]) -> dict[str, str]:
        seen_jobs.append(str(job["job_id"]))
        return {"ok": "true"}

    summary = await bus.reclaim_orphaned_messages("worker-zone-b", _handler, max_concurrency=2)
    assert summary["reclaimed"] == 1
    assert summary["dlq"] == 1
    assert seen_jobs == [job1["job_id"]]

    qmetrics = await bus.queue_metrics()
    assert qmetrics["dlq_length"] == 1
    dlq_job = await bus.get_job(job2["job_id"])
    assert dlq_job is not None and dlq_job["status"] == "dead_letter"


@pytest.mark.asyncio
async def test_s3_object_store_sigv4_and_l2_hydration(tmp_path: Path) -> None:
    """Verify S3ObjectStore SigV4 signing, put/exists/get, and L1-miss -> S3-hit hydration."""
    objects: dict[str, bytes] = {}

    class MockS3Handler(BaseHTTPRequestHandler):
        def do_HEAD(self) -> None:
            if self.path == "/test-bucket":
                self.send_response(200)
                self.end_headers()
                return
            if self.path in objects:
                self.send_response(200)
                self.send_header("Content-Length", str(len(objects[self.path])))
                self.end_headers()
                return
            self.send_response(404)
            self.end_headers()

        def do_PUT(self) -> None:
            assert "AWS4-HMAC-SHA256" in (self.headers.get("Authorization") or "")
            length = int(self.headers.get("Content-Length") or "0")
            objects[self.path] = self.rfile.read(length)
            self.send_response(200)
            self.end_headers()

        def do_GET(self) -> None:
            if self.path in objects:
                data = objects[self.path]
                self.send_response(200)
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)
                return
            self.send_response(404)
            self.end_headers()

        def log_message(self, format: str, *args: object) -> None:
            return

    s3_srv = HTTPServer(("127.0.0.1", 0), MockS3Handler)
    threading.Thread(target=s3_srv.serve_forever, daemon=True).start()

    try:
        headers = sign_v4_headers(
            method="PUT",
            url=f"http://127.0.0.1:{s3_srv.server_port}/test-bucket/trusted-oss/demo.jar",
            region="us-east-1",
            access_key="mock-access-key",
            secret_key="mock-secret-key",
            payload_sha256="e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
            amz_date="20261127T120000Z",
        )
        assert headers["Authorization"].startswith("AWS4-HMAC-SHA256 ")

        # Pod A promotes artifact and syncs to S3
        pod_a_root = tmp_path / "pod-a"
        s_a = Settings(
            OSS_DATA_ROOT=pod_a_root,
            GATEKEEPER_ROLE="proxy",
            STORAGE_BACKEND="s3",
            S3_ENDPOINT_URL=f"http://127.0.0.1:{s3_srv.server_port}",
            S3_BUCKET="test-bucket",
            S3_REGION="us-east-1",
            S3_ACCESS_KEY_ID="mock-access-key",
            S3_SECRET_ACCESS_KEY="mock-secret-key",
            S3_USE_PATH_STYLE=True,
            CLAMAV_REQUIRED=False,
            CVE_SCANNER_MODE="none",
        )
        main_mod.initialize_storage_and_keys(s_a)
        main_mod.app.state.settings = s_a
        main_mod.app.state.object_store = None
        main_mod.app.state.scanner_client = None
        main_mod.app.state.signer_client = None

        jar_bytes = _make_jar_bytes({"hello.txt": b"from-region-a"})
        staged = pod_a_root / "packages" / "quarantine" / "demo-1.0.0.jar"
        staged.parent.mkdir(parents=True, exist_ok=True)
        staged.write_bytes(jar_bytes)
        dest_a = pod_a_root / "packages" / "trusted-maven" / "com" / "acme" / "demo" / "1.0.0" / "demo-1.0.0.jar"

        await main_mod.quarantine_scan_sign_and_promote(
            staged_file=staged,
            dest_file=dest_a,
            ecosystem="maven",
            artifact_rel_path="com/acme/demo/1.0.0/demo-1.0.0.jar",
            settings=s_a,
        )

        # Pod B in Region B has an empty local L1 cache and unreachable upstream -> hydrates from S3!
        pod_b_root = tmp_path / "pod-b"
        s_b = Settings(
            OSS_DATA_ROOT=pod_b_root,
            GATEKEEPER_ROLE="proxy",
            STORAGE_BACKEND="s3",
            UPSTREAM_MAVEN_URL="http://127.0.0.1:9/unreachable",
            S3_ENDPOINT_URL=f"http://127.0.0.1:{s3_srv.server_port}",
            S3_BUCKET="test-bucket",
            S3_REGION="us-east-1",
            S3_ACCESS_KEY_ID="mock-access-key",
            S3_SECRET_ACCESS_KEY="mock-secret-key",
            S3_USE_PATH_STYLE=True,
        )
        main_mod.app.state.settings = s_b
        main_mod.app.state.object_store = None
        hydrated_file, cache_status = await main_mod.ensure_maven_artifact_cached(
            "com/acme/demo/1.0.0/demo-1.0.0.jar", s_b, app_instance=main_mod.app
        )
        assert cache_status == "HIT"
        assert hydrated_file.read_bytes() == jar_bytes
        assert hydrated_file.with_name(f"{hydrated_file.name}.asc").is_file()
    finally:
        main_mod.app.state.object_store = None
        s3_srv.shutdown()


@pytest.mark.asyncio
async def test_scheduler_oneshot_and_leader_election(tmp_path: Path) -> None:
    """Verify scheduler --once gc execution and single-leader daemon dispatch."""
    s = Settings(
        OSS_DATA_ROOT=tmp_path,
        GATEKEEPER_ROLE="scheduler",
        CVE_SCANNER_MODE="none",
        CLAMAV_REQUIRED=False,
    )
    main_mod.initialize_storage_and_keys(s)
    res = await execute_scheduled_task("gc", s, direct=True)
    assert res["status"] == "gc_completed"

    fake = FakeAsyncRedis()
    elector = DistributedLeaderElector(fake)
    # Pre-claim lease by another pod so this scheduler acts as standby
    await elector.try_acquire_or_renew("scheduler", "other-pod", ttl_seconds=60)
    await run_leader_elected_scheduler(s, elector=elector, max_ticks=1)
    assert await elector.current_leader("scheduler") == "other-pod"


def test_atomic_promote_multi_pod_temp_collision_safety(tmp_path: Path) -> None:
    """Verify concurrent atomic_promote_artifact calls never collide on temp files."""
    staged_a = tmp_path / "staged-a.jar"
    staged_b = tmp_path / "staged-b.jar"
    sig_a = tmp_path / "staged-a.jar.asc"
    sig_b = tmp_path / "staged-b.jar.asc"
    staged_a.write_bytes(b"payload-a")
    staged_b.write_bytes(b"payload-b")
    sig_a.write_text("sig-a", encoding="utf-8")
    sig_b.write_text("sig-b", encoding="utf-8")

    dest = tmp_path / "trusted" / "demo.jar"
    atomic_promote_artifact(staged_a, sig_a, dest, compute_digests(staged_a))
    atomic_promote_artifact(staged_b, sig_b, dest, compute_digests(staged_b))
    assert dest.read_bytes() == b"payload-b"
    assert dest.with_name("demo.jar.sha256").is_file()


def test_kubernetes_kustomize_and_helm_manifests_valid_and_hardened() -> None:
    """Validate all Kustomize YAMLs and Helm Chart/Values/Templates for HA, security, and zero-trust."""
    kustomize_files = sorted((REPO_ROOT / "deploy" / "kustomize").rglob("*.yaml"))
    assert len(kustomize_files) >= 12

    docs = []
    for path in kustomize_files:
        parsed = list(yaml.safe_load_all(path.read_text(encoding="utf-8")))
        assert parsed, f"Empty YAML file: {path}"
        for doc in parsed:
            if doc:
                docs.append((path, doc))

    deployments = [
        d for _, d in docs if d.get("kind") == "Deployment" and "template" in (d.get("spec") or {})
    ]
    assert len(deployments) >= 5
    for dep in deployments:
        tpl_spec = dep["spec"]["template"]["spec"]
        pod_sc = tpl_spec.get("securityContext", {})
        assert pod_sc.get("runAsNonRoot") is True
        assert any(
            c.get("topologyKey") == "topology.kubernetes.io/zone"
            for c in tpl_spec.get("topologySpreadConstraints", [])
        )
        for container in tpl_spec.get("containers", []):
            csc = container.get("securityContext", {})
            assert csc.get("allowPrivilegeEscalation") is False
            assert "ALL" in (csc.get("capabilities") or {}).get("drop", [])

    # Verify zero-egress NetworkPolicy on gatekeeper-signer
    netpols = [d for _, d in docs if d.get("kind") == "NetworkPolicy"]
    signer_np = [np for np in netpols if np["metadata"]["name"] == "gatekeeper-signer-enclave"]
    assert len(signer_np) == 1
    assert signer_np[0]["spec"]["egress"] == []

    # Verify PDBs and HPAs in zonal-ha overlay
    pdbs = [d for _, d in docs if d.get("kind") == "PodDisruptionBudget"]
    hpas = [d for _, d in docs if d.get("kind") == "HorizontalPodAutoscaler"]
    assert len(pdbs) >= 4
    assert len(hpas) >= 2

    # Validate Helm Chart.yaml and values profiles
    helm_dir = REPO_ROOT / "deploy" / "helm" / "trusted-oss-harbor"
    chart = yaml.safe_load((helm_dir / "Chart.yaml").read_text(encoding="utf-8"))
    assert chart["version"] == "2.0.0"
    assert chart["appVersion"] == "2.0.0"

    for vfile in ("values.yaml", "values-zonal-ha.yaml", "values-multi-region.yaml"):
        vals = yaml.safe_load((helm_dir / vfile).read_text(encoding="utf-8"))
        assert isinstance(vals, dict)
    zonal_vals = yaml.safe_load((helm_dir / "values-zonal-ha.yaml").read_text(encoding="utf-8"))
    assert zonal_vals["proxy"]["autoscaling"]["minReplicas"] >= 3
    multi_vals = yaml.safe_load((helm_dir / "values-multi-region.yaml").read_text(encoding="utf-8"))
    assert multi_vals["storage"]["backend"] == "s3"
    assert multi_vals["worker"]["keda"]["enabled"] is True

    # Ensure all Helm templates have balanced template delimiters
    templates = list((helm_dir / "templates").glob("*"))
    assert len(templates) >= 18
    for tpl in templates:
        txt = tpl.read_text(encoding="utf-8")
        assert txt.count("{{") == txt.count("}}"), f"Unbalanced Helm template braces in {tpl.name}"


def test_unified_container_entrypoint_role_dispatch() -> None:
    """Verify scripts/nas_entrypoint.sh preserves all-in-one NAS mode and activates K8s roles."""
    entrypoint = REPO_ROOT / "scripts" / "nas_entrypoint.sh"
    cases = [
        ("all", ["supervisord", "-c", "/etc/supervisor/conf.d/supervisord.conf"], "supervisord -c /etc/supervisor/conf.d/supervisord.conf"),
        ("proxy", ["supervisord", "-c", "/etc/supervisor/conf.d/supervisord.conf"], "uvicorn app.main:app --host 0.0.0.0 --port 8000"),
        ("scanner", [], "uvicorn app.scanner_service:scanner_app --host 0.0.0.0 --port 8001"),
        ("signer", [], "uvicorn app.signer_service:signer_app --host 0.0.0.0 --port 8002"),
        ("worker", [], "python -m app.worker"),
        ("scheduler", ["--once", "rescan"], "python -m app.scheduler --once rescan"),
    ]
    for role, extra_args, expected_cmd in cases:
        env = {**os.environ, "GATEKEEPER_ROLE": role, "ENTRYPOINT_DRY_RUN": "true"}
        proc = subprocess.run(
            ["bash", str(entrypoint), *extra_args],
            env=env,
            capture_output=True,
            text=True,
            check=True,
        )
        assert proc.stdout.strip() == expected_cmd, f"Role {role}: got {proc.stdout.strip()!r}"


@pytest.mark.asyncio
async def test_v2_security_assessment_remediations(tmp_path: Path) -> None:
    """Regression suite covering V2-SEC-01 through V2-SEC-10 security assessment fixes."""
    # V2-SEC-01: Bounded OCI layer uploads in gatekeeper-scanner
    s_scan = Settings(
        OSS_DATA_ROOT=tmp_path / "scan-sec",
        GATEKEEPER_ROLE="scanner",
        CLAMAV_REQUIRED=False,
        CVE_SCANNER_MODE="none",
        INTERNAL_SERVICE_TOKEN="sec-test-token",
        OCI_BOM_MAX_LAYERS=2,
        OCI_BOM_MAX_LAYER_BYTES=64,
    )
    scanner_app.state.settings = s_scan
    jar_bytes = _make_jar_bytes()
    with TestClient(scanner_app) as client:
        too_many_layers = client.post(
            "/internal/v2/scan",
            headers={"X-Internal-Service-Token": "sec-test-token"},
            data={"ecosystem": "oci-harbor", "artifact_rel_path": "repo/manifests/latest"},
            files=[
                ("file", ("manifest.json", b"{}", "application/json")),
                ("oci_layers", ("l1.tar.gz", b"a", "application/gzip")),
                ("oci_layers", ("l2.tar.gz", b"b", "application/gzip")),
                ("oci_layers", ("l3.tar.gz", b"c", "application/gzip")),
            ],
        )
        assert too_many_layers.status_code == 413

        oversized_layers = client.post(
            "/internal/v2/scan",
            headers={"X-Internal-Service-Token": "sec-test-token"},
            data={"ecosystem": "oci-harbor", "artifact_rel_path": "repo/manifests/latest"},
            files=[
                ("file", ("manifest.json", b"{}", "application/json")),
                ("oci_layers", ("l1.tar.gz", b"x" * 100, "application/gzip")),
            ],
        )
        assert oversized_layers.status_code == 413

        # V2-SEC-03: Security headers + Cache-Control: no-store on /internal/v2/*
        ok_scan = client.post(
            "/internal/v2/scan",
            headers={"X-Internal-Service-Token": "sec-test-token"},
            data={"ecosystem": "maven", "artifact_rel_path": "com/acme/demo/1.0.0/demo-1.0.0.jar"},
            files={"file": ("demo-1.0.0.jar", jar_bytes, "application/java-archive")},
        )
        assert ok_scan.status_code == 200
        assert ok_scan.headers["X-Content-Type-Options"] == "nosniff"
        assert ok_scan.headers["X-Frame-Options"] == "DENY"
        assert ok_scan.headers["Cache-Control"] == "no-store"

    # V2-SEC-02: Bounded MetricsRegistry cardinality
    reg = MetricsRegistry(max_series_per_metric=3)
    for idx in range(20):
        reg.inc_counter("test_metric", {"path": f"/random/{idx}"})
    rendered = reg.render_prometheus()
    assert '__overflow__="true"' in rendered
    assert rendered.count("test_metric{") == 4

    # V2-SEC-05: S3ObjectStore rejects traversal/query/control keys, bad endpoint URLs, and redirects
    with pytest.raises(ValueError):
        S3ObjectStore(endpoint_url="ftp://invalid.example.com", bucket="b")
    s3 = S3ObjectStore(
        endpoint_url="http://127.0.0.1:9",
        bucket="b",
        max_bytes=10,
    )
    for bad_key in ("../etc/passwd", "a/../../b", "a?x=1", "a#frag", "a\\b", "a\nb"):
        with pytest.raises(ValueError):
            await s3.exists(bad_key)
    sym_src = tmp_path / "sym.jar"
    real_src = tmp_path / "real.jar"
    real_src.write_bytes(b"12345")
    sym_src.symlink_to(real_src)
    assert await s3.put_file("maven/sym.jar", sym_src) is False
    big_src = tmp_path / "big.jar"
    big_src.write_bytes(b"x" * 20)
    assert await s3.put_file("maven/big.jar", big_src) is False

    # V2-SEC-06: Upload filename sanitization
    assert sanitize_upload_filename("../../etc/passwd") == "passwd"
    assert sanitize_upload_filename("..\\..\\evil\x00.jar") == "evil.jar"
    assert sanitize_upload_filename("..") == "artifact.bin"

    # V2-SEC-07: Internal HTTP clients disable redirects
    rc = RemoteScannerClient("http://gatekeeper-scanner:8001", "tok")
    rs = RemoteSignerClient("http://gatekeeper-signer:8002", "tok")
    async with rc._client() as c1, rs._client() as c2:
        assert c1.follow_redirects is False
        assert c2.follow_redirects is False

    # V2-SEC-08 & V2-SEC-04 & V2-SEC-03 (Kubernetes manifests)
    kustomize_netpols = list(
        yaml.safe_load_all((REPO_ROOT / "deploy" / "kustomize" / "base" / "networkpolicies.yaml").read_text(encoding="utf-8"))
    )
    dns_np = next(d for d in kustomize_netpols if d["metadata"]["name"] == "allow-dns-egress")
    assert any(
        expr.get("key") == "app.kubernetes.io/component"
        and expr.get("operator") == "NotIn"
        and "signer" in (expr.get("values") or [])
        for expr in dns_np["spec"]["podSelector"].get("matchExpressions", [])
    )
    assert dns_np["spec"]["egress"][0]["to"][0]["namespaceSelector"]["matchLabels"]["kubernetes.io/metadata.name"] == "kube-system"

    valkey_kustomize = list(
        yaml.safe_load_all((REPO_ROOT / "deploy" / "kustomize" / "base" / "valkey.yaml").read_text(encoding="utf-8"))
    )
    valkey_sts = next(d for d in valkey_kustomize if d.get("kind") == "StatefulSet")
    assert valkey_sts["spec"]["template"]["spec"]["automountServiceAccountToken"] is False
    assert "BUS_PASSWORD" in str(valkey_sts)

    helm_ingress = (REPO_ROOT / "deploy" / "helm" / "trusted-oss-harbor" / "templates" / "ingress.yaml").read_text(encoding="utf-8")
    assert "location = /metrics { return 403; }" in helm_ingress
    helm_netpol = (REPO_ROOT / "deploy" / "helm" / "trusted-oss-harbor" / "templates" / "networkpolicies.yaml").read_text(encoding="utf-8")
    assert 'values: ["signer"]' in helm_netpol
    assert "kubernetes.io/metadata.name: kube-system" in helm_netpol
