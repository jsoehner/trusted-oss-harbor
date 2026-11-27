"""FastAPI application for the Trusted OSS Quarantine, Scan, and Sign Gatekeeper."""

import asyncio
import base64
from contextlib import asynccontextmanager
import fcntl
import json
import logging
import os
from pathlib import Path
import re
import secrets
import shutil
import subprocess
import sys
import tempfile
import time
from typing import Annotated, Any
from urllib.parse import urlparse
import uuid

import httpx
from fastapi import Body, Depends, FastAPI, Header, HTTPException, Request, UploadFile, File
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse, PlainTextResponse
from pydantic import BaseModel

from app.activity import append_activity_event, read_activity_events
from app.advisories import (
    build_vulnerability_advisories,
    dispatch_vulnerability_alerts,
    render_advisories_dashboard_html,
    render_advisories_rss,
)
from app.bom_generator import (
    compute_file_sha256,
    generate_artifact_boms,
    parse_purl,
    resolve_purl_to_bom_file,
)
from app.crypto_risk import RISK_LEVEL_ORDER, extract_cbom_risk_summary
from app.bus import BaseJobBus, create_job_bus
from app.config import Settings
from app.coordination import DistributedStateStore, LockManager
from app.discovery import (
    discover_github_projects,
    discover_local_projects,
    merge_catalogs,
)
from app.internal_auth import build_topology_headers, build_topology_info
from app.metrics import METRICS
from app.object_store import (
    BaseObjectStore,
    create_object_store,
    hydrate_artifact_bundle_from_store,
    sync_artifact_bundle_to_store,
)
from app.scanner import evaluate_artifact_security
from app.service_clients import RemoteScannerClient, RemoteSignerClient
from app.signer import (
    SigningError,
    append_provenance_record,
    ensure_gpg_signing_key,
    ensure_mldsa_signing_key,
    ensure_provenance_hmac_key,
    sign_artifact_detached_gpg,
    sign_artifact_mldsa65,
    verify_artifact_signature,
    verify_artifact_mldsa65,
)
from app.storage import (
    atomic_promote_artifact,
    compute_digests,
    normalize_pypi_name,
    render_pep503_simple_index,
    resolve_safe_relative_path,
)
from app.virtual_repo import (
    OCI_REGISTRY_ALIASES,
    extract_package_coordinates,
    fetch_upstream_pypi_distributions,
    render_virtual_pep503_index,
    select_preferred_distribution,
)
from app.remediation import (
    build_cache_retention_report,
    fetch_upstream_maven_versions,
    gc_old_component_versions,
    load_latest_tags,
    load_quarantined_components,
    quarantine_artifact_with_sidecars,
    record_component_access,
    update_latest_tag,
    version_sort_key,
)

logger = logging.getLogger("gatekeeper")
if not logger.handlers:
    _stdout_handler = logging.StreamHandler(sys.stdout)
    _stdout_handler.setFormatter(
        logging.Formatter("%(asctime)s [%(levelname)s] [gatekeeper] %(message)s")
    )
    logger.addHandler(_stdout_handler)
    logger.setLevel(logging.INFO)
    logger.propagate = False


OCI_ACCEPT_HEADER = (
    "application/vnd.oci.image.index.v1+json, "
    "application/vnd.oci.image.manifest.v1+json, "
    "application/vnd.docker.distribution.manifest.list.v2+json, "
    "application/vnd.docker.distribution.manifest.v2+json"
)


def get_settings(request: Request) -> Settings:
    """Retrieve application settings from app.state or instantiate default Settings."""
    settings = getattr(request.app.state, "settings", None)
    if settings is None:
        settings = Settings()
        request.app.state.settings = settings
    return settings


def _get_provenance_hmac_key(settings: Settings) -> bytes:
    """Return the persistent instance-unique HMAC key for provenance attestations."""
    return ensure_provenance_hmac_key(
        key_path=settings.oss_data_root / "keys" / "provenance.hmac.key",
        configured_key=settings.provenance_hmac_key,
    )


def _validate_http_url(url: str) -> str:
    """Ensure an upstream URL strictly uses http or https scheme with a valid host."""
    parsed = urlparse(url)
    if parsed.scheme not in {"http", "https"} or not parsed.netloc:
        raise ValueError(f"Unsupported or invalid upstream URL: {url!r}")
    return url


async def _stream_download_to_file(
    client: httpx.AsyncClient,
    url: str,
    dest_file: Path,
    max_bytes: int,
) -> bool:
    """Stream an upstream HTTP(S) response to dest_file, rejecting payloads above max_bytes."""
    _validate_http_url(url)
    async with client.stream("GET", url) as resp:
        if resp.status_code != 200:
            return False
        content_len = resp.headers.get("content-length")
        if content_len and content_len.isdigit() and int(content_len) > max_bytes:
            raise HTTPException(
                status_code=413,
                detail=f"Upstream artifact exceeds maximum allowed size ({max_bytes} bytes)",
            )
        written = 0
        try:
            with dest_file.open("wb") as fh:
                async for chunk in resp.aiter_bytes(chunk_size=65536):
                    written += len(chunk)
                    if written > max_bytes:
                        raise HTTPException(
                            status_code=413,
                            detail=f"Upstream artifact exceeds maximum allowed size ({max_bytes} bytes)",
                        )
                    fh.write(chunk)
        except Exception:
            dest_file.unlink(missing_ok=True)
            raise
        return True


def initialize_storage_and_keys(settings: Settings) -> Path:
    """Create persistent directory structure and ensure Trusted OSS GPG, PQC, and HMAC keys exist.

    When `SIGNER_SERVICE_URL` is configured on non-signer microservices (`proxy`,
    `frontend`, `worker`, `engine`), private keys are NOT generated or stored locally;
    public keys are synchronized from `gatekeeper-signer` instead.
    """
    for directory in (
        settings.quarantine_dir,
        settings.trusted_maven_dir,
        settings.trusted_pypi_dir,
        settings.harbor_oci_cache_dir,
        settings.public_keys_dir,
        settings.mldsa_keys_dir,
        settings.provenance_log_path.parent,
        settings.gnupghome,
    ):
        directory.mkdir(parents=True, exist_ok=True)
    os.chmod(settings.gnupghome, 0o700)  # nosemgrep: python.lang.security.audit.insecure-file-permissions.insecure-file-permissions

    if settings.signer_service_url.strip() and settings.gatekeeper_role.lower() in {
        "proxy",
        "frontend",
        "worker",
        "engine",
        "scheduler",
    }:
        return settings.public_keys_dir / "trusted-oss-pubkey.asc"

    _get_provenance_hmac_key(settings)

    if settings.pqc_signing_enabled:
        ensure_mldsa_signing_key(
            mldsa_keys_dir=settings.mldsa_keys_dir,
            public_keys_dir=settings.public_keys_dir,
        )

    return ensure_gpg_signing_key(
        gnupghome=settings.gnupghome,
        public_keys_dir=settings.public_keys_dir,
        key_name=settings.gpg_key_name,
        key_email=settings.gpg_key_email,
    )


async def sync_public_keys_from_signer(
    settings: Settings,
    signer_client: RemoteSignerClient,
) -> dict[str, str]:
    """Fetch public GPG and ML-DSA-65 keys from `gatekeeper-signer` for read-time verification."""
    keys = await signer_client.fetch_public_keys()
    settings.public_keys_dir.mkdir(parents=True, exist_ok=True)
    settings.gnupghome.mkdir(parents=True, exist_ok=True, mode=0o700)
    os.chmod(settings.gnupghome, 0o700)  # nosemgrep: python.lang.security.audit.insecure-file-permissions.insecure-file-permissions

    gpg_asc = keys.get("gpg_public_key_asc", "")
    if gpg_asc:
        pub_path = settings.public_keys_dir / "trusted-oss-pubkey.asc"
        pub_path.write_text(gpg_asc, encoding="utf-8")
        env = {**os.environ, "GNUPGHOME": str(settings.gnupghome)}
        subprocess.run(
            ["gpg", "--batch", "--import", str(pub_path)],
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )

    pqc_pub = keys.get("mldsa65_public_key", "")
    if pqc_pub:
        settings.mldsa_public_key_path.write_text(pqc_pub, encoding="utf-8")

    pqc_fpr = keys.get("mldsa65_fingerprint", "")
    if pqc_fpr:
        (settings.public_keys_dir / "trusted-oss-mldsa65.fingerprint").write_text(
            pqc_fpr, encoding="utf-8"
        )
    return keys


async def _hourly_cve_rescan_loop(app: FastAPI) -> None:
    """Periodically scan unscanned/cached components for CVEs, auto-remediate, and GC N-2+ versions."""
    settings = get_settings_from_app(app)
    interval = max(60, settings.cve_rescan_interval_seconds)

    # Initial sweep for any UNSCANNED components shortly after startup
    await asyncio.sleep(min(10, interval))
    try:
        init_summary = await remediate_vulnerable_components(
            settings=settings, app_instance=app, only_unscanned=True
        )
        append_activity_event(
            settings.activity_log_path,
            source="scheduler",
            event="INITIAL_UNSCANNED_SCAN",
            ecosystem="all",
            details=(
                f"scanned={init_summary['scanned']} clean={init_summary['clean_count']} "
                f"quarantined={init_summary['quarantined_count']} upgraded={init_summary['upgraded_count']}"
            ),
        )
        if init_summary["scanned"]:
            logger.info(
                "[CACHE] INITIAL_UNSCANNED_SCAN scanned=%d clean=%d quarantined=%d upgraded=%d",
                init_summary["scanned"],
                init_summary["clean_count"],
                init_summary["quarantined_count"],
                init_summary["upgraded_count"],
            )
    except asyncio.CancelledError:
        raise
    except Exception as exc:
        logger.warning("[CACHE] INITIAL_UNSCANNED_SCAN failed: %s", exc)
        append_activity_event(
            settings.activity_log_path,
            source="scheduler",
            event="SCHEDULER_ERROR",
            ecosystem="all",
            details=f"initial_unscanned_scan: {exc}",
        )

    while True:
        await asyncio.sleep(interval)
        try:
            summary = await remediate_vulnerable_components(settings=settings, app_instance=app)
            logger.info(
                "[CACHE] HOURLY_CVE_RESCAN scanned=%d quarantined=%d upgraded=%d",
                summary["scanned"],
                summary["quarantined_count"],
                summary["upgraded_count"],
            )
            append_activity_event(
                settings.activity_log_path,
                source="scheduler",
                event="HOURLY_CVE_RESCAN",
                ecosystem="all",
                details=(
                    f"scanned={summary['scanned']} clean={summary['clean_count']} "
                    f"quarantined={summary['quarantined_count']} upgraded={summary['upgraded_count']}"
                ),
            )
            gc_summary = gc_old_component_versions(settings=settings)
            append_activity_event(
                settings.activity_log_path,
                source="scheduler",
                event="HOURLY_GC",
                ecosystem="all",
                details=(
                    f"policy={gc_summary['policy']} removed_versions={gc_summary['removed_count']} "
                    f"files_removed={gc_summary['files_removed_total']} ttl_days={gc_summary['max_unused_days']}"
                ),
            )
            if gc_summary["removed_count"]:
                logger.info(
                    "[CACHE] HOURLY_GC policy=%s removed_versions=%d files_removed=%d ttl_days=%d",
                    gc_summary["policy"],
                    gc_summary["removed_count"],
                    gc_summary["files_removed_total"],
                    gc_summary["max_unused_days"],
                )
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            logger.warning("[CACHE] HOURLY_CVE_RESCAN failed: %s", exc)
            append_activity_event(
                settings.activity_log_path,
                source="scheduler",
                event="SCHEDULER_ERROR",
                ecosystem="all",
                details=f"hourly_cve_rescan: {exc}",
            )


def get_settings_from_app(app: FastAPI) -> Settings:
    settings = getattr(app.state, "settings", None)
    if settings is None:
        settings = Settings()
        app.state.settings = settings
    return settings


def get_job_bus(app_instance: FastAPI, settings: Settings) -> BaseJobBus:
    """Lazily create and attach the message bus instance to app.state."""
    bus = getattr(app_instance.state, "job_bus", None)
    if bus is None:
        bus = create_job_bus(
            settings.bus_url,
            sentinel_hosts=settings.bus_sentinel_hosts,
            sentinel_master=settings.bus_sentinel_master,
            password=settings.bus_password,
            stream_maxlen=settings.bus_stream_maxlen,
            claim_idle_ms=settings.bus_claim_idle_ms,
            max_retries=settings.bus_max_retries,
        )
        app_instance.state.job_bus = bus
    return bus


def get_lock_manager(app_instance: FastAPI, settings: Settings) -> LockManager:
    """Return a Valkey-backed distributed LockManager (or local fallback in standalone mode)."""
    mgr = getattr(app_instance.state, "lock_manager", None)
    bus = get_job_bus(app_instance, settings)
    if mgr is None or (mgr.is_distributed is False and bus.client is not None):
        mgr = LockManager(bus.client)
        app_instance.state.lock_manager = mgr
    return mgr


def get_state_store(app_instance: FastAPI, settings: Settings) -> DistributedStateStore:
    """Return a cross-pod DistributedStateStore backed by Valkey when available."""
    store = getattr(app_instance.state, "state_store", None)
    bus = get_job_bus(app_instance, settings)
    if store is None:
        store = DistributedStateStore(bus.client)
        app_instance.state.state_store = store
    return store


def get_object_store(app_instance: FastAPI, settings: Settings) -> BaseObjectStore:
    """Return the configured object storage backend (filesystem or S3)."""
    store = getattr(app_instance.state, "object_store", None)
    if store is None:
        store = create_object_store(settings)
        app_instance.state.object_store = store
    return store


def get_scanner_client(app_instance: FastAPI, settings: Settings) -> RemoteScannerClient | None:
    """Return configured RemoteScannerClient when delegating scans to `gatekeeper-scanner`."""
    override = getattr(app_instance.state, "scanner_client", None)
    if override is not None:
        return override
    if settings.scanner_service_url.strip():
        client = RemoteScannerClient(
            settings.scanner_service_url,
            settings.internal_service_token,
            timeout=settings.internal_service_timeout_seconds,
        )
        app_instance.state.scanner_client = client
        return client
    return None


def get_signer_client(app_instance: FastAPI, settings: Settings) -> RemoteSignerClient | None:
    """Return configured RemoteSignerClient when delegating signing to `gatekeeper-signer`."""
    override = getattr(app_instance.state, "signer_client", None)
    if override is not None:
        return override
    if settings.signer_service_url.strip():
        client = RemoteSignerClient(
            settings.signer_service_url,
            settings.internal_service_token,
            timeout=settings.internal_service_timeout_seconds,
        )
        app_instance.state.signer_client = client
        return client
    return None


async def handle_engine_job(
    job: dict[str, Any],
    settings: Settings,
    app_instance: FastAPI,
) -> dict[str, Any]:
    """Execute a queued engine/worker job (remediate, warm, gc, backfill_boms, jit_promote)."""
    job_type = str(job.get("job_type", ""))
    payload = job.get("payload") or {}
    if job_type == "remediate":
        only_unscanned = bool(payload.get("only_unscanned", False))
        res = await remediate_vulnerable_components(
            settings=settings,
            app_instance=app_instance,
            ecosystems=_parse_ecosystem_filter(payload.get("ecosystem")),
            comp_filters=_parse_component_filter(payload.get("components")),
            concurrency=payload.get("concurrency"),
            only_unscanned=only_unscanned,
        )
        append_activity_event(
            settings.activity_log_path,
            source="engine",
            event="MANUAL_UNSCANNED_SCAN" if only_unscanned else "MANUAL_REMEDIATE",
            ecosystem=str(payload.get("ecosystem") or "all"),
            details=(
                f"scanned={res['scanned']} clean={res['clean_count']} "
                f"quarantined={res['quarantined_count']} upgraded={res['upgraded_count']}"
            ),
        )
        return res
    if job_type == "warm":
        params = WarmRequest(**payload)
        if params.discover:
            catalog = await _build_dynamic_catalog(
                settings=settings,
                scan_roots=params.scan_roots,
                include_github=params.include_github,
                github_username=params.github_username,
                max_projects=params.max_projects,
            )
            _save_dynamic_catalog(settings, catalog)
        else:
            cat_path = _active_catalog_path(settings)
            if not cat_path.exists():
                raise HTTPException(
                    status_code=404,
                    detail=f"Seed catalog file not found: {cat_path}",
                )
            catalog = json.loads(cat_path.read_text(encoding="utf-8"))
        ecosystems = {e.lower() for e in params.ecosystems} if params.ecosystems else None
        return await _execute_catalog_warmup(
            catalog=catalog,
            settings=settings,
            app_instance=app_instance,
            ecosystems=ecosystems,
            concurrency=params.concurrency or settings.warmup_concurrency,
        )
    if job_type == "gc":
        return gc_old_component_versions(
            settings=settings,
            keep_versions=payload.get("keep_versions"),
            max_unused_days=payload.get("max_unused_days"),
            ecosystems=_parse_ecosystem_filter(payload.get("ecosystem")),
            comp_filters=_parse_component_filter(payload.get("components")),
            dry_run=bool(payload.get("dry_run", False)),
        )
    if job_type == "backfill_boms":
        return await backfill_cached_boms(
            settings=settings,
            force=bool(payload.get("force", False)),
            deep_oci=bool(payload.get("deep_oci", True)),
            ecosystems=_parse_ecosystem_filter(payload.get("ecosystem")),
            app_instance=app_instance,
        )
    if job_type == "jit_promote":
        jit_job_id = str(payload.get("jit_job_id") or job.get("job_id") or "")
        image_uri = str(payload.get("image") or "")
        await process_jit_promotion(jit_job_id, image_uri, settings, app_instance)
        return await get_state_store(app_instance, settings).get_json("jit", jit_job_id) or {
            "job_id": jit_job_id,
            "image": image_uri,
            "status": "completed",
        }
    raise ValueError(f"Unsupported engine job_type: {job_type}")


@asynccontextmanager
async def lifespan(app: FastAPI):
    """Initialize storage directories, signing authorities, and message bus/worker."""
    settings = get_settings_from_app(app)
    app.state.draining = False
    initialize_storage_and_keys(settings)

    signer_client = get_signer_client(app, settings)
    if signer_client is not None:
        try:
            await sync_public_keys_from_signer(settings, signer_client)
        except Exception as exc:
            logger.warning("[PROXY] Initial public key sync from signer deferred: %s", exc)

    bus = get_job_bus(app, settings)
    stop_event = asyncio.Event()
    rescan_task: asyncio.Task[Any] | None = None
    worker_task: asyncio.Task[Any] | None = None
    digest_task: asyncio.Task[Any] | None = None
    role_lower = settings.gatekeeper_role.lower()
    if role_lower not in {"frontend", "proxy", "scanner", "signer", "scheduler"}:
        if settings.effective_scheduler_enabled and settings.cve_rescan_interval_seconds > 0:
            rescan_task = asyncio.create_task(_hourly_cve_rescan_loop(app))
        if settings.effective_scheduler_enabled and os.getenv("DIGEST_ENABLED", "false").lower() in {
            "1",
            "true",
            "yes",
        }:
            from app.notifications import run_daily_digest_loop

            digest_task = asyncio.create_task(
                run_daily_digest_loop(
                    oss_data_root=settings.oss_data_root,
                    admin_token=settings.gatekeeper_admin_token,
                    stop_event=stop_event,
                    default_frontend_url="http://127.0.0.1:8000",
                )
            )
        worker_task = asyncio.create_task(
            bus.run_worker(
                lambda job: handle_engine_job(job, settings, app),
                consumer_name=settings.pod_name.strip() or f"engine-{role_lower}",
                max_concurrency=settings.engine_max_concurrency,
                stop_event=stop_event,
            )
        )
    try:
        yield
    finally:
        app.state.draining = True
        if settings.shutdown_drain_seconds > 0:
            await asyncio.sleep(settings.shutdown_drain_seconds)
        stop_event.set()
        for task in (rescan_task, digest_task, worker_task):
            if task is not None:
                task.cancel()
                try:
                    await task
                except asyncio.CancelledError:
                    pass
        await bus.close()
        app.state.job_bus = None


APP_VERSION = os.environ.get("APP_VERSION", "").strip() or "2.0.0"

app = FastAPI(
    title="Trusted OSS Supply Chain Gatekeeper",
    description=(
        "Cloud-native Kubernetes multi-microservice OSS supply chain gateway with Valkey Sentinel/Streams bus, "
        "isolated scanner/signer enclaves, S3/FS storage, Harbor Chainguard OCI proxy cache, "
        "ClamAV antivirus inspection, Trivy/NVD vulnerability gating, GPG/Cosign signing, "
        "and NIST FIPS 204 ML-DSA-65 Post-Quantum Cryptography dual-signing."
    ),
    version=APP_VERSION,
    lifespan=lifespan,
)


@app.middleware("http")
async def _topology_and_metrics_middleware(request: Request, call_next):
    settings = get_settings(request)
    response = await call_next(request)
    for hdr, val in build_topology_headers(settings).items():
        response.headers[hdr] = val
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("X-Frame-Options", "DENY")
    response.headers.setdefault("Referrer-Policy", "no-referrer")
    if request.url.path.startswith("/audit/"):
        response.headers.setdefault("Cache-Control", "no-store")
    route = request.scope.get("route")
    route_path = getattr(route, "path", "__unmatched__")
    METRICS.inc_counter(
        "gatekeeper_requests_total",
        {
            "role": settings.gatekeeper_role,
            "method": request.method,
            "path": route_path,
            "status": str(response.status_code),
        },
    )
    return response


class DiscoverRequest(BaseModel):
    """Optional parameters for dynamic project component discovery."""

    scan_roots: list[str] | None = None
    include_github: bool = False
    github_username: str | None = None
    max_projects: int = 30
    save_to_catalog: bool = True
    warm: bool = False
    ecosystems: list[str] | None = None
    concurrency: int | None = None


class WarmRequest(BaseModel):
    """Optional parameters for dynamic catalog warming."""

    discover: bool = False
    scan_roots: list[str] | None = None
    include_github: bool = False
    github_username: str | None = None
    max_projects: int = 30
    ecosystems: list[str] | None = None
    concurrency: int | None = None


class BomBatchRequest(BaseModel):
    """Batch PURL lookup request for signed upstream CBOM/SBOM attestations."""

    purls: list[str]
    bom_type: str = "cbom"
    include_signatures: bool = True
    trigger_pull_on_miss: bool = False


def _get_artifact_lock(app_instance: FastAPI, key: str) -> asyncio.Lock:
    """Return a per-artifact asyncio.Lock for single-flight pull-through."""
    locks: dict[str, asyncio.Lock] | None = getattr(app_instance.state, "artifact_locks", None)
    if locks is None:
        locks = {}
        app_instance.state.artifact_locks = locks
    lock = locks.get(key)
    if lock is None:
        lock = asyncio.Lock()
        locks[key] = lock
    return lock


def _get_pypi_upstream_map(app_instance: FastAPI) -> dict[str, dict[str, str]]:
    """Return cached mapping of {norm_pkg: {filename: upstream_download_url}}."""
    mapping: dict[str, dict[str, str]] | None = getattr(app_instance.state, "pypi_upstream_map", None)
    if mapping is None:
        mapping = {}
        app_instance.state.pypi_upstream_map = mapping
    return mapping


def require_admin_token(x_gatekeeper_token: str | None, settings: Settings) -> None:
    """Fail closed (503) if admin token is unset/default, and 403 on mismatch."""
    configured = settings.gatekeeper_admin_token
    if not configured or configured in {"ChangeMe_GatekeeperToken_2026!", "changeme"}:
        raise HTTPException(
            status_code=503,
            detail="Gatekeeper admin token is not securely configured",
        )
    if not x_gatekeeper_token or not secrets.compare_digest(x_gatekeeper_token, configured):
        raise HTTPException(status_code=403, detail="Invalid gatekeeper admin token")


def _active_catalog_path(settings: Settings) -> Path:
    """Return dynamic catalog path if it exists, otherwise the configured seed catalog."""
    for candidate in (
        settings.oss_data_root / "catalog" / "dynamic-catalog.json",
        settings.oss_data_root / "audit" / "dynamic-catalog.json",
    ):
        if candidate.is_file():
            return candidate
    return settings.seed_catalog_path


def _save_dynamic_catalog(settings: Settings, catalog: dict[str, Any]) -> str:
    """Persist dynamic catalog to OSS_DATA_ROOT/catalog or fall back to OSS_DATA_ROOT/audit."""
    payload = json.dumps(catalog, indent=2)
    for candidate in (
        settings.oss_data_root / "catalog" / "dynamic-catalog.json",
        settings.oss_data_root / "audit" / "dynamic-catalog.json",
    ):
        try:
            candidate.parent.mkdir(parents=True, exist_ok=True)
            candidate.write_text(payload, encoding="utf-8")
            return str(candidate)
        except OSError as exc:
            logger.warning("Unable to persist dynamic catalog to %s: %s", candidate, exc)
    return ""


def _has_existing_component_versions(dest_file: Path, ecosystem: str) -> bool:
    """Return True if another version of this component already exists in trusted storage."""
    eco = ecosystem.lower()
    if eco == "maven":
        artifact_dir = dest_file.parent.parent
        current_ver_dir = dest_file.parent.name
        if not artifact_dir.exists():
            return False
        return any(p.is_dir() and p.name != current_ver_dir for p in artifact_dir.iterdir())
    if eco == "pypi":
        pkg_dir = dest_file.parent
        if not pkg_dir.exists():
            return False
        return any(
            p.is_file()
            and p.name != dest_file.name
            and p.suffix.lower() in {".whl", ".gz", ".zip", ".tgz"}
            for p in pkg_dir.iterdir()
        )
    if eco == "oci":
        manifests_dir = dest_file.parent
        if not manifests_dir.exists():
            return False
        return any(
            p.is_file()
            and p.name != dest_file.name
            and not p.name.endswith((".asc", ".mldsa65"))
            for p in manifests_dir.iterdir()
        )
    return False


def _record_artifact_requested(
    settings: Settings, ecosystem: str, artifact_rel_path: str, cache_status: str
) -> None:
    """Record an ARTIFACT_REQUESTED activity event for daily digest reporting."""
    pkg_name, pkg_version = extract_package_coordinates(ecosystem, artifact_rel_path)
    append_activity_event(
        settings.activity_log_path,
        source="virtual_proxy",
        event="ARTIFACT_REQUESTED",
        ecosystem=ecosystem,
        component=pkg_name or artifact_rel_path,
        version=pkg_version or "unknown",
        details=f"cache={cache_status} artifact={artifact_rel_path}",
    )


def _append_signed_provenance_record(provenance_log_path: Path, record: dict[str, Any]) -> None:
    """Append an already-attested provenance record to provenance.jsonl safely across pods."""
    provenance_log_path.parent.mkdir(parents=True, exist_ok=True)
    with provenance_log_path.open("a", encoding="utf-8") as fh:
        try:
            fcntl.flock(fh.fileno(), fcntl.LOCK_EX)
        except OSError:
            pass
        try:
            fh.write(json.dumps(record, sort_keys=True) + "\n")
            fh.flush()
        finally:
            try:
                fcntl.flock(fh.fileno(), fcntl.LOCK_UN)
            except OSError:
                pass


def _object_store_key_prefix(ecosystem: str, artifact_rel_path: str) -> str:
    eco = "oci" if ecosystem.startswith("oci") else ecosystem
    return f"{eco}/{artifact_rel_path.lstrip('/')}"


async def quarantine_scan_sign_and_promote(
    staged_file: Path,
    dest_file: Path,
    ecosystem: str,
    artifact_rel_path: str,
    settings: Settings,
    simulated_cvss: float = 0.0,
    oci_layer_paths: list[Path] | None = None,
    app_instance: FastAPI | None = None,
) -> dict[str, Any]:
    """Execute the Quarantine -> ClamAV -> CVE -> GPG + ML-DSA-65 Dual Sign -> Trusted Promotion pipeline."""
    from app.storage import ArtifactDigests

    target_app = app_instance or app
    pkg_name, pkg_version = extract_package_coordinates(ecosystem, artifact_rel_path)
    scanner_client = get_scanner_client(target_app, settings)
    signer_client = get_signer_client(target_app, settings)

    extra_sidecars: dict[str, Path] = {}
    staged_bom_cleanup: list[Path] = []
    sbom_rel = ""
    cbom_rel = ""
    cbom_sha256 = ""
    cbom_asset_count = 0
    cbom_scan_status = ""
    sbom_path: Path | None = None
    cbom_path: Path | None = None

    if scanner_client is not None:
        try:
            scan_res = await scanner_client.scan_and_generate_boms(
                staged_file=staged_file,
                ecosystem=ecosystem,
                artifact_rel_path=artifact_rel_path,
                simulated_cvss=simulated_cvss,
                generate_boms=settings.bom_generation_enabled,
                oci_layer_paths=oci_layer_paths,
            )
        except Exception as exc:
            staged_file.unlink(missing_ok=True)
            logger.error("[CACHE] Remote scanner failure for %s: %s", artifact_rel_path, exc)
            raise HTTPException(
                status_code=502,
                detail="Artifact scanning service unavailable",
            ) from exc
        clamav_status = str(scan_res.get("clamav_status", "UNKNOWN"))
        cve_status = str(scan_res.get("cve_status", "UNKNOWN"))
        max_cvss = float(scan_res.get("max_cvss", 0.0) or 0.0)
        cve_ids = tuple(str(x) for x in (scan_res.get("cve_ids") or []))
        if not scan_res.get("passed", False):
            reason = str(scan_res.get("reason") or "Artifact rejected by scanner")
            staged_file.unlink(missing_ok=True)
            METRICS.inc_counter("gatekeeper_cache_events_total", {"ecosystem": ecosystem, "event": "blocked"})
            logger.warning(
                "[CACHE] BLOCKED ecosystem=%s artifact=%s version=%s clamav=%s cve_status=%s max_cvss=%.1f cves=%s reason=%s",
                ecosystem,
                artifact_rel_path,
                pkg_version or "unknown",
                clamav_status,
                cve_status,
                max_cvss,
                ",".join(cve_ids) if cve_ids else "none",
                reason,
            )
            raise HTTPException(status_code=451, detail=reason)

        sha256 = str(scan_res.get("sha256") or "")
        sha384 = str(scan_res.get("sha384") or "")
        sha512 = str(scan_res.get("sha512") or "")
        if sha256 and sha512:
            digests = ArtifactDigests(sha256=sha256, sha512=sha512, sha384=sha384)
        else:
            digests = compute_digests(staged_file)

        if settings.bom_generation_enabled and scan_res.get("sbom_b64") and scan_res.get("cbom_b64"):
            sbom_path = staged_file.with_name(f"{staged_file.name}.sbom.cdx.json")
            cbom_path = staged_file.with_name(f"{staged_file.name}.cbom.cdx.json")
            sbom_path.write_bytes(base64.b64decode(scan_res["sbom_b64"]))
            cbom_path.write_bytes(base64.b64decode(scan_res["cbom_b64"]))
            staged_bom_cleanup.extend([sbom_path, cbom_path])
            cbom_sha256 = str(scan_res.get("cbom_sha256") or compute_file_sha256(cbom_path))
            cbom_asset_count = int(scan_res.get("cbom_asset_count") or 0)
            cbom_scan_status = str(scan_res.get("cbom_scan_status") or "")
    else:
        verdict = await evaluate_artifact_security(
            file_path=staged_file,
            clamav_host=settings.clamav_host,
            clamav_port=settings.clamav_port,
            clamav_required=settings.clamav_required,
            cvss_threshold=settings.cvss_fail_threshold,
            simulated_cvss=simulated_cvss,
            cve_scanner_mode=settings.cve_scanner_mode,
            package_ecosystem=ecosystem,
            package_name=pkg_name,
            package_version=pkg_version,
            trivy_required=settings.trivy_required,
        )
        clamav_status = verdict.clamav_status
        cve_status = verdict.cve_status
        max_cvss = verdict.max_cvss
        cve_ids = verdict.cve_ids
        METRICS.inc_counter(
            "gatekeeper_scans_total",
            {"ecosystem": ecosystem, "outcome": "passed" if verdict.passed else "blocked"},
        )
        if not verdict.passed:
            staged_file.unlink(missing_ok=True)
            METRICS.inc_counter("gatekeeper_cache_events_total", {"ecosystem": ecosystem, "event": "blocked"})
            logger.warning(
                "[CACHE] BLOCKED ecosystem=%s artifact=%s version=%s clamav=%s cve_status=%s max_cvss=%.1f cves=%s reason=%s",
                ecosystem,
                artifact_rel_path,
                pkg_version or "unknown",
                clamav_status,
                cve_status,
                max_cvss,
                ",".join(cve_ids) if cve_ids else "none",
                verdict.reason,
            )
            raise HTTPException(status_code=451, detail=verdict.reason)

        digests = compute_digests(staged_file)
        if settings.bom_generation_enabled:
            try:
                sbom_path, cbom_path, cbom_asset_count, cbom_scan_status = generate_artifact_boms(
                    staged_file=staged_file,
                    ecosystem=ecosystem,
                    pkg_name=pkg_name,
                    pkg_version=pkg_version,
                    artifact_rel_path=artifact_rel_path,
                    digests=digests,
                    oci_layer_paths=oci_layer_paths,
                )
                staged_bom_cleanup.extend([sbom_path, cbom_path])
                cbom_sha256 = compute_file_sha256(cbom_path)
            except Exception as exc:
                logger.warning(
                    "[CACHE] BOM generation failed for %s (%s): %s",
                    artifact_rel_path,
                    ecosystem,
                    exc,
                )
                sbom_path = None
                cbom_path = None

    pqc_sig_file: Path | None = None
    if signer_client is not None:
        try:
            sig_res = await signer_client.sign_file(
                staged_file,
                sign_gpg=True,
                sign_mldsa65=settings.pqc_signing_enabled,
            )
            sig_file = staged_file.with_name(f"{staged_file.name}.asc")
            sig_file.write_text(sig_res["signature_gpg"], encoding="utf-8")
            if settings.pqc_signing_enabled and sig_res.get("signature_mldsa65"):
                pqc_sig_file = staged_file.with_name(f"{staged_file.name}.mldsa65")
                pqc_sig_file.write_text(sig_res["signature_mldsa65"], encoding="utf-8")
        except Exception as exc:
            staged_file.unlink(missing_ok=True)
            for tmp_bom in staged_bom_cleanup:
                tmp_bom.unlink(missing_ok=True)
            logger.error("[CACHE] Remote signer failure for %s: %s", artifact_rel_path, exc)
            raise HTTPException(
                status_code=502,
                detail="Cryptographic signing service unavailable",
            ) from exc
    else:
        try:
            sig_file = sign_artifact_detached_gpg(
                artifact_path=staged_file,
                gnupghome=settings.gnupghome,
                passphrase=settings.gpg_passphrase,
                key_id=settings.gpg_key_id or settings.gpg_key_email,
            )
            METRICS.inc_counter("gatekeeper_signatures_total", {"algorithm": "gpg-rsa3072"})
        except SigningError as exc:
            staged_file.unlink(missing_ok=True)
            for tmp_bom in staged_bom_cleanup:
                tmp_bom.unlink(missing_ok=True)
            raise HTTPException(status_code=500, detail=str(exc)) from exc

        if settings.pqc_signing_enabled:
            try:
                pqc_sig_file = sign_artifact_mldsa65(
                    artifact_path=staged_file,
                    privkey_path=settings.mldsa_private_key_path,
                )
                METRICS.inc_counter("gatekeeper_signatures_total", {"algorithm": "ml-dsa-65"})
            except SigningError as exc:
                staged_file.unlink(missing_ok=True)
                sig_file.unlink(missing_ok=True)
                for tmp_bom in staged_bom_cleanup:
                    tmp_bom.unlink(missing_ok=True)
                raise HTTPException(status_code=500, detail=str(exc)) from exc

    if sbom_path is not None and cbom_path is not None:
        try:
            sbom_rel = f"{artifact_rel_path}.sbom.cdx.json"
            cbom_rel = f"{artifact_rel_path}.cbom.cdx.json"
            extra_sidecars[".sbom.cdx.json"] = sbom_path
            extra_sidecars[".cbom.cdx.json"] = cbom_path

            for bom_suffix, bom_file in ((".sbom.cdx.json", sbom_path), (".cbom.cdx.json", cbom_path)):
                if signer_client is not None:
                    bom_sig_res = await signer_client.sign_file(
                        bom_file,
                        sign_gpg=True,
                        sign_mldsa65=settings.pqc_signing_enabled,
                    )
                    bom_gpg = bom_file.with_name(f"{bom_file.name}.asc")
                    bom_gpg.write_text(bom_sig_res["signature_gpg"], encoding="utf-8")
                    extra_sidecars[f"{bom_suffix}.asc"] = bom_gpg
                    staged_bom_cleanup.append(bom_gpg)
                    if settings.pqc_signing_enabled and bom_sig_res.get("signature_mldsa65"):
                        bom_pqc = bom_file.with_name(f"{bom_file.name}.mldsa65")
                        bom_pqc.write_text(bom_sig_res["signature_mldsa65"], encoding="utf-8")
                        extra_sidecars[f"{bom_suffix}.mldsa65"] = bom_pqc
                        staged_bom_cleanup.append(bom_pqc)
                else:
                    bom_gpg = sign_artifact_detached_gpg(
                        artifact_path=bom_file,
                        gnupghome=settings.gnupghome,
                        passphrase=settings.gpg_passphrase,
                        key_id=settings.gpg_key_id or settings.gpg_key_email,
                    )
                    extra_sidecars[f"{bom_suffix}.asc"] = bom_gpg
                    staged_bom_cleanup.append(bom_gpg)

                    if settings.pqc_signing_enabled:
                        bom_pqc = sign_artifact_mldsa65(
                            artifact_path=bom_file,
                            privkey_path=settings.mldsa_private_key_path,
                        )
                        extra_sidecars[f"{bom_suffix}.mldsa65"] = bom_pqc
                        staged_bom_cleanup.append(bom_pqc)
        except Exception as exc:
            logger.warning(
                "[CACHE] BOM signing failed for %s (%s): %s",
                artifact_rel_path,
                ecosystem,
                exc,
            )

    has_existing_component = _has_existing_component_versions(dest_file, ecosystem)
    atomic_promote_artifact(
        staged_file=staged_file,
        sig_file=sig_file,
        dest_file=dest_file,
        digests=digests,
        pqc_sig_file=pqc_sig_file,
        extra_sidecars=extra_sidecars,
    )
    staged_file.unlink(missing_ok=True)
    sig_file.unlink(missing_ok=True)
    if pqc_sig_file:
        pqc_sig_file.unlink(missing_ok=True)
    for tmp_bom in staged_bom_cleanup:
        tmp_bom.unlink(missing_ok=True)

    obj_store = get_object_store(target_app, settings)
    if obj_store.backend_name != "filesystem":
        await sync_artifact_bundle_to_store(
            obj_store,
            dest_file,
            _object_store_key_prefix(ecosystem, artifact_rel_path),
        )

    append_activity_event(
        settings.activity_log_path,
        source="gatekeeper",
        event="NEW_VERSION_ADDED" if has_existing_component else "NEW_ARTIFACT_ADDED",
        ecosystem=ecosystem,
        component=pkg_name or artifact_rel_path,
        version=pkg_version or "unknown",
        details=f"artifact={artifact_rel_path} sha256={digests.sha256[:12]} cbom={cbom_scan_status or 'disabled'}",
    )

    if signer_client is not None:
        record = await signer_client.attest_provenance(
            {
                "ecosystem": ecosystem,
                "artifact_rel_path": artifact_rel_path,
                "sha256": digests.sha256,
                "sha384": digests.sha384,
                "sha512": digests.sha512,
                "clamav_status": clamav_status,
                "cve_status": cve_status,
                "signature_file": f"{artifact_rel_path}.asc",
                "signature_file_mldsa": f"{artifact_rel_path}.mldsa65" if settings.pqc_signing_enabled else "",
                "max_cvss": max_cvss,
                "cve_ids": list(cve_ids),
                "sbom_file": sbom_rel,
                "cbom_file": cbom_rel,
                "cbom_sha256": cbom_sha256,
                "cbom_asset_count": cbom_asset_count,
                "cbom_scan_status": cbom_scan_status,
                "write_log": False,
            }
        )
        _append_signed_provenance_record(settings.provenance_log_path, record)
    else:
        record = append_provenance_record(
            provenance_log_path=settings.provenance_log_path,
            ecosystem=ecosystem,
            artifact_rel_path=artifact_rel_path,
            sha256=digests.sha256,
            sha384=digests.sha384,
            sha512=digests.sha512,
            clamav_status=clamav_status,
            cve_status=cve_status,
            signature_file=f"{artifact_rel_path}.asc",
            signature_file_mldsa=f"{artifact_rel_path}.mldsa65" if settings.pqc_signing_enabled else "",
            hmac_key=_get_provenance_hmac_key(settings),
            max_cvss=max_cvss,
            cve_ids=cve_ids,
            sbom_file=sbom_rel,
            cbom_file=cbom_rel,
            cbom_sha256=cbom_sha256,
            cbom_asset_count=cbom_asset_count,
            cbom_scan_status=cbom_scan_status,
        )

    METRICS.inc_counter("gatekeeper_cache_events_total", {"ecosystem": ecosystem, "event": "promoted"})
    logger.info(
        "[CACHE] PROMOTED ecosystem=%s artifact=%s version=%s clamav=%s cve_status=%s max_cvss=%.1f cves=%s sha256=%s pqc=%s",
        ecosystem,
        artifact_rel_path,
        pkg_version or "unknown",
        clamav_status,
        cve_status,
        max_cvss,
        ",".join(cve_ids) if cve_ids else "none",
        digests.sha256[:12],
        "enabled" if settings.pqc_signing_enabled else "disabled",
    )
    return record


def _parse_www_authenticate_bearer(header_value: str) -> dict[str, str]:
    """Parse an OCI/Docker WWW-Authenticate Bearer challenge into realm/service/scope."""
    if not header_value or not header_value.lower().startswith("bearer "):
        return {}
    return {
        m.group(1).lower(): m.group(2)
        for m in re.finditer(r'([A-Za-z0-9_-]+)="([^"]*)"', header_value)
    }


async def _acquire_oci_bearer_token(
    client: httpx.AsyncClient,
    base: str,
    repo_path: str,
    www_authenticate: str,
) -> str:
    """Exchange an OCI 401 Bearer challenge for a pull token."""
    challenge = _parse_www_authenticate_bearer(www_authenticate)
    realm = challenge.get("realm", "")
    token_params: dict[str, str] = {}
    if realm.startswith(("https://", "http://")):
        if challenge.get("service"):
            token_params["service"] = challenge["service"]
        token_params["scope"] = challenge.get("scope") or f"repository:{repo_path}:pull"
        token_url = realm
    else:
        token_url = f"{base}/token"
        token_params["scope"] = f"repository:{repo_path}:pull"

    token_resp = await client.get(token_url, params=token_params)
    if token_resp.status_code == 200:
        token_json = token_resp.json()
        return str(token_json.get("token") or token_json.get("access_token") or "")
    return ""


async def fetch_upstream_oci_manifest(
    upstream_base_url: str, repo_path: str, reference: str
) -> bytes:
    """Fetch an OCI manifest/index from upstream (Chainguard, Docker Hub, GHCR, Quay) with Bearer token support."""
    base = upstream_base_url.rstrip("/")
    manifest_url = f"{base}/v2/{repo_path}/manifests/{reference}"
    headers = {"Accept": OCI_ACCEPT_HEADER}

    async with httpx.AsyncClient(follow_redirects=True, timeout=60.0) as client:
        resp = await client.get(manifest_url, headers=headers)
        if resp.status_code == 401:
            token = await _acquire_oci_bearer_token(
                client, base, repo_path, resp.headers.get("www-authenticate", "")
            )
            if token:
                headers["Authorization"] = f"Bearer {token}"
                resp = await client.get(manifest_url, headers=headers)

        if resp.status_code != 200:
            raise HTTPException(
                status_code=404,
                detail=f"OCI manifest not found upstream: {repo_path}:{reference} (HTTP {resp.status_code})",
            )
        return resp.content


async def fetch_upstream_oci_layers_for_bom(
    upstream_base_url: str,
    repo_path: str,
    manifest_bytes: bytes,
    staging_dir: Path,
    settings: Settings,
) -> list[Path]:
    """Download bounded OCI layer tarballs for deep CBOM/certificate inspection."""
    try:
        doc = json.loads(manifest_bytes.decode("utf-8"))
    except Exception:
        return []

    base = upstream_base_url.rstrip("/")
    headers = {"Accept": OCI_ACCEPT_HEADER}
    layer_paths: list[Path] = []
    staging_dir.mkdir(parents=True, exist_ok=True)

    try:
        async with httpx.AsyncClient(follow_redirects=True, timeout=90.0) as client:
            # Resolve multi-arch OCI Image Index to target platform manifest
            if isinstance(doc.get("manifests"), list) and doc["manifests"]:
                chosen = None
                for m in doc["manifests"]:
                    plat = m.get("platform") or {}
                    if plat.get("architecture") == "unknown" or (m.get("annotations") or {}).get("vnd.docker.reference.type") == "attestation-manifest":
                        continue
                    if (
                        plat.get("os") == settings.oci_bom_target_os
                        and plat.get("architecture") == settings.oci_bom_target_arch
                    ):
                        chosen = m
                        break
                if chosen is None:
                    chosen = next(
                        (
                            m
                            for m in doc["manifests"]
                            if (m.get("platform") or {}).get("architecture") != "unknown"
                        ),
                        doc["manifests"][0],
                    )
                plat_digest = str(chosen.get("digest", ""))
                if not plat_digest.startswith("sha256:"):
                    return []
                plat_url = f"{base}/v2/{repo_path}/manifests/{plat_digest}"
                resp = await client.get(plat_url, headers=headers)
                if resp.status_code == 401:
                    token = await _acquire_oci_bearer_token(
                        client, base, repo_path, resp.headers.get("www-authenticate", "")
                    )
                    if token:
                        headers["Authorization"] = f"Bearer {token}"
                        resp = await client.get(plat_url, headers=headers)
                if resp.status_code != 200:
                    return []
                doc = resp.json()

            layers = [
                l for l in (doc.get("layers") or []) if isinstance(l, dict) and str(l.get("digest", "")).startswith("sha256:")
            ][: settings.oci_bom_max_layers]

            total_bytes = 0
            for idx, layer_desc in enumerate(layers):
                ldigest = str(layer_desc["digest"])
                est_size = int(layer_desc.get("size") or 0)
                if total_bytes + est_size > settings.oci_bom_max_layer_bytes:
                    logger.info(
                        "[CBOM] Skipping layer %s for %s (exceeds OCI_BOM_MAX_LAYER_BYTES=%d)",
                        ldigest[:19],
                        repo_path,
                        settings.oci_bom_max_layer_bytes,
                    )
                    continue
                blob_url = f"{base}/v2/{repo_path}/blobs/{ldigest}"
                resp = await client.get(blob_url, headers=headers)
                if resp.status_code == 401:
                    token = await _acquire_oci_bearer_token(
                        client, base, repo_path, resp.headers.get("www-authenticate", "")
                    )
                    if token:
                        headers["Authorization"] = f"Bearer {token}"
                        resp = await client.get(blob_url, headers=headers)
                if resp.status_code != 200:
                    continue
                if total_bytes + len(resp.content) > settings.oci_bom_max_layer_bytes:
                    continue
                total_bytes += len(resp.content)
                layer_file = staging_dir / f"layer_{idx:02d}.tar.gz"
                layer_file.write_bytes(resp.content)
                layer_paths.append(layer_file)
    except Exception as exc:
        logger.warning("[CBOM] OCI layer fetch failed for %s: %s", repo_path, exc)
        return []

    return layer_paths


async def _ensure_verify_keys_synced(app_instance: FastAPI, settings: Settings) -> None:
    """Lazy-sync public verification keys from `gatekeeper-signer` if not yet present locally."""
    signer_client = get_signer_client(app_instance, settings)
    if signer_client is None:
        return
    gpg_pub = settings.public_keys_dir / "trusted-oss-pubkey.asc"
    pqc_pub = settings.mldsa_public_key_path
    if not gpg_pub.is_file() or (settings.pqc_signing_enabled and not pqc_pub.is_file()):
        try:
            await sync_public_keys_from_signer(settings, signer_client)
        except Exception as exc:
            logger.warning("[PROXY] Public key sync failed: %s", exc)


async def ensure_maven_artifact_cached(
    base_rel_path: str, settings: Settings, app_instance: FastAPI | None = None
) -> tuple[Path, str]:
    """Ensure a Maven artifact is cached and GPG-signed, pulling from S3 L2 or upstream on miss."""
    target_app = app_instance or app
    base_file = resolve_safe_relative_path(settings.trusted_maven_dir, base_rel_path)
    if base_file.exists():
        logger.info("[CACHE] HIT ecosystem=maven artifact=%s", base_rel_path)
        METRICS.inc_counter("gatekeeper_cache_events_total", {"ecosystem": "maven", "event": "hit"})
        _record_artifact_requested(settings, "maven", base_rel_path, "HIT")
        return base_file, "HIT"

    obj_store = get_object_store(target_app, settings)
    lock_mgr = get_lock_manager(target_app, settings)
    async with lock_mgr.get_lock(f"maven:{base_rel_path}"):
        if base_file.exists():
            return base_file, "HIT"

        if obj_store.backend_name != "filesystem":
            if await hydrate_artifact_bundle_from_store(
                obj_store, _object_store_key_prefix("maven", base_rel_path), base_file
            ):
                logger.info("[CACHE] S3_HIT ecosystem=maven artifact=%s", base_rel_path)
                METRICS.inc_counter("gatekeeper_cache_events_total", {"ecosystem": "maven", "event": "s3_hit"})
                _record_artifact_requested(settings, "maven", base_rel_path, "HIT")
                return base_file, "HIT"

        if not settings.auto_promote_clean_artifacts:
            raise HTTPException(status_code=404, detail="Trusted Maven artifact not found")

        upstream_urls = [
            u.strip() for u in settings.upstream_maven_url.split(",") if u.strip()
        ]
        staged_file = resolve_safe_relative_path(
            settings.quarantine_dir, f"maven/{base_rel_path}"
        )
        staged_file.parent.mkdir(parents=True, exist_ok=True)
        downloaded = False
        async with httpx.AsyncClient(follow_redirects=True, timeout=60.0) as client:
            for base_url in upstream_urls:
                candidate_url = f"{base_url.rstrip('/')}/{base_rel_path}"
                try:
                    if await _stream_download_to_file(
                        client, candidate_url, staged_file, settings.max_artifact_bytes
                    ):
                        downloaded = True
                        break
                except HTTPException:
                    raise
                except Exception as e:
                    logger.warning(
                        f"Failed to fetch maven artifact from {candidate_url}: {e}"
                    )

        if not downloaded:
            raise HTTPException(
                status_code=404,
                detail=f"Artifact not found in trusted store or upstream: {base_rel_path}",
            )

        await quarantine_scan_sign_and_promote(
            staged_file=staged_file,
            dest_file=base_file,
            ecosystem="maven",
            artifact_rel_path=base_rel_path,
            settings=settings,
            app_instance=target_app,
        )
        _record_artifact_requested(settings, "maven", base_rel_path, "MISS")
        return base_file, "MISS"


async def ensure_pypi_artifact_cached(
    norm_pkg: str,
    base_filename: str,
    settings: Settings,
    app_instance: FastAPI | None = None,
) -> tuple[Path, str]:
    """Ensure a PyPI wheel/sdist is cached, scanned, and signed, pulling via S3 L2 or PEP 503/691 on miss."""
    target_app = app_instance or app
    base_rel_path = f"{norm_pkg}/{base_filename}"
    base_file = resolve_safe_relative_path(settings.trusted_pypi_dir, base_rel_path)
    if base_file.exists():
        logger.info("[CACHE] HIT ecosystem=pypi artifact=%s", base_rel_path)
        METRICS.inc_counter("gatekeeper_cache_events_total", {"ecosystem": "pypi", "event": "hit"})
        _record_artifact_requested(settings, "pypi", base_rel_path, "HIT")
        return base_file, "HIT"

    obj_store = get_object_store(target_app, settings)
    lock_mgr = get_lock_manager(target_app, settings)
    async with lock_mgr.get_lock(f"pypi:{base_rel_path}"):
        if base_file.exists():
            return base_file, "HIT"

        if obj_store.backend_name != "filesystem":
            if await hydrate_artifact_bundle_from_store(
                obj_store, _object_store_key_prefix("pypi", base_rel_path), base_file
            ):
                logger.info("[CACHE] S3_HIT ecosystem=pypi artifact=%s", base_rel_path)
                METRICS.inc_counter("gatekeeper_cache_events_total", {"ecosystem": "pypi", "event": "s3_hit"})
                _record_artifact_requested(settings, "pypi", base_rel_path, "HIT")
                return base_file, "HIT"

        if not settings.auto_promote_clean_artifacts:
            raise HTTPException(status_code=404, detail="Trusted PyPI artifact not found")

        upstream_urls = [
            u.strip() for u in settings.upstream_pypi_simple_url.split(",") if u.strip()
        ]
        url_map = _get_pypi_upstream_map(target_app)
        candidate_urls: list[str] = []

        pkg_map = url_map.get(norm_pkg, {})
        if base_filename in pkg_map:
            candidate_urls.append(pkg_map[base_filename])
        else:
            dists = await fetch_upstream_pypi_distributions(upstream_urls, norm_pkg)
            if dists:
                pkg_map = {d["filename"]: d["url"] for d in dists}
                url_map[norm_pkg] = pkg_map
                if base_filename in pkg_map:
                    candidate_urls.append(pkg_map[base_filename])

        # Fallback for direct-path mock upstreams (e.g. /pypi/<pkg>/<filename>)
        for base_url in upstream_urls:
            candidate_urls.append(f"{base_url.rstrip('/')}/{base_rel_path}")

        staged_file = resolve_safe_relative_path(
            settings.quarantine_dir, f"pypi/{base_rel_path}"
        )
        staged_file.parent.mkdir(parents=True, exist_ok=True)
        downloaded = False
        async with httpx.AsyncClient(follow_redirects=True, timeout=60.0) as client:
            for candidate_url in candidate_urls:
                try:
                    if await _stream_download_to_file(
                        client, candidate_url, staged_file, settings.max_artifact_bytes
                    ):
                        downloaded = True
                        break
                except HTTPException:
                    raise
                except Exception as e:
                    logger.warning(
                        f"Failed to fetch PyPI artifact from {candidate_url}: {e}"
                    )

        if not downloaded:
            raise HTTPException(
                status_code=404,
                detail=f"PyPI artifact not found in trusted store or upstream: {base_rel_path}",
            )

        await quarantine_scan_sign_and_promote(
            staged_file=staged_file,
            dest_file=base_file,
            ecosystem="pypi",
            artifact_rel_path=base_rel_path,
            settings=settings,
            app_instance=target_app,
        )
        _record_artifact_requested(settings, "pypi", base_rel_path, "MISS")
        return base_file, "MISS"


async def ensure_oci_manifest_cached(
    repo_path: str,
    base_ref: str,
    settings: Settings,
    upstream_base_url: str | None = None,
    cache_namespace: str = "chainguard-cache",
    app_instance: FastAPI | None = None,
) -> tuple[Path, str]:
    """Ensure a Chainguard/OCI manifest is cached, scanned, and GPG-signed in Harbor/S3 storage."""
    target_app = app_instance or app
    rel_manifest_path = f"{repo_path}/manifests/{base_ref}"
    cache_root = (
        settings.harbor_oci_cache_dir
        if cache_namespace == "chainguard-cache"
        else settings.oss_data_root / "harbor" / "registry" / cache_namespace
    )
    base_file = resolve_safe_relative_path(cache_root, rel_manifest_path)
    if base_file.exists():
        logger.info("[CACHE] HIT ecosystem=oci namespace=%s artifact=%s", cache_namespace, rel_manifest_path)
        METRICS.inc_counter("gatekeeper_cache_events_total", {"ecosystem": "oci", "event": "hit"})
        _record_artifact_requested(settings, "oci", rel_manifest_path, "HIT")
        return base_file, "HIT"

    obj_store = get_object_store(target_app, settings)
    lock_mgr = get_lock_manager(target_app, settings)
    async with lock_mgr.get_lock(f"oci:{cache_namespace}:{rel_manifest_path}"):
        if base_file.exists():
            return base_file, "HIT"

        if obj_store.backend_name != "filesystem":
            if await hydrate_artifact_bundle_from_store(
                obj_store,
                _object_store_key_prefix("oci-harbor", f"{cache_namespace}/{rel_manifest_path}"),
                base_file,
            ):
                logger.info("[CACHE] S3_HIT ecosystem=oci namespace=%s artifact=%s", cache_namespace, rel_manifest_path)
                METRICS.inc_counter("gatekeeper_cache_events_total", {"ecosystem": "oci", "event": "s3_hit"})
                _record_artifact_requested(settings, "oci", rel_manifest_path, "HIT")
                return base_file, "HIT"

        if not settings.auto_promote_clean_artifacts:
            raise HTTPException(status_code=404, detail="Cached OCI manifest not found")

        upstream_url = upstream_base_url or settings.upstream_chainguard_url
        manifest_bytes = await fetch_upstream_oci_manifest(
            upstream_url, repo_path, base_ref
        )
        staged_file = resolve_safe_relative_path(
            settings.quarantine_dir, f"oci/{cache_namespace}/{rel_manifest_path}"
        )
        staged_file.parent.mkdir(parents=True, exist_ok=True)
        staged_file.write_bytes(manifest_bytes)

        layer_dir = staged_file.with_name(f".layers_{staged_file.name}_{uuid.uuid4().hex[:8]}")
        oci_layer_paths: list[Path] = []
        try:
            if settings.bom_generation_enabled and settings.oci_bom_deep_scan_enabled:
                oci_layer_paths = await fetch_upstream_oci_layers_for_bom(
                    upstream_base_url=upstream_url,
                    repo_path=repo_path,
                    manifest_bytes=manifest_bytes,
                    staging_dir=layer_dir,
                    settings=settings,
                )

            await quarantine_scan_sign_and_promote(
                staged_file=staged_file,
                dest_file=base_file,
                ecosystem="oci-harbor",
                artifact_rel_path=f"{cache_namespace}/{rel_manifest_path}",
                settings=settings,
                oci_layer_paths=oci_layer_paths,
                app_instance=target_app,
            )
        finally:
            shutil.rmtree(layer_dir, ignore_errors=True)
        _record_artifact_requested(settings, "oci", rel_manifest_path, "MISS")
        return base_file, "MISS"


@app.api_route("/healthz", methods=["GET", "HEAD"])
async def healthz(
    request: Request,
    settings: Annotated[Settings, Depends(get_settings)],
) -> dict[str, Any]:
    """Liveness and topology-aware health probe."""
    pubkey = settings.public_keys_dir / "trusted-oss-pubkey.asc"
    bus = get_job_bus(request.app, settings)
    obj_store = get_object_store(request.app, settings)
    return {
        "status": "ok",
        "version": request.app.version,
        "role": settings.gatekeeper_role,
        "bus_backend": bus.backend_name,
        "storage_backend": obj_store.backend_name,
        "signing_authority_ready": pubkey.exists(),
        "cvss_fail_threshold": settings.cvss_fail_threshold,
        "topology": build_topology_info(settings),
        "microservices": {
            "scanner_remote": bool(settings.scanner_service_url.strip()),
            "signer_remote": bool(settings.signer_service_url.strip()),
        },
    }


@app.api_route("/startupz", methods=["GET", "HEAD"])
async def startupz(
    request: Request,
    settings: Annotated[Settings, Depends(get_settings)],
) -> dict[str, str]:
    """Kubernetes startup probe."""
    return {
        "status": "started",
        "role": settings.gatekeeper_role,
        "version": request.app.version,
    }


@app.api_route("/readyz", methods=["GET", "HEAD"])
async def readyz(
    request: Request,
    settings: Annotated[Settings, Depends(get_settings)],
) -> JSONResponse:
    """Kubernetes readiness probe validating drain status, bus, backing services, and keys."""
    if getattr(request.app.state, "draining", False):
        return JSONResponse(status_code=503, content={"status": "draining"})

    await _ensure_verify_keys_synced(request.app, settings)
    pubkey = settings.public_keys_dir / "trusted-oss-pubkey.asc"
    bus = get_job_bus(request.app, settings)
    bus_ok = await bus.ping()
    scanner_client = get_scanner_client(request.app, settings)
    signer_client = get_signer_client(request.app, settings)
    scanner_ok = await scanner_client.check_ready() if scanner_client else True
    signer_ok = await signer_client.check_ready() if signer_client else True
    obj_store = get_object_store(request.app, settings)
    store_ok = await obj_store.health_check()

    checks = {
        "signing_authority_ready": pubkey.exists(),
        "bus_ready": bus_ok,
        "scanner_ready": scanner_ok,
        "signer_ready": signer_ok,
        "storage_ready": store_ok,
    }
    all_ready = all(checks.values())
    return JSONResponse(
        status_code=200 if all_ready else 503,
        content={"status": "ready" if all_ready else "not_ready", "checks": checks},
    )


@app.get("/metrics", response_class=PlainTextResponse)
async def prometheus_metrics(
    request: Request,
    settings: Annotated[Settings, Depends(get_settings)],
) -> PlainTextResponse:
    """Prometheus 0.0.4 metrics endpoint."""
    bus = get_job_bus(request.app, settings)
    qmetrics = await bus.queue_metrics()
    METRICS.set_gauge(
        "gatekeeper_bus_stream_length",
        {"backend": bus.backend_name},
        float(qmetrics.get("stream_length", 0)),
    )
    METRICS.set_gauge(
        "gatekeeper_bus_dlq_length",
        {"backend": bus.backend_name},
        float(qmetrics.get("dlq_length", 0)),
    )
    return PlainTextResponse(
        METRICS.render_prometheus(),
        media_type="text/plain; version=0.0.4; charset=utf-8",
    )


@app.api_route("/v2/", methods=["GET", "HEAD"])
async def oci_v2_root() -> JSONResponse:
    """OCI Distribution Spec v2 conformance endpoint for Harbor Proxy Cache clients."""
    return JSONResponse(
        status_code=200,
        content={"harbor_proxy_cache": "chainguard-cache", "status": "ready"},
        headers={"Docker-Distribution-API-Version": "registry/2.0"},
    )


@app.api_route("/v2/chainguard-cache/{repo_path:path}/manifests/{reference}", methods=["GET", "HEAD"])
async def get_chainguard_cached_manifest(
    repo_path: str,
    reference: str,
    request: Request,
    settings: Annotated[Settings, Depends(get_settings)],
) -> FileResponse:
    """Serve and cache Chainguard OCI manifests (e.g., chainguard/jre, chainguard/python) with GPG signing."""
    rel_requested = f"{repo_path}/manifests/{reference}"
    try:
        requested_file = resolve_safe_relative_path(
            settings.harbor_oci_cache_dir, rel_requested
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    base_ref = reference
    for suffix in (
        ".sbom.cdx.json.asc",
        ".sbom.cdx.json.mldsa65",
        ".sbom.cdx.json",
        ".cbom.cdx.json.asc",
        ".cbom.cdx.json.mldsa65",
        ".cbom.cdx.json",
        ".asc",
        ".mldsa65",
        ".sha256",
        ".sha384",
        ".sha512",
    ):
        if reference.endswith(suffix):
            base_ref = reference[: -len(suffix)]
            break

    base_file, cache_status = await ensure_oci_manifest_cached(
        repo_path=repo_path, base_ref=base_ref, settings=settings, app_instance=request.app
    )

    if not requested_file.exists():
        raise HTTPException(status_code=404, detail="Cached OCI manifest companion not found")

    await _ensure_verify_keys_synced(request.app, settings)
    base_sig = base_file.with_name(f"{base_file.name}.asc")
    if requested_file.name.endswith(".mldsa65") and settings.pqc_signing_enabled:
        target_for_sig = requested_file.with_name(requested_file.name[: -len(".mldsa65")])
        if not verify_artifact_mldsa65(target_for_sig, requested_file, settings.mldsa_public_key_path):
            raise HTTPException(
                status_code=403,
                detail="Integrity violation: OCI manifest lacks a valid Trusted OSS ML-DSA-65 PQC signature",
            )
    elif not verify_artifact_signature(base_file, base_sig, settings.gnupghome):
        raise HTTPException(
            status_code=403,
            detail="Integrity violation: OCI manifest lacks a valid Trusted OSS GPG signature",
        )

    sha256_file = base_file.with_name(f"{base_file.name}.sha256")
    digest_val = (
        sha256_file.read_text(encoding="utf-8").strip() if sha256_file.exists() else ""
    )
    media_type = "application/vnd.oci.image.index.v1+json"
    if reference.endswith((".asc", ".mldsa65", ".sha256", ".sha384", ".sha512")):
        media_type = "text/plain; charset=utf-8"

    return FileResponse(
        requested_file,
        media_type=media_type,
        headers={
            "X-Cache-Status": cache_status,
            "Docker-Content-Digest": f"sha256:{digest_val}",
            "Docker-Distribution-API-Version": "registry/2.0",
        },
    )


@app.api_route("/v2/virtual/{registry_alias}/{repo_path:path}/manifests/{reference}", methods=["GET", "HEAD"])
async def get_virtual_oci_manifest(
    registry_alias: str,
    repo_path: str,
    reference: str,
    request: Request,
    settings: Annotated[Settings, Depends(get_settings)],
) -> FileResponse:
    """Virtual OCI Repository: fetch on miss, scan for malware/CVEs, sign, and serve."""
    upstream_base = OCI_REGISTRY_ALIASES.get(registry_alias)
    if not upstream_base:
        raise HTTPException(
            status_code=404,
            detail=f"Unknown virtual OCI registry alias: {registry_alias}",
        )

    cache_root = (
        settings.harbor_oci_cache_dir
        if registry_alias == "chainguard-cache"
        else settings.oss_data_root / "harbor" / "registry" / registry_alias
    )
    rel_requested = f"{repo_path}/manifests/{reference}"
    try:
        requested_file = resolve_safe_relative_path(cache_root, rel_requested)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    base_ref = reference
    for suffix in (
        ".sbom.cdx.json.asc",
        ".sbom.cdx.json.mldsa65",
        ".sbom.cdx.json",
        ".cbom.cdx.json.asc",
        ".cbom.cdx.json.mldsa65",
        ".cbom.cdx.json",
        ".asc",
        ".mldsa65",
        ".sha256",
        ".sha384",
        ".sha512",
    ):
        if reference.endswith(suffix):
            base_ref = reference[: -len(suffix)]
            break

    base_file, cache_status = await ensure_oci_manifest_cached(
        repo_path=repo_path,
        base_ref=base_ref,
        settings=settings,
        upstream_base_url=settings.upstream_chainguard_url if registry_alias == "chainguard-cache" else upstream_base,
        cache_namespace=registry_alias,
        app_instance=request.app,
    )

    if not requested_file.exists():
        raise HTTPException(status_code=404, detail="Cached OCI manifest companion not found")

    await _ensure_verify_keys_synced(request.app, settings)
    base_sig = base_file.with_name(f"{base_file.name}.asc")
    if requested_file.name.endswith(".mldsa65") and settings.pqc_signing_enabled:
        target_for_sig = requested_file.with_name(requested_file.name[: -len(".mldsa65")])
        if not verify_artifact_mldsa65(target_for_sig, requested_file, settings.mldsa_public_key_path):
            raise HTTPException(
                status_code=403,
                detail="Integrity violation: OCI manifest lacks a valid Trusted OSS ML-DSA-65 PQC signature",
            )
    elif not verify_artifact_signature(base_file, base_sig, settings.gnupghome):
        raise HTTPException(
            status_code=403,
            detail="Integrity violation: OCI manifest lacks a valid Trusted OSS GPG signature",
        )

    sha256_file = base_file.with_name(f"{base_file.name}.sha256")
    digest_val = (
        sha256_file.read_text(encoding="utf-8").strip() if sha256_file.exists() else ""
    )
    media_type = "application/vnd.oci.image.index.v1+json"
    if reference.endswith((".asc", ".mldsa65", ".sha256", ".sha384", ".sha512")):
        media_type = "text/plain; charset=utf-8"

    return FileResponse(
        requested_file,
        media_type=media_type,
        headers={
            "X-Cache-Status": cache_status,
            "Docker-Content-Digest": f"sha256:{digest_val}",
            "Docker-Distribution-API-Version": "registry/2.0",
        },
    )


async def _build_dynamic_catalog(
    settings: Settings,
    scan_roots: list[str] | None = None,
    include_github: bool = False,
    github_username: str | None = None,
    max_projects: int = 30,
) -> dict[str, Any]:
    """Discover components from local projects and/or GitHub, merged with seed catalog."""
    base_catalog: dict[str, Any] = {}
    if settings.seed_catalog_path.exists():
        base_catalog = json.loads(settings.seed_catalog_path.read_text(encoding="utf-8"))

    roots: list[Path] = []
    if scan_roots:
        roots = [Path(r) for r in scan_roots if r]
    elif settings.workspace_scan_roots:
        roots = [Path(r.strip()) for r in settings.workspace_scan_roots.split(",") if r.strip()]

    discovered: dict[str, Any] = {}
    if roots:
        discovered = discover_local_projects(roots, max_projects=max_projects)

    if include_github:
        gh_user = github_username or settings.github_username
        gh_discovered = await discover_github_projects(
            username=gh_user,
            token=settings.github_token,
            max_repos=max_projects,
        )
        discovered = merge_catalogs(discovered, gh_discovered) if discovered else gh_discovered

    return merge_catalogs(base_catalog, discovered) if discovered else base_catalog


async def _execute_catalog_warmup(
    catalog: dict[str, Any],
    settings: Settings,
    app_instance: FastAPI,
    ecosystems: set[str] | None = None,
    concurrency: int = 4,
) -> dict[str, Any]:
    """Warm OCI, Maven, and PyPI caches concurrently with per-component fault isolation."""
    sem = asyncio.Semaphore(max(1, concurrency))
    active_ecosystems = ecosystems or {"oci", "maven", "pypi"}

    chainguard_results: list[dict[str, Any]] = []
    spring_boot_results: list[dict[str, Any]] = []
    pypi_results: list[dict[str, Any]] = []
    failures: list[dict[str, Any]] = []

    async def warm_oci(img: dict[str, Any]) -> None:
        repo = img["repository"]
        ref = img.get("reference", "latest")
        registry = str(img.get("registry", "cgr.dev")).strip().lower()
        allowed_registries = set(settings.trusted_sources) | {"cgr.dev", "registry-1.docker.io", ""}
        if registry not in allowed_registries:
            failures.append(
                {
                    "ecosystem": "oci",
                    "target": f"{registry}/{repo}:{ref}",
                    "status_code": 403,
                    "detail": f"Registry {registry!r} is not in trusted_sources",
                }
            )
            return
        upstream_url = f"https://{registry}" if "." in registry else settings.upstream_chainguard_url
        ns = "chainguard-cache" if registry in {"cgr.dev", ""} else registry.replace(".", "-")
        async with sem:
            try:
                manifest_file, status = await ensure_oci_manifest_cached(
                    repo_path=repo,
                    base_ref=ref,
                    settings=settings,
                    upstream_base_url=settings.upstream_chainguard_url if registry == "cgr.dev" else upstream_url,
                    cache_namespace=ns,
                    app_instance=app_instance,
                )
                sha256 = (
                    manifest_file.with_name(f"{manifest_file.name}.sha256")
                    .read_text(encoding="utf-8")
                    .strip()
                )
                chainguard_results.append(
                    {
                        "image": f"{repo}:{ref}",
                        "cache_status": status,
                        "sha256": sha256,
                        "signed": manifest_file.with_name(f"{manifest_file.name}.asc").exists(),
                    }
                )
            except HTTPException as exc:
                failures.append({"ecosystem": "oci", "target": f"{repo}:{ref}", "status_code": exc.status_code, "detail": exc.detail})
            except Exception as exc:
                failures.append({"ecosystem": "oci", "target": f"{repo}:{ref}", "status_code": 500, "detail": str(exc)})

    async def warm_maven_artifact(coord: str, rel_path: str) -> None:
        async with sem:
            try:
                artifact_file, status = await ensure_maven_artifact_cached(
                    rel_path, settings, app_instance=app_instance
                )
                sha256 = (
                    artifact_file.with_name(f"{artifact_file.name}.sha256")
                    .read_text(encoding="utf-8")
                    .strip()
                )
                spring_boot_results.append(
                    {
                        "coordinate": coord,
                        "artifact": rel_path,
                        "cache_status": status,
                        "sha256": sha256,
                        "signed": artifact_file.with_name(f"{artifact_file.name}.asc").exists(),
                    }
                )
            except HTTPException as exc:
                failures.append({"ecosystem": "maven", "target": rel_path, "status_code": exc.status_code, "detail": exc.detail})
            except Exception as exc:
                failures.append({"ecosystem": "maven", "target": rel_path, "status_code": 500, "detail": str(exc)})

    async def warm_pypi_package(comp: dict[str, Any]) -> None:
        raw_name = comp["name"]
        pinned = comp.get("pinned_version", "")
        async with sem:
            try:
                norm_pkg = normalize_pypi_name(raw_name)
                upstream_urls = [
                    u.strip() for u in settings.upstream_pypi_simple_url.split(",") if u.strip()
                ]
                dists = await fetch_upstream_pypi_distributions(upstream_urls, norm_pkg)
                chosen = select_preferred_distribution(dists, pinned_version=pinned)
                if not chosen:
                    failures.append({"ecosystem": "pypi", "target": raw_name, "status_code": 404, "detail": "No upstream distribution found"})
                    return
                _get_pypi_upstream_map(app_instance).setdefault(norm_pkg, {})[chosen["filename"]] = chosen["url"]
                artifact_file, status = await ensure_pypi_artifact_cached(
                    norm_pkg, chosen["filename"], settings, app_instance=app_instance
                )
                sha256 = (
                    artifact_file.with_name(f"{artifact_file.name}.sha256")
                    .read_text(encoding="utf-8")
                    .strip()
                )
                pypi_results.append(
                    {
                        "package": norm_pkg,
                        "filename": chosen["filename"],
                        "cache_status": status,
                        "sha256": sha256,
                        "signed": artifact_file.with_name(f"{artifact_file.name}.asc").exists(),
                    }
                )
            except HTTPException as exc:
                failures.append({"ecosystem": "pypi", "target": raw_name, "status_code": exc.status_code, "detail": exc.detail})
            except Exception as exc:
                failures.append({"ecosystem": "pypi", "target": raw_name, "status_code": 500, "detail": str(exc)})

    tasks: list[Any] = []
    if "oci" in active_ecosystems:
        for img in catalog.get("chainguard_containers", []):
            tasks.append(warm_oci(img))
    if "maven" in active_ecosystems:
        for comp in catalog.get("spring_boot_maven_components", []):
            coord = f"{comp['groupId']}:{comp['artifactId']}:{comp['version']}"
            for rel_path in comp.get("artifacts", []):
                tasks.append(warm_maven_artifact(coord, rel_path))
    if "pypi" in active_ecosystems:
        for comp in catalog.get("pypi_components", []):
            tasks.append(warm_pypi_package(comp))

    if tasks:
        await asyncio.gather(*tasks)

    logger.info(
        "[CACHE] WARMUP_SUMMARY oci=%d maven=%d pypi=%d failures=%d",
        len(chainguard_results),
        len(spring_boot_results),
        len(pypi_results),
        len(failures),
    )

    return {
        "status": "warmed",
        "source_projects": catalog.get("source_projects", []),
        "chainguard_containers_cached": len(chainguard_results),
        "spring_boot_artifacts_cached": len(spring_boot_results),
        "pypi_artifacts_cached": len(pypi_results),
        "failures_count": len(failures),
        "chainguard_containers": chainguard_results,
        "spring_boot_artifacts": spring_boot_results,
        "pypi_artifacts": pypi_results,
        "failures": failures,
    }


@app.post("/catalog/discover")
async def discover_project_catalog(
    request: Request,
    settings: Annotated[Settings, Depends(get_settings)],
    body: Annotated[DiscoverRequest | None, Body()] = None,
    x_gatekeeper_token: Annotated[str | None, Header()] = None,
) -> dict[str, Any]:
    """Dynamically discover Maven, PyPI, and OCI dependencies from recent local/GitHub projects."""
    require_admin_token(x_gatekeeper_token, settings)

    params = body or DiscoverRequest()
    catalog = await _build_dynamic_catalog(
        settings=settings,
        scan_roots=params.scan_roots,
        include_github=params.include_github,
        github_username=params.github_username,
        max_projects=params.max_projects,
    )

    saved_path = ""
    if params.save_to_catalog:
        saved_path = _save_dynamic_catalog(settings, catalog)

    warmup_summary: dict[str, Any] | None = None
    if params.warm:
        ecosystems = {e.lower() for e in params.ecosystems} if params.ecosystems else None
        warmup_summary = await _execute_catalog_warmup(
            catalog=catalog,
            settings=settings,
            app_instance=request.app,
            ecosystems=ecosystems,
            concurrency=params.concurrency or settings.warmup_concurrency,
        )

    return {
        "status": "discovered",
        "saved_catalog_path": saved_path,
        "source_projects": catalog.get("source_projects", []),
        "counts": {
            "chainguard_containers": len(catalog.get("chainguard_containers", [])),
            "oci_containers": len(catalog.get("oci_containers", [])),
            "maven_components": len(catalog.get("spring_boot_maven_components", [])),
            "pypi_components": len(catalog.get("pypi_components", [])),
        },
        "catalog": catalog,
        "warmup": warmup_summary,
    }


@app.post("/catalog/warm")
async def warm_seed_catalog(
    request: Request,
    settings: Annotated[Settings, Depends(get_settings)],
    body: Annotated[WarmRequest | None, Body()] = None,
    wait: bool | None = None,
    x_gatekeeper_token: Annotated[str | None, Header()] = None,
) -> Any:
    """Warm the Harbor Chainguard, Maven, and PyPI component caches (async via message bus in frontend role)."""
    require_admin_token(x_gatekeeper_token, settings)

    params = body or WarmRequest()
    should_enqueue = wait is False or (wait is None and settings.is_proxy_role)
    if should_enqueue:
        bus = get_job_bus(request.app, settings)
        job = await bus.enqueue("warm", params.model_dump())
        return JSONResponse(status_code=202, content=job)

    if params.discover:
        catalog = await _build_dynamic_catalog(
            settings=settings,
            scan_roots=params.scan_roots,
            include_github=params.include_github,
            github_username=params.github_username,
            max_projects=params.max_projects,
        )
        _save_dynamic_catalog(settings, catalog)
    else:
        cat_path = _active_catalog_path(settings)
        if not cat_path.exists():
            raise HTTPException(
                status_code=404,
                detail=f"Seed catalog file not found: {cat_path}",
            )
        catalog = json.loads(cat_path.read_text(encoding="utf-8"))

    ecosystems = {e.lower() for e in params.ecosystems} if params.ecosystems else None
    return await _execute_catalog_warmup(
        catalog=catalog,
        settings=settings,
        app_instance=request.app,
        ecosystems=ecosystems,
        concurrency=params.concurrency or settings.warmup_concurrency,
    )


@app.get("/catalog/status")
async def get_catalog_cache_status(
    settings: Annotated[Settings, Depends(get_settings)],
) -> dict[str, Any]:
    """Return current cache status for Chainguard containers, Maven, and PyPI components."""
    cat_path = _active_catalog_path(settings)
    if not cat_path.exists():
        return {"chainguard_containers": [], "spring_boot_components": [], "pypi_components": []}

    catalog = json.loads(cat_path.read_text(encoding="utf-8"))
    cg_status: list[dict[str, Any]] = []
    for img in catalog.get("chainguard_containers", []):
        repo = img["repository"]
        ref = img.get("reference", "latest")
        m_file = resolve_safe_relative_path(
            settings.harbor_oci_cache_dir, f"{repo}/manifests/{ref}"
        )
        sig_file = m_file.with_name(f"{m_file.name}.asc")
        cg_status.append(
            {
                "image": f"{repo}:{ref}",
                "cached": m_file.exists(),
                "signature_valid": verify_artifact_signature(
                    m_file, sig_file, settings.gnupghome
                )
                if m_file.exists()
                else False,
            }
        )

    sb_status: list[dict[str, Any]] = []
    for comp in catalog.get("spring_boot_maven_components", []):
        coord = f"{comp['groupId']}:{comp['artifactId']}:{comp['version']}"
        for rel_path in comp.get("artifacts", []):
            a_file = resolve_safe_relative_path(settings.trusted_maven_dir, rel_path)
            sig_file = a_file.with_name(f"{a_file.name}.asc")
            sb_status.append(
                {
                    "coordinate": coord,
                    "artifact": rel_path,
                    "cached": a_file.exists(),
                    "signature_valid": verify_artifact_signature(
                        a_file, sig_file, settings.gnupghome
                    )
                    if a_file.exists()
                    else False,
                }
            )

    pypi_status: list[dict[str, Any]] = []
    for comp in catalog.get("pypi_components", []):
        norm_pkg = normalize_pypi_name(comp["name"])
        pkg_dir = resolve_safe_relative_path(settings.trusted_pypi_dir, norm_pkg)
        cached_files = (
            [
                p
                for p in pkg_dir.iterdir()
                if p.is_file()
                and not p.is_symlink()
                and not p.name.endswith((".asc", ".mldsa65", ".sha256", ".sha384", ".sha512", ".html"))
            ]
            if pkg_dir.exists()
            else []
        )
        sig_valid = any(
            verify_artifact_signature(f, f.with_name(f"{f.name}.asc"), settings.gnupghome)
            for f in cached_files
        )
        pypi_status.append(
            {
                "package": norm_pkg,
                "cached": len(cached_files) > 0,
                "files": [f.name for f in sorted(cached_files)],
                "signature_valid": sig_valid,
            }
        )

    return {
        "chainguard_containers": cg_status,
        "spring_boot_components": sb_status,
        "pypi_components": pypi_status,
    }


_SIDECAR_SUFFIXES = (".asc", ".mldsa65", ".sha256", ".sha384", ".sha512", ".html", ".json", ".xml")


def _classify_vulnerability_status(
    cve_status: str, max_cvss: float, threshold: float
) -> str:
    """Classify per-version vulnerability posture from provenance scan metadata."""
    upper = (cve_status or "").upper()
    if max_cvss >= threshold or "FAIL" in upper or "BLOCKED" in upper or "VULN" in upper:
        return "VULNERABLE"
    if any(tok in upper for tok in ("OK", "CLEAN", "PASS")):
        return "CLEAN"
    return "UNSCANNED"


def _load_latest_provenance_map(provenance_log_path: Path) -> dict[str, dict[str, Any]]:
    """Return latest provenance record keyed by relative artifact path."""
    latest: dict[str, dict[str, Any]] = {}
    if not provenance_log_path.is_file():
        return latest
    for line in provenance_log_path.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        try:
            rec = json.loads(line)
        except json.JSONDecodeError:
            continue
        art = str(rec.get("artifact", ""))
        if art:
            latest[art] = rec
    return latest


def _parse_ecosystem_filter(ecosystem: str | None) -> set[str] | None:
    """Parse a comma-separated ecosystem parameter ('oci,maven,pypi' or 'all')."""
    if not ecosystem:
        return None
    tokens = [t.strip().lower() for t in ecosystem.split(",") if t.strip()]
    if not tokens or "all" in tokens:
        return None
    invalid = [t for t in tokens if t not in {"oci", "maven", "pypi"}]
    if invalid:
        raise HTTPException(
            status_code=400,
            detail=f"Unsupported ecosystem filter: {','.join(invalid)}",
        )
    return set(tokens)


def _parse_component_filter(components: str | None) -> list[str]:
    """Parse a comma-separated component name filter."""
    if not components:
        return []
    return [c.strip().lower() for c in components.split(",") if c.strip()]


def _matches_component_filter(component_name: str, filters: list[str]) -> bool:
    if not filters:
        return True
    low = component_name.lower()
    return any(f in low for f in filters)


def _build_component_history(
    components: list[dict[str, Any]],
    quarantined: list[dict[str, Any]],
    provenance_log_path: Path,
    latest_tags: dict[str, dict[str, Any]],
    eco_filters: set[str] | None = None,
    comp_filters: list[str] | None = None,
) -> list[dict[str, Any]]:
    """Build per-component caching history showing active 'latest', older cached, quarantined, and historical versions."""
    grouped: dict[tuple[str, str], dict[str, Any]] = {}
    c_filters = comp_filters or []

    def _bucket(eco: str, comp: str) -> dict[str, Any]:
        key = (eco, comp)
        if key not in grouped:
            tag_entry = latest_tags.get(f"{eco}:{comp}", {})
            grouped[key] = {
                "ecosystem": eco,
                "component": comp,
                "serving_latest_version": tag_entry.get("latest_version", ""),
                "versions": [],
            }
        return grouped[key]

    seen_entries: dict[tuple[str, str, str, str], dict[str, Any]] = {}
    _vuln_rank = {"VULNERABLE": 3, "UNSCANNED": 2, "CLEAN": 1}

    for item in components:
        eco = str(item.get("ecosystem", ""))
        comp = str(item.get("component", ""))
        if (eco_filters and eco not in eco_filters) or not _matches_component_filter(comp, c_filters):
            continue
        ver = str(item.get("version", ""))
        tags = list(item.get("tags") or [])
        state = "SERVING_LATEST" if "latest" in tags else "CACHED"
        bucket = _bucket(eco, comp)
        if state == "SERVING_LATEST" and not bucket["serving_latest_version"]:
            bucket["serving_latest_version"] = ver

        entry_key = (eco, comp, ver, state)
        v_status = str(item.get("vulnerability_status", "UNSCANNED"))
        v_cvss = float(item.get("max_cvss", 0.0) or 0.0)
        v_cves = list(item.get("cve_ids") or [])
        v_ts = str(item.get("last_scanned_at", ""))

        if entry_key in seen_entries:
            existing = seen_entries[entry_key]
            existing["max_cvss"] = max(float(existing.get("max_cvss", 0.0) or 0.0), v_cvss)
            existing["cve_ids"] = sorted(set(existing.get("cve_ids") or []) | set(v_cves))
            if _vuln_rank.get(v_status, 0) > _vuln_rank.get(str(existing.get("vulnerability_status", "")), 0):
                existing["vulnerability_status"] = v_status
            if v_ts and v_ts > str(existing.get("timestamp", "")):
                existing["timestamp"] = v_ts
            continue

        entry = {
            "version": ver,
            "state": state,
            "tags": tags,
            "vulnerability_status": v_status,
            "max_cvss": v_cvss,
            "cve_ids": v_cves,
            "timestamp": v_ts,
            "artifact": item.get("artifact", ""),
        }
        bucket["versions"].append(entry)
        seen_entries[entry_key] = entry

    for q in quarantined:
        eco = str(q.get("ecosystem", ""))
        comp = str(q.get("component", ""))
        if (eco_filters and eco not in eco_filters) or not _matches_component_filter(comp, c_filters):
            continue
        ver = str(q.get("version", ""))
        entry_key = (eco, comp, ver, "QUARANTINED")
        q_cvss = float(q.get("max_cvss", 0.0) or 0.0)
        q_cves = list(q.get("cve_ids") or [])
        q_ts = str(q.get("quarantined_at", ""))

        if entry_key in seen_entries:
            existing = seen_entries[entry_key]
            existing["max_cvss"] = max(float(existing.get("max_cvss", 0.0) or 0.0), q_cvss)
            existing["cve_ids"] = sorted(set(existing.get("cve_ids") or []) | set(q_cves))
            if q_ts and q_ts > str(existing.get("timestamp", "")):
                existing["timestamp"] = q_ts
            continue

        bucket = _bucket(eco, comp)
        entry = {
            "version": ver,
            "state": "QUARANTINED",
            "tags": [],
            "vulnerability_status": "VULNERABLE",
            "max_cvss": q_cvss,
            "cve_ids": q_cves,
            "superseded_by": q.get("superseded_by", ""),
            "timestamp": q_ts,
            "artifact": q.get("artifact", ""),
        }
        bucket["versions"].append(entry)
        seen_entries[entry_key] = entry

    seen_keys = set(seen_entries.keys())

    if provenance_log_path.is_file():
        for line in provenance_log_path.read_text(encoding="utf-8").splitlines():
            if not line.strip():
                continue
            try:
                rec = json.loads(line)
            except json.JSONDecodeError:
                continue
            raw_eco = str(rec.get("ecosystem", ""))
            eco = "oci" if raw_eco == "oci-harbor" else raw_eco
            art = str(rec.get("artifact", ""))
            if eco == "oci" and "/manifests/" in art:
                comp_part, _, ver = art.partition("/manifests/")
                comp = comp_part.split("/", 1)[-1] if "/" in comp_part else comp_part
            else:
                comp, ver = extract_package_coordinates(eco, art)
            comp = comp or art
            ver = ver or "unknown"
            if (eco_filters and eco not in eco_filters) or not _matches_component_filter(comp, c_filters):
                continue
            if any(
                (eco, comp, ver, st) in seen_keys
                for st in ("SERVING_LATEST", "CACHED", "QUARANTINED", "HISTORICAL")
            ):
                continue
            bucket = _bucket(eco, comp)
            bucket["versions"].append(
                {
                    "version": ver,
                    "state": "HISTORICAL",
                    "tags": [],
                    "vulnerability_status": "CLEAN",
                    "max_cvss": rec.get("max_cvss", 0.0),
                    "cve_ids": rec.get("cve_ids", []),
                    "timestamp": rec.get("timestamp", ""),
                    "artifact": art,
                }
            )
            seen_keys.add((eco, comp, ver, "HISTORICAL"))

    for bucket in grouped.values():
        bucket["versions"].sort(
            key=lambda v: (
                1 if v["state"] == "SERVING_LATEST" else 0,
                version_sort_key(str(v["version"])),
            ),
            reverse=True,
        )
        if not bucket["serving_latest_version"]:
            clean_vers = [v for v in bucket["versions"] if v["state"] in ("SERVING_LATEST", "CACHED")]
            if clean_vers:
                bucket["serving_latest_version"] = clean_vers[0]["version"]

    return sorted(grouped.values(), key=lambda b: (b["ecosystem"], b["component"]))


@app.get("/catalog/vulnerabilities")
async def get_catalog_vulnerabilities(
    settings: Annotated[Settings, Depends(get_settings)],
    ecosystem: str | None = None,
    components: str | None = None,
    verify_signatures: bool = False,
) -> dict[str, Any]:
    """Return all cached components on disk with per-version signature, CVE status, and caching history."""
    eco_filters = _parse_ecosystem_filter(ecosystem)
    comp_filters = _parse_component_filter(components)
    provenance_map = _load_latest_provenance_map(settings.provenance_log_path)
    latest_tags = load_latest_tags(settings)
    quarantined = load_quarantined_components(settings.quarantine_dir)
    if eco_filters:
        quarantined = [q for q in quarantined if q.get("ecosystem") in eco_filters]
    if comp_filters:
        quarantined = [
            q for q in quarantined if _matches_component_filter(str(q.get("component", "")), comp_filters)
        ]
    cached_components: list[dict[str, Any]] = []

    # 1. OCI / Harbor proxy cache (all namespaces under harbor/registry)
    registry_root = settings.oss_data_root / "harbor" / "registry"
    if registry_root.is_dir():
        for ns_dir in sorted(registry_root.iterdir()):
            if not ns_dir.is_dir() or ns_dir.is_symlink():
                continue
            ns = ns_dir.name
            for path in sorted(ns_dir.rglob("*")):
                if (
                    not path.is_file()
                    or path.is_symlink()
                    or path.name.endswith(_SIDECAR_SUFFIXES)
                    or "/manifests/" not in path.as_posix()
                ):
                    continue
                rel = path.relative_to(ns_dir).as_posix()
                repo_part, _, tag_part = rel.partition("/manifests/")
                prov = provenance_map.get(f"{ns}/{rel}") or provenance_map.get(rel) or {}
                cve_status = str(prov.get("cve_status", "UNKNOWN"))
                max_cvss = float(prov.get("max_cvss", 0.0) or 0.0)
                cve_ids = list(prov.get("cve_ids") or [])
                tag_entry = latest_tags.get(f"oci:{repo_part}", {})
                comp_tags = ["latest"] if (tag_part == "latest" or tag_entry.get("latest_version") == (tag_part or "latest")) else []
                crypto_posture = extract_cbom_risk_summary(path.with_name(f"{path.name}.cbom.cdx.json"))
                cached_components.append(
                    {
                        "ecosystem": "oci",
                        "namespace": ns,
                        "component": repo_part,
                        "version": tag_part or "latest",
                        "artifact": rel,
                        "tags": comp_tags,
                        "signature_valid": (
                            verify_artifact_signature(
                                path, path.with_name(f"{path.name}.asc"), settings.gnupghome
                            )
                            if verify_signatures
                            else path.with_name(f"{path.name}.asc").is_file()
                        ),
                        "pqc_signed": path.with_name(f"{path.name}.mldsa65").is_file(),
                        "clamav_status": str(prov.get("clamav_status", "UNKNOWN")),
                        "cve_status": cve_status,
                        "max_cvss": max_cvss,
                        "cve_ids": cve_ids,
                        "vulnerability_status": _classify_vulnerability_status(
                            cve_status, max_cvss, settings.cvss_fail_threshold
                        ),
                        "crypto_posture": crypto_posture,
                        "last_scanned_at": str(prov.get("timestamp", "")),
                    }
                )

    # 2. Trusted Maven & PyPI caches
    for eco, root_dir in (("maven", settings.trusted_maven_dir), ("pypi", settings.trusted_pypi_dir)):
        if not root_dir.is_dir():
            continue
        for path in sorted(root_dir.rglob("*")):
            if (
                not path.is_file()
                or path.is_symlink()
                or path.name.endswith(_SIDECAR_SUFFIXES)
            ):
                continue
            rel = path.relative_to(root_dir).as_posix()
            pkg_name, pkg_version = extract_package_coordinates(eco, rel)
            prov = provenance_map.get(rel) or {}
            cve_status = str(prov.get("cve_status", "UNKNOWN"))
            max_cvss = float(prov.get("max_cvss", 0.0) or 0.0)
            cve_ids = list(prov.get("cve_ids") or [])
            tag_entry = latest_tags.get(f"{eco}:{pkg_name or rel}", {})
            comp_tags = ["latest"] if tag_entry.get("latest_version") == (pkg_version or "unknown") else []
            crypto_posture = extract_cbom_risk_summary(path.with_name(f"{path.name}.cbom.cdx.json"))
            cached_components.append(
                {
                    "ecosystem": eco,
                    "component": pkg_name or rel,
                    "version": pkg_version or "unknown",
                    "artifact": rel,
                    "tags": comp_tags,
                    "signature_valid": (
                        verify_artifact_signature(
                            path, path.with_name(f"{path.name}.asc"), settings.gnupghome
                        )
                        if verify_signatures
                        else path.with_name(f"{path.name}.asc").is_file()
                    ),
                    "pqc_signed": path.with_name(f"{path.name}.mldsa65").is_file(),
                    "clamav_status": str(prov.get("clamav_status", "UNKNOWN")),
                    "cve_status": cve_status,
                    "max_cvss": max_cvss,
                    "cve_ids": cve_ids,
                    "vulnerability_status": _classify_vulnerability_status(
                        cve_status, max_cvss, settings.cvss_fail_threshold
                    ),
                    "crypto_posture": crypto_posture,
                    "last_scanned_at": str(prov.get("timestamp", "")),
                }
            )

    if eco_filters:
        cached_components = [c for c in cached_components if c.get("ecosystem") in eco_filters]
    if comp_filters:
        cached_components = [
            c
            for c in cached_components
            if _matches_component_filter(str(c.get("component", "")), comp_filters)
        ]

    history = _build_component_history(
        components=cached_components,
        quarantined=quarantined,
        provenance_log_path=settings.provenance_log_path,
        latest_tags=latest_tags,
        eco_filters=eco_filters,
        comp_filters=comp_filters,
    )

    summary = {
        "total": len(cached_components),
        "clean": sum(1 for c in cached_components if c["vulnerability_status"] == "CLEAN"),
        "vulnerable": sum(1 for c in cached_components if c["vulnerability_status"] == "VULNERABLE"),
        "unscanned": sum(1 for c in cached_components if c["vulnerability_status"] == "UNSCANNED"),
        "quarantined": len(quarantined),
        "crypto_active_risk_components": sum(
            1 for c in cached_components if (c.get("crypto_posture") or {}).get("active_risk_count", 0) > 0
        ),
        "crypto_passive_risk_components": sum(
            1 for c in cached_components if (c.get("crypto_posture") or {}).get("passive_risk_count", 0) > 0
        ),
        "cert_expired_components": sum(
            1 for c in cached_components if (c.get("crypto_posture") or {}).get("cert_expired", 0) > 0
        ),
        "cert_sha1_root_components": sum(
            1 for c in cached_components if (c.get("crypto_posture") or {}).get("cert_sha1_roots", 0) > 0
        ),
        "pqc_compiled_unused_components": sum(
            1
            for c in cached_components
            if (c.get("crypto_posture") or {}).get("pqc_adoption_status") == "PQC_COMPILED_BUT_UNUSED"
        ),
        "manifest_only_uninspected": sum(
            1
            for c in cached_components
            if (c.get("crypto_posture") or {}).get("scan_status") == "MANIFEST_ONLY_UNINSPECTED"
        ),
    }
    return {
        "cvss_fail_threshold": settings.cvss_fail_threshold,
        "ecosystem_filter": ",".join(sorted(eco_filters)) if eco_filters else "all",
        "component_filter": ",".join(comp_filters) if comp_filters else "all",
        "summary": summary,
        "components": cached_components,
        "quarantined": quarantined,
        "latest_tags": latest_tags,
        "history": history,
    }


@app.get("/catalog/crypto-risk")
async def get_catalog_crypto_risk(
    settings: Annotated[Settings, Depends(get_settings)],
    ecosystem: str | None = None,
    components: str | None = None,
    min_risk_level: str | None = None,
    only_active_risks: bool = False,
    only_pqc_unused: bool = False,
) -> dict[str, Any]:
    """Return active vs. passive cryptographic risks, cert hygiene, and PQC compiled-vs-coding posture."""
    vuln_data = await get_catalog_vulnerabilities(
        settings=settings,
        ecosystem=ecosystem,
        components=components,
        verify_signatures=False,
    )
    min_rank = RISK_LEVEL_ORDER.get(str(min_risk_level or "").upper(), 0)
    entries: list[dict[str, Any]] = []
    for comp in vuln_data["components"]:
        posture = comp.get("crypto_posture") or {}
        if min_rank and RISK_LEVEL_ORDER.get(str(posture.get("risk_level", "NONE")).upper(), 0) < min_rank:
            continue
        if only_active_risks and posture.get("active_risk_count", 0) <= 0:
            continue
        if only_pqc_unused and posture.get("pqc_adoption_status") != "PQC_COMPILED_BUT_UNUSED":
            continue
        entries.append(
            {
                "ecosystem": comp["ecosystem"],
                "namespace": comp.get("namespace", ""),
                "component": comp["component"],
                "version": comp["version"],
                "artifact": comp["artifact"],
                "crypto_posture": posture,
            }
        )

    return {
        "ecosystem_filter": vuln_data["ecosystem_filter"],
        "component_filter": vuln_data["component_filter"],
        "count": len(entries),
        "summary": vuln_data["summary"],
        "components": entries,
    }


@app.get("/catalog/advisories")
async def get_catalog_advisories(
    settings: Annotated[Settings, Depends(get_settings)],
    ecosystem: str | None = None,
    component: str | None = None,
    min_cvss: float = 0.0,
    since_hours: int | None = None,
    limit: int = 100,
) -> dict[str, Any]:
    """Return enriched, filterable advisories for components that became vulnerable or quarantined."""
    vuln_data = await get_catalog_vulnerabilities(
        settings=settings,
        ecosystem=ecosystem,
        components=component,
        verify_signatures=False,
    )
    advisories = build_vulnerability_advisories(
        quarantined=vuln_data["quarantined"],
        vulnerable_components=vuln_data["components"],
        ecosystem=ecosystem,
        component_filter=component,
        min_cvss=min_cvss,
        since_hours=since_hours,
        limit=limit,
    )
    return {
        "cvss_fail_threshold": settings.cvss_fail_threshold,
        "count": len(advisories),
        "summary": vuln_data["summary"],
        "advisories": advisories,
    }


@app.get("/catalog/advisories.rss")
async def get_catalog_advisories_rss(
    request: Request,
    settings: Annotated[Settings, Depends(get_settings)],
    ecosystem: str | None = None,
    component: str | None = None,
    min_cvss: float = 0.0,
    limit: int = 100,
) -> PlainTextResponse:
    """Subscribe to newly vulnerable and quarantined OSS components via RSS 2.0."""
    vuln_data = await get_catalog_vulnerabilities(
        settings=settings,
        ecosystem=ecosystem,
        components=component,
        verify_signatures=False,
    )
    advisories = build_vulnerability_advisories(
        quarantined=vuln_data["quarantined"],
        vulnerable_components=vuln_data["components"],
        ecosystem=ecosystem,
        component_filter=component,
        min_cvss=min_cvss,
        limit=limit,
    )
    rss_xml = render_advisories_rss(advisories, base_url=str(request.base_url).rstrip("/"))
    return PlainTextResponse(content=rss_xml, media_type="application/rss+xml; charset=utf-8")


@app.get("/catalog/advisories/dashboard", response_class=HTMLResponse)
async def get_catalog_advisories_dashboard(
    settings: Annotated[Settings, Depends(get_settings)],
    ecosystem: str | None = None,
    component: str | None = None,
    min_cvss: float = 0.0,
) -> HTMLResponse:
    """Browser-friendly Security Advisory Center dashboard for vulnerable and quarantined components."""
    vuln_data = await get_catalog_vulnerabilities(
        settings=settings,
        ecosystem=ecosystem,
        components=component,
        verify_signatures=False,
    )
    advisories = build_vulnerability_advisories(
        quarantined=vuln_data["quarantined"],
        vulnerable_components=vuln_data["components"],
        ecosystem=ecosystem,
        component_filter=component,
        min_cvss=min_cvss,
        limit=200,
    )
    page = render_advisories_dashboard_html(
        advisories=advisories,
        summary=vuln_data["summary"],
        cvss_threshold=settings.cvss_fail_threshold,
    )
    return HTMLResponse(content=page)


async def _try_upgrade_component(
    ecosystem: str,
    component: str,
    vulnerable_version: str,
    rel_path: str,
    settings: Settings,
    app_instance: FastAPI,
) -> dict[str, str] | None:
    """Fetch the newest clean upstream version and tag it 'latest'."""
    if ecosystem == "pypi":
        upstream_urls = [u.strip() for u in settings.upstream_pypi_simple_url.split(",") if u.strip()]
        dists = await fetch_upstream_pypi_distributions(upstream_urls, component)
        enriched: list[tuple[str, dict[str, str]]] = []
        for d in dists:
            fname = d.get("filename", "")
            ver = d.get("version") or extract_package_coordinates("pypi", f"{component}/{fname}")[1]
            if ver and ver != vulnerable_version:
                enriched.append((ver, d))
        enriched.sort(key=lambda pair: version_sort_key(pair[0]), reverse=True)
        seen_versions: set[str] = set()
        for ver, dist in enriched:
            if ver in seen_versions:
                continue
            seen_versions.add(ver)
            _get_pypi_upstream_map(app_instance).setdefault(component, {})[dist["filename"]] = dist["url"]
            try:
                await ensure_pypi_artifact_cached(component, dist["filename"], settings, app_instance=app_instance)
                update_latest_tag(settings, "pypi", component, ver, f"{component}/{dist['filename']}")
                logger.info(
                    "[CACHE] LATEST_TAG_UPDATED ecosystem=pypi component=%s version=%s superseded=%s",
                    component,
                    ver,
                    vulnerable_version,
                )
                return {"version": ver, "artifact": f"{component}/{dist['filename']}"}
            except HTTPException:
                continue
        return None

    if ecosystem == "maven" and ":" in component:
        group_id, artifact_id = component.split(":", 1)
        upstream_urls = [u.strip() for u in settings.upstream_maven_url.split(",") if u.strip()]
        versions = await fetch_upstream_maven_versions(upstream_urls, group_id, artifact_id)
        ext = ".pom" if rel_path.endswith(".pom") else ".jar"
        group_path = group_id.replace(".", "/")
        for ver in versions:
            if ver == vulnerable_version:
                continue
            candidate_rel = f"{group_path}/{artifact_id}/{ver}/{artifact_id}-{ver}{ext}"
            try:
                await ensure_maven_artifact_cached(candidate_rel, settings, app_instance=app_instance)
                update_latest_tag(settings, "maven", component, ver, candidate_rel)
                logger.info(
                    "[CACHE] LATEST_TAG_UPDATED ecosystem=maven component=%s version=%s superseded=%s",
                    component,
                    ver,
                    vulnerable_version,
                )
                return {"version": ver, "artifact": candidate_rel}
            except HTTPException:
                continue
        return None

    if ecosystem == "oci":
        try:
            await ensure_oci_manifest_cached(
                repo_path=component,
                base_ref="latest",
                settings=settings,
                app_instance=app_instance,
            )
            update_latest_tag(settings, "oci", component, "latest", f"chainguard-cache/{component}/manifests/latest")
            return {"version": "latest", "artifact": f"{component}/manifests/latest"}
        except HTTPException:
            return None

    return None


async def remediate_vulnerable_components(
    settings: Settings,
    app_instance: FastAPI,
    ecosystems: set[str] | None = None,
    comp_filters: list[str] | None = None,
    concurrency: int | None = None,
    only_unscanned: bool = False,
) -> dict[str, Any]:
    """Rescan cached artifacts concurrently for newly published CVEs, quarantine vulnerable versions, and fetch clean 'latest'."""
    import app.scanner as scanner_mod

    active_ecosystems = ecosystems or {"oci", "maven", "pypi"}
    c_filters = comp_filters or []
    prov_index = _load_latest_provenance_map(settings.provenance_log_path)
    sem = asyncio.Semaphore(max(1, concurrency or settings.warmup_concurrency))
    scanned = 0
    clean_count = 0
    quarantined_items: list[dict[str, Any]] = []
    upgraded_items: list[dict[str, Any]] = []
    failed_upgrades: list[dict[str, Any]] = []

    targets: list[tuple[str, Path, Path, str, str, str]] = []
    if "oci" in active_ecosystems:
        registry_root = settings.oss_data_root / "harbor" / "registry"
        if registry_root.is_dir():
            for ns_dir in sorted(registry_root.iterdir()):
                if not ns_dir.is_dir() or ns_dir.is_symlink():
                    continue
                for path in sorted(ns_dir.rglob("*")):
                    if (
                        not path.is_file()
                        or path.is_symlink()
                        or path.name.endswith(_SIDECAR_SUFFIXES)
                        or "/manifests/" not in path.as_posix()
                    ):
                        continue
                    rel = path.relative_to(ns_dir).as_posix()
                    repo_part, _, tag_part = rel.partition("/manifests/")
                    targets.append(("oci", ns_dir, path, rel, repo_part, tag_part or "latest"))

    for eco, root_dir in (("maven", settings.trusted_maven_dir), ("pypi", settings.trusted_pypi_dir)):
        if eco not in active_ecosystems or not root_dir.is_dir():
            continue
        for path in sorted(root_dir.rglob("*")):
            if not path.is_file() or path.is_symlink() or path.name.endswith(_SIDECAR_SUFFIXES):
                continue
            rel = path.relative_to(root_dir).as_posix()
            pkg_name, pkg_version = extract_package_coordinates(eco, rel)
            targets.append((eco, root_dir, path, rel, pkg_name or rel, pkg_version or "unknown"))

    async def _process_target(target: tuple[str, Path, Path, str, str, str]) -> None:
        nonlocal scanned, clean_count
        eco, root_dir, path, rel, component, version = target
        if not path.exists() or not _matches_component_filter(component, c_filters):
            return
        prov_key = f"chainguard-cache/{rel}" if eco == "oci" else rel
        prov_rec = prov_index.get(prov_key) or prov_index.get(rel) or {}
        existing_cve_status = str(prov_rec.get("cve_status", "")).strip()
        existing_max_cvss = float(prov_rec.get("max_cvss", 0.0) or 0.0)
        is_unscanned = (
            _classify_vulnerability_status(
                existing_cve_status, existing_max_cvss, settings.cvss_fail_threshold
            )
            == "UNSCANNED"
        )
        if only_unscanned and not is_unscanned:
            return
        async with sem:
            scanned += 1
            mode = (settings.cve_scanner_mode or "auto").lower()
            max_cvss = 0.0
            cve_ids: list[str] = []
            cve_status = "OSV_SKIPPED"
            if mode in {"auto", "osv", "both"} and component and version not in {"", "unknown", "latest"}:
                _, max_cvss, cve_ids, cve_status = await scanner_mod.query_osv_vulnerabilities(
                    eco, component, version
                )
            if mode in {"trivy", "both"}:
                _, t_cvss, t_ids, t_status = await scanner_mod.scan_with_trivy(path)
                if t_cvss > max_cvss:
                    max_cvss = t_cvss
                cve_ids = sorted(set(cve_ids + t_ids))
                cve_status = f"{cve_status}+{t_status}"

            if max_cvss < settings.cvss_fail_threshold:
                clean_count += 1
                if is_unscanned:
                    digests = compute_digests(path)
                    signer_client = get_signer_client(app_instance, settings)
                    cve_msg = f"CLEAN (max CVSS {max_cvss:.1f} < {settings.cvss_fail_threshold:.1f}) [{cve_status}]"
                    pqc_file = f"{prov_key}.mldsa65" if path.with_name(f"{path.name}.mldsa65").exists() else ""
                    if signer_client is not None:
                        rec = await signer_client.attest_provenance(
                            {
                                "ecosystem": eco,
                                "artifact_rel_path": prov_key,
                                "sha256": digests.sha256,
                                "sha384": digests.sha384,
                                "sha512": digests.sha512,
                                "clamav_status": str(prov_rec.get("clamav_status") or "RESCAN_CLEAN"),
                                "cve_status": cve_msg,
                                "signature_file": f"{prov_key}.asc",
                                "signature_file_mldsa": pqc_file,
                                "max_cvss": max_cvss,
                                "cve_ids": cve_ids,
                                "write_log": False,
                            }
                        )
                        _append_signed_provenance_record(settings.provenance_log_path, rec)
                    else:
                        append_provenance_record(
                            provenance_log_path=settings.provenance_log_path,
                            ecosystem=eco,
                            artifact_rel_path=prov_key,
                            sha256=digests.sha256,
                            sha384=digests.sha384,
                            sha512=digests.sha512,
                            clamav_status=str(prov_rec.get("clamav_status") or "RESCAN_CLEAN"),
                            cve_status=cve_msg,
                            signature_file=f"{prov_key}.asc",
                            signature_file_mldsa=pqc_file,
                            hmac_key=_get_provenance_hmac_key(settings),
                            max_cvss=max_cvss,
                            cve_ids=cve_ids,
                        )
                return

            upgrade = await _try_upgrade_component(
                ecosystem=eco,
                component=component,
                vulnerable_version=version,
                rel_path=rel,
                settings=settings,
                app_instance=app_instance,
            )
            superseded_by = upgrade["version"] if upgrade else ""
            if upgrade:
                upgraded_items.append(
                    {
                        "ecosystem": eco,
                        "component": component,
                        "previous_version": version,
                        "latest_version": upgrade["version"],
                        "artifact": upgrade["artifact"],
                    }
                )
                append_activity_event(
                    settings.activity_log_path,
                    source="remediation",
                    event="LATEST_TAG_UPDATED",
                    ecosystem=eco,
                    component=component,
                    version=upgrade["version"],
                    details=f"superseded={version}",
                )
            else:
                failed_upgrades.append({"ecosystem": eco, "component": component, "version": version})

            quarantine_artifact_with_sidecars(
                artifact_path=path,
                root_dir=root_dir,
                quarantine_root=settings.quarantine_dir,
                ecosystem=eco,
                component=component,
                version=version,
                max_cvss=max_cvss,
                cve_ids=cve_ids,
                cve_status=cve_status,
                superseded_by=superseded_by,
            )
            logger.warning(
                "[CACHE] QUARANTINED ecosystem=%s component=%s version=%s max_cvss=%.1f cves=%s superseded_by=%s",
                eco,
                component,
                version,
                max_cvss,
                ",".join(cve_ids) if cve_ids else "none",
                superseded_by or "none",
            )
            append_activity_event(
                settings.activity_log_path,
                source="remediation",
                event="QUARANTINED",
                ecosystem=eco,
                component=component,
                version=version,
                details=f"max_cvss={max_cvss:.1f} cves={','.join(cve_ids) if cve_ids else 'none'} superseded_by={superseded_by or 'none'}",
            )
            quarantined_items.append(
                {
                    "ecosystem": eco,
                    "component": component,
                    "version": version,
                    "max_cvss": max_cvss,
                    "cve_ids": cve_ids,
                    "superseded_by": superseded_by,
                }
            )

    if targets:
        await asyncio.gather(*(_process_target(t) for t in targets))

    alert_summary = await dispatch_vulnerability_alerts(settings, quarantined_items)

    return {
        "status": "remediated",
        "ecosystems": sorted(active_ecosystems),
        "scanned": scanned,
        "clean_count": clean_count,
        "quarantined_count": len(quarantined_items),
        "upgraded_count": len(upgraded_items),
        "quarantined": quarantined_items,
        "upgraded": upgraded_items,
        "failed_upgrades": failed_upgrades,
        "latest_tags": load_latest_tags(settings),
        "alerts": alert_summary,
    }


@app.post("/catalog/remediate")
async def remediate_catalog_endpoint(
    request: Request,
    settings: Annotated[Settings, Depends(get_settings)],
    ecosystem: str | None = None,
    components: str | None = None,
    concurrency: int | None = None,
    only_unscanned: bool = False,
    wait: bool | None = None,
    x_gatekeeper_token: Annotated[str | None, Header()] = None,
) -> Any:
    """Rescan cached components and upgrade vulnerable versions to clean 'latest' (async via bus in frontend role)."""
    require_admin_token(x_gatekeeper_token, settings)
    should_enqueue = wait is False or (wait is None and settings.is_proxy_role)
    if should_enqueue:
        bus = get_job_bus(request.app, settings)
        job = await bus.enqueue(
            "remediate",
            {
                "ecosystem": ecosystem,
                "components": components,
                "concurrency": concurrency,
                "only_unscanned": only_unscanned,
            },
        )
        return JSONResponse(status_code=202, content=job)

    ecosystems = _parse_ecosystem_filter(ecosystem)
    comp_filters = _parse_component_filter(components)
    res = await remediate_vulnerable_components(
        settings=settings,
        app_instance=request.app,
        ecosystems=ecosystems,
        comp_filters=comp_filters,
        concurrency=concurrency,
        only_unscanned=only_unscanned,
    )
    append_activity_event(
        settings.activity_log_path,
        source="api",
        event="MANUAL_UNSCANNED_SCAN" if only_unscanned else "MANUAL_REMEDIATE",
        ecosystem=ecosystem or "all",
        details=(
            f"scanned={res['scanned']} clean={res['clean_count']} "
            f"quarantined={res['quarantined_count']} upgraded={res['upgraded_count']}"
        ),
    )
    return res


@app.get("/catalog/retention")
async def get_catalog_retention_endpoint(
    settings: Annotated[Settings, Depends(get_settings)],
) -> dict[str, Any]:
    """Return disk runway, cache growth rate, and components approaching/past the unused TTL."""
    return build_cache_retention_report(settings)


@app.post("/catalog/gc")
async def gc_catalog_endpoint(
    request: Request,
    settings: Annotated[Settings, Depends(get_settings)],
    ecosystem: str | None = None,
    components: str | None = None,
    keep_versions: int | None = None,
    max_unused_days: int | None = None,
    dry_run: bool = False,
    wait: bool | None = None,
    x_gatekeeper_token: Annotated[str | None, Header()] = None,
) -> Any:
    """Garbage-collect cached versions unused for > max_unused_days (default 90d), or optional keep_versions."""
    require_admin_token(x_gatekeeper_token, settings)
    should_enqueue = wait is False or (wait is None and settings.is_proxy_role)
    if should_enqueue:
        bus = get_job_bus(request.app, settings)
        job = await bus.enqueue(
            "gc",
            {
                "ecosystem": ecosystem,
                "components": components,
                "keep_versions": keep_versions,
                "max_unused_days": max_unused_days,
                "dry_run": dry_run,
            },
        )
        return JSONResponse(status_code=202, content=job)

    gc_res = gc_old_component_versions(
        settings=settings,
        keep_versions=keep_versions,
        max_unused_days=max_unused_days,
        ecosystems=_parse_ecosystem_filter(ecosystem),
        comp_filters=_parse_component_filter(components),
        dry_run=dry_run,
    )
    append_activity_event(
        settings.activity_log_path,
        source="api",
        event="MANUAL_GC",
        ecosystem=ecosystem or "all",
        details=(
            f"policy={gc_res['policy']} removed_versions={gc_res['removed_count']} "
            f"files_removed={gc_res['files_removed_total']} ttl_days={gc_res['max_unused_days']} dry_run={dry_run}"
        ),
    )
    return gc_res


@app.get("/jobs")
async def list_engine_jobs(
    request: Request,
    settings: Annotated[Settings, Depends(get_settings)],
    limit: int = 50,
    x_gatekeeper_token: Annotated[str | None, Header()] = None,
) -> dict[str, Any]:
    """List recent background engine jobs from the message bus."""
    require_admin_token(x_gatekeeper_token, settings)
    bus = get_job_bus(request.app, settings)
    jobs = await bus.list_jobs(limit=max(1, min(limit, 200)))
    return {"count": len(jobs), "bus_backend": bus.backend_name, "jobs": jobs}


@app.get("/jobs/{job_id}")
async def get_engine_job(
    job_id: str,
    request: Request,
    settings: Annotated[Settings, Depends(get_settings)],
    x_gatekeeper_token: Annotated[str | None, Header()] = None,
) -> dict[str, Any]:
    """Fetch status and result for a specific background engine job."""
    require_admin_token(x_gatekeeper_token, settings)
    bus = get_job_bus(request.app, settings)
    job = await bus.get_job(job_id)
    if job is None:
        raise HTTPException(status_code=404, detail=f"Job not found: {job_id}")
    return job


@app.api_route("/keys/trusted-oss-pubkey.asc", methods=["GET", "HEAD"], response_class=PlainTextResponse)
async def get_public_gpg_key(
    settings: Annotated[Settings, Depends(get_settings)],
) -> str:
    """Return the ASCII-armored Trusted OSS GPG Public Key for client signature verification."""
    pubkey = initialize_storage_and_keys(settings)
    return pubkey.read_text(encoding="utf-8")


@app.api_route("/keys/trusted-oss-mldsa65.pub", methods=["GET", "HEAD"], response_class=PlainTextResponse)
async def get_public_mldsa65_key(
    settings: Annotated[Settings, Depends(get_settings)],
) -> str:
    """Return the ASCII-armored Trusted OSS NIST FIPS 204 ML-DSA-65 Public Key."""
    initialize_storage_and_keys(settings)
    if not settings.mldsa_public_key_path.exists():
        raise HTTPException(status_code=404, detail="ML-DSA-65 public key not initialized")
    return settings.mldsa_public_key_path.read_text(encoding="utf-8")


@app.api_route("/keys/trusted-oss-mldsa65.fingerprint", methods=["GET", "HEAD"], response_class=PlainTextResponse)
async def get_mldsa65_fingerprint(
    settings: Annotated[Settings, Depends(get_settings)],
) -> str:
    """Return SHA-256 and SHA-384 fingerprints for the ML-DSA-65 Public Key."""
    initialize_storage_and_keys(settings)
    fp_file = settings.public_keys_dir / "trusted-oss-mldsa65.fingerprint"
    if not fp_file.exists():
        raise HTTPException(status_code=404, detail="ML-DSA-65 fingerprint not initialized")
    return fp_file.read_text(encoding="utf-8")


@app.get("/audit/provenance")
async def get_provenance_log(
    settings: Annotated[Settings, Depends(get_settings)],
    limit: int = 500,
    offset: int = 0,
) -> dict[str, Any]:
    """Return paginated cryptographic provenance attestations."""
    safe_limit = max(1, min(limit, 2000))
    safe_offset = max(0, offset)
    records: list[dict[str, Any]] = []
    if settings.provenance_log_path.exists():
        with settings.provenance_log_path.open("r", encoding="utf-8") as fh:
            for line in fh:
                if line.strip():
                    records.append(json.loads(line))
    total = len(records)
    sliced = records[safe_offset : safe_offset + safe_limit]
    return {"count": len(sliced), "total": total, "offset": safe_offset, "limit": safe_limit, "records": sliced}


@app.get("/audit/activity")
async def get_activity_log(
    settings: Annotated[Settings, Depends(get_settings)],
    limit: int = 50,
    event: str | None = None,
    source: str | None = None,
) -> dict[str, Any]:
    """Return recent scheduled task, rescan, quarantine, and GC activity events (newest first)."""
    events_filter = {e.strip().upper() for e in (event or "").split(",") if e.strip()} or None
    sources_filter = {s.strip().lower() for s in (source or "").split(",") if s.strip()} or None
    events = read_activity_events(
        settings.activity_log_path,
        limit=max(1, min(limit, 500)),
        events_filter=events_filter,
        sources_filter=sources_filter,
    )
    return {"count": len(events), "events": events}


@app.post("/ingest/{ecosystem}/{artifact_path:path}")
async def ingest_artifact(
    ecosystem: str,
    artifact_path: str,
    request: Request,
    file: Annotated[UploadFile, File(...)],
    settings: Annotated[Settings, Depends(get_settings)],
    x_gatekeeper_token: Annotated[str | None, Header()] = None,
    x_simulated_cvss: Annotated[float, Header()] = 0.0,
) -> JSONResponse:
    """Ingest, ClamAV-scan, CVE-verify, GPG-sign, and promote a Maven or PyPI artifact."""
    require_admin_token(x_gatekeeper_token, settings)

    if ecosystem == "maven":
        target_root = settings.trusted_maven_dir
    elif ecosystem == "pypi":
        target_root = settings.trusted_pypi_dir
    else:
        raise HTTPException(status_code=400, detail=f"Unsupported ecosystem: {ecosystem}")

    try:
        dest_file = resolve_safe_relative_path(target_root, artifact_path)
        staged_file = resolve_safe_relative_path(
            settings.quarantine_dir, f"{ecosystem}/{artifact_path}"
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    staged_file.parent.mkdir(parents=True, exist_ok=True)
    written = 0
    try:
        with staged_file.open("wb") as fh:
            while chunk := await file.read(65536):
                written += len(chunk)
                if written > settings.max_artifact_bytes:
                    raise HTTPException(
                        status_code=413,
                        detail=f"Artifact exceeds maximum allowed size ({settings.max_artifact_bytes} bytes)",
                    )
                fh.write(chunk)
    except Exception:
        staged_file.unlink(missing_ok=True)
        raise

    record = await quarantine_scan_sign_and_promote(
        staged_file=staged_file,
        dest_file=dest_file,
        ecosystem=ecosystem,
        artifact_rel_path=artifact_path,
        settings=settings,
        simulated_cvss=x_simulated_cvss if settings.allow_simulated_cvss else 0.0,
        app_instance=request.app,
    )
    return JSONResponse(status_code=201, content=record)


async def _serve_maven_artifact(
    artifact_path: str,
    request: Request,
    settings: Settings,
) -> FileResponse:
    """Shared handler for Maven trusted & virtual repositories."""
    try:
        requested_file = resolve_safe_relative_path(
            settings.trusted_maven_dir, artifact_path
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    if requested_file.name == "maven-metadata.xml" and requested_file.is_file():
        return FileResponse(requested_file, media_type="application/xml", headers={"X-Cache-Status": "HIT"})

    base_rel_path = artifact_path
    for suffix in (
        ".sbom.cdx.json.asc",
        ".sbom.cdx.json.mldsa65",
        ".sbom.cdx.json",
        ".cbom.cdx.json.asc",
        ".cbom.cdx.json.mldsa65",
        ".cbom.cdx.json",
        ".asc",
        ".mldsa65",
        ".sha256",
        ".sha384",
        ".sha512",
    ):
        if artifact_path.endswith(suffix):
            base_rel_path = artifact_path[: -len(suffix)]
            break

    base_file, cache_status = await ensure_maven_artifact_cached(
        base_rel_path, settings, app_instance=request.app
    )

    if not requested_file.exists():
        raise HTTPException(status_code=404, detail="Trusted artifact not found")

    await _ensure_verify_keys_synced(request.app, settings)
    base_sig = base_file.with_name(f"{base_file.name}.asc")
    if requested_file.name.endswith(".mldsa65") and settings.pqc_signing_enabled:
        target_for_sig = requested_file.with_name(requested_file.name[: -len(".mldsa65")])
        if not verify_artifact_mldsa65(target_for_sig, requested_file, settings.mldsa_public_key_path):
            raise HTTPException(
                status_code=403,
                detail="Integrity violation: artifact lacks a valid Trusted OSS ML-DSA-65 PQC signature",
            )
    elif not verify_artifact_signature(base_file, base_sig, settings.gnupghome):
        raise HTTPException(
            status_code=403,
            detail="Integrity violation: artifact lacks a valid Trusted OSS GPG signature",
        )

    record_component_access(settings, "maven", artifact_path)
    return FileResponse(requested_file, headers={"X-Cache-Status": cache_status})


@app.api_route("/maven/trusted/{artifact_path:path}", methods=["GET", "HEAD"])
async def get_maven_trusted_artifact(
    artifact_path: str,
    request: Request,
    settings: Annotated[Settings, Depends(get_settings)],
) -> FileResponse:
    """Serve only GPG-signed Maven artifacts, dynamically pulling & scanning on cache miss."""
    return await _serve_maven_artifact(artifact_path, request, settings)


@app.api_route("/maven/virtual/{artifact_path:path}", methods=["GET", "HEAD"])
async def get_maven_virtual_artifact(
    artifact_path: str,
    request: Request,
    settings: Annotated[Settings, Depends(get_settings)],
) -> FileResponse:
    """Virtual Maven Repository: fetch on miss, scan for High/Critical defects, sign, and serve."""
    if not settings.virtual_repo_enabled:
        raise HTTPException(status_code=404, detail="Virtual repository feature is disabled")
    return await _serve_maven_artifact(artifact_path, request, settings)


async def _serve_pypi_simple_index(
    package: str,
    request: Request,
    settings: Settings,
    package_route_prefix: str,
    force_virtual: bool = False,
) -> HTMLResponse:
    """Serve PEP 503 Simple index, proxying upstream distributions when virtual pull-through is enabled."""
    try:
        norm_pkg = normalize_pypi_name(package)
        pkg_dir = resolve_safe_relative_path(settings.trusted_pypi_dir, norm_pkg)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    local_html = render_pep503_simple_index(norm_pkg, pkg_dir)
    has_local_signed = "<a href=" in local_html

    if force_virtual or (
        not has_local_signed
        and settings.virtual_repo_enabled
        and settings.auto_promote_clean_artifacts
    ):
        upstream_urls = [
            u.strip() for u in settings.upstream_pypi_simple_url.split(",") if u.strip()
        ]
        dists = await fetch_upstream_pypi_distributions(upstream_urls, norm_pkg)
        if dists:
            _get_pypi_upstream_map(request.app)[norm_pkg] = {
                d["filename"]: d["url"] for d in dists
            }
            virtual_html = render_virtual_pep503_index(
                norm_pkg, dists, package_route_prefix=package_route_prefix
            )
            return HTMLResponse(content=virtual_html, headers={"X-Cache-Status": "VIRTUAL"})
        if force_virtual and not has_local_signed:
            raise HTTPException(status_code=404, detail=f"PyPI package not found upstream: {norm_pkg}")

    return HTMLResponse(content=local_html, headers={"X-Cache-Status": "HIT" if has_local_signed else "EMPTY"})


async def _serve_pypi_package_file(
    package: str,
    filename: str,
    request: Request,
    settings: Settings,
) -> FileResponse:
    """Shared handler for PyPI trusted & virtual package downloads with quarantine-scan-sign."""
    try:
        norm_pkg = normalize_pypi_name(package)
        rel_path = f"{norm_pkg}/{filename}"
        requested_file = resolve_safe_relative_path(settings.trusted_pypi_dir, rel_path)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    base_filename = filename
    for suffix in (
        ".sbom.cdx.json.asc",
        ".sbom.cdx.json.mldsa65",
        ".sbom.cdx.json",
        ".cbom.cdx.json.asc",
        ".cbom.cdx.json.mldsa65",
        ".cbom.cdx.json",
        ".asc",
        ".mldsa65",
        ".sha256",
        ".sha384",
        ".sha512",
    ):
        if filename.endswith(suffix):
            base_filename = filename[: -len(suffix)]
            break

    base_file, cache_status = await ensure_pypi_artifact_cached(
        norm_pkg=norm_pkg,
        base_filename=base_filename,
        settings=settings,
        app_instance=request.app,
    )

    if not requested_file.exists():
        raise HTTPException(status_code=404, detail="Trusted PyPI artifact not found")

    await _ensure_verify_keys_synced(request.app, settings)
    base_sig = base_file.with_name(f"{base_file.name}.asc")
    if requested_file.name.endswith(".mldsa65") and settings.pqc_signing_enabled:
        target_for_sig = requested_file.with_name(requested_file.name[: -len(".mldsa65")])
        if not verify_artifact_mldsa65(target_for_sig, requested_file, settings.mldsa_public_key_path):
            raise HTTPException(
                status_code=403,
                detail="Integrity violation: Python package lacks a valid Trusted OSS ML-DSA-65 PQC signature",
            )
    elif not verify_artifact_signature(base_file, base_sig, settings.gnupghome):
        raise HTTPException(
            status_code=403,
            detail="Integrity violation: Python package lacks a valid Trusted OSS GPG signature",
        )

    record_component_access(
        settings, "pypi", requested_file.relative_to(settings.trusted_pypi_dir).as_posix()
    )
    return FileResponse(requested_file, headers={"X-Cache-Status": cache_status})


@app.api_route("/pypi/trusted/simple/{package}/", methods=["GET", "HEAD"], response_class=HTMLResponse)
async def get_pypi_simple_package_index(
    package: str,
    request: Request,
    settings: Annotated[Settings, Depends(get_settings)],
) -> HTMLResponse:
    """Return PEP 503 Simple Repository index containing GPG-signed wheels/sdists (or virtual proxy on miss)."""
    return await _serve_pypi_simple_index(
        package=package,
        request=request,
        settings=settings,
        package_route_prefix="/pypi/trusted/packages",
        force_virtual=False,
    )


@app.api_route("/pypi/trusted/packages/{package}/{filename}", methods=["GET", "HEAD"])
async def get_pypi_trusted_package_file(
    package: str,
    filename: str,
    request: Request,
    settings: Annotated[Settings, Depends(get_settings)],
) -> FileResponse:
    """Serve only GPG-signed Python wheels/sdists and their .asc/.sha256/.sha512 files."""
    return await _serve_pypi_package_file(package, filename, request, settings)


MAX_JIT_PROMOTION_JOBS = 500
JIT_PROMOTION_JOBS: dict[str, dict[str, Any]] = {}


async def _update_jit_job(
    app_instance: FastAPI,
    settings: Settings,
    job_id: str,
    data: dict[str, Any],
) -> None:
    JIT_PROMOTION_JOBS[job_id] = dict(data)
    await get_state_store(app_instance, settings).set_json("jit", job_id, data)


async def process_jit_promotion(
    job_id: str,
    image_uri: str,
    settings: Settings,
    app_instance: FastAPI,
) -> None:
    """Process a JIT OCI promotion request: validate trusted source, fetch, scan, sign, and cache."""
    state: dict[str, Any] = {
        "image": image_uri,
        "status": "queued",
        "progress": "Waiting in queue",
        "error": None,
    }
    try:
        parts = image_uri.split("/", 1)
        if len(parts) != 2 or not parts[0] or not parts[1]:
            state["status"] = "failed"
            state["error"] = f"Invalid image URI: {image_uri}"
            await _update_jit_job(app_instance, settings, job_id, state)
            return

        registry, repo_and_ref = parts
        if registry not in settings.trusted_sources:
            state["status"] = "failed"
            state["error"] = f"Registry {registry} is not in trusted_sources."
            await _update_jit_job(app_instance, settings, job_id, state)
            return

        if ":" in repo_and_ref.rsplit("/", 1)[-1]:
            repo_path, reference = repo_and_ref.rsplit(":", 1)
        else:
            repo_path, reference = repo_and_ref, "latest"

        state["status"] = "processing"
        state["progress"] = "Fetching, scanning, and signing..."
        await _update_jit_job(app_instance, settings, job_id, state)

        upstream_url = (
            settings.upstream_chainguard_url
            if registry == "cgr.dev"
            else f"https://{registry if registry != 'docker.io' else 'registry-1.docker.io'}"
        )
        ns = "chainguard-cache" if registry == "cgr.dev" else registry.replace(".", "-")
        await ensure_oci_manifest_cached(
            repo_path=repo_path,
            base_ref=reference,
            settings=settings,
            upstream_base_url=upstream_url,
            cache_namespace=ns,
            app_instance=app_instance,
        )

        state["status"] = "completed"
        state["progress"] = "Promoted"
        await _update_jit_job(app_instance, settings, job_id, state)
    except Exception as exc:
        logger.error("JIT Promotion failed for %s: %s", job_id, exc)
        state["status"] = "failed"
        state["error"] = str(exc)
        await _update_jit_job(app_instance, settings, job_id, state)


@app.post("/request-artifact")
async def request_artifact(
    request: Request,
    settings: Annotated[Settings, Depends(get_settings)],
    x_gatekeeper_token: Annotated[str | None, Header()] = None,
) -> JSONResponse:
    """Just-In-Time (JIT) promotion endpoint for OCI images."""
    require_admin_token(x_gatekeeper_token, settings)

    try:
        data = await request.json()
    except Exception as exc:
        raise HTTPException(status_code=400, detail="Invalid JSON request body") from exc
    if not isinstance(data, dict):
        raise HTTPException(status_code=400, detail="Request body must be a JSON object")
    image_uri = str(data.get("image", "")).strip()
    if not image_uri:
        raise HTTPException(status_code=400, detail="Missing 'image' field in request body")

    job_id = str(uuid.uuid4())
    while len(JIT_PROMOTION_JOBS) >= MAX_JIT_PROMOTION_JOBS:
        oldest_key = next(iter(JIT_PROMOTION_JOBS))
        JIT_PROMOTION_JOBS.pop(oldest_key, None)
    initial_state = {
        "image": image_uri,
        "status": "queued",
        "progress": "Waiting in queue",
        "error": None,
    }
    await _update_jit_job(request.app, settings, job_id, initial_state)

    bus = get_job_bus(request.app, settings)
    if settings.is_proxy_role and bus.backend_name != "memory":
        await bus.enqueue("jit_promote", {"jit_job_id": job_id, "image": image_uri})
    else:
        asyncio.create_task(process_jit_promotion(job_id, image_uri, settings, request.app))

    return JSONResponse(
        status_code=202,
        content={
            "job_id": job_id,
            "status": "queued",
            "message": f"Artifact {image_uri} has been queued for JIT promotion.",
        },
    )


@app.get("/status/{job_id}")
async def get_jit_status(
    job_id: str,
    request: Request,
    settings: Annotated[Settings, Depends(get_settings)],
    x_gatekeeper_token: Annotated[str | None, Header()] = None,
) -> JSONResponse:
    """Poll the status of a JIT promotion request."""
    require_admin_token(x_gatekeeper_token, settings)
    job = await get_state_store(request.app, settings).get_json("jit", job_id)
    if job is None:
        job = JIT_PROMOTION_JOBS.get(job_id)
    if not job:
        raise HTTPException(status_code=404, detail="Job ID not found")
    return JSONResponse(content=job)


@app.api_route("/pypi/virtual/simple/{package}/", methods=["GET", "HEAD"], response_class=HTMLResponse)
async def get_pypi_virtual_simple_index(
    package: str,
    request: Request,
    settings: Annotated[Settings, Depends(get_settings)],
) -> HTMLResponse:
    """Virtual PyPI PEP 503 Simple Repository index: proxies upstream and routes downloads through Gatekeeper."""
    if not settings.virtual_repo_enabled:
        raise HTTPException(status_code=404, detail="Virtual repository feature is disabled")
    return await _serve_pypi_simple_index(
        package=package,
        request=request,
        settings=settings,
        package_route_prefix="/pypi/virtual/packages",
        force_virtual=True,
    )


@app.api_route("/pypi/virtual/packages/{package}/{filename}", methods=["GET", "HEAD"])
async def get_pypi_virtual_package_file(
    package: str,
    filename: str,
    request: Request,
    settings: Annotated[Settings, Depends(get_settings)],
) -> FileResponse:
    """Virtual PyPI package download: fetch on miss, scan for High/Critical defects, sign, and serve."""
    if not settings.virtual_repo_enabled:
        raise HTTPException(status_code=404, detail="Virtual repository feature is disabled")
    return await _serve_pypi_package_file(package, filename, request, settings)


# ==============================================================================
# Signed Upstream SBOM / CBOM Attestation Lookup, Batch API, Backfill & OCI 1.1 Referrers
# ==============================================================================


def _read_bom_payload_with_signatures(
    base_file: Path,
    bom_file: Path,
    bom_type: str,
    include_signatures: bool = True,
) -> dict[str, Any]:
    """Read a BOM file along with base64 raw bytes and detached GPG / ML-DSA-65 signatures."""
    import base64

    raw_bytes = bom_file.read_bytes()
    doc = json.loads(raw_bytes.decode("utf-8"))
    sha256_file = base_file.with_name(f"{base_file.name}.sha256")
    artifact_sha256 = (
        sha256_file.read_text(encoding="utf-8").strip()
        if sha256_file.is_file()
        else compute_file_sha256(base_file)
    )
    entry: dict[str, Any] = {
        bom_type: doc,
        f"{bom_type}_raw_b64": base64.b64encode(raw_bytes).decode("ascii"),
        f"{bom_type}_sha256": compute_file_sha256(bom_file),
        "artifact_name": base_file.name,
        "artifact_sha256": artifact_sha256,
    }
    if bom_type == "cbom":
        entry["risk_summary"] = extract_cbom_risk_summary(doc)
    if include_signatures:
        gpg_sig = bom_file.with_name(f"{bom_file.name}.asc")
        mldsa_sig = bom_file.with_name(f"{bom_file.name}.mldsa65")
        entry["signature_gpg"] = gpg_sig.read_text(encoding="utf-8") if gpg_sig.is_file() else ""
        entry["signature_mldsa65"] = mldsa_sig.read_text(encoding="utf-8") if mldsa_sig.is_file() else ""
    return entry


def _resolve_oci_upstream_url(namespace: str, settings: Settings) -> str | None:
    """Resolve the upstream registry base URL for a cached OCI namespace."""
    if namespace in ("chainguard-cache", "cgr-dev"):
        return settings.upstream_chainguard_url
    if namespace in OCI_REGISTRY_ALIASES:
        return OCI_REGISTRY_ALIASES[namespace]
    if namespace == "docker-io":
        return "https://registry-1.docker.io"
    return None


async def backfill_cached_boms(
    settings: Settings,
    force: bool = False,
    deep_oci: bool = True,
    ecosystems: set[str] | None = None,
    app_instance: FastAPI | None = None,
) -> dict[str, Any]:
    """Generate and dual-sign CycloneDX 1.6 SBOM/CBOM sidecars for existing cached artifacts."""
    scanned = 0
    generated = 0
    skipped = 0
    oci_deep_scanned = 0
    errors: list[str] = []

    targets: list[tuple[str, str, Path]] = []
    if ecosystems is None or "pypi" in ecosystems:
        targets.append(("pypi", "", settings.trusted_pypi_dir))
    if ecosystems is None or "maven" in ecosystems:
        targets.append(("maven", "", settings.trusted_maven_dir))
    if ecosystems is None or "oci" in ecosystems:
        seen_oci_roots: set[Path] = set()
        oci_registry_root = settings.oss_data_root / "harbor" / "registry"
        if oci_registry_root.is_dir():
            for ns_dir in sorted(oci_registry_root.iterdir()):
                if ns_dir.is_symlink() or not ns_dir.is_dir():
                    continue
                resolved_ns = ns_dir.resolve()
                seen_oci_roots.add(resolved_ns)
                targets.append(("oci-harbor", ns_dir.name, ns_dir))
        if settings.harbor_oci_cache_dir.is_dir():
            resolved_cg = settings.harbor_oci_cache_dir.resolve()
            if resolved_cg not in seen_oci_roots:
                targets.append(("oci-harbor", "chainguard-cache", settings.harbor_oci_cache_dir))

    skip_suffixes = (
        ".asc",
        ".mldsa65",
        ".sha256",
        ".sha384",
        ".sha512",
        ".html",
        ".json",
        ".xml",
    )

    staging_root = settings.quarantine_dir / f".backfill_layers_{uuid.uuid4().hex[:8]}"
    layer_cache: dict[tuple[str, str, str], list[Path]] = {}

    try:
        for ecosystem, ns_name, root_dir in targets:
            if not root_dir.is_dir():
                continue
            for file_path in sorted(root_dir.rglob("*")):
                if file_path.is_symlink() or not file_path.is_file():
                    continue
                if file_path.name.startswith(".") or file_path.name.endswith(skip_suffixes):
                    continue
                # Only backfill promoted (GPG-signed) artifacts
                if not file_path.with_name(f"{file_path.name}.asc").is_file():
                    continue
                scanned += 1
                cbom_file = file_path.with_name(f"{file_path.name}.cbom.cdx.json")
                if cbom_file.is_file() and not force:
                    skipped += 1
                    continue
                try:
                    rel_in_ns = file_path.relative_to(root_dir).as_posix()
                    pkg_name, pkg_version = extract_package_coordinates(ecosystem, rel_in_ns)
                    digests = compute_digests(file_path)
                    artifact_rel_path = f"{ns_name}/{rel_in_ns}" if ns_name else rel_in_ns

                    oci_layer_paths: list[Path] = []
                    if (
                        ecosystem == "oci-harbor"
                        and deep_oci
                        and settings.oci_bom_deep_scan_enabled
                        and "/manifests/" in rel_in_ns
                    ):
                        repo_path = rel_in_ns.split("/manifests/", 1)[0]
                        upstream_url = _resolve_oci_upstream_url(ns_name, settings)
                        cache_key = (ns_name, repo_path, digests.sha256)
                        if cache_key in layer_cache:
                            oci_layer_paths = layer_cache[cache_key]
                        elif upstream_url:
                            layer_dir = staging_root / f"{len(layer_cache):03d}"
                            oci_layer_paths = await fetch_upstream_oci_layers_for_bom(
                                upstream_base_url=upstream_url,
                                repo_path=repo_path,
                                manifest_bytes=file_path.read_bytes(),
                                staging_dir=layer_dir,
                                settings=settings,
                            )
                            layer_cache[cache_key] = oci_layer_paths
                        if oci_layer_paths:
                            oci_deep_scanned += 1

                    sbom_p, cbom_p, _, _ = generate_artifact_boms(
                        staged_file=file_path,
                        ecosystem=ecosystem,
                        pkg_name=pkg_name,
                        pkg_version=pkg_version,
                        artifact_rel_path=artifact_rel_path,
                        digests=digests,
                        oci_layer_paths=oci_layer_paths or None,
                    )
                    signer_client = get_signer_client(app_instance or app, settings)
                    for bom_p in (sbom_p, cbom_p):
                        if signer_client is not None:
                            bom_sig_res = await signer_client.sign_file(
                                bom_p,
                                sign_gpg=True,
                                sign_mldsa65=settings.pqc_signing_enabled,
                            )
                            bom_p.with_name(f"{bom_p.name}.asc").write_text(
                                bom_sig_res["signature_gpg"], encoding="utf-8"
                            )
                            if settings.pqc_signing_enabled and bom_sig_res.get("signature_mldsa65"):
                                bom_p.with_name(f"{bom_p.name}.mldsa65").write_text(
                                    bom_sig_res["signature_mldsa65"], encoding="utf-8"
                                )
                        else:
                            sign_artifact_detached_gpg(
                                artifact_path=bom_p,
                                gnupghome=settings.gnupghome,
                                passphrase=settings.gpg_passphrase,
                                key_id=settings.gpg_key_id or settings.gpg_key_email,
                            )
                            if settings.pqc_signing_enabled:
                                sign_artifact_mldsa65(
                                    artifact_path=bom_p,
                                    privkey_path=settings.mldsa_private_key_path,
                                )
                    generated += 1
                except Exception as exc:
                    errors.append(f"{ecosystem}/{file_path.name}: {exc}")
    finally:
        shutil.rmtree(staging_root, ignore_errors=True)

    return {
        "ecosystem_filter": sorted(ecosystems) if ecosystems else ["all"],
        "scanned": scanned,
        "generated": generated,
        "skipped": skipped,
        "oci_deep_scanned": oci_deep_scanned,
        "errors": errors,
    }


@app.get("/bom/lookup")
async def lookup_bom_by_purl(
    purl: str,
    settings: Annotated[Settings, Depends(get_settings)],
    bom_type: str = "cbom",
    include_signatures: bool = True,
) -> JSONResponse:
    """Resolve a canonical Package URL (purl) to its signed Trusted OSS CBOM or SBOM."""
    btype = bom_type.lower().strip()
    if btype not in ("cbom", "sbom"):
        raise HTTPException(status_code=400, detail="bom_type must be 'cbom' or 'sbom'")

    resolved = resolve_purl_to_bom_file(
        trusted_pypi_dir=settings.trusted_pypi_dir,
        trusted_maven_dir=settings.trusted_maven_dir,
        harbor_oci_cache_dir=settings.harbor_oci_cache_dir,
        purl=purl,
        bom_type=btype,
    )
    if not resolved:
        raise HTTPException(status_code=404, detail=f"No signed {btype.upper()} cached for {purl}")

    base_file, bom_file = resolved
    payload = _read_bom_payload_with_signatures(
        base_file=base_file,
        bom_file=bom_file,
        bom_type=btype,
        include_signatures=include_signatures,
    )
    payload["purl"] = purl
    return JSONResponse(content=payload)


@app.post("/bom/batch")
async def batch_lookup_boms(
    req: BomBatchRequest,
    request: Request,
    settings: Annotated[Settings, Depends(get_settings)],
    x_gatekeeper_token: Annotated[str | None, Header()] = None,
) -> JSONResponse:
    """Batch-resolve PURLs to signed Trusted OSS CBOM/SBOM attestations in a single round-trip."""
    btype = req.bom_type.lower().strip()
    if btype not in ("cbom", "sbom"):
        raise HTTPException(status_code=400, detail="bom_type must be 'cbom' or 'sbom'")
    if len(req.purls) > 500:
        raise HTTPException(status_code=400, detail="Maximum 500 PURLs allowed per batch request")
    if req.trigger_pull_on_miss:
        require_admin_token(x_gatekeeper_token, settings)

    found: dict[str, dict[str, Any]] = {}
    missing: list[str] = []

    for purl in req.purls:
        clean_purl = str(purl or "").strip()
        if not clean_purl:
            continue
        resolved = resolve_purl_to_bom_file(
            trusted_pypi_dir=settings.trusted_pypi_dir,
            trusted_maven_dir=settings.trusted_maven_dir,
            harbor_oci_cache_dir=settings.harbor_oci_cache_dir,
            purl=clean_purl,
            bom_type=btype,
        )
        if resolved:
            base_file, bom_file = resolved
            found[clean_purl] = _read_bom_payload_with_signatures(
                base_file=base_file,
                bom_file=bom_file,
                bom_type=btype,
                include_signatures=req.include_signatures,
            )
        else:
            missing.append(clean_purl)

    warm_enqueued = False
    if req.trigger_pull_on_miss and missing:
        try:
            bus = get_job_bus(request.app, settings)
            await bus.enqueue("warm", {"discover": False})
            warm_enqueued = True
        except Exception as exc:
            logger.warning("Failed to enqueue background warm on BOM batch miss: %s", exc)

    return JSONResponse(
        content={
            "bom_type": btype,
            "requested_count": len(req.purls),
            "found_count": len(found),
            "missing_count": len(missing),
            "warm_enqueued": warm_enqueued,
            "found": found,
            "missing": missing,
        }
    )


@app.post("/catalog/backfill-boms")
async def trigger_backfill_boms(
    request: Request,
    settings: Annotated[Settings, Depends(get_settings)],
    x_gatekeeper_token: Annotated[str | None, Header()] = None,
    force: bool = False,
    wait: bool = True,
    deep_oci: bool = True,
    ecosystem: str | None = None,
) -> JSONResponse:
    """Admin endpoint to backfill signed SBOM/CBOM sidecars for previously cached artifacts.

    Optional ``ecosystem`` query filter accepts ``oci``, ``maven``, ``pypi``, comma-separated
    combinations (e.g., ``oci,pypi``), or ``all`` (default).
    """
    require_admin_token(x_gatekeeper_token, settings)
    eco_filter = _parse_ecosystem_filter(ecosystem)
    if not wait or settings.is_proxy_role:
        bus = get_job_bus(request.app, settings)
        job = await bus.enqueue(
            "backfill_boms",
            {"force": force, "deep_oci": deep_oci, "ecosystem": ecosystem},
        )
        return JSONResponse(
            status_code=202,
            content=job,
        )
    summary = await backfill_cached_boms(
        settings=settings,
        force=force,
        deep_oci=deep_oci,
        ecosystems=eco_filter,
        app_instance=request.app,
    )
    return JSONResponse(content=summary)


def _resolve_oci_manifests_dir(settings: Settings, namespace: str, repo_path: str) -> Path:
    """Safely resolve an OCI namespace/repo manifests directory inside harbor/registry."""
    if namespace == "virtual" and "/" in repo_path:
        namespace, repo_path = repo_path.split("/", 1)
    registry_root = settings.oss_data_root / "harbor" / "registry"
    try:
        cache_root = (
            settings.harbor_oci_cache_dir
            if namespace == "chainguard-cache"
            else resolve_safe_relative_path(registry_root, namespace)
        )
        return resolve_safe_relative_path(cache_root, f"{repo_path}/manifests")
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@app.get("/v2/{namespace}/{repo_path:path}/referrers/{digest}")
async def get_oci_referrers(
    namespace: str,
    repo_path: str,
    digest: str,
    settings: Annotated[Settings, Depends(get_settings)],
    artifactType: str | None = None,
) -> JSONResponse:
    """OCI Distribution Spec v1.1 Referrers API exposing attached CycloneDX CBOM/SBOM descriptors."""
    manifests_dir = _resolve_oci_manifests_dir(settings, namespace, repo_path)
    if not manifests_dir.is_dir():
        return JSONResponse(
            content={"schemaVersion": 2, "mediaType": "application/vnd.oci.image.index.v1+json", "manifests": []},
            media_type="application/vnd.oci.image.index.v1+json",
            headers={"Docker-Distribution-API-Version": "registry/2.0"},
        )

    target_hex = digest.split(":", 1)[1] if digest.startswith("sha256:") else digest
    matched_base: Path | None = None
    for candidate in manifests_dir.iterdir():
        if candidate.is_symlink() or not candidate.is_file():
            continue
        if candidate.name.endswith((".asc", ".mldsa65", ".sha256", ".sha384", ".sha512", ".json")):
            continue
        sha_file = candidate.with_name(f"{candidate.name}.sha256")
        sha_val = sha_file.read_text(encoding="utf-8").strip() if sha_file.is_file() else ""
        if candidate.name == digest or sha_val == target_hex:
            matched_base = candidate
            break

    descriptors: list[dict[str, Any]] = []
    if matched_base is not None:
        for btype, suffix in (("cbom", ".cbom.cdx.json"), ("sbom", ".sbom.cdx.json")):
            bom_path = matched_base.with_name(f"{matched_base.name}{suffix}")
            if not bom_path.is_file():
                continue
            art_type = "application/vnd.cyclonedx+json"
            if artifactType and artifactType != art_type:
                continue
            bom_sha = compute_file_sha256(bom_path)
            annotations: dict[str, str] = {
                "org.opencontainers.image.title": f"{btype}.cyclonedx.json",
                "io.cyclonedx.bomFormat": "CycloneDX",
                "io.cyclonedx.type": btype,
            }
            if btype == "cbom":
                risk_summary = extract_cbom_risk_summary(bom_path)
                annotations.update(
                    {
                        "trusted-oss.crypto.scan-status": str(risk_summary["scan_status"]),
                        "trusted-oss.crypto.scan-scope": str(risk_summary["scan_scope"]),
                        "trusted-oss.crypto.risk-level": str(risk_summary["risk_level"]),
                        "trusted-oss.crypto.active-risks": str(risk_summary["active_risk_count"]),
                        "trusted-oss.crypto.passive-risks": str(risk_summary["passive_risk_count"]),
                        "trusted-oss.crypto.cert-total": str(risk_summary["cert_total"]),
                        "trusted-oss.crypto.cert-expired": str(risk_summary["cert_expired"]),
                        "trusted-oss.crypto.cert-sha1-roots": str(risk_summary["cert_sha1_roots"]),
                        "trusted-oss.crypto.cert-weak-keys": str(risk_summary["cert_weak_keys"]),
                        "trusted-oss.crypto.pqc-adoption": str(risk_summary["pqc_adoption_status"]),
                        "trusted-oss.crypto.compiled-risk": str(risk_summary["compiled_risk"]),
                        "trusted-oss.crypto.coding-risk": str(risk_summary["coding_risk"]),
                    }
                )
            descriptors.append(
                {
                    "mediaType": "application/vnd.oci.image.manifest.v1+json",
                    "artifactType": art_type,
                    "size": bom_path.stat().st_size,
                    "digest": f"sha256:{bom_sha}",
                    "annotations": annotations,
                }
            )

    headers = {"Docker-Distribution-API-Version": "registry/2.0"}
    if artifactType:
        headers["OCI-Filters-Applied"] = "artifactType"
    return JSONResponse(
        content={
            "schemaVersion": 2,
            "mediaType": "application/vnd.oci.image.index.v1+json",
            "manifests": descriptors,
        },
        media_type="application/vnd.oci.image.index.v1+json",
        headers=headers,
    )


@app.api_route("/v2/{namespace}/{repo_path:path}/blobs/{digest}", methods=["GET", "HEAD"])
async def get_oci_referrer_blob(
    namespace: str,
    repo_path: str,
    digest: str,
    settings: Annotated[Settings, Depends(get_settings)],
) -> FileResponse:
    """Serve attached CycloneDX CBOM/SBOM blobs referenced by the OCI 1.1 Referrers API."""
    manifests_dir = _resolve_oci_manifests_dir(settings, namespace, repo_path)
    target_hex = digest.split(":", 1)[1] if digest.startswith("sha256:") else digest
    if manifests_dir.is_dir():
        for bom_file in manifests_dir.iterdir():
            if bom_file.is_symlink() or not bom_file.is_file():
                continue
            if not bom_file.name.endswith((".cbom.cdx.json", ".sbom.cdx.json")):
                continue
            if compute_file_sha256(bom_file) == target_hex:
                return FileResponse(
                    bom_file,
                    media_type="application/vnd.cyclonedx+json",
                    headers={
                        "Docker-Content-Digest": f"sha256:{target_hex}",
                        "Docker-Distribution-API-Version": "registry/2.0",
                    },
                )
    raise HTTPException(status_code=404, detail=f"OCI blob not found: {digest}")
