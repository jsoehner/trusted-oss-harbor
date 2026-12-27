"""FastAPI application for the Trusted OSS Quarantine, Scan, and Sign Gatekeeper."""

import asyncio
from contextlib import asynccontextmanager
import hashlib
import ipaddress
import json
import logging
import os
from pathlib import Path
import re
import secrets
import shutil
import socket
import sys
import time
from typing import Annotated, Any
from urllib.parse import urljoin, urlparse
import uuid

import httpx
from fastapi import Body, Depends, FastAPI, Header, HTTPException, Request, UploadFile, File
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse, PlainTextResponse, Response
from pydantic import BaseModel, Field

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
from app.http_security import ssrf_safe_get, ssrf_safe_stream
from app.discovery import (
    discover_github_projects,
    discover_local_projects,
    merge_catalogs,
)
from app.scanner import evaluate_artifact_security
from app.scan_report import (
    SCAN_REPORT_SUFFIX,
    build_scan_report_document,
    compute_scan_drift,
    extract_sbom_purls,
    extract_scan_report_summary,
    load_existing_scan_report,
    write_and_sign_scan_report,
)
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
from app.policy_errors import (
    PolicyBlockedError,
    build_451_response,
    lookup_quarantined_artifact,
)
from app.remediation import (
    build_cache_retention_report,
    fetch_upstream_maven_versions,
    gc_old_component_versions,
    load_latest_tags,
    load_quarantined_components,
    quarantine_artifact_with_sidecars,
    record_component_access,
    restore_quarantined_artifact_with_sidecars,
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


def _normalize_oci_repo_path(registry_alias: str, repo_path: str) -> str:
    """Normalize Docker Hub official short names (e.g., nginx -> library/nginx) under docker-cache."""
    cleaned = repo_path.strip("/")
    if registry_alias == "docker-cache" and cleaned and "/" not in cleaned:
        return f"library/{cleaned}"
    return cleaned


def _detect_oci_manifest_media_type(manifest_file: Path, reference: str) -> str:
    """Return the exact mediaType declared inside a cached OCI/Docker manifest or companion artifact."""
    if reference.endswith((".asc", ".mldsa65", ".sha256", ".sha384", ".sha512")):
        return "text/plain; charset=utf-8"
    if reference.endswith((".sbom.cdx.json", ".cbom.cdx.json")):
        return "application/vnd.cyclonedx+json"
    try:
        doc = json.loads(manifest_file.read_text(encoding="utf-8"))
        if isinstance(doc, dict):
            declared = doc.get("mediaType")
            if isinstance(declared, str) and declared.strip():
                return declared.strip()
            if isinstance(doc.get("manifests"), list):
                return "application/vnd.oci.image.index.v1+json"
            if isinstance(doc.get("layers"), list):
                return "application/vnd.oci.image.manifest.v1+json"
    except Exception:  # nosec B110 - media-type sniffing with safe default fallback
        pass
    return "application/vnd.oci.image.index.v1+json"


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


_DEFAULT_PYPI_CDN_HOSTS = frozenset({"files.pythonhosted.org", "pypi.org"})
_DEFAULT_MAVEN_CDN_HOSTS = frozenset(
    {
        "repo1.maven.org",
        "repo.maven.apache.org",
        "maven-central.storage-download.googleapis.com",
    }
)


def _is_non_global_ip(ip_str: str) -> bool:
    """Return True if ip_str is a private, loopback, link-local, multicast, or reserved IP."""
    try:
        addr = ipaddress.ip_address(ip_str)
    except ValueError:
        return False
    return (
        addr.is_private
        or addr.is_loopback
        or addr.is_link_local
        or addr.is_multicast
        or addr.is_reserved
        or addr.is_unspecified
    )


def _allowed_upstream_hosts(settings: Settings) -> tuple[set[str], set[str]]:
    """Return (allowed_hosts, configured_hosts) derived from operator Settings."""
    configured: set[str] = set()
    raw_urls: list[str] = []
    for raw in (
        settings.upstream_maven_url,
        settings.upstream_pypi_simple_url,
        settings.upstream_chainguard_url,
    ):
        if raw:
            raw_urls.extend(u.strip() for u in raw.split(",") if u.strip())
    for raw_url in raw_urls:
        host = (urlparse(raw_url).hostname or "").lower().rstrip(".")
        if host:
            configured.add(host)

    allowed = set(configured)
    if "pypi.org" in configured:
        allowed.update(_DEFAULT_PYPI_CDN_HOSTS)
    if configured & _DEFAULT_MAVEN_CDN_HOSTS:
        allowed.update(_DEFAULT_MAVEN_CDN_HOSTS)
    return allowed, configured


def _validate_http_url(
    url: str,
    *,
    allowed_hosts: set[str] | None = None,
    configured_hosts: set[str] | None = None,
) -> str:
    """Validate an upstream HTTP(S) URL against SSRF, embedded credentials, and untrusted hosts."""
    parsed = urlparse(url)
    if parsed.scheme not in {"http", "https"} or not parsed.netloc or not parsed.hostname:
        raise ValueError(f"Unsupported or invalid upstream URL: {url!r}")
    if parsed.username is not None or parsed.password is not None:
        raise ValueError(f"Credentials in upstream URL are not allowed: {url!r}")

    host = parsed.hostname.lower().rstrip(".")
    explicit_hosts = configured_hosts or set()

    if allowed_hosts is not None and host not in allowed_hosts:
        raise ValueError(f"Untrusted upstream host rejected: {host!r}")

    if host not in explicit_hosts:
        if host in {"localhost", "localhost.localdomain"} or host.endswith(".local"):
            raise ValueError(f"Blocked local upstream hostname: {host!r}")
        if _is_non_global_ip(host):
            raise ValueError(f"Blocked non-global upstream IP: {host!r}")
        try:
            addr_infos = socket.getaddrinfo(host, parsed.port or (443 if parsed.scheme == "https" else 80))
        except OSError:
            addr_infos = []
        for info in addr_infos:
            resolved_ip = info[4][0]
            if _is_non_global_ip(resolved_ip):
                raise ValueError(
                    f"Upstream host {host!r} resolved to non-global IP {resolved_ip!r}"
                )
    return url


async def _stream_download_to_file(
    client: httpx.AsyncClient,
    url: str,
    dest_file: Path,
    max_bytes: int,
    settings: Settings | None = None,
    max_redirects: int = 5,
) -> bool:
    """Stream an upstream HTTP(S) response to dest_file with SSRF/redirect validation and size cap."""
    allowed_hosts: set[str] | None = None
    configured_hosts: set[str] | None = None
    if settings is not None:
        allowed_hosts, configured_hosts = _allowed_upstream_hosts(settings)

    current_url = _validate_http_url(
        url, allowed_hosts=allowed_hosts, configured_hosts=configured_hosts
    )
    for _ in range(max_redirects + 1):
        async with client.stream("GET", current_url, follow_redirects=False) as resp:
            if resp.status_code in {301, 302, 303, 307, 308}:
                location = resp.headers.get("location")
                if not location:
                    return False
                next_url = urljoin(current_url, location)
                current_url = _validate_http_url(
                    next_url,
                    allowed_hosts=allowed_hosts,
                    configured_hosts=configured_hosts,
                )
                continue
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
    raise ValueError(f"Too many redirects while fetching upstream URL: {url!r}")


def initialize_storage_and_keys(settings: Settings) -> Path:
    """Create persistent directory structure and ensure Trusted OSS GPG, PQC, and HMAC keys exist."""
    for directory in (
        settings.quarantine_dir,
        settings.trusted_maven_dir,
        settings.trusted_pypi_dir,
        settings.trusted_homebrew_dir,
        settings.trusted_homebrew_api_dir,
        settings.trusted_homebrew_bottles_dir,
        settings.harbor_oci_cache_dir,
        settings.public_keys_dir,
        settings.mldsa_keys_dir,
        settings.provenance_log_path.parent,
    ):
        directory.mkdir(parents=True, exist_ok=True)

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
        passphrase=settings.gpg_passphrase,
        allow_autogen=settings.gpg_allow_autogen,
    )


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
            summary = await remediate_vulnerable_components(
                settings=settings,
                app_instance=app,
                defer_missing_reports=settings.idle_scan_report_backfill_enabled,
            )
            logger.info(
                "[CACHE] HOURLY_CVE_RESCAN scanned=%d quarantined=%d upgraded=%d drift_updated=%d clamav_rescanned=%d",
                summary["scanned"],
                summary["quarantined_count"],
                summary["upgraded_count"],
                summary.get("drift_updated_count", 0),
                summary.get("clamav_rescanned_count", 0),
            )
            append_activity_event(
                settings.activity_log_path,
                source="scheduler",
                event="HOURLY_CVE_RESCAN",
                ecosystem="all",
                details=(
                    f"scanned={summary['scanned']} clean={summary['clean_count']} "
                    f"quarantined={summary['quarantined_count']} upgraded={summary['upgraded_count']} "
                    f"drift_updated={summary.get('drift_updated_count', 0)} "
                    f"clamav_rescanned={summary.get('clamav_rescanned_count', 0)} "
                    f"clamav_db={summary.get('clamav_db_version') or 'unchanged'}"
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
            password=settings.bus_password,
            signing_key=settings.bus_signing_key or settings.gatekeeper_admin_token,
        )
        app_instance.state.job_bus = bus
    return bus


async def handle_engine_job(
    job: dict[str, Any],
    settings: Settings,
    app_instance: FastAPI,
) -> dict[str, Any]:
    """Execute a queued engine job (remediate or warm) with bounded worker concurrency."""
    job_type = str(job.get("job_type", ""))
    payload = job.get("payload") or {}
    if job_type == "remediate":
        only_unscanned = bool(payload.get("only_unscanned", False))
        reevaluate_quarantine = bool(payload.get("reevaluate_quarantine", False))
        ecosystems = _parse_ecosystem_filter(payload.get("ecosystem"))
        comp_filters = _parse_component_filter(payload.get("components"))
        reeval_res = (
            await reevaluate_quarantined_components(
                settings=settings,
                app_instance=app_instance,
                ecosystems=ecosystems,
                comp_filters=comp_filters,
            )
            if reevaluate_quarantine
            else None
        )
        res = await remediate_vulnerable_components(
            settings=settings,
            app_instance=app_instance,
            ecosystems=ecosystems,
            comp_filters=comp_filters,
            concurrency=payload.get("concurrency"),
            only_unscanned=only_unscanned,
        )
        if reeval_res is not None:
            res["quarantine_reevaluation"] = reeval_res
            res["restored_count"] = reeval_res["restored_count"]
            res["restored"] = reeval_res["restored"]
        restored_note = f" restored={reeval_res['restored_count']}" if reeval_res is not None else ""
        append_activity_event(
            settings.activity_log_path,
            source="engine",
            event="MANUAL_UNSCANNED_SCAN" if only_unscanned else "MANUAL_REMEDIATE",
            ecosystem=str(payload.get("ecosystem") or "all"),
            details=(
                f"scanned={res['scanned']} clean={res['clean_count']} "
                f"quarantined={res['quarantined_count']} upgraded={res['upgraded_count']}{restored_note}"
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
        )
    if job_type == "backfill_scan_reports":
        return await backfill_missing_scan_reports(
            settings=settings,
            app_instance=app_instance,
            ecosystems=_parse_ecosystem_filter(payload.get("ecosystem")),
            limit=int(payload.get("limit") or settings.idle_backfill_batch_size),
            item_delay_seconds=float(
                payload.get("item_delay_seconds")
                if payload.get("item_delay_seconds") is not None
                else settings.idle_backfill_item_delay_seconds
            ),
            respect_idle=bool(payload.get("respect_idle", False)),
        )
    raise ValueError(f"Unsupported engine job_type: {job_type}")


_IDLE_TRAFFIC_PREFIXES = ("/v2/", "/pypi/", "/maven/", "/homebrew/")


def is_gateway_idle(app_instance: FastAPI, quiet_seconds: float) -> bool:
    """Return True when no live pull-through requests are in flight and traffic has been quiet."""
    active = int(getattr(app_instance.state, "active_pull_requests", 0) or 0)
    if active > 0:
        return False
    last_ts = float(getattr(app_instance.state, "last_pull_traffic_ts", 0.0) or 0.0)
    if last_ts <= 0.0:
        return True
    return (time.monotonic() - last_ts) >= max(0.0, float(quiet_seconds))


async def _idle_scan_report_backfill_loop(app_instance: FastAPI) -> None:
    """Low-priority background loop that retroactively generates missing vex-scan-report sidecars during idle windows."""
    settings = get_settings_from_app(app_instance)
    poll_seconds = max(5.0, float(settings.idle_backfill_poll_seconds))

    # Brief startup grace period so initial readiness probes complete first
    await asyncio.sleep(min(15.0, poll_seconds))

    while True:
        try:
            if (
                settings.scan_report_enabled
                and settings.idle_scan_report_backfill_enabled
                and is_gateway_idle(app_instance, settings.idle_backfill_quiet_seconds)
            ):
                summary = await backfill_missing_scan_reports(
                    settings=settings,
                    app_instance=app_instance,
                    limit=max(1, int(settings.idle_backfill_batch_size)),
                    item_delay_seconds=max(0.0, float(settings.idle_backfill_item_delay_seconds)),
                    respect_idle=True,
                )
                if summary.get("created", 0) > 0 or summary.get("quarantined", 0) > 0:
                    logger.info(
                        "[CACHE] IDLE_SCAN_REPORT_BACKFILL created=%d quarantined=%d remaining=%d yielded=%s",
                        summary["created"],
                        summary["quarantined"],
                        summary["remaining_missing"],
                        summary["yielded_for_traffic"],
                    )
                    append_activity_event(
                        settings.activity_log_path,
                        source="scheduler",
                        event="IDLE_SCAN_REPORT_BACKFILL",
                        ecosystem="all",
                        details=(
                            f"created={summary['created']} quarantined={summary['quarantined']} "
                            f"remaining={summary['remaining_missing']} "
                            f"yielded={summary['yielded_for_traffic']}"
                        ),
                    )
                if summary.get("remaining_missing", 0) == 0 or (
                    summary.get("processed", 0) > 0
                    and summary.get("created", 0) == 0
                    and summary.get("quarantined", 0) == 0
                ):
                    # All cached artifacts have scan reports (or no progress was made); back off
                    await asyncio.sleep(max(300.0, poll_seconds))
                    continue
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            logger.warning("[CACHE] IDLE_SCAN_REPORT_BACKFILL failed: %s", exc)
        await asyncio.sleep(poll_seconds)


@asynccontextmanager
async def lifespan(app: FastAPI):
    """Initialize storage directories, signing authorities, and message bus/worker."""
    settings = get_settings_from_app(app)
    initialize_storage_and_keys(settings)
    bus = get_job_bus(app, settings)
    stop_event = asyncio.Event()
    rescan_task: asyncio.Task[Any] | None = None
    backfill_task: asyncio.Task[Any] | None = None
    worker_task: asyncio.Task[Any] | None = None
    digest_task: asyncio.Task[Any] | None = None
    if settings.gatekeeper_role != "frontend":
        if settings.cve_rescan_interval_seconds > 0:
            rescan_task = asyncio.create_task(_hourly_cve_rescan_loop(app))
        if settings.scan_report_enabled and settings.idle_scan_report_backfill_enabled:
            backfill_task = asyncio.create_task(_idle_scan_report_backfill_loop(app))
        if os.getenv("DIGEST_ENABLED", "false").lower() in {"1", "true", "yes"}:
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
                consumer_name=f"engine-{settings.gatekeeper_role}",
                max_concurrency=settings.engine_max_concurrency,
                stop_event=stop_event,
            )
        )
    try:
        yield
    finally:
        stop_event.set()
        for task in (rescan_task, backfill_task, digest_task, worker_task):
            if task is not None:
                task.cancel()
                try:
                    await task
                except asyncio.CancelledError:
                    pass
        await bus.close()
        app.state.job_bus = None


APP_VERSION = os.environ.get("APP_VERSION", "").strip() or "1.7.0"

app = FastAPI(
    title="Trusted OSS Supply Chain Gatekeeper",
    description=(
        "Decoupled Frontend/Engine OSS supply chain gateway with Valkey/Redis Streams bus, "
        "Harbor Chainguard OCI proxy cache, ClamAV antivirus inspection, Trivy/NVD vulnerability gating, "
        "GPG/Cosign signing, and NIST FIPS 204 ML-DSA-65 Post-Quantum Cryptography dual-signing."
    ),
    version=APP_VERSION,
    lifespan=lifespan,
)


@app.middleware("http")
async def _track_pull_traffic_middleware(request: Request, call_next):
    """Track active registry/package pull-through traffic so idle backfill yields immediately."""
    path = request.url.path or ""
    is_pull = path.startswith(_IDLE_TRAFFIC_PREFIXES)
    if is_pull:
        request.app.state.active_pull_requests = (
            int(getattr(request.app.state, "active_pull_requests", 0) or 0) + 1
        )
        request.app.state.last_pull_traffic_ts = time.monotonic()
    try:
        return await call_next(request)
    finally:
        if is_pull:
            cur = int(getattr(request.app.state, "active_pull_requests", 1) or 1)
            request.app.state.active_pull_requests = max(0, cur - 1)
            request.app.state.last_pull_traffic_ts = time.monotonic()


@app.exception_handler(PolicyBlockedError)
async def _handle_policy_blocked_451(
    request: Request, exc: PolicyBlockedError
) -> Response:
    settings = get_settings(request)
    return build_451_response(request, exc, settings)


def _raise_if_quarantined(
    settings: Settings,
    ecosystem: str,
    rel_path: str,
    cache_namespace: str = "",
) -> None:
    """If the requested artifact was quarantined, immediately raise a rich HTTP 451."""
    q = lookup_quarantined_artifact(settings, ecosystem, rel_path)
    if not q:
        return
    comp = str(q.get("component") or "").strip()
    ver = str(q.get("version") or "").strip()
    if not comp or not ver:
        extracted_comp, extracted_ver = extract_package_coordinates(ecosystem, rel_path)
        comp = comp or extracted_comp
        ver = ver or extracted_ver
    max_cvss = float(q.get("max_cvss", 0.0) or 0.0)
    cve_ids = [str(c).strip() for c in (q.get("cve_ids") or []) if str(c).strip()]
    cve_status = str(q.get("cve_status") or "QUARANTINED")
    if "MALWARE" in cve_status.upper() or "MALWARE-CLAMAV" in cve_ids:
        reason = f"Artifact quarantined due to malware detection ({cve_status})"
        clamav_status = cve_status
    else:
        reason = (
            f"Artifact quarantined by security policy (max CVSS {max_cvss:.1f} >= "
            f"{settings.cvss_fail_threshold:.1f})"
        )
        clamav_status = "OK"
    raise PolicyBlockedError(
        ecosystem=ecosystem,
        component=comp,
        version=ver,
        artifact=str(q.get("artifact") or rel_path),
        reason=reason,
        policy_status="QUARANTINED",
        max_cvss=max_cvss,
        cvss_threshold=settings.cvss_fail_threshold,
        cve_ids=cve_ids,
        cve_status=cve_status,
        clamav_status=clamav_status,
        quarantined_at=str(q.get("quarantined_at") or ""),
        cache_namespace=cache_namespace,
    )


class DiscoverRequest(BaseModel):
    """Optional parameters for dynamic project component discovery."""

    scan_roots: list[str] | None = Field(default=None, max_length=20)
    include_github: bool = False
    github_username: str | None = None
    max_projects: int = Field(default=30, ge=1, le=200)
    save_to_catalog: bool = True
    warm: bool = False
    ecosystems: list[str] | None = None
    concurrency: int | None = None


class WarmRequest(BaseModel):
    """Optional parameters for dynamic catalog warming."""

    discover: bool = False
    scan_roots: list[str] | None = Field(default=None, max_length=20)
    include_github: bool = False
    github_username: str | None = None
    max_projects: int = Field(default=30, ge=1, le=200)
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


async def quarantine_scan_sign_and_promote(
    staged_file: Path,
    dest_file: Path,
    ecosystem: str,
    artifact_rel_path: str,
    settings: Settings,
    simulated_cvss: float = 0.0,
    oci_layer_paths: list[Path] | None = None,
) -> dict[str, Any]:
    """Execute the Quarantine -> ClamAV -> CVE -> GPG + ML-DSA-65 Dual Sign -> Trusted Promotion pipeline."""
    pkg_name, pkg_version = extract_package_coordinates(ecosystem, artifact_rel_path)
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
    if not verdict.passed:
        staged_file.unlink(missing_ok=True)
        logger.warning(
            "[CACHE] BLOCKED ecosystem=%s artifact=%s version=%s clamav=%s cve_status=%s max_cvss=%.1f cves=%s reason=%s",
            ecosystem,
            artifact_rel_path,
            pkg_version or "unknown",
            verdict.clamav_status,
            verdict.cve_status,
            verdict.max_cvss,
            ",".join(verdict.cve_ids) if verdict.cve_ids else "none",
            verdict.reason,
        )
        raise PolicyBlockedError(
            ecosystem=ecosystem,
            component=pkg_name,
            version=pkg_version or "unknown",
            artifact=artifact_rel_path,
            reason=verdict.reason,
            policy_status="BLOCKED",
            max_cvss=verdict.max_cvss,
            cvss_threshold=settings.cvss_fail_threshold,
            cve_ids=verdict.cve_ids,
            cve_status=verdict.cve_status,
            clamav_status=verdict.clamav_status,
            cache_namespace=artifact_rel_path.split("/", 1)[0] if ecosystem == "oci" and "/" in artifact_rel_path else "",
        )

    try:
        sig_file = sign_artifact_detached_gpg(
            artifact_path=staged_file,
            gnupghome=settings.gnupghome,
            passphrase=settings.gpg_passphrase,
            key_id=settings.gpg_key_id or settings.gpg_key_email,
        )
    except SigningError as exc:
        staged_file.unlink(missing_ok=True)
        raise HTTPException(status_code=500, detail=str(exc)) from exc

    pqc_sig_file: Path | None = None
    if settings.pqc_signing_enabled:
        try:
            pqc_sig_file = sign_artifact_mldsa65(
                artifact_path=staged_file,
                privkey_path=settings.mldsa_private_key_path,
            )
        except SigningError as exc:
            staged_file.unlink(missing_ok=True)
            sig_file.unlink(missing_ok=True)
            raise HTTPException(status_code=500, detail=str(exc)) from exc

    digests = compute_digests(staged_file)

    extra_sidecars: dict[str, Path] = {}
    staged_bom_cleanup: list[Path] = []
    sbom_rel = ""
    cbom_rel = ""
    cbom_sha256 = ""
    sbom_sha256 = ""
    cbom_asset_count = 0
    cbom_scan_status = ""
    scan_report_rel = ""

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
            sbom_sha256 = compute_file_sha256(sbom_path)
            cbom_sha256 = compute_file_sha256(cbom_path)
            sbom_rel = f"{artifact_rel_path}.sbom.cdx.json"
            cbom_rel = f"{artifact_rel_path}.cbom.cdx.json"
            extra_sidecars[".sbom.cdx.json"] = sbom_path
            extra_sidecars[".cbom.cdx.json"] = cbom_path

            for bom_suffix, bom_file in ((".sbom.cdx.json", sbom_path), (".cbom.cdx.json", cbom_path)):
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
                "[CACHE] BOM generation/signing failed for %s (%s): %s",
                artifact_rel_path,
                ecosystem,
                exc,
            )

    if settings.scan_report_enabled:
        try:
            init_report_doc = build_scan_report_document(
                ecosystem=ecosystem,
                pkg_name=pkg_name,
                pkg_version=pkg_version,
                artifact_rel_path=artifact_rel_path,
                digests=digests,
                findings=list(verdict.findings),
                max_cvss=verdict.max_cvss,
                cve_status=verdict.cve_status,
                scanner_sources=[settings.cve_scanner_mode or "auto"],
                clamav_status=verdict.clamav_status,
                clamav_db_version=verdict.clamav_db_version,
                sbom_sha256=sbom_sha256,
            )
            sr_tmp, sr_gpg, sr_pqc, _ = write_and_sign_scan_report(
                artifact_path=staged_file,
                report_doc=init_report_doc,
                settings=settings,
                atomic_in_place=False,
            )
            scan_report_rel = f"{artifact_rel_path}{SCAN_REPORT_SUFFIX}"
            extra_sidecars[SCAN_REPORT_SUFFIX] = sr_tmp
            staged_bom_cleanup.append(sr_tmp)
            if sr_gpg:
                extra_sidecars[f"{SCAN_REPORT_SUFFIX}.asc"] = sr_gpg
                staged_bom_cleanup.append(sr_gpg)
            if sr_pqc:
                extra_sidecars[f"{SCAN_REPORT_SUFFIX}.mldsa65"] = sr_pqc
                staged_bom_cleanup.append(sr_pqc)
        except Exception as exc:
            logger.warning(
                "[CACHE] Initial scan report generation/signing failed for %s (%s): %s",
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

    append_activity_event(
        settings.activity_log_path,
        source="gatekeeper",
        event="NEW_VERSION_ADDED" if has_existing_component else "NEW_ARTIFACT_ADDED",
        ecosystem=ecosystem,
        component=pkg_name or artifact_rel_path,
        version=pkg_version or "unknown",
        details=f"artifact={artifact_rel_path} sha256={digests.sha256[:12]} cbom={cbom_scan_status or 'disabled'}",
    )

    record = append_provenance_record(
        provenance_log_path=settings.provenance_log_path,
        ecosystem=ecosystem,
        artifact_rel_path=artifact_rel_path,
        sha256=digests.sha256,
        sha384=digests.sha384,
        sha512=digests.sha512,
        clamav_status=verdict.clamav_status,
        cve_status=verdict.cve_status,
        signature_file=f"{artifact_rel_path}.asc",
        signature_file_mldsa=f"{artifact_rel_path}.mldsa65" if settings.pqc_signing_enabled else "",
        hmac_key=_get_provenance_hmac_key(settings),
        max_cvss=verdict.max_cvss,
        cve_ids=verdict.cve_ids,
        sbom_file=sbom_rel,
        cbom_file=cbom_rel,
        cbom_sha256=cbom_sha256,
        cbom_asset_count=cbom_asset_count,
        cbom_scan_status=cbom_scan_status,
        clamav_db_version=verdict.clamav_db_version,
        scan_report_file=scan_report_rel,
    )
    logger.info(
        "[CACHE] PROMOTED ecosystem=%s artifact=%s version=%s clamav=%s cve_status=%s max_cvss=%.1f cves=%s sha256=%s pqc=%s",
        ecosystem,
        artifact_rel_path,
        pkg_version or "unknown",
        verdict.clamav_status,
        verdict.cve_status,
        verdict.max_cvss,
        ",".join(verdict.cve_ids) if verdict.cve_ids else "none",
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
    """Exchange an OCI 401 Bearer challenge for a pull token with SSRF validation."""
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

    base_host = (urlparse(base).hostname or "").lower().rstrip(".")
    configured = {base_host} if base_host else set()
    _validate_http_url(token_url, configured_hosts=configured)
    token_resp = await ssrf_safe_get(
        client, token_url, params=token_params, configured_hosts=configured
    )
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
    base_host = (urlparse(base).hostname or "").lower().rstrip(".")
    configured = {base_host} if base_host else set()
    headers = {"Accept": OCI_ACCEPT_HEADER}

    async with httpx.AsyncClient(follow_redirects=False, timeout=60.0) as client:
        resp = await ssrf_safe_get(
            client, manifest_url, headers=headers, configured_hosts=configured
        )
        if resp.status_code == 401:
            token = await _acquire_oci_bearer_token(
                client, base, repo_path, resp.headers.get("www-authenticate", "")
            )
            if token:
                headers["Authorization"] = f"Bearer {token}"
                resp = await ssrf_safe_get(
                    client, manifest_url, headers=headers, configured_hosts=configured
                )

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
    base_host = (urlparse(base).hostname or "").lower().rstrip(".")
    configured = {base_host} if base_host else set()
    headers = {"Accept": OCI_ACCEPT_HEADER}
    layer_paths: list[Path] = []
    staging_dir.mkdir(parents=True, exist_ok=True)

    try:
        async with httpx.AsyncClient(follow_redirects=False, timeout=90.0) as client:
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
                resp = await ssrf_safe_get(
                    client, plat_url, headers=headers, configured_hosts=configured
                )
                if resp.status_code == 401:
                    token = await _acquire_oci_bearer_token(
                        client, base, repo_path, resp.headers.get("www-authenticate", "")
                    )
                    if token:
                        headers["Authorization"] = f"Bearer {token}"
                        resp = await ssrf_safe_get(
                            client, plat_url, headers=headers, configured_hosts=configured
                        )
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
                resp = await ssrf_safe_get(
                    client, blob_url, headers=headers, configured_hosts=configured
                )
                if resp.status_code == 401:
                    token = await _acquire_oci_bearer_token(
                        client, base, repo_path, resp.headers.get("www-authenticate", "")
                    )
                    if token:
                        headers["Authorization"] = f"Bearer {token}"
                        resp = await ssrf_safe_get(
                            client, blob_url, headers=headers, configured_hosts=configured
                        )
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


_OCI_SHA256_DIGEST_RE = re.compile(r"^sha256:[0-9a-f]{64}$")


async def _fetch_oci_bearer_token(
    client: httpx.AsyncClient,
    base: str,
    repo_path: str,
    www_authenticate: str,
) -> str:
    """Negotiate an RFC 6750 Bearer token from an OCI registry WWW-Authenticate challenge."""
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

    base_host = (urlparse(base).hostname or "").lower().rstrip(".")
    configured = {base_host} if base_host else set()
    _validate_http_url(token_url, configured_hosts=configured)
    token_resp = await ssrf_safe_get(
        client, token_url, params=token_params, configured_hosts=configured
    )
    if token_resp.status_code == 200:
        token_json = token_resp.json()
        return token_json.get("token") or token_json.get("access_token") or ""
    return ""


async def fetch_upstream_oci_blob(
    upstream_base_url: str,
    repo_path: str,
    digest: str,
    staged_file: Path,
    max_bytes: int,
) -> None:
    """Stream an OCI blob (e.g. Homebrew bottle tar.gz or image layer) with Bearer auth and SHA-256 verification."""
    if not _OCI_SHA256_DIGEST_RE.match(digest):
        raise HTTPException(status_code=400, detail=f"Invalid OCI blob digest: {digest}")

    base = upstream_base_url.rstrip("/")
    blob_url = f"{base}/v2/{repo_path}/blobs/{digest}"
    base_host = (urlparse(base).hostname or "").lower().rstrip(".")
    configured = {base_host} if base_host else set()
    _validate_http_url(blob_url, configured_hosts=configured)
    staged_file.parent.mkdir(parents=True, exist_ok=True)

    async def _stream_once(client: httpx.AsyncClient, headers: dict[str, str]) -> tuple[int, str]:
        async with ssrf_safe_stream(
            client, blob_url, headers=headers, configured_hosts=configured
        ) as resp:
            if resp.status_code == 401:
                www_auth = resp.headers.get("www-authenticate", "")
                token = await _fetch_oci_bearer_token(client, base, repo_path, www_auth)
                return 401, token
            if resp.status_code != 200:
                return resp.status_code, ""

            content_len = resp.headers.get("content-length")
            if content_len and content_len.isdigit() and int(content_len) > max_bytes:
                raise HTTPException(
                    status_code=413,
                    detail=f"Upstream OCI blob exceeds maximum allowed size ({max_bytes} bytes)",
                )

            hasher = hashlib.sha256()
            written = 0
            try:
                with staged_file.open("wb") as fh:
                    async for chunk in resp.aiter_bytes(chunk_size=65536):
                        written += len(chunk)
                        if written > max_bytes:
                            raise HTTPException(
                                status_code=413,
                                detail=f"Upstream OCI blob exceeds maximum allowed size ({max_bytes} bytes)",
                            )
                        hasher.update(chunk)
                        fh.write(chunk)
            except Exception:
                staged_file.unlink(missing_ok=True)
                raise

            actual_digest = f"sha256:{hasher.hexdigest()}"
            if actual_digest != digest:
                staged_file.unlink(missing_ok=True)
                raise HTTPException(
                    status_code=502,
                    detail=(
                        f"Upstream OCI blob digest mismatch for {repo_path}@{digest}: "
                        f"got {actual_digest}"
                    ),
                )
            return 200, ""

    async with httpx.AsyncClient(follow_redirects=False, timeout=120.0) as client:
        headers: dict[str, str] = {}
        status_code, token = await _stream_once(client, headers)
        if status_code == 401 and token:
            headers["Authorization"] = f"Bearer {token}"
            status_code, _ = await _stream_once(client, headers)

        if status_code != 200:
            raise HTTPException(
                status_code=404,
                detail=f"OCI blob not found upstream: {repo_path}@{digest} (HTTP {status_code})",
            )


async def ensure_maven_artifact_cached(
    base_rel_path: str, settings: Settings, app_instance: FastAPI | None = None
) -> tuple[Path, str]:
    """Ensure a Maven artifact is cached and GPG-signed, pulling from upstream on cache miss."""
    base_file = resolve_safe_relative_path(settings.trusted_maven_dir, base_rel_path)
    if base_file.exists():
        logger.info("[CACHE] HIT ecosystem=maven artifact=%s", base_rel_path)
        _record_artifact_requested(settings, "maven", base_rel_path, "HIT")
        return base_file, "HIT"

    if not settings.auto_promote_clean_artifacts:
        raise HTTPException(status_code=404, detail="Trusted Maven artifact not found")

    lock = _get_artifact_lock(app_instance or app, f"maven:{base_rel_path}")
    async with lock:
        if base_file.exists():
            return base_file, "HIT"

        upstream_urls = [
            u.strip() for u in settings.upstream_maven_url.split(",") if u.strip()
        ]
        staged_file = resolve_safe_relative_path(
            settings.quarantine_dir, f"maven/{base_rel_path}"
        )
        staged_file.parent.mkdir(parents=True, exist_ok=True)
        downloaded = False
        async with httpx.AsyncClient(follow_redirects=False, timeout=60.0) as client:
            for base_url in upstream_urls:
                candidate_url = f"{base_url.rstrip('/')}/{base_rel_path}"
                try:
                    if await _stream_download_to_file(
                        client,
                        candidate_url,
                        staged_file,
                        settings.max_artifact_bytes,
                        settings=settings,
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
        )
        _record_artifact_requested(settings, "maven", base_rel_path, "MISS")
        return base_file, "MISS"


async def ensure_pypi_artifact_cached(
    norm_pkg: str,
    base_filename: str,
    settings: Settings,
    app_instance: FastAPI | None = None,
) -> tuple[Path, str]:
    """Ensure a PyPI wheel/sdist is cached, scanned, and signed, pulling via PEP 503/691 on miss."""
    base_rel_path = f"{norm_pkg}/{base_filename}"
    base_file = resolve_safe_relative_path(settings.trusted_pypi_dir, base_rel_path)
    if base_file.exists():
        logger.info("[CACHE] HIT ecosystem=pypi artifact=%s", base_rel_path)
        _record_artifact_requested(settings, "pypi", base_rel_path, "HIT")
        return base_file, "HIT"

    if not settings.auto_promote_clean_artifacts:
        raise HTTPException(status_code=404, detail="Trusted PyPI artifact not found")

    target_app = app_instance or app
    lock = _get_artifact_lock(target_app, f"pypi:{base_rel_path}")
    async with lock:
        if base_file.exists():
            return base_file, "HIT"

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
        async with httpx.AsyncClient(follow_redirects=False, timeout=60.0) as client:
            for candidate_url in candidate_urls:
                try:
                    if await _stream_download_to_file(
                        client,
                        candidate_url,
                        staged_file,
                        settings.max_artifact_bytes,
                        settings=settings,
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
    """Ensure a Chainguard/OCI manifest is cached, scanned, and GPG-signed in Harbor storage."""
    rel_manifest_path = f"{repo_path}/manifests/{base_ref}"
    cache_root = (
        settings.harbor_oci_cache_dir
        if cache_namespace == "chainguard-cache"
        else settings.oss_data_root / "harbor" / "registry" / cache_namespace
    )
    base_file = resolve_safe_relative_path(cache_root, rel_manifest_path)
    if base_file.exists():
        logger.info("[CACHE] HIT ecosystem=oci namespace=%s artifact=%s", cache_namespace, rel_manifest_path)
        _record_artifact_requested(settings, "oci", rel_manifest_path, "HIT")
        return base_file, "HIT"

    if not settings.auto_promote_clean_artifacts:
        raise HTTPException(status_code=404, detail="Cached OCI manifest not found")

    lock = _get_artifact_lock(app_instance or app, f"oci:{cache_namespace}:{rel_manifest_path}")
    async with lock:
        if base_file.exists():
            return base_file, "HIT"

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
            )
        finally:
            shutil.rmtree(layer_dir, ignore_errors=True)
        _record_artifact_requested(settings, "oci", rel_manifest_path, "MISS")
        return base_file, "MISS"


def _get_oci_blob_semaphore(app_instance: FastAPI, settings: Settings) -> asyncio.Semaphore:
    """Return a bounded asyncio.Semaphore capping concurrent cold-miss OCI blob scans."""
    limit = max(1, int(settings.max_concurrent_oci_blob_scans))
    sem = getattr(app_instance.state, "oci_blob_semaphore", None)
    sem_limit = getattr(app_instance.state, "oci_blob_semaphore_limit", None)
    if sem is None or sem_limit != limit:
        sem = asyncio.Semaphore(limit)
        app_instance.state.oci_blob_semaphore = sem
        app_instance.state.oci_blob_semaphore_limit = limit
    return sem


def _get_oci_blob_tasks(app_instance: FastAPI) -> dict[str, asyncio.Task[Path]]:
    """Return the in-flight single-flight OCI blob warming task map."""
    tasks = getattr(app_instance.state, "oci_blob_tasks", None)
    if tasks is None:
        tasks = {}
        app_instance.state.oci_blob_tasks = tasks
    return tasks


async def ensure_oci_blob_cached(
    repo_path: str,
    base_digest: str,
    settings: Settings,
    upstream_base_url: str | None = None,
    cache_namespace: str = "chainguard-cache",
    app_instance: FastAPI | None = None,
) -> tuple[Path, str]:
    """Ensure an OCI blob (e.g. Homebrew bottle or image layer) is cached, scanned, and signed.

    Uses a bounded scan semaphore and single-flight background warming with HTTP 429
    Retry-After backpressure so parallel containerd/Docker pulls never hit client
    ResponseHeaderTimeout on cold cache misses.
    """
    if not _OCI_SHA256_DIGEST_RE.match(base_digest):
        raise HTTPException(status_code=400, detail=f"Invalid OCI blob digest: {base_digest}")

    rel_blob_path = f"{repo_path}/blobs/{base_digest}"
    cache_root = (
        settings.harbor_oci_cache_dir
        if cache_namespace == "chainguard-cache"
        else settings.oss_data_root / "harbor" / "registry" / cache_namespace
    )
    base_file = resolve_safe_relative_path(cache_root, rel_blob_path)
    if base_file.exists():
        logger.info("[CACHE] HIT ecosystem=oci-blob namespace=%s artifact=%s", cache_namespace, rel_blob_path)
        _record_artifact_requested(settings, "oci", rel_blob_path, "HIT")
        return base_file, "HIT"

    if not settings.auto_promote_clean_artifacts:
        raise HTTPException(status_code=404, detail="Cached OCI blob not found")

    target_app = app_instance or app
    retry_after = max(1, int(settings.oci_blob_retry_after_seconds))
    sync_wait = float(settings.oci_blob_sync_wait_seconds)
    use_429_backpressure = sync_wait > 0
    sem = _get_oci_blob_semaphore(target_app, settings)
    tasks = _get_oci_blob_tasks(target_app)
    task_key = f"{cache_namespace}:{rel_blob_path}"

    existing_task = tasks.get(task_key)
    if existing_task is not None:
        if not existing_task.done():
            if use_429_backpressure:
                raise HTTPException(
                    status_code=429,
                    detail="OCI blob scan in progress; retry shortly",
                    headers={
                        "Retry-After": str(retry_after),
                        "X-Cache-Status": "WARMING",
                    },
                )
            await asyncio.shield(existing_task)
            return base_file, "HIT"
        tasks.pop(task_key, None)
        exc = existing_task.exception()
        if exc is not None:
            raise exc
        if base_file.exists():
            return base_file, "HIT"

    async def _run_blob_pipeline() -> Path:
        async with sem:
            if base_file.exists():
                return base_file
            staged_file = resolve_safe_relative_path(
                settings.quarantine_dir, f"oci/{cache_namespace}/{rel_blob_path}"
            )
            await fetch_upstream_oci_blob(
                upstream_base_url=upstream_base_url or settings.upstream_chainguard_url,
                repo_path=repo_path,
                digest=base_digest,
                staged_file=staged_file,
                max_bytes=settings.max_artifact_bytes,
            )
            await quarantine_scan_sign_and_promote(
                staged_file=staged_file,
                dest_file=base_file,
                ecosystem="oci-harbor",
                artifact_rel_path=f"{cache_namespace}/{rel_blob_path}",
                settings=settings,
            )
            _record_artifact_requested(settings, "oci", rel_blob_path, "MISS")
            return base_file

    queue_saturated = sem.locked()
    task = asyncio.create_task(_run_blob_pipeline())
    tasks[task_key] = task

    if use_429_backpressure and queue_saturated:
        logger.info(
            "[CACHE] BACKPRESSURE ecosystem=oci-blob namespace=%s artifact=%s status=QUEUED retry_after=%ds",
            cache_namespace,
            rel_blob_path,
            retry_after,
        )
        raise HTTPException(
            status_code=429,
            detail="OCI blob scan queue busy; queued in background, retry shortly",
            headers={
                "Retry-After": str(retry_after),
                "X-Cache-Status": "QUEUED",
            },
        )

    try:
        if use_429_backpressure:
            await asyncio.wait_for(asyncio.shield(task), timeout=sync_wait)
        else:
            await asyncio.shield(task)
    except asyncio.TimeoutError:
        logger.info(
            "[CACHE] BACKPRESSURE ecosystem=oci-blob namespace=%s artifact=%s status=WARMING retry_after=%ds",
            cache_namespace,
            rel_blob_path,
            retry_after,
        )
        raise HTTPException(
            status_code=429,
            detail="OCI blob scan still in progress; retry shortly",
            headers={
                "Retry-After": str(retry_after),
                "X-Cache-Status": "WARMING",
            },
        ) from None
    except Exception:
        tasks.pop(task_key, None)
        raise

    tasks.pop(task_key, None)
    return base_file, "MISS"


@app.api_route("/healthz", methods=["GET", "HEAD"])
async def healthz(
    request: Request,
    settings: Annotated[Settings, Depends(get_settings)],
) -> dict[str, Any]:
    """Liveness and readiness probe."""
    pubkey = settings.public_keys_dir / "trusted-oss-pubkey.asc"
    bus = get_job_bus(request.app, settings)
    return {
        "status": "ok",
        "version": request.app.version,
        "role": settings.gatekeeper_role,
        "bus_backend": bus.backend_name,
        "signing_authority_ready": pubkey.exists(),
        "cvss_fail_threshold": settings.cvss_fail_threshold,
    }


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

    if not requested_file.exists():
        _raise_if_quarantined(
            settings, "oci", f"{repo_path}/manifests/{base_ref}", cache_namespace="chainguard-cache"
        )

    base_file, cache_status = await ensure_oci_manifest_cached(
        repo_path=repo_path, base_ref=base_ref, settings=settings
    )

    if not requested_file.exists():
        raise HTTPException(status_code=404, detail="Cached OCI manifest companion not found")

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
    media_type = _detect_oci_manifest_media_type(requested_file, reference)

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

    normalized_repo_path = _normalize_oci_repo_path(registry_alias, repo_path)
    cache_root = (
        settings.harbor_oci_cache_dir
        if registry_alias == "chainguard-cache"
        else settings.oss_data_root / "harbor" / "registry" / registry_alias
    )
    rel_requested = f"{normalized_repo_path}/manifests/{reference}"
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

    if not requested_file.exists():
        _raise_if_quarantined(
            settings,
            "oci",
            f"{normalized_repo_path}/manifests/{base_ref}",
            cache_namespace=registry_alias,
        )

    base_file, cache_status = await ensure_oci_manifest_cached(
        repo_path=normalized_repo_path,
        base_ref=base_ref,
        settings=settings,
        upstream_base_url=settings.upstream_chainguard_url if registry_alias == "chainguard-cache" else upstream_base,
        cache_namespace=registry_alias,
        app_instance=request.app,
    )

    if not requested_file.exists():
        raise HTTPException(status_code=404, detail="Cached OCI manifest companion not found")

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
    media_type = _detect_oci_manifest_media_type(requested_file, reference)

    return FileResponse(
        requested_file,
        media_type=media_type,
        headers={
            "X-Cache-Status": cache_status,
            "Docker-Content-Digest": f"sha256:{digest_val}",
            "Docker-Distribution-API-Version": "registry/2.0",
        },
    )


@app.api_route("/v2/virtual/{registry_alias}/{repo_path:path}/blobs/{digest}", methods=["GET", "HEAD"])
async def get_virtual_oci_blob(
    registry_alias: str,
    repo_path: str,
    digest: str,
    request: Request,
    settings: Annotated[Settings, Depends(get_settings)],
) -> FileResponse:
    """Virtual OCI Blob Proxy: pull on miss (container layers & Homebrew bottles), scan, sign, and serve."""
    upstream_base = OCI_REGISTRY_ALIASES.get(registry_alias)
    if not upstream_base:
        raise HTTPException(
            status_code=404,
            detail=f"Unknown virtual OCI registry alias: {registry_alias}",
        )

    normalized_repo_path = _normalize_oci_repo_path(registry_alias, repo_path)
    cache_root = (
        settings.harbor_oci_cache_dir
        if registry_alias == "chainguard-cache"
        else settings.oss_data_root / "harbor" / "registry" / registry_alias
    )

    base_digest = digest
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
        if digest.endswith(suffix):
            base_digest = digest[: -len(suffix)]
            break

    if not _OCI_SHA256_DIGEST_RE.match(base_digest):
        raise HTTPException(status_code=400, detail=f"Invalid OCI blob digest: {base_digest}")

    rel_requested = f"{normalized_repo_path}/blobs/{digest}"
    try:
        requested_file = resolve_safe_relative_path(cache_root, rel_requested)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    # Serve attached OCI 1.1 Referrers CycloneDX CBOM/SBOM blobs before upstream pull-through.
    if digest == base_digest:
        manifests_dir = _resolve_oci_manifests_dir(settings, registry_alias, normalized_repo_path)
        target_hex = base_digest.split(":", 1)[1]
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

    base_file, cache_status = await ensure_oci_blob_cached(
        repo_path=normalized_repo_path,
        base_digest=base_digest,
        settings=settings,
        upstream_base_url=settings.upstream_chainguard_url if registry_alias == "chainguard-cache" else upstream_base,
        cache_namespace=registry_alias,
        app_instance=request.app,
    )

    if not requested_file.exists():
        raise HTTPException(status_code=404, detail="Cached OCI blob companion not found")

    base_sig = base_file.with_name(f"{base_file.name}.asc")
    if requested_file.name.endswith(".mldsa65") and settings.pqc_signing_enabled:
        target_for_sig = requested_file.with_name(requested_file.name[: -len(".mldsa65")])
        if not verify_artifact_mldsa65(target_for_sig, requested_file, settings.mldsa_public_key_path):
            raise HTTPException(
                status_code=403,
                detail="Integrity violation: OCI blob lacks a valid Trusted OSS ML-DSA-65 PQC signature",
            )
    elif not verify_artifact_signature(base_file, base_sig, settings.gnupghome):
        raise HTTPException(
            status_code=403,
            detail="Integrity violation: OCI blob lacks a valid Trusted OSS GPG signature",
        )

    media_type = "application/octet-stream"
    if digest.endswith((".asc", ".mldsa65", ".sha256", ".sha384", ".sha512")):
        media_type = "text/plain; charset=utf-8"
    elif digest.endswith(".cdx.json"):
        media_type = "application/vnd.cyclonedx+json"

    return FileResponse(
        requested_file,
        media_type=media_type,
        headers={
            "X-Cache-Status": cache_status,
            "Docker-Content-Digest": base_digest,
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

    allowed_bases = [
        Path(r.strip()).resolve()
        for r in settings.workspace_scan_roots.split(",")
        if r.strip()
    ]
    roots: list[Path] = []
    if scan_roots:
        if len(scan_roots) > 20:
            raise ValueError("scan_roots cannot exceed 20 entries")
        for r in scan_roots:
            if not r:
                continue
            resolved_root = Path(r).resolve()
            if allowed_bases and not any(
                resolved_root == base or resolved_root.is_relative_to(base)
                for base in allowed_bases
            ):
                raise ValueError(
                    f"Requested scan_root {r!r} is outside allowed WORKSPACE_SCAN_ROOTS"
                )
            roots.append(resolved_root)
    elif allowed_bases:
        roots = allowed_bases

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
    should_enqueue = wait is False or (wait is None and settings.gatekeeper_role == "frontend")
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
    x_gatekeeper_token: Annotated[str | None, Header()] = None,
) -> dict[str, Any]:
    """Return current cache status for Chainguard containers, Maven, and PyPI components."""
    require_admin_token(x_gatekeeper_token, settings)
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
    """Parse a comma-separated ecosystem parameter ('oci,maven,pypi,homebrew' or 'all')."""
    if not ecosystem:
        return None
    tokens = [t.strip().lower() for t in ecosystem.split(",") if t.strip()]
    if not tokens or "all" in tokens:
        return None
    invalid = [t for t in tokens if t not in {"oci", "maven", "pypi", "homebrew"}]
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


_CATALOG_VULN_CACHE_TTL_SECONDS = 15.0
_CATALOG_VULN_CACHE_MAX_ENTRIES = 64
_CATALOG_VULN_CACHE: dict[tuple[Any, ...], tuple[float, dict[str, Any]]] = {}


def _catalog_fs_fingerprint(settings: Settings) -> tuple[int, int]:
    """Cheap O(1) stat fingerprint to invalidate the catalog disk-walk cache on writes."""
    prov_mtime = 0
    quar_mtime = 0
    try:
        prov_mtime = settings.provenance_log_path.stat().st_mtime_ns
    except OSError:
        pass
    try:
        quar_mtime = settings.quarantine_dir.stat().st_mtime_ns
    except OSError:
        pass
    return prov_mtime, quar_mtime


@app.get("/catalog/vulnerabilities")
async def get_catalog_vulnerabilities(
    settings: Annotated[Settings, Depends(get_settings)],
    ecosystem: str | None = None,
    components: str | None = None,
    verify_signatures: bool = False,
    x_gatekeeper_token: Annotated[str | None, Header()] = None,
) -> dict[str, Any]:
    """Return all cached components on disk with per-version signature, CVE status, and caching history."""
    if verify_signatures:
        require_admin_token(x_gatekeeper_token, settings)

    cache_key = (
        str(settings.oss_data_root),
        ecosystem or "",
        components or "",
        bool(verify_signatures),
        _catalog_fs_fingerprint(settings),
    )
    now_mono = time.monotonic()
    cached_entry = _CATALOG_VULN_CACHE.get(cache_key)
    if cached_entry is not None and (now_mono - cached_entry[0]) < _CATALOG_VULN_CACHE_TTL_SECONDS:
        return cached_entry[1]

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
                        "has_scan_report": path.with_name(f"{path.name}{SCAN_REPORT_SUFFIX}").is_file(),
                        "last_scanned_at": str(prov.get("timestamp", "")),
                    }
                )

    # 2. Trusted Maven, PyPI & Homebrew caches
    for eco, root_dir in (
        ("maven", settings.trusted_maven_dir),
        ("pypi", settings.trusted_pypi_dir),
        ("homebrew", settings.trusted_homebrew_bottles_dir),
    ):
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
                    "has_scan_report": path.with_name(f"{path.name}{SCAN_REPORT_SUFFIX}").is_file(),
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
        "scan_reports_present": sum(1 for c in cached_components if c.get("has_scan_report")),
        "scan_reports_missing": sum(1 for c in cached_components if not c.get("has_scan_report")),
        "scan_report_coverage_pct": (
            round(
                100.0 * sum(1 for c in cached_components if c.get("has_scan_report")) / len(cached_components),
                1,
            )
            if cached_components
            else 100.0
        ),
    }
    result = {
        "cvss_fail_threshold": settings.cvss_fail_threshold,
        "ecosystem_filter": ",".join(sorted(eco_filters)) if eco_filters else "all",
        "component_filter": ",".join(comp_filters) if comp_filters else "all",
        "summary": summary,
        "components": cached_components,
        "quarantined": quarantined,
        "latest_tags": latest_tags,
        "history": history,
    }
    if len(_CATALOG_VULN_CACHE) >= _CATALOG_VULN_CACHE_MAX_ENTRIES:
        _CATALOG_VULN_CACHE.clear()
    _CATALOG_VULN_CACHE[cache_key] = (time.monotonic(), result)
    return result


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
    bounded_limit = max(1, min(limit, 500))
    advisories = build_vulnerability_advisories(
        quarantined=vuln_data["quarantined"],
        vulnerable_components=vuln_data["components"],
        ecosystem=ecosystem,
        component_filter=component,
        min_cvss=min_cvss,
        since_hours=since_hours,
        limit=bounded_limit,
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
    bounded_limit = max(1, min(limit, 500))
    advisories = build_vulnerability_advisories(
        quarantined=vuln_data["quarantined"],
        vulnerable_components=vuln_data["components"],
        ecosystem=ecosystem,
        component_filter=component,
        min_cvss=min_cvss,
        limit=bounded_limit,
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
    excluded_versions: set[str] | None = None,
) -> dict[str, str] | None:
    """Fetch the newest clean upstream version and tag it 'latest'."""
    skip_versions = {vulnerable_version}
    if excluded_versions:
        skip_versions.update(v for v in excluded_versions if v)

    if ecosystem == "pypi":
        upstream_urls = [u.strip() for u in settings.upstream_pypi_simple_url.split(",") if u.strip()]
        dists = await fetch_upstream_pypi_distributions(upstream_urls, component)
        enriched: list[tuple[str, dict[str, str]]] = []
        for d in dists:
            fname = d.get("filename", "")
            ver = d.get("version") or extract_package_coordinates("pypi", f"{component}/{fname}")[1]
            if ver and ver not in skip_versions:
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
            if ver in skip_versions:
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
    defer_missing_reports: bool = False,
    explicit_targets: list[tuple[str, Path, Path, str, str, str]] | None = None,
    prov_index_override: dict[str, dict[str, Any]] | None = None,
    item_delay_seconds: float | None = None,
) -> dict[str, Any]:
    """Rescan cached artifacts via SBOM PURL drift + ClamAV DB-version checks, refresh OCI 1.1 scan reports, and quarantine/upgrade vulnerable versions."""
    import app.scanner as scanner_mod

    active_ecosystems = ecosystems or {"oci", "maven", "pypi", "homebrew"}
    c_filters = comp_filters or []
    prov_index = (
        prov_index_override
        if prov_index_override is not None
        else _load_latest_provenance_map(settings.provenance_log_path)
    )
    effective_concurrency = max(
        1, concurrency or settings.rescan_concurrency or settings.warmup_concurrency
    )
    effective_item_delay = max(
        0.0,
        float(
            item_delay_seconds
            if item_delay_seconds is not None
            else settings.rescan_item_delay_seconds
        ),
    )
    sem = asyncio.Semaphore(effective_concurrency)
    scanned = 0
    clean_count = 0
    drift_updated_count = 0
    clamav_rescanned_count = 0
    clamav_rescan_deferred_count = 0
    clamav_rescan_budget = max(0, int(settings.clamav_rescan_max_per_sweep or 0))
    quarantined_items: list[dict[str, Any]] = []
    upgraded_items: list[dict[str, Any]] = []
    failed_upgrades: list[dict[str, Any]] = []
    pending_upgrades: list[dict[str, Any]] = []
    sweep_vulnerable_versions: dict[tuple[str, str], set[str]] = {}

    live_clamav_db_version = ""
    if settings.clamav_rescan_on_db_update:
        av_ver_ok, av_db_ver, _ = await scanner_mod.query_clamd_version(
            settings.clamav_host, settings.clamav_port, timeout=2.0
        )
        if av_ver_ok:
            live_clamav_db_version = av_db_ver

    targets: list[tuple[str, Path, Path, str, str, str]] = []
    if explicit_targets is not None:
        targets = list(explicit_targets)
    else:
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

        for eco, root_dir in (
            ("maven", settings.trusted_maven_dir),
            ("pypi", settings.trusted_pypi_dir),
            ("homebrew", settings.trusted_homebrew_bottles_dir),
        ):
            if eco not in active_ecosystems or not root_dir.is_dir():
                continue
            for path in sorted(root_dir.rglob("*")):
                if not path.is_file() or path.is_symlink() or path.name.endswith(_SIDECAR_SUFFIXES):
                    continue
                rel = path.relative_to(root_dir).as_posix()
                pkg_name, pkg_version = extract_package_coordinates(eco, rel)
                targets.append((eco, root_dir, path, rel, pkg_name or rel, pkg_version or "unknown"))

    async def _process_target(target: tuple[str, Path, Path, str, str, str]) -> None:
        nonlocal scanned, clean_count, drift_updated_count, clamav_rescanned_count, clamav_rescan_deferred_count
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
            detailed_findings: list[dict[str, Any]] = []
            scanner_sources: list[str] = []
            cve_status = "OSV_SKIPPED"

            prev_report = load_existing_scan_report(path)
            prev_summary = (
                extract_scan_report_summary(path.with_name(f"{path.name}{SCAN_REPORT_SUFFIX}"))
                if prev_report is not None
                else {}
            )
            prev_clamav_db = str(
                prev_summary.get("clamav_db_version") or prov_rec.get("clamav_db_version") or ""
            )
            effective_clamav_status = str(
                prev_summary.get("clamav_status") or prov_rec.get("clamav_status") or "RESCAN_CLEAN"
            )
            effective_clamav_db = prev_clamav_db

            # 1. ClamAV DB-version-gated rescan (only re-streams bytes when freshclam DB advances).
            # Skip when report generation is deferred for pre-upgrade artifacts (handled by idle backfill)
            # and honor CLAMAV_RESCAN_MAX_PER_SWEEP to prevent full-cache storms on low-CPU NAS hosts.
            malware_detected = False
            needs_clamav_rescan = (
                settings.clamav_rescan_on_db_update
                and bool(live_clamav_db_version)
                and live_clamav_db_version != prev_clamav_db
                and not (defer_missing_reports and prev_report is None)
            )
            if needs_clamav_rescan:
                if clamav_rescan_budget > 0 and clamav_rescanned_count >= clamav_rescan_budget:
                    clamav_rescan_deferred_count += 1
                else:
                    clamav_rescanned_count += 1
                    av_ok, av_status = await scanner_mod.scan_with_clamd_instream(
                        path,
                        settings.clamav_host,
                        settings.clamav_port,
                        required=False,
                    )
                    effective_clamav_status = av_status
                    effective_clamav_db = live_clamav_db_version
                    append_activity_event(
                        settings.activity_log_path,
                        source="remediation",
                        event="CLAMAV_DB_RESCAN",
                        ecosystem=eco,
                        component=component,
                        version=version,
                        details=(
                            f"clamav_db={prev_clamav_db or 'none'}->{live_clamav_db_version} "
                            f"status={av_status}"
                        ),
                    )
                    if not av_ok:
                        malware_detected = True

            # 2. SBOM-driven vulnerability evaluation (OSV batch + optional Trivy SBOM)
            sbom_path = path.with_name(f"{path.name}.sbom.cdx.json")
            sbom_purls = extract_sbom_purls(sbom_path) if settings.sbom_drift_scan_enabled else []
            ran_sbom_osv = False
            root_osv_checked = False
            if (
                mode in {"auto", "osv", "both"}
                and eco in {"maven", "pypi"}
                and component
                and version not in {"", "unknown", "latest"}
            ):
                ran_osv, o_cvss, o_ids, o_status = await scanner_mod.query_osv_vulnerabilities(
                    eco, component, version
                )
                root_osv_checked = True
                if ran_osv:
                    max_cvss = max(max_cvss, o_cvss)
                    cve_ids = sorted(set(cve_ids + o_ids))
                    cve_status = o_status
                    scanner_sources.append("OSV")
                    for cid in o_ids:
                        detailed_findings.append(
                            {
                                "id": cid,
                                "aliases": [],
                                "severity": "CRITICAL" if o_cvss >= 9.0 else "HIGH",
                                "cvss": o_cvss,
                                "affected_purl": sbom_purls[0] if sbom_purls else "",
                                "fixed_versions": [],
                                "source": "OSV",
                                "summary": "",
                            }
                        )

            batch_purls = sbom_purls[1:] if (root_osv_checked and len(sbom_purls) > 1) else (
                [] if root_osv_checked else sbom_purls
            )
            if mode in {"auto", "osv", "both"} and batch_purls:
                ran_sbom_osv, b_cvss, b_ids, b_findings, b_status = (
                    await scanner_mod.query_osv_batch_purls(batch_purls)
                )
                if ran_sbom_osv:
                    max_cvss = max(max_cvss, b_cvss)
                    cve_ids = sorted(set(cve_ids + b_ids))
                    detailed_findings.extend(b_findings)
                    cve_status = b_status if cve_status == "OSV_SKIPPED" else f"{cve_status}+{b_status}"
                    scanner_sources.append("OSV-SBOM")

            if mode in {"trivy", "both"}:
                if settings.sbom_drift_scan_enabled and sbom_path.is_file():
                    ran_trivy, t_cvss, t_ids, t_findings, t_status = (
                        await scanner_mod.scan_sbom_with_trivy(sbom_path)
                    )
                    if ran_trivy:
                        max_cvss = max(max_cvss, t_cvss)
                        cve_ids = sorted(set(cve_ids + t_ids))
                        detailed_findings.extend(t_findings)
                        cve_status = f"{cve_status}+{t_status}"
                        scanner_sources.append("Trivy-SBOM")
                else:
                    ran_trivy, t_cvss, t_ids, t_status = await scanner_mod.scan_with_trivy(path)
                    if ran_trivy:
                        max_cvss = max(max_cvss, t_cvss)
                        cve_ids = sorted(set(cve_ids + t_ids))
                        cve_status = f"{cve_status}+{t_status}"
                        scanner_sources.append("Trivy")

            # 3. Compute drift and refresh dual-signed CycloneDX 1.6 Scan Report (OCI 1.1 referrer)
            drift = compute_scan_drift(
                prev_report,
                detailed_findings,
                current_clamav_db_version=effective_clamav_db,
                current_clamav_status=effective_clamav_status,
            )
            if (
                settings.scan_report_enabled
                and (
                    (prev_report is not None and drift["changed"])
                    or (prev_report is None and not defer_missing_reports)
                )
            ):
                try:
                    digests_for_report = await asyncio.to_thread(compute_digests, path)
                    sbom_sha = (
                        await asyncio.to_thread(compute_file_sha256, sbom_path)
                        if sbom_path.is_file()
                        else ""
                    )
                    report_doc = build_scan_report_document(
                        ecosystem=eco,
                        pkg_name=component,
                        pkg_version=version,
                        artifact_rel_path=prov_key,
                        digests=digests_for_report,
                        findings=detailed_findings,
                        max_cvss=max_cvss,
                        cve_status=(
                            f"MALWARE_DETECTED ({effective_clamav_status})"
                            if malware_detected
                            else (
                                f"VULNERABLE (max CVSS {max_cvss:.1f} >= {settings.cvss_fail_threshold:.1f}) [{cve_status}]"
                                if max_cvss >= settings.cvss_fail_threshold
                                else f"CLEAN (max CVSS {max_cvss:.1f} < {settings.cvss_fail_threshold:.1f}) [{cve_status}]"
                            )
                        ),
                        scanner_sources=scanner_sources or [mode],
                        clamav_status=effective_clamav_status,
                        clamav_db_version=effective_clamav_db,
                        sbom_sha256=sbom_sha,
                        previous_report=prev_report,
                        drift=drift,
                    )
                    await asyncio.to_thread(
                        write_and_sign_scan_report,
                        artifact_path=path,
                        report_doc=report_doc,
                        settings=settings,
                        atomic_in_place=True,
                    )
                    drift_updated_count += 1
                    append_activity_event(
                        settings.activity_log_path,
                        source="remediation",
                        event="SCAN_REPORT_UPDATED",
                        ecosystem=eco,
                        component=component,
                        version=version,
                        details=(
                            f"report_v={report_doc['version']} added={len(drift['added_cves'])} "
                            f"removed={len(drift['removed_cves'])} "
                            f"sev_changed={len(drift['severity_changed'])} "
                            f"clamav_db={effective_clamav_db or 'none'}"
                        ),
                    )
                    if drift["added_cves"] or drift["severity_changed"]:
                        append_activity_event(
                            settings.activity_log_path,
                            source="remediation",
                            event="VULNERABILITY_DRIFT_DETECTED",
                            ecosystem=eco,
                            component=component,
                            version=version,
                            details=(
                                f"added={','.join(drift['added_cves']) or 'none'} "
                                f"removed={','.join(drift['removed_cves']) or 'none'} "
                                f"max_cvss={max_cvss:.1f}"
                            ),
                        )
                except Exception as exc:
                    logger.warning(
                        "[CACHE] Failed updating scan report for %s (%s): %s",
                        prov_key,
                        eco,
                        exc,
                    )

            # 4. Quarantine immediately if newly signed malware was detected
            if malware_detected:
                quarantine_artifact_with_sidecars(
                    artifact_path=path,
                    root_dir=root_dir,
                    quarantine_root=settings.quarantine_dir,
                    ecosystem=eco,
                    component=component,
                    version=version,
                    max_cvss=10.0,
                    cve_ids=["MALWARE-CLAMAV"],
                    cve_status=f"MALWARE_FOUND ({effective_clamav_status}, db={effective_clamav_db})",
                    superseded_by="",
                )
                append_activity_event(
                    settings.activity_log_path,
                    source="remediation",
                    event="QUARANTINED_MALWARE",
                    ecosystem=eco,
                    component=component,
                    version=version,
                    details=f"clamav={effective_clamav_status} clamav_db={effective_clamav_db}",
                )
                quarantined_items.append(
                    {
                        "ecosystem": eco,
                        "component": component,
                        "version": version,
                        "max_cvss": 10.0,
                        "cve_ids": ["MALWARE-CLAMAV"],
                        "superseded_by": "",
                    }
                )
                return

            if max_cvss < settings.cvss_fail_threshold:
                clean_count += 1
                if is_unscanned:
                    digests = await asyncio.to_thread(compute_digests, path)
                    append_provenance_record(
                        provenance_log_path=settings.provenance_log_path,
                        ecosystem=eco,
                        artifact_rel_path=prov_key,
                        sha256=digests.sha256,
                        sha384=digests.sha384,
                        sha512=digests.sha512,
                        clamav_status=effective_clamav_status,
                        cve_status=f"CLEAN (max CVSS {max_cvss:.1f} < {settings.cvss_fail_threshold:.1f}) [{cve_status}]",
                        signature_file=f"{prov_key}.asc",
                        signature_file_mldsa=f"{prov_key}.mldsa65" if path.with_name(f"{path.name}.mldsa65").exists() else "",
                        hmac_key=_get_provenance_hmac_key(settings),
                        max_cvss=max_cvss,
                        cve_ids=cve_ids,
                        clamav_db_version=effective_clamav_db,
                        scan_report_file=f"{prov_key}{SCAN_REPORT_SUFFIX}" if settings.scan_report_enabled else "",
                    )
                if effective_item_delay > 0:
                    await asyncio.sleep(effective_item_delay)
                return

            # Phase 1: Quarantine vulnerable artifact immediately before attempting upgrades so
            # concurrent targets for the same component cannot see a sibling vulnerable version
            # as a cached "clean" upgrade candidate.
            dest_base = quarantine_artifact_with_sidecars(
                artifact_path=path,
                root_dir=root_dir,
                quarantine_root=settings.quarantine_dir,
                ecosystem=eco,
                component=component,
                version=version,
                max_cvss=max_cvss,
                cve_ids=cve_ids,
                cve_status=cve_status,
                superseded_by="",
            )
            sweep_vulnerable_versions.setdefault((eco, component), set()).add(version)
            pending_upgrades.append(
                {
                    "ecosystem": eco,
                    "component": component,
                    "version": version,
                    "rel_path": rel,
                    "max_cvss": max_cvss,
                    "cve_ids": cve_ids,
                    "meta_file": dest_base.with_name(f"{dest_base.name}.quarantine.json"),
                }
            )

    if targets:
        await asyncio.gather(*(_process_target(t) for t in targets))

    # Phase 2: Resolve upgrades now that every vulnerable artifact from this sweep is quarantined.
    if pending_upgrades:
        known_quarantined_by_comp: dict[tuple[str, str], set[str]] = {}
        for q_rec in load_quarantined_components(settings.quarantine_dir):
            q_eco = str(q_rec.get("ecosystem", "")).strip()
            q_comp = str(q_rec.get("component", "")).strip()
            q_ver = str(q_rec.get("version", "")).strip()
            if q_eco and q_comp and q_ver:
                known_quarantined_by_comp.setdefault((q_eco, q_comp), set()).add(q_ver)
        for comp_key, vers in sweep_vulnerable_versions.items():
            known_quarantined_by_comp.setdefault(comp_key, set()).update(vers)

        upgrade_cache: dict[tuple[str, str], dict[str, str] | None] = {}
        for pending in pending_upgrades:
            eco = pending["ecosystem"]
            component = pending["component"]
            version = pending["version"]
            rel = pending["rel_path"]
            max_cvss = pending["max_cvss"]
            cve_ids = pending["cve_ids"]
            meta_file: Path = pending["meta_file"]
            comp_key = (eco, component)

            if comp_key not in upgrade_cache:
                upgrade_cache[comp_key] = await _try_upgrade_component(
                    ecosystem=eco,
                    component=component,
                    vulnerable_version=version,
                    rel_path=rel,
                    settings=settings,
                    app_instance=app_instance,
                    excluded_versions=known_quarantined_by_comp.get(comp_key, set()),
                )
            upgrade = upgrade_cache[comp_key]
            superseded_by = upgrade["version"] if upgrade else ""
            if superseded_by and superseded_by in known_quarantined_by_comp.get(comp_key, set()):
                superseded_by = ""
                upgrade = None

            if superseded_by and meta_file.is_file():
                try:
                    meta_doc = json.loads(meta_file.read_text(encoding="utf-8"))
                    meta_doc["superseded_by"] = superseded_by
                    meta_file.write_text(json.dumps(meta_doc, indent=2) + "\n", encoding="utf-8")
                except (OSError, json.JSONDecodeError):
                    pass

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

    alert_summary = await dispatch_vulnerability_alerts(settings, quarantined_items)

    return {
        "status": "remediated",
        "ecosystems": sorted(active_ecosystems),
        "scanned": scanned,
        "clean_count": clean_count,
        "drift_updated_count": drift_updated_count,
        "clamav_rescanned_count": clamav_rescanned_count,
        "clamav_rescan_deferred_count": clamav_rescan_deferred_count,
        "clamav_db_version": live_clamav_db_version,
        "quarantined_count": len(quarantined_items),
        "upgraded_count": len(upgraded_items),
        "quarantined": quarantined_items,
        "upgraded": upgraded_items,
        "failed_upgrades": failed_upgrades,
        "latest_tags": load_latest_tags(settings),
        "alerts": alert_summary,
    }


def _load_quarantined_pypi_yank_maps(
    settings: Settings,
    norm_pkg: str,
) -> tuple[dict[str, str], dict[str, str]]:
    """Build (filename -> yank_reason, version -> yank_reason) maps for quarantined PyPI artifacts."""
    q_files: dict[str, str] = {}
    q_versions: dict[str, str] = {}
    q_root = settings.quarantine_dir / "cve-quarantined" / "pypi"
    if not q_root.is_dir():
        return q_files, q_versions
    try:
        q_pkg_dir = resolve_safe_relative_path(q_root, norm_pkg)
    except ValueError:
        return q_files, q_versions
    if not q_pkg_dir.is_dir():
        return q_files, q_versions

    for meta_file in sorted(q_pkg_dir.glob("*.quarantine.json")):
        if meta_file.is_symlink() or not meta_file.is_file():
            continue
        try:
            meta = json.loads(meta_file.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            continue
        if not isinstance(meta, dict):
            continue
        fname = meta_file.name[: -len(".quarantine.json")]
        max_cvss = float(meta.get("max_cvss", 0.0) or 0.0)
        cve_ids = [str(c).strip() for c in (meta.get("cve_ids") or []) if str(c).strip()]
        ver = str(meta.get("version", "")).strip()
        parts = [f"CVSS {max_cvss:.1f}"]
        if cve_ids:
            shown = ", ".join(cve_ids[:3])
            if len(cve_ids) > 3:
                shown += f" +{len(cve_ids) - 3} more"
            parts.append(shown)
        reason = f"Quarantined by Trusted OSS Gatekeeper ({'; '.join(parts)})"
        q_files[fname] = reason
        if ver:
            q_versions[ver] = reason
    return q_files, q_versions


async def reevaluate_quarantined_components(
    settings: Settings,
    app_instance: FastAPI,
    ecosystems: set[str] | None = None,
    comp_filters: list[str] | None = None,
) -> dict[str, Any]:
    """Re-run fail-closed security gates on quarantined artifacts and restore clean false positives."""
    import app.scanner as scanner_mod

    eco_roots: dict[str, Path] = {
        "pypi": settings.trusted_pypi_dir,
        "maven": settings.trusted_maven_dir,
        "oci": settings.oss_data_root / "harbor" / "registry",
        "homebrew": settings.trusted_homebrew_bottles_dir,
    }
    active_ecosystems = ecosystems or set(eco_roots.keys())
    c_filters = [f.lower() for f in (comp_filters or []) if f]
    mode = (settings.cve_scanner_mode or "auto").lower()

    reevaluated = 0
    restored: list[dict[str, Any]] = []
    still_quarantined: list[dict[str, Any]] = []

    for eco, trusted_root in eco_roots.items():
        if eco not in active_ecosystems:
            continue
        q_eco_root = settings.quarantine_dir / "cve-quarantined" / eco
        if not q_eco_root.is_dir():
            continue
        for meta_file in sorted(q_eco_root.rglob("*.quarantine.json")):
            if meta_file.is_symlink() or not meta_file.is_file():
                continue
            try:
                meta = json.loads(meta_file.read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError):
                continue
            if not isinstance(meta, dict):
                continue

            q_art_path = meta_file.with_name(meta_file.name[: -len(".quarantine.json")])
            if q_art_path.is_symlink() or not q_art_path.is_file():
                continue

            rel_path = q_art_path.relative_to(q_eco_root).as_posix()
            component = str(meta.get("component") or "").strip()
            version = str(meta.get("version") or "").strip()
            if c_filters and not any(
                f in component.lower() or f in rel_path.lower() for f in c_filters
            ):
                continue

            reevaluated += 1
            av_ok, av_status = await scanner_mod.scan_with_clamd_instream(
                q_art_path,
                settings.clamav_host,
                settings.clamav_port,
                required=settings.clamav_required,
            )
            if not av_ok:
                still_quarantined.append(
                    {
                        "ecosystem": eco,
                        "component": component,
                        "version": version,
                        "artifact": rel_path,
                        "max_cvss": 10.0,
                        "cve_ids": ["MALWARE-CLAMAV"],
                        "reason": f"Antivirus gate rejected: {av_status}",
                    }
                )
                continue

            max_cvss = 0.0
            cve_ids: list[str] = []
            cve_status = "OSV_SKIPPED"
            root_osv_checked = False
            if (
                mode in {"auto", "osv", "both"}
                and eco in {"maven", "pypi"}
                and component
                and version not in {"", "unknown", "latest"}
            ):
                ran_osv, o_cvss, o_ids, o_status = await scanner_mod.query_osv_vulnerabilities(
                    eco, component, version
                )
                root_osv_checked = True
                if ran_osv:
                    max_cvss = max(max_cvss, o_cvss)
                    cve_ids = sorted(set(cve_ids + o_ids))
                    cve_status = o_status

            sbom_path = q_art_path.with_name(f"{q_art_path.name}.sbom.cdx.json")
            sbom_purls = (
                extract_sbom_purls(sbom_path)
                if settings.sbom_drift_scan_enabled and sbom_path.is_file()
                else []
            )
            batch_purls = (
                sbom_purls[1:]
                if (root_osv_checked and len(sbom_purls) > 1)
                else ([] if root_osv_checked else sbom_purls)
            )
            if mode in {"auto", "osv", "both"} and batch_purls:
                ran_sbom_osv, b_cvss, b_ids, _, b_status = await scanner_mod.query_osv_batch_purls(
                    batch_purls
                )
                if ran_sbom_osv:
                    max_cvss = max(max_cvss, b_cvss)
                    cve_ids = sorted(set(cve_ids + b_ids))
                    cve_status = (
                        b_status if cve_status == "OSV_SKIPPED" else f"{cve_status}+{b_status}"
                    )

            if mode in {"trivy", "both"}:
                if settings.sbom_drift_scan_enabled and sbom_path.is_file():
                    ran_trivy, t_cvss, t_ids, _, t_status = await scanner_mod.scan_sbom_with_trivy(
                        sbom_path
                    )
                    if ran_trivy:
                        max_cvss = max(max_cvss, t_cvss)
                        cve_ids = sorted(set(cve_ids + t_ids))
                        cve_status = f"{cve_status}+{t_status}"
                else:
                    ran_trivy, t_cvss, t_ids, t_status = await scanner_mod.scan_with_trivy(q_art_path)
                    if ran_trivy:
                        max_cvss = max(max_cvss, t_cvss)
                        cve_ids = sorted(set(cve_ids + t_ids))
                        cve_status = f"{cve_status}+{t_status}"

            if max_cvss < settings.cvss_fail_threshold and not cve_ids:
                dest_base = restore_quarantined_artifact_with_sidecars(
                    q_art_path, q_eco_root, trusted_root
                )
                digests = await asyncio.to_thread(compute_digests, dest_base)
                cve_msg = (
                    f"CLEAN (max CVSS {max_cvss:.1f} < {settings.cvss_fail_threshold:.1f}) [{cve_status}]"
                )
                pqc_file = (
                    f"{rel_path}.mldsa65"
                    if dest_base.with_name(f"{dest_base.name}.mldsa65").exists()
                    else ""
                )
                append_provenance_record(
                    provenance_log_path=settings.provenance_log_path,
                    ecosystem=eco,
                    artifact_rel_path=rel_path,
                    sha256=digests.sha256,
                    sha384=digests.sha384,
                    sha512=digests.sha512,
                    clamav_status=av_status,
                    cve_status=cve_msg,
                    signature_file=f"{rel_path}.asc",
                    signature_file_mldsa=pqc_file,
                    hmac_key=_get_provenance_hmac_key(settings),
                    max_cvss=max_cvss,
                    cve_ids=cve_ids,
                    scan_report_file=(
                        f"{rel_path}{SCAN_REPORT_SUFFIX}"
                        if settings.scan_report_enabled
                        else ""
                    ),
                )
                if eco in {"pypi", "maven"} and component and version:
                    existing_tag = load_latest_tags(settings).get(f"{eco}:{component}") or {}
                    cur_ver = str(existing_tag.get("latest_version", "")).strip()
                    if not cur_ver or version_sort_key(version) > version_sort_key(cur_ver):
                        update_latest_tag(settings, eco, component, version, rel_path)
                append_activity_event(
                    settings.activity_log_path,
                    source="remediation",
                    event="UNQUARANTINED",
                    ecosystem=eco,
                    component=component,
                    version=version,
                    details=f"restored={rel_path} max_cvss={max_cvss:.1f} status={cve_status}",
                )
                restored.append(
                    {
                        "ecosystem": eco,
                        "component": component,
                        "version": version,
                        "artifact": rel_path,
                    }
                )
            else:
                still_quarantined.append(
                    {
                        "ecosystem": eco,
                        "component": component,
                        "version": version,
                        "artifact": rel_path,
                        "max_cvss": max_cvss,
                        "cve_ids": cve_ids,
                        "reason": cve_status,
                    }
                )

    return {
        "reevaluated": reevaluated,
        "restored_count": len(restored),
        "still_quarantined_count": len(still_quarantined),
        "restored": restored,
        "still_quarantined": still_quarantined,
    }


@app.post("/catalog/remediate")
async def remediate_catalog_endpoint(
    request: Request,
    settings: Annotated[Settings, Depends(get_settings)],
    ecosystem: str | None = None,
    components: str | None = None,
    concurrency: int | None = None,
    only_unscanned: bool = False,
    reevaluate_quarantine: bool = False,
    wait: bool | None = None,
    x_gatekeeper_token: Annotated[str | None, Header()] = None,
) -> Any:
    """Rescan cached components and upgrade vulnerable versions to clean 'latest' (async via bus in frontend role)."""
    require_admin_token(x_gatekeeper_token, settings)
    should_enqueue = wait is False or (wait is None and settings.gatekeeper_role == "frontend")
    if should_enqueue:
        bus = get_job_bus(request.app, settings)
        job = await bus.enqueue(
            "remediate",
            {
                "ecosystem": ecosystem,
                "components": components,
                "concurrency": concurrency,
                "only_unscanned": only_unscanned,
                "reevaluate_quarantine": reevaluate_quarantine,
            },
        )
        return JSONResponse(status_code=202, content=job)

    ecosystems = _parse_ecosystem_filter(ecosystem)
    comp_filters = _parse_component_filter(components)
    reeval_res = (
        await reevaluate_quarantined_components(
            settings=settings,
            app_instance=request.app,
            ecosystems=ecosystems,
            comp_filters=comp_filters,
        )
        if reevaluate_quarantine
        else None
    )
    res = await remediate_vulnerable_components(
        settings=settings,
        app_instance=request.app,
        ecosystems=ecosystems,
        comp_filters=comp_filters,
        concurrency=concurrency,
        only_unscanned=only_unscanned,
    )
    if reeval_res is not None:
        res["quarantine_reevaluation"] = reeval_res
        res["restored_count"] = reeval_res["restored_count"]
        res["restored"] = reeval_res["restored"]
    restored_note = f" restored={reeval_res['restored_count']}" if reeval_res is not None else ""
    append_activity_event(
        settings.activity_log_path,
        source="api",
        event="MANUAL_UNSCANNED_SCAN" if only_unscanned else "MANUAL_REMEDIATE",
        ecosystem=ecosystem or "all",
        details=(
            f"scanned={res['scanned']} clean={res['clean_count']} "
            f"quarantined={res['quarantined_count']} upgraded={res['upgraded_count']}{restored_note}"
        ),
    )
    return res


@app.get("/catalog/retention")
async def get_catalog_retention_endpoint(
    settings: Annotated[Settings, Depends(get_settings)],
    x_gatekeeper_token: Annotated[str | None, Header()] = None,
) -> dict[str, Any]:
    """Return disk runway, cache growth rate, and components approaching/past the unused TTL."""
    require_admin_token(x_gatekeeper_token, settings)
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
    should_enqueue = wait is False or (wait is None and settings.gatekeeper_role == "frontend")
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
    x_gatekeeper_token: Annotated[str | None, Header()] = None,
    limit: int = 500,
    offset: int = 0,
) -> dict[str, Any]:
    """Return paginated cryptographic provenance attestations."""
    require_admin_token(x_gatekeeper_token, settings)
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
    x_gatekeeper_token: Annotated[str | None, Header()] = None,
    limit: int = 50,
    event: str | None = None,
    source: str | None = None,
) -> dict[str, Any]:
    """Return recent scheduled task, rescan, quarantine, and GC activity events (newest first)."""
    require_admin_token(x_gatekeeper_token, settings)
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
    elif ecosystem == "homebrew":
        target_root = settings.trusted_homebrew_bottles_dir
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

    if not requested_file.exists():
        _raise_if_quarantined(settings, "maven", base_rel_path)

    base_file, cache_status = await ensure_maven_artifact_cached(
        base_rel_path, settings, app_instance=request.app
    )

    if not requested_file.exists():
        raise HTTPException(status_code=404, detail="Trusted artifact not found")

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
            q_files, q_versions = _load_quarantined_pypi_yank_maps(settings, norm_pkg)
            virtual_html = render_virtual_pep503_index(
                norm_pkg,
                dists,
                package_route_prefix=package_route_prefix,
                quarantined_reasons=q_files,
                quarantined_versions=q_versions,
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

    if not requested_file.exists():
        _raise_if_quarantined(settings, "pypi", f"{norm_pkg}/{base_filename}")

    base_file, cache_status = await ensure_pypi_artifact_cached(
        norm_pkg=norm_pkg,
        base_filename=base_filename,
        settings=settings,
        app_instance=request.app,
    )

    if not requested_file.exists():
        raise HTTPException(status_code=404, detail="Trusted PyPI artifact not found")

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


async def process_jit_promotion(
    job_id: str,
    image_uri: str,
    settings: Settings,
    app_instance: FastAPI,
) -> None:
    """Process a JIT OCI promotion request: validate trusted source, fetch, scan, sign, and cache."""
    try:
        parts = image_uri.split("/", 1)
        if len(parts) != 2 or not parts[0] or not parts[1]:
            JIT_PROMOTION_JOBS[job_id]["status"] = "failed"
            JIT_PROMOTION_JOBS[job_id]["error"] = f"Invalid image URI: {image_uri}"
            return

        registry, repo_and_ref = parts
        if registry not in settings.trusted_sources:
            JIT_PROMOTION_JOBS[job_id]["status"] = "failed"
            JIT_PROMOTION_JOBS[job_id]["error"] = f"Registry {registry} is not in trusted_sources."
            return

        if ":" in repo_and_ref.rsplit("/", 1)[-1]:
            repo_path, reference = repo_and_ref.rsplit(":", 1)
        else:
            repo_path, reference = repo_and_ref, "latest"

        JIT_PROMOTION_JOBS[job_id]["status"] = "processing"
        JIT_PROMOTION_JOBS[job_id]["progress"] = "Fetching, scanning, and signing..."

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

        JIT_PROMOTION_JOBS[job_id]["status"] = "completed"
        JIT_PROMOTION_JOBS[job_id]["progress"] = "Promoted"
    except Exception as exc:
        logger.error("JIT Promotion failed for %s: %s", job_id, exc)
        JIT_PROMOTION_JOBS[job_id]["status"] = "failed"
        JIT_PROMOTION_JOBS[job_id]["error"] = str(exc)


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
    JIT_PROMOTION_JOBS[job_id] = {
        "image": image_uri,
        "status": "queued",
        "progress": "Waiting in queue",
        "error": None,
    }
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
    settings: Annotated[Settings, Depends(get_settings)],
    x_gatekeeper_token: Annotated[str | None, Header()] = None,
) -> JSONResponse:
    """Poll the status of a JIT promotion request."""
    require_admin_token(x_gatekeeper_token, settings)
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
    if ecosystems is None or "homebrew" in ecosystems:
        targets.append(("homebrew", "", settings.trusted_homebrew_bottles_dir))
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
                    for bom_p in (sbom_p, cbom_p):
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
    """Resolve a canonical Package URL (purl) to its signed Trusted OSS CBOM, SBOM, or Scan Report."""
    btype = bom_type.lower().strip()
    if btype not in ("cbom", "sbom", "scan-report"):
        raise HTTPException(
            status_code=400, detail="bom_type must be 'cbom', 'sbom', or 'scan-report'"
        )

    resolved = resolve_purl_to_bom_file(
        trusted_pypi_dir=settings.trusted_pypi_dir,
        trusted_maven_dir=settings.trusted_maven_dir,
        harbor_oci_cache_dir=settings.harbor_oci_cache_dir,
        purl=purl,
        bom_type=btype,
        trusted_homebrew_bottles_dir=settings.trusted_homebrew_bottles_dir,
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
    if btype == "scan-report":
        payload["scan_summary"] = extract_scan_report_summary(bom_file)
    return JSONResponse(content=payload)


@app.get("/bom/scan-report")
async def lookup_scan_report_by_purl(
    purl: str,
    settings: Annotated[Settings, Depends(get_settings)],
    include_signatures: bool = True,
) -> JSONResponse:
    """Resolve a canonical Package URL (purl) to its latest dual-signed CycloneDX 1.6 Scan Report & drift summary."""
    return await lookup_bom_by_purl(
        purl=purl,
        settings=settings,
        bom_type="scan-report",
        include_signatures=include_signatures,
    )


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
            trusted_homebrew_bottles_dir=settings.trusted_homebrew_bottles_dir,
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


async def backfill_missing_scan_reports(
    *,
    settings: Settings,
    app_instance: FastAPI,
    ecosystems: set[str] | None = None,
    limit: int = 25,
    item_delay_seconds: float = 0.25,
    respect_idle: bool = True,
) -> dict[str, Any]:
    """Retroactively generate dual-signed `.scan-report.cdx.json` sidecars for cached components missing them.

    Prioritizes ecosystems in order: oci -> homebrew -> pypi -> maven, running at concurrency=1
    and yielding immediately if live registry/package pull traffic arrives while respect_idle=True.
    """
    active_ecosystems = ecosystems or {"oci", "homebrew", "pypi", "maven"}
    missing_targets: list[tuple[str, Path, Path, str, str, str]] = []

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
                    if path.with_name(f"{path.name}{SCAN_REPORT_SUFFIX}").is_file():
                        continue
                    rel = path.relative_to(ns_dir).as_posix()
                    repo_part, _, tag_part = rel.partition("/manifests/")
                    missing_targets.append(("oci", ns_dir, path, rel, repo_part, tag_part or "latest"))

    for eco, root_dir in (
        ("homebrew", settings.trusted_homebrew_bottles_dir),
        ("pypi", settings.trusted_pypi_dir),
        ("maven", settings.trusted_maven_dir),
    ):
        if eco not in active_ecosystems or not root_dir.is_dir():
            continue
        for path in sorted(root_dir.rglob("*")):
            if not path.is_file() or path.is_symlink() or path.name.endswith(_SIDECAR_SUFFIXES):
                continue
            if path.with_name(f"{path.name}{SCAN_REPORT_SUFFIX}").is_file():
                continue
            rel = path.relative_to(root_dir).as_posix()
            pkg_name, pkg_version = extract_package_coordinates(eco, rel)
            missing_targets.append((eco, root_dir, path, rel, pkg_name or rel, pkg_version or "unknown"))

    total_missing_before = len(missing_targets)
    batch_limit = max(1, int(limit))
    created = 0
    quarantined = 0
    processed = 0
    yielded_for_traffic = False
    prov_index = _load_latest_provenance_map(settings.provenance_log_path) if missing_targets else {}

    for target in missing_targets[:batch_limit]:
        eco, _, path, _, _, _ = target
        if respect_idle and not is_gateway_idle(app_instance, settings.idle_backfill_quiet_seconds):
            yielded_for_traffic = True
            break
        if not path.exists() or path.with_name(f"{path.name}{SCAN_REPORT_SUFFIX}").is_file():
            continue
        res = await remediate_vulnerable_components(
            settings=settings,
            app_instance=app_instance,
            ecosystems={eco},
            concurrency=1,
            defer_missing_reports=False,
            explicit_targets=[target],
            prov_index_override=prov_index,
            item_delay_seconds=0.0,
        )
        processed += 1
        created += int(res.get("drift_updated_count", 0))
        quarantined += int(res.get("quarantined_count", 0))
        if item_delay_seconds > 0:
            await asyncio.sleep(item_delay_seconds)

    remaining_missing = max(0, total_missing_before - created - quarantined)
    return {
        "status": "backfilled",
        "ecosystems": sorted(active_ecosystems),
        "total_missing_before": total_missing_before,
        "processed": processed,
        "created": created,
        "quarantined": quarantined,
        "remaining_missing": remaining_missing,
        "yielded_for_traffic": yielded_for_traffic,
    }


@app.post("/catalog/backfill-scan-reports")
async def trigger_backfill_scan_reports(
    request: Request,
    settings: Annotated[Settings, Depends(get_settings)],
    x_gatekeeper_token: Annotated[str | None, Header()] = None,
    ecosystem: str | None = None,
    limit: int = 25,
    wait: bool = True,
    respect_idle: bool = False,
) -> JSONResponse:
    """Admin endpoint to retroactively generate dual-signed `.scan-report.cdx.json` sidecars for cached components."""
    require_admin_token(x_gatekeeper_token, settings)
    eco_filter = _parse_ecosystem_filter(ecosystem)
    if not wait or settings.gatekeeper_role == "frontend":
        bus = get_job_bus(request.app, settings)
        job = await bus.enqueue(
            "backfill_scan_reports",
            {
                "ecosystem": ecosystem,
                "limit": max(1, min(limit, 500)),
                "respect_idle": respect_idle,
            },
        )
        return JSONResponse(status_code=202, content=job)
    summary = await backfill_missing_scan_reports(
        settings=settings,
        app_instance=request.app,
        ecosystems=eco_filter,
        limit=max(1, min(limit, 500)),
        item_delay_seconds=0.0 if not respect_idle else settings.idle_backfill_item_delay_seconds,
        respect_idle=respect_idle,
    )
    return JSONResponse(content=summary)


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
    if not wait or settings.gatekeeper_role == "frontend":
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
        for btype, suffix in (
            ("cbom", ".cbom.cdx.json"),
            ("sbom", ".sbom.cdx.json"),
            ("scan-report", SCAN_REPORT_SUFFIX),
        ):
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
                "io.cyclonedx.type": "vex-scan-report" if btype == "scan-report" else btype,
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
            elif btype == "scan-report":
                sr_summary = extract_scan_report_summary(bom_path)
                annotations.update(
                    {
                        "trusted-oss.scan.version": str(sr_summary["version"]),
                        "trusted-oss.scan.updated-at": str(sr_summary["updated_at"]),
                        "trusted-oss.scan.max-cvss": str(sr_summary["max_cvss"]),
                        "trusted-oss.scan.cve-count": str(sr_summary["cve_count"]),
                        "trusted-oss.scan.clamav-status": str(sr_summary["clamav_status"]),
                        "trusted-oss.scan.clamav-db-version": str(sr_summary["clamav_db_version"]),
                        "trusted-oss.scan.drift-added": str(sr_summary["drift_added"]),
                        "trusted-oss.scan.drift-removed": str(sr_summary["drift_removed"]),
                        "trusted-oss.scan.sources": str(sr_summary["scanner_sources"]),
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
            if not bom_file.name.endswith((".cbom.cdx.json", ".sbom.cdx.json", SCAN_REPORT_SUFFIX)):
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


# ------------------------------------------------------------------------------
# Homebrew on macOS — JSON API Proxy Cache & OCI Bottle Pull-Through Gate
# ------------------------------------------------------------------------------
_HOMEBREW_SIDECAR_SUFFIXES = (
    ".scan-report.cdx.json.asc",
    ".scan-report.cdx.json.mldsa65",
    ".sbom.cdx.json.asc",
    ".sbom.cdx.json.mldsa65",
    ".cbom.cdx.json.asc",
    ".cbom.cdx.json.mldsa65",
    ".scan-report.cdx.json",
    ".sbom.cdx.json",
    ".cbom.cdx.json",
    ".mldsa65",
    ".sha256",
    ".sha384",
    ".sha512",
    ".asc",
)


def _split_homebrew_sidecar(rel_path: str) -> tuple[str, str]:
    """Split a Homebrew bottle request path into (base_rel_path, sidecar_suffix)."""
    for suffix in _HOMEBREW_SIDECAR_SUFFIXES:
        if rel_path.endswith(suffix):
            return rel_path[: -len(suffix)], suffix
    return rel_path, ""


def _build_homebrew_upstream_bottle_url(base_url: str, bottle_rel_path: str) -> tuple[str, str]:
    """Build (upstream_url, oci_repo_scope) for a Homebrew bottle path.

    Supports both HOMEBREW_BOTTLE_DOMAIN paths ('jq/blobs/sha256:...') and
    HOMEBREW_ARTIFACT_DOMAIN paths ('v2/homebrew/core/jq/blobs/sha256:...').
    """
    cleaned = bottle_rel_path.lstrip("/")
    trimmed_base = base_url.rstrip("/")
    if cleaned.startswith("v2/homebrew/core/"):
        sub = cleaned[len("v2/homebrew/core/") :]
    elif cleaned.startswith("v2/"):
        # e.g., v2/homebrew/cask/<pkg>/blobs/...
        parsed_origin = trimmed_base.split("/v2/", 1)[0]
        parts = cleaned.split("/")
        repo_scope = "/".join(parts[1:-2]) if len(parts) >= 4 else "homebrew/core"
        return f"{parsed_origin}/{cleaned}", repo_scope
    else:
        sub = cleaned
    formula = sub.split("/", 1)[0] if "/" in sub else sub
    return f"{trimmed_base}/{sub}", f"homebrew/core/{formula}"


async def fetch_upstream_homebrew_api(upstream_url: str, dest_file: Path, max_bytes: int) -> bool:
    """Download a Homebrew JSON API metadata document atomically with size cap."""
    dest_file.parent.mkdir(parents=True, exist_ok=True)
    tmp_file = dest_file.with_name(f".{dest_file.name}.tmp.{uuid.uuid4().hex[:8]}")
    ok = await _stream_download_to_file(upstream_url, tmp_file, max_bytes=max_bytes)
    if not ok:
        tmp_file.unlink(missing_ok=True)
        return False
    os.replace(tmp_file, dest_file)
    return True


async def fetch_upstream_homebrew_bottle(
    upstream_base_url: str,
    bottle_rel_path: str,
    dest_file: Path,
    max_bytes: int,
) -> bool:
    """Stream a Homebrew bottle blob/manifest from GHCR (with RFC 6750 Bearer auth)."""
    url, repo_scope = _build_homebrew_upstream_bottle_url(upstream_base_url, bottle_rel_path)
    base_host = (urlparse(upstream_base_url).hostname or "").lower().rstrip(".")
    configured = {base_host} if base_host else set()
    headers = {
        "Accept": (
            "application/vnd.oci.image.index.v1+json, "
            "application/vnd.oci.image.manifest.v1+json, "
            "application/octet-stream, */*"
        )
    }
    dest_file.parent.mkdir(parents=True, exist_ok=True)
    async with httpx.AsyncClient(follow_redirects=False, timeout=120.0) as client:
        for attempt in range(2):
            async with ssrf_safe_stream(
                client, url, headers=headers, configured_hosts=configured
            ) as resp:
                if resp.status_code == 401 and attempt == 0:
                    www_auth = resp.headers.get("www-authenticate", "")
                    origin = upstream_base_url.split("/v2/", 1)[0]
                    token = await _acquire_oci_bearer_token(client, origin, repo_scope, www_auth)
                    if token:
                        headers["Authorization"] = f"Bearer {token}"
                        continue
                    return False
                if resp.status_code != 200:
                    return False
                written = 0
                try:
                    with dest_file.open("wb") as fh:
                        async for chunk in resp.aiter_bytes(chunk_size=65536):
                            written += len(chunk)
                            if written > max_bytes:
                                raise HTTPException(
                                    status_code=413,
                                    detail=f"Upstream Homebrew bottle exceeds maximum allowed size ({max_bytes} bytes)",
                                )
                            fh.write(chunk)
                except Exception:
                    dest_file.unlink(missing_ok=True)
                    raise
                return True
    return False


@app.api_route("/homebrew/api/{api_path:path}", methods=["GET", "HEAD"])
async def serve_homebrew_api(
    api_path: str,
    request: Request,
    settings: Annotated[Settings, Depends(get_settings)],
) -> FileResponse:
    """TTL-cached pull-through proxy for Homebrew JSON API (HOMEBREW_API_DOMAIN)."""
    try:
        cache_file = resolve_safe_relative_path(settings.trusted_homebrew_api_dir, api_path)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    ttl = max(0, settings.homebrew_api_cache_ttl_seconds)
    now = time.time()
    if cache_file.is_file() and (ttl == 0 or (now - cache_file.stat().st_mtime) < ttl):
        return FileResponse(
            cache_file,
            media_type="application/json" if cache_file.name.endswith(".json") else "application/octet-stream",
            headers={"X-Cache-Status": "HIT"},
        )

    lock = _get_artifact_lock(request.app, f"homebrew-api:{api_path}")
    async with lock:
        if cache_file.is_file() and (ttl == 0 or (time.time() - cache_file.stat().st_mtime) < ttl):
            return FileResponse(
                cache_file,
                media_type="application/json" if cache_file.name.endswith(".json") else "application/octet-stream",
                headers={"X-Cache-Status": "HIT"},
            )
        upstream_url = f"{settings.upstream_homebrew_api_url.rstrip('/')}/{api_path.lstrip('/')}"
        fetched = False
        try:
            fetched = await fetch_upstream_homebrew_api(
                upstream_url, cache_file, max_bytes=settings.max_artifact_bytes
            )
        except HTTPException:
            raise
        except Exception as exc:
            logger.warning("[HOMEBREW] Upstream API fetch error for %s: %s", api_path, exc)

        if fetched and cache_file.is_file():
            return FileResponse(
                cache_file,
                media_type="application/json" if cache_file.name.endswith(".json") else "application/octet-stream",
                headers={"X-Cache-Status": "MISS"},
            )
        if cache_file.is_file():
            return FileResponse(
                cache_file,
                media_type="application/json" if cache_file.name.endswith(".json") else "application/octet-stream",
                headers={"X-Cache-Status": "STALE"},
            )
        raise HTTPException(status_code=404, detail=f"Homebrew API document not found: {api_path}")


def _verify_homebrew_bottle_integrity(
    base_file: Path,
    requested_file: Path,
    settings: Settings,
) -> None:
    """Re-verify detached GPG (and ML-DSA-65 when enabled) signatures before serving a cached Homebrew bottle."""
    if requested_file.name.endswith(".mldsa65") and settings.pqc_signing_enabled:
        target_for_sig = requested_file.with_name(requested_file.name[: -len(".mldsa65")])
        if not verify_artifact_mldsa65(target_for_sig, requested_file, settings.mldsa_public_key_path):
            raise HTTPException(
                status_code=403,
                detail="Integrity violation: Homebrew bottle lacks a valid Trusted OSS ML-DSA-65 PQC signature",
            )
        return

    base_sig = base_file.with_name(f"{base_file.name}.asc")
    if not verify_artifact_signature(base_file, base_sig, settings.gnupghome):
        raise HTTPException(
            status_code=403,
            detail="Integrity violation: Homebrew bottle lacks a valid Trusted OSS GPG signature",
        )
    if settings.pqc_signing_enabled:
        base_pqc = base_file.with_name(f"{base_file.name}.mldsa65")
        if base_pqc.is_file() and not verify_artifact_mldsa65(
            base_file, base_pqc, settings.mldsa_public_key_path
        ):
            raise HTTPException(
                status_code=403,
                detail="Integrity violation: Homebrew bottle lacks a valid Trusted OSS ML-DSA-65 PQC signature",
            )


@app.api_route("/homebrew/bottles/{bottle_path:path}", methods=["GET", "HEAD"])
async def serve_homebrew_bottle(
    bottle_path: str,
    request: Request,
    settings: Annotated[Settings, Depends(get_settings)],
) -> FileResponse:
    """Quarantine-scan-sign pull-through cache for Homebrew bottles (HOMEBREW_BOTTLE_DOMAIN)."""
    base_rel_path, sidecar_suffix = _split_homebrew_sidecar(bottle_path.lstrip("/"))
    try:
        base_file = resolve_safe_relative_path(settings.trusted_homebrew_bottles_dir, base_rel_path)
        requested_file = resolve_safe_relative_path(settings.trusted_homebrew_bottles_dir, bottle_path)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    if requested_file.is_file():
        _verify_homebrew_bottle_integrity(base_file, requested_file, settings)
        if not sidecar_suffix:
            _record_artifact_requested(settings, "homebrew", base_rel_path, "HIT")
        media = "application/vnd.cyclonedx+json" if sidecar_suffix.endswith(".cdx.json") else "application/octet-stream"
        return FileResponse(
            requested_file,
            media_type=media,
            headers={
                "X-Cache-Status": "HIT",
                "Docker-Distribution-API-Version": "registry/2.0",
            },
        )

    if sidecar_suffix:
        raise HTTPException(status_code=404, detail=f"Homebrew sidecar not found: {bottle_path}")

    if not settings.auto_promote_clean_artifacts:
        raise HTTPException(status_code=404, detail=f"Cached Homebrew bottle not found: {bottle_path}")

    lock = _get_artifact_lock(request.app, f"homebrew-bottle:{base_rel_path}")
    async with lock:
        if base_file.is_file():
            _verify_homebrew_bottle_integrity(base_file, base_file, settings)
            _record_artifact_requested(settings, "homebrew", base_rel_path, "HIT")
            return FileResponse(
                base_file,
                media_type="application/octet-stream",
                headers={
                    "X-Cache-Status": "HIT",
                    "Docker-Distribution-API-Version": "registry/2.0",
                },
            )

        staged_file = resolve_safe_relative_path(
            settings.quarantine_dir, f"homebrew/{base_rel_path}"
        )
        ok = await fetch_upstream_homebrew_bottle(
            upstream_base_url=settings.upstream_homebrew_bottle_url,
            bottle_rel_path=base_rel_path,
            dest_file=staged_file,
            max_bytes=settings.max_artifact_bytes,
        )
        if not ok or not staged_file.is_file():
            raise HTTPException(status_code=404, detail=f"Upstream Homebrew bottle not found: {bottle_path}")

        await quarantine_scan_sign_and_promote(
            staged_file=staged_file,
            dest_file=base_file,
            ecosystem="homebrew",
            artifact_rel_path=base_rel_path,
            settings=settings,
            simulated_cvss=0.0,
        )
        _record_artifact_requested(settings, "homebrew", base_rel_path, "MISS")
        return FileResponse(
            base_file,
            media_type="application/octet-stream",
            headers={
                "X-Cache-Status": "MISS",
                "Docker-Distribution-API-Version": "registry/2.0",
            },
        )
