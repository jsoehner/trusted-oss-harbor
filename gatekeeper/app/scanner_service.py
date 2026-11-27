"""Stateless Scanner Microservice (`GATEKEEPER_ROLE=scanner`).

Performs Archive/Zip-Slip/DoS inspection, ClamAV INSTREAM scanning,
Trivy/OSV vulnerability gating, and CycloneDX 1.6 SBOM/CBOM generation
in complete isolation from private signing keys.
"""

from __future__ import annotations

import asyncio
import base64
from contextlib import asynccontextmanager
import os
from pathlib import Path
import tempfile
import time
from typing import Annotated, Any

from fastapi import Depends, FastAPI, File, Form, Header, HTTPException, Request, UploadFile
from fastapi.responses import JSONResponse, PlainTextResponse

from app.bom_generator import generate_artifact_boms
from app.config import Settings
from app.internal_auth import (
    build_topology_headers,
    build_topology_info,
    require_internal_service_token,
    sanitize_upload_filename,
)
from app.metrics import METRICS
from app.scanner import evaluate_artifact_security
from app.storage import compute_digests
from app.virtual_repo import extract_package_coordinates

APP_VERSION = os.environ.get("APP_VERSION", "").strip() or "2.0.0"


def _get_settings(request: Request) -> Settings:
    settings = getattr(request.app.state, "settings", None)
    if settings is None:
        settings = Settings()
        request.app.state.settings = settings
    return settings


async def _check_clamd_ready(host: str, port: int) -> bool:
    try:
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(host, port), timeout=3.0
        )
        try:
            writer.write(b"PING\n")
            await writer.drain()
            resp = await asyncio.wait_for(reader.read(64), timeout=3.0)
            return b"PONG" in resp
        finally:
            writer.close()
            await writer.wait_closed()
    except (OSError, asyncio.TimeoutError):
        return False


@asynccontextmanager
async def lifespan(app: FastAPI):
    settings = getattr(app.state, "settings", None) or Settings()
    app.state.settings = settings
    app.state.draining = False
    try:
        yield
    finally:
        app.state.draining = True
        if settings.shutdown_drain_seconds > 0:
            await asyncio.sleep(settings.shutdown_drain_seconds)


scanner_app = FastAPI(
    title="Trusted OSS Gatekeeper — Scanner Microservice",
    description="Stateless, horizontally scalable AV/CVE/Archive/BOM scanning microservice.",
    version=APP_VERSION,
    lifespan=lifespan,
)


@scanner_app.middleware("http")
async def _topology_and_metrics_middleware(request: Request, call_next):
    settings = _get_settings(request)
    response = await call_next(request)
    for hdr, val in build_topology_headers(settings).items():
        response.headers[hdr] = val
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("X-Frame-Options", "DENY")
    response.headers.setdefault("Referrer-Policy", "no-referrer")
    if request.url.path.startswith("/internal/v2/"):
        response.headers["Cache-Control"] = "no-store"
    route = request.scope.get("route")
    route_path = getattr(route, "path", "__unmatched__")
    METRICS.inc_counter(
        "gatekeeper_requests_total",
        {
            "role": "scanner",
            "method": request.method,
            "path": route_path,
            "status": str(response.status_code),
        },
    )
    return response


@scanner_app.api_route("/healthz", methods=["GET", "HEAD"])
async def healthz(
    request: Request,
    settings: Annotated[Settings, Depends(_get_settings)],
) -> dict[str, Any]:
    return {
        "status": "ok",
        "version": request.app.version,
        "role": "scanner",
        "topology": build_topology_info(settings),
        "clamav_required": settings.clamav_required,
        "cvss_fail_threshold": settings.cvss_fail_threshold,
    }


@scanner_app.api_route("/startupz", methods=["GET", "HEAD"])
async def startupz() -> dict[str, str]:
    return {"status": "started", "role": "scanner"}


@scanner_app.api_route("/readyz", methods=["GET", "HEAD"])
async def readyz(
    request: Request,
    settings: Annotated[Settings, Depends(_get_settings)],
) -> JSONResponse:
    if getattr(request.app.state, "draining", False):
        return JSONResponse(status_code=503, content={"status": "draining", "role": "scanner"})
    clamav_ok = True
    if settings.clamav_required:
        clamav_ok = await _check_clamd_ready(settings.clamav_host, settings.clamav_port)
    if not clamav_ok:
        return JSONResponse(
            status_code=503,
            content={"status": "clamav_unavailable", "role": "scanner"},
        )
    return JSONResponse(status_code=200, content={"status": "ready", "role": "scanner"})


@scanner_app.get("/metrics", response_class=PlainTextResponse)
async def prometheus_metrics() -> PlainTextResponse:
    return PlainTextResponse(
        METRICS.render_prometheus(),
        media_type="text/plain; version=0.0.4; charset=utf-8",
    )


@scanner_app.post("/internal/v2/scan")
async def internal_scan_artifact(
    settings: Annotated[Settings, Depends(_get_settings)],
    file: Annotated[UploadFile, File(...)],
    ecosystem: Annotated[str, Form()] = "generic",
    artifact_rel_path: Annotated[str, Form()] = "",
    simulated_cvss: Annotated[float, Form()] = 0.0,
    generate_boms: Annotated[bool, Form()] = True,
    oci_layers: Annotated[list[UploadFile] | None, File()] = None,
    x_internal_service_token: Annotated[str | None, Header()] = None,
) -> JSONResponse:
    """Scan an uploaded artifact and optionally generate CycloneDX 1.6 SBOM & CBOM."""
    require_internal_service_token(x_internal_service_token, settings)

    started = time.monotonic()
    safe_name = sanitize_upload_filename(
        file.filename or artifact_rel_path, fallback="artifact.bin"
    )
    rel_path = artifact_rel_path or safe_name
    pkg_name, pkg_version = extract_package_coordinates(ecosystem, rel_path)
    effective_sim_cvss = float(simulated_cvss) if settings.allow_simulated_cvss else 0.0

    if oci_layers and len(oci_layers) > settings.oci_bom_max_layers:
        raise HTTPException(
            status_code=413,
            detail=f"OCI layer count exceeds maximum allowed ({settings.oci_bom_max_layers})",
        )

    with tempfile.TemporaryDirectory(prefix="gk-scan-") as tmpdir:
        tmp_root = Path(tmpdir)
        staged_file = tmp_root / safe_name
        written = 0
        with staged_file.open("wb") as fh:
            while chunk := await file.read(65536):
                written += len(chunk)
                if written > settings.max_artifact_bytes:
                    raise HTTPException(
                        status_code=413,
                        detail=f"Artifact exceeds maximum allowed size ({settings.max_artifact_bytes} bytes)",
                    )
                fh.write(chunk)

        layer_paths: list[Path] = []
        if oci_layers:
            layers_dir = tmp_root / "layers"
            layers_dir.mkdir(parents=True, exist_ok=True)
            total_layer_bytes = 0
            for idx, layer_upload in enumerate(oci_layers):
                layer_name = sanitize_upload_filename(
                    layer_upload.filename, fallback=f"layer_{idx:02d}.tar.gz"
                )
                layer_file = layers_dir / f"{idx:02d}_{layer_name}"
                with layer_file.open("wb") as lfh:
                    while lchunk := await layer_upload.read(65536):
                        total_layer_bytes += len(lchunk)
                        if total_layer_bytes > settings.oci_bom_max_layer_bytes:
                            raise HTTPException(
                                status_code=413,
                                detail=(
                                    f"OCI layers exceed maximum allowed size "
                                    f"({settings.oci_bom_max_layer_bytes} bytes)"
                                ),
                            )
                        lfh.write(lchunk)
                layer_paths.append(layer_file)

        verdict = await evaluate_artifact_security(
            file_path=staged_file,
            clamav_host=settings.clamav_host,
            clamav_port=settings.clamav_port,
            clamav_required=settings.clamav_required,
            cvss_threshold=settings.cvss_fail_threshold,
            simulated_cvss=effective_sim_cvss,
            cve_scanner_mode=settings.cve_scanner_mode,
            package_ecosystem=ecosystem,
            package_name=pkg_name,
            package_version=pkg_version,
            trivy_required=settings.trivy_required,
        )

        elapsed = time.monotonic() - started
        METRICS.observe_duration("gatekeeper_scan_duration_seconds", {"ecosystem": ecosystem}, elapsed)
        METRICS.inc_counter(
            "gatekeeper_scans_total",
            {"ecosystem": ecosystem, "outcome": "passed" if verdict.passed else "blocked"},
        )

        if not verdict.passed:
            return JSONResponse(
                status_code=200,
                content={
                    "passed": False,
                    "clamav_status": verdict.clamav_status,
                    "cve_status": verdict.cve_status,
                    "max_cvss": verdict.max_cvss,
                    "cve_ids": list(verdict.cve_ids),
                    "reason": verdict.reason,
                },
            )

        digests = compute_digests(staged_file)
        sbom_b64 = ""
        cbom_b64 = ""
        cbom_sha256 = ""
        cbom_asset_count = 0
        cbom_scan_status = ""

        if generate_boms and settings.bom_generation_enabled:
            sbom_path, cbom_path, cbom_asset_count, cbom_scan_status = generate_artifact_boms(
                staged_file=staged_file,
                ecosystem=ecosystem,
                pkg_name=pkg_name,
                pkg_version=pkg_version,
                artifact_rel_path=rel_path,
                digests=digests,
                oci_layer_paths=layer_paths or None,
            )
            sbom_b64 = base64.b64encode(sbom_path.read_bytes()).decode("ascii")
            cbom_bytes = cbom_path.read_bytes()
            cbom_b64 = base64.b64encode(cbom_bytes).decode("ascii")
            import hashlib

            cbom_sha256 = hashlib.sha256(cbom_bytes).hexdigest()

        return JSONResponse(
            status_code=200,
            content={
                "passed": True,
                "clamav_status": verdict.clamav_status,
                "cve_status": verdict.cve_status,
                "max_cvss": verdict.max_cvss,
                "cve_ids": list(verdict.cve_ids),
                "reason": verdict.reason,
                "sha256": digests.sha256,
                "sha384": digests.sha384,
                "sha512": digests.sha512,
                "sbom_b64": sbom_b64,
                "cbom_b64": cbom_b64,
                "cbom_sha256": cbom_sha256,
                "cbom_asset_count": cbom_asset_count,
                "cbom_scan_status": cbom_scan_status,
            },
        )


app = scanner_app
