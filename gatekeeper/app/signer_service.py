"""Isolated Cryptographic Signing Authority Microservice (`GATEKEEPER_ROLE=signer`).

Holds exclusive access to RSA-3072 GPG, NIST FIPS 204 ML-DSA-65 PQC, and
Provenance HMAC-SHA384 keys. Designed to run in a zero-egress Kubernetes
NetworkPolicy enclave with read-only root filesystem and ephemeral GPG copies.
"""

from __future__ import annotations

import asyncio
from contextlib import asynccontextmanager
import datetime
import hashlib
import hmac
import os
from pathlib import Path
import shutil
import tempfile
import time
from typing import Annotated, Any

from fastapi import Depends, FastAPI, File, Form, Header, HTTPException, Request, UploadFile
from fastapi.responses import JSONResponse, PlainTextResponse
from pydantic import BaseModel

from app.config import Settings
from app.internal_auth import (
    build_topology_headers,
    build_topology_info,
    require_internal_service_token,
    sanitize_upload_filename,
)
from app.metrics import METRICS
from app.signer import (
    SigningError,
    append_provenance_record,
    ensure_gpg_signing_key,
    ensure_mldsa_signing_key,
    ensure_provenance_hmac_key,
    prepare_runtime_gnupghome,
    sign_artifact_detached_gpg,
    sign_artifact_mldsa65,
)
from app.storage import compute_digests

APP_VERSION = os.environ.get("APP_VERSION", "").strip() or "2.0.0"


class ProvenanceRequest(BaseModel):
    ecosystem: str
    artifact_rel_path: str
    sha256: str
    sha384: str = ""
    sha512: str
    clamav_status: str
    cve_status: str
    signature_file: str
    signature_file_mldsa: str = ""
    max_cvss: float = 0.0
    cve_ids: list[str] = []
    sbom_file: str = ""
    cbom_file: str = ""
    cbom_sha256: str = ""
    cbom_asset_count: int = 0
    cbom_scan_status: str = ""
    write_log: bool = False


def _get_settings(request: Request) -> Settings:
    settings = getattr(request.app.state, "settings", None)
    if settings is None:
        settings = Settings()
        request.app.state.settings = settings
    return settings


def initialize_signer_authority(settings: Settings) -> dict[str, Any]:
    """Initialize/load GPG, ML-DSA-65, and HMAC keys, using an ephemeral GNUPGHOME copy if needed."""
    settings.public_keys_dir.mkdir(parents=True, exist_ok=True)
    hmac_key = ensure_provenance_hmac_key(
        key_path=settings.oss_data_root / "keys" / "provenance.hmac.key",
        configured_key=settings.provenance_hmac_key,
    )
    if settings.pqc_signing_enabled:
        ensure_mldsa_signing_key(
            mldsa_keys_dir=settings.mldsa_keys_dir,
            public_keys_dir=settings.public_keys_dir,
        )

    runtime_gnupghome = prepare_runtime_gnupghome(
        settings.gnupghome, ephemeral_copy=settings.gnupg_ephemeral_copy
    )
    ensure_gpg_signing_key(
        gnupghome=runtime_gnupghome,
        public_keys_dir=settings.public_keys_dir,
        key_name=settings.gpg_key_name,
        key_email=settings.gpg_key_email,
    )
    return {
        "runtime_gnupghome": runtime_gnupghome,
        "ephemeral": runtime_gnupghome != settings.gnupghome,
        "hmac_key": hmac_key,
    }


def _ensure_state_initialized(app_instance: FastAPI, settings: Settings) -> dict[str, Any]:
    state = getattr(app_instance.state, "signer_state", None)
    if state is None:
        state = initialize_signer_authority(settings)
        app_instance.state.signer_state = state
    return state


@asynccontextmanager
async def lifespan(app: FastAPI):
    settings = getattr(app.state, "settings", None) or Settings()
    app.state.settings = settings
    app.state.draining = False
    state = initialize_signer_authority(settings)
    app.state.signer_state = state
    try:
        yield
    finally:
        app.state.draining = True
        if settings.shutdown_drain_seconds > 0:
            await asyncio.sleep(settings.shutdown_drain_seconds)
        if state.get("ephemeral"):
            shutil.rmtree(state["runtime_gnupghome"], ignore_errors=True)


signer_app = FastAPI(
    title="Trusted OSS Gatekeeper — Signer Microservice",
    description="Isolated cryptographic signing authority (RSA-3072 GPG, NIST FIPS 204 ML-DSA-65, HMAC-SHA384).",
    version=APP_VERSION,
    lifespan=lifespan,
)


@signer_app.middleware("http")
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
            "role": "signer",
            "method": request.method,
            "path": route_path,
            "status": str(response.status_code),
        },
    )
    return response


@signer_app.api_route("/healthz", methods=["GET", "HEAD"])
async def healthz(
    request: Request,
    settings: Annotated[Settings, Depends(_get_settings)],
) -> dict[str, Any]:
    gpg_pub = settings.public_keys_dir / "trusted-oss-pubkey.asc"
    pqc_pub = settings.mldsa_public_key_path
    return {
        "status": "ok",
        "version": request.app.version,
        "role": "signer",
        "topology": build_topology_info(settings),
        "gpg_ready": gpg_pub.is_file(),
        "pqc_ready": pqc_pub.is_file() if settings.pqc_signing_enabled else True,
    }


@signer_app.api_route("/startupz", methods=["GET", "HEAD"])
async def startupz() -> dict[str, str]:
    return {"status": "started", "role": "signer"}


@signer_app.api_route("/readyz", methods=["GET", "HEAD"])
async def readyz(
    request: Request,
    settings: Annotated[Settings, Depends(_get_settings)],
) -> JSONResponse:
    if getattr(request.app.state, "draining", False):
        return JSONResponse(status_code=503, content={"status": "draining", "role": "signer"})
    _ensure_state_initialized(request.app, settings)
    gpg_pub = settings.public_keys_dir / "trusted-oss-pubkey.asc"
    pqc_ok = (not settings.pqc_signing_enabled) or settings.mldsa_public_key_path.is_file()
    if not gpg_pub.is_file() or not pqc_ok:
        return JSONResponse(status_code=503, content={"status": "keys_not_ready", "role": "signer"})
    return JSONResponse(status_code=200, content={"status": "ready", "role": "signer"})


@signer_app.get("/metrics", response_class=PlainTextResponse)
async def prometheus_metrics() -> PlainTextResponse:
    return PlainTextResponse(
        METRICS.render_prometheus(),
        media_type="text/plain; version=0.0.4; charset=utf-8",
    )


@signer_app.get("/internal/v2/public-keys")
async def internal_get_public_keys(
    request: Request,
    settings: Annotated[Settings, Depends(_get_settings)],
    x_internal_service_token: Annotated[str | None, Header()] = None,
) -> dict[str, str]:
    """Return armored GPG and ML-DSA-65 public keys for proxy/worker distribution."""
    require_internal_service_token(x_internal_service_token, settings)
    _ensure_state_initialized(request.app, settings)

    gpg_pub = settings.public_keys_dir / "trusted-oss-pubkey.asc"
    pqc_pub = settings.mldsa_public_key_path
    pqc_fpr = settings.public_keys_dir / "trusted-oss-mldsa65.fingerprint"

    return {
        "gpg_public_key_asc": gpg_pub.read_text(encoding="utf-8") if gpg_pub.is_file() else "",
        "mldsa65_public_key": pqc_pub.read_text(encoding="utf-8") if pqc_pub.is_file() else "",
        "mldsa65_fingerprint": pqc_fpr.read_text(encoding="utf-8") if pqc_fpr.is_file() else "",
    }


@signer_app.post("/internal/v2/sign")
async def internal_sign_artifact(
    request: Request,
    settings: Annotated[Settings, Depends(_get_settings)],
    file: Annotated[UploadFile, File(...)],
    sign_gpg: Annotated[bool, Form()] = True,
    sign_mldsa65: Annotated[bool, Form()] = True,
    x_internal_service_token: Annotated[str | None, Header()] = None,
) -> JSONResponse:
    """Create detached GPG (.asc) and ML-DSA-65 (.mldsa65) signatures for an uploaded payload."""
    require_internal_service_token(x_internal_service_token, settings)
    state = _ensure_state_initialized(request.app, settings)

    started = time.monotonic()
    safe_name = sanitize_upload_filename(file.filename, fallback="payload.bin")

    with tempfile.TemporaryDirectory(prefix="gk-sign-") as tmpdir:
        target_path = Path(tmpdir) / safe_name
        written = 0
        with target_path.open("wb") as fh:
            while chunk := await file.read(65536):
                written += len(chunk)
                if written > settings.max_artifact_bytes:
                    raise HTTPException(
                        status_code=413,
                        detail=f"Artifact exceeds maximum allowed size ({settings.max_artifact_bytes} bytes)",
                    )
                fh.write(chunk)

        digests = compute_digests(target_path)
        sig_gpg_text = ""
        sig_mldsa_text = ""

        try:
            if sign_gpg:
                gpg_sig_path = sign_artifact_detached_gpg(
                    artifact_path=target_path,
                    gnupghome=state["runtime_gnupghome"],
                    passphrase=settings.gpg_passphrase,
                    key_id=settings.gpg_key_id or settings.gpg_key_email,
                )
                sig_gpg_text = gpg_sig_path.read_text(encoding="utf-8")
                METRICS.inc_counter("gatekeeper_signatures_total", {"algorithm": "gpg-rsa3072"})

            if sign_mldsa65 and settings.pqc_signing_enabled:
                pqc_sig_path = sign_artifact_mldsa65(
                    artifact_path=target_path,
                    privkey_path=settings.mldsa_private_key_path,
                )
                sig_mldsa_text = pqc_sig_path.read_text(encoding="utf-8")
                METRICS.inc_counter("gatekeeper_signatures_total", {"algorithm": "ml-dsa-65"})
        except SigningError as exc:
            raise HTTPException(status_code=500, detail=str(exc)) from exc

        METRICS.observe_duration(
            "gatekeeper_sign_duration_seconds",
            {"role": "signer"},
            time.monotonic() - started,
        )

        return JSONResponse(
            status_code=200,
            content={
                "signature_gpg": sig_gpg_text,
                "signature_mldsa65": sig_mldsa_text,
                "sha256": digests.sha256,
                "sha384": digests.sha384,
                "sha512": digests.sha512,
            },
        )


@signer_app.post("/internal/v2/provenance")
async def internal_attest_provenance(
    request: Request,
    body: ProvenanceRequest,
    settings: Annotated[Settings, Depends(_get_settings)],
    x_internal_service_token: Annotated[str | None, Header()] = None,
) -> JSONResponse:
    """Compute an authoritative HMAC-SHA384 provenance attestation record."""
    require_internal_service_token(x_internal_service_token, settings)
    state = _ensure_state_initialized(request.app, settings)
    hmac_key: bytes = state["hmac_key"]

    if body.write_log:
        record = append_provenance_record(
            provenance_log_path=settings.provenance_log_path,
            ecosystem=body.ecosystem,
            artifact_rel_path=body.artifact_rel_path,
            sha256=body.sha256,
            sha384=body.sha384,
            sha512=body.sha512,
            clamav_status=body.clamav_status,
            cve_status=body.cve_status,
            signature_file=body.signature_file,
            signature_file_mldsa=body.signature_file_mldsa,
            hmac_key=hmac_key,
            max_cvss=body.max_cvss,
            cve_ids=body.cve_ids,
            sbom_file=body.sbom_file,
            cbom_file=body.cbom_file,
            cbom_sha256=body.cbom_sha256,
            cbom_asset_count=body.cbom_asset_count,
            cbom_scan_status=body.cbom_scan_status,
        )
    else:
        record = {
            "timestamp": datetime.datetime.now(datetime.timezone.utc).isoformat(),
            "ecosystem": body.ecosystem,
            "artifact": body.artifact_rel_path,
            "sha256": body.sha256,
            "sha384": body.sha384,
            "sha512": body.sha512,
            "clamav_status": body.clamav_status,
            "cve_status": body.cve_status,
            "max_cvss": body.max_cvss,
            "cve_ids": list(body.cve_ids),
            "signature_file": body.signature_file,
            "signature_file_mldsa": body.signature_file_mldsa,
            "sbom_file": body.sbom_file,
            "cbom_file": body.cbom_file,
            "cbom_sha256": body.cbom_sha256,
            "cbom_asset_count": body.cbom_asset_count,
            "cbom_scan_status": body.cbom_scan_status,
            "pqc_status": "POST-QUANTUM READY" if body.signature_file_mldsa else "CLASSICAL",
            "attestation_hmac": hmac.new(
                hmac_key,
                f"{body.ecosystem}:{body.artifact_rel_path}:{body.sha256}:{body.sha384}".encode("utf-8"),
                hashlib.sha384 if body.sha384 else hashlib.sha256,
            ).hexdigest(),
        }
    return JSONResponse(status_code=200, content=record)


app = signer_app
