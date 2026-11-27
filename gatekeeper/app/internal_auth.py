"""Zero-trust internal service authentication, topology metadata, and URL validation."""

from __future__ import annotations

import os
from pathlib import Path
import re
import secrets
from urllib.parse import urlparse

from fastapi import HTTPException

from app.config import Settings

_INSECURE_PLACEHOLDERS = frozenset(
    {
        "",
        "changeme",
        "ChangeMe_InternalToken_2026!",
        "ChangeMe_GatekeeperToken_2026!",
    }
)


def require_internal_service_token(
    x_internal_service_token: str | None,
    settings: Settings,
) -> None:
    """Enforce fail-closed constant-time internal service-to-service authentication."""
    configured = settings.internal_service_token.strip()
    if configured in _INSECURE_PLACEHOLDERS:
        raise HTTPException(
            status_code=503,
            detail="Internal service token is not securely configured",
        )
    if not x_internal_service_token or not secrets.compare_digest(
        x_internal_service_token, configured
    ):
        raise HTTPException(
            status_code=403,
            detail="Invalid internal service token",
        )


def build_topology_info(settings: Settings) -> dict[str, str]:
    """Return Kubernetes region/zone/pod/node topology metadata."""
    pod = settings.pod_name.strip() or os.getenv("HOSTNAME", "")
    return {
        "region": settings.topology_region,
        "zone": settings.topology_zone,
        "pod": pod,
        "node": settings.node_name.strip(),
    }


def build_topology_headers(settings: Settings) -> dict[str, str]:
    """Return HTTP response headers identifying the serving zone, region, and role."""
    return {
        "X-Gatekeeper-Region": settings.topology_region,
        "X-Gatekeeper-Zone": settings.topology_zone,
        "X-Gatekeeper-Role": settings.gatekeeper_role,
    }


def validate_service_url(url: str) -> str:
    """Validate that an internal microservice URL strictly uses http or https with a valid host."""
    cleaned = url.strip().rstrip("/")
    parsed = urlparse(cleaned)
    if parsed.scheme not in {"http", "https"} or not parsed.netloc:
        raise ValueError(f"Unsupported or invalid service URL: {url!r}")
    return cleaned


_SAFE_FILENAME_CHAR_RE = re.compile(r"[^A-Za-z0-9._+-]")


def sanitize_upload_filename(raw_name: str | None, fallback: str = "artifact.bin") -> str:
    """Sanitize multipart upload filenames to a safe, traversal-free basename."""
    cleaned = (raw_name or "").replace("\x00", "").replace("\\", "/")
    base = Path(cleaned).name.strip()
    if not base or base in {".", ".."}:
        return fallback
    sanitized = _SAFE_FILENAME_CHAR_RE.sub("_", base).strip(".")
    if not sanitized or sanitized in {".", ".."}:
        return fallback
    return sanitized[:200]
