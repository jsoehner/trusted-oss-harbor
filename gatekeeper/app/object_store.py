"""Pluggable object storage backend (Filesystem + AWS SigV4 S3-compatible store).

Enables multi-AZ and multi-region active-active Gatekeeper pods to share a single
replicated artifact store (e.g., AWS S3 Cross-Region Replication, MinIO, Ceph RGW,
or GCS S3-interop) while keeping a fast local L1 cache on each pod.
"""

from __future__ import annotations

import datetime
import hashlib
import hmac
import logging
import os
from pathlib import Path
from urllib.parse import quote, urlparse
import uuid

import httpx

from app.config import Settings
from app.internal_auth import validate_service_url

logger = logging.getLogger("gatekeeper.object_store")

_BUNDLE_SUFFIXES = (
    "",
    ".asc",
    ".mldsa65",
    ".sha256",
    ".sha384",
    ".sha512",
    ".sbom.cdx.json",
    ".sbom.cdx.json.asc",
    ".sbom.cdx.json.mldsa65",
    ".cbom.cdx.json",
    ".cbom.cdx.json.asc",
    ".cbom.cdx.json.mldsa65",
)


def _hmac_sha256(key: bytes, msg: str) -> bytes:
    return hmac.new(key, msg.encode("utf-8"), hashlib.sha256).digest()


def _validate_s3_key(key: str) -> str:
    """Reject traversal segments, backslashes, query/fragment injection, and control chars."""
    raw = str(key or "")
    if (
        not raw
        or "\x00" in raw
        or "\r" in raw
        or "\n" in raw
        or "\\" in raw
        or "?" in raw
        or "#" in raw
    ):
        raise ValueError(f"Unsafe S3 object key: {key!r}")
    parts = [p for p in raw.strip("/").split("/") if p]
    if not parts or any(p in {".", ".."} for p in parts):
        raise ValueError(f"Unsafe S3 object key path traversal: {key!r}")
    return "/".join(parts)


def _compute_file_sha256_chunked(file_path: Path) -> str:
    digest = hashlib.sha256()
    with file_path.open("rb") as fh:
        while chunk := fh.read(65536):
            digest.update(chunk)
    return digest.hexdigest()


def sign_v4_headers(
    *,
    method: str,
    url: str,
    region: str,
    access_key: str,
    secret_key: str,
    payload_sha256: str,
    amz_date: str | None = None,
) -> dict[str, str]:
    """Compute AWS Signature Version 4 headers using stdlib HMAC-SHA256."""
    parsed = urlparse(url)
    now = datetime.datetime.now(datetime.timezone.utc)
    amz_dt = amz_date or now.strftime("%Y%m%dT%H%M%SZ")
    date_stamp = amz_dt[:8]

    host_header = parsed.netloc
    canonical_uri = quote(parsed.path or "/", safe="/-_.~")
    canonical_querystring = parsed.query or ""

    canonical_headers = (
        f"host:{host_header}\n"
        f"x-amz-content-sha256:{payload_sha256}\n"
        f"x-amz-date:{amz_dt}\n"
    )
    signed_headers = "host;x-amz-content-sha256;x-amz-date"

    canonical_request = "\n".join(
        [
            method.upper(),
            canonical_uri,
            canonical_querystring,
            canonical_headers,
            signed_headers,
            payload_sha256,
        ]
    )
    canonical_hash = hashlib.sha256(canonical_request.encode("utf-8")).hexdigest()
    credential_scope = f"{date_stamp}/{region}/s3/aws4_request"
    string_to_sign = "\n".join(
        [
            "AWS4-HMAC-SHA256",
            amz_dt,
            credential_scope,
            canonical_hash,
        ]
    )

    k_date = _hmac_sha256(f"AWS4{secret_key}".encode("utf-8"), date_stamp)
    k_region = _hmac_sha256(k_date, region)
    k_service = _hmac_sha256(k_region, "s3")
    k_signing = _hmac_sha256(k_service, "aws4_request")
    signature = hmac.new(
        k_signing, string_to_sign.encode("utf-8"), hashlib.sha256
    ).hexdigest()

    authorization = (
        f"AWS4-HMAC-SHA256 Credential={access_key}/{credential_scope}, "
        f"SignedHeaders={signed_headers}, Signature={signature}"
    )
    return {
        "x-amz-date": amz_dt,
        "x-amz-content-sha256": payload_sha256,
        "Authorization": authorization,
    }


class BaseObjectStore:
    """Abstract interface for Gatekeeper durable artifact storage."""

    backend_name: str = "base"

    async def exists(self, key: str) -> bool:
        raise NotImplementedError

    async def get_to_file(self, key: str, dest_path: Path) -> bool:
        raise NotImplementedError

    async def put_file(self, key: str, src_path: Path) -> bool:
        raise NotImplementedError

    async def delete(self, key: str) -> bool:
        raise NotImplementedError

    async def health_check(self) -> bool:
        return True


class FilesystemObjectStore(BaseObjectStore):
    """Local/RWX filesystem storage passthrough (default standalone & single-AZ mode)."""

    backend_name: str = "filesystem"

    async def exists(self, key: str) -> bool:
        return False

    async def get_to_file(self, key: str, dest_path: Path) -> bool:
        return False

    async def put_file(self, key: str, src_path: Path) -> bool:
        return True

    async def delete(self, key: str) -> bool:
        return True


class S3ObjectStore(BaseObjectStore):
    """Pure-Python SigV4 S3/MinIO/GCS-interop object store for multi-AZ & multi-region HA."""

    backend_name: str = "s3"

    def __init__(
        self,
        *,
        endpoint_url: str,
        bucket: str,
        region: str = "us-east-1",
        prefix: str = "trusted-oss",
        access_key_id: str = "",
        secret_access_key: str = "",
        use_path_style: bool = True,
        timeout: float = 60.0,
        max_bytes: int = 250 * 1024 * 1024,
    ) -> None:
        raw_ep = endpoint_url.strip()
        self._endpoint = validate_service_url(raw_ep) if raw_ep else ""
        self._bucket = bucket.strip()
        self._region = region.strip() or "us-east-1"
        self._prefix = _validate_s3_key(prefix) if prefix.strip("/") else ""
        self._access_key = access_key_id.strip()
        self._secret_key = secret_access_key.strip()
        self._use_path_style = use_path_style
        self._timeout = timeout
        self._max_bytes = max(1, int(max_bytes))

    def _object_url(self, key: str) -> str:
        clean_key = _validate_s3_key(key)
        full_key = f"{self._prefix}/{clean_key}" if self._prefix else clean_key
        if self._endpoint:
            if self._use_path_style:
                return f"{self._endpoint}/{self._bucket}/{full_key}"
            parsed = urlparse(self._endpoint)
            return f"{parsed.scheme}://{self._bucket}.{parsed.netloc}/{full_key}"
        return f"https://{self._bucket}.s3.{self._region}.amazonaws.com/{full_key}"

    def _bucket_url(self) -> str:
        if self._endpoint:
            if self._use_path_style:
                return f"{self._endpoint}/{self._bucket}"
            parsed = urlparse(self._endpoint)
            return f"{parsed.scheme}://{self._bucket}.{parsed.netloc}/"
        return f"https://{self._bucket}.s3.{self._region}.amazonaws.com/"

    def _auth_headers(self, method: str, url: str, payload_sha256: str) -> dict[str, str]:
        if not self._access_key or not self._secret_key:
            return {}
        return sign_v4_headers(
            method=method,
            url=url,
            region=self._region,
            access_key=self._access_key,
            secret_key=self._secret_key,
            payload_sha256=payload_sha256,
        )

    async def exists(self, key: str) -> bool:
        url = self._object_url(key)
        empty_sha = hashlib.sha256(b"").hexdigest()
        headers = self._auth_headers("HEAD", url, empty_sha)
        try:
            async with httpx.AsyncClient(timeout=self._timeout, follow_redirects=False) as client:
                resp = await client.head(url, headers=headers)
                return resp.status_code == 200
        except Exception as exc:
            logger.warning("[S3] HEAD failed for %s: %s", key, exc)
            return False

    async def get_to_file(self, key: str, dest_path: Path) -> bool:
        url = self._object_url(key)
        empty_sha = hashlib.sha256(b"").hexdigest()
        headers = self._auth_headers("GET", url, empty_sha)
        dest_path.parent.mkdir(parents=True, exist_ok=True)
        tmp_path = dest_path.with_name(
            f".{dest_path.name}.s3tmp.{os.getpid()}.{uuid.uuid4().hex[:8]}"
        )
        try:
            async with httpx.AsyncClient(timeout=self._timeout, follow_redirects=False) as client:
                async with client.stream("GET", url, headers=headers) as resp:
                    if resp.status_code != 200:
                        return False
                    content_len = resp.headers.get("content-length")
                    if content_len and content_len.isdigit() and int(content_len) > self._max_bytes:
                        logger.warning("[S3] Rejected oversized object %s (%s bytes)", key, content_len)
                        return False
                    written = 0
                    with tmp_path.open("wb") as fh:
                        async for chunk in resp.aiter_bytes(chunk_size=65536):
                            written += len(chunk)
                            if written > self._max_bytes:
                                raise ValueError(
                                    f"S3 object {key} exceeds max_bytes={self._max_bytes}"
                                )
                            fh.write(chunk)
            os.replace(tmp_path, dest_path)
            return True
        except Exception as exc:
            logger.warning("[S3] GET failed for %s: %s", key, exc)
            tmp_path.unlink(missing_ok=True)
            return False

    async def put_file(self, key: str, src_path: Path) -> bool:
        if src_path.is_symlink() or not src_path.is_file():
            return False
        if src_path.stat().st_size > self._max_bytes:
            logger.warning("[S3] Refusing upload of oversized file %s", src_path.name)
            return False
        payload_sha = _compute_file_sha256_chunked(src_path)
        data = src_path.read_bytes()
        url = self._object_url(key)
        headers = self._auth_headers("PUT", url, payload_sha)
        try:
            async with httpx.AsyncClient(timeout=self._timeout, follow_redirects=False) as client:
                resp = await client.put(url, content=data, headers=headers)
                return resp.status_code in {200, 201, 204}
        except Exception as exc:
            logger.warning("[S3] PUT failed for %s: %s", key, exc)
            return False

    async def delete(self, key: str) -> bool:
        url = self._object_url(key)
        empty_sha = hashlib.sha256(b"").hexdigest()
        headers = self._auth_headers("DELETE", url, empty_sha)
        try:
            async with httpx.AsyncClient(timeout=self._timeout, follow_redirects=False) as client:
                resp = await client.delete(url, headers=headers)
                return resp.status_code in {200, 202, 204, 404}
        except Exception as exc:
            logger.warning("[S3] DELETE failed for %s: %s", key, exc)
            return False

    async def health_check(self) -> bool:
        if not self._bucket:
            return False
        url = self._bucket_url()
        empty_sha = hashlib.sha256(b"").hexdigest()
        headers = self._auth_headers("HEAD", url, empty_sha)
        try:
            async with httpx.AsyncClient(timeout=5.0, follow_redirects=False) as client:
                resp = await client.head(url, headers=headers)
                return resp.status_code in {200, 301, 403}
        except Exception:
            return False


def create_object_store(settings: Settings) -> BaseObjectStore:
    """Instantiate the configured object store backend."""
    if settings.storage_backend.strip().lower() == "s3":
        return S3ObjectStore(
            endpoint_url=settings.s3_endpoint_url,
            bucket=settings.s3_bucket,
            region=settings.s3_region,
            prefix=settings.s3_prefix,
            access_key_id=settings.s3_access_key_id,
            secret_access_key=settings.s3_secret_access_key,
            use_path_style=settings.s3_use_path_style,
            max_bytes=settings.max_artifact_bytes,
        )
    return FilesystemObjectStore()


async def sync_artifact_bundle_to_store(
    store: BaseObjectStore,
    base_file: Path,
    rel_key_prefix: str,
) -> int:
    """Upload a promoted artifact and all present cryptographic/BOM sidecars to object storage."""
    if store.backend_name == "filesystem":
        return 0
    uploaded = 0
    for suffix in _BUNDLE_SUFFIXES:
        candidate = base_file if not suffix else base_file.with_name(f"{base_file.name}{suffix}")
        if candidate.is_file() and not candidate.is_symlink():
            if await store.put_file(f"{rel_key_prefix}{suffix}", candidate):
                uploaded += 1
    return uploaded


async def hydrate_artifact_bundle_from_store(
    store: BaseObjectStore,
    rel_key_prefix: str,
    dest_base_file: Path,
) -> bool:
    """Hydrate local L1 cache from replicated object storage if artifact + .asc exist."""
    if store.backend_name == "filesystem":
        return False
    if not await store.exists(rel_key_prefix) or not await store.exists(f"{rel_key_prefix}.asc"):
        return False

    if not await store.get_to_file(rel_key_prefix, dest_base_file):
        return False
    if not await store.get_to_file(f"{rel_key_prefix}.asc", dest_base_file.with_name(f"{dest_base_file.name}.asc")):
        dest_base_file.unlink(missing_ok=True)
        return False

    for suffix in _BUNDLE_SUFFIXES:
        if suffix in {"", ".asc"}:
            continue
        target = dest_base_file.with_name(f"{dest_base_file.name}{suffix}")
        await store.get_to_file(f"{rel_key_prefix}{suffix}", target)
    return True
