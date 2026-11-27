"""Async HTTP clients for Proxy/Worker communication with Scanner and Signer microservices."""

from __future__ import annotations

from contextlib import ExitStack
from pathlib import Path
from typing import Any

import httpx

from app.internal_auth import validate_service_url


class RemoteServiceError(RuntimeError):
    """Raised when an internal microservice call fails or returns an unexpected status."""


class RemoteScannerClient:
    """Async client calling `gatekeeper-scanner` (`/internal/v2/scan`)."""

    def __init__(
        self,
        base_url: str,
        internal_token: str,
        timeout: float = 120.0,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        self._base_url = validate_service_url(base_url)
        self._token = internal_token
        self._timeout = timeout
        self._transport = transport

    def _client(self) -> httpx.AsyncClient:
        return httpx.AsyncClient(
            base_url=self._base_url,
            timeout=self._timeout,
            follow_redirects=False,
            transport=self._transport,
        )

    def _headers(self) -> dict[str, str]:
        return {"X-Internal-Service-Token": self._token}

    async def check_ready(self) -> bool:
        try:
            async with self._client() as client:
                resp = await client.get("/readyz", timeout=5.0)
                return resp.status_code == 200
        except Exception:
            return False

    async def scan_and_generate_boms(
        self,
        *,
        staged_file: Path,
        ecosystem: str,
        artifact_rel_path: str,
        simulated_cvss: float = 0.0,
        generate_boms: bool = True,
        oci_layer_paths: list[Path] | None = None,
    ) -> dict[str, Any]:
        """Stream staged artifact and optional OCI layers to `gatekeeper-scanner`."""
        with ExitStack() as stack:
            main_fh = stack.enter_context(staged_file.open("rb"))
            files: list[tuple[str, tuple[str, Any, str]]] = [
                ("file", (staged_file.name, main_fh, "application/octet-stream"))
            ]
            for layer_path in oci_layer_paths or []:
                if layer_path.is_file():
                    lfh = stack.enter_context(layer_path.open("rb"))
                    files.append(
                        ("oci_layers", (layer_path.name, lfh, "application/gzip"))
                    )

            data = {
                "ecosystem": ecosystem,
                "artifact_rel_path": artifact_rel_path,
                "simulated_cvss": str(simulated_cvss),
                "generate_boms": "true" if generate_boms else "false",
            }
            async with self._client() as client:
                resp = await client.post(
                    "/internal/v2/scan",
                    headers=self._headers(),
                    data=data,
                    files=files,
                )
        if resp.status_code != 200:
            raise RemoteServiceError(
                f"Scanner microservice returned HTTP {resp.status_code}: {resp.text}"
            )
        return resp.json()


class RemoteSignerClient:
    """Async client calling `gatekeeper-signer` (`/internal/v2/*`)."""

    def __init__(
        self,
        base_url: str,
        internal_token: str,
        timeout: float = 60.0,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        self._base_url = validate_service_url(base_url)
        self._token = internal_token
        self._timeout = timeout
        self._transport = transport

    def _client(self) -> httpx.AsyncClient:
        return httpx.AsyncClient(
            base_url=self._base_url,
            timeout=self._timeout,
            follow_redirects=False,
            transport=self._transport,
        )

    def _headers(self) -> dict[str, str]:
        return {"X-Internal-Service-Token": self._token}

    async def check_ready(self) -> bool:
        try:
            async with self._client() as client:
                resp = await client.get("/readyz", timeout=5.0)
                return resp.status_code == 200
        except Exception:
            return False

    async def fetch_public_keys(self) -> dict[str, str]:
        async with self._client() as client:
            resp = await client.get(
                "/internal/v2/public-keys", headers=self._headers()
            )
        if resp.status_code != 200:
            raise RemoteServiceError(
                f"Signer public-keys endpoint returned HTTP {resp.status_code}: {resp.text}"
            )
        return resp.json()

    async def sign_file(
        self,
        file_path: Path,
        *,
        sign_gpg: bool = True,
        sign_mldsa65: bool = True,
    ) -> dict[str, str]:
        with file_path.open("rb") as fh:
            async with self._client() as client:
                resp = await client.post(
                    "/internal/v2/sign",
                    headers=self._headers(),
                    data={
                        "sign_gpg": "true" if sign_gpg else "false",
                        "sign_mldsa65": "true" if sign_mldsa65 else "false",
                    },
                    files={"file": (file_path.name, fh, "application/octet-stream")},
                )
        if resp.status_code != 200:
            raise RemoteServiceError(
                f"Signer microservice returned HTTP {resp.status_code}: {resp.text}"
            )
        return resp.json()

    async def attest_provenance(self, payload: dict[str, Any]) -> dict[str, Any]:
        async with self._client() as client:
            resp = await client.post(
                "/internal/v2/provenance",
                headers=self._headers(),
                json=payload,
            )
        if resp.status_code != 200:
            raise RemoteServiceError(
                f"Signer provenance endpoint returned HTTP {resp.status_code}: {resp.text}"
            )
        return resp.json()
