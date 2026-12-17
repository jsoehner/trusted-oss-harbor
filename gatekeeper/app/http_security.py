"""SSRF-safe outbound HTTP URL validation and per-hop redirect helpers."""

from __future__ import annotations

import ipaddress
import socket
from contextlib import asynccontextmanager
from typing import Any, AsyncIterator
from urllib.parse import urljoin, urlparse

import httpx


def is_non_global_ip(host: str) -> bool:
    """Return True if host is a literal IP address that is not globally routable."""
    try:
        ip = ipaddress.ip_address(host.strip("[]"))
    except ValueError:
        return False
    return (
        ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_reserved
        or ip.is_unspecified
    )


def validate_http_url(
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
        if is_non_global_ip(host):
            raise ValueError(f"Blocked non-global upstream IP: {host!r}")
        try:
            addr_infos = socket.getaddrinfo(
                host, parsed.port or (443 if parsed.scheme == "https" else 80)
            )
        except OSError:
            addr_infos = []
        for info in addr_infos:
            resolved_ip = info[4][0]
            if is_non_global_ip(resolved_ip):
                raise ValueError(
                    f"Upstream host {host!r} resolved to non-global IP {resolved_ip!r}"
                )
    return url


async def ssrf_safe_get(
    client: httpx.AsyncClient,
    url: str,
    *,
    headers: dict[str, str] | None = None,
    params: dict[str, Any] | None = None,
    allowed_hosts: set[str] | None = None,
    configured_hosts: set[str] | None = None,
    max_redirects: int = 5,
) -> httpx.Response:
    """Perform an HTTP GET with follow_redirects=False and per-hop SSRF validation."""
    current_url = validate_http_url(
        url, allowed_hosts=allowed_hosts, configured_hosts=configured_hosts
    )
    current_params = params
    req_headers = dict(headers or {})
    for _ in range(max_redirects + 1):
        resp = await client.get(
            current_url,
            headers=req_headers,
            params=current_params,
            follow_redirects=False,
        )
        if resp.status_code in {301, 302, 303, 307, 308}:
            location = resp.headers.get("location")
            if not location:
                return resp
            next_url = urljoin(current_url, location)
            # Strip Authorization when redirecting across origins
            if urlparse(next_url).netloc != urlparse(current_url).netloc:
                req_headers = {
                    k: v for k, v in req_headers.items() if k.lower() != "authorization"
                }
            current_url = validate_http_url(
                next_url,
                allowed_hosts=allowed_hosts,
                configured_hosts=configured_hosts,
            )
            current_params = None
            continue
        return resp
    raise ValueError(f"Too many redirects while fetching upstream URL: {url!r}")


@asynccontextmanager
async def ssrf_safe_stream(
    client: httpx.AsyncClient,
    url: str,
    *,
    headers: dict[str, str] | None = None,
    allowed_hosts: set[str] | None = None,
    configured_hosts: set[str] | None = None,
    max_redirects: int = 5,
) -> AsyncIterator[httpx.Response]:
    """Stream an HTTP GET response with follow_redirects=False and per-hop SSRF validation."""
    current_url = validate_http_url(
        url, allowed_hosts=allowed_hosts, configured_hosts=configured_hosts
    )
    req_headers = dict(headers or {})
    for _ in range(max_redirects + 1):
        async with client.stream(
            "GET", current_url, headers=req_headers, follow_redirects=False
        ) as resp:
            if resp.status_code in {301, 302, 303, 307, 308}:
                location = resp.headers.get("location")
                if not location:
                    yield resp
                    return
                next_url = urljoin(current_url, location)
                if urlparse(next_url).netloc != urlparse(current_url).netloc:
                    req_headers = {
                        k: v for k, v in req_headers.items() if k.lower() != "authorization"
                    }
                current_url = validate_http_url(
                    next_url,
                    allowed_hosts=allowed_hosts,
                    configured_hosts=configured_hosts,
                )
                continue
            yield resp
            return
    raise ValueError(f"Too many redirects while streaming upstream URL: {url!r}")
