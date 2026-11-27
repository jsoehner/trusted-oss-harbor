"""Distributed locking, leader election, and cross-pod state store backed by Valkey.

Provides safe in-process / single-node fallbacks when `BUS_URL` and
`BUS_SENTINEL_HOSTS` are unset so single-container NAS appliances and unit
tests run seamlessly without an external Valkey cluster.
"""

from __future__ import annotations

import asyncio
from collections import OrderedDict
from contextlib import asynccontextmanager
import json
import logging
import secrets
import time
from typing import Any, AsyncIterator

logger = logging.getLogger("gatekeeper.coordination")

_RELEASE_LOCK_LUA = """
if redis.call("get", KEYS[1]) == ARGV[1] then
    return redis.call("del", KEYS[1])
else
    return 0
end
"""

_EXTEND_LOCK_LUA = """
if redis.call("get", KEYS[1]) == ARGV[1] then
    return redis.call("pexpire", KEYS[1], ARGV[2])
else
    return 0
end
"""


class DistributedLockError(RuntimeError):
    """Raised when a distributed lock cannot be acquired within the timeout."""


class LocalAsyncLock:
    """In-process asyncio.Lock wrapper with a uniform async context interface."""

    def __init__(self, lock: asyncio.Lock) -> None:
        self._lock = lock

    async def __aenter__(self) -> "LocalAsyncLock":
        await self._lock.acquire()
        return self

    async def __aexit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self._lock.release()


class ValkeyDistributedLock:
    """Atomic Valkey SET NX PX distributed lock with Lua compare-and-delete release."""

    def __init__(
        self,
        client: Any,
        key: str,
        ttl_seconds: float = 120.0,
        acquire_timeout: float = 120.0,
        retry_interval: float = 0.05,
    ) -> None:
        self._client = client
        self._key = f"trusted_oss:lock:{key}"
        self._ttl_ms = max(1000, int(ttl_seconds * 1000))
        self._acquire_timeout = max(0.1, float(acquire_timeout))
        self._retry_interval = max(0.01, float(retry_interval))
        self._token = secrets.token_hex(16)
        self._acquired = False

    async def acquire(self) -> bool:
        deadline = time.monotonic() + self._acquire_timeout
        while True:
            ok = await self._client.set(
                self._key, self._token, nx=True, px=self._ttl_ms
            )
            if ok:
                self._acquired = True
                return True
            if time.monotonic() >= deadline:
                return False
            await asyncio.sleep(self._retry_interval)

    async def extend(self, ttl_seconds: float | None = None) -> bool:
        if not self._acquired:
            return False
        ttl_ms = max(1000, int((ttl_seconds or (self._ttl_ms / 1000.0)) * 1000))
        res = await self._client.eval(_EXTEND_LOCK_LUA, 1, self._key, self._token, str(ttl_ms))
        return bool(res)

    async def release(self) -> None:
        if not self._acquired:
            return
        self._acquired = False
        try:
            await self._client.eval(_RELEASE_LOCK_LUA, 1, self._key, self._token)
        except Exception as exc:
            logger.warning("[COORD] Lock release error for %s: %s", self._key, exc)

    async def __aenter__(self) -> "ValkeyDistributedLock":
        if not await self.acquire():
            raise DistributedLockError(
                f"Timed out waiting for distributed lock {self._key}"
            )
        return self

    async def __aexit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        await self.release()


class LockManager:
    """Provides single-flight artifact locks across threads/coroutines or across K8s pods."""

    def __init__(self, redis_client: Any = None) -> None:
        self._client = redis_client
        self._local_locks: dict[str, asyncio.Lock] = {}

    @property
    def is_distributed(self) -> bool:
        return self._client is not None

    @asynccontextmanager
    async def get_lock(
        self,
        key: str,
        ttl_seconds: float = 120.0,
        acquire_timeout: float = 120.0,
    ) -> AsyncIterator[None]:
        if self._client is not None:
            async with ValkeyDistributedLock(
                self._client,
                key=key,
                ttl_seconds=ttl_seconds,
                acquire_timeout=acquire_timeout,
            ):
                yield
            return

        lock = self._local_locks.get(key)
        if lock is None:
            lock = asyncio.Lock()
            self._local_locks[key] = lock
        async with LocalAsyncLock(lock):
            yield


class DistributedLeaderElector:
    """Active-passive leader election across AZs via Valkey TTL leases."""

    def __init__(self, redis_client: Any = None) -> None:
        self._client = redis_client

    async def try_acquire_or_renew(
        self,
        lease_name: str,
        holder_id: str,
        ttl_seconds: int = 60,
    ) -> bool:
        """Attempt to acquire or renew a leader lease; returns True if holder_id is leader."""
        if self._client is None:
            return True

        key = f"trusted_oss:leader:{lease_name}"
        ttl_ms = max(2000, int(ttl_seconds * 1000))
        acquired = await self._client.set(key, holder_id, nx=True, px=ttl_ms)
        if acquired:
            return True

        renewed = await self._client.eval(
            _EXTEND_LOCK_LUA, 1, key, holder_id, str(ttl_ms)
        )
        return bool(renewed)

    async def current_leader(self, lease_name: str) -> str | None:
        if self._client is None:
            return "local"
        val = await self._client.get(f"trusted_oss:leader:{lease_name}")
        return str(val) if val else None

    async def release(self, lease_name: str, holder_id: str) -> bool:
        if self._client is None:
            return True
        res = await self._client.eval(
            _RELEASE_LOCK_LUA, 1, f"trusted_oss:leader:{lease_name}", holder_id
        )
        return bool(res)


class DistributedStateStore:
    """Cross-pod JSON key/value state store backed by Valkey with bounded in-memory fallback."""

    def __init__(self, redis_client: Any = None, max_local_entries: int = 1000) -> None:
        self._client = redis_client
        self._max_local_entries = max_local_entries
        self._local: OrderedDict[str, dict[str, Any]] = OrderedDict()

    def _full_key(self, namespace: str, key: str) -> str:
        return f"trusted_oss:state:{namespace}:{key}"

    async def set_json(
        self,
        namespace: str,
        key: str,
        value: dict[str, Any],
        ttl_seconds: int = 86400,
    ) -> None:
        full_key = self._full_key(namespace, key)
        if self._client is not None:
            await self._client.set(full_key, json.dumps(value), ex=max(1, ttl_seconds))
            return
        self._local[full_key] = dict(value)
        self._local.move_to_end(full_key)
        while len(self._local) > self._max_local_entries:
            self._local.popitem(last=False)

    async def get_json(self, namespace: str, key: str) -> dict[str, Any] | None:
        full_key = self._full_key(namespace, key)
        if self._client is not None:
            raw = await self._client.get(full_key)
            if not raw:
                return None
            return json.loads(raw)
        val = self._local.get(full_key)
        return dict(val) if val is not None else None

    async def delete(self, namespace: str, key: str) -> None:
        full_key = self._full_key(namespace, key)
        if self._client is not None:
            await self._client.delete(full_key)
            return
        self._local.pop(full_key, None)
