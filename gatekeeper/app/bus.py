"""Message bus abstraction for decoupling Proxy HTTP serving from Engine/Worker jobs.

Supports Valkey / Redis Streams (`BUS_URL=redis://...`) and HA Valkey Sentinel
(`BUS_SENTINEL_HOSTS=host1:26379,host2:26379,host3:26379`) for Kubernetes
multi-zone deployments, with an `InMemoryJobBus` fallback for standalone
single-container appliances and unit tests.
"""

from __future__ import annotations

import asyncio
import json
import logging
import uuid
from collections import OrderedDict
from datetime import datetime, timezone
from typing import Any, Awaitable, Callable

logger = logging.getLogger("gatekeeper.bus")

JobHandler = Callable[[dict[str, Any]], Awaitable[dict[str, Any]]]


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _parse_sentinel_hosts(sentinel_hosts: str) -> list[tuple[str, int]]:
    nodes: list[tuple[str, int]] = []
    for raw in sentinel_hosts.split(","):
        item = raw.strip()
        if not item:
            continue
        if ":" in item:
            host, port_str = item.rsplit(":", 1)
            nodes.append((host.strip(), int(port_str.strip())))
        else:
            nodes.append((item, 26379))
    return nodes


class BaseJobBus:
    """Interface for enqueuing, tracking, and consuming background engine jobs."""

    backend_name: str = "base"

    @property
    def client(self) -> Any:
        return None

    async def ping(self) -> bool:
        return True

    async def queue_metrics(self) -> dict[str, Any]:
        return {
            "backend": self.backend_name,
            "stream_length": 0,
            "pending_count": 0,
            "dlq_length": 0,
            "consumers": 0,
        }

    async def enqueue(self, job_type: str, payload: dict[str, Any]) -> dict[str, Any]:
        raise NotImplementedError

    async def get_job(self, job_id: str) -> dict[str, Any] | None:
        raise NotImplementedError

    async def list_jobs(self, limit: int = 50) -> list[dict[str, Any]]:
        raise NotImplementedError

    async def update_job(self, job_id: str, **fields: Any) -> dict[str, Any] | None:
        raise NotImplementedError

    async def run_worker(
        self,
        handler: JobHandler,
        consumer_name: str = "engine-1",
        max_concurrency: int = 2,
        stop_event: asyncio.Event | None = None,
    ) -> None:
        raise NotImplementedError

    async def close(self) -> None:
        return None


class InMemoryJobBus(BaseJobBus):
    """In-process asyncio.Queue job bus for single-container and test deployments."""

    backend_name: str = "memory"

    def __init__(self, max_history: int = 500) -> None:
        self._queue: asyncio.Queue[str] | None = None
        self._queue_loop: asyncio.AbstractEventLoop | None = None
        self._jobs: OrderedDict[str, dict[str, Any]] = OrderedDict()
        self._max_history = max_history

    def _get_queue(self) -> asyncio.Queue[str]:
        loop = asyncio.get_running_loop()
        if self._queue is None or self._queue_loop is not loop:
            self._queue = asyncio.Queue()
            self._queue_loop = loop
        return self._queue

    async def queue_metrics(self) -> dict[str, Any]:
        qsize = self._queue.qsize() if self._queue is not None else 0
        return {
            "backend": self.backend_name,
            "stream_length": qsize,
            "pending_count": 0,
            "dlq_length": 0,
            "consumers": 1,
        }

    async def enqueue(self, job_type: str, payload: dict[str, Any]) -> dict[str, Any]:
        job_id = uuid.uuid4().hex
        now = _utc_now()
        record = {
            "job_id": job_id,
            "job_type": job_type,
            "status": "queued",
            "payload": payload,
            "result": None,
            "error": None,
            "created_at": now,
            "updated_at": now,
        }
        self._jobs[job_id] = record
        while len(self._jobs) > self._max_history:
            self._jobs.popitem(last=False)
        await self._get_queue().put(job_id)
        logger.info("[BUS] ENQUEUED backend=memory job_id=%s type=%s", job_id, job_type)
        return dict(record)

    async def get_job(self, job_id: str) -> dict[str, Any] | None:
        rec = self._jobs.get(job_id)
        return dict(rec) if rec is not None else None

    async def list_jobs(self, limit: int = 50) -> list[dict[str, Any]]:
        items = list(self._jobs.values())
        items.reverse()
        return [dict(item) for item in items[:limit]]

    async def update_job(self, job_id: str, **fields: Any) -> dict[str, Any] | None:
        rec = self._jobs.get(job_id)
        if rec is None:
            return None
        rec.update(fields)
        rec["updated_at"] = _utc_now()
        return dict(rec)

    async def run_worker(
        self,
        handler: JobHandler,
        consumer_name: str = "engine-memory",
        max_concurrency: int = 2,
        stop_event: asyncio.Event | None = None,
    ) -> None:
        sem = asyncio.Semaphore(max(1, max_concurrency))
        active_tasks: set[asyncio.Task[None]] = set()

        async def _execute(job_id: str) -> None:
            async with sem:
                job = await self.get_job(job_id)
                if job is None:
                    return
                await self.update_job(job_id, status="running")
                try:
                    result = await handler(job)
                    await self.update_job(job_id, status="completed", result=result, error=None)
                    logger.info("[ENGINE] COMPLETED job_id=%s type=%s", job_id, job["job_type"])
                except Exception as exc:
                    logger.exception("[ENGINE] FAILED job_id=%s type=%s", job_id, job["job_type"])
                    await self.update_job(job_id, status="failed", error=str(exc))

        queue = self._get_queue()
        while not (stop_event and stop_event.is_set()):
            try:
                job_id = await asyncio.wait_for(queue.get(), timeout=1.0)
            except asyncio.TimeoutError:
                continue
            task = asyncio.create_task(_execute(job_id))
            active_tasks.add(task)
            task.add_done_callback(active_tasks.discard)

        if active_tasks:
            await asyncio.gather(*active_tasks, return_exceptions=True)


class ValkeyJobBus(BaseJobBus):
    """Valkey / Redis Streams job bus with Sentinel HA, orphan reclaim, and DLQ support."""

    backend_name: str = "valkey"
    STREAM_KEY = "trusted_oss:jobs:stream"
    DLQ_STREAM_KEY = "trusted_oss:jobs:dlq"
    GROUP_NAME = "oss-engine-group"
    RECENT_KEY = "trusted_oss:jobs:recent"
    JOB_KEY_PREFIX = "trusted_oss:job:"
    JOB_TTL_SECONDS = 86400

    def __init__(
        self,
        bus_url: str = "",
        *,
        sentinel_hosts: str = "",
        sentinel_master: str = "mymaster",
        password: str = "",
        stream_maxlen: int = 10000,
        claim_idle_ms: int = 300000,
        max_retries: int = 3,
        redis_client: Any = None,
    ) -> None:
        self._url = bus_url
        self._sentinel = None
        self._stream_maxlen = max(100, stream_maxlen)
        self._claim_idle_ms = max(1000, claim_idle_ms)
        self._max_retries = max(1, max_retries)

        if redis_client is not None:
            self._client = redis_client
        elif sentinel_hosts.strip():
            from redis.asyncio.sentinel import Sentinel

            nodes = _parse_sentinel_hosts(sentinel_hosts)
            kwargs: dict[str, Any] = {"decode_responses": True}
            if password:
                kwargs["password"] = password
            self._sentinel = Sentinel(nodes, **kwargs)
            self._client = self._sentinel.master_for(sentinel_master, **kwargs)
            self.backend_name = "valkey-sentinel"
        else:
            import redis.asyncio as aioredis

            kwargs = {"decode_responses": True}
            if password:
                kwargs["password"] = password
            self._client = aioredis.from_url(bus_url, **kwargs)

    @property
    def client(self) -> Any:
        return self._client

    async def ping(self) -> bool:
        try:
            return bool(await self._client.ping())
        except Exception:
            return False

    async def queue_metrics(self) -> dict[str, Any]:
        stream_len = 0
        dlq_len = 0
        pending_count = 0
        consumers = 0
        try:
            stream_len = int(await self._client.xlen(self.STREAM_KEY))
        except Exception as exc:
            logger.debug("[BUS] xlen skipped: %s", exc)
        try:
            dlq_len = int(await self._client.xlen(self.DLQ_STREAM_KEY))
        except Exception as exc:
            logger.debug("[BUS] dlq xlen skipped: %s", exc)
        try:
            groups = await self._client.xinfo_groups(self.STREAM_KEY)
            for grp in groups or []:
                if grp.get("name") == self.GROUP_NAME:
                    pending_count = int(grp.get("pending", 0))
                    consumers = int(grp.get("consumers", 0))
                    break
        except Exception as exc:
            logger.debug("[BUS] xinfo_groups skipped: %s", exc)
        return {
            "backend": self.backend_name,
            "stream_length": stream_len,
            "pending_count": pending_count,
            "dlq_length": dlq_len,
            "consumers": consumers,
        }

    async def _save_job(self, record: dict[str, Any]) -> None:
        key = f"{self.JOB_KEY_PREFIX}{record['job_id']}"
        await self._client.set(key, json.dumps(record), ex=self.JOB_TTL_SECONDS)

    async def enqueue(self, job_type: str, payload: dict[str, Any]) -> dict[str, Any]:
        job_id = uuid.uuid4().hex
        now = _utc_now()
        record = {
            "job_id": job_id,
            "job_type": job_type,
            "status": "queued",
            "payload": payload,
            "result": None,
            "error": None,
            "attempts": 0,
            "created_at": now,
            "updated_at": now,
        }
        await self._save_job(record)
        await self._client.lpush(self.RECENT_KEY, job_id)
        await self._client.ltrim(self.RECENT_KEY, 0, 199)
        await self._client.xadd(
            self.STREAM_KEY,
            {"job_id": job_id, "job_type": job_type, "payload": json.dumps(payload)},
            maxlen=self._stream_maxlen,
            approximate=True,
        )
        logger.info("[BUS] ENQUEUED backend=%s job_id=%s type=%s", self.backend_name, job_id, job_type)
        return record

    async def get_job(self, job_id: str) -> dict[str, Any] | None:
        raw = await self._client.get(f"{self.JOB_KEY_PREFIX}{job_id}")
        if not raw:
            return None
        return json.loads(raw)

    async def list_jobs(self, limit: int = 50) -> list[dict[str, Any]]:
        ids = await self._client.lrange(self.RECENT_KEY, 0, max(0, limit - 1))
        if not ids:
            return []
        keys = [f"{self.JOB_KEY_PREFIX}{jid}" for jid in ids]
        raws = await self._client.mget(keys)
        return [json.loads(r) for r in raws if r]

    async def update_job(self, job_id: str, **fields: Any) -> dict[str, Any] | None:
        rec = await self.get_job(job_id)
        if rec is None:
            return None
        rec.update(fields)
        rec["updated_at"] = _utc_now()
        await self._save_job(rec)
        return rec

    async def _ensure_group(self) -> None:
        try:
            await self._client.xgroup_create(
                self.STREAM_KEY, self.GROUP_NAME, id="0", mkstream=True
            )
        except Exception as exc:
            if "BUSYGROUP" not in str(exc):
                raise

    async def _execute_stream_entry(
        self,
        msg_id: str,
        fields: dict[str, str],
        handler: JobHandler,
        sem: asyncio.Semaphore,
    ) -> None:
        job_id = fields.get("job_id", "")
        async with sem:
            job = await self.get_job(job_id) if job_id else None
            if job is None:
                job = {
                    "job_id": job_id or msg_id,
                    "job_type": fields.get("job_type", "unknown"),
                    "payload": json.loads(fields.get("payload", "{}")),
                    "attempts": 0,
                }
            attempts = int(job.get("attempts", 0)) + 1
            await self.update_job(job["job_id"], status="running", attempts=attempts)
            try:
                result = await handler(job)
                await self.update_job(
                    job["job_id"], status="completed", result=result, error=None
                )
                logger.info(
                    "[ENGINE] COMPLETED job_id=%s type=%s",
                    job["job_id"],
                    job["job_type"],
                )
            except Exception as exc:
                logger.exception(
                    "[ENGINE] FAILED job_id=%s type=%s",
                    job["job_id"],
                    job["job_type"],
                )
                await self.update_job(job["job_id"], status="failed", error=str(exc))
            finally:
                await self._client.xack(self.STREAM_KEY, self.GROUP_NAME, msg_id)

    async def reclaim_orphaned_messages(
        self,
        consumer_name: str,
        handler: JobHandler,
        max_concurrency: int = 2,
    ) -> dict[str, int]:
        """Claim stalled messages from crashed pods via XAUTOCLAIM and route excess retries to DLQ."""
        await self._ensure_group()
        reclaimed_count = 0
        dlq_count = 0
        try:
            resp = await self._client.xautoclaim(
                self.STREAM_KEY,
                self.GROUP_NAME,
                consumer_name,
                min_idle_time=self._claim_idle_ms,
                start_id="0-0",
                count=max(1, max_concurrency),
            )
        except Exception as exc:
            logger.debug("[BUS] xautoclaim skipped: %s", exc)
            return {"reclaimed": 0, "dlq": 0}

        if not resp or len(resp) < 2:
            return {"reclaimed": 0, "dlq": 0}

        messages = resp[1] or []
        sem = asyncio.Semaphore(max(1, max_concurrency))
        for msg_id, fields in messages:
            job_id = fields.get("job_id", "")
            job = await self.get_job(job_id) if job_id else None
            attempts = int(job.get("attempts", 0)) if job else 0
            if attempts >= self._max_retries:
                dlq_payload = {
                    "original_msg_id": msg_id,
                    "job_id": job_id,
                    "job_type": fields.get("job_type", "unknown"),
                    "payload": fields.get("payload", "{}"),
                    "reason": f"exceeded max_retries={self._max_retries}",
                    "dead_lettered_at": _utc_now(),
                }
                await self._client.xadd(
                    self.DLQ_STREAM_KEY,
                    dlq_payload,
                    maxlen=self._stream_maxlen,
                    approximate=True,
                )
                if job_id:
                    await self.update_job(
                        job_id,
                        status="dead_letter",
                        error=f"Moved to DLQ after {attempts} attempts",
                    )
                await self._client.xack(self.STREAM_KEY, self.GROUP_NAME, msg_id)
                dlq_count += 1
                logger.warning("[BUS] DLQ job_id=%s msg_id=%s attempts=%d", job_id, msg_id, attempts)
            else:
                await self._execute_stream_entry(msg_id, fields, handler, sem)
                reclaimed_count += 1
        return {"reclaimed": reclaimed_count, "dlq": dlq_count}

    async def run_worker(
        self,
        handler: JobHandler,
        consumer_name: str = "engine-1",
        max_concurrency: int = 2,
        stop_event: asyncio.Event | None = None,
    ) -> None:
        await self._ensure_group()
        sem = asyncio.Semaphore(max(1, max_concurrency))
        active_tasks: set[asyncio.Task[None]] = set()
        reclaim_counter = 0

        while not (stop_event and stop_event.is_set()):
            reclaim_counter += 1
            if reclaim_counter >= 15:
                reclaim_counter = 0
                try:
                    await self.reclaim_orphaned_messages(
                        consumer_name=consumer_name,
                        handler=handler,
                        max_concurrency=max_concurrency,
                    )
                except Exception as exc:
                    logger.warning("[BUS] Orphan reclaim error: %s", exc)

            try:
                entries = await self._client.xreadgroup(
                    self.GROUP_NAME,
                    consumer_name,
                    streams={self.STREAM_KEY: ">"},
                    count=max(1, max_concurrency),
                    block=2000,
                )
            except asyncio.CancelledError:
                break
            except Exception as exc:
                logger.warning("[BUS] xreadgroup retry after error: %s", exc)
                await asyncio.sleep(2)
                continue

            for _stream, messages in entries or []:
                for msg_id, fields in messages:
                    task = asyncio.create_task(
                        self._execute_stream_entry(msg_id, fields, handler, sem)
                    )
                    active_tasks.add(task)
                    task.add_done_callback(active_tasks.discard)

        if active_tasks:
            await asyncio.gather(*active_tasks, return_exceptions=True)

    async def close(self) -> None:
        await self._client.aclose()


def create_job_bus(
    bus_url: str,
    *,
    sentinel_hosts: str = "",
    sentinel_master: str = "mymaster",
    password: str = "",
    stream_maxlen: int = 10000,
    claim_idle_ms: int = 300000,
    max_retries: int = 3,
) -> BaseJobBus:
    """Create a Valkey/Sentinel Streams bus when configured, else an in-memory bus."""
    if sentinel_hosts.strip() or bus_url.strip():
        return ValkeyJobBus(
            bus_url.strip(),
            sentinel_hosts=sentinel_hosts.strip(),
            sentinel_master=sentinel_master.strip() or "mymaster",
            password=password,
            stream_maxlen=stream_maxlen,
            claim_idle_ms=claim_idle_ms,
            max_retries=max_retries,
        )
    return InMemoryJobBus()
