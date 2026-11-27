"""Standalone Engine/Worker entrypoint for Trusted OSS Gatekeeper.

Runs as `oss-engine` or horizontally scaled Kubernetes `gatekeeper-worker` pods
consuming jobs from the Valkey/Sentinel Streams message bus (`BUS_URL` /
`BUS_SENTINEL_HOSTS`). Supports optional health/metrics HTTP endpoint via
`WORKER_HEALTH_PORT` and disables duplicate inline scheduler loops when
`SCHEDULER_ENABLED=false` (or `GATEKEEPER_ROLE=worker`).
"""

from __future__ import annotations

import asyncio
import logging
import os
import signal
import sys
from typing import Any

from fastapi import FastAPI
from fastapi.responses import JSONResponse, PlainTextResponse

from app.bus import create_job_bus
from app.config import Settings
from app.internal_auth import build_topology_info
from app.main import (
    _hourly_cve_rescan_loop,
    app,
    get_signer_client,
    handle_engine_job,
    initialize_storage_and_keys,
    sync_public_keys_from_signer,
)
from app.metrics import METRICS
from app.notifications import run_daily_digest_loop

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s %(levelname)s [%(name)s] %(message)s",
    stream=sys.stdout,
)
logger = logging.getLogger("gatekeeper.engine")


def _build_worker_probe_app(settings: Settings, bus: Any, state_holder: dict[str, bool]) -> FastAPI:
    probe_app = FastAPI(title="Gatekeeper Worker Probes", version=app.version)

    @probe_app.api_route("/healthz", methods=["GET", "HEAD"])
    async def worker_healthz() -> dict[str, Any]:
        return {
            "status": "ok",
            "version": app.version,
            "role": settings.gatekeeper_role,
            "bus_backend": bus.backend_name,
            "topology": build_topology_info(settings),
        }

    @probe_app.api_route("/startupz", methods=["GET", "HEAD"])
    async def worker_startupz() -> dict[str, str]:
        return {"status": "started", "role": settings.gatekeeper_role}

    @probe_app.api_route("/readyz", methods=["GET", "HEAD"])
    async def worker_readyz() -> JSONResponse:
        if state_holder.get("draining", False):
            return JSONResponse(status_code=503, content={"status": "draining"})
        bus_ok = await bus.ping()
        if not bus_ok:
            return JSONResponse(status_code=503, content={"status": "bus_unavailable"})
        return JSONResponse(status_code=200, content={"status": "ready"})

    @probe_app.get("/metrics", response_class=PlainTextResponse)
    async def worker_metrics() -> PlainTextResponse:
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

    return probe_app


async def run_engine() -> None:
    """Start the background engine/worker consumer and optional scheduler loops."""
    settings = Settings()
    app.state.settings = settings
    initialize_storage_and_keys(settings)

    signer_client = get_signer_client(app, settings)
    if signer_client is not None:
        try:
            await sync_public_keys_from_signer(settings, signer_client)
        except Exception as exc:
            logger.warning("[WORKER] Initial public key sync from signer deferred: %s", exc)

    bus = create_job_bus(
        settings.bus_url,
        sentinel_hosts=settings.bus_sentinel_hosts,
        sentinel_master=settings.bus_sentinel_master,
        password=settings.bus_password,
        stream_maxlen=settings.bus_stream_maxlen,
        claim_idle_ms=settings.bus_claim_idle_ms,
        max_retries=settings.bus_max_retries,
    )
    app.state.job_bus = bus
    consumer_name = settings.pod_name.strip() or os.getenv("HOSTNAME", "oss-engine-1")

    stop_event = asyncio.Event()
    state_holder = {"draining": False}
    loop = asyncio.get_running_loop()
    for sig in (signal.SIGINT, signal.SIGTERM):
        try:
            loop.add_signal_handler(sig, stop_event.set)
        except NotImplementedError:
            pass

    logger.info(
        "[ENGINE] Starting %s consumer=%s bus=%s concurrency=%d scheduler=%s zone=%s",
        settings.gatekeeper_role,
        consumer_name,
        bus.backend_name,
        settings.engine_max_concurrency,
        settings.effective_scheduler_enabled,
        settings.topology_zone,
    )

    probe_server = None
    probe_task: asyncio.Task[None] | None = None
    if settings.worker_health_port > 0:
        import uvicorn

        probe_app = _build_worker_probe_app(settings, bus, state_holder)
        config = uvicorn.Config(
            probe_app,
            host=os.getenv("WORKER_HEALTH_HOST", "0.0.0.0"),  # nosec B104
            port=settings.worker_health_port,
            log_level="warning",
        )
        probe_server = uvicorn.Server(config)
        probe_task = asyncio.create_task(probe_server.serve())

    rescan_task: asyncio.Task[None] | None = None
    if settings.effective_scheduler_enabled and settings.cve_rescan_interval_seconds > 0:
        rescan_task = asyncio.create_task(_hourly_cve_rescan_loop(app))

    digest_task: asyncio.Task[None] | None = None
    if settings.effective_scheduler_enabled and os.getenv("DIGEST_ENABLED", "false").lower() in {
        "1",
        "true",
        "yes",
    }:
        digest_task = asyncio.create_task(
            run_daily_digest_loop(
                oss_data_root=settings.oss_data_root,
                admin_token=settings.gatekeeper_admin_token,
                stop_event=stop_event,
                default_frontend_url="http://oss-frontend:8000",
                logger=logger,
            )
        )

    try:
        await bus.run_worker(
            lambda job: handle_engine_job(job, settings, app),
            consumer_name=consumer_name,
            max_concurrency=settings.engine_max_concurrency,
            stop_event=stop_event,
        )
    finally:
        state_holder["draining"] = True
        stop_event.set()
        if settings.shutdown_drain_seconds > 0:
            await asyncio.sleep(settings.shutdown_drain_seconds)
        if probe_server is not None:
            probe_server.should_exit = True
        for task in (rescan_task, digest_task, probe_task):
            if task is not None:
                task.cancel()
                try:
                    await task
                except asyncio.CancelledError:
                    pass
        await bus.close()
        logger.info("[ENGINE] Shutdown complete")


def main() -> None:
    asyncio.run(run_engine())


if __name__ == "__main__":
    main()
