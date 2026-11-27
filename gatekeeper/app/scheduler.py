"""Leader-elected scheduler and Kubernetes CronJob entrypoint (`GATEKEEPER_ROLE=scheduler`).

Supports two Kubernetes-native modes:
1. One-shot CronJob mode (`python -m app.scheduler --once <unscanned|rescan|gc|digest>`),
   enqueuing work onto the Valkey Streams bus (or executing directly with `--direct`).
2. Active-passive daemon mode (`python -m app.scheduler`), acquiring a Valkey TTL
   leader lease (`trusted_oss:leader:scheduler`) so only one pod across all AZs
   schedules hourly CVE rescans, TTL garbage collection, and daily digests.
"""

from __future__ import annotations

import argparse
import asyncio
import logging
import os
import signal
import sys
from typing import Any

from app.activity import append_activity_event
from app.bus import create_job_bus
from app.config import Settings
from app.coordination import DistributedLeaderElector
from app.internal_auth import validate_service_url
from app.main import (
    app,
    initialize_storage_and_keys,
    remediate_vulnerable_components,
)
from app.metrics import METRICS
from app.notifications import build_daily_digest, render_daily_digest_html, send_graph_mail, resolve_msgraph_access_token
from app.remediation import build_cache_retention_report, gc_old_component_versions

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s %(levelname)s [%(name)s] %(message)s",
    stream=sys.stdout,
)
logger = logging.getLogger("gatekeeper.scheduler")


async def execute_scheduled_task(
    task: str,
    settings: Settings,
    *,
    direct: bool = False,
) -> dict[str, Any]:
    """Run or enqueue a single scheduled maintenance task."""
    bus = create_job_bus(
        settings.bus_url,
        sentinel_hosts=settings.bus_sentinel_hosts,
        sentinel_master=settings.bus_sentinel_master,
        password=settings.bus_password,
        stream_maxlen=settings.bus_stream_maxlen,
        claim_idle_ms=settings.bus_claim_idle_ms,
        max_retries=settings.bus_max_retries,
    )
    try:
        app.state.settings = settings
        app.state.job_bus = bus
        use_bus = (not direct) and bus.backend_name != "memory"

        if task == "unscanned":
            if use_bus:
                return await bus.enqueue("remediate", {"only_unscanned": True})
            res = await remediate_vulnerable_components(
                settings=settings, app_instance=app, only_unscanned=True
            )
            append_activity_event(
                settings.activity_log_path,
                source="scheduler",
                event="INITIAL_UNSCANNED_SCAN",
                ecosystem="all",
                details=f"scanned={res['scanned']} clean={res['clean_count']}",
            )
            return res

        if task == "rescan":
            if use_bus:
                return await bus.enqueue("remediate", {"only_unscanned": False})
            res = await remediate_vulnerable_components(settings=settings, app_instance=app)
            append_activity_event(
                settings.activity_log_path,
                source="scheduler",
                event="HOURLY_CVE_RESCAN",
                ecosystem="all",
                details=f"scanned={res['scanned']} quarantined={res['quarantined_count']}",
            )
            return res

        if task == "gc":
            if use_bus:
                return await bus.enqueue("gc", {})
            gc_res = gc_old_component_versions(settings=settings)
            append_activity_event(
                settings.activity_log_path,
                source="scheduler",
                event="HOURLY_GC",
                ecosystem="all",
                details=f"removed_versions={gc_res['removed_count']}",
            )
            return gc_res

        if task == "digest":
            frontend_url = validate_service_url(
                os.getenv("DIGEST_FRONTEND_URL", "http://gatekeeper-proxy:8000")
            )
            email_to = [x.strip() for x in os.getenv("DIGEST_TO", "").split(",") if x.strip()]
            if not email_to:
                return {"status": "skipped", "reason": "DIGEST_TO not configured"}
            import httpx

            headers = {"X-Gatekeeper-Token": settings.gatekeeper_admin_token}
            async with httpx.AsyncClient(timeout=15.0, follow_redirects=False) as client:
                h_resp = await client.get(f"{frontend_url}/healthz", headers=headers)
                v_resp = await client.get(f"{frontend_url}/catalog/vulnerabilities", headers=headers)
                a_resp = await client.get(f"{frontend_url}/audit/activity?limit=200", headers=headers)
                h_resp.raise_for_status()
                v_resp.raise_for_status()
                a_resp.raise_for_status()
            health_data = h_resp.json()
            vuln_data = v_resp.json()
            act_events = a_resp.json().get("events", [])
            retention_data = build_cache_retention_report(settings)
            subject, body_text, _ = build_daily_digest(
                health=health_data,
                vuln_data=vuln_data,
                activity_events=act_events,
                retention_data=retention_data,
            )
            body_html = render_daily_digest_html(
                subject=subject,
                body_text=body_text,
                health=health_data,
                vuln_data=vuln_data,
                activity_events=act_events,
                retention_data=retention_data,
            )
            token_file = settings.oss_data_root / "audit" / "msgraph_token.json"
            graph_token = resolve_msgraph_access_token(
                access_token=os.getenv("GRAPH_ACCESS_TOKEN", ""),
                refresh_token=os.getenv("GRAPH_REFRESH_TOKEN", ""),
                client_id=os.getenv("GRAPH_CLIENT_ID", ""),
                tenant_id=os.getenv("GRAPH_TENANT_ID", "common"),
                token_file=token_file,
            )
            if not graph_token:
                return {"status": "skipped", "reason": "No Graph access token available"}
            send_graph_mail(
                access_token=graph_token,
                recipients=email_to,
                subject=subject,
                body=body_html,
                content_type="HTML",
            )
            return {"status": "sent", "recipients": len(email_to)}

        raise ValueError(f"Unsupported scheduler task: {task}")
    finally:
        await bus.close()


async def run_leader_elected_scheduler(
    settings: Settings,
    stop_event: asyncio.Event | None = None,
    elector: DistributedLeaderElector | None = None,
    max_ticks: int | None = None,
) -> None:
    """Run active-passive scheduled maintenance using Valkey TTL leader election."""
    bus = create_job_bus(
        settings.bus_url,
        sentinel_hosts=settings.bus_sentinel_hosts,
        sentinel_master=settings.bus_sentinel_master,
        password=settings.bus_password,
        stream_maxlen=settings.bus_stream_maxlen,
        claim_idle_ms=settings.bus_claim_idle_ms,
        max_retries=settings.bus_max_retries,
    )
    active_elector = elector or DistributedLeaderElector(bus.client)
    holder_id = settings.pod_name.strip() or os.getenv("HOSTNAME", "scheduler-1")
    interval = max(60, settings.cve_rescan_interval_seconds)
    renew_period = max(5, min(20, settings.leader_lease_ttl_seconds // 3))
    elapsed_since_run = interval  # Trigger initial sweep promptly once elected
    ticks = 0

    try:
        while not (stop_event and stop_event.is_set()):
            is_leader = await active_elector.try_acquire_or_renew(
                "scheduler", holder_id, ttl_seconds=settings.leader_lease_ttl_seconds
            )
            METRICS.set_gauge("gatekeeper_leader", {"holder": holder_id}, 1.0 if is_leader else 0.0)
            if is_leader and elapsed_since_run >= interval:
                logger.info("[SCHEDULER] Leader %s dispatching rescan + gc cycle", holder_id)
                await execute_scheduled_task("rescan", settings)
                await execute_scheduled_task("gc", settings)
                elapsed_since_run = 0
            ticks += 1
            if max_ticks is not None and ticks >= max_ticks:
                break
            await asyncio.sleep(renew_period)
            elapsed_since_run += renew_period
    finally:
        await active_elector.release("scheduler", holder_id)
        await bus.close()


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(description="Trusted OSS Gatekeeper Scheduler")
    parser.add_argument(
        "--once",
        choices=["unscanned", "rescan", "gc", "digest"],
        default=None,
        help="Execute or enqueue a single maintenance task (Kubernetes CronJob mode)",
    )
    parser.add_argument(
        "--direct",
        action="store_true",
        help="Execute directly instead of enqueuing onto Valkey Streams",
    )
    args = parser.parse_args(argv)
    settings = Settings()
    initialize_storage_and_keys(settings)

    if args.once:
        asyncio.run(execute_scheduled_task(args.once, settings, direct=args.direct))
        return

    stop_event = asyncio.Event()

    async def _serve() -> None:
        loop = asyncio.get_running_loop()
        for sig in (signal.SIGINT, signal.SIGTERM):
            try:
                loop.add_signal_handler(sig, stop_event.set)
            except NotImplementedError:
                pass
        await run_leader_elected_scheduler(settings, stop_event=stop_event)

    asyncio.run(_serve())


if __name__ == "__main__":
    main()
