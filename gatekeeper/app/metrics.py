"""Thread-safe Prometheus 0.0.4 metrics registry for Gatekeeper microservices."""

from __future__ import annotations

import threading
from typing import Mapping


def _escape_label_value(value: str) -> str:
    return (
        value.replace("\\", "\\\\")
        .replace('"', '\\"')
        .replace("\n", "\\n")
    )


def _format_labels(labels: tuple[tuple[str, str], ...]) -> str:
    if not labels:
        return ""
    parts = [f'{k}="{_escape_label_value(v)}"' for k, v in labels]
    return "{" + ",".join(parts) + "}"


class MetricsRegistry:
    """Lightweight in-process Prometheus exposition metrics collector with cardinality bounds."""

    def __init__(self, max_series_per_metric: int = 5000) -> None:
        self._lock = threading.Lock()
        self._max_series = max(1, int(max_series_per_metric))
        self._counters: dict[str, dict[tuple[tuple[str, str], ...], float]] = {}
        self._gauges: dict[str, dict[tuple[tuple[str, str], ...], float]] = {}
        self._durations: dict[
            str, dict[tuple[tuple[str, str], ...], list[float]]
        ] = {}
        self._help: dict[str, tuple[str, str]] = {}

    def _bounded_key(
        self,
        bucket: dict[tuple[tuple[str, str], ...], Any],
        key: tuple[tuple[str, str], ...],
    ) -> tuple[tuple[str, str], ...]:
        if key in bucket or len(bucket) < self._max_series:
            return key
        return (("__overflow__", "true"),)

    def register_help(self, name: str, metric_type: str, help_text: str) -> None:
        with self._lock:
            self._help[name] = (metric_type, help_text)

    def inc_counter(
        self,
        name: str,
        labels: Mapping[str, str] | None = None,
        amount: float = 1.0,
    ) -> None:
        key = tuple(sorted((str(k), str(v)) for k, v in (labels or {}).items()))
        with self._lock:
            bucket = self._counters.setdefault(name, {})
            bkey = self._bounded_key(bucket, key)
            bucket[bkey] = bucket.get(bkey, 0.0) + float(amount)

    def set_gauge(
        self,
        name: str,
        labels: Mapping[str, str] | None = None,
        value: float = 0.0,
    ) -> None:
        key = tuple(sorted((str(k), str(v)) for k, v in (labels or {}).items()))
        with self._lock:
            bucket = self._gauges.setdefault(name, {})
            bkey = self._bounded_key(bucket, key)
            bucket[bkey] = float(value)

    def observe_duration(
        self,
        name: str,
        labels: Mapping[str, str] | None = None,
        seconds: float = 0.0,
    ) -> None:
        key = tuple(sorted((str(k), str(v)) for k, v in (labels or {}).items()))
        with self._lock:
            bucket = self._durations.setdefault(name, {})
            bkey = self._bounded_key(bucket, key)
            acc = bucket.setdefault(bkey, [0.0, 0.0])
            acc[0] += max(0.0, float(seconds))
            acc[1] += 1.0

    def render_prometheus(self) -> str:
        """Render all collected metrics in Prometheus text exposition format 0.0.4."""
        lines: list[str] = []
        with self._lock:
            for name in sorted(self._counters):
                _, help_text = self._help.get(name, ("counter", name))
                lines.append(f"# HELP {name} {help_text}")
                lines.append(f"# TYPE {name} counter")
                for labels, val in sorted(self._counters[name].items()):
                    lines.append(f"{name}{_format_labels(labels)} {val}")

            for name in sorted(self._gauges):
                _, help_text = self._help.get(name, ("gauge", name))
                lines.append(f"# HELP {name} {help_text}")
                lines.append(f"# TYPE {name} gauge")
                for labels, val in sorted(self._gauges[name].items()):
                    lines.append(f"{name}{_format_labels(labels)} {val}")

            for name in sorted(self._durations):
                _, help_text = self._help.get(name, ("summary", name))
                lines.append(f"# HELP {name} {help_text}")
                lines.append(f"# TYPE {name} summary")
                for labels, (total_sec, count) in sorted(self._durations[name].items()):
                    lstr = _format_labels(labels)
                    lines.append(f"{name}_sum{lstr} {total_sec}")
                    lines.append(f"{name}_count{lstr} {int(count)}")

        return "\n".join(lines) + ("\n" if lines else "")


METRICS = MetricsRegistry()
METRICS.register_help(
    "gatekeeper_requests_total",
    "counter",
    "Total HTTP requests served by Trusted OSS Gatekeeper",
)
METRICS.register_help(
    "gatekeeper_cache_events_total",
    "counter",
    "Cache HIT/MISS/PROMOTED/BLOCKED events by ecosystem",
)
METRICS.register_help(
    "gatekeeper_scans_total",
    "counter",
    "Artifact antivirus and CVE security scans executed",
)
METRICS.register_help(
    "gatekeeper_signatures_total",
    "counter",
    "Cryptographic signatures produced by algorithm",
)
METRICS.register_help(
    "gatekeeper_scan_duration_seconds",
    "summary",
    "Duration of artifact security scan executions in seconds",
)
METRICS.register_help(
    "gatekeeper_sign_duration_seconds",
    "summary",
    "Duration of cryptographic signing operations in seconds",
)
METRICS.register_help(
    "gatekeeper_leader",
    "gauge",
    "Whether this pod currently holds the distributed scheduler leader lease (1=leader, 0=standby)",
)
METRICS.register_help(
    "gatekeeper_bus_stream_length",
    "gauge",
    "Current number of messages in the Valkey job stream",
)
METRICS.register_help(
    "gatekeeper_bus_dlq_length",
    "gauge",
    "Current number of messages in the Valkey dead-letter stream",
)
