"""Standalone daily digest builder and outbound email/SMS notification senders.

Supports Outlook / Microsoft 365 authenticated SMTP submission (port 587 STARTTLS,
bypassing blocked port 25), Microsoft Graph API (HTTPS 443), Twilio SMS (HTTPS 443),
and carrier Email-to-SMS gateways.
"""

from __future__ import annotations

import asyncio
import datetime
import html
import json
import logging
import os
import re
import smtplib
import ssl
import time
from email.message import EmailMessage
from pathlib import Path
from typing import Any

import httpx

GRAPH_DEFAULT_SCOPES = "offline_access https://graph.microsoft.com/Mail.Send"
DEFAULT_TOKEN_CACHE_PATH = (
    Path.home() / ".config" / "trusted-oss-harbor" / "msgraph_token.json"
)


def _fmt_bytes(num: int | float) -> str:
    val = float(max(0, num))
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if val < 1024.0 or unit == "TB":
            return f"{val:.1f} {unit}"
        val /= 1024.0
    return f"{val:.1f} TB"


def _version_sort_key(version: str) -> tuple[tuple[int, int, str], ...]:
    """Sortable version key (newest-first when reversed) matching remediation.version_sort_key."""
    parts = re.split(r"[.\-_+]", version.strip())
    key: list[tuple[int, int, str]] = []
    for part in parts:
        if not part:
            continue
        if part.isdigit():
            key.append((1, int(part), ""))
        else:
            m = re.match(r"^(\d+)(.*)$", part)
            if m:
                key.append((1, int(m.group(1)), m.group(2).lower()))
            else:
                key.append((0, 0, part.lower()))
    return tuple(key)


def _collect_blocked_versions(vuln_data: dict[str, Any]) -> set[tuple[str, str, str]]:
    """Return (ecosystem, component, version) tuples that are quarantined or non-CLEAN."""
    blocked: set[tuple[str, str, str]] = set()
    for q in vuln_data.get("quarantined") or []:
        eco = str(q.get("ecosystem", "")).strip()
        comp = str(q.get("component", "")).strip()
        ver = str(q.get("version", "")).strip()
        if eco and comp and ver:
            blocked.add((eco, comp, ver))
    for comp in vuln_data.get("components") or []:
        if str(comp.get("vulnerability_status", "")).upper() == "CLEAN":
            continue
        eco = str(comp.get("ecosystem", "")).strip()
        name = str(comp.get("component", "")).strip()
        ver = str(comp.get("version", "")).strip()
        if eco and name and ver:
            blocked.add((eco, name, ver))
    return blocked


def _collect_clean_versions_by_component(
    vuln_data: dict[str, Any],
    blocked: set[tuple[str, str, str]] | None = None,
) -> dict[tuple[str, str], set[str]]:
    """Map (ecosystem, component) -> set of currently CLEAN cached versions (excluding blocked)."""
    blocked_set = blocked if blocked is not None else _collect_blocked_versions(vuln_data)
    clean_by_comp: dict[tuple[str, str], set[str]] = {}
    for comp in vuln_data.get("components") or []:
        if str(comp.get("vulnerability_status", "")).upper() != "CLEAN":
            continue
        eco = str(comp.get("ecosystem", "")).strip()
        name = str(comp.get("component", "")).strip()
        ver = str(comp.get("version", "")).strip()
        if eco and name and ver and ver not in {"unknown"} and (eco, name, ver) not in blocked_set:
            clean_by_comp.setdefault((eco, name), set()).add(ver)
    return clean_by_comp


def _resolve_newest_clean_versions(
    vuln_data: dict[str, Any],
    clean_by_comp: dict[tuple[str, str], set[str]] | None = None,
) -> dict[tuple[str, str], str]:
    """Map (ecosystem, component) -> newest CLEAN cached version passing scanning."""
    clean_map = (
        clean_by_comp
        if clean_by_comp is not None
        else _collect_clean_versions_by_component(vuln_data)
    )
    newest: dict[tuple[str, str], str] = {}
    latest_tags = vuln_data.get("latest_tags") or {}
    for (eco, name), versions in clean_map.items():
        unique_sorted = sorted(versions, key=_version_sort_key, reverse=True)
        tag_ver = str((latest_tags.get(f"{eco}:{name}") or {}).get("latest_version", "")).strip()
        if tag_ver and tag_ver in versions:
            newest[(eco, name)] = tag_ver
        elif unique_sorted:
            newest[(eco, name)] = unique_sorted[0]
    return newest


def _build_vulnerable_upgrade_rows(vuln_data: dict[str, Any]) -> list[dict[str, Any]]:
    """Collect all vulnerable/quarantined component versions paired with newest passing upgrade version."""
    blocked = _collect_blocked_versions(vuln_data)
    clean_by_comp = _collect_clean_versions_by_component(vuln_data, blocked=blocked)
    newest_clean = _resolve_newest_clean_versions(vuln_data, clean_by_comp=clean_by_comp)
    rows: list[dict[str, Any]] = []
    seen: set[tuple[str, str, str]] = set()

    for q in vuln_data.get("quarantined") or []:
        eco = str(q.get("ecosystem", "")).strip()
        comp = str(q.get("component", "")).strip()
        ver = str(q.get("version", "")).strip()
        key = (eco, comp, ver)
        if key in seen:
            continue
        seen.add(key)
        superseded = str(q.get("superseded_by") or "").strip()
        comp_clean_versions = clean_by_comp.get((eco, comp), set())
        if (
            superseded
            and superseded != ver
            and (eco, comp, superseded) not in blocked
            and superseded in comp_clean_versions
        ):
            clean_upgrade = superseded
        else:
            clean_upgrade = newest_clean.get((eco, comp), "")
        if clean_upgrade == ver or (eco, comp, clean_upgrade) in blocked:
            clean_upgrade = ""
        rows.append(
            {
                "ecosystem": eco,
                "component": comp,
                "vulnerable_version": ver,
                "status": "QUARANTINED",
                "max_cvss": float(q.get("max_cvss", 0.0) or 0.0),
                "cve_ids": [str(c).strip() for c in (q.get("cve_ids") or []) if str(c).strip()],
                "newest_clean_version": clean_upgrade,
            }
        )

    for item in vuln_data.get("components") or []:
        if str(item.get("vulnerability_status", "")).upper() != "VULNERABLE":
            continue
        eco = str(item.get("ecosystem", "")).strip()
        comp = str(item.get("component", "")).strip()
        ver = str(item.get("version", "")).strip()
        key = (eco, comp, ver)
        if key in seen:
            continue
        seen.add(key)
        clean_upgrade = newest_clean.get((eco, comp), "")
        if clean_upgrade == ver or (eco, comp, clean_upgrade) in blocked:
            clean_upgrade = ""
        rows.append(
            {
                "ecosystem": eco,
                "component": comp,
                "vulnerable_version": ver,
                "status": "VULNERABLE",
                "max_cvss": float(item.get("max_cvss", 0.0) or 0.0),
                "cve_ids": [str(c).strip() for c in (item.get("cve_ids") or []) if str(c).strip()],
                "newest_clean_version": clean_upgrade,
            }
        )

    rows.sort(key=lambda r: (r["max_cvss"], r["component"], r["vulnerable_version"]), reverse=True)
    return rows


def build_daily_digest(
    *,
    health: dict[str, Any],
    vuln_data: dict[str, Any],
    activity_events: list[dict[str, Any]],
    retention_data: dict[str, Any] | None = None,
    hours: int = 24,
) -> tuple[str, str, str]:
    """Build (subject, body_text, sms_text) for the daily supply chain summary."""
    now = datetime.datetime.now(datetime.timezone.utc)
    cutoff = now - datetime.timedelta(hours=max(1, hours))

    recent_events: list[dict[str, Any]] = []
    for ev in activity_events:
        ts_raw = str(ev.get("timestamp", ""))
        try:
            ts = datetime.datetime.fromisoformat(ts_raw.replace("Z", "+00:00"))
            if ts >= cutoff:
                recent_events.append(ev)
        except ValueError:
            recent_events.append(ev)

    summary = vuln_data.get("summary") or {}
    quarantined = vuln_data.get("quarantined") or []
    total = int(summary.get("total", 0))
    clean = int(summary.get("clean", 0))
    unscanned = int(summary.get("unscanned", 0))
    q_count = int(summary.get("quarantined", len(quarantined)))
    sr_present = summary.get("scan_reports_present")
    sr_missing = summary.get("scan_reports_missing")
    sr_pct = summary.get("scan_report_coverage_pct")
    threshold = health.get("cvss_fail_threshold", 7.0)

    event_counts: dict[str, int] = {}
    for ev in recent_events:
        name = str(ev.get("event", "UNKNOWN"))
        event_counts[name] = event_counts.get(name, 0) + 1

    requested_events = [
        ev for ev in recent_events if str(ev.get("event", "")) == "ARTIFACT_REQUESTED"
    ]
    req_hits = sum(1 for ev in requested_events if "cache=HIT" in str(ev.get("details", "")))
    req_misses = len(requested_events) - req_hits
    new_artifact_events = [
        ev for ev in recent_events if str(ev.get("event", "")) == "NEW_ARTIFACT_ADDED"
    ]
    new_version_events = [
        ev for ev in recent_events if str(ev.get("event", "")) == "NEW_VERSION_ADDED"
    ]
    drift_sweep_events = [
        ev for ev in recent_events if str(ev.get("event", "")) == "HOURLY_CVE_RESCAN"
    ]
    drift_detected_events = [
        ev for ev in recent_events if str(ev.get("event", "")) == "VULNERABILITY_DRIFT_DETECTED"
    ]
    scan_report_updated_events = [
        ev for ev in recent_events if str(ev.get("event", "")) == "SCAN_REPORT_UPDATED"
    ]
    clamav_rescan_events = [
        ev for ev in recent_events if str(ev.get("event", "")) == "CLAMAV_DB_RESCAN"
    ]
    malware_quarantined_events = [
        ev for ev in recent_events if str(ev.get("event", "")) == "QUARANTINED_MALWARE"
    ]

    date_str = now.strftime("%Y-%m-%d")
    subject = (
        f"[Trusted-OSS] Daily Digest {date_str}: "
        f"CLEAN={clean} UNSCANNED={unscanned} QUARANTINED={q_count} "
        f"REQ={len(requested_events)} NEW={len(new_artifact_events)} NEW_VER={len(new_version_events)}"
    )

    lines = [
        f"Trusted OSS Supply Chain — Daily Digest ({now.strftime('%Y-%m-%d %H:%M UTC')})",
        f"Status: {health.get('status', 'unknown')} | Role: {health.get('role', 'all')} | CVSS Threshold: >= {threshold}",
        "",
        f"Cached Components : Total={total} | CLEAN={clean} | UNSCANNED={unscanned} | QUARANTINED={q_count}",
        (
            f"Artifact Activity (last {hours}h): "
            f"Requested={len(requested_events)} (hits={req_hits}, misses={req_misses}) | "
            f"New Artifacts={len(new_artifact_events)} | New Versions={len(new_version_events)}"
        ),
        (
            f"SBOM Drift & AV Freshness (last {hours}h): "
            f"SBOM Drift Sweeps={len(drift_sweep_events)} | "
            f"Vulnerability Drift={len(drift_detected_events)} | "
            f"OCI 1.1 Scan Reports Updated={len(scan_report_updated_events)} | "
            f"ClamAV DB Rescans={len(clamav_rescan_events)} (Malware Quarantined={len(malware_quarantined_events)})"
            + (
                f" | VEX Scan Report Coverage={sr_present}/{total} ({sr_pct}%)"
                if sr_present is not None and sr_pct is not None
                else ""
            )
        ),
        f"Events (last {hours}h) : {len(recent_events)}",
    ]
    if event_counts:
        lines.append("Event Breakdown   : " + ", ".join(f"{k}={v}" for k, v in sorted(event_counts.items())))

    if new_artifact_events or new_version_events:
        lines.append("")
        lines.append(f"New Artifacts & Versions Added (last {hours}h):")
        for ev in new_artifact_events[:10]:
            lines.append(
                f"  - [NEW ARTIFACT] {ev.get('ecosystem')}:{ev.get('component')}@{ev.get('version')}"
            )
        for ev in new_version_events[:10]:
            lines.append(
                f"  - [NEW VERSION]  {ev.get('ecosystem')}:{ev.get('component')}@{ev.get('version')}"
            )

    if retention_data:
        ttl_days = int(retention_data.get("max_unused_days", 90))
        disk_used = int(retention_data.get("disk_used_bytes", 0))
        disk_total = int(retention_data.get("disk_total_bytes", 0))
        disk_free = int(retention_data.get("disk_free_bytes", 0))
        disk_pct = float(retention_data.get("disk_used_pct", 0.0))
        cache_bytes = int(retention_data.get("cache_bytes", 0))
        daily_growth = int(retention_data.get("daily_growth_bytes", 0))
        est_days = retention_data.get("estimated_days_remaining")
        runway_str = (
            f"~{est_days} days at {_fmt_bytes(daily_growth)}/day"
            if est_days is not None
            else "steady (0 B/day net growth)"
        )
        lines.append("")
        lines.append("Cache Capacity & Runway:")
        lines.append(
            f"  - Retention Policy : Keep clean until vulnerable or >{ttl_days}d unused"
        )
        lines.append(
            f"  - Disk Usage       : {_fmt_bytes(disk_used)} / {_fmt_bytes(disk_total)} ({disk_pct:.1f}% used, {_fmt_bytes(disk_free)} free)"
        )
        lines.append(
            f"  - Trusted Cache    : {_fmt_bytes(cache_bytes)} | Estimated Runway: {runway_str}"
        )

    replaced_events = [
        ev
        for ev in recent_events
        if str(ev.get("event", "")) in {"QUARANTINED", "LATEST_TAG_UPDATED", "AUTO_REMEDIATE", "COMPONENT_REPLACED"}
    ]
    if replaced_events:
        lines.append("")
        lines.append(f"Replaced / Upgraded Vulnerable Components (last {hours}h):")
        for ev in replaced_events[:15]:
            lines.append(
                f"  - {ev.get('ecosystem')}:{ev.get('component')}@{ev.get('version')} "
                f"[{ev.get('event')}] {ev.get('details') or ''}"
            )

    unused_removed = [
        ev
        for ev in recent_events
        if str(ev.get("event", "")) in {"GC_UNUSED_REMOVED", "GC_REMOVED"}
    ]
    expiring_soon = (retention_data or {}).get("expiring_soon") or []
    expired_pending = (retention_data or {}).get("expired") or []
    if unused_removed or expiring_soon or expired_pending:
        lines.append("")
        lines.append("90-Day Inactivity Space Recovery:")
        for ev in unused_removed[:15]:
            lines.append(
                f"  - [REMOVED] {ev.get('ecosystem')}:{ev.get('component')}@{ev.get('version')} ({ev.get('details') or ''})"
            )
        for item in expired_pending[:15]:
            lines.append(
                f"  - [DUE FOR REMOVAL] {item.get('ecosystem')}:{item.get('component')}@{item.get('version')} "
                f"(unused={item.get('unused_days')}d, size={_fmt_bytes(item.get('size_bytes', 0))})"
            )
        for item in expiring_soon[:15]:
            lines.append(
                f"  - [EXPIRING SOON] {item.get('ecosystem')}:{item.get('component')}@{item.get('version')} "
                f"(unused={item.get('unused_days')}d, removes in {item.get('days_until_removal')}d, size={_fmt_bytes(item.get('size_bytes', 0))})"
            )

    vuln_upgrade_rows = _build_vulnerable_upgrade_rows(vuln_data)
    if vuln_upgrade_rows:
        lines.append("")
        lines.append("Vulnerable Component Versions & Clean Upgrades Available:")
        for row in vuln_upgrade_rows[:15]:
            raw_cves = row["cve_ids"]
            cves = ",".join(raw_cves) or "none"
            clean_ver = row["newest_clean_version"]
            upgrade_note = (
                f"Newest Passing Version: {clean_ver}"
                if clean_ver
                else "Newest Passing Version: None cached yet"
            )
            adv_links = " ".join(f"https://osv.dev/vulnerability/{cid}" for cid in raw_cves[:3])
            link_suffix = f" | Advisories: {adv_links}" if adv_links else ""
            lines.append(
                f"  - [{row['status']}] {row['ecosystem']}:{row['component']}@{row['vulnerable_version']} "
                f"(CVSS={row['max_cvss']:.1f}, CVEs={cves}) -> {upgrade_note}{link_suffix}"
            )
        if len(vuln_upgrade_rows) > 15:
            lines.append(f"  ... and {len(vuln_upgrade_rows) - 15} more")

    if recent_events:
        lines.append("")
        lines.append(f"Recent Activity (last {hours}h, newest first):")
        for ev in recent_events[:25]:
            ts = str(ev.get("timestamp", ""))[:19]
            comp = str(ev.get("component") or "-")
            ver = str(ev.get("version") or "-")
            lines.append(
                f"  - [{ts}] {ev.get('event')} ({ev.get('source')}) "
                f"{ev.get('ecosystem') or '-'}:{comp}@{ver} — {ev.get('details') or ''}"
            )
    else:
        lines.append("")
        lines.append(f"No scheduled or engine events recorded in the last {hours}h.")

    sms_text = (
        f"Trusted-OSS {date_str}: Total={total} CLEAN={clean} UNSCANNED={unscanned} "
        f"QUAR={q_count} Events({hours}h)={len(recent_events)} "
        f"REQ={len(requested_events)} NEW={len(new_artifact_events)}+{len(new_version_events)}v"
    )
    return subject, "\n".join(lines), sms_text[:160]


def render_daily_digest_html(
    *,
    subject: str,
    body_text: str,
    health: dict[str, Any],
    vuln_data: dict[str, Any],
    activity_events: list[dict[str, Any]],
    retention_data: dict[str, Any] | None = None,
    hours: int = 24,
) -> str:
    """Render an Outlook/M365/Gmail-compatible inline-CSS HTML email for the daily digest."""
    now_utc = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    summary = vuln_data.get("summary") or {}
    quarantined = vuln_data.get("quarantined") or []
    clean = int(summary.get("clean", 0))
    unscanned = int(summary.get("unscanned", 0))
    q_count = int(summary.get("quarantined", len(quarantined)))
    total = int(summary.get("total", clean + unscanned + q_count))
    status_str = str(health.get("status", "unknown"))
    role_str = str(health.get("role", "all"))

    if q_count > 0 or status_str.lower() not in ("ok", "healthy"):
        badge_bg, badge_fg, badge_label, accent = "#d97706", "#ffffff", "ATTENTION", "#d97706"
    else:
        badge_bg, badge_fg, badge_label, accent = "#059669", "#ffffff", "ALL HEALTHY", "#059669"

    sections_html: list[str] = []

    drift_sweeps = sum(1 for ev in activity_events if str(ev.get("event", "")) == "HOURLY_CVE_RESCAN")
    drift_detected = sum(1 for ev in activity_events if str(ev.get("event", "")) == "VULNERABILITY_DRIFT_DETECTED")
    reports_updated = sum(1 for ev in activity_events if str(ev.get("event", "")) == "SCAN_REPORT_UPDATED")
    clamav_rescans = sum(1 for ev in activity_events if str(ev.get("event", "")) == "CLAMAV_DB_RESCAN")
    malware_quar = sum(1 for ev in activity_events if str(ev.get("event", "")) == "QUARANTINED_MALWARE")
    sr_present_h = summary.get("scan_reports_present")
    sr_missing_h = summary.get("scan_reports_missing")
    sr_pct_h = summary.get("scan_report_coverage_pct")
    if drift_sweeps or drift_detected or reports_updated or clamav_rescans or malware_quar or sr_present_h is not None:
        cov_row = ""
        if sr_present_h is not None and sr_pct_h is not None:
            cov_row = (
                f'<tr style="background:#ffffff;"><td style="padding:9px 14px;border-top:1px solid #e2e8f0;font-size:12px;font-weight:700;color:#475569;">VEX Scan Report Coverage</td>'
                f'<td style="padding:9px 14px;border-top:1px solid #e2e8f0;font-size:13px;color:#1e293b;"><strong>{int(sr_present_h)}</strong> / {total} ({float(sr_pct_h):.1f}%) &nbsp;|&nbsp; Remaining Idle Backfill: <strong>{int(sr_missing_h or 0)}</strong></td></tr>'
            )
        sections_html.append(
            '<div style="margin-top:16px;">'
            '<div style="font-size:12px;font-weight:700;letter-spacing:0.8px;text-transform:uppercase;color:#475569;margin-bottom:8px;">SBOM Vulnerability Drift &amp; ClamAV Freshness</div>'
            '<table role="presentation" width="100%" cellspacing="0" cellpadding="0" style="border:1px solid #e2e8f0;border-radius:8px;overflow:hidden;border-collapse:separate;">'
            f'<tr style="background:#ffffff;"><td style="padding:9px 14px;border-bottom:1px solid #e2e8f0;font-size:12px;font-weight:700;color:#475569;width:210px;">SBOM Drift Sweeps</td>'
            f'<td style="padding:9px 14px;border-bottom:1px solid #e2e8f0;font-size:13px;color:#1e293b;">{drift_sweeps} scheduled check(s) &nbsp;|&nbsp; Findings Drift Detected: <strong>{drift_detected}</strong> &nbsp;|&nbsp; OCI 1.1 Scan Reports Refreshed: <strong>{reports_updated}</strong></td></tr>'
            f'<tr style="background:#f8fafc;"><td style="padding:9px 14px;font-size:12px;font-weight:700;color:#475569;">ClamAV Signature DB Rescans</td>'
            f'<td style="padding:9px 14px;font-size:13px;color:#1e293b;">{clamav_rescans} DB-triggered rescan(s) &nbsp;|&nbsp; Malware Quarantined: <strong>{malware_quar}</strong></td></tr>'
            f"{cov_row}"
            "</table></div>"
        )

    if retention_data:
        disk_used = _fmt_bytes(int(retention_data.get("disk_used_bytes", 0)))
        disk_total = _fmt_bytes(int(retention_data.get("disk_total_bytes", 0)))
        disk_free = _fmt_bytes(int(retention_data.get("disk_free_bytes", 0)))
        disk_pct = float(retention_data.get("disk_used_pct", 0.0))
        cache_size = _fmt_bytes(int(retention_data.get("cache_bytes", 0)))
        est_days = retention_data.get("estimated_days_remaining")
        runway = f"~{est_days} days" if est_days is not None else "steady (0 B/day growth)"
        sections_html.append(
            '<div style="margin-top:16px;">'
            '<div style="font-size:12px;font-weight:700;letter-spacing:0.8px;text-transform:uppercase;color:#475569;margin-bottom:8px;">Cache Capacity &amp; Runway</div>'
            '<table role="presentation" width="100%" cellspacing="0" cellpadding="0" style="border:1px solid #e2e8f0;border-radius:8px;overflow:hidden;border-collapse:separate;">'
            f'<tr style="background:#ffffff;"><td style="padding:9px 14px;border-bottom:1px solid #e2e8f0;font-size:12px;font-weight:700;color:#475569;width:160px;">Disk Usage</td>'
            f'<td style="padding:9px 14px;border-bottom:1px solid #e2e8f0;font-size:13px;color:#1e293b;">{html.escape(disk_used)} / {html.escape(disk_total)} ({disk_pct:.1f}% used, {html.escape(disk_free)} free)</td></tr>'
            f'<tr style="background:#f8fafc;"><td style="padding:9px 14px;font-size:12px;font-weight:700;color:#475569;">Trusted Cache</td>'
            f'<td style="padding:9px 14px;font-size:13px;color:#1e293b;">{html.escape(cache_size)} &nbsp;|&nbsp; Estimated Runway: {html.escape(runway)}</td></tr>'
            "</table></div>"
        )

    vuln_upgrade_rows = _build_vulnerable_upgrade_rows(vuln_data)
    if vuln_upgrade_rows:
        q_rows: list[str] = [
            '<tr style="background:#fef2f2;font-size:11px;font-weight:700;text-transform:uppercase;color:#991b1b;">'
            '<td style="padding:8px 12px;border-bottom:1px solid #fecaca;">Vulnerable Component Version</td>'
            '<td style="padding:8px 12px;border-bottom:1px solid #fecaca;">CVSS &amp; Advisories</td>'
            '<td style="padding:8px 12px;border-bottom:1px solid #fecaca;">Newest Passing Upgrade</td>'
            "</tr>"
        ]
        for idx, row in enumerate(vuln_upgrade_rows[:15]):
            raw_cves = row["cve_ids"]
            cve_links_html = ", ".join(
                f'<a href="https://osv.dev/vulnerability/{html.escape(cid, quote=True)}" style="color:#0369a1;text-decoration:none;">{html.escape(cid)}</a>'
                for cid in raw_cves
            ) or "none"
            clean_ver = row["newest_clean_version"]
            upgrade_html = (
                f'<span style="display:inline-block;padding:3px 9px;border-radius:999px;background:#dcfce7;color:#15803d;font-weight:700;font-size:11px;">'
                f'&#10003; {html.escape(clean_ver)}</span>'
                if clean_ver
                else '<span style="display:inline-block;padding:3px 9px;border-radius:999px;background:#fee2e2;color:#991b1b;font-weight:700;font-size:11px;">None cached yet</span>'
            )
            bg = "#ffffff" if idx % 2 == 0 else "#f8fafc"
            q_rows.append(
                f'<tr style="background:{bg};">'
                f'<td style="padding:9px 12px;border-bottom:1px solid #e2e8f0;font-size:12px;color:#991b1b;font-weight:700;">'
                f'{html.escape(row["ecosystem"])}:{html.escape(row["component"])}@{html.escape(row["vulnerable_version"])}'
                f' <span style="font-size:10px;font-weight:600;color:#64748b;">({html.escape(row["status"])})</span></td>'
                f'<td style="padding:9px 12px;border-bottom:1px solid #e2e8f0;font-size:12px;color:#1e293b;">CVSS {row["max_cvss"]:.1f} &bull; {cve_links_html}</td>'
                f'<td style="padding:9px 12px;border-bottom:1px solid #e2e8f0;font-size:12px;">{upgrade_html}</td>'
                f"</tr>"
            )
        sections_html.append(
            '<div style="margin-top:16px;">'
            '<div style="font-size:12px;font-weight:700;letter-spacing:0.8px;text-transform:uppercase;color:#991b1b;margin-bottom:8px;">Vulnerable Component Versions &amp; Clean Upgrades Available</div>'
            '<table role="presentation" width="100%" cellspacing="0" cellpadding="0" style="border:1px solid #fecaca;border-radius:8px;overflow:hidden;border-collapse:separate;">'
            + "".join(q_rows)
            + "</table></div>"
        )

    safe_hours = html.escape(str(int(hours)))
    if activity_events:
        ev_rows: list[str] = []
        for idx, ev in enumerate(activity_events[:20]):
            bg = "#ffffff" if idx % 2 == 0 else "#f8fafc"
            ev_name = html.escape(str(ev.get("event", "EVENT")))
            ts = html.escape(str(ev.get("timestamp", ""))[:19])
            target = f"{ev.get('ecosystem') or '-'}:{ev.get('component') or '-'}@{ev.get('version') or '-'}"
            details = html.escape(str(ev.get("details") or ""))
            ev_rows.append(
                f'<tr style="background:{bg};">'
                f'<td style="padding:8px 12px;border-bottom:1px solid #e2e8f0;font-size:11px;color:#64748b;white-space:nowrap;">{ts}</td>'
                f'<td style="padding:8px 12px;border-bottom:1px solid #e2e8f0;"><span style="display:inline-block;padding:2px 8px;border-radius:999px;font-size:10px;font-weight:700;background:#e0f2fe;color:#075985;">{ev_name}</span></td>'
                f'<td style="padding:8px 12px;border-bottom:1px solid #e2e8f0;font-size:12px;color:#1e293b;">{html.escape(target)} {details}</td>'
                f"</tr>"
            )
        rows_markup = "".join(ev_rows)
        sections_html.append(
            f'<div style="margin-top:16px;">'
            f'<div style="font-size:12px;font-weight:700;letter-spacing:0.8px;text-transform:uppercase;color:#475569;margin-bottom:8px;">Recent Activity (Last {safe_hours}h)</div>'
            f'<table role="presentation" width="100%" cellspacing="0" cellpadding="0" style="border:1px solid #e2e8f0;border-radius:8px;overflow:hidden;border-collapse:separate;">'
            f"{rows_markup}"
            f"</table></div>"
        )
    else:
        sections_html.append(
            '<div style="margin-top:16px;padding:12px 14px;background:#f8fafc;border:1px solid #e2e8f0;border-radius:8px;font-size:13px;color:#475569;">'
            f"No scheduled or engine events recorded in the last {safe_hours}h."
            "</div>"
        )

    return f"""<!DOCTYPE html>
<html lang="en">
<head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1.0"></head>
<body style="margin:0;padding:24px;background-color:#eef2f6;font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,Helvetica,Arial,sans-serif;color:#0f172a;">
  <table role="presentation" width="100%" cellspacing="0" cellpadding="0" style="max-width:740px;margin:0 auto;background:#ffffff;border-radius:12px;overflow:hidden;border:1px solid #cbd5e1;box-shadow:0 4px 16px rgba(15,23,42,0.08);">
    <tr>
      <td style="background:#0f172a;padding:22px 26px;border-bottom:4px solid {accent};">
        <table role="presentation" width="100%" cellspacing="0" cellpadding="0">
          <tr>
            <td>
              <div style="font-size:11px;font-weight:700;letter-spacing:1.2px;text-transform:uppercase;color:#38bdf8;">Trusted OSS Harbor &bull; Supply Chain Gatekeeper</div>
              <div style="font-size:20px;font-weight:700;color:#ffffff;margin-top:4px;">Daily Supply Chain Digest</div>
              <div style="font-size:12px;color:#94a3b8;margin-top:4px;">Status: {html.escape(status_str)} &nbsp;|&nbsp; Role: {html.escape(role_str)} &nbsp;|&nbsp; Generated: {now_utc}</div>
            </td>
            <td align="right" valign="middle">
              <span style="display:inline-block;padding:6px 14px;border-radius:999px;font-size:12px;font-weight:700;letter-spacing:0.6px;background:{badge_bg};color:{badge_fg};">{badge_label}</span>
            </td>
          </tr>
        </table>
      </td>
    </tr>
    <tr>
      <td style="padding:20px 26px 8px 26px;">
        <table role="presentation" width="100%" cellspacing="0" cellpadding="0">
          <tr>
            <td width="25%" style="padding-right:6px;">
              <div style="background:#f8fafc;border:1px solid #cbd5e1;border-radius:8px;padding:12px 10px;text-align:center;">
                <div style="font-size:22px;font-weight:800;color:#0f172a;">{total}</div>
                <div style="font-size:10px;font-weight:700;letter-spacing:0.6px;text-transform:uppercase;color:#475569;">Total</div>
              </div>
            </td>
            <td width="25%" style="padding:0 4px;">
              <div style="background:#f0fdf4;border:1px solid #bbf7d0;border-radius:8px;padding:12px 10px;text-align:center;">
                <div style="font-size:22px;font-weight:800;color:#15803d;">{clean}</div>
                <div style="font-size:10px;font-weight:700;letter-spacing:0.6px;text-transform:uppercase;color:#166534;">Clean</div>
              </div>
            </td>
            <td width="25%" style="padding:0 4px;">
              <div style="background:#fffbeb;border:1px solid #fde68a;border-radius:8px;padding:12px 10px;text-align:center;">
                <div style="font-size:22px;font-weight:800;color:#b45309;">{unscanned}</div>
                <div style="font-size:10px;font-weight:700;letter-spacing:0.6px;text-transform:uppercase;color:#92400e;">Unscanned</div>
              </div>
            </td>
            <td width="25%" style="padding-left:6px;">
              <div style="background:#fef2f2;border:1px solid #fecaca;border-radius:8px;padding:12px 10px;text-align:center;">
                <div style="font-size:22px;font-weight:800;color:#b91c1c;">{q_count}</div>
                <div style="font-size:10px;font-weight:700;letter-spacing:0.6px;text-transform:uppercase;color:#991b1b;">Quarantined</div>
              </div>
            </td>
          </tr>
        </table>
      </td>
    </tr>
    <tr>
      <td style="padding:8px 26px 22px 26px;">
        {''.join(sections_html)}
      </td>
    </tr>
    <tr>
      <td style="background:#f8fafc;padding:14px 26px;border-top:1px solid #e2e8f0;font-size:11px;color:#64748b;">
        <strong>Subject:</strong> {html.escape(subject)}<br>
        Automated digest delivered via Microsoft Graph / SMTP STARTTLS &bull; JSIGROUP Standardized HTML Notification Format
      </td>
    </tr>
  </table>
</body>
</html>"""


def send_smtp_starttls(
    *,
    smtp_host: str,
    smtp_port: int,
    username: str,
    password: str,
    sender: str,
    recipients: list[str],
    subject: str,
    body: str,
    html_body: str = "",
    timeout: float = 20.0,
) -> None:
    """Send email (or Email-to-SMS) via authenticated SMTP STARTTLS (e.g. Outlook port 587)."""
    msg = EmailMessage()
    msg["From"] = sender or username
    msg["To"] = ", ".join(recipients)
    msg["Subject"] = subject
    msg.set_content(body)
    if html_body:
        msg.add_alternative(html_body, subtype="html")

    context = ssl.create_default_context()
    with smtplib.SMTP(smtp_host, smtp_port, timeout=timeout) as server:
        server.ehlo()
        server.starttls(context=context)
        server.ehlo()
        server.login(username, password)
        server.send_message(msg)


def send_graph_mail(
    *,
    access_token: str,
    recipients: list[str],
    subject: str,
    body: str,
    content_type: str = "Text",
    timeout: float = 20.0,
) -> None:
    """Send email via Microsoft Graph API over HTTPS port 443 (no SMTP required)."""
    payload = {
        "message": {
            "subject": subject,
            "body": {"contentType": content_type, "content": body},
            "toRecipients": [{"emailAddress": {"address": r}} for r in recipients],
        },
        "saveToSentItems": True,
    }
    resp = httpx.post(
        "https://graph.microsoft.com/v1.0/me/sendMail",
        headers={"Authorization": f"Bearer {access_token}", "Content-Type": "application/json"},
        json=payload,
        timeout=timeout,
    )
    resp.raise_for_status()


def send_twilio_sms(
    *,
    account_sid: str,
    auth_token: str,
    from_number: str,
    to_number: str,
    body: str,
    timeout: float = 20.0,
) -> None:
    """Send SMS via Twilio REST API over HTTPS port 443."""
    url = f"https://api.twilio.com/2010-04-01/Accounts/{account_sid}/Messages.json"
    resp = httpx.post(
        url,
        auth=(account_sid, auth_token),
        data={"From": from_number, "To": to_number, "Body": body},
        timeout=timeout,
    )
    resp.raise_for_status()


def load_msgraph_token_cache(path: Path) -> dict[str, Any]:
    """Load cached Microsoft Graph OAuth2 token payload from disk."""
    if not path.exists():
        return {}
    return json.loads(path.read_text(encoding="utf-8"))


def save_msgraph_token_cache(path: Path, data: dict[str, Any]) -> None:
    """Persist Microsoft Graph OAuth2 token payload with 0600 permissions atomically."""
    path.parent.mkdir(parents=True, exist_ok=True)
    payload = json.dumps(data, indent=2).encode("utf-8")
    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC
    if hasattr(os, "O_BINARY"):
        flags |= os.O_BINARY
    fd = os.open(str(path), flags, 0o600)
    try:
        os.write(fd, payload)
    finally:
        os.close(fd)
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass


def request_msgraph_device_code(
    *,
    client_id: str,
    tenant_id: str = "common",
    scopes: str = GRAPH_DEFAULT_SCOPES,
    timeout: float = 20.0,
) -> dict[str, Any]:
    """Initiate OAuth2 Device Code flow for MFA-compatible delegated Mail.Send."""
    url = f"https://login.microsoftonline.com/{tenant_id}/oauth2/v2.0/devicecode"
    resp = httpx.post(
        url,
        data={"client_id": client_id, "scope": scopes},
        timeout=timeout,
    )
    resp.raise_for_status()
    return resp.json()


def poll_msgraph_device_token(
    *,
    client_id: str,
    device_code: str,
    tenant_id: str = "common",
    interval: int = 5,
    expires_in: int = 900,
    timeout: float = 20.0,
) -> dict[str, Any]:
    """Poll Microsoft identity platform until device code login completes."""
    url = f"https://login.microsoftonline.com/{tenant_id}/oauth2/v2.0/token"
    deadline = time.monotonic() + max(30, expires_in)
    wait_seconds = max(1, interval)
    while time.monotonic() < deadline:
        resp = httpx.post(
            url,
            data={
                "grant_type": "urn:ietf:params:oauth:grant-type:device_code",
                "client_id": client_id,
                "device_code": device_code,
            },
            timeout=timeout,
        )
        payload = resp.json()
        if resp.status_code == 200 and "access_token" in payload:
            payload["obtained_at"] = int(time.time())
            return payload
        err = payload.get("error", "")
        if err == "authorization_pending":
            time.sleep(wait_seconds)
            continue
        if err == "slow_down":
            wait_seconds += 5
            time.sleep(wait_seconds)
            continue
        raise RuntimeError(
            f"Microsoft Graph device login failed ({err}): "
            f"{payload.get('error_description', resp.text)}"
        )
    raise TimeoutError("Timed out waiting for Microsoft Graph device login.")


def refresh_msgraph_access_token(
    *,
    client_id: str,
    refresh_token: str,
    tenant_id: str = "common",
    scopes: str = GRAPH_DEFAULT_SCOPES,
    timeout: float = 20.0,
) -> dict[str, Any]:
    """Exchange a long-lived refresh token for a fresh Microsoft Graph access token."""
    url = f"https://login.microsoftonline.com/{tenant_id}/oauth2/v2.0/token"
    resp = httpx.post(
        url,
        data={
            "client_id": client_id,
            "grant_type": "refresh_token",
            "refresh_token": refresh_token,
            "scope": scopes,
        },
        timeout=timeout,
    )
    payload = resp.json()
    if resp.status_code != 200 or "access_token" not in payload:
        raise RuntimeError(
            f"Microsoft Graph token refresh failed ({payload.get('error', resp.status_code)}): "
            f"{payload.get('error_description', resp.text)}"
        )
    payload["obtained_at"] = int(time.time())
    return payload


def _clean_oauth_value(val: str, prefix: str = "") -> str:
    cleaned = val.strip().strip('"').strip("'").strip()
    if prefix and cleaned.startswith(prefix):
        cleaned = cleaned[len(prefix) :].strip().strip('"').strip("'").strip()
    return cleaned


def resolve_msgraph_access_token(
    *,
    access_token: str = "",
    refresh_token: str = "",
    client_id: str = "",
    tenant_id: str = "common",
    token_file: Path = DEFAULT_TOKEN_CACHE_PATH,
    timeout: float = 20.0,
) -> str:
    """Resolve a usable Microsoft Graph access token, refreshing and rotating cache if needed."""
    cleaned_access = _clean_oauth_value(access_token, "GRAPH_ACCESS_TOKEN=")
    if cleaned_access:
        return cleaned_access

    cached = load_msgraph_token_cache(token_file)
    eff_client_id = _clean_oauth_value(client_id, "GRAPH_CLIENT_ID=") or _clean_oauth_value(
        str(cached.get("client_id", ""))
    )
    cleaned_tenant = _clean_oauth_value(tenant_id, "GRAPH_TENANT_ID=") or "common"
    eff_tenant_id = (
        cleaned_tenant
        if cleaned_tenant != "common"
        else (_clean_oauth_value(str(cached.get("tenant_id", "common"))) or "common")
    )
    # Prefer the persisted rotated refresh token in token_file over a static env var
    eff_refresh = _clean_oauth_value(str(cached.get("refresh_token", ""))) or _clean_oauth_value(
        refresh_token, "GRAPH_REFRESH_TOKEN="
    )

    if not eff_refresh:
        return ""
    if not eff_client_id:
        raise ValueError(
            "Microsoft Graph refresh token requires --graph-client-id (or GRAPH_CLIENT_ID)."
        )

    refreshed = refresh_msgraph_access_token(
        client_id=eff_client_id,
        refresh_token=eff_refresh,
        tenant_id=eff_tenant_id,
        timeout=timeout,
    )
    merged = {
        **cached,
        **refreshed,
        "client_id": eff_client_id,
        "tenant_id": eff_tenant_id,
    }
    if "refresh_token" not in merged:
        merged["refresh_token"] = eff_refresh
    save_msgraph_token_cache(token_file, merged)
    return str(merged["access_token"])


async def run_daily_digest_loop(
    *,
    oss_data_root: Path,
    admin_token: str,
    stop_event: asyncio.Event,
    default_frontend_url: str = "http://127.0.0.1:8000",
    logger: logging.Logger | None = None,
) -> None:
    """Periodically send a daily Microsoft Graph email / Email-to-SMS digest."""
    log = logger or logging.getLogger("gatekeeper.notifications")
    interval = max(300, int(os.getenv("DIGEST_INTERVAL_SECONDS", "86400")))
    frontend_url = os.getenv("DIGEST_FRONTEND_URL", default_frontend_url).rstrip("/")
    token_file = Path(
        os.getenv("GRAPH_TOKEN_FILE", str(oss_data_root / "audit" / "msgraph_token.json"))
    )
    stamp_file = oss_data_root / "audit" / "last_digest_sent.txt"
    email_to = [x.strip() for x in os.getenv("DIGEST_TO", "").split(",") if x.strip()]
    sms_to = [x.strip() for x in os.getenv("DIGEST_SMS_TO", "").split(",") if x.strip()]

    if not (email_to or sms_to):
        log.warning("[DIGEST] DIGEST_ENABLED=true but DIGEST_TO and DIGEST_SMS_TO are empty")
        return

    # Brief startup delay so local FastAPI/uvicorn is listening before first check
    try:
        await asyncio.wait_for(stop_event.wait(), timeout=5.0)
        return
    except asyncio.TimeoutError:
        pass

    while not stop_event.is_set():
        now = time.time()
        last_sent = 0.0
        if stamp_file.exists():
            try:
                last_sent = float(stamp_file.read_text(encoding="utf-8").strip())
            except ValueError:
                last_sent = 0.0

        if now - last_sent >= interval:
            try:
                headers = {"X-Gatekeeper-Token": admin_token}
                async with httpx.AsyncClient(timeout=15.0) as client:
                    h_resp = await client.get(f"{frontend_url}/healthz", headers=headers)
                    v_resp = await client.get(
                        f"{frontend_url}/catalog/vulnerabilities", headers=headers
                    )
                    a_resp = await client.get(
                        f"{frontend_url}/audit/activity?limit=200", headers=headers
                    )
                    r_resp = await client.get(
                        f"{frontend_url}/catalog/retention", headers=headers
                    )
                    h_resp.raise_for_status()
                    v_resp.raise_for_status()
                    a_resp.raise_for_status()
                    retention_data = r_resp.json() if r_resp.status_code == 200 else None

                health_data = h_resp.json()
                vuln_data = v_resp.json()
                act_events = a_resp.json().get("events", [])
                lookback_h = max(1, interval // 3600)
                subject, body_text, sms_text = build_daily_digest(
                    health=health_data,
                    vuln_data=vuln_data,
                    activity_events=act_events,
                    retention_data=retention_data,
                    hours=lookback_h,
                )
                body_html = render_daily_digest_html(
                    subject=subject,
                    body_text=body_text,
                    health=health_data,
                    vuln_data=vuln_data,
                    activity_events=act_events,
                    retention_data=retention_data,
                    hours=lookback_h,
                )
                graph_token = await asyncio.to_thread(
                    resolve_msgraph_access_token,
                    access_token=os.getenv("GRAPH_ACCESS_TOKEN", ""),
                    refresh_token=os.getenv("GRAPH_REFRESH_TOKEN", ""),
                    client_id=os.getenv("GRAPH_CLIENT_ID", ""),
                    tenant_id=os.getenv("GRAPH_TENANT_ID", "common"),
                    token_file=token_file,
                )
                if not graph_token:
                    log.warning("[DIGEST] Daily digest skipped: no Graph token available")
                else:
                    if email_to:
                        await asyncio.to_thread(
                            send_graph_mail,
                            access_token=graph_token,
                            recipients=email_to,
                            subject=subject,
                            body=body_html,
                            content_type="HTML",
                        )
                    if sms_to:
                        await asyncio.to_thread(
                            send_graph_mail,
                            access_token=graph_token,
                            recipients=sms_to,
                            subject="OSS Harbor Digest",
                            body=sms_text,
                        )
                    stamp_file.parent.mkdir(parents=True, exist_ok=True)
                    stamp_file.write_text(str(now), encoding="utf-8")
                    log.info(
                        "[DIGEST] Daily digest sent via Graph (email=%d sms=%d)",
                        len(email_to),
                        len(sms_to),
                    )
            except Exception as exc:
                log.warning("[DIGEST] Daily digest error: %s", exc)

        try:
            await asyncio.wait_for(stop_event.wait(), timeout=min(3600, interval))
        except asyncio.TimeoutError:
            pass
