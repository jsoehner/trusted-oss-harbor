"""Customized HTTP 451 (Unavailable For Legal/Security Policy Reasons) responses.

Provides rich, content-negotiated (JSON and HTML) HTTP 451 responses with:
- Exact reason why a component is unavailable (QUARANTINED or BLOCKED on scan)
- Security posture summary (severity, max CVSS vs. threshold, CVE/GHSA IDs, ClamAV status, advisory links)
- Direct link and remediation guidance for the newest verified CLEAN version in the cache (if available)
- RFC 7725 Link headers (rel="blocked-by", rel="successor-version") and X-Gatekeeper-* headers
"""

from __future__ import annotations

import html
import json
from pathlib import Path
from typing import Any
from urllib.parse import quote

from fastapi import HTTPException, Request
from fastapi.responses import HTMLResponse, JSONResponse, Response

from app.advisories import (
    build_advisory_urls,
    build_remediation_guidance,
    classify_severity,
)
from app.config import Settings
from app.remediation import (
    load_latest_tags,
    load_quarantined_components,
    version_sort_key,
)
from app.storage import normalize_pypi_name, resolve_safe_relative_path
from app.virtual_repo import extract_package_coordinates

_SIDECAR_SUFFIXES = (
    ".asc",
    ".mldsa65",
    ".sha256",
    ".sha384",
    ".sha512",
    ".metadata.json",
    ".quarantine.json",
    ".sbom.cdx.json",
    ".sbom.cdx.json.asc",
    ".sbom.cdx.json.mldsa65",
    ".cbom.cdx.json",
    ".cbom.cdx.json.asc",
    ".cbom.cdx.json.mldsa65",
    ".scan-report.cdx.json",
    ".scan-report.cdx.json.asc",
    ".scan-report.cdx.json.mldsa65",
)


class PolicyBlockedError(HTTPException):
    """HTTP 451 exception carrying security posture metadata for rich client responses."""

    def __init__(
        self,
        *,
        ecosystem: str,
        component: str,
        version: str,
        artifact: str,
        reason: str,
        policy_status: str = "BLOCKED",
        max_cvss: float = 0.0,
        cvss_threshold: float = 7.0,
        cve_ids: list[str] | tuple[str, ...] = (),
        cve_status: str = "",
        clamav_status: str = "",
        quarantined_at: str = "",
        cache_namespace: str = "",
    ) -> None:
        super().__init__(status_code=451, detail=reason)
        self.ecosystem = ecosystem
        self.component = component
        self.version = version
        self.artifact = artifact
        self.reason = reason
        self.policy_status = policy_status
        self.max_cvss = float(max_cvss or 0.0)
        self.cvss_threshold = float(cvss_threshold or 7.0)
        self.cve_ids = sorted({str(c).strip() for c in cve_ids if str(c).strip()})
        self.cve_status = cve_status
        self.clamav_status = clamav_status
        self.quarantined_at = quarantined_at
        self.cache_namespace = cache_namespace


def lookup_quarantined_artifact(
    settings: Settings,
    ecosystem: str,
    rel_path: str,
) -> dict[str, Any] | None:
    """Return quarantine metadata dict if `<ecosystem>/<rel_path>` is currently quarantined."""
    q_root = settings.quarantine_dir / "cve-quarantined" / ecosystem
    if not q_root.is_dir():
        return None
    try:
        meta_file = resolve_safe_relative_path(q_root, f"{rel_path}.quarantine.json")
    except ValueError:
        return None
    if not meta_file.is_file() or meta_file.is_symlink():
        return None
    try:
        data = json.loads(meta_file.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else None
    except (OSError, json.JSONDecodeError):
        return None


def _load_vulnerable_artifacts_from_provenance(
    settings: Settings,
) -> set[tuple[str, str]]:
    """Return set of (ecosystem, artifact_rel_path) whose latest provenance record exceeds threshold."""
    vuln_paths: set[tuple[str, str]] = set()
    prov_path = settings.provenance_log_path
    if not prov_path.is_file():
        return vuln_paths
    latest_by_key: dict[tuple[str, str], dict[str, Any]] = {}
    try:
        for line in prov_path.read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                rec = json.loads(line)
            except json.JSONDecodeError:
                continue
            eco = str(rec.get("ecosystem", "")).strip()
            rel = str(rec.get("artifact_rel_path", "")).strip()
            if eco and rel:
                latest_by_key[(eco, rel)] = rec
    except OSError:
        return vuln_paths

    for key, rec in latest_by_key.items():
        max_cvss = float(rec.get("max_cvss", 0.0) or 0.0)
        cve_status = str(rec.get("cve_status", "")).upper()
        if max_cvss >= settings.cvss_fail_threshold or "VULNERABLE" in cve_status or "MALWARE" in cve_status:
            vuln_paths.add(key)
    return vuln_paths


def find_newest_clean_cached_upgrade(
    settings: Settings,
    ecosystem: str,
    component: str,
    blocked_version: str = "",
    cache_namespace: str = "",
) -> dict[str, str] | None:
    """Find the newest verified CLEAN cached version of `(ecosystem, component)` on disk."""
    eco = ecosystem.strip().lower()
    comp = component.strip()
    if not eco or not comp:
        return None

    blocked_versions: set[str] = set()
    if blocked_version:
        blocked_versions.add(blocked_version.strip())
    for q in load_quarantined_components(settings.quarantine_dir):
        if (
            str(q.get("ecosystem", "")).strip().lower() == eco
            and str(q.get("component", "")).strip().lower() == comp.lower()
        ):
            q_ver = str(q.get("version", "")).strip()
            if q_ver:
                blocked_versions.add(q_ver)

    vuln_prov = _load_vulnerable_artifacts_from_provenance(settings)
    candidates: list[tuple[str, str, str]] = []  # (version, rel_artifact, download_path)

    if eco == "pypi":
        norm_pkg = normalize_pypi_name(comp)
        try:
            pkg_dir = resolve_safe_relative_path(settings.trusted_pypi_dir, norm_pkg)
        except ValueError:
            pkg_dir = None
        if pkg_dir and pkg_dir.is_dir():
            for path in sorted(pkg_dir.iterdir()):
                if (
                    not path.is_file()
                    or path.is_symlink()
                    or path.name == "latest.json"
                    or path.name.endswith(".egg")
                    or path.name.endswith(_SIDECAR_SUFFIXES)
                ):
                    continue
                rel = f"{norm_pkg}/{path.name}"
                if ("pypi", rel) in vuln_prov:
                    continue
                _, ver = extract_package_coordinates("pypi", rel)
                if not ver or ver == "unknown" or ver in blocked_versions:
                    continue
                candidates.append(
                    (
                        ver,
                        rel,
                        f"/pypi/trusted/packages/{quote(norm_pkg, safe='')}/{quote(path.name, safe='')}",
                    )
                )

    elif eco == "maven" and ":" in comp:
        group_id, artifact_id = comp.split(":", 1)
        group_path = group_id.replace(".", "/")
        try:
            art_dir = resolve_safe_relative_path(
                settings.trusted_maven_dir, f"{group_path}/{artifact_id}"
            )
        except ValueError:
            art_dir = None
        if art_dir and art_dir.is_dir():
            for path in sorted(art_dir.rglob("*")):
                if (
                    not path.is_file()
                    or path.is_symlink()
                    or path.name == "maven-metadata.xml"
                    or path.name.endswith(_SIDECAR_SUFFIXES)
                ):
                    continue
                rel = path.relative_to(settings.trusted_maven_dir).as_posix()
                if ("maven", rel) in vuln_prov:
                    continue
                _, ver = extract_package_coordinates("maven", rel)
                if not ver or ver == "unknown" or ver in blocked_versions:
                    continue
                candidates.append((ver, rel, f"/maven/trusted/{quote(rel, safe='/')}"))

    elif eco == "oci":
        ns = cache_namespace or "chainguard-cache"
        cache_root = (
            settings.harbor_oci_cache_dir
            if ns == "chainguard-cache"
            else settings.oss_data_root / "harbor" / "registry" / ns
        )
        try:
            manifests_dir = resolve_safe_relative_path(cache_root, f"{comp}/manifests")
        except ValueError:
            manifests_dir = None
        if manifests_dir and manifests_dir.is_dir():
            for path in sorted(manifests_dir.iterdir()):
                if (
                    not path.is_file()
                    or path.is_symlink()
                    or path.name.endswith(_SIDECAR_SUFFIXES)
                ):
                    continue
                ver = path.name
                if not ver or ver in blocked_versions:
                    continue
                rel = f"{comp}/manifests/{ver}"
                if ("oci", rel) in vuln_prov or ("oci", f"{ns}/{rel}") in vuln_prov:
                    continue
                dl_path = (
                    f"/v2/chainguard-cache/{quote(comp, safe='/')}/manifests/{quote(ver, safe='')}"
                    if ns == "chainguard-cache"
                    else f"/v2/virtual/{quote(ns, safe='')}/{quote(comp, safe='/')}/manifests/{quote(ver, safe='')}"
                )
                candidates.append((ver, rel, dl_path))

    if not candidates:
        return None

    # Deduplicate by version (prefer wheel over sdist for PyPI, jar over pom for Maven)
    best_by_ver: dict[str, tuple[str, str]] = {}
    for ver, rel, dl_path in candidates:
        if ver not in best_by_ver:
            best_by_ver[ver] = (rel, dl_path)
        elif (eco == "pypi" and rel.endswith(".whl")) or (eco == "maven" and rel.endswith(".jar")):
            best_by_ver[ver] = (rel, dl_path)

    latest_tags = load_latest_tags(settings)
    tag_ver = str((latest_tags.get(f"{eco}:{comp}") or {}).get("latest_version", "")).strip()
    if tag_ver and tag_ver in best_by_ver:
        chosen_ver = tag_ver
    else:
        chosen_ver = sorted(best_by_ver.keys(), key=version_sort_key, reverse=True)[0]

    chosen_rel, chosen_dl = best_by_ver[chosen_ver]
    return {
        "version": chosen_ver,
        "artifact": chosen_rel,
        "path": chosen_dl,
    }


def build_451_response(
    request: Request,
    exc: PolicyBlockedError,
    settings: Settings,
) -> Response:
    """Build a customized JSON or HTML HTTP 451 response with posture & clean-upgrade links."""
    base_url = str(request.base_url).rstrip("/")
    severity = classify_severity(exc.max_cvss)
    advisory_urls = build_advisory_urls(exc.cve_ids)

    upgrade = find_newest_clean_cached_upgrade(
        settings=settings,
        ecosystem=exc.ecosystem,
        component=exc.component,
        blocked_version=exc.version,
        cache_namespace=exc.cache_namespace,
    )
    upgrade_url = f"{base_url}{upgrade['path']}" if upgrade else ""
    upgrade_version = upgrade["version"] if upgrade else ""
    upgrade_artifact = upgrade["artifact"] if upgrade else ""
    remediation_guidance = build_remediation_guidance(
        exc.ecosystem, exc.component, exc.version, upgrade_version
    )

    advisories_dashboard_url = f"{base_url}/catalog/advisories/dashboard"
    advisories_json_url = (
        f"{base_url}/catalog/advisories?component={quote(exc.component, safe='')}"
        if exc.component
        else f"{base_url}/catalog/advisories"
    )

    cve_summary = ", ".join(exc.cve_ids) if exc.cve_ids else "none"
    detail_parts = [
        f"Component {exc.ecosystem}:{exc.component}@{exc.version or 'unknown'} is unavailable for download "
        f"({exc.policy_status}: {exc.reason}; severity={severity}, max_cvss={exc.max_cvss:.1f}, "
        f"threshold={exc.cvss_threshold:.1f}, advisories={cve_summary})."
    ]
    if upgrade_version and upgrade_url:
        detail_parts.append(
            f"Newest clean cached version: {upgrade_version} ({upgrade_url})."
        )
    else:
        detail_parts.append("No clean replacement version is currently cached.")
    detail_msg = " ".join(detail_parts)

    headers: dict[str, str] = {
        "Cache-Control": "no-store",
        "X-Gatekeeper-Policy-Status": exc.policy_status,
        "X-Gatekeeper-Severity": severity,
        "X-Gatekeeper-Max-CVSS": f"{exc.max_cvss:.1f}",
    }
    link_entries = [f'<{advisories_dashboard_url}>; rel="blocked-by"']
    if upgrade_version and upgrade_url:
        headers["X-Gatekeeper-Newest-Clean-Version"] = upgrade_version
        headers["X-Gatekeeper-Upgrade-URL"] = upgrade_url
        link_entries.insert(0, f'<{upgrade_url}>; rel="successor-version"')
    headers["Link"] = ", ".join(link_entries)

    accept = (request.headers.get("accept") or "").lower()
    if "text/html" in accept and "application/json" not in accept:
        return HTMLResponse(
            status_code=451,
            content=_render_451_html(
                exc=exc,
                severity=severity,
                advisory_urls=advisory_urls,
                upgrade_version=upgrade_version,
                upgrade_url=upgrade_url,
                remediation_guidance=remediation_guidance,
                advisories_dashboard_url=advisories_dashboard_url,
                advisories_json_url=advisories_json_url,
            ),
            headers=headers,
        )

    payload: dict[str, Any] = {
        "error": "unavailable_for_security_policy",
        "status": 451,
        "detail": detail_msg,
        "component": {
            "ecosystem": exc.ecosystem,
            "name": exc.component,
            "version": exc.version or "unknown",
            "artifact": exc.artifact,
        },
        "posture": {
            "status": exc.policy_status,
            "severity": severity,
            "max_cvss": round(exc.max_cvss, 1),
            "cvss_threshold": round(exc.cvss_threshold, 1),
            "cve_ids": exc.cve_ids,
            "cve_status": exc.cve_status,
            "clamav_status": exc.clamav_status,
            "reason": exc.reason,
            "quarantined_at": exc.quarantined_at,
            "advisory_urls": advisory_urls,
        },
        "upgrade": {
            "available_in_cache": bool(upgrade),
            "newest_clean_version": upgrade_version or None,
            "download_url": upgrade_url or None,
            "artifact": upgrade_artifact or None,
            "remediation_guidance": remediation_guidance,
        },
        "links": {
            "newest_clean_version": upgrade_url or None,
            "advisories_dashboard": advisories_dashboard_url,
            "advisories_json": advisories_json_url,
        },
    }
    return JSONResponse(status_code=451, content=payload, headers=headers)


def _render_451_html(
    *,
    exc: PolicyBlockedError,
    severity: str,
    advisory_urls: list[dict[str, str]],
    upgrade_version: str,
    upgrade_url: str,
    remediation_guidance: str,
    advisories_dashboard_url: str,
    advisories_json_url: str,
) -> str:
    comp_label = html.escape(f"{exc.ecosystem}:{exc.component}@{exc.version or 'unknown'}")
    adv_items = "".join(
        f'<a href="{html.escape(a["url"], quote=True)}" style="display:inline-block;margin:2px 6px 2px 0;padding:3px 9px;'
        f'border-radius:999px;background:#1e293b;border:1px solid #334155;color:#38bdf8;text-decoration:none;font-size:12px;">'
        f'{html.escape(a["id"])}</a>'
        for a in advisory_urls
    ) or '<span style="color:#94a3b8;">None listed</span>'

    if upgrade_version and upgrade_url:
        upgrade_block = (
            '<div style="margin-top:18px;padding:16px;border-radius:10px;background:#052e16;border:1px solid #16a34a;">'
            '<div style="font-size:12px;font-weight:700;letter-spacing:0.8px;text-transform:uppercase;color:#4ade80;">Newest Clean Version Available in Cache</div>'
            f'<div style="margin-top:8px;font-size:15px;font-weight:700;color:#f0fdf4;">&#10003; {html.escape(exc.component)}@{html.escape(upgrade_version)}</div>'
            f'<div style="margin-top:8px;"><a href="{html.escape(upgrade_url, quote=True)}" style="display:inline-block;padding:8px 14px;border-radius:8px;background:#16a34a;color:#ffffff;font-weight:700;text-decoration:none;font-size:13px;">Download Clean Version ({html.escape(upgrade_version)})</a></div>'
            f'<div style="margin-top:10px;font-size:12px;color:#bbf7d0;font-family:monospace;">{html.escape(remediation_guidance)}</div>'
            "</div>"
        )
    else:
        upgrade_block = (
            '<div style="margin-top:18px;padding:16px;border-radius:10px;background:#451a03;border:1px solid #d97706;">'
            '<div style="font-size:12px;font-weight:700;letter-spacing:0.8px;text-transform:uppercase;color:#fbbf24;">Upgrade Availability</div>'
            '<div style="margin-top:6px;font-size:13px;color:#fef3c7;">No clean replacement version is currently cached for this component.</div>'
            f'<div style="margin-top:8px;font-size:12px;color:#fde68a;">{html.escape(remediation_guidance)}</div>'
            "</div>"
        )

    quarantined_row = (
        f'<tr><td style="padding:8px 12px;color:#94a3b8;font-weight:600;">Quarantined At</td>'
        f'<td style="padding:8px 12px;color:#e2e8f0;">{html.escape(exc.quarantined_at)}</td></tr>'
        if exc.quarantined_at
        else ""
    )

    return f"""<!DOCTYPE html>
<html lang="en">
<head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1.0"><title>HTTP 451 — Component Blocked by Security Policy</title></head>
<body style="margin:0;padding:28px;background:#0f172a;color:#f8fafc;font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,Helvetica,Arial,sans-serif;">
  <div style="max-width:720px;margin:0 auto;background:#1e293b;border:1px solid #334155;border-radius:12px;overflow:hidden;box-shadow:0 8px 28px rgba(0,0,0,0.4);">
    <div style="padding:20px 24px;background:#450a0a;border-bottom:3px solid #ef4444;">
      <div style="font-size:11px;font-weight:700;letter-spacing:1px;text-transform:uppercase;color:#fca5a5;">HTTP 451 &bull; Trusted OSS Security Policy Gate</div>
      <h1 style="margin:6px 0 0 0;font-size:20px;color:#ffffff;">Component Unavailable: {comp_label}</h1>
    </div>
    <div style="padding:22px 24px;">
      <p style="margin:0 0 16px 0;font-size:14px;line-height:1.5;color:#e2e8f0;">{html.escape(exc.reason)}</p>
      <table style="width:100%;border-collapse:collapse;background:#0f172a;border:1px solid #334155;border-radius:8px;font-size:13px;">
        <tr><td style="padding:8px 12px;color:#94a3b8;font-weight:600;width:165px;">Policy Status</td><td style="padding:8px 12px;color:#fca5a5;font-weight:700;">{html.escape(exc.policy_status)} ({html.escape(severity)})</td></tr>
        <tr><td style="padding:8px 12px;color:#94a3b8;font-weight:600;">Max CVSS / Threshold</td><td style="padding:8px 12px;color:#e2e8f0;">{exc.max_cvss:.1f} / &ge; {exc.cvss_threshold:.1f}</td></tr>
        <tr><td style="padding:8px 12px;color:#94a3b8;font-weight:600;">Advisories</td><td style="padding:8px 12px;">{adv_items}</td></tr>
        <tr><td style="padding:8px 12px;color:#94a3b8;font-weight:600;">ClamAV / CVE Status</td><td style="padding:8px 12px;color:#e2e8f0;">{html.escape(exc.clamav_status or 'N/A')} &bull; {html.escape(exc.cve_status or 'N/A')}</td></tr>
        {quarantined_row}
      </table>
      {upgrade_block}
      <div style="margin-top:18px;font-size:12px;color:#94a3b8;">
        Inspect full security posture:
        <a href="{html.escape(advisories_dashboard_url, quote=True)}" style="color:#38bdf8;text-decoration:none;">Security Advisory Dashboard</a>
        &nbsp;&bull;&nbsp;
        <a href="{html.escape(advisories_json_url, quote=True)}" style="color:#38bdf8;text-decoration:none;">Advisories JSON API</a>
      </div>
    </div>
  </div>
</body>
</html>"""
