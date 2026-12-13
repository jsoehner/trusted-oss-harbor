"""CycloneDX 1.6 Vulnerability & Antivirus Scan Report generator, drift detector, and dual-signer.

Generates `<artifact>.scan-report.cdx.json` (plus detached `.asc` and `.mldsa65` signatures)
at initial promotion and refreshes it whenever SBOM-driven vulnerability feeds (OSV/NVD/Trivy)
or ClamAV virus signature databases (`clamd` zVERSION) produce finding drift over time.
"""

from __future__ import annotations

import datetime
import json
import os
import uuid
from pathlib import Path
from typing import Any

from app.bom_generator import (
    BOM_SCANNER_NAME,
    BOM_SCANNER_VERSION,
    build_canonical_purl,
    compute_file_sha256,
)
from app.config import Settings
from app.signer import sign_artifact_detached_gpg, sign_artifact_mldsa65
from app.storage import ArtifactDigests

SCAN_REPORT_SUFFIX = ".scan-report.cdx.json"
MAX_DRIFT_HISTORY_ENTRIES = 25


def _severity_label(score: float, explicit: str = "") -> str:
    label = (explicit or "").strip().upper()
    if label == "MODERATE":
        return "MEDIUM"
    if label in {"CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO", "NONE"}:
        return label
    if score >= 9.0:
        return "CRITICAL"
    if score >= 7.0:
        return "HIGH"
    if score >= 4.0:
        return "MEDIUM"
    if score > 0.0:
        return "LOW"
    return "NONE"


def _props_to_dict(doc: dict[str, Any]) -> dict[str, str]:
    props = ((doc.get("metadata") or {}).get("properties") or [])
    result: dict[str, str] = {}
    for item in props:
        if isinstance(item, dict) and item.get("name"):
            result[str(item["name"])] = str(item.get("value", ""))
    return result


def extract_sbom_purls(sbom_path: Path) -> list[str]:
    """Extract canonical PURLs from a CycloneDX 1.6 SBOM (root component + dependencies)."""
    if not sbom_path.is_file() or sbom_path.is_symlink():
        return []
    try:
        doc = json.loads(sbom_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return []

    purls: list[str] = []
    seen: set[str] = set()

    def _add(val: Any) -> None:
        p = str(val or "").strip()
        if p and p.startswith("pkg:") and p not in seen:
            seen.add(p)
            purls.append(p)

    meta_comp = (doc.get("metadata") or {}).get("component") or {}
    _add(meta_comp.get("purl"))
    for comp in doc.get("components") or []:
        if isinstance(comp, dict):
            _add(comp.get("purl"))
    return purls


def load_existing_scan_report(artifact_path: Path) -> dict[str, Any] | None:
    """Load an existing `<artifact>.scan-report.cdx.json` if present."""
    report_path = artifact_path.with_name(f"{artifact_path.name}{SCAN_REPORT_SUFFIX}")
    if not report_path.is_file() or report_path.is_symlink():
        return None
    try:
        return json.loads(report_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None


def _normalize_finding(item: dict[str, Any]) -> dict[str, Any]:
    vid = str(item.get("id") or "").strip()
    cvss = round(float(item.get("cvss", 0.0) or 0.0), 1)
    sev = _severity_label(cvss, str(item.get("severity", "")))
    aliases = sorted({str(a).strip() for a in (item.get("aliases") or []) if str(a).strip()})
    fixed = sorted({str(f).strip() for f in (item.get("fixed_versions") or []) if str(f).strip()})
    return {
        "id": vid,
        "aliases": aliases,
        "severity": sev,
        "cvss": cvss,
        "affected_purl": str(item.get("affected_purl") or "").strip(),
        "fixed_versions": fixed,
        "source": str(item.get("source") or "OSV").strip(),
        "summary": str(item.get("summary") or "")[:240],
    }


def _extract_prev_vulns_map(prev_report: dict[str, Any] | None) -> dict[str, dict[str, Any]]:
    if not prev_report:
        return {}
    out: dict[str, dict[str, Any]] = {}
    for v in prev_report.get("vulnerabilities") or []:
        if not isinstance(v, dict):
            continue
        vid = str(v.get("id") or "").strip()
        if not vid:
            continue
        cvss = 0.0
        sev = "NONE"
        for r in v.get("ratings") or []:
            if isinstance(r, dict):
                s = r.get("score")
                if isinstance(s, (int, float)):
                    cvss = max(cvss, float(s))
                if r.get("severity"):
                    sev = str(r["severity"]).upper()
        fixed_versions: list[str] = []
        rec = str(v.get("recommendation") or "")
        if "fixed in:" in rec.lower():
            tail = rec.split(":", 1)[1].strip()
            fixed_versions = [x.strip() for x in tail.split(",") if x.strip()]
        out[vid] = {
            "id": vid,
            "cvss": round(cvss, 1),
            "severity": sev,
            "fixed_versions": sorted(set(fixed_versions)),
        }
    return out


def compute_scan_drift(
    previous_report: dict[str, Any] | None,
    current_findings: list[dict[str, Any]],
    *,
    current_clamav_db_version: str = "",
    current_clamav_status: str = "",
) -> dict[str, Any]:
    """Compute vulnerability and ClamAV signature DB drift relative to the previous scan report."""
    normalized = [_normalize_finding(f) for f in current_findings if str(f.get("id") or "").strip()]
    curr_map: dict[str, dict[str, Any]] = {}
    for f in normalized:
        existing = curr_map.get(f["id"])
        if existing is None or f["cvss"] > existing["cvss"]:
            curr_map[f["id"]] = f

    if previous_report is None:
        return {
            "is_initial": True,
            "changed": True,
            "added_cves": sorted(curr_map.keys()),
            "removed_cves": [],
            "severity_changed": [],
            "new_fixes_available": [],
            "clamav_db_changed": bool(current_clamav_db_version),
            "previous_clamav_db_version": "",
            "current_clamav_db_version": current_clamav_db_version,
            "clamav_status_changed": False,
        }

    prev_props = _props_to_dict(previous_report)
    prev_clamav_db = prev_props.get("trusted-oss:clamav-db-version", "")
    prev_clamav_status = prev_props.get("trusted-oss:clamav-status", "")
    prev_map = _extract_prev_vulns_map(previous_report)

    added = sorted(set(curr_map.keys()) - set(prev_map.keys()))
    removed = sorted(set(prev_map.keys()) - set(curr_map.keys()))

    severity_changed: list[dict[str, Any]] = []
    new_fixes: list[dict[str, Any]] = []
    for vid in sorted(set(curr_map.keys()) & set(prev_map.keys())):
        old = prev_map[vid]
        new = curr_map[vid]
        if old["cvss"] != new["cvss"] or old["severity"] != new["severity"]:
            severity_changed.append(
                {
                    "id": vid,
                    "old_cvss": old["cvss"],
                    "new_cvss": new["cvss"],
                    "old_severity": old["severity"],
                    "new_severity": new["severity"],
                }
            )
        added_fixes = sorted(set(new["fixed_versions"]) - set(old["fixed_versions"]))
        if added_fixes:
            new_fixes.append({"id": vid, "fixed_versions": added_fixes})

    clamav_db_changed = bool(
        current_clamav_db_version and current_clamav_db_version != prev_clamav_db
    )
    clamav_status_changed = bool(
        current_clamav_status and prev_clamav_status and current_clamav_status != prev_clamav_status
    )

    changed = bool(
        added
        or removed
        or severity_changed
        or new_fixes
        or clamav_db_changed
        or clamav_status_changed
    )
    return {
        "is_initial": False,
        "changed": changed,
        "added_cves": added,
        "removed_cves": removed,
        "severity_changed": severity_changed,
        "new_fixes_available": new_fixes,
        "clamav_db_changed": clamav_db_changed,
        "previous_clamav_db_version": prev_clamav_db,
        "current_clamav_db_version": current_clamav_db_version or prev_clamav_db,
        "clamav_status_changed": clamav_status_changed,
    }


def build_scan_report_document(
    *,
    ecosystem: str,
    pkg_name: str,
    pkg_version: str,
    artifact_rel_path: str,
    digests: ArtifactDigests,
    findings: list[dict[str, Any]],
    max_cvss: float,
    cve_status: str,
    scanner_sources: list[str],
    clamav_status: str,
    clamav_db_version: str = "",
    sbom_sha256: str = "",
    previous_report: dict[str, Any] | None = None,
    drift: dict[str, Any] | None = None,
    now: datetime.datetime | None = None,
) -> dict[str, Any]:
    """Build a CycloneDX 1.6 VEX/Vulnerability + ClamAV Scan Report document."""
    now_dt = now or datetime.datetime.now(datetime.timezone.utc)
    now_iso = now_dt.isoformat()
    purl = build_canonical_purl(ecosystem, pkg_name, pkg_version, artifact_rel_path)

    prev_version = int((previous_report or {}).get("version", 0) or 0)
    next_version = prev_version + 1
    serial_number = str((previous_report or {}).get("serialNumber") or f"urn:uuid:{uuid.uuid4()}")

    prev_props = _props_to_dict(previous_report or {})
    effective_clamav_db = clamav_db_version or prev_props.get("trusted-oss:clamav-db-version", "")
    clamav_scanned_at = (
        now_iso
        if (
            previous_report is None
            or (drift and (drift.get("clamav_db_changed") or drift.get("clamav_status_changed")))
        )
        else prev_props.get("trusted-oss:clamav-scanned-at", now_iso)
    )

    # Preserve bounded drift history ledger across scans
    history: list[dict[str, Any]] = []
    raw_hist = prev_props.get("trusted-oss:scan-history-json", "")
    if raw_hist:
        try:
            parsed_hist = json.loads(raw_hist)
            if isinstance(parsed_hist, list):
                history = parsed_hist
        except json.JSONDecodeError:
            history = []

    normalized_findings = [
        _normalize_finding(f) for f in findings if str(f.get("id") or "").strip()
    ]
    # Deduplicate by (id, affected_purl)
    deduped: list[dict[str, Any]] = []
    seen_pairs: set[tuple[str, str]] = set()
    for f in normalized_findings:
        key = (f["id"], f["affected_purl"])
        if key not in seen_pairs:
            seen_pairs.add(key)
            deduped.append(f)

    computed_max_cvss = round(
        max([float(max_cvss or 0.0)] + [float(f["cvss"]) for f in deduped]), 1
    )

    drift_info = drift or compute_scan_drift(
        previous_report,
        deduped,
        current_clamav_db_version=effective_clamav_db,
        current_clamav_status=clamav_status,
    )

    history.append(
        {
            "version": next_version,
            "timestamp": now_iso,
            "max_cvss": computed_max_cvss,
            "cve_count": len(deduped),
            "clamav_status": clamav_status,
            "clamav_db_version": effective_clamav_db,
            "added": len(drift_info.get("added_cves") or []),
            "removed": len(drift_info.get("removed_cves") or []),
            "severity_changed": len(drift_info.get("severity_changed") or []),
        }
    )
    history = history[-MAX_DRIFT_HISTORY_ENTRIES:]

    hashes = [{"alg": "SHA-256", "content": digests.sha256}]
    if digests.sha384:
        hashes.append({"alg": "SHA-384", "content": digests.sha384})
    if digests.sha512:
        hashes.append({"alg": "SHA-512", "content": digests.sha512})

    cdx_vulns: list[dict[str, Any]] = []
    for f in deduped:
        vid = f["id"]
        advisories: list[dict[str, str]] = [
            {"title": "OSV", "url": f"https://osv.dev/vulnerability/{vid}"}
        ]
        if vid.upper().startswith("CVE-"):
            advisories.append({"title": "NVD", "url": f"https://nvd.nist.gov/vuln/detail/{vid}"})
        for alias in f["aliases"]:
            if alias.upper().startswith("CVE-"):
                advisories.append(
                    {"title": f"NVD ({alias})", "url": f"https://nvd.nist.gov/vuln/detail/{alias}"}
                )

        vuln_entry: dict[str, Any] = {
            "id": vid,
            "source": {"name": f["source"]},
            "ratings": [
                {
                    "source": {"name": f["source"]},
                    "score": f["cvss"],
                    "severity": f["severity"].lower(),
                    "method": "CVSSv3",
                }
            ],
            "advisories": advisories,
            "description": f["summary"],
            "affects": [{"ref": f["affected_purl"] or purl}],
            "analysis": {
                "state": "exploitable",
                "detail": f"Detected via SBOM vulnerability scan ({f['source']})",
            },
        }
        if f["aliases"]:
            vuln_entry["references"] = [
                {"id": alias, "source": {"name": "NVD" if alias.upper().startswith("CVE-") else "OSV"}}
                for alias in f["aliases"]
            ]
        if f["fixed_versions"]:
            vuln_entry["recommendation"] = f"Upgrade to fixed in: {', '.join(f['fixed_versions'])}"
        cdx_vulns.append(vuln_entry)

    clean_sources = sorted({s.strip() for s in scanner_sources if s and s.strip()})
    properties = [
        {"name": "trusted-oss:ecosystem", "value": ecosystem},
        {"name": "trusted-oss:artifact-path", "value": artifact_rel_path},
        {"name": "trusted-oss:sbom-sha256", "value": sbom_sha256},
        {"name": "trusted-oss:clamav-status", "value": clamav_status},
        {"name": "trusted-oss:clamav-db-version", "value": effective_clamav_db},
        {"name": "trusted-oss:clamav-scanned-at", "value": clamav_scanned_at},
        {"name": "trusted-oss:cve-status", "value": cve_status},
        {"name": "trusted-oss:cve-scanner-sources", "value": ",".join(clean_sources)},
        {"name": "trusted-oss:max-cvss", "value": f"{computed_max_cvss:.1f}"},
        {"name": "trusted-oss:vulnerability-count", "value": str(len(cdx_vulns))},
        {"name": "trusted-oss:drift-added-count", "value": str(len(drift_info.get("added_cves") or []))},
        {"name": "trusted-oss:drift-removed-count", "value": str(len(drift_info.get("removed_cves") or []))},
        {"name": "trusted-oss:drift-changed-count", "value": str(len(drift_info.get("severity_changed") or []))},
        {"name": "trusted-oss:drift-added-cves", "value": ",".join(drift_info.get("added_cves") or [])},
        {"name": "trusted-oss:drift-removed-cves", "value": ",".join(drift_info.get("removed_cves") or [])},
        {"name": "trusted-oss:scan-history-json", "value": json.dumps(history, separators=(",", ":"))},
    ]

    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": serial_number,
        "version": next_version,
        "metadata": {
            "timestamp": now_iso,
            "tools": {
                "components": [
                    {
                        "type": "application",
                        "name": BOM_SCANNER_NAME,
                        "version": BOM_SCANNER_VERSION,
                    }
                ]
            },
            "component": {
                "type": "library" if ecosystem in ("pypi", "maven", "homebrew") else "container",
                "bom-ref": purl,
                "name": pkg_name or Path(artifact_rel_path).name,
                "version": pkg_version or "unknown",
                "purl": purl,
                "hashes": hashes,
            },
            "properties": properties,
        },
        "vulnerabilities": cdx_vulns,
    }


def extract_scan_report_summary(report_path: Path) -> dict[str, Any]:
    """Extract compact summary fields from a `.scan-report.cdx.json` for OCI 1.1 annotations."""
    default: dict[str, Any] = {
        "version": 1,
        "updated_at": "",
        "max_cvss": "0.0",
        "cve_count": 0,
        "clamav_status": "UNKNOWN",
        "clamav_db_version": "",
        "drift_added": 0,
        "drift_removed": 0,
        "scanner_sources": "",
    }
    if not report_path.is_file() or report_path.is_symlink():
        return default
    try:
        doc = json.loads(report_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return default

    props = _props_to_dict(doc)
    return {
        "version": int(doc.get("version", 1) or 1),
        "updated_at": str((doc.get("metadata") or {}).get("timestamp") or ""),
        "max_cvss": props.get("trusted-oss:max-cvss", "0.0"),
        "cve_count": int(props.get("trusted-oss:vulnerability-count", str(len(doc.get("vulnerabilities") or []))) or 0),
        "clamav_status": props.get("trusted-oss:clamav-status", "UNKNOWN"),
        "clamav_db_version": props.get("trusted-oss:clamav-db-version", ""),
        "drift_added": int(props.get("trusted-oss:drift-added-count", "0") or 0),
        "drift_removed": int(props.get("trusted-oss:drift-removed-count", "0") or 0),
        "scanner_sources": props.get("trusted-oss:cve-scanner-sources", ""),
    }


def write_and_sign_scan_report(
    *,
    artifact_path: Path,
    report_doc: dict[str, Any],
    settings: Settings,
    atomic_in_place: bool = True,
) -> tuple[Path, Path | None, Path | None, str]:
    """Write `<artifact>.scan-report.cdx.json` and dual-sign with GPG (.asc) and ML-DSA-65 (.mldsa65).

    Returns (report_path, gpg_sig_path, pqc_sig_path, report_sha256).
    """
    final_path = artifact_path.with_name(f"{artifact_path.name}{SCAN_REPORT_SUFFIX}")
    pid = os.getpid()
    tmp_path = artifact_path.with_name(f".{artifact_path.name}{SCAN_REPORT_SUFFIX}.tmp.{pid}")
    tmp_path.write_text(json.dumps(report_doc, indent=2) + "\n", encoding="utf-8")

    gpg_tmp: Path | None = None
    pqc_tmp: Path | None = None
    try:
        gpg_tmp = sign_artifact_detached_gpg(
            artifact_path=tmp_path,
            gnupghome=settings.gnupghome,
            passphrase=settings.gpg_passphrase,
            key_id=settings.gpg_key_id or settings.gpg_key_email,
        )
        if settings.pqc_signing_enabled:
            pqc_tmp = sign_artifact_mldsa65(
                artifact_path=tmp_path,
                privkey_path=settings.mldsa_private_key_path,
            )

        if atomic_in_place:
            os.replace(tmp_path, final_path)
            gpg_final = final_path.with_name(f"{final_path.name}.asc")
            os.replace(gpg_tmp, gpg_final)
            pqc_final: Path | None = None
            if pqc_tmp and pqc_tmp.exists():
                pqc_final = final_path.with_name(f"{final_path.name}.mldsa65")
                os.replace(pqc_tmp, pqc_final)
            return final_path, gpg_final, pqc_final, compute_file_sha256(final_path)

        return tmp_path, gpg_tmp, pqc_tmp, compute_file_sha256(tmp_path)
    except Exception:
        tmp_path.unlink(missing_ok=True)
        if gpg_tmp:
            gpg_tmp.unlink(missing_ok=True)
        if pqc_tmp:
            pqc_tmp.unlink(missing_ok=True)
        raise
