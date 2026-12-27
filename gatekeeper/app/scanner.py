"""Antivirus (ClamAV INSTREAM + Archive Security) and Vulnerability (Trivy/OSV/NVD) Scanners."""

import asyncio
import json
import logging
import shutil
import struct
import tarfile
import zipfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import httpx

logger = logging.getLogger("gatekeeper.scanner")

EICAR_SIGNATURE = (
    b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
)

MAX_ARCHIVE_MEMBERS = 10_000
MAX_UNCOMPRESSED_BYTES = 512 * 1024 * 1024  # 512 MiB
_EICAR_OVERLAP = len(EICAR_SIGNATURE) - 1


def _has_unsafe_archive_path(member_name: str) -> bool:
    """Reject absolute paths, Windows drive letters, backslashes, and '..' traversal."""
    if not member_name:
        return False
    normalized = member_name.replace("\\", "/")
    if normalized.startswith("/") or (len(normalized) >= 2 and normalized[1] == ":"):
        return True
    return ".." in normalized.split("/")


def _file_contains_eicar(file_path: Path) -> bool:
    """Stream-scan a file for the EICAR test signature without loading the entire file into RAM."""
    tail = b""
    with file_path.open("rb") as fh:
        while chunk := fh.read(65536):
            buf = tail + chunk
            if EICAR_SIGNATURE in buf:
                return True
            tail = buf[-_EICAR_OVERLAP:] if len(buf) >= _EICAR_OVERLAP else buf
    return False


@dataclass(frozen=True)
class ScanVerdict:
    """Combined Antivirus and Vulnerability scan verdict."""

    passed: bool
    clamav_status: str
    cve_status: str
    max_cvss: float = 0.0
    reason: str = "OK"
    cve_ids: tuple[str, ...] = field(default_factory=tuple)
    clamav_db_version: str = ""
    findings: tuple[dict[str, Any], ...] = field(default_factory=tuple)


def inspect_archive_safety(
    file_path: Path,
    max_members: int = MAX_ARCHIVE_MEMBERS,
    max_uncompressed_bytes: int = MAX_UNCOMPRESSED_BYTES,
) -> tuple[bool, str]:
    """Inspect .jar/.whl/.zip/.tar.gz archives for Zip-Slip traversal, decompression bombs, symlinks, and EICAR."""
    if _file_contains_eicar(file_path):
        return False, "Win.Test.EICAR_HDB-1 FOUND"

    name_lower = file_path.name.lower()
    if name_lower.endswith((".jar", ".whl", ".zip")):
        if not zipfile.is_zipfile(file_path):
            return False, "Corrupt or invalid ZIP/JAR/Wheel archive"
        with zipfile.ZipFile(file_path, "r") as zf:
            infos = zf.infolist()
            if len(infos) > max_members:
                return False, f"Archive member limit exceeded ({len(infos)} > {max_members})"
            total_uncompressed = 0
            for info in infos:
                member_name = info.filename
                if _has_unsafe_archive_path(member_name):
                    return False, f"Archive path traversal detected: {member_name}"
                # Check Unix symlink mode in external_attr (0o120000)
                unix_mode = (info.external_attr >> 16) & 0o170000
                if unix_mode == 0o120000:
                    return False, f"Symlink entry prohibited in archive: {member_name}"
                if info.flag_bits & 0x1:
                    return False, f"Encrypted entry prohibited in archive: {member_name}"
                total_uncompressed += max(0, info.file_size)
                if total_uncompressed > max_uncompressed_bytes:
                    return False, (
                        f"Archive uncompressed size limit exceeded "
                        f"({total_uncompressed} > {max_uncompressed_bytes} bytes)"
                    )
                with zf.open(info, "r") as member_stream:
                    data = member_stream.read(1024 * 1024)
                    if EICAR_SIGNATURE in data:
                        return False, f"Win.Test.EICAR_HDB-1 FOUND in {member_name}"
    elif name_lower.endswith((".tar.gz", ".tgz")):
        try:
            with tarfile.open(file_path, "r:gz") as tf:
                member_count = 0
                total_uncompressed = 0
                for member in tf.getmembers():
                    member_count += 1
                    if member_count > max_members:
                        return False, f"Tar member limit exceeded (> {max_members})"
                    if _has_unsafe_archive_path(member.name):
                        return False, f"Tar path traversal detected: {member.name}"
                    if member.issym() or member.islnk():
                        return False, f"Symlink/hardlink entry prohibited in tar: {member.name}"
                    total_uncompressed += max(0, member.size)
                    if total_uncompressed > max_uncompressed_bytes:
                        return False, (
                            f"Tar uncompressed size limit exceeded "
                            f"({total_uncompressed} > {max_uncompressed_bytes} bytes)"
                        )
                    if member.isfile():
                        extracted = tf.extractfile(member)
                        if extracted is not None:
                            data = extracted.read(1024 * 1024)
                            if EICAR_SIGNATURE in data:
                                return False, f"Win.Test.EICAR_HDB-1 FOUND in {member.name}"
        except tarfile.TarError as exc:
            return False, f"Invalid tar.gz archive: {exc}"

    return True, "CLEAN"


def parse_clamd_db_version(version_response: str) -> str:
    """Extract the numeric signature DB revision from a clamd VERSION reply.

    Example: 'ClamAV 1.4.2/27541/Thu Dec 12 08:23:14 2026' -> '27541'.
    """
    raw = (version_response or "").strip("\x00\r\n ")
    if not raw:
        return ""
    parts = [p.strip() for p in raw.split("/")]
    if len(parts) >= 2 and parts[1]:
        return parts[1]
    return raw


async def query_clamd_version(
    host: str, port: int, timeout: float = 5.0
) -> tuple[bool, str, str]:
    """Query clamd via TCP zVERSION to retrieve the live virus signature DB revision."""
    try:
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(host, port), timeout=timeout
        )
        try:
            writer.write(b"zVERSION\x00")
            await writer.drain()
            response_bytes = await asyncio.wait_for(reader.read(1024), timeout=timeout)
            raw = response_bytes.decode("utf-8", errors="replace").strip("\x00\r\n ")
        finally:
            writer.close()
            await writer.wait_closed()
        db_ver = parse_clamd_db_version(raw)
        if db_ver:
            return True, db_ver, raw
        return False, "", raw or "CLAMD_VERSION_EMPTY"
    except (OSError, asyncio.TimeoutError) as exc:
        return False, "", f"CLAMD_VERSION_UNAVAILABLE ({exc})"


async def scan_with_clamd_instream(
    file_path: Path, host: str, port: int, required: bool = True
) -> tuple[bool, str]:
    """Stream artifact over TCP INSTREAM protocol to clamd daemon."""
    safe_archive, archive_msg = await asyncio.to_thread(inspect_archive_safety, file_path)
    if not safe_archive:
        return False, archive_msg

    try:
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(host, port), timeout=10.0
        )
        try:
            writer.write(b"zINSTREAM\x00")
            with file_path.open("rb") as f:
                while chunk := f.read(32768):
                    writer.write(struct.pack("!I", len(chunk)) + chunk)
                    await writer.drain()
            writer.write(struct.pack("!I", 0))
            await writer.drain()

            response_bytes = await asyncio.wait_for(reader.read(4096), timeout=60.0)
            response = response_bytes.decode("utf-8", errors="replace").strip("\x00\r\n ")
        finally:
            writer.close()
            await writer.wait_closed()

        if response.endswith("OK") and "FOUND" not in response:
            return True, "CLAMD_OK"
        return False, response or "CLAMD_REJECTED"
    except (OSError, asyncio.TimeoutError) as exc:
        if not required:
            return True, f"LOCAL_ARCHIVE_OK (clamd offline: {exc})"
        return False, f"ClamAV daemon unreachable at {host}:{port}: {exc}"


def _extract_trivy_findings_detailed(
    report: dict[str, Any],
) -> tuple[float, list[str], list[dict[str, Any]]]:
    """Extract max CVSS, HIGH/CRITICAL IDs, and structured findings from Trivy JSON."""
    max_cvss = 0.0
    vuln_ids: list[str] = []
    findings: list[dict[str, Any]] = []
    seen_keys: set[tuple[str, str]] = set()
    for result in report.get("Results", []) or []:
        for vuln in result.get("Vulnerabilities", []) or []:
            severity = str(vuln.get("Severity", "")).upper() or "UNKNOWN"
            vuln_id = str(vuln.get("VulnerabilityID", "")).strip()
            cvss_val = 0.0
            for source_scores in (vuln.get("CVSS") or {}).values():
                if isinstance(source_scores, dict):
                    for key in ("V3Score", "V2Score"):
                        score = source_scores.get(key)
                        if isinstance(score, (int, float)):
                            cvss_val = max(cvss_val, float(score))
            if severity == "CRITICAL" and cvss_val == 0.0:
                cvss_val = 9.0
            elif severity == "HIGH" and cvss_val == 0.0:
                cvss_val = 7.5
            elif severity == "MEDIUM" and cvss_val == 0.0:
                cvss_val = 5.0
            elif severity == "LOW" and cvss_val == 0.0:
                cvss_val = 2.5
            max_cvss = max(max_cvss, cvss_val)
            if severity in {"HIGH", "CRITICAL"} and vuln_id and vuln_id not in vuln_ids:
                vuln_ids.append(vuln_id)
            pkg_id = str(
                (vuln.get("PkgIdentifier") or {}).get("PURL")
                or vuln.get("PkgID")
                or vuln.get("PkgName")
                or ""
            ).strip()
            fixed = str(vuln.get("FixedVersion", "")).strip()
            key = (vuln_id, pkg_id)
            if vuln_id and key not in seen_keys:
                seen_keys.add(key)
                findings.append(
                    {
                        "id": vuln_id,
                        "aliases": [],
                        "severity": severity,
                        "cvss": round(cvss_val, 1),
                        "affected_purl": pkg_id,
                        "fixed_versions": [fixed] if fixed else [],
                        "source": "Trivy",
                        "summary": str(vuln.get("Title") or vuln.get("Description") or "")[:240],
                    }
                )
    return max_cvss, vuln_ids, findings


def _extract_trivy_findings(report: dict[str, Any]) -> tuple[float, list[str]]:
    """Extract maximum CVSS score and HIGH/CRITICAL vulnerability IDs from Trivy JSON."""
    max_cvss, vuln_ids, _ = _extract_trivy_findings_detailed(report)
    return max_cvss, vuln_ids


async def scan_sbom_with_trivy(
    sbom_path: Path,
) -> tuple[bool, float, list[str], list[dict[str, Any]], str]:
    """Run Trivy SBOM vulnerability scan against a CycloneDX SBOM without unpacking archives."""
    trivy_bin = shutil.which("trivy")
    if not trivy_bin:
        return False, 0.0, [], [], "TRIVY_NOT_INSTALLED"
    if not sbom_path.is_file():
        return False, 0.0, [], [], "SBOM_MISSING"

    try:
        proc = await asyncio.create_subprocess_exec(
            trivy_bin,
            "sbom",
            "--quiet",
            "--format",
            "json",
            "--scanners",
            "vuln",
            str(sbom_path),
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        stdout, stderr = await asyncio.wait_for(proc.communicate(), timeout=60.0)
        if proc.returncode != 0:
            err_msg = stderr.decode("utf-8", errors="replace").strip()
            logger.warning("Trivy SBOM scan returned %s: %s", proc.returncode, err_msg)
            return False, 0.0, [], [], f"TRIVY_SBOM_ERROR ({proc.returncode})"
        report = json.loads(stdout.decode("utf-8", errors="replace") or "{}")
        max_cvss, vuln_ids, findings = _extract_trivy_findings_detailed(report)
        return True, max_cvss, vuln_ids, findings, "TRIVY_SBOM_OK"
    except Exception as exc:
        logger.warning("Trivy SBOM scan failed: %s", exc)
        return False, 0.0, [], [], f"TRIVY_SBOM_EXCEPTION ({exc})"


async def scan_with_trivy(file_path: Path) -> tuple[bool, float, list[str], str]:
    """Run Trivy filesystem scan for HIGH/CRITICAL vulnerabilities if trivy is installed."""
    trivy_bin = shutil.which("trivy")
    if not trivy_bin:
        return False, 0.0, [], "TRIVY_NOT_INSTALLED"

    try:
        proc = await asyncio.create_subprocess_exec(
            trivy_bin,
            "fs",
            "--quiet",
            "--format",
            "json",
            "--severity",
            "HIGH,CRITICAL",
            "--scanners",
            "vuln",
            str(file_path),
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        stdout, stderr = await asyncio.wait_for(proc.communicate(), timeout=60.0)
        if proc.returncode != 0:
            err_msg = stderr.decode("utf-8", errors="replace").strip()
            logger.warning("Trivy scan returned %s: %s", proc.returncode, err_msg)
            return False, 0.0, [], f"TRIVY_ERROR ({proc.returncode})"
        report = json.loads(stdout.decode("utf-8", errors="replace") or "{}")
        max_cvss, vuln_ids = _extract_trivy_findings(report)
        return True, max_cvss, vuln_ids, "TRIVY_OK"
    except Exception as exc:
        logger.warning("Trivy scan failed: %s", exc)
        return False, 0.0, [], f"TRIVY_EXCEPTION ({exc})"


async def query_osv_vulnerabilities(
    ecosystem: str,
    package_name: str,
    version: str,
) -> tuple[bool, float, list[str], str]:
    """Query OSV.dev API for known vulnerabilities on Maven/PyPI package coordinates."""
    eco_map = {"maven": "Maven", "pypi": "PyPI"}
    osv_eco = eco_map.get(ecosystem.lower())
    if not osv_eco or not package_name or not version:
        return False, 0.0, [], "OSV_SKIPPED"

    payload = {
        "version": version,
        "package": {"name": package_name, "ecosystem": osv_eco},
    }
    try:
        async with httpx.AsyncClient(timeout=5.0) as client:
            resp = await client.post("https://api.osv.dev/v1/query", json=payload)
            if resp.status_code != 200:
                return False, 0.0, [], f"OSV_HTTP_{resp.status_code}"
            data = resp.json()
    except Exception as exc:
        return False, 0.0, [], f"OSV_OFFLINE ({exc})"

    vulns = data.get("vulns") or []
    max_cvss = 0.0
    high_or_crit_ids: list[str] = []
    for vuln in vulns:
        vid = str(vuln.get("id", "")).strip()
        db_spec = vuln.get("database_specific") or {}
        sev_label = str(db_spec.get("severity", "")).upper()
        score_val = 0.0
        for sev in vuln.get("severity") or []:
            score_str = str(sev.get("score", ""))
            if score_str.replace(".", "", 1).isdigit():
                score_val = max(score_val, float(score_str))
        if sev_label == "CRITICAL" and score_val == 0.0:
            score_val = 9.0
        elif sev_label == "HIGH" and score_val == 0.0:
            score_val = 7.5
        max_cvss = max(max_cvss, score_val)
        if (sev_label in {"HIGH", "CRITICAL"} or score_val >= 7.0) and vid:
            high_or_crit_ids.append(vid)

    return True, max_cvss, high_or_crit_ids, "OSV_OK"


def _parse_osv_vuln_record(vuln: dict[str, Any], affected_purl: str = "") -> dict[str, Any]:
    """Normalize an OSV vulnerability object into a structured finding dict."""
    vid = str(vuln.get("id", "")).strip()
    aliases = [str(a).strip() for a in (vuln.get("aliases") or []) if str(a).strip()]
    db_spec = vuln.get("database_specific") or {}
    sev_label = str(db_spec.get("severity", "")).upper()
    score_val = 0.0
    for sev in vuln.get("severity") or []:
        score_str = str(sev.get("score", ""))
        if score_str.replace(".", "", 1).isdigit():
            score_val = max(score_val, float(score_str))
    if sev_label == "CRITICAL" and score_val == 0.0:
        score_val = 9.0
    elif sev_label == "HIGH" and score_val == 0.0:
        score_val = 7.5
    elif sev_label in {"MODERATE", "MEDIUM"} and score_val == 0.0:
        score_val = 5.0
    elif sev_label == "LOW" and score_val == 0.0:
        score_val = 2.5

    if not sev_label:
        if score_val >= 9.0:
            sev_label = "CRITICAL"
        elif score_val >= 7.0:
            sev_label = "HIGH"
        elif score_val >= 4.0:
            sev_label = "MEDIUM"
        elif score_val > 0.0:
            sev_label = "LOW"
        else:
            sev_label = "UNKNOWN"
    elif sev_label == "MODERATE":
        sev_label = "MEDIUM"

    fixed_versions: list[str] = []
    for aff in vuln.get("affected") or []:
        for rng in aff.get("ranges") or []:
            for ev in rng.get("events") or []:
                fixed = str(ev.get("fixed", "")).strip()
                if fixed and fixed not in fixed_versions:
                    fixed_versions.append(fixed)

    return {
        "id": vid,
        "aliases": sorted(set(aliases)),
        "severity": sev_label,
        "cvss": round(score_val, 1),
        "affected_purl": affected_purl,
        "fixed_versions": fixed_versions,
        "source": "OSV",
        "summary": str(vuln.get("summary") or "")[:240],
    }


_UNPINNED_PURL_VERSIONS = {"", "unknown", "latest", "n/a", "none"}


def is_versioned_purl(purl: str) -> bool:
    """Return True only if purl carries a concrete pinned version (not unversioned/placeholder)."""
    raw = (purl or "").strip()
    if not raw.startswith("pkg:"):
        return False
    base = raw.split("#", 1)[0].split("?", 1)[0]
    if "@" not in base:
        return False
    version = base.rsplit("@", 1)[1].strip()
    if version.lower() in _UNPINNED_PURL_VERSIONS:
        return False
    if "${" in version or "}" in version:
        return False
    return True


async def query_osv_batch_purls(
    purls: list[str],
    chunk_size: int = 100,
) -> tuple[bool, float, list[str], list[dict[str, Any]], str]:
    """Query OSV.dev /v1/querybatch for versioned SBOM PURLs and hydrate full vulnerability metadata."""
    clean_purls = list(
        dict.fromkeys(p.strip() for p in purls if p and p.strip() and is_versioned_purl(p))
    )
    if not clean_purls:
        return False, 0.0, [], [], "OSV_BATCH_SKIPPED"

    raw_hits: list[tuple[str, dict[str, Any]]] = []
    ids_needing_hydration: set[str] = set()
    try:
        async with httpx.AsyncClient(timeout=10.0) as client:
            for idx in range(0, len(clean_purls), max(1, chunk_size)):
                chunk = clean_purls[idx : idx + max(1, chunk_size)]
                payload = {"queries": [{"package": {"purl": p}} for p in chunk]}
                resp = await client.post("https://api.osv.dev/v1/querybatch", json=payload)
                if resp.status_code != 200:
                    return False, 0.0, [], [], f"OSV_BATCH_HTTP_{resp.status_code}"
                results = (resp.json() or {}).get("results") or []
                for purl, res in zip(chunk, results):
                    for vuln in (res or {}).get("vulns") or []:
                        vid = str(vuln.get("id", "")).strip()
                        if not vid:
                            continue
                        raw_hits.append((purl, vuln))
                        if "severity" not in vuln and "database_specific" not in vuln:
                            ids_needing_hydration.add(vid)

            hydrated: dict[str, dict[str, Any]] = {}
            if ids_needing_hydration:
                hyd_sem = asyncio.Semaphore(8)

                async def _fetch_vuln(vid: str) -> None:
                    async with hyd_sem:
                        try:
                            v_resp = await client.get(f"https://api.osv.dev/v1/vulns/{vid}")
                            if v_resp.status_code == 200:
                                hydrated[vid] = v_resp.json()
                        except Exception:
                            return

                await asyncio.gather(*(_fetch_vuln(vid) for vid in sorted(ids_needing_hydration)))
    except Exception as exc:
        return False, 0.0, [], [], f"OSV_BATCH_OFFLINE ({exc})"

    max_cvss = 0.0
    high_or_crit_ids: list[str] = []
    findings: list[dict[str, Any]] = []
    seen_keys: set[tuple[str, str]] = set()
    for purl, vuln in raw_hits:
        vid = str(vuln.get("id", "")).strip()
        full_vuln = hydrated.get(vid, vuln)
        finding = _parse_osv_vuln_record(full_vuln, affected_purl=purl)
        key = (finding["id"], purl)
        if key in seen_keys:
            continue
        seen_keys.add(key)
        findings.append(finding)
        max_cvss = max(max_cvss, float(finding["cvss"]))
        if (finding["severity"] in {"HIGH", "CRITICAL"} or float(finding["cvss"]) >= 7.0) and vid:
            if vid not in high_or_crit_ids:
                high_or_crit_ids.append(vid)

    return True, max_cvss, high_or_crit_ids, findings, "OSV_BATCH_OK"


async def evaluate_artifact_security(
    file_path: Path,
    clamav_host: str,
    clamav_port: int,
    clamav_required: bool = True,
    cvss_threshold: float = 7.0,
    simulated_cvss: float = 0.0,
    cve_scanner_mode: str = "auto",
    package_ecosystem: str = "",
    package_name: str = "",
    package_version: str = "",
    trivy_required: bool = True,
) -> ScanVerdict:
    """Run Antivirus and High/Critical CVE threshold gates on a staged artifact."""
    av_ok, av_status = await scan_with_clamd_instream(
        file_path, clamav_host, clamav_port, required=clamav_required
    )
    clamav_db_version = ""
    if av_status == "CLAMD_OK" or (not av_ok and "unreachable" not in av_status.lower()):
        _, clamav_db_version, _ = await query_clamd_version(clamav_host, clamav_port, timeout=2.0)
    if not av_ok:
        return ScanVerdict(
            passed=False,
            clamav_status=av_status,
            cve_status="SKIPPED",
            max_cvss=simulated_cvss,
            reason=f"Antivirus gate rejected artifact: {av_status}",
            clamav_db_version=clamav_db_version,
        )

    effective_cvss = simulated_cvss
    detected_cves: list[str] = []
    scanner_notes: list[str] = []

    mode = (cve_scanner_mode or "auto").lower()
    trivy_skip_note = ""
    if mode in {"auto", "trivy"}:
        ran_trivy, trivy_cvss, trivy_cves, trivy_note = await scan_with_trivy(file_path)
        if ran_trivy:
            effective_cvss = max(effective_cvss, trivy_cvss)
            detected_cves.extend(trivy_cves)
            scanner_notes.append(trivy_note)
        elif trivy_required:
            logger.error(
                "Vulnerability gate failed closed for %s: Trivy required but unavailable (%s)",
                file_path.name,
                trivy_note,
            )
            return ScanVerdict(
                passed=False,
                clamav_status=av_status,
                cve_status=f"FAILED ({trivy_note})",
                max_cvss=effective_cvss,
                reason=f"Vulnerability gate failed closed: Trivy required but unavailable ({trivy_note})",
                clamav_db_version=clamav_db_version,
            )
        else:
            trivy_skip_note = trivy_note
            logger.warning(
                "CVE gate warning for %s: Trivy unavailable (%s) and TRIVY_REQUIRED=false; continuing without Trivy",
                file_path.name,
                trivy_note,
            )

    if mode in {"auto", "osv"} and package_ecosystem and package_name and package_version:
        ran_osv, osv_cvss, osv_cves, osv_note = await query_osv_vulnerabilities(
            package_ecosystem, package_name, package_version
        )
        if ran_osv:
            effective_cvss = max(effective_cvss, osv_cvss)
            for cid in osv_cves:
                if cid not in detected_cves:
                    detected_cves.append(cid)
            scanner_notes.append(osv_note)

    if effective_cvss >= cvss_threshold or detected_cves:
        cve_detail = f" ({', '.join(detected_cves)})" if detected_cves else ""
        return ScanVerdict(
            passed=False,
            clamav_status=av_status,
            cve_status=f"FAILED (CVSS {effective_cvss:.1f} >= {cvss_threshold:.1f}{cve_detail})",
            max_cvss=effective_cvss,
            reason=f"Vulnerability gate rejected artifact: High/Critical defect CVSS {effective_cvss:.1f} >= {cvss_threshold:.1f}{cve_detail}",
            cve_ids=tuple(detected_cves),
            clamav_db_version=clamav_db_version,
        )

    note_suffix = f" [{','.join(scanner_notes)}]" if scanner_notes else ""
    if mode in {"auto", "trivy"} and not scanner_notes and trivy_skip_note:
        cve_status_label = f"UNSCANNED ({trivy_skip_note})"
    else:
        cve_status_label = f"CLEAN (max CVSS {effective_cvss:.1f} < {cvss_threshold:.1f}){note_suffix}"
    return ScanVerdict(
        passed=True,
        clamav_status=av_status,
        cve_status=cve_status_label,
        max_cvss=effective_cvss,
        reason="OK",
        cve_ids=tuple(detected_cves),
        clamav_db_version=clamav_db_version,
    )
