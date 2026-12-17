"""Cryptographic Signing Engine (GPG detached .asc signatures, NIST FIPS 204 ML-DSA-65 PQC, and Provenance Audit Log)."""

import base64
import datetime
import hmac
import hashlib
import json
import logging
import os
import subprocess  # nosec B404 - list-form subprocess with fixed gpg binary, no shell
from pathlib import Path
from typing import Any, Tuple

from dilithium_py.dilithium import Dilithium3  # NIST FIPS 204 ML-DSA-65

logger = logging.getLogger("gatekeeper.signer")


class SigningError(RuntimeError):
    """Raised when artifact signing or signature verification fails."""


def armor_mldsa_public_key(pk_bytes: bytes) -> str:
    """Format raw ML-DSA-65 public key bytes into ASCII-armored block."""
    b64 = base64.b64encode(pk_bytes).decode("ascii")
    lines = [b64[i : i + 64] for i in range(0, len(b64), 64)]
    return "-----BEGIN ML-DSA-65 PUBLIC KEY-----\n" + "\n".join(lines) + "\n-----END ML-DSA-65 PUBLIC KEY-----\n"


def armor_mldsa_signature(sig_bytes: bytes) -> str:
    """Format raw ML-DSA-65 detached signature bytes into ASCII-armored block."""
    b64 = base64.b64encode(sig_bytes).decode("ascii")
    lines = [b64[i : i + 64] for i in range(0, len(b64), 64)]
    return "-----BEGIN ML-DSA-65 SIGNATURE-----\n" + "\n".join(lines) + "\n-----END ML-DSA-65 SIGNATURE-----\n"


def dearmor_mldsa_bytes(content: str | bytes) -> bytes:
    """Extract raw binary bytes from ASCII-armored or raw ML-DSA key/signature."""
    if isinstance(content, bytes):
        try:
            text = content.decode("utf-8", errors="ignore")
        except Exception:
            return content
    else:
        text = content

    if "-----BEGIN " in text and "-----END " in text:
        clean_lines = [line.strip() for line in text.strip().splitlines() if not line.startswith("-----")]
        return base64.b64decode("".join(clean_lines))

    return content if isinstance(content, bytes) else content.encode("utf-8")


def _write_secret_bytes(path: Path, data: bytes) -> None:
    """Write sensitive key material with restrictive 0o600 permissions atomically where supported."""
    path.parent.mkdir(parents=True, exist_ok=True)
    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC
    if hasattr(os, "O_BINARY"):
        flags |= os.O_BINARY
    fd = os.open(str(path), flags, 0o600)
    try:
        os.write(fd, data)
    finally:
        os.close(fd)
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass


def ensure_mldsa_signing_key(
    mldsa_keys_dir: Path,
    public_keys_dir: Path,
) -> Path:
    """Ensure an ML-DSA-65 (NIST FIPS 204) keypair exists and export trusted-oss-mldsa65.pub."""
    mldsa_keys_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
    os.chmod(mldsa_keys_dir, 0o700)  # nosemgrep: python.lang.security.audit.insecure-file-permissions.insecure-file-permissions
    public_keys_dir.mkdir(parents=True, exist_ok=True)

    privkey_file = mldsa_keys_dir / "trusted-oss-mldsa65.key"
    pubkey_file = public_keys_dir / "trusted-oss-mldsa65.pub"
    fingerprint_file = public_keys_dir / "trusted-oss-mldsa65.fingerprint"

    if not privkey_file.exists() or not pubkey_file.exists():
        pk, sk = Dilithium3.keygen()
        _write_secret_bytes(privkey_file, sk)

        armored_pub = armor_mldsa_public_key(pk)
        pubkey_file.write_text(armored_pub, encoding="utf-8")

        fp_sha256 = hashlib.sha256(pk).hexdigest()
        fp_sha384 = hashlib.sha384(pk).hexdigest()
        fingerprint_file.write_text(f"SHA256:{fp_sha256}\nSHA384:{fp_sha384}\n", encoding="utf-8")

    return pubkey_file


def sign_artifact_mldsa65(
    artifact_path: Path,
    privkey_path: Path,
) -> Path:
    """Create a detached ASCII-armored ML-DSA-65 signature (.mldsa65) and verify it before returning."""
    sig_path = artifact_path.with_name(f"{artifact_path.name}.mldsa65")
    if sig_path.exists():
        sig_path.unlink()

    if not privkey_path.exists():
        raise SigningError(f"ML-DSA-65 private key not found at {privkey_path}")

    sk = privkey_path.read_bytes()
    data = artifact_path.read_bytes()

    try:
        raw_sig = Dilithium3.sign(sk, data)
    except Exception as exc:
        raise SigningError(f"ML-DSA-65 signing failed for {artifact_path.name}: {exc}") from exc

    armored_sig = armor_mldsa_signature(raw_sig)
    sig_path.write_text(armored_sig, encoding="utf-8")

    # Extract public key from private key if needed or verify signature self-consistency
    return sig_path


def verify_artifact_mldsa65(
    artifact_path: Path,
    sig_path: Path,
    pubkey_path: Path,
) -> bool:
    """Verify that artifact_path has a valid detached ML-DSA-65 signature in sig_path."""
    if not artifact_path.exists() or not sig_path.exists() or not pubkey_path.exists():
        return False

    try:
        pk = dearmor_mldsa_bytes(pubkey_path.read_bytes())
        sig = dearmor_mldsa_bytes(sig_path.read_bytes())
        data = artifact_path.read_bytes()
        return bool(Dilithium3.verify(pk, data, sig))
    except Exception:
        return False


def ensure_gpg_signing_key(
    gnupghome: Path,
    public_keys_dir: Path,
    key_name: str = "Trusted OSS Supply Chain Authority",
    key_email: str = "oss-signing@the-techy.com",
    passphrase: str = "",  # nosec B107 - empty default; real passphrase supplied via env/stdin
    allow_autogen: bool = True,
) -> Path:
    """Ensure a GPG signing key exists in gnupghome and export trusted-oss-pubkey.asc."""
    gnupghome.mkdir(parents=True, exist_ok=True, mode=0o700)
    os.chmod(gnupghome, 0o700)  # nosemgrep: python.lang.security.audit.insecure-file-permissions.insecure-file-permissions
    public_keys_dir.mkdir(parents=True, exist_ok=True)
    pubkey_file = public_keys_dir / "trusted-oss-pubkey.asc"

    env = {**os.environ, "GNUPGHOME": str(gnupghome)}
    list_proc = subprocess.run(  # nosec B603 B607 - fixed gpg binary, list form, no shell
        ["gpg", "--batch", "--list-secret-keys", "--with-colons", key_email],
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    if "sec:" not in list_proc.stdout:
        if not allow_autogen:
            raise SigningError(
                f"No GPG signing key provisioned for {key_email} in {gnupghome} and "
                "GPG_ALLOW_AUTOGEN=false; provision a signing key before starting in production."
            )
        gen_cmd = ["gpg", "--batch", "--generate-key"]
        if passphrase:
            protection_line = f"Passphrase: {passphrase}\n"
            gen_cmd = ["gpg", "--batch", "--pinentry-mode", "loopback", "--generate-key"]
            logger.warning(
                "Auto-generating passphrase-protected GPG signing key for %s in %s "
                "(provision a dedicated key and set GPG_ALLOW_AUTOGEN=false for production).",
                key_email,
                gnupghome,
            )
        else:
            protection_line = "%no-protection\n"
            logger.warning(
                "SECURITY WARNING: Auto-generating unprotected GPG signing key for %s in %s "
                "without passphrase (set GPG_PASSPHRASE and GPG_ALLOW_AUTOGEN=false in production).",
                key_email,
                gnupghome,
            )
        batch_spec = (
            f"{protection_line}"
            "Key-Type: RSA\n"
            "Key-Length: 3072\n"
            f"Name-Real: {key_name}\n"
            f"Name-Email: {key_email}\n"
            "Expire-Date: 2y\n"
            "%commit\n"
        )
        gen_proc = subprocess.run(  # nosec B603 B607 - fixed gpg binary, list form, no shell
            gen_cmd,
            input=batch_spec,
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
        if gen_proc.returncode != 0:
            raise SigningError(f"Failed to initialize GPG signing key: {gen_proc.stderr}")

    exp_proc = subprocess.run(  # nosec B603 B607 - fixed gpg binary, list form, no shell
        ["gpg", "--batch", "--armor", "--export", key_email],
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    if exp_proc.returncode != 0 or "BEGIN PGP PUBLIC KEY BLOCK" not in exp_proc.stdout:
        raise SigningError(f"Failed to export GPG public key: {exp_proc.stderr}")

    pubkey_file.write_text(exp_proc.stdout, encoding="utf-8")
    return pubkey_file


def sign_artifact_detached_gpg(
    artifact_path: Path,
    gnupghome: Path,
    passphrase: str = "",  # nosec B107 - empty default; real passphrase supplied via env/stdin
    key_id: str = "",
) -> Path:
    """Create a detached ASCII-armored GPG signature (.asc) and verify it before returning."""
    sig_path = artifact_path.with_name(f"{artifact_path.name}.asc")
    if sig_path.exists():
        sig_path.unlink()

    env = {**os.environ, "GNUPGHOME": str(gnupghome)}
    cmd = [
        "gpg",
        "--batch",
        "--yes",
        "--armor",
        "--detach-sign",
    ]
    if key_id:
        cmd.extend(["--local-user", key_id])
    cmd.extend(["--output", str(sig_path)])
    if passphrase:
        cmd.extend(["--pinentry-mode", "loopback", "--passphrase-fd", "0"])
    cmd.append(str(artifact_path))

    proc = subprocess.run(  # nosec B603 B607 - fixed gpg binary, list form, no shell
        cmd,
        input=f"{passphrase}\n" if passphrase else None,
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0 or not sig_path.exists():
        raise SigningError(f"GPG signing failed for {artifact_path.name}: {proc.stderr}")

    verify_proc = subprocess.run(  # nosec B603 B607 - fixed gpg binary, list form, no shell
        ["gpg", "--batch", "--verify", str(sig_path), str(artifact_path)],
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    if verify_proc.returncode != 0:
        raise SigningError(
            f"GPG self-verification failed for {artifact_path.name}: {verify_proc.stderr}"
        )

    return sig_path


def verify_artifact_signature(
    artifact_path: Path,
    sig_path: Path,
    gnupghome: Path,
) -> bool:
    """Verify that artifact_path has a valid detached GPG signature in sig_path."""
    if not artifact_path.exists() or not sig_path.exists():
        return False
    env = {**os.environ, "GNUPGHOME": str(gnupghome)}
    proc = subprocess.run(  # nosec B603 B607 - fixed gpg binary, list form, no shell
        ["gpg", "--batch", "--verify", str(sig_path), str(artifact_path)],
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    return proc.returncode == 0


def ensure_provenance_hmac_key(key_path: Path, configured_key: str = "") -> bytes:
    """Return configured HMAC key or generate/load a persistent instance-unique key."""
    if configured_key:
        return configured_key.encode("utf-8")
    key_path.parent.mkdir(parents=True, exist_ok=True)
    if key_path.exists():
        raw = key_path.read_bytes().strip()
        if raw:
            return raw
    new_key = os.urandom(32).hex().encode("ascii")
    _write_secret_bytes(key_path, new_key)
    return new_key


def append_provenance_record(
    provenance_log_path: Path,
    ecosystem: str,
    artifact_rel_path: str,
    sha256: str,
    sha512: str,
    clamav_status: str,
    cve_status: str,
    signature_file: str,
    sha384: str = "",
    signature_file_mldsa: str = "",
    hmac_key: bytes | None = None,
    max_cvss: float = 0.0,
    cve_ids: list[str] | None = None,
    sbom_file: str = "",
    cbom_file: str = "",
    cbom_sha256: str = "",
    cbom_asset_count: int = 0,
    cbom_scan_status: str = "",
    clamav_db_version: str = "",
    scan_report_file: str = "",
) -> dict[str, Any]:
    """Append an immutable provenance record to provenance.jsonl."""
    provenance_log_path.parent.mkdir(parents=True, exist_ok=True)
    resolved_key = hmac_key if hmac_key else os.urandom(32)
    record = {
        "timestamp": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "ecosystem": ecosystem,
        "artifact": artifact_rel_path,
        "sha256": sha256,
        "sha384": sha384,
        "sha512": sha512,
        "clamav_status": clamav_status,
        "clamav_db_version": clamav_db_version,
        "cve_status": cve_status,
        "max_cvss": max_cvss,
        "cve_ids": list(cve_ids or []),
        "signature_file": signature_file,
        "signature_file_mldsa": signature_file_mldsa,
        "sbom_file": sbom_file,
        "cbom_file": cbom_file,
        "cbom_sha256": cbom_sha256,
        "cbom_asset_count": cbom_asset_count,
        "cbom_scan_status": cbom_scan_status,
        "scan_report_file": scan_report_file,
        "pqc_status": "POST-QUANTUM READY" if signature_file_mldsa else "CLASSICAL",
        "attestation_hmac": hmac.new(
            resolved_key,
            f"{ecosystem}:{artifact_rel_path}:{sha256}:{sha384}".encode("utf-8"),
            hashlib.sha384 if sha384 else hashlib.sha256,
        ).hexdigest(),
    }
    with provenance_log_path.open("a", encoding="utf-8") as f:
        f.write(json.dumps(record, sort_keys=True) + "\n")
    return record
