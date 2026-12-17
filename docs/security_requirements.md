# Security Requirements: Trusted OSS Harbor

## 1. Authentication & Authorization
- **Requirement**: All administrative endpoints (`/ingest/*`, `/catalog/warm`) must require a `GATEKEEPER_ADMIN_TOKEN`.
- **Constraint**: Tokens must be high-entropy (e.g., 32+ bytes).
- **Constraint**: Tokens must not be logged in any system logs or error messages.

## 2. Artifact Integrity (Scanning)
- **Requirement**: Every artifact ingested from an upstream repository must be scanned by ClamAV.
- **Requirement**: Every artifact must be scanned by Trivy/NVD for known CVEs.
- **Constraint**: Artifacts with a CVSS score >= 7.0 must be automatically blocked from promotion unless an override is provided.
- **Constraint**: The system must verify the integrity of the archive (e.g., SHA256) before and after scanning.

## 3. Cryptographic Signing
- **Requirement**: Every promoted artifact must be signed with a Trusted OSS GPG Key.
- **Requirement**: Clients must be able to verify the detached signature before using the artifact.
- **Constraint**: The signing key must be protected and only accessible by the Gatekeeper service.

## 4. Audit & Provenance
- **Requirement**: Every artifact promotion must generate a record in `audit/provenance.jsonl`.
- **Requirement**: Each log entry must include: Timestamp, Artifact ID, Hash, Scan Results, and Signer ID.
- **Requirement**: The provenance log must be protected by a cryptographic HMAC to detect tampering.

## 5. Safe Archive Handling
- **Requirement**: The Gatekeeper must prevent Zip-Slip and other path traversal attacks during archive extraction.
- **Requirement**: Symlinks within archives must be detected and rejected or handled safely.
- **Constraint**: Maximum archive size and member count must be enforced to prevent "decompression bombs".

## 6. Network Security
- **Requirement**: All WAN-to-Gatekeeper traffic must be terminated at pfSense via mTLS.
- **Requirement**: pfSense must only allow ingress from authorized GitHub Actions IP ranges for specific tasks.
- **Requirement**: The Gatekeeper service must implement rate limiting to mitigate DoS attacks.

## 7. Secret Management
- **Requirement**: GPG private keys and HMAC keys must be stored in a secure location (e.g., a dedicated secrets manager or a restricted host mount).
- **Requirement**: Secrets must not be committed to the repository in plaintext.
