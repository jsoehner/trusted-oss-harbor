# Threat Model: Trusted OSS Harbor

## Project Overview
A platform to ingest, scan, verify, and serve trusted open-source software (OSS) packages (Maven, PyPI).

## Trust Boundaries
1. **Internet <-> pfSense**: WAN ingress restricted to GitHub Actions IPs; mTLS for client access.
2. **pfSense <-> Harbor/Gatekeeper**: Internal network communication.
3. **Gatekeeper <-> Upstream Repositories**: Dynamic pull-through of Maven/PyPI artifacts.
4. **Harbor <-> Clients**: Serving trusted artifacts to internal developers.

## Assets
- **GPG Keys**: Used for signing trusted artifacts. (High Impact)
- **Provenance Logs**: Audit trail of artifact promotion. (Medium Impact)
- **Trusted Artifacts**: The actual software used by the organization. (High Impact)
- **Gatekeeper Admin Token**: Access to ingest and promote artifacts. (High Impact)
- **NVD Cache**: Local copy of vulnerability data. (Low Impact)

## Threats (STRIDE)
- **Spoofing**: Attacker impersonates a trusted upstream repository or a client.
- **Tampering**: Attacker modifies an artifact in the quarantine area or the trusted repository.
- **Repudiation**: Attacker performs actions without leaving a trace in the provenance logs.
- **Information Disclosure**: Leakage of GPG keys, admin tokens, or internal provenance logs.
- **Denial of Service**: Flooding the Gatekeeper API or exhausting the Harbor storage.
- **Elevation of Privilege**: Attacker uses a low-privilege account to promote a malicious artifact.

## Attack Vectors
1. **Upstream Compromise**: A popular package is hijacked and pushed to PyPI/Maven.
2. **GPG Key Theft**: Attacker gains access to the signing key and signs malicious packages.
3. **Gatekeeper Bypass**: Attacker finds a way to promote a package without passing ClamAV/Trivy scans.
4. **Zip-Slip/Path Traversal**: Exploiting the archive extraction logic in the Gatekeeper.
5. **mTLS Weakness**: Exploiting a misconfigured HAProxy or weak client certificates.
