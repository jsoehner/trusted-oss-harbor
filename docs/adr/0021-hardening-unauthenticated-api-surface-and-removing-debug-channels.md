# ADR-0021: Hardening Unauthenticated API Surface and Removing Debug Channels

## Status
Accepted

## Context
A Piolium Adversarial Security Assessment (Lite Mode) identified several defects in the Trusted OSS Gatekeeper API:
1. **Unauthenticated Audit Log Exposure (M1)**: Internal security posture data (CVEs, HMACs) was reachable via /audit/provenance and /audit/activity without authentication.
2. **Simulated CVSS Control Channel (L1)**: A public route accepted an X-Simulated-CVSS header that could force artifact quarantine.
3. **Expensive Enumeration Endpoints (L2)**: /catalog/status and /catalog/retention performed expensive tree-walking and GPG verification without authentication.
4. **Plaintext HTTP / Dead TLS Port (L3)**: The gateway served requests over HTTP only, while exposing a dead 8443 port mapping.

## Decision
We will apply the following hardening measures:
- Gate all audit and internal operational endpoints (/audit/*, /catalog/status, /catalog/retention) with the 
equire_admin_token guard.
- Remove the X-Simulated-CVSS header and its associated logic from the public Homebrew bottle route.
- Remove the dead 8443 port mapping from the Nginx gateway in docker-compose.yml.
- Update public-facing documentation (FAQ) to reflect the new authentication requirements.

## Consequences
- **Security**: Reduces the information disclosure surface and eliminates a hidden debug control channel. Mitigates potential resource exhaustion via expensive enumeration endpoints.
- **Breaking Change**: Automated tools or scripts querying audit logs or catalog status will now require the X-Gatekeeper-Token header. Documented FAQ examples have been updated.
