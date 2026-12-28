# Compliance Crosswalk

This document maps forgo-auth-server capabilities to common compliance frameworks. It distinguishes between controls provided by the server itself and controls that are the operator's responsibility.

**Scope:** This covers the forgo-auth-server binary and its built-in features. It does not cover the operator's infrastructure (reverse proxy, network, operating system, physical security), which are required for full framework compliance.

## OWASP ASVS L2 Mapping

Reference: [OWASP Application Security Verification Standard v4.0](https://owasp.org/www-project-application-security-verification-standard/)

### V2: Authentication

| Req | Description | Status | How |
|-----|-------------|--------|-----|
| V2.1.1 | Set password length and complexity requirements | N/A | forgo-auth uses TOTP-based authentication, not passwords. User identity is established via TOTP authenticator apps. |
| V2.2.1 | Anti-automation controls on authentication | Met | Per-IP token bucket rate limiter (100 req/min) on all endpoints. Failed logins lock out the place they come from, for longer each time. |
| V2.2.2 | Weak authenticator resistance (brute force) | Met | Rate limiting on all endpoints. TOTP replay prevention (same code cannot be reused within the same time step). Failed logins are counted per known browser, per network and in total, with growing locks. |
| V2.2.3 | Use of strong authentication mechanisms | Met | TOTP (RFC 6238) via authenticator apps. No password-based authentication exposed. |
| V2.4.1 | Credential storage uses approved hashing | Met | Client secrets, which are random, are stored as SHA-256 hashes. TOTP secrets are encrypted with ChaCha20-Poly1305 (not stored in plaintext). |
| V2.5.1 | Account recovery does not reveal existing accounts | Met | Recovery codes are pre-generated during enrollment. Only HMACs of them are stored, encrypted; plaintext codes are shown once and not persisted. |
| V2.7.1 | TOTP verification uses a time-based comparison | Met | TOTP implementation follows RFC 6238 with replay guard (last used time step tracked per user). |
| V2.8.1 | Lookup secrets (recovery codes) have sufficient entropy | Met | Recovery codes are random: from libsodium. |
| V2.10.1 | Secrets not exposed in URLs | Met | Tokens and secrets are transmitted via POST body or Authorization header, never in URLs. Sensitive query parameters are redacted in logs. |
| V2.10.2 | Secrets not logged | Met | Log lines have no query strings and no invite codes. Private key material is never emitted to logs. |

### V3: Session Management

| Req | Description | Status | How |
|-----|-------------|--------|-----|
| V3.1.1 | Session tokens are generated with CSPRNG | Met | All session IDs, auth codes, device codes, and token identifiers are random: from libsodium. |
| V3.2.1 | Session invalidation on logout | Met | `POST /admin/logout` revokes the admin session in the store, on every worker, and clears its cookie. Logging out as a user removes the session. Event streams opened in a session end with it. |
| V3.2.2 | Session timeout | Met | User sessions have a configurable TTL (`user_session_ttl`, default 86400 seconds). OAuth refresh tokens have configurable TTL (`refresh_token_ttl`, default 30 days). Access tokens are short-lived (`access_token_ttl`, default 3600 seconds). |
| V3.2.3 | Absolute session timeout | Met | All session types (user sessions, OAuth sessions, admin sessions) have fixed expiration times set at creation. |
| V3.3.1 | Session tokens invalidated on password/credential change | Met | Admin token rotation triggers a 60-second grace period then invalidates old tokens. User session revocation is available via admin API. |
| V3.4.1 | Cookie-based session tokens have Secure attribute | Met | With an `https://` issuer, or `secure_cookies`, all cookies include the `Secure` flag. |
| V3.4.2 | Cookie-based session tokens have HttpOnly attribute | Met | Session cookies are set with appropriate attributes to prevent client-side script access. |
| V3.4.5 | Application session tokens are not transmitted via URL parameters | Met | Session tokens are transmitted via cookies or Authorization headers only. |
| V3.5.1 | OAuth tokens are short-lived | Met | Access tokens default to 3600 seconds (configurable). Auth codes default to 600 seconds. Device codes default to 1800 seconds. |
| V3.5.2 | Token revocation | Met | Token revocation per RFC 7009 (`POST /oauth/revoke`). Token introspection per RFC 7662 (`POST /oauth/introspect`) for checking revocation status. Revoked token JTI tracking. |

### V6: Cryptography

| Req | Description | Status | How |
|-----|-------------|--------|-----|
| V6.1.1 | Regulated data encrypted at rest | Met | PII (emails, TOTP secrets, recovery codes) encrypted with ChaCha20-Poly1305 using keys derived from a master encryption key. Each field has its own nonce and authentication tag. |
| V6.2.1 | All cryptographic modules use approved algorithms | Met | Ed25519 for JWT signing (RFC 8037). SHA-256 and SHA-512 for hashing. ChaCha20-Poly1305 for PII encryption (AEAD). From libsodium. |
| V6.2.2 | Industry-proven cryptographic implementations | Met | libsodium. TOTP (RFC 6238) and SHA-1 for it are implemented here and tested against the standards' vectors. |
| V6.2.5 | Random values generated with CSPRNG | Met | All random values come from libsodium, which takes them from the operating system. |
| V6.2.6 | Keys managed securely | Met | Signing key ring with rotation support (up to 4 keys). The encryption key can be changed at a restart. Signing keys persisted to disk when `keyring_path` is configured. No secret material in API responses. Server-generated keys only (callers cannot supply key bytes). |
| V6.2.7 | Sensitive data wiped from memory after use | Met | `explicit_bzero()` is used to wipe private keys, client secrets, tokens, and HMAC intermediates from memory after use. |
| V6.4.1 | Key rotation mechanism exists | Met | Signing keys: `POST /api/v1/keys/signing/rotate` and `retire`. Encryption key: `FORGO_AUTH_ENCRYPTION_KEY_OLD` at a restart. |

### V7: Error Handling and Logging

| Req | Description | Status | How |
|-----|-------------|--------|-----|
| V7.1.1 | Do not log credentials or session tokens | Met | Requests are logged without their query. Private keys and secrets are never logged. |
| V7.1.2 | Do not log sensitive PII | Met | Encrypted PII (emails, TOTP secrets) is never decrypted for logging. Email addresses aren't logged, except when no mail server is configured: then mails are written to the log instead. The audit log has usernames of failed logins. |
| V7.2.1 | All authentication decisions are logged | Met | Audit events are written for login attempts (success and failure), admin actions, session creation, key rotation, and user management operations. Audit events include: actor, target, IP, timestamp, severity. |
| V7.3.1 | Logging includes sufficient detail for investigation | Met | Audit events include event type, actor ID, actor type, target ID, client IP, detail text, severity level, and timestamp. |
| V7.4.1 | Error messages do not reveal stack traces or internal details | Met | OAuth error responses use standardized error codes (`invalid_request`, `invalid_client`, `invalid_grant`, etc.) per RFC 6749. No stack traces or internal paths are exposed to clients. |

### V8: Data Protection

| Req | Description | Status | How |
|-----|-------------|--------|-----|
| V8.1.1 | Sensitive data protected from unauthorized access | Met | Admin API requires bearer token or authenticated session. PII encrypted at rest with ChaCha20-Poly1305. Client secrets stored as hashes. |
| V8.2.1 | Sensitive data not cached | Met | All responses include `Cache-Control: no-store`, except scripts and styles. |
| V8.3.1 | Sensitive data identified and classified | Met | PII fields (email, TOTP secret, recovery codes) are explicitly encrypted. Non-PII fields (user ID, username, timestamps) are stored in plaintext. An HMAC of the address enables lookup without decrypting. |

### V9: Communication

| Req | Description | Status | How |
|-----|-------------|--------|-----|
| V9.1.1 | TLS used for all connections | Operator responsibility | forgo-auth does not terminate TLS. Operator must deploy a TLS-terminating reverse proxy. When `secure_cookies` is enabled, the server emits `Strict-Transport-Security: max-age=31536000; includeSubDomains`. |
| V9.1.2 | Trusted TLS certificates | Operator responsibility | Certificate management is handled by the reverse proxy. |
| V9.1.3 | Strong TLS configuration | Operator responsibility | TLS version and cipher suite selection is handled by the reverse proxy. |

### V13: API Security

| Req | Description | Status | How |
|-----|-------------|--------|-----|
| V13.1.1 | All API responses use appropriate Content-Type | Met | JSON endpoints return `Content-Type: application/json`. HTML pages return `Content-Type: text/html; charset=utf-8`. |
| V13.1.3 | All API input validated | Met | OAuth parameters are validated per RFC 6749/7636/8628. Admin API validates JSON structure and required fields. Username validation enforces format rules (1-32 lowercase alphanumeric + underscores, starts with letter). |
| V13.2.1 | RESTful API uses standard HTTP methods | Met | CRUD operations use GET/POST/PUT/PATCH/DELETE. |
| V13.2.5 | Rate limiting prevents abuse | Met | Per-IP token bucket: 100 requests per 60-second window. Exceeding returns `429 Too Many Requests`. Requests made directly from the same machine are exempt. Behind a proxy in `trusted_proxies` the client address comes from `X-Forwarded-For`. |
| V13.3.1 | CORS configured correctly | Met | Public OAuth endpoints (`/oauth/*`, `/.well-known/*`) return `Access-Control-Allow-Origin: *`. Admin routes have no CORS header by default (same-origin only). `cors_admin_origin` can allow a specific external origin. |
| V13.4.1 | Security headers present on all responses | Met | `Content-Security-Policy: default-src 'self'; script-src 'self'; style-src 'self'; frame-ancestors 'none'`, `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Cache-Control: no-store`. |

## SOC 2 Trust Service Criteria Alignment

Reference: AICPA Trust Service Criteria (TSC) for SOC 2

### CC6.1 — Logical Access Controls

| Control area | forgo-auth-server provides | Operator provides |
|-------------|---------------------------|-------------------|
| Access authentication | TOTP-based user authentication. Client credentials grant for service-to-service. | Network-level access control to the forgo-auth instance. |
| Authorization | Role-based access control (RBAC) with domain-scoped roles and scopes. Token audience binding (JWT `aud` claim). | Authorization policies in consuming applications. |
| Admin access | Bearer token + session cookie authentication for admin API. Constant-time token comparison. | Admin token generation, distribution, and rotation schedule. |
| Principle of least privilege | Clients have explicitly configured `allowed_scopes`. Users get only the scopes that their roles in the client's domain give: its `default_role`, and those an admin gave them. | Defining appropriate scope and role granularity. |

### CC6.6 — System Boundaries

| Control area | forgo-auth-server provides | Operator provides |
|-------------|---------------------------|-------------------|
| Network security | Rate limiting (100 req/min per IP). CORS restrictions on admin endpoints. | Firewall rules, network segmentation, reverse proxy configuration, TLS termination. |
| Input validation | OAuth parameter validation per RFCs. JSON input validation. Username format enforcement. | Input validation in consuming applications. |
| Output encoding | JSON-encoded responses. HTML templates with appropriate escaping. | N/A |

### CC6.7 — Data Transmission Security

| Control area | forgo-auth-server provides | Operator provides |
|-------------|---------------------------|-------------------|
| TLS/HTTPS | `Strict-Transport-Security` header when `secure_cookies` is enabled. `Secure` flag on cookies. Issuer URL validation (should be HTTPS). | TLS certificate provisioning, renewal, and configuration on the reverse proxy. |
| Token security | EdDSA-signed JWTs (Ed25519). PKCE S256 enforced (prevents authorization code interception). Token values transmitted via POST bodies and headers, not URLs. | Secure storage of received tokens in client applications. |

### CC7.1 — Monitoring

| Control area | forgo-auth-server provides | Operator provides |
|-------------|---------------------------|-------------------|
| Health monitoring | `/api/v1/health` (liveness) and `/api/v1/ready` (readiness) endpoints. | Probe integration (Kubernetes, monitoring system). Alerting rules. |
| Audit trail | Append-only audit log in the store. Events for authentication, admin actions, key rotation, user management. Severity levels (info, warning, critical). Real-time SSE stream for admin dashboard. | Log aggregation, retention, and analysis. SIEM integration. |
| Request logging | Requests are logged on stderr, without their query. | Log collection, storage, and monitoring. |

### CC8.1 — Change Management

| Control area | forgo-auth-server provides | Operator provides |
|-------------|---------------------------|-------------------|
| Configuration management | Hot-reload via `SIGHUP` or `POST /api/v1/config/reload`. Configuration priority chain (CLI > env > config > defaults). Config file permission checks. | Version-controlled config files. Change approval processes. Deployment pipeline. |
| Key rotation | Zero-downtime signing key rotation (key ring with up to 4 keys). Encryption key change at a restart. Admin token rotation with 60-second grace period. | Rotation schedule and procedures. Key backup. |
| Rollback capability | Key ring retains old keys for verification during rotation windows. | Infrastructure rollback (container image, config version). |

## ISO 27001 Annex A Controls

Reference: ISO/IEC 27001:2022 Annex A

### A.9 — Access Control

| Control | Description | forgo-auth-server | Operator responsibility |
|---------|-------------|-------------------|------------------------|
| A.9.1.1 | Access control policy | Domain-scoped RBAC with configurable scopes, roles, and client permissions. A default role for each domain. | Defining the access control policy and mapping it to forgo-auth domains, scopes, and roles. |
| A.9.1.2 | Access to networks and network services | Rate limiting (per-IP token bucket). CORS restrictions. Admin endpoints require authentication. | Network segmentation, firewall rules, VPN for admin access. |
| A.9.2.1 | User registration and de-registration | Admin-controlled user creation via API or invite links. User deletion via admin API. Username reservation and blocking. | User lifecycle management processes. |
| A.9.2.2 | User access provisioning | Role assignment via admin API (`/api/v1/users/:id/roles`). Per-domain role scoping. | Role assignment approval workflow. |
| A.9.2.3 | Management of privileged access | Admin API protected by bearer token. Admin dashboard protected by session cookie derived from encryption key. No API endpoint to change the admin token (prevents compromised token from self-elevating). | Admin token distribution. Network restrictions on admin endpoints. |
| A.9.2.4 | Authentication information management | TOTP secrets encrypted with ChaCha20-Poly1305. Client secrets stored as SHA-256 hashes. Of recovery codes only encrypted HMACs are kept. Encryption key rotation supported. | Encryption key backup. User communication of recovery codes. |
| A.9.2.5 | Review of user access rights | User listing API with filtering by status. Role listing per user. Audit log of role changes. | Periodic access review process. |
| A.9.2.6 | Removal of access rights | Session revocation API (per-user, per-session). Token revocation (RFC 7009). User disabling (status change). | Offboarding process triggering revocation. |
| A.9.3.1 | Use of secret authentication information | Constant-time comparison for all secrets. `explicit_bzero()` memory wiping. CSPRNG for all generated secrets. No secrets in API responses or logs. | User education on recovery code storage. |
| A.9.4.1 | Information access restriction | JWT audience binding (tokens scoped to domains). Client-level scope restrictions. PKCE S256 prevents code interception. | Token validation in resource servers. |
| A.9.4.2 | Secure authentication procedures | EdDSA JWT signing (deterministic, no padding oracles). PKCE S256 enforced. TOTP replay prevention. Growing lockout after failed attempts. | Secure credential storage in client applications. |

### A.10 — Cryptography

| Control | Description | forgo-auth-server | Operator responsibility |
|---------|-------------|-------------------|------------------------|
| A.10.1.1 | Cryptographic controls policy | Ed25519 only (single algorithm, no downgrade). ChaCha20-Poly1305 for encryption. SHA-256/SHA-512 for hashing. From libsodium. | Documenting the cryptographic controls in the organization's policy. |
| A.10.1.2 | Key management | Signing key ring (up to 4 keys, rotate/retire lifecycle). The encryption key can be changed at a restart. Keys generated server-side via CSPRNG. Keyring persistence to disk. Key inventory API. JWKS publication for signing keys. | Key rotation scheduling. Encryption key backup. Keyring directory backup. |

### A.14 — System Acquisition, Development, and Maintenance

| Control | Description | forgo-auth-server | Operator responsibility |
|---------|-------------|-------------------|------------------------|
| A.14.1.1 | Security requirements analysis | Implements OAuth 2.0 (RFC 6749), PKCE (RFC 7636), Device Authorization (RFC 8628), Token Revocation (RFC 7009), Token Introspection (RFC 7662), Discovery (RFC 8414), EdDSA JWTs (RFC 8037). | Verifying that the implemented standards meet organizational requirements. |
| A.14.1.2 | Securing application services on public networks | Security headers (CSP, X-Frame-Options, X-Content-Type-Options, Cache-Control). HSTS support. CORS restrictions. No TLS termination (defers to infrastructure). | TLS configuration, certificate management, DDoS protection. |
| A.14.1.3 | Protecting application services transactions | PKCE S256 prevents authorization code interception. Authorization codes are random, kept in the store and used once. Constant-time secret comparison prevents timing attacks. Each TOTP code works once. | Verifying token signatures in resource servers. |
| A.14.2.1 | Secure development environment | Docker image built `FROM scratch` (no shell, no OS, no package manager). Static binary. Minimal attack surface (~3 MB image). | Secure CI/CD pipeline. Code review process. |
| A.14.2.5 | Secure system engineering principles | Single-purpose binary (one thing well). Pluggable storage via vtable abstraction. HTTP-agnostic OAuth library (transport separated from logic). Pre-fork worker model (process isolation). | Infrastructure security (OS hardening, container runtime). |

## Responsibility Matrix Summary

| Area | forgo-auth-server | Operator |
|------|-------------------|----------|
| Authentication (TOTP, client credentials) | Provided | Configure clients and domains |
| Authorization (RBAC, scopes, roles) | Provided | Define scope/role policies |
| JWT signing and verification | Provided (Ed25519) | Validate tokens in resource servers |
| PII encryption at rest | Provided (ChaCha20-Poly1305) | Back up encryption key |
| Key rotation | Provided (API + SIGHUP) | Schedule and execute rotations |
| Audit logging | Provided (append-only store) | Aggregate, retain, analyze logs |
| Rate limiting | Provided (per-IP token bucket) | Additional DDoS protection |
| TLS/HTTPS | Not provided (by design) | Reverse proxy with TLS |
| Certificate management | Not provided | Let's Encrypt / ACME / manual |
| Network segmentation | Not provided | Firewalls, VPNs, security groups |
| Physical security | Not provided | Data center / cloud provider |
| Backup and recovery | Storage-level tools documented | Execute backup procedures |
| Incident response | Audit trail provided | Response plan and execution |
| Compliance reporting | This crosswalk document | Mapping to specific audit requirements |
