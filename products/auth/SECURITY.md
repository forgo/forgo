# Security Policy

## Supported Versions

| Version | Supported |
|---------|-----------|
| latest `main` | Yes |
| tagged releases | Yes (latest minor only) |
| pre-release / dev branches | No |

Security fixes are backported to the latest tagged release only. Users are encouraged to stay current.

## Reporting a Vulnerability

**Do not open a public GitHub issue for security vulnerabilities.**

Report it privately on GitHub: [Report a vulnerability](https://github.com/forgo/forgo/security/advisories/new), under the Security tab of the repository. Please include:

- A description of the vulnerability
- Steps to reproduce (proof of concept if possible)
- Affected versions
- Suggested severity (Critical / High / Medium / Low)

I'll answer as soon as I can. Credit will be given in release notes unless you request otherwise.

## Security Design

forgo-auth makes deliberate choices to minimize attack surface and maximize correctness.

### Ed25519 (EdDSA) over RSA

JWT signing uses Ed25519 ([RFC 8037](https://datatracker.ietf.org/doc/html/rfc8037)):

- **32-byte keys** vs. 2048+ bit RSA keys
- **Deterministic signatures** -- no per-signature randomness that could leak state
- **No padding oracle attacks** -- Ed25519 has no padding scheme to exploit
- **~10x faster** than RSA-2048 for sign and verify operations

### Cryptography from libsodium

SHA-256, SHA-512, HMAC, ChaCha20-Poly1305, Ed25519, random bytes and constant-time comparison come from [libsodium](https://doc.libsodium.org). TOTP and the SHA-1 it needs are implemented here, as libsodium has no SHA-1. The tests check all of them against the vectors of their standards.

libsodium is linked in statically where that is possible. A new version of it needs a new build.

### Secrets in the Store

Email addresses, authenticator secrets and recovery codes are encrypted. Each record is bound to its user and field: copied to another user, it doesn't open. Users are found by an HMAC of their address, so the addresses can't be guessed from a stolen database without the key. A server with the wrong key, or with none, doesn't start.

Client secrets, refresh tokens, session cookies, authorization codes and device codes are random, and the store has only their SHA-256. A copy of the database isn't a way in.

### Roles Limit What Users Get

A token has only the scopes that the client may ask for, the domain defines, and the user's roles give. They are looked at again at every refresh, where the client may also ask for less. A domain that defines no scopes gives none, and through a client without a domain nobody can log in. Nobody is given a role by logging in, and a role that a domain drops is gone for its users too, if it comes back later.

What a user agrees to is what the page shows. An application or device gets no more than that, also when the user is given another role.

### Requests from Other Sites

A request that changes something with the browser's cookies is refused if another site caused it, including one on a subdomain. The browser says so in `Sec-Fetch-Site` and `Origin`. Cookies are `SameSite` too.

### When the Store Fails

The answer is `503`. It is never "invalid token" or "logged out", nor that something was saved.

Only the audit log is different: what it records has happened already, so the request is answered. An event that couldn't be saved is written to the server's log instead.

### PKCE S256 Enforced

Public clients **must** use [PKCE](https://datatracker.ietf.org/doc/html/rfc7636) with the `S256` challenge method. The `plain` method is rejected. This prevents authorization code interception attacks on mobile and single-page applications.

### Constant-Time Secret Comparison

All secret comparisons (client secrets, HMAC tags, admin tokens) use constant-time comparison functions to prevent timing side-channel attacks.

### Secure Memory Wipe

Sensitive material (private keys, client secrets, tokens, HMAC intermediates) is explicitly zeroed from memory after use via `explicit_bzero()` or equivalent, preventing recovery from core dumps or memory inspection.

### CSPRNG for All Random Values

Token identifiers, device codes, authorization codes, and key material are generated exclusively from cryptographically secure random sources. They come from libsodium, which takes them from the operating system.

### Codes and Refresh Tokens Work Once

Authorization codes, device codes and refresh tokens are random values kept in the store. Taking one and saving the session it gives is one database transaction, so of many requests with the same one, on any replica, one succeeds. If a used authorization code or refresh token comes back, every refresh token of that login is revoked (RFC 6749 section 4.1.2, RFC 9700 section 4.14.2).

### No Built-in TLS

forgo-auth does **not** terminate TLS. TLS is delegated to a reverse proxy (nginx, Caddy, a cloud load balancer, etc.). This is a deliberate design choice:

- Eliminates TLS implementation bugs from the server binary
- Allows the proxy to handle TLS certificate rotation, OCSP stapling, and protocol negotiation
- Keeps the binary small and auditable
- Follows the Unix philosophy of doing one thing well

See [`examples/reverse-proxy/`](examples/reverse-proxy/) for production-ready configurations.

### Secret Rotation

forgo-auth supports zero-downtime rotation of all application-level secrets. This is separate from TLS certificate rotation, which is handled by your reverse proxy.

#### Signing Key Rotation

forgo-auth maintains a signing key ring (max 4 keys). At any time, one key is **active** (used for signing new tokens) and others are **verify-only** (used to validate tokens signed before the rotation).

- `POST /api/v1/keys/signing/rotate` — generates a new Ed25519 key pair, makes it active, and demotes the previous active key to verify-only
- `POST /api/v1/keys/signing/:kid/retire` — removes a verify-only key and deletes its private part. It never comes back
- `GET /.well-known/jwks.json` — publishes the keys in use so relying parties can verify tokens signed by any of them
- `GET /api/v1/keys` — returns the signing keys with their status, and the ID of the encryption key

**Rotation workflow:**

1. Call `/api/v1/keys/signing/rotate` — new tokens are signed with the new key immediately
2. Wait for existing access tokens to expire (at least `access_token_ttl` seconds)
3. Call `/api/v1/keys/signing/:kid/retire` to remove the old key from JWKS

**Several workers or servers:** the keys are kept in the directory `FORGO_AUTH_KEYRING_PATH`, which all of them share. Each looks there before it answers a request, so a change counts for all at once. Without that directory keys can't be rotated. It also decides over `--key`: that is only the first key to go in, and once retired it isn't used again.

#### Encryption Key Rotation

Users' email addresses, authenticator secrets and recovery codes are encrypted with ChaCha20-Poly1305, with keys made from `FORGO_AUTH_ENCRYPTION_KEY`. To change it, make a backup, stop all servers that use the store, and start one with both keys:

```bash
export FORGO_AUTH_ENCRYPTION_KEY_OLD="$FORGO_AUTH_ENCRYPTION_KEY"
export FORGO_AUTH_ENCRYPTION_KEY="$(head -c 32 /dev/urandom | base64)"
```

It encrypts every record anew before it answers requests. If that is interrupted, start it again. Then remove `FORGO_AUTH_ENCRYPTION_KEY_OLD`, and start the other servers with the new key. Codes and links in emails that are on their way stop working, and admins log in again.

The store knows which key it belongs to: a server with another one, or without one, doesn't start.

#### Admin Token Rotation

The admin token (`FORGO_AUTH_ADMIN_TOKEN`) is a root credential and is **not** rotatable via the API — it is changed in the environment or config file.

- In the config file: replace it, and send `SIGHUP` to the server process (or `POST /api/v1/config/reload`)
- In the environment: restart the server with the new `FORGO_AUTH_ADMIN_TOKEN`
- A **60-second grace period** allows requests using the old token to complete, using constant-time comparison
- The admin session key is derived from the master encryption key, not the admin token — so active admin dashboard sessions survive a token rotation

#### Design Principles

- **No secret material in API responses** — rotation endpoints return status and key IDs, never private keys
- **Server-generated keys only** — the server generates all cryptographic key material via CSPRNG; callers cannot supply key bytes
- **Root credential isolation** — the admin token is not rotatable via its own API to prevent a compromised token from locking out the operator

### Docker Security

The production Docker image is built `FROM scratch`:

- **No shell, no package manager, no OS** -- just the static binary
- **Read-only root filesystem** (`readOnlyRootFilesystem: true`)
- **Non-root user** (UID 65534 / `nobody`)
- **No capabilities** added beyond the default drop-all

### Rate Limiting

Each client address may make 100 requests a minute, counted by each worker (an IPv6 /64 counts as one address). Requests made directly from the same machine aren't counted.

Behind a reverse proxy every connection comes from the proxy. The client's address is then taken from `X-Forwarded-For`, but only as far back as the proxies in `trusted_proxies` vouch for it: what the client put there itself is ignored. The default trusts a proxy on the same machine. **If yours is on another machine, or in another container, set `trusted_proxies`** (`FORGO_AUTH_TRUSTED_PROXIES`), or all clients share one limit.

What is guarded by a short code has limits of its own, kept in the store:

- **Wrong codes of an authenticator lock out who sends them, not the user.** A browser that the user logged in with before is known by a cookie (up to four users can share one), and only its own failures count for it: five lock it out. All others are locked out after five from their network, or twenty from anywhere. The first lock lasts five minutes, and each one after that twice as long as the one before, up to a day. After 30 days without a failure the count begins anew.
- That leaves about 20 to 25 guesses a day at a user. Each has a chance of at most three in a million, as the code before and after count too. While somebody keeps guessing, the user can still log in: with a known browser, a code sent by email, or a recovery code.
- Codes sent by email have 8 characters of 32, and recovery codes are as long. Nobody guesses those, so wrong ones lock nobody out. A code sent by email works once, for 15 minutes. Asking for another within ten minutes sends the same one again, at most once a minute.
- An address gets at most one verification link a minute, whoever asks for it.

Whether a username exists can be found out: `/username/check` tells people who choose one. It isn't a secret.

### Slow and Broken Clients

Each worker holds up to 1024 connections and only starts on a request once all of it is there. A request has 10 seconds to arrive and a response 30 to be taken. When there is no room, the oldest unfinished connection goes. Mail is sent by a process of its own, for 30 seconds at most.

A request whose length isn't certain (`Transfer-Encoding`, two lengths, malformed headers) is refused, as a proxy may read it differently.

## Known Limitations

- **No built-in TLS** — forgo-auth delegates TLS to a reverse proxy (nginx, Caddy, cloud LB). See [`examples/reverse-proxy/`](examples/reverse-proxy/).
- **Minimal OIDC** — forgo-auth issues `id_token` when the `openid` scope is requested and exposes a `/oauth/userinfo` endpoint, but does not implement full OIDC discovery or dynamic client registration.
- **Single signing algorithm** — Ed25519 (EdDSA) only. RSA and ECDSA are intentionally unsupported to minimize code and attack surface.

## Hardening Recommendations

### Reverse Proxy

Always deploy forgo-auth behind a TLS-terminating reverse proxy in production. See [`examples/reverse-proxy/`](examples/reverse-proxy/).

### Network

- Bind forgo-auth to `127.0.0.1` or a private network interface; never expose port 8080 directly to the internet.
- Place the admin API (`/admin/*`) behind additional network-level access controls or restrict it to internal networks.

### Configuration

- Use a strong, randomly generated `FORGO_AUTH_ADMIN_TOKEN` (at least 32 bytes of entropy).
- Set `FORGO_AUTH_ISSUER` to your public HTTPS URL so JWTs contain the correct issuer claim.
- Use short access token lifetimes (`FORGO_AUTH_ACCESS_TTL`); rely on refresh tokens for long sessions.
- Set `FORGO_AUTH_KEYRING_PATH` to a persistent directory so signing keys survive restarts and are shared across workers.
- Set `FORGO_AUTH_ENCRYPTION_KEY` to a base64-encoded 32-byte key for PII encryption at rest. Back this key up securely — losing it means losing access to encrypted data.
- Rotate signing keys on a regular cadence (e.g., every 90 days). Retire old keys only after all tokens signed with them have expired.

### Storage

- Use PostgreSQL or SQLite with WAL mode for production persistence.
- Encrypt the database volume at rest.
- Restrict database file permissions to the forgo-auth process user.

### Monitoring

- Monitor `/api/v1/health` and `/api/v1/ready` for liveness and readiness.
- Alert on abnormal token endpoint error rates (potential brute-force attempts).
- Log and audit all admin API calls.
