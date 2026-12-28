# forgo-auth-server

A minimal, self-contained OAuth 2.0 Authorization Server written in C. Its only dependency is libsodium.

## Overview

forgo-auth-server wraps the `forgo_auth_oauth` library in an HTTP server. It supports:

- **Authorization Code + PKCE** (S256 only, RFC 7636)
- **Client Credentials Grant**
- **Device Authorization Grant** (RFC 8628)
- **Refresh Token Grant**
- **Token Revocation** (RFC 7009)
- **Token Introspection** (RFC 7662)
- **EdDSA JWT signing** (Ed25519, RFC 8037)
- **RFC 8414 discovery document**
- **Token Exchange** (RFC 8693)
- **Domain-scoped admin REST API** for managing clients, domains, scopes, and roles
- **Pre-fork worker model** for concurrent request handling
- **Rate limiting** (per-IP token bucket, 100 req/min default)
- **CORS headers** on all responses

## Quick Start

```bash
# Build
make forgo-auth-server

# Local dev (in-memory store, dev-token admin) — no config file needed
./build/bin/forgo-auth-server --dev

# Production
./build/bin/forgo-auth-server --config forgo-auth.json

# Multiple workers
./build/bin/forgo-auth-server --config forgo-auth.json --workers 4
```

## CLI Options

| Flag | Description | Default |
|------|-------------|---------|
| `--port <N>` | Listen port | 8080 |
| `--bind <address>` | IPv4 address to listen on | all, with `--dev` 127.0.0.1 |
| `--issuer <URL>` | Issuer URL | `http://localhost:<port>` |
| `--key <path>` | PEM private key file (Ed25519) | auto-generated |
| `--alg <alg>` | Signing algorithm (EdDSA) | EdDSA |
| `--config <path>` | JSON config file | none |
| `--workers <N>` | Number of pre-fork worker processes | 1 |
| `--store <uri>` | Storage backend URI (see [Storage Backends](#storage-backends)) | memory |
| `--backup <file>` | Copy the SQLite database there and end, also while a server uses it | |
| `--dev` | Bootstrap a local dev server: in-memory store, `http://localhost:<port>` issuer, `dev-token` admin. Bypasses the placeholder-token guard. **Not for production.** | off |
| `--dev-assets <dir>` | Serve web assets from disk instead of embedded (see [Development](development.md)) | none |

## Environment Variables

All environment variables override config file values.

| Variable | Description |
|----------|-------------|
| `FORGO_AUTH_ISSUER` | Issuer URL |
| `FORGO_AUTH_PORT` | Listen port |
| `FORGO_AUTH_BIND` | Address to listen on |
| `FORGO_AUTH_ALG` | Signing algorithm |
| `FORGO_AUTH_KEY` | PEM key file path |
| `FORGO_AUTH_KEY_PEM` | The private key itself in PEM, instead of a file |
| `FORGO_AUTH_ADMIN_TOKEN` | Admin API bearer token |
| `FORGO_AUTH_ACCESS_TTL` | Access token TTL (seconds) |
| `FORGO_AUTH_CODE_TTL` | Auth code TTL (seconds) |
| `FORGO_AUTH_DEVICE_TTL` | Device code TTL (seconds) |
| `FORGO_AUTH_REFRESH_TTL` | Refresh token TTL (seconds) |
| `FORGO_AUTH_SESSION_TTL` | How long a browser stays logged in (seconds) |
| `FORGO_AUTH_INVITE_TTL` | How long an invite lasts, if it doesn't say (seconds) |
| `FORGO_AUTH_REGISTRATION` | `yes`: anyone can register. An admin still approves them |
| `FORGO_AUTH_REQUIRE_EMAIL` | `no`: an invite can be used without an email address |
| `FORGO_AUTH_WORKERS` | Number of pre-fork workers |
| `FORGO_AUTH_STORE` | Storage backend URI |
| `FORGO_AUTH_ENCRYPTION_KEY` | 32 bytes in base64: encrypts users' secrets. Needed for any store but memory |
| `FORGO_AUTH_ENCRYPTION_KEY_OLD` | The key until now, to change it |
| `FORGO_AUTH_ACCEPT_LOST_RECORDS` | `yes`: finish a change of the encryption key though some records open with no key. Set it once |
| `FORGO_AUTH_EMAIL_WEBHOOK` | `http://` URL to send emails to, as JSON. No `https`: use a relay on the same machine or in a private network |
| `FORGO_AUTH_EMAIL_WEBHOOK_SECRET` | Signs them: `X-Forgo-Signature` is the HMAC-SHA256 of the body, in hex |
| `FORGO_AUTH_SMTP_HOST` | Mail server to send emails with. There is no TLS and no login: use a relay on the same machine or in a private network |
| `FORGO_AUTH_SMTP_PORT` | Its port |
| `FORGO_AUTH_SMTP_FROM` | The sender's address |
| `FORGO_AUTH_KEYRING_PATH` | Signing key rotation directory |
| `FORGO_AUTH_SECURE_COOKIES` | Add `Secure` flag to cookies and emit HSTS. Always so with an `https://` issuer |
| `FORGO_AUTH_CORS_ADMIN_ORIGIN` | Allowed CORS origin for admin API (empty = same-origin only) |
| `FORGO_AUTH_TRUSTED_PROXIES` | Proxies whose `X-Forwarded-For` is believed, as addresses or networks: `10.0.0.0/8, 192.168.1.5` |

## Configuration

forgo-auth-server loads settings from (highest priority first):

    CLI args > environment variables > config file > --dev defaults > compiled defaults

The server **refuses to start** if `admin_token` looks like a placeholder (`change-me-...`, `your-token-here`, `REPLACE_ME`, etc.) and the issuer is non-localhost. The same goes for the secrets of clients in the file, and for `dev-token`. This prevents `forgo-auth.example.json` from accidentally being used in production unedited. The check of the admin token is bypassed when:

- `--dev` is set (you've explicitly opted into a dev server), or
- `issuer` is `http://localhost`, `http://127.0.0.1`, or `http://[::1]`.

Generate a real admin token with `head -c 32 /dev/urandom | base64`.

See `forgo-auth.example.json` for a complete example. Key settings:

| Setting | Config field | Env var | Default |
|---------|-------------|---------|---------|
| Listen port | `port` | `FORGO_AUTH_PORT` | 8080 |
| Listen address | `bind` | `FORGO_AUTH_BIND` | all |
| Issuer URL | `issuer` | `FORGO_AUTH_ISSUER` | `http://localhost:<port>` |
| Signing algorithm | `signing_alg` | `FORGO_AUTH_ALG` | EdDSA |
| Admin token | `admin_token` | `FORGO_AUTH_ADMIN_TOKEN` | none |
| Worker processes | — | `FORGO_AUTH_WORKERS` | 1 |
| Access token TTL | `access_token_ttl` | `FORGO_AUTH_ACCESS_TTL` | 3600 |
| Refresh token TTL | `refresh_token_ttl` | `FORGO_AUTH_REFRESH_TTL` | 2592000 (30d) |
| Auth code TTL | `auth_code_ttl` | `FORGO_AUTH_CODE_TTL` | 600 |
| Device code TTL | `device_code_ttl` | `FORGO_AUTH_DEVICE_TTL` | 1800 |
| Seconds between a device's questions | `device_poll_interval` | — | 5 |
| Browser session TTL | `user_session_ttl` | `FORGO_AUTH_SESSION_TTL` | 86400 (1d) |
| Invite TTL | `invite_ttl` | `FORGO_AUTH_INVITE_TTL` | 604800 (7d) |
| TTL of links that verify an address | `email_verification_ttl` | — | 86400 (1d) |
| Anyone can register | `registration_enabled` | `FORGO_AUTH_REGISTRATION` | false |
| Invites need an email address | `require_email` | `FORGO_AUTH_REQUIRE_EMAIL` | true |
| Signing key file | `privkey_path` | `FORGO_AUTH_KEY` | made at each start |
| Mail server, port, sender | `smtp_host`, `smtp_port`, `smtp_from` | `FORGO_AUTH_SMTP_HOST`, `_PORT`, `_FROM` | none, 25, `noreply@localhost` |
| Storage backend | `store` | `FORGO_AUTH_STORE` | memory |
| Encryption key | — | `FORGO_AUTH_ENCRYPTION_KEY` | none |
| Email webhook | `email_webhook` | `FORGO_AUTH_EMAIL_WEBHOOK` | none |
| Email webhook secret | `email_webhook_secret` | `FORGO_AUTH_EMAIL_WEBHOOK_SECRET` | none |
| Keyring path | `keyring_path` | `FORGO_AUTH_KEYRING_PATH` | none |
| Secure cookies | `secure_cookies` | `FORGO_AUTH_SECURE_COOKIES` | true if the issuer is `https://` |
| Admin CORS origin | `cors_admin_origin` | `FORGO_AUTH_CORS_ADMIN_ORIGIN` | (same-origin only) |
| Trusted proxies | `trusted_proxies` | `FORGO_AUTH_TRUSTED_PROXIES` | `127.0.0.1, ::1` |

> **Dynamic authorization:** For applications that need role changes to propagate quickly (e.g. within minutes of an admin granting/revoking roles), set `access_token_ttl` to 300–900 (5–15 min). Each refresh token exchange re-evaluates the user's current roles from the store. Shorter TTLs mean faster propagation but more refresh calls.

Config can be hot-reloaded via `SIGHUP` or `POST /api/v1/config/reload`. The clients and domains in the file are for the store: see [Operations](operations.md#clients-and-domains-in-the-config-file).

### Email

Codes to log in with and links to verify an address are sent by the webhook or, without one, by the mail server. With neither they are written to the log, for development: **set one of them before others use the server**. A mail that can't be sent is said in the log.

### Limits

| Limit | |
|-------|---|
| Scopes per domain | 32 |
| Roles per domain | 16 |
| Links per domain | 8 |
| `allowed_scopes` of a client | 255 characters, with spaces between |
| Domains in a memory store | 128 |

What is over a limit is refused. For other compiler flags than the Makefile's, use `make EXTRA_CFLAGS=...`: `CFLAGS=...` replaces those that harden the binary.

## What a User May Do

A **domain** has scopes, and roles that each give some of them. A token has a scope only if

1. the client asks for it, and has it in its `allowed_scopes`,
2. the domain defines it, and
3. one of the user's roles in the domain gives it.

The scopes of OpenID Connect (`openid`, `profile`, `email`, `offline_access`) need none of a user's roles. The answer to a token request says which scopes there are. If none is left, the login is refused.

- **`default_role`** is the role of every user, besides those they were given. Without one, users have only what they were given.
- **`members_only`** lets in only users who were given a role in the domain.
- A domain **without roles** gives every user what the client may ask for and the domain defines.
- A domain **without scopes** gives none but those of OpenID Connect.
- A client **without a domain** can't be used to log in, nor by itself. Only older versions could make one: a warning at the start names them.
- A client that acts for itself (`client_credentials`) has those of its `allowed_scopes` that the domain defines.
- Each domain should have its own **`audience_url`**. Domains without one share the issuer as audience, and an API can't tell their tokens apart. A warning at the start says so.

Admins give a user a role in a domain: `POST /api/v1/users/:id/roles` with `{"role": "editor", "domain_id": "shop"}`. It counts at the next refresh, as does taking it away. Users can join a `discoverable` domain on their account page, which gives them its default role.

```json
{
  "domain_id": "shop",
  "default_role": "customer",
  "scopes": { "shop:read": "Read", "shop:write": "Write" },
  "roles": {
    "customer": { "scopes": ["shop:read"] },
    "editor": { "scopes": ["shop:read", "shop:write"] }
  }
}
```

## Key Rotation

Signing keys and the admin token are rotated while the server runs, the encryption key at a restart. All key management endpoints require `Authorization: Bearer <admin_token>`.

### Signing Key Rotation

The signing key ring holds up to 4 Ed25519 keys. One key is **active** (signs new tokens); others are **verify-only** (validate previously-issued tokens). JWKS publishes them all.

```bash
# 1. Rotate — new key becomes active, old key becomes verify-only
curl -X POST -H "Authorization: Bearer $ADMIN_TOKEN" \
  http://localhost:8080/api/v1/keys/signing/rotate

# 2. Wait at least access_token_ttl seconds for old tokens to expire

# 3. Retire the old key (use kid from GET /api/v1/keys)
curl -X POST -H "Authorization: Bearer $ADMIN_TOKEN" \
  http://localhost:8080/api/v1/keys/signing/OLD_KID/retire
```

**Several workers or servers:** the keys are kept in the directory `FORGO_AUTH_KEYRING_PATH`, which all of them share. Each looks there before it answers a request, so a change counts for all at once. Without that directory keys can't be rotated. It also decides over `--key`: that is only the first key to go in, and once retired it isn't used again.

### Encryption Key Rotation

Users' email addresses, authenticator secrets and recovery codes are encrypted with ChaCha20-Poly1305, with keys made from `FORGO_AUTH_ENCRYPTION_KEY`. To change it, make a backup, stop all servers that use the store, and start one with both keys:

```bash
export FORGO_AUTH_ENCRYPTION_KEY_OLD="$FORGO_AUTH_ENCRYPTION_KEY"
export FORGO_AUTH_ENCRYPTION_KEY="$(head -c 32 /dev/urandom | base64)"
```

It encrypts every record anew before it answers requests. If that is interrupted, start it again. Then remove `FORGO_AUTH_ENCRYPTION_KEY_OLD`, and start the other servers with the new key. Codes and links in emails that are on their way stop working, and admins log in again.

The store knows which key it belongs to: a server with another one, or without one, doesn't start.

### Admin Token Rotation

The admin token is a root credential changed via environment or config file, not via the API.

In the config file: replace it there, and reload with `SIGHUP` or `POST /api/v1/config/reload`. The old token remains valid for 60 seconds. In the environment: restart the server, as a running process keeps the environment it was started with.

Active admin dashboard sessions survive a token change because the session key is derived from the encryption key, not the admin token.

### Multi-Worker Coordination

Workers share the store and the keyring directory, and nothing else. A change made through one counts for all at once.

## Security Headers

All responses include the following headers:

| Header | Value |
|--------|-------|
| `Content-Security-Policy` | Only the server's own scripts and styles, and no frames around it |
| `X-Content-Type-Options` | `nosniff` |
| `X-Frame-Options` | `DENY` |
| `Cache-Control` | `no-store` |

When `secure_cookies` is enabled (`FORGO_AUTH_SECURE_COOKIES=1`):
- All session cookies include the `Secure` flag (browsers only send them over HTTPS)
- `Strict-Transport-Security: max-age=31536000; includeSubDomains` is added to all responses

**CORS:** Public OAuth endpoints (`/oauth/*`, `/.well-known/*`) return `Access-Control-Allow-Origin: *`. Admin routes (`/admin/*`, `/api/v1/*`) have no CORS header by default (same-origin only). Set `cors_admin_origin` to allow a specific external origin.

**Config file permissions:** The server warns at startup if the config file is readable by group/other (`chmod 600` recommended since it may contain `admin_token`).

**Requests from other sites:** what changes something with the browser's cookies must come from the server's own pages (`Sec-Fetch-Site` and `Origin`). `403` otherwise. The issuer has to be the URL that users see. `/oauth/token`, `/oauth/revoke` and `/oauth/device/code` take no cookies, and can be used by other sites' pages.

## Storage Backends

forgo-auth-server supports three storage backends, selected via `--store`, `FORGO_AUTH_STORE`, or the `"store"` config key:

- **Memory** (default) — fastest, single-process only, data lost on restart. No build flags needed.
- **SQLite** — `make SQLITE=1`. Persistent. Several workers or servers can share the file on one machine, but not over a network. Uses the bundled SQLite amalgamation (no external deps).
- **PostgreSQL** — `make POSTGRES=1`. Requires libpq. Best for production horizontal scaling.

```bash
# Memory (default)
./build/bin/forgo-auth-server --config forgo-auth.example.json

# SQLite
make SQLITE=1 forgo-auth-server
./build/bin/forgo-auth-server --store sqlite:forgo-auth.db

# PostgreSQL
make POSTGRES=1 forgo-auth-server
./build/bin/forgo-auth-server --store postgres://user:pass@localhost/forgo_auth

# Both backends compiled in
make SQLITE=1 POSTGRES=1
```

## Endpoints

| Method | Path | Description |
|--------|------|-------------|
| GET | `/.well-known/oauth-authorization-server` | RFC 8414 discovery |
| GET | `/.well-known/jwks.json` | JSON Web Key Set (Ed25519 OKP) |
| GET | `/oauth/authorize` | Authorization page |
| POST | `/oauth/authorize` | Approve authorization |
| POST | `/oauth/token` | Token endpoint (all grant types including refresh_token) |
| POST | `/oauth/revoke` | Token revocation (RFC 7009) |
| POST | `/oauth/introspect` | Token introspection (RFC 7662) |
| POST | `/oauth/device/code` | Device authorization |
| GET | `/oauth/device` | Page to enter a device's code, after login |
| POST | `/oauth/device` | Shows what the device asks for; with `answer=approve` or `answer=deny`, answers it |
| GET, POST | `/oauth/userinfo` | Who the user of a token is |
| GET | `/admin/` | Admin dashboard |
| GET | `/api/v1/health` | Liveness probe |
| GET | `/api/v1/ready` | Readiness probe |
| * | `/api/v1/clients[/:id]` | Client CRUD |
| * | `/api/v1/domains[/:id]` | Domain CRUD |
| * | `/api/v1/users/:id/roles[/:role]` | Roles of a user, each in a domain |
| * | `/api/v1/scopes[/:name]?domain_id=` | Scope CRUD |
| * | `/api/v1/roles[/:name]?domain_id=` | Role CRUD |
| POST | `/api/v1/config/reload` | Hot-reload config |
| GET | `/api/v1/keys` | Signing keys, and the ID of the encryption key |
| POST | `/api/v1/keys/signing/rotate` | Rotate signing key |
| POST | `/api/v1/keys/signing/:kid/retire` | Retire a verify-only signing key |

## What a Client May Do

- **`grant_types`**: only the grants listed. A client with none has `authorization_code`. Refresh tokens come with `authorization_code` and `device_code`.
- **`allowed_scopes`**: only the scopes listed. A client with none can ask for the OpenID Connect scopes and no others.
- **`redirect_uri`**: a login must name one that is registered, exactly.
- **Codes and refresh tokens work once.** Each refresh gives a new refresh token. If a used code or refresh token comes back, somebody has a copy: every refresh token of that login is revoked, and the user logs in again. A client that refreshes from several places at once has to take turns.
- **Access tokens end with their login**, where they are asked about: introspection and `userinfo` say so at once. A service that only checks the signature takes them until `exp`.
- **Token exchange** gives a token that ends no later than the one it was given.
- **Revoking** a refresh token ends its login. Only the client that a token was given to can revoke it, with its secret if it has one.

## Checking a Token

An access token has `"typ": "at+jwt"` in its header ([RFC 9068](https://datatracker.ietf.org/doc/html/rfc9068)). A service that takes tokens checks the signature, `iss`, `exp`, that `typ`, and that `aud` is its own domain's `audience_url`. An `id_token` has a different `typ` and gives no access. The Go library does all this.

## Grant Flow Examples

### Client Credentials (machine-to-machine)

```bash
curl -X POST http://localhost:8080/oauth/token \
  -d "grant_type=client_credentials&client_id=backend-service&client_secret=change-me-to-a-secure-secret&scope=api:read"
```

### Device Authorization (CLI tools, TVs, IoT)

```bash
# 1. Request a device code
curl -X POST http://localhost:8080/oauth/device/code \
  -d "client_id=cli-tool&scope=api:read"
# Response includes device_code, user_code, and verification_uri

# 2. User visits http://localhost:8080/oauth/device, logs in, enters the
#    user_code and approves

# 3. Poll for the token
curl -X POST http://localhost:8080/oauth/token \
  --data-urlencode "grant_type=urn:ietf:params:oauth:grant-type:device_code" \
  --data-urlencode "client_id=cli-tool" \
  --data-urlencode "device_code=<device_code from step 1>"
```

### Authorization Code + PKCE (web apps)

```bash
# 1. Send user to the authorization page
open "http://localhost:8080/oauth/authorize?client_id=web-app&redirect_uri=https://app.example.com/callback&response_type=code&scope=api:read&code_challenge=<S256_CHALLENGE>&code_challenge_method=S256"

# 2. After user approves, exchange the code from the callback URL
curl -X POST http://localhost:8080/oauth/token \
  -d "grant_type=authorization_code&client_id=web-app&code=<code>&redirect_uri=https://app.example.com/callback&code_verifier=<VERIFIER>"
```

### Token Revocation and Introspection

```bash
# Revoke a token (RFC 7009)
curl -X POST http://localhost:8080/oauth/revoke \
  -d "token=<access_token>&client_id=backend-service&client_secret=change-me-to-a-secure-secret"

# Introspect a token (RFC 7662)
curl -X POST http://localhost:8080/oauth/introspect \
  -H "Authorization: Bearer <admin_token>" \
  -d "token=<access_token>"
```

### Discovery and Keys

```bash
# OAuth 2.0 server metadata (RFC 8414)
curl http://localhost:8080/.well-known/oauth-authorization-server

# Public signing keys (JWKS) — Ed25519 OKP format
curl http://localhost:8080/.well-known/jwks.json
```

### Admin API

All admin API calls require the `Authorization: Bearer <admin_token>` header:

```bash
# List registered clients
curl -H "Authorization: Bearer $ADMIN_TOKEN" http://localhost:8080/api/v1/clients

# Register a new client
curl -X POST -H "Authorization: Bearer $ADMIN_TOKEN" \
  -H "Content-Type: application/json" \
  http://localhost:8080/api/v1/clients \
  -d '{"client_id":"my-app","domain_id":"shop","redirect_uri":"http://localhost:3000/callback"}'

# Delete a client
curl -X DELETE -H "Authorization: Bearer $ADMIN_TOKEN" \
  http://localhost:8080/api/v1/clients/my-app
```

## Pre-fork Concurrency

By default, forgo-auth-server runs as a single process. Use `--workers N` (or `FORGO_AUTH_WORKERS=N`) to spawn N worker processes that share the listening socket.

**How it works:**
- The parent process forks N children after binding the socket
- All workers call `accept()` on the shared socket; the kernel distributes connections
- The parent monitors children and restarts any that crash
- `SIGHUP` to the parent is forwarded to all workers for config reload
- `SIGTERM`/`SIGINT` triggers graceful shutdown of all workers

With the memory store there is one worker, as it can't be shared.

## Docker

```bash
docker build -f deploy/docker/Dockerfile -t forgo-auth-server .
docker run -p 127.0.0.1:8080:8080 forgo-auth-server
```

The image is `FROM scratch`, with a static binary: about 4 MB. It listens on `FORGO_AUTH_PORT`. The memory store is the default, so for anything that is to last see the [README](../README.md#docker).

## Kubernetes

See `deploy/k8s/` for deployment manifests. Key settings:

```yaml
env:
  - name: FORGO_AUTH_WORKERS
    value: "4"
resources:
  limits:
    memory: "256Mi"
```
