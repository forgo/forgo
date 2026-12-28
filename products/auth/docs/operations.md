# Operations & Troubleshooting Guide

This guide covers day-to-day operations, monitoring, backup procedures, scaling, and troubleshooting for forgo-auth-server.

## Startup Checklist

Before starting forgo-auth-server in production, verify the following:

### Required Configuration

| Item | How to set | Notes |
|------|-----------|-------|
| **Issuer URL** | `--issuer`, `FORGO_AUTH_ISSUER`, or `issuer` in config | Must be your public HTTPS URL (e.g. `https://auth.example.com`). Tokens embed this as the `iss` claim. |
| **Admin token** | `FORGO_AUTH_ADMIN_TOKEN`, or `admin_token` in config | At least 32 bytes of entropy. Generate with `head -c 32 /dev/urandom \| base64`. Without this, the admin API and dashboard are disabled. |
| **Listen address** | `--bind`, `FORGO_AUTH_BIND`, or `bind` in config | `127.0.0.1` if the proxy is on the same machine. All addresses if not set. |
| **Storage backend** | `--store`, `FORGO_AUTH_STORE`, or `store` in config | `memory` (default, data lost on restart), `sqlite:<path>`, or `postgres://...`. Production deployments should use SQLite or PostgreSQL. |
| **Config file permissions** | `chmod 600 /path/to/config.json` | The server warns at startup if the config file is group/other readable. The config may contain the admin token. |

### Signing Key

| Item | How to set | Notes |
|------|-----------|-------|
| **Signing key** | `--key`, `FORGO_AUTH_KEY`, or `privkey_path` in config | Ed25519 PEM file. If omitted, the server auto-generates a key (lost on restart unless `keyring_path` is set). |
| **Keyring path** | `FORGO_AUTH_KEYRING_PATH` or `keyring_path` in config | Directory for persisting signing keys across restarts. Required for key rotation and multi-worker coordination. |

### Encryption Key

| Item | How to set | Notes |
|------|-----------|-------|
| **Encryption key** | `FORGO_AUTH_ENCRYPTION_KEY` | 32 bytes in base64, to encrypt users' secrets. Generate with `head -c 32 /dev/urandom \| base64`. Back it up: without it that data can't be read. The server doesn't start without it, unless the store is memory. |

### TLS and Cookies

| Item | How to set | Notes |
|------|-----------|-------|
| **Reverse proxy** | External (nginx, Caddy, cloud LB) | forgo-auth does not terminate TLS. Always deploy behind a TLS-terminating proxy. |
| **Secure cookies** | `FORGO_AUTH_SECURE_COOKIES=1` or `secure_cookies: true` | Adds `Secure` flag to cookies and emits `Strict-Transport-Security` header. Always so with an `https://` issuer. |
| **Trusted proxies** | `FORGO_AUTH_TRUSTED_PROXIES` or `trusted_proxies` in config | Addresses or networks of your proxies, to tell clients apart for rate limiting and the audit log. Needed unless the proxy is on the same machine. |

### Storage Backend Selection

| Backend | Build command | URI format | Use case |
|---------|--------------|------------|----------|
| Memory | `make forgo-auth-server` | `memory` (default) | Development, testing. Single-process only, data lost on restart. |
| SQLite | `make SQLITE=1 forgo-auth-server` | `sqlite:/path/to/db` | Production on one machine, small to medium deployments. |
| PostgreSQL | `make POSTGRES=1 forgo-auth-server` | `postgres://user:pass@host/db` | Multi-replica production, horizontal scaling. |
| Both | `make SQLITE=1 POSTGRES=1` | Either URI format | Flexibility to choose at runtime. |

### Startup Verification

After starting the server, verify it is operational:

```bash
# Liveness check
curl -s http://localhost:8080/api/v1/health
# Expected: {"status":"ok"}

# Readiness check (verifies store is connected)
curl -s http://localhost:8080/api/v1/ready
# Expected: {"status":"ready"}

# Discovery document
curl -s http://localhost:8080/.well-known/oauth-authorization-server
# Expected: JSON with issuer, endpoints, supported grant types

# JWKS (signing keys published)
curl -s http://localhost:8080/.well-known/jwks.json
# Expected: {"keys":[...]} with at least one Ed25519 key
```

## Clients and Domains in the Config File

The store has the clients, domains, scopes and roles. The admin page and API change them there. The config file only says what to set up, and the server never writes it, so it can be read-only.

At each start and reload the server compares each entry of `clients` and `domains` in the file with what it took from it the last time:

| In the file | In the store |
|---|---|
| New or changed | Replaced by what the file says, also where an admin had changed it |
| As before | Stays as it is, also if an admin changed or deleted it |
| Gone | Deleted. A domain that has other clients stays, with a warning |

How the file is formatted doesn't matter. If anything in it isn't valid, nothing is changed: the server doesn't start, or a reload is refused with the reason.

## Health & Readiness Probes

forgo-auth-server exposes two unauthenticated health endpoints, designed for use with Kubernetes probes, load balancer health checks, and monitoring systems.

### GET /api/v1/health (Liveness)

Returns `200 OK` with `{"status":"ok"}` if the process is running and able to handle HTTP requests. This is a pure liveness check -- it does not verify backend connectivity.

**Use for:** Kubernetes `livenessProbe`, load balancer health checks.

**Failure mode:** If this endpoint stops responding, the process has crashed or is hung. Restart it.

### GET /api/v1/ready (Readiness)

Returns `200 OK` with `{"status":"ready"}` if the server is ready to accept traffic. It reads from the store. Returns `503 Service Unavailable` with `{"status":"not_ready","reason":"no store"}` if the store is not available.

**Use for:** Kubernetes `readinessProbe`, gradual rollout gates.

### Kubernetes Probe Configuration

The Helm chart and K8s manifests include recommended probe settings:

```yaml
livenessProbe:
  httpGet:
    path: /api/v1/health
    port: 8080
  initialDelaySeconds: 2
  periodSeconds: 10

readinessProbe:
  httpGet:
    path: /api/v1/ready
    port: 8080
  initialDelaySeconds: 1
  periodSeconds: 5
```

## Key Rotation Walkthrough

All key management endpoints require `Authorization: Bearer <admin_token>`.

### Signing Key Rotation

The signing key ring holds up to 4 Ed25519 keys. One key is **active** (signs new tokens); others are **verify-only** (validate previously-issued tokens). JWKS publishes them all.

**Step 1: Rotate the active key**

```bash
curl -X POST -H "Authorization: Bearer $ADMIN_TOKEN" \
  http://localhost:8080/api/v1/keys/signing/rotate
```

A new Ed25519 key is generated. It immediately becomes the active signing key. The previous active key is demoted to verify-only.

**Step 2: Wait for old tokens to expire**

Wait at least `access_token_ttl` seconds (default: 3600 = 1 hour) so that all tokens signed with the old key expire naturally. During this window, both keys are published in JWKS, so relying parties can verify tokens signed by either key.

**Step 3: Verify the key inventory**

```bash
curl -H "Authorization: Bearer $ADMIN_TOKEN" \
  http://localhost:8080/api/v1/keys
```

This returns the signing keys (active, verify-only), and the ID of the encryption key.

**Step 4: Retire the old key**

```bash
curl -X POST -H "Authorization: Bearer $ADMIN_TOKEN" \
  http://localhost:8080/api/v1/keys/signing/OLD_KID/retire
```

Replace `OLD_KID` with the key ID from step 3. The retired key is removed from JWKS, and its private part is deleted.

**Several workers or servers:** the keys are kept in the directory `FORGO_AUTH_KEYRING_PATH`, which all of them share. Each looks there before it answers a request, so a change counts for all at once. Without that directory keys can't be rotated. It also decides over `--key`: that is only the first key to go in, and once retired it isn't used again.

### Encryption Key Rotation

Users' email addresses, authenticator secrets and recovery codes are encrypted with ChaCha20-Poly1305, with keys made from `FORGO_AUTH_ENCRYPTION_KEY`. To change it, make a backup, stop all servers that use the store, and start one with both keys:

```bash
export FORGO_AUTH_ENCRYPTION_KEY_OLD="$FORGO_AUTH_ENCRYPTION_KEY"
export FORGO_AUTH_ENCRYPTION_KEY="$(head -c 32 /dev/urandom | base64)"
```

It encrypts every record anew before it answers requests. If that is interrupted, start it again. Then remove `FORGO_AUTH_ENCRYPTION_KEY_OLD`, and start the other servers with the new key. Codes and links in emails that are on their way stop working, and admins log in again.

The store knows which key it belongs to: a server with another one, or without one, doesn't start.

### Upgrading to a Version with Records in the Store

Make a backup, and stop all servers of the older version first: they can't use the store after the first start of this one.

- **Everybody logs in again.** Refresh tokens and sessions are kept as hashes now, and the old ones don't count.
- **Roles count.** In a domain that has roles, users get only the scopes that their roles give. Set a `default_role` for what every user may do, and give the others by hand. A domain without roles gives everybody its scopes.
- **Scopes must be defined.** A scope that the domain doesn't define is given to nobody. Domains of older versions may define none.
- **Clients need a domain.** Through one that has none, nobody can log in. A warning at the start names them.
- **Client secrets in an `Authorization: Basic` header** are form-decoded, as OAuth demands. If yours has a `%` or `+`, the client must encode it. Libraries do.
- **`default_role` of a client** has no effect. It belongs to the domain.
- **Roles that users were given** go to the domain that defines them. If that isn't certain, a warning at the start says so: give them again on the user's page.
- **The config file is only read.** Clients and domains in it replace those in the store at the first start. See [below](#clients-and-domains-in-the-config-file).
- Clients in the store that aren't in the file are named in a warning. They may have been removed from it earlier, which had no effect then.

### Upgrading from a Version before libsodium

The first start of this version encrypts all records anew: the older version's authentication tags weren't those of the standard, and records weren't bound to their user. **Make a backup, and stop all servers of the older version first.** They can't read the new records, and what they write would be lost. `FORGO_AUTH_ENCRYPTION_KEY` stays the same, and must now be set for any store but memory.

An email webhook now needs `FORGO_AUTH_EMAIL_WEBHOOK_SECRET`. Until now it was signed with the encryption key itself, so whoever runs the receiver has that key: change it as above.

### Admin Token Rotation

The admin token is a root credential. It cannot be rotated via the API (by design -- a compromised token cannot lock out the operator).

**If it is in the environment** (`FORGO_AUTH_ADMIN_TOKEN`), restart the server with the new one. A running process keeps the environment it was started with, so a reload changes nothing. The environment counts before the config file.

**If it is in the config file**, replace it there and reload:

```bash
# Via signal
kill -HUP <pid of the first process>

# Or via API, with the old token
curl -X POST -H "Authorization: Bearer $OLD_ADMIN_TOKEN" \
  http://localhost:8080/api/v1/config/reload
```

Either way, all workers take it. The old token remains valid for 60 seconds after the reload, allowing in-flight requests to complete. Active admin dashboard sessions are not affected because the session key is derived from the master encryption key, not the admin token.

## Backup Procedures

### Memory Backend

No backup is possible. Data exists only in process memory and is lost on restart. Use only for development and testing.

### SQLite Backend

```bash
./forgo-auth-server --store sqlite:/path/to/forgo-auth.db \
  --backup /backup/forgo-auth-$(date +%Y%m%d).db
```

This makes a whole copy while the server goes on, and ends. The container image has it too: `docker exec <container> /forgo-auth-server --backup /data/backup.db` takes the store from the container's environment. `sqlite3 /path/to/forgo-auth.db ".backup /backup/copy.db"` does the same.

**Don't copy `forgo-auth.db` alone while the server runs.** What was saved last is in `forgo-auth.db-wal` beside it, and would be missing. An atomic snapshot of the volume (ZFS, LVM, EBS) has both.

To restore, stop the server, put the copy in place of the database, and delete `forgo-auth.db-wal` and `forgo-auth.db-shm`.

**What to back up:**

- The SQLite database file (e.g. `forgo-auth.db`)
- The keyring directory (`FORGO_AUTH_KEYRING_PATH`) if key rotation is in use
- The encryption key (`FORGO_AUTH_ENCRYPTION_KEY`) -- store this separately and securely

### PostgreSQL Backend

Use standard PostgreSQL backup tools.

**Logical backup (pg_dump):**

```bash
pg_dump -Fc postgres://user:pass@host/forgo_auth > /backup/forgo-auth-$(date +%Y%m%d).dump
```

**Restore:**

```bash
pg_restore -d postgres://user:pass@host/forgo_auth /backup/forgo-auth-20250101.dump
```

**Continuous archiving:** For point-in-time recovery, configure PostgreSQL WAL archiving and use `pg_basebackup`.

**What to back up (in addition to the database):**

- The keyring directory (`FORGO_AUTH_KEYRING_PATH`) if key rotation is in use
- The encryption key (`FORGO_AUTH_ENCRYPTION_KEY`) -- store this separately and securely

## Scaling Guide

### Single Process (Default)

```bash
./build/bin/forgo-auth-server --config config.json
```

Handles requests sequentially on a single process. Suitable for development and low-traffic deployments. All storage backends work in this mode.

### Multi-Worker (Single Node)

```bash
./build/bin/forgo-auth-server --config config.json --workers 4
```

Or via environment variable: `FORGO_AUTH_WORKERS=4`

The pre-fork model spawns N worker processes that share the listening socket. The kernel distributes connections across workers. The parent process monitors workers and automatically restarts any that crash.

**Resource planning:** Each worker uses approximately 16 MiB of memory. A 4-worker deployment needs ~64 MiB total.

**Maximum workers:** 64 (compile-time limit).

**Stores:** SQLite and PostgreSQL work with several workers. The memory store can't be shared, so there is one worker then.

### Multi-Replica (Horizontal Scaling)

For multiple server instances (e.g. Kubernetes pods), you must use a shared storage backend:

| Backend | Multi-replica support |
|---------|----------------------|
| Memory | Not supported -- each replica has independent state |
| SQLite | Only on one machine, such as two containers with the same local volume. **Not on a network volume** (NFS, EFS, ReadWriteMany): SQLite's locks and shared memory don't work there, and the database gets damaged. |
| PostgreSQL | Recommended. All replicas connect to the same database server. |

**Kubernetes HPA example** (from Helm values):

```yaml
autoscaling:
  enabled: true
  minReplicas: 1
  maxReplicas: 10
  targetCPUUtilizationPercentage: 80
```

**Signing key coordination:** When scaling across replicas, set `FORGO_AUTH_KEYRING_PATH` to a shared persistent volume so all replicas use the same signing keys. Alternatively, distribute a fixed PEM key file via a Kubernetes Secret.

**The same config file:** The store remembers what the config file said last. While two versions of the file are in use, as in a rolling update, each server that starts sets up the clients and domains of its own file, and removes those that only the other has. So change clients and domains with the admin API, or finish the rollout before you rely on them.

**Shared store:** All replicas use one PostgreSQL store. Login codes, refresh tokens and lockouts are kept there, so any replica can answer any request and what may be used once is used once.

## Log Format & Interpretation

forgo-auth-server logs exclusively to stderr. All log output is plain text, designed for easy piping to log aggregators.

### Startup Banner

On startup, the server prints a configuration summary:

```
  forgo v1.0.0
  OAuth 2.0 Authorization Server

  issuer         https://auth.example.com
  port           8080
  store          sqlite:/data/forgo-auth.db
  algorithm      EdDSA (Ed25519)
  key            /etc/forgo-auth/signing-key.pem
  encryption     from env
  admin          enabled
  workers        4
  keyring        /data/keyring

  Listening on port 8080 ... (Ctrl-C to stop)
```

### Request Logging

Each request is logged as it is processed:

```
  GET /.well-known/oauth-authorization-server
  POST /oauth/token
  GET /api/v1/clients
```

Queries, invite codes and session IDs are left out:

```
  GET /login?[redacted]
  GET /invite/[redacted]
```

### Worker Messages

In multi-worker mode, the parent process logs worker lifecycle events:

```
  Worker 0 started (pid 12345)
  Worker 1 started (pid 12346)
  Worker 2 started (pid 12347)
  Worker 3 started (pid 12348)
```

If a worker crashes, the parent logs the restart:

```
  Worker 2 (pid 12347) exited (status 1), restarting
```

### Configuration Reload

```
  SIGHUP: config reload ok
  SIGHUP: forwarded to 4 workers
```

Or on failure:

```
  SIGHUP: config reload failed
```

### Startup Warnings

```
forgo: warning: domain 'shop' has roles but no default_role: users who weren't given a role get none of its scopes
forgo: warning: the store is in memory: users, clients and logins are gone when the server stops. Set FORGO_AUTH_STORE
forgo_auth_config: warning: top-level "scopes"/"roles" ignored — only "domains" scopes/roles are used
forgo_auth_config: warning: config file readable by group/other (chmod 600 recommended)
```

### Shutdown

```
Shutting down...
```

Or in multi-worker mode:

```
Supervisor shutting down...
```

### Keyring

Nothing is said when it is read. If a file of it can't be used, the reason is:

```
forgo: keyring: /data/keyring/key-1a2b3c4d5e6f7a8b.pem can't be read
```

A server doesn't start then. One that runs keeps the keys it has, and tries again.

## Common Failure Modes and Remediation

### Port Already in Use

**Symptom:** Server exits immediately with:

```
bind: Address already in use
```

**Cause:** Another process is listening on the configured port (default 8080).

**Fix:**

```bash
# Find the process using the port
lsof -i :8080

# Either stop the other process or use a different port
./build/bin/forgo-auth-server --port 8081
```

### Invalid or Missing Config File

**Symptom:**

```
Failed to load config file.
```

**Cause:** The `--config` path does not exist, is not readable, or contains invalid JSON.

**Fix:** Verify the file exists and is valid JSON:

```bash
# Check the file exists
ls -la /path/to/config.json

# Validate JSON
python3 -m json.tool < /path/to/config.json
```

### Unknown Storage Backend URI

**Symptom:**

```
Unknown store: redis...
Supported: memory, sqlite:<path>, postgres://...
```

**Cause:** The store URI scheme is not recognized, or the binary was not compiled with the required backend.

**Fix:** Check the URI format and ensure the binary was built with the correct flags:

```bash
# For SQLite
make SQLITE=1 forgo-auth-server

# For PostgreSQL
make POSTGRES=1 forgo-auth-server
```

### Storage Backend Initialization Failure

**Symptom:**

```
Failed to create storage backend.
```

**Cause:** SQLite cannot open/create the database file (permissions, missing directory), or PostgreSQL cannot connect (wrong credentials, host unreachable, database does not exist).

**Fix:**

- **SQLite:** Ensure the directory exists and the server process has write permission. Check disk space.
- **PostgreSQL:** Verify the connection string, ensure the database exists (`createdb forgo_auth`), and check network connectivity.

### OAuth Server Initialization Failure

**Symptom:**

```
Failed to initialize OAuth server.
```

**Cause:** The signing key PEM file is invalid, unreadable, or not an Ed25519 key.

**Fix:** If using `--key`, verify the PEM file:

```bash
# Check the file exists and is readable
ls -la /path/to/signing-key.pem

# Verify it contains an Ed25519 key
head -1 /path/to/signing-key.pem
# Expected: -----BEGIN PRIVATE KEY-----
```

If the key file is corrupt, remove the `--key` flag to let the server auto-generate a key, then set up `FORGO_AUTH_KEYRING_PATH` for persistence.

### Worker Crash and Recovery

**Symptom:** In multi-worker mode, a worker process crashes:

```
  Worker 2 (pid 12347) exited (status 1), restarting
```

**Cause:** A request triggered a crash in the worker (segfault, assertion failure, etc.).

**Impact:** The parent process automatically restarts the crashed worker. Other workers continue serving requests. No manual intervention is needed for transient crashes.

**Investigation:** If workers crash repeatedly, check for:

- Memory exhaustion (increase memory limits)
- Corrupt storage (run SQLite integrity check: `sqlite3 db.sqlite "PRAGMA integrity_check"`)
- Bug in request handling (check logs for the last request before the crash)

### Socket Errors

**Symptom:**

```
socket: ...
listen: ...
accept: ...
poll: ...
```

**Cause:** System-level socket errors (file descriptor limit reached, network interface issues).

**Fix:**

- Check the file descriptor limit: `ulimit -n`
- Increase if needed: `ulimit -n 65536`
- For Docker, set `--ulimit nofile=65536:65536`

### Rate Limiting (429 Too Many Requests)

**Symptom:** Clients receive `429 Too Many Requests` with `{"error":"too_many_requests"}`.

**Cause:** A single IP exceeded 100 requests within a 60-second window. Scripts and styles under `/static/` don't count.

**Note:** Requests made directly from the same machine are exempt. If all your users are limited together, the server sees only your proxy: add it to `trusted_proxies`.

**Fix:** If the rate limit is too restrictive for legitimate traffic, reduce the number of requests per client or deploy additional replicas behind a load balancer. The rate limit is per-worker per-IP, not global.

### The Server Doesn't Start Because of Its Encryption Key

**Symptom:** one of these, and the server ends:

```
forgo: ERROR: FORGO_AUTH_ENCRYPTION_KEY isn't set: ...
forgo: ERROR: the store is encrypted with another key than FORGO_AUTH_ENCRYPTION_KEY...
forgo: ERROR: FORGO_AUTH_ENCRYPTION_KEY opens none of the store's records: ...
```

**Cause:** A store that lasts belongs to one encryption key. With another, users could no longer log in, and new records would be mixed with ones that can't be read.

**Fix:** Give the store's own key. For a new store, make one with `head -c 32 /dev/urandom | base64` and back it up. If the key is lost, so are the email addresses, authenticator secrets and recovery codes: a new store is needed.

If an earlier version ran without a key, it made a new one at each start. What it encrypted can't be read by anyone any more.

## Monitoring Recommendations

### Key Metrics to Watch

| Metric | Source | Threshold | Action |
|--------|--------|-----------|--------|
| Health probe | `GET /api/v1/health` | Non-200 response | Restart the process |
| Readiness probe | `GET /api/v1/ready` | 503 response | Check storage backend connectivity |
| Token endpoint error rate | Reverse proxy logs (5xx on `/oauth/token`; 503 is the store failing) | > 1% of requests | Investigate storage issues or misconfigurations |
| 429 rate limit responses | Reverse proxy logs | Sustained spike | Possible brute-force attack; review IP sources |
| Worker restarts | stderr logs matching `exited.*restarting` | > 1 per hour | Investigate crash cause |
| Disk usage (SQLite) | OS metrics | > 80% volume capacity | Expired codes, tokens and sessions are deleted by the server. Audit events aren't: archive old ones |
| PostgreSQL connections | Database metrics | Near `max_connections` | Increase pool size or add replicas |

### Alerting Thresholds

**Critical (page immediately):**

- Health probe returns non-200 for > 30 seconds
- Readiness probe returns 503 for > 60 seconds
- All workers crash within a 5-minute window

**Warning (investigate within hours):**

- Token endpoint 5xx rate exceeds 1%
- Sustained rate-limit (429) responses from a single IP
- Worker crash-restart more than once per hour
- Disk usage above 80%
- "opens with no key given" warnings at the start

### Audit Log

forgo-auth-server writes audit events to the store for security-relevant actions. Query them via the admin API:

```bash
# List recent audit events
curl -H "Authorization: Bearer $ADMIN_TOKEN" \
  "http://localhost:8080/api/v1/logs?limit=50"

# Filter by event type
curl -H "Authorization: Bearer $ADMIN_TOKEN" \
  "http://localhost:8080/api/v1/logs?type=user.login.failed&limit=50"
```

Audit events include: event type, actor ID, actor type, target ID, client IP, detail text, severity (0=info, 1=warning, 2=critical), and timestamp.

The admin dashboard also provides a real-time audit event stream via Server-Sent Events.

## Security Hardening Checklist

### Pre-Deployment

- [ ] **Config file permissions**: `chmod 600` on config file (contains admin token, client secrets)
- [ ] **Strong admin token**: At least 32 bytes of entropy (`head -c 32 /dev/urandom | base64`)
- [ ] **Persistent encryption key**: Set `FORGO_AUTH_ENCRYPTION_KEY` and back it up securely
- [ ] **Issuer**: Set `FORGO_AUTH_ISSUER` to the `https://` URL users see. Cookies are then sent by https only
- [ ] **Trusted proxies**: Set `FORGO_AUTH_TRUSTED_PROXIES` to your proxy or ingress network, unless it runs on the same machine
- [ ] **Persistent keyring**: Set `FORGO_AUTH_KEYRING_PATH` to a durable volume

### TLS Termination

forgo-auth does not terminate TLS by design. TLS is the operator's responsibility.

- [ ] Deploy behind a TLS-terminating reverse proxy (nginx, Caddy, cloud LB)
- [ ] Enforce TLS 1.2+ with strong cipher suites
- [ ] Configure OCSP stapling
- [ ] Automate certificate renewal (Let's Encrypt / ACME)

### Network Isolation

- [ ] Bind forgo-auth to `127.0.0.1` or a private interface with `--bind`; never expose port 8080 directly
- [ ] Place admin API routes (`/admin/*`, `/api/v1/*`) behind network-level access controls or restrict to internal networks
- [ ] Use Kubernetes NetworkPolicy or security groups to restrict ingress to the proxy only
- [ ] Set `cors_admin_origin` only if the admin dashboard is accessed from a different origin (leave empty for same-origin)

### Container Security

The Docker image is built `FROM scratch` with security defaults:

- [ ] `readOnlyRootFilesystem: true`
- [ ] `runAsNonRoot: true` (UID 65534 / nobody)
- [ ] `allowPrivilegeEscalation: false`
- [ ] All capabilities dropped (`drop: ALL`)

If using SQLite, enable `persistence.enabled` in Helm values for a writable `/data` volume.

### Token Lifetimes

- [ ] Set short access token TTL for fast role propagation: 300-900 seconds (5-15 min)
- [ ] Refresh token TTL: default 30 days is reasonable for most use cases
- [ ] Auth code TTL: default 600 seconds (10 min) -- shorten if users complete authorization quickly
- [ ] Device code TTL: default 1800 seconds (30 min)

### Key Rotation Schedule

- [ ] Rotate signing keys every 90 days
- [ ] Retire old signing keys only after `access_token_ttl` has elapsed since rotation
- [ ] Rotate admin token when personnel with access change

### Ongoing Operations

- [ ] Monitor health and readiness probes
- [ ] Review audit logs regularly for anomalous activity (failed logins, admin actions)
- [ ] Keep forgo-auth updated to the latest release for security fixes
- [ ] Test backup restoration periodically
- [ ] Verify JWKS is reachable from all relying parties after key rotation

## Configuration Priority

forgo-auth-server loads settings from multiple sources with the following priority (highest first):

```
CLI arguments > Environment variables > Config file > Compiled defaults
```

Names and values are checked: an unknown setting in the file, `"15m"` for a number of seconds, or `maybe` for yes or no stop the start. Names that begin with `_` are comments. In the environment, yes is `1`, `true`, `yes` or `on`, and no is `0`, `false`, `no` or `off`.

Hot-reload (via `SIGHUP` or `POST /api/v1/config/reload`) reads the config file again, with the same checks as a start. If anything is wrong, nothing changes, and the log says why. Token lifetimes, the admin token, email, registration and trusted proxies count at once. The issuer, addresses, port, store, keys and cookie settings need a restart, and so do environment variables.
