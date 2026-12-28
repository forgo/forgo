<p align="center">
  <strong>forgo-auth</strong><br>
  <sub>A complete OAuth 2.0 + user identity server in C. One static binary. ~3 MB.</sub>
</p>

<p align="center">
  <a href="#quick-start">Quick Start</a> &middot;
  <a href="#features">Features</a> &middot;
  <a href="#architecture">Architecture</a> &middot;
  <a href="docs/forgo-auth-server.md">Reference</a> &middot;
  <a href="docs/development.md">Contributing</a>
</p>

---

## Why forgo-auth?

Most auth servers ship as multi-hundred-megabyte Java/.NET/Go services that require runtimes, ORMs, and sprawling dependency trees.

**forgo-auth** is the opposite:

| | forgo-auth | Typical auth server |
|---|---|---|
| Binary size | **~3 MB** (static, `FROM scratch`) | 50–500 MB |
| Runtime memory | **16 MB** per worker | 512 MB – 2 GB |
| Dependencies | **libsodium**, linked in | OpenSSL, runtime, ORM, ... |
| Startup time | **< 10 ms** | 5–30 s |
| Language | C11 | Java, Go, .NET |

The cryptography is [libsodium](https://doc.libsodium.org)'s, which is widely used and reviewed. Only TOTP and the SHA-1 it needs are implemented here. The entire server compiles to a single static binary that runs on a `scratch` Docker image.

If you want an auth server that starts in milliseconds, runs anywhere a C compiler does, and gets out of your way — forgo-auth is for you.

---

## Quick Start

```bash
make
./build/bin/forgo-auth-server --dev
```

The server is running at **http://localhost:8080**. Open the admin dashboard at [http://localhost:8080/admin/](http://localhost:8080/admin/) and log in with `dev-token` (printed in the startup banner).

`--dev` uses an in-memory store, a `http://localhost:8080` issuer, and a fixed `dev-token` admin token — no config file required. Data is cleared on restart. **Not for production.** See [Configuration](#configuration) for production setup.

### Install

```bash
# One-liner (downloads pre-built binaries or builds from source)
curl -fsSL https://raw.githubusercontent.com/forgo/forgo/main/products/auth/install.sh | sh

# Or build and install locally
make install PREFIX=~/.local/bin
```

### With Docker

```bash
make docker
docker run -p 127.0.0.1:8080:8080 -e FORGO_AUTH_ADMIN_TOKEN="$(head -c 32 /dev/urandom | base64)" forgo-auth-server
```

The image is built `FROM scratch` — just the server + CLI, nothing else (~3 MB). It runs as an unprivileged user.

### Bootstrap a full demo

```bash
make demo
```

This builds the server, seeds example clients/scopes/roles, starts the server, and launches a Python demo app that walks through the authorization code + PKCE flow end-to-end.

---

## Features

### OAuth 2.0 Grants

| Grant | RFC | Description |
|-------|-----|-------------|
| Authorization Code + PKCE | [7636](https://datatracker.ietf.org/doc/html/rfc7636) | Browser-based apps (S256 enforced) |
| Client Credentials | [6749 &sect;4.4](https://datatracker.ietf.org/doc/html/rfc6749#section-4.4) | Machine-to-machine |
| Device Authorization | [8628](https://datatracker.ietf.org/doc/html/rfc8628) | CLI tools, IoT, TVs |
| Token Exchange | [8693](https://datatracker.ietf.org/doc/html/rfc8693) | Service-to-service delegation |
| Refresh Token | [6749 &sect;6](https://datatracker.ietf.org/doc/html/rfc6749#section-6) | Long-lived sessions |

### User Identity & Authentication

forgo-auth is not just an OAuth token issuer — it manages the full user lifecycle:

| Feature | Detail |
|---------|--------|
| User registration | Self-signup with admin approval workflow |
| Roles | Per domain: they say which scopes a user gets |
| Invitation system | Links that work once, with a username reserved if you like |
| TOTP two-factor auth | [RFC 6238](https://datatracker.ietf.org/doc/html/rfc6238) with QR code enrollment and replay protection |
| Recovery codes | 10 single-use backup codes, generated at TOTP enrollment |
| Browser sessions | Cookies that only the browser and a hash in the store know. Each shows its IP address and browser, and can be ended |
| User state machine | PENDING &rarr; ACTIVE &rarr; DISABLED lifecycle with admin controls |
| Account self-service | Email verification, email change, TOTP setup, account deletion |
| Disable & appeal | Disabled users can submit appeals; admins review via dashboard |
| Real-time SSE | Admin dashboard receives live user/session events; disabled users get kicked instantly |

See [docs/user-state-machine.md](docs/user-state-machine.md) for the full state diagram and transition rules.

### Security

| Feature | Detail |
|---------|--------|
| EdDSA (Ed25519) JWT signing | [RFC 8037](https://datatracker.ietf.org/doc/html/rfc8037) — faster and smaller than RSA |
| ChaCha20-Poly1305 encryption | Email, TOTP secrets, and recovery codes encrypted at rest |
| Token revocation | [RFC 7009](https://datatracker.ietf.org/doc/html/rfc7009) |
| Token introspection | [RFC 7662](https://datatracker.ietf.org/doc/html/rfc7662) |
| Server metadata discovery | [RFC 8414](https://datatracker.ietf.org/doc/html/rfc8414) |
| PKCE required | S256 only — no plain |
| Constant-time secret comparison | Timing-attack resistant |
| Secure memory wipe | Sensitive data cleared after use |
| Random values | From the operating system, by way of libsodium |
| Audit logging | Append-only events with actor, target, IP, User-Agent, severity |

### Compliance

forgo-auth is designed with regulatory and industry audit requirements in mind:

| Standard | Scope | Implementation |
|----------|-------|----------------|
| [NIST SP 800-63B](https://pages.nist.gov/800-63-3/sp800-63b.html) | Authentication & session management | Session records (IP, browser), TOTP replay guard, session revocation |
| [NIST SP 800-53 AU-3](https://csf.tools/reference/nist-sp-800-53/r5/au/au-3/) | Audit record content | Structured audit events with actor, target, IP, detail, severity |
| [SOC 2 CC6.1 / CC7.2](https://www.aicpa-cima.com/topic/audit-assurance/audit-and-assurance-greater-than-soc-2) | Logical access & system monitoring | Session context (IP, device), admin audit trail, real-time SSE |
| [PCI DSS 10.2 / 10.3](https://www.pcisecuritystandards.org/) | Audit trail requirements | Event logging with origination, identity, timestamp, outcome |
| [OWASP Session Management](https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html) | Session security best practices | Random IDs kept as hashes, per-session revoke, TOTP one-time enforcement |
| [RFC 6238 &sect;5.2](https://datatracker.ietf.org/doc/html/rfc6238) | TOTP replay protection | Matched-step tracking rejects reused codes at the crypto layer |

Tests that verify compliance requirements are annotated with the relevant standard (e.g., `/* NIST 800-63B §7.1 */`).

### Storage Backends

| Backend | Flag | Use Case |
|---------|------|----------|
| In-memory | *(default)* | Development, testing, ephemeral |
| SQLite | `SQLITE=1` | Persistent, on one machine |
| PostgreSQL | `POSTGRES=1` | Production multi-node |

Switch backends at build time and via the `--store` flag at runtime:

```bash
make SQLITE=1
./build/bin/forgo-auth-server --store sqlite:/var/lib/forgo/data.db
```

### Operations

- **Pre-fork worker model** — `--workers N` for multi-process concurrency
- **Hot-reload** — `kill -HUP <pid>` to reload config without downtime
- **Health checks** — `/api/v1/health` (liveness) and `/api/v1/ready` (readiness)
- **Admin dashboard** — web UI for managing clients, scopes, roles, users, sessions, and audit logs
- **CLI** (`forgo-auth`) — scriptable admin, device flow, and JWT inspection in one binary
- **Rate limiting** — 100 requests a minute for each client address, also behind a proxy named in `trusted_proxies`
- **Database schema** — created at startup, and updated in place
- **Backups** — `--backup FILE` copies a SQLite database whole while the server runs
- **CI/CD** — GitHub Actions with gcc/clang matrix, Docker, and binary releases

---

## Architecture

```
products/auth/
├── libs/
│   ├── forgo_auth_util/       # Constant-time compare, text and address checks
│   ├── forgo_crypto/          # libsodium, TOTP, key files
│   ├── forgo_json/            # JSON parser
│   ├── forgo_base64url/       # Base64url encoding/decoding
│   ├── forgo_auth_config/     # JSON config + env var overrides + hot-reload
│   ├── forgo_auth_store/      # Pluggable vtable: memory / SQLite / PostgreSQL
│   ├── forgo_auth_oauth/      # HTTP-agnostic OAuth 2.0 core
│   ├── forgo_auth_admin/      # Admin REST API logic (domain-scoped)
│   ├── forgo_auth_records/    # Clients and domains as JSON: for the API and the config file
│   ├── forgo_auth_vault/      # Encrypts users' secrets
│   ├── forgo_auth_keyring/    # Signing keys, shared by all workers
│   ├── forgo_http/            # Routing, responses, cookies
│   ├── forgo_http_server/     # Connections and request parsing
│   ├── forgo_tpl/             # HTML templates
│   ├── forgo_auth_email/      # Email verification and notification
│   └── forgo_qr/              # QR code encoder (terminal UTF-8 output)
├── tools/
│   ├── forgo_auth_server/     # The server (HTTP + embedded web assets)
│   ├── forgo_auth_cli/        # Unified CLI (admin + device flow + JWT decode)
│   └── embed/                 # Build tool: embed files as C arrays
├── sdk/
│   └── go/forgoverify/        # Go SDK: JWKS + Ed25519 JWT verification
├── tests/
│   ├── unit/                  # Unit tests (crypto, store, oauth, admin, qr, ...)
│   ├── run_tests.sh           # Integration smoke tests (curl-based)
│   ├── e2e.sh                 # End-to-end flow tests
│   ├── test_*.py              # Attacks, races, keys, records, against live workers
│   ├── test_horizontal.sh     # 2-replica horizontal scaling (SQLite)
│   └── test_horizontal_postgres.sh
├── migrations/                # Versioned SQL migrations (SQLite + PostgreSQL)
│   └── ...                    # The server doesn't need them
├── examples/
│   ├── demo-app/              # Python demo client (auth code + PKCE)
│   └── reverse-proxy/         # nginx + Caddy TLS termination configs
├── deploy/
│   ├── docker/                # Multi-stage Dockerfile (Alpine → scratch, ~3 MB)
│   ├── k8s/                   # Raw Kubernetes manifests
│   ├── helm/forgo/            # Official Helm chart
│   └── terraform/
│       ├── aws-ecs/           # AWS ECS Fargate + ALB
│       ├── digitalocean-app-platform/  # DigitalOcean App Platform (~$5/mo)
│       └── digitalocean-k8s/  # DigitalOcean DOKS + optional PostgreSQL
├── scripts/
│   ├── seed.sh                # Seed example domains, scopes, roles, clients
│   ├── demo.sh                # Build + start + seed + launch demo app
│   └── k8s-testbed.sh         # Local K8s testbed (kind/k3d)
├── completions/               # Bash + Zsh completions
├── third_party/sqlite/        # Vendored SQLite amalgamation
├── install.sh                 # One-line installer (download or build from source)
├── Makefile                   # Top-level build orchestration
├── docker-compose.yml         # Dev / HA / PostgreSQL profiles
└── forgo-auth.example.json    # Example configuration
```

Each library is self-contained with a clean header (`include/`) and implementation (`src/`). Libraries use a vtable pattern for pluggable backends. The OAuth core is HTTP-agnostic — it takes structs in and returns structs out — so you can embed it in any server framework.

### Dependency Graph

```
forgo_auth_util ──┐
forgo_json ───────┤
forgo_base64url ──┤
forgo_crypto ─────┤
                  ├── forgo_auth_config ─┐
                  ├── forgo_auth_store   ├── forgo_auth_oauth ── forgo_auth_keyring
                  ├── forgo_auth_vault   │                  └── forgo_auth_admin
                  ├── forgo_auth_email   │
                  └── forgo_qr           │  (standalone)
```

All arrows point down. No circular dependencies. Each library compiles to a static archive (`.a`). `forgo_qr` is fully standalone — zero dependencies.

---

## Building

### Prerequisites

A C11 compiler (`gcc` or `clang`), `make`, and libsodium:

```bash
brew install libsodium pkg-config             # macOS
apt install libsodium-dev pkg-config          # Debian, Ubuntu
apk add libsodium-dev libsodium-static pkgconf  # Alpine
```

The first build downloads the pages' components, a pinned release of [forgo-ui](https://github.com/forgo/forgo-ui), and checks them. Without a network, give it the file: `FORGO_UI_TGZ=forgo-ui-0.4.0-rc.2.tgz make`. The finished server serves them itself.

```bash
make                    # Release build (all libraries + tools)
make debug              # Debug build with AddressSanitizer
make SQLITE=1           # Enable SQLite backend
make POSTGRES=1         # Enable PostgreSQL backend
make clean              # Remove all build artifacts
```

### Build Flags

| Flag | Effect |
|------|--------|
| `SQLITE=1` | Link SQLite (bundled, no install needed) |
| `POSTGRES=1` | Link libpq (must be installed) |
| `SQLITE=1 POSTGRES=1` | Both backends available |

---

## Configuration

For production, build with a store that lasts, copy `forgo-auth.example.json`, replace the placeholder fields, and run without `--dev`:

```bash
make SQLITE=1

# 1. Make these once, and keep a copy: without the encryption key the data in
#    the store can't be read
export FORGO_AUTH_ADMIN_TOKEN=$(head -c 32 /dev/urandom | base64)
export FORGO_AUTH_ENCRYPTION_KEY=$(head -c 32 /dev/urandom | base64)

# 2. Set the issuer to the https:// URL that users see, and your own domains and
#    clients. Delete admin_token: it comes from the environment
cp forgo-auth.example.json forgo-auth.json
chmod 600 forgo-auth.json

# 3. Where the data and the signing keys are kept: only for the server's user
sudo install -d -m 700 -o "$(id -un)" /var/lib/forgo
export FORGO_AUTH_STORE=sqlite:/var/lib/forgo/forgo.db
export FORGO_AUTH_KEYRING_PATH=/var/lib/forgo/keyring

# 4. Run, behind a proxy on this machine that does HTTPS
./build/bin/forgo-auth-server --config forgo-auth.json --bind 127.0.0.1

# Priority: CLI args > env vars > config file > --dev defaults > compiled defaults
```

The [operations guide](docs/operations.md) has backups, upgrades and what to check.

The server **refuses to start** if `admin_token` looks like a placeholder (`change-me-...`, `your-token-here`, `REPLACE_ME`, etc.) and the issuer is non-localhost — preventing the example config from being shipped to production unedited. Use `--dev` for local work, or set a real admin token.

See [`forgo-auth.example.json`](forgo-auth.example.json) for all options.

### Domains

forgo-auth uses a **domain** model for multi-tenant configuration. Each domain defines its own scopes, roles, and audience URL. Clients belong to a domain, and tokens are audience-bound.

```json
{
  "domains": [{
    "domain_id": "shop",
    "display_name": "Shop",
    "audience_url": "https://api.shop.example.com",
    "default_role": "customer",
    "scopes": { "shop:read": "Read access", "shop:write": "Write access" },
    "roles": {
      "customer": { "scopes": ["shop:read"] },
      "editor": { "scopes": ["shop:read", "shop:write"] }
    },
    "client_ids": ["shop-ios"]
  }],
  "clients": [{
    "client_id": "shop-ios",
    "domain_id": "shop",
    "redirect_uri": "com.example.shop:/callback",
    "allowed_scopes": ["openid", "shop:read", "shop:write"]
  }]
}
```

Users get the scopes that their roles give: here `shop:read`, and `shop:write` once an admin makes them an editor. The file only sets domains and clients up. What is changed on the admin page is in the store, and the server never writes the file: see [the reference](docs/forgo-auth-server.md#what-a-user-may-do).

OIDC protocol scopes (`openid`, `profile`, `email`, `offline_access`) are always valid without being configured in a domain.

### Key Environment Variables

| Variable | Default | Description |
|----------|---------|-------------|
| `FORGO_AUTH_PORT` | `8080` | Listen port |
| `FORGO_AUTH_BIND` | *(all)* | Address to listen on |
| `FORGO_AUTH_ISSUER` | `http://localhost:<port>` | Issuer URL for JWTs |
| `FORGO_AUTH_ADMIN_TOKEN` | *(none)* | Bearer token for admin API |
| `FORGO_AUTH_WORKERS` | `1` | Pre-fork worker count |
| `FORGO_AUTH_STORE` | `memory` | Storage URI (`sqlite:PATH`, `postgres://...`) |
| `FORGO_AUTH_ACCESS_TTL` | `3600` | Access token lifetime (seconds) |
| `FORGO_AUTH_REFRESH_TTL` | `2592000` | Refresh token lifetime (30 days) |
| `FORGO_AUTH_ENCRYPTION_KEY` | *(none)* | 32 bytes in base64: encrypts users' secrets. Needed for any store but memory |
| `FORGO_AUTH_ENCRYPTION_KEY_OLD` | *(none)* | The key until now, to change it |
| `FORGO_AUTH_EMAIL_WEBHOOK_SECRET` | *(none)* | Signs what is sent to `email_webhook` |
| `FORGO_AUTH_KEYRING_PATH` | *(none)* | Directory for the signing keys, to keep and rotate them |
| `FORGO_AUTH_KEY_PEM` | *(none)* | The signing key itself, in PEM, where there are no files |

---

## Testing

```bash
make test                         # Unit + integration (memory backend)
make test-unit                    # Unit tests
make test-integration             # Curl-based smoke tests against live server
make test-e2e                     # End-to-end flow tests (all OAuth grants)
make test-single-use test-attacks test-keys test-records test-logins  # Races, attacks, keys, roles
make SQLITE=1 test                # Full suite with SQLite
make SQLITE=1 test-horizontal     # 2-replica horizontal scaling
make test-horizontal-postgres     # 2-replica with PostgreSQL
```

---

## Deployment

### Docker

| Command | Image | Size |
|---------|---------|------------|
| `make docker` | `forgo-auth-server`: memory, SQLite | ~3 MB |
| `make docker-postgres` | `forgo-auth-server:postgres`: also PostgreSQL | ~11 MB |

```bash
# SQLite only (default)
make docker
docker run -p 127.0.0.1:8080:8080 forgo-auth-server

# Make these once, and keep them: they belong to the store
ADMIN_TOKEN=$(head -c 32 /dev/urandom | base64)
ENCRYPTION_KEY=$(head -c 32 /dev/urandom | base64)
SIGNING_KEY=$(openssl genpkey -algorithm ed25519)

# With PostgreSQL support
make docker-postgres
docker run -p 127.0.0.1:8080:8080 \
  -e FORGO_AUTH_STORE=postgres://user:pass@host/db \
  -e FORGO_AUTH_ENCRYPTION_KEY="$ENCRYPTION_KEY" \
  -e FORGO_AUTH_KEY_PEM="$SIGNING_KEY" \
  forgo-auth-server:postgres

# SQLite, in a volume
docker run -p 127.0.0.1:8080:8080 \
  -e FORGO_AUTH_WORKERS=4 \
  -e FORGO_AUTH_ISSUER=https://auth.example.com \
  -e FORGO_AUTH_ADMIN_TOKEN="$ADMIN_TOKEN" \
  -e FORGO_AUTH_STORE=sqlite:/data/forgo.db \
  -e FORGO_AUTH_ENCRYPTION_KEY="$ENCRYPTION_KEY" \
  -e FORGO_AUTH_KEYRING_PATH=/data/keyring \
  -v forgo-data:/data \
  forgo-auth-server
```

Behind a proxy, also set `FORGO_AUTH_TRUSTED_PROXIES` to its address or network. Otherwise all clients share one rate limit.

Each release (there is none yet) puts its images at `ghcr.io/forgo/forgo-auth-server`: `:0.1.0`, for example, and `:0.1.0-postgres` with PostgreSQL. `:latest` and `:latest-postgres` are the newest release.

### Docker Compose

```bash
docker compose --profile dev up     # Single replica, hot-reload
docker compose --profile ha up      # 2 servers, one SQLite file
docker compose --profile pg up      # PostgreSQL backend
```

### Kubernetes

```bash
# First replace the admin token in secret.yaml. Before there is a release, push an
# image of your own (make docker), and set its name in deployment.yaml
kubectl apply -f deploy/k8s/
```

Manifests include Deployment, Service, ConfigMap, and Secret with:
- Liveness/readiness probes
- Read-only root filesystem
- Non-root user (UID 65534)
- 256 Mi memory limit

#### Local K8s Testbed

```bash
make k8s-up      # Create kind cluster, build image, deploy, run smoke tests
make k8s-test    # Run tests against existing cluster
make k8s-down    # Tear down
```

Requires `docker`, `kubectl`, and `kind` (or `k3d`).

### Helm

```bash
helm install forgo deploy/helm/forgo \
  --set secret.adminToken="$(head -c 32 /dev/urandom | base64)"
```

That is for a look: its store is in memory. See [`deploy/helm/forgo/values.yaml`](deploy/helm/forgo/values.yaml) for all configuration options.

### Terraform

Terraform modules are provided for multiple cloud platforms:

| Module | Platform | Starting Cost |
|--------|----------|---------------|
| [`digitalocean-app-platform`](deploy/terraform/digitalocean-app-platform/) | DigitalOcean App Platform | ~$5/mo |
| [`digitalocean-k8s`](deploy/terraform/digitalocean-k8s/) | DigitalOcean DOKS | ~$12/mo |
| [`aws-ecs`](deploy/terraform/aws-ecs/) | AWS ECS Fargate + ALB | Varies |

```bash
# DigitalOcean App Platform (simplest, cheapest)
cd deploy/terraform/digitalocean-app-platform
terraform init && terraform apply

# DigitalOcean Kubernetes (use with Helm chart)
cd deploy/terraform/digitalocean-k8s
terraform init && terraform apply

# AWS ECS Fargate
cd deploy/terraform/aws-ecs
terraform init && terraform apply
```

### TLS / Reverse Proxy

forgo-auth doesn't handle TLS — use a reverse proxy in production. Example configs are provided for [nginx](examples/reverse-proxy/nginx.conf) and [Caddy](examples/reverse-proxy/Caddyfile). App Platform and cloud load balancers handle TLS automatically.

---

## Tools

| Tool | Description |
|------|-------------|
| `forgo-auth-server` | OAuth 2.0 + identity server with embedded web UI |
| `forgo-auth` | CLI — admin, device flow, and JWT decode in one binary |

### CLI

```bash
forgo-auth health                              # Server health
forgo-auth clients list                        # List OAuth clients
forgo-auth domains add --id shop --name Shop   # Create a domain
forgo-auth scopes add --name api:read --domain shop # Create a domain-scoped scope
forgo-auth roles add --name user --domain shop --scopes "api:read"
forgo-auth device --client my-app              # Device flow with QR code
forgo-auth token eyJhbGciOiJFZERTQSIs...      # Decode JWT
```

### Inspect a JWT

```bash
forgo-auth token eyJhbGciOiJFZERTQSIs...
echo $TOKEN | forgo-auth token -
```

Displays header, payload, decoded claims with relative timestamps, and expiry status — with color output.

---

## Admin

### Web Dashboard

Browse to `http://localhost:8080/admin/` to manage clients, domains, users, sessions, and audit logs through a web UI with real-time SSE updates. Scopes and roles are managed within their domain — click "Scopes & Roles" on any domain to view and edit.

### CLI

```bash
export FORGO_AUTH_ADMIN_TOKEN=your-admin-token

forgo-auth clients list
forgo-auth domains add --id shop --name "Shop" --audience https://api.shop.example.com
forgo-auth scopes add --name api:read --desc "Read access" --domain shop
forgo-auth roles add --name user --scopes "api:read" --domain shop
forgo-auth config reload
```

### Go SDK

Verify forgo-auth JWTs in Go services with zero external dependencies:

```go
import "github.com/forgo/forgo/products/auth/sdk/go/forgoverify"

v, _ := forgoverify.New("https://auth.example.com",
    forgoverify.WithAudience("https://api.shop.example.com"))

// HTTP middleware
mux.Handle("/api/", v.Middleware()(apiHandler))

// Manual verification
claims, err := v.Verify(tokenString)
if claims.HasScope("api:read") { /* ... */ }
```

---

## Endpoints

| Method | Path | Description |
|--------|------|-------------|
| GET | `/.well-known/oauth-authorization-server` | [RFC 8414](https://datatracker.ietf.org/doc/html/rfc8414) discovery |
| GET | `/.well-known/jwks.json` | JSON Web Key Set |
| GET | `/oauth/authorize` | Authorization consent page |
| POST | `/oauth/authorize` | Approve authorization |
| POST | `/oauth/token` | Token endpoint (all grant types) |
| POST | `/oauth/revoke` | [RFC 7009](https://datatracker.ietf.org/doc/html/rfc7009) token revocation, by the client the token was given to |
| POST | `/oauth/introspect` | [RFC 7662](https://datatracker.ietf.org/doc/html/rfc7662) token introspection |
| POST | `/oauth/device/code` | [RFC 8628](https://datatracker.ietf.org/doc/html/rfc8628) device authorization |
| GET/POST | `/oauth/device` | Approve or refuse a device, after login |
| GET/POST | `/login` | User login |
| GET/POST | `/register` | User registration |
| GET/POST | `/invite/:code` | Invitation redemption |
| GET/POST | `/account` | User account self-service |
| GET | `/admin/` | Admin dashboard |
| GET | `/api/v1/health` | Liveness probe |
| GET | `/api/v1/ready` | Readiness probe |
| * | `/api/v1/clients[/:id]` | Client CRUD |
| * | `/api/v1/domains[/:id]` | Domain CRUD |
| * | `/api/v1/scopes[/:name]?domain_id=` | Scope CRUD (domain-scoped) |
| * | `/api/v1/roles[/:name]?domain_id=` | Role CRUD (domain-scoped) |
| * | `/api/v1/users[/:id]` | User management |
| * | `/api/v1/users/:id/roles[/:role]` | Roles of a user, each in a domain |
| POST | `/api/v1/config/reload` | Hot-reload config |
| GET | `/api/v1/keys` | Signing keys, and the ID of the encryption key |
| POST | `/api/v1/keys/signing/rotate` | Rotate signing key (Bearer required) |
| POST | `/api/v1/keys/signing/:kid/retire` | Retire a verify-only signing key |

---

## Documentation

- **[Server Reference](docs/forgo-auth-server.md)** — CLI options, endpoints, grant flows, configuration, storage backends
- **[User State Machine](docs/user-state-machine.md)** — User lifecycle, state transitions, session behavior
- **[Development](docs/development.md)** — Dev workflow, Docker Compose, CI/CD, adding libraries
- **[Security](SECURITY.md)** — Security design, reporting vulnerabilities, hardening

---

## License

[MIT](LICENSE) — Elliott Richerson. What it contains of others: [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md)
