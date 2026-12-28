# Development

## Getting Started

```bash
make
./build/bin/forgo-auth-server --dev
```

`--dev` mode bootstraps a fully working server with:

- In-memory store (data is ephemeral — cleared on restart)
- `http://localhost:8080` issuer
- `dev-token` admin token (printed in the startup banner)
- An encryption key that ends with the process
- `secure_cookies` off (so the admin cookie works on `http://`)

Open [http://localhost:8080/admin/](http://localhost:8080/admin/) and log in with `dev-token`.

For demos with seeded clients/users, run `make demo` instead.

## Native Development

### Hot-reload web assets

Edit HTML/CSS/JS in `tools/forgo_auth_server/web/` and refresh the browser — no rebuild needed:

```bash
make forgo-auth-server
./build/bin/forgo-auth-server --dev \
    --dev-assets tools/forgo_auth_server/web/
```

### Build with storage backends

```bash
make SQLITE=1 forgo-auth-server     # SQLite (bundled, no deps)
make POSTGRES=1 forgo-auth-server   # PostgreSQL (requires libpq)
make SQLITE=1 POSTGRES=1            # Both
```

## Docker Compose

The `docker-compose.yml` provides three profiles for local development:

```bash
# Single replica with hot-reload (edit web/ on host, refresh browser)
docker compose --profile dev up

# Two servers on one SQLite file, on this machine
docker compose --profile ha up

# PostgreSQL backend
docker compose --profile pg up
```

All three profiles mount `tools/forgo_auth_server/web/` into the container and use `--dev-assets` so that HTML/CSS/JS changes on the host are reflected immediately on browser refresh without rebuilding the image.

## Tools

| Tool | Binary | Description |
|------|--------|-------------|
| `forgo-auth-server` | `build/bin/forgo-auth-server` | OAuth 2.0 server with embedded web UI |
| `forgo-auth` | `build/bin/forgo-auth` | CLI — admin, device flow, JWT decode |
| `embed` | `build/tools/embed` | Build tool: embed files as C arrays |

## Scripts

| Script | Description |
|--------|-------------|
| `scripts/seed.sh` | Seed example domains, scopes, roles, and clients |
| `scripts/demo.sh` | Build + start + seed + launch demo web app |
| `scripts/k8s-testbed.sh` | Local K8s testbed (kind/k3d + Docker) |

```bash
# Seed a running --dev instance (uses default dev-token)
./scripts/seed.sh
# Or against a custom server / token
./scripts/seed.sh http://localhost:8080 dev-token

# Full demo (builds server, starts it, seeds data, launches demo app)
make demo

# Local K8s testbed
make k8s-up     # Create cluster, deploy, test
make k8s-down   # Tear down
```

## Go SDK

The `sdk/go/forgoverify/` package provides JWKS-based JWT verification for Go services:

```bash
cd sdk/go/forgoverify
go test -v ./...
```

Zero external dependencies. See the package docs for usage.

## Database Migrations

Versioned SQL files live in `migrations/sqlite/` and `migrations/postgres/`. See [migrations/README.md](../migrations/README.md) for details.

The server creates and updates its tables itself, from the schema in the store backends, and doesn't read these files.

## Project Layout

Build rules are split across:

- **`Makefile`** — top-level orchestration, tools, tests, dev helpers
- **`mk/lib.mk`** — `simple_lib` macro for single-source library builds
- **`mk/store.mk`** — store backend detection (SQLite/Postgres) and object rules

## Adding a New Library

1. Create `libs/<name>/src/<name>.c` and `libs/<name>/include/<name>.h`
2. Add `<name>` to the `LIBS` list in `Makefile`
3. If single-source, add an `$(eval $(call simple_lib,...))` call
4. If multi-source, add explicit pattern/object rules (like `mk/store.mk`)

## Adding a New Test

### Unit test

1. Create `tests/unit/test_<name>.c`
2. Add `test_<name>` to the `UNIT_TESTS` list in `Makefile`
3. Run with `make test-unit`

### Integration test

1. Add curl-based checks to `tests/run_tests.sh`
2. Use `pass`/`fail` from `tests/lib.sh` for consistent output
3. Run with `make test-integration`

## CI/CD

This directory is one project of the [forgo repository](../../../ARCHITECTURE.md). Its checks are in [`.github/workflows/auth.yaml`](../../../.github/workflows/auth.yaml), and run for every push and PR that can affect it:

- **Build matrix**: gcc + clang on Ubuntu, memory + SQLite backends
- **Format check**: `clang-format --dry-run --Werror`
- **Unit tests**: with AddressSanitizer, on all three stores
- **Integration tests**: against a running server: every grant, races, attacks, keys, roles, logins
- **Static analysis**: `make lint`
- **Go SDK**: its tests
- **Docker**: both images, with and without PostgreSQL, are built, started and asked for a page with all it loads

## Releases

The tag `auth@1.2.3` releases version 1.2.3, through [`.github/workflows/auth-release.yaml`](../../../.github/workflows/auth-release.yaml):

1. Merge the version first: `appVersion` in `deploy/helm/forgo/Chart.yaml`, and the image in `deploy/k8s/deployment.yaml`. The workflow refuses a tag that differs from them.
2. Push the tag `auth@1.2.3`. All checks run again. Then the images go to `ghcr.io/forgo/forgo-auth-server` as `:1.2.3` and `:1.2.3-postgres`, and the static binaries (linux-amd64 and arm64) to a GitHub release. Unless it is a release candidate, such as `1.2.3-rc.1`, the images are also `:latest` and `:latest-postgres`.
3. The Go SDK has versions of its own. Go wants the directory in the tag: `products/auth/sdk/go/forgoverify/v1.2.3`.

## Make Targets Reference

Run `make help` for a complete list. Key targets:

| Target | Description |
|--------|-------------|
| `make` | Build everything (release) |
| `make debug` | Build with `-O0 -g -fsanitize=address,undefined` |
| `make test` | Unit + integration tests |
| `make test-sqlite` | Full test suite with SQLite backend |
| `make demo` | Build, seed, and launch demo app |
| `make seed` | Seed example data into running instance |
| `make fmt` | Format all C source with clang-format |
| `make docker` | Build Docker image |
| `make help` | Show all targets and build flags |
