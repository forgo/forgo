# forgo-auth-server — DigitalOcean App Platform Terraform Module

Deploys the forgo-auth OAuth 2.0 authorization server on DigitalOcean App Platform
with optional Managed PostgreSQL.

## Architecture

```
Internet
   |
   v
App Platform (HTTPS, automatic TLS via Let's Encrypt)
   |
   v
forgo-auth-server container (:8080)
   |
   v
Managed PostgreSQL (optional)
```

## Prerequisites

- A DigitalOcean account and API token.
- The forgo-auth-server Docker image pushed to a container registry accessible
  from App Platform (DOCR, Docker Hub, or GHCR). Build it with:
  ```
  docker build -f deploy/docker/Dockerfile --build-arg POSTGRES=1 -t forgo-auth-server:postgres .
  docker tag forgo-auth-server:postgres registry.digitalocean.com/YOUR-REGISTRY/forgo-auth-server:1.0.0-postgres
  docker push registry.digitalocean.com/YOUR-REGISTRY/forgo-auth-server:1.0.0-postgres
  ```
- Terraform >= 1.3 and the DigitalOcean provider ~> 2.0.
- Export your DO token: `export DIGITALOCEAN_TOKEN="your-api-token"`

## Usage

### Minimal (in-memory store, ~$5/mo)

```hcl
module "forgo_auth" {
  source = "./deploy/terraform/digitalocean-app-platform"

  image_tag = "1.0.0-postgres"

  forgo_auth_issuer      = "https://forgo-auth-xxxxx.ondigitalocean.app"
  forgo_auth_admin_token = var.admin_token
}
```

### With Managed PostgreSQL (~$20/mo)

```hcl
module "forgo_auth" {
  source = "./deploy/terraform/digitalocean-app-platform"

  image_tag = "1.0.0-postgres"

  forgo_auth_issuer      = "https://auth.example.com"
  forgo_auth_admin_token = var.admin_token

  forgo_auth_encryption_key = var.encryption_key  # head -c 32 /dev/urandom | base64
  forgo_auth_signing_key    = var.signing_key     # openssl genpkey -algorithm ed25519

  create_database = true
  domain          = "auth.example.com"
}
```

When `create_database = true`, a Managed PostgreSQL cluster is created and
automatically wired as the `FORGO_AUTH_STORE` backend. The database firewall
is configured to only allow connections from the App Platform app.

### Custom domain

```hcl
module "forgo_auth" {
  source = "./deploy/terraform/digitalocean-app-platform"

  # ...
  domain = "auth.example.com"
}
```

After applying, create a CNAME record pointing `auth.example.com` to the
`app_url` output. App Platform handles TLS automatically.

## Variables

| Name | Description | Type | Default |
|------|-------------|------|---------|
| `name` | Application name | `string` | `"forgo-auth"` |
| `region` | DigitalOcean region slug | `string` | `"nyc3"` |
| `image_registry_type` | Registry type (DOCR, DOCKER_HUB, GHCR) | `string` | `"DOCR"` |
| `image_registry` | Docker Hub user or GHCR owner that has the image. Empty for DOCR | `string` | `""` |
| `image_repository` | Image repository name | `string` | `"forgo-auth-server"` |
| `image_tag` | Image tag | `string` | `"latest"` |
| `instance_size` | App Platform instance size slug | `string` | `"apps-s-1vcpu-0.5gb"` |
| `instance_count` | Number of container instances | `number` | `1` |
| `forgo_auth_port` | Container listen port | `number` | `8080` |
| `forgo_auth_admin_token` | Admin API bearer token (sensitive) | `string` | (required) |
| `forgo_auth_issuer` | Issuer URL for tokens and discovery | `string` | (required) |
| `forgo_auth_workers` | Pre-fork worker count | `number` | `2` |
| `forgo_auth_store` | Storage backend URI (overridden when `create_database` is true) | `string` | `"memory"` |
| `forgo_auth_encryption_key` | Encrypts users' secrets. Required for any store but memory (sensitive) | `string` | `""` |
| `forgo_auth_signing_key` | Signs tokens. Required for several instances (sensitive) | `string` | `""` |
| `forgo_auth_extra_env` | Additional env vars as `{ NAME = "value" }` | `map(string)` | `{}` |
| `domain` | Custom domain (leave empty for default *.ondigitalocean.app) | `string` | `""` |
| `create_database` | Create a Managed PostgreSQL cluster | `bool` | `false` |
| `database_size` | PostgreSQL instance size slug | `string` | `"db-s-1vcpu-1gb"` |
| `database_node_count` | Database nodes (1 = single, 2+ = HA) | `number` | `1` |
| `health_check_path` | HTTP health check path | `string` | `"/api/v1/health"` |

## Outputs

| Name | Description |
|------|-------------|
| `app_id` | App Platform application ID |
| `app_url` | Default *.ondigitalocean.app URL |
| `live_url` | Live application URL |
| `database_uri` | PostgreSQL connection URI (sensitive) |
| `database_host` | PostgreSQL host |
| `database_port` | PostgreSQL port |

## Cost Estimate

| Configuration | Components | Est. Cost |
|--------------|------------|-----------|
| Dev / ephemeral | 1x `apps-s-1vcpu-0.5gb` | ~$5/mo |
| Production (single) | 1x `apps-s-1vcpu-0.5gb` + PostgreSQL `db-s-1vcpu-1gb` | ~$20/mo |
| Production (HA) | 2x `apps-s-1vcpu-1gb` + PostgreSQL `db-s-1vcpu-1gb` (2 nodes) | ~$54/mo |

forgo-auth idles at single-digit MiB of RSS, so the smallest instance size is
more than sufficient for most workloads. It runs one instance only: several need
`apps-s-1vcpu-1gb` or larger.

## Production Notes

- **Storage**: Set `create_database = true` for production, with an image built
  with `--build-arg POSTGRES=1`. The `memory` default loses all data on restart.
- **Secrets**: Pass them through `TF_VAR_...`, not in files under version
  control. Terraform keeps them in its state, so keep that private too.
- **Rate limiting**: Set `FORGO_AUTH_TRUSTED_PROXIES` in `forgo_auth_extra_env`
  to the addresses that App Platform's requests come from, or all clients share
  one limit.
- **Scaling**: Increase `instance_count` for horizontal scaling. forgo-auth is
  stateless with PostgreSQL, so scaling is straightforward.
- **Domain**: After adding a custom domain, create a CNAME record pointing to
  the `app_url` output. App Platform provisions a Let's Encrypt certificate
  automatically.
