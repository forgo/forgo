# =============================================================================
# forgo-auth-server — DigitalOcean App Platform deployment
#
# Creates: App Platform app (container service), optional Managed PostgreSQL.
# App Platform provides built-in TLS, custom domains, and health checks.
# =============================================================================

# -- Managed PostgreSQL (optional) --------------------------------------------

resource "digitalocean_database_cluster" "this" {
  count = var.create_database ? 1 : 0

  name       = "${var.name}-db"
  engine     = "pg"
  version    = "17"
  size       = var.database_size
  region     = var.region
  node_count = var.database_node_count
}

resource "digitalocean_database_db" "forgo_auth" {
  count = var.create_database ? 1 : 0

  cluster_id = digitalocean_database_cluster.this[0].id
  name       = "forgo_auth"
}

resource "digitalocean_database_firewall" "this" {
  count = var.create_database ? 1 : 0

  cluster_id = digitalocean_database_cluster.this[0].id

  rule {
    type  = "app"
    value = digitalocean_app.this.id
  }
}

# -- Locals -------------------------------------------------------------------

locals {
  # When a managed database is created, build the connection URI automatically.
  # Otherwise, fall back to the user-provided store URI.
  db_uri = var.create_database ? replace(
    digitalocean_database_cluster.this[0].uri,
    "/defaultdb",
    "/forgo_auth"
  ) : null

  store_uri = var.create_database ? local.db_uri : var.forgo_auth_store

  core_env = [
    { key = "FORGO_AUTH_PORT", value = tostring(var.forgo_auth_port) },
    { key = "FORGO_AUTH_ADMIN_TOKEN", value = var.forgo_auth_admin_token, type = "SECRET" },
    { key = "FORGO_AUTH_ISSUER", value = var.forgo_auth_issuer },
    { key = "FORGO_AUTH_WORKERS", value = tostring(var.forgo_auth_workers) },
    { key = "FORGO_AUTH_STORE", value = local.store_uri, type = "SECRET" },
  ]

  encryption_env = [for e in [
    { key = "FORGO_AUTH_ENCRYPTION_KEY", value = var.forgo_auth_encryption_key, type = "SECRET" },
    { key = "FORGO_AUTH_KEY_PEM", value = var.forgo_auth_signing_key, type = "SECRET" },
  ] : e if nonsensitive(e.value != "")]

  extra_env = [for k, v in var.forgo_auth_extra_env : { key = k, value = v }]
}

# -- App Platform app ---------------------------------------------------------

resource "digitalocean_app" "this" {
  # The server doesn't start without its database
  depends_on = [digitalocean_database_db.forgo_auth]

  lifecycle {
    precondition {
      condition     = (var.image_registry_type == "DOCR") == (var.image_registry == "")
      error_message = "image_registry is empty for DOCR, and required for DOCKER_HUB and GHCR."
    }
    precondition {
      condition     = var.instance_count == 1 || !contains(["apps-s-1vcpu-0.5gb", "apps-s-1vcpu-1gb-fixed"], var.instance_size)
      error_message = "This instance_size runs one instance only. Take apps-s-1vcpu-1gb or a larger one."
    }
    precondition {
      condition     = startswith(nonsensitive(var.forgo_auth_store), "memory") && !var.create_database || nonsensitive(var.forgo_auth_encryption_key) != ""
      error_message = "forgo_auth_encryption_key is required for a store other than memory. Make one with: head -c 32 /dev/urandom | base64"
    }
    precondition {
      condition     = var.instance_count == 1 || nonsensitive(var.forgo_auth_signing_key) != "" && (var.create_database || startswith(nonsensitive(var.forgo_auth_store), "postgres"))
      error_message = "Several instances need a PostgreSQL store, and the same forgo_auth_signing_key. Make one with: openssl genpkey -algorithm ed25519"
    }
  }

  spec {
    name   = var.name
    region = var.region

    service {
      name               = "forgo-auth-server"
      instance_size_slug = var.instance_size
      instance_count     = var.instance_count
      http_port          = var.forgo_auth_port

      image {
        registry_type = var.image_registry_type
        registry      = var.image_registry_type == "DOCR" ? null : var.image_registry
        repository    = var.image_repository
        tag           = var.image_tag

        dynamic "deploy_on_push" {
          for_each = var.image_registry_type == "DOCR" ? [true] : []
          content {
            enabled = true
          }
        }
      }

      health_check {
        http_path             = var.health_check_path
        initial_delay_seconds = 5
        period_seconds        = 10
        timeout_seconds       = 3
        success_threshold     = 1
        failure_threshold     = 3
      }

      dynamic "env" {
        for_each = local.core_env
        content {
          key   = env.value.key
          value = env.value.value
          type  = lookup(env.value, "type", "GENERAL")
        }
      }

      dynamic "env" {
        for_each = local.encryption_env
        content {
          key   = env.value.key
          value = env.value.value
          type  = env.value.type
        }
      }

      dynamic "env" {
        for_each = local.extra_env
        content {
          key   = env.value.key
          value = env.value.value
        }
      }
    }

    # Custom domain (optional)
    dynamic "domain" {
      for_each = var.domain != "" ? [var.domain] : []
      content {
        name = domain.value
      }
    }
  }
}
