# =============================================================================
# forgo-auth-server — DigitalOcean Kubernetes (DOKS) deployment
#
# Creates: VPC (optional), DOKS cluster, node pool, optional DOCR registry,
#          optional Managed PostgreSQL. Deploy forgo using the Helm chart at
#          deploy/helm/forgo/ after applying this module.
# =============================================================================

# -- VPC (optional) -----------------------------------------------------------

resource "digitalocean_vpc" "this" {
  count = var.create_vpc ? 1 : 0

  name     = "${var.name}-vpc"
  region   = var.region
  ip_range = "10.100.0.0/16"
}

locals {
  vpc_id = var.create_vpc ? digitalocean_vpc.this[0].id : null
}

# -- Kubernetes cluster -------------------------------------------------------

data "digitalocean_kubernetes_versions" "this" {
  version_prefix = "${var.kubernetes_version_prefix}."
}

resource "digitalocean_kubernetes_cluster" "this" {
  name     = var.name
  region   = var.region
  version  = data.digitalocean_kubernetes_versions.this.latest_version
  vpc_uuid = local.vpc_id

  ha = var.ha_control_plane

  # Its nodes can pull images from the account's registry
  registry_integration = var.create_registry

  node_pool {
    name       = "${var.name}-pool"
    size       = var.node_size
    node_count = var.node_auto_scale ? null : var.node_count
    auto_scale = var.node_auto_scale
    min_nodes  = var.node_auto_scale ? var.node_min : null
    max_nodes  = var.node_auto_scale ? var.node_max : null
  }

  maintenance_policy {
    day        = "sunday"
    start_time = "04:00"
  }

  depends_on = [digitalocean_container_registry.this]
}

# -- Container Registry (optional) -------------------------------------------

resource "digitalocean_container_registry" "this" {
  count = var.create_registry ? 1 : 0

  name                   = var.name
  subscription_tier_slug = var.registry_subscription
  region                 = var.region
}

# -- Managed PostgreSQL (optional) --------------------------------------------

resource "digitalocean_database_cluster" "this" {
  count = var.create_database ? 1 : 0

  name                 = "${var.name}-db"
  engine               = "pg"
  version              = "17"
  size                 = var.database_size
  region               = var.region
  node_count           = var.database_node_count
  private_network_uuid = local.vpc_id
}

resource "digitalocean_database_db" "forgo_auth" {
  count = var.create_database ? 1 : 0

  cluster_id = digitalocean_database_cluster.this[0].id
  name       = "forgo_auth"
}

# Restrict database access to the Kubernetes cluster.
resource "digitalocean_database_firewall" "this" {
  count = var.create_database ? 1 : 0

  cluster_id = digitalocean_database_cluster.this[0].id

  rule {
    type  = "k8s"
    value = digitalocean_kubernetes_cluster.this.id
  }
}
