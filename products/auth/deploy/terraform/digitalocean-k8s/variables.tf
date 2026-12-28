# =============================================================================
# forgo-auth-server — DigitalOcean Kubernetes (DOKS) variables
# =============================================================================

# -- Naming --------------------------------------------------------------------

variable "name" {
  description = "Name prefix for all resources (cluster, node pool, database, etc.)."
  type        = string
  default     = "forgo-auth"
}

# -- Region -------------------------------------------------------------------

variable "region" {
  description = "DigitalOcean region slug (e.g. nyc3, sfo3, ams3, sgp1)."
  type        = string
  default     = "nyc3"
}

# -- Kubernetes cluster -------------------------------------------------------

variable "kubernetes_version_prefix" {
  description = "Kubernetes version prefix. The latest patch version matching this prefix is used (e.g. 1.36). DigitalOcean supports each one for about a year: see docs.digitalocean.com/products/kubernetes/details/supported-releases."
  type        = string
  default     = "1.36"
}

variable "ha_control_plane" {
  description = "Enable high-availability control plane ($40/mo). Recommended for production."
  type        = bool
  default     = false
}

# -- Node pool ----------------------------------------------------------------

variable "node_size" {
  description = <<-EOT
    Droplet size slug for worker nodes.
    Common values:
      s-1vcpu-2gb          — $12/mo  (Basic: 1 vCPU, 2 GiB)
      s-2vcpu-4gb          — $24/mo  (Basic: 2 vCPU, 4 GiB)
      c-2                  — $42/mo  (CPU-Optimized: 2 vCPU, 4 GiB)
      g-2vcpu-8gb          — $63/mo  (General Purpose: 2 vCPU, 8 GiB)
  EOT
  type        = string
  default     = "s-1vcpu-2gb"
}

variable "node_count" {
  description = "Number of worker nodes. Minimum 1, recommended 2+ for zero-downtime upgrades."
  type        = number
  default     = 1
}

variable "node_auto_scale" {
  description = "Enable node pool auto-scaling."
  type        = bool
  default     = false
}

variable "node_min" {
  description = "Minimum nodes when auto-scaling is enabled."
  type        = number
  default     = 1
}

variable "node_max" {
  description = "Maximum nodes when auto-scaling is enabled."
  type        = number
  default     = 3
}

# -- Container registry -------------------------------------------------------

variable "create_registry" {
  description = "Create a DigitalOcean Container Registry (DOCR) and integrate it with the cluster."
  type        = bool
  default     = false
}

variable "registry_subscription" {
  description = <<-EOT
    DOCR subscription tier.
    Supported values:
      starter       — free (500 MiB, 1 repo)
      basic         — $5/mo  (5 GiB, unlimited repos)
      professional  — $12/mo (100 GiB, unlimited repos)
  EOT
  type        = string
  default     = "starter"
}

# -- Database -----------------------------------------------------------------

variable "create_database" {
  description = "Create a DigitalOcean Managed PostgreSQL cluster."
  type        = bool
  default     = false
}

variable "database_size" {
  description = <<-EOT
    Managed PostgreSQL instance size slug.
    Common values:
      db-s-1vcpu-1gb   — $15/mo (1 vCPU, 1 GiB RAM)
      db-s-1vcpu-2gb   — $30/mo (1 vCPU, 2 GiB RAM)
  EOT
  type        = string
  default     = "db-s-1vcpu-1gb"
}

variable "database_node_count" {
  description = "Number of database nodes. 1 = single node, 2+ = HA with standby."
  type        = number
  default     = 1
}

# -- VPC ----------------------------------------------------------------------

variable "create_vpc" {
  description = "Create a dedicated VPC for the cluster and database. If false, the default VPC is used."
  type        = bool
  default     = true
}
