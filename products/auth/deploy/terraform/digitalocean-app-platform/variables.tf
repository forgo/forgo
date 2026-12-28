# =============================================================================
# forgo-auth-server — DigitalOcean App Platform variables
# =============================================================================

# -- Naming --------------------------------------------------------------------

variable "name" {
  description = "Name for the App Platform application."
  type        = string
  default     = "forgo-auth"
}

# -- Container image ----------------------------------------------------------

variable "image_registry_type" {
  description = <<-EOT
    Container registry type.
    Supported values: DOCR, DOCKER_HUB, GHCR
  EOT
  type        = string
  default     = "DOCR"
}

variable "image_registry" {
  description = "Docker Hub user or GHCR owner that has the image. Empty for DOCR: it is always your own registry."
  type        = string
  default     = ""
}

variable "image_repository" {
  description = "Image repository name (e.g. forgo-auth-server)."
  type        = string
  default     = "forgo-auth-server"
}

variable "image_tag" {
  description = "Image tag to deploy."
  type        = string
  default     = "latest"
}

# -- forgo-auth-server configuration ------------------------------------------

variable "forgo_auth_port" {
  description = "Port the forgo-auth-server binary listens on inside the container."
  type        = number
  default     = 8080
}

variable "forgo_auth_admin_token" {
  description = "Bearer token for the /admin API. Treat as a secret."
  type        = string
  sensitive   = true
}

variable "forgo_auth_issuer" {
  description = "Issuer URL advertised in discovery documents and tokens (e.g. https://auth.example.com)."
  type        = string
}

variable "forgo_auth_workers" {
  description = "Number of pre-fork worker processes. 0 = single-process mode."
  type        = number
  default     = 2
}

variable "forgo_auth_store" {
  description = <<-EOT
    Storage backend URI. Ignored if create_database is true.
      memory                       — default, everything is lost at a restart
      postgres://user:pass@host/db — PostgreSQL
  EOT
  type        = string
  default     = "memory"
  sensitive   = true
}

variable "forgo_auth_encryption_key" {
  description = "Encrypts users' secrets: 32 bytes in base64. Required for any store but memory. Generate with: head -c 32 /dev/urandom | base64. Keep a copy: without it the data can't be read."
  type        = string
  default     = ""
  sensitive   = true
}

variable "forgo_auth_signing_key" {
  description = "Ed25519 private key in PEM, which signs tokens. Without it they end at a restart. Generate with: openssl genpkey -algorithm ed25519."
  type        = string
  default     = ""
  sensitive   = true
}

variable "forgo_auth_extra_env" {
  description = "Additional environment variables passed to the container as a map of name = value."
  type        = map(string)
  default     = {}
}

# -- App Platform sizing ------------------------------------------------------

variable "instance_size" {
  description = <<-EOT
    App Platform instance size slug.
    Common values:
      apps-s-1vcpu-0.5gb       — $5/mo  (shared, 512 MiB, one instance only)
      apps-s-1vcpu-1gb-fixed   — $10/mo (shared, 1 GiB, one instance only)
      apps-s-1vcpu-1gb         — $12/mo (shared, 1 GiB)
      apps-d-1vcpu-0.5gb       — $29/mo (dedicated, 512 MiB)
  EOT
  type        = string
  default     = "apps-s-1vcpu-0.5gb"
}

variable "instance_count" {
  description = "Number of container instances to run."
  type        = number
  default     = 1
}

# -- Region -------------------------------------------------------------------

variable "region" {
  description = "DigitalOcean region slug (e.g. nyc3, sfo3, ams3, sgp1)."
  type        = string
  default     = "nyc3"
}

# -- Domain -------------------------------------------------------------------

variable "domain" {
  description = "Custom domain to attach to the app (e.g. auth.example.com). Leave empty to use the default *.ondigitalocean.app domain."
  type        = string
  default     = ""
}

# -- Database -----------------------------------------------------------------

variable "create_database" {
  description = "Create a DigitalOcean Managed PostgreSQL database and wire it as the storage backend."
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

# -- Health check -------------------------------------------------------------

variable "health_check_path" {
  description = "HTTP path for the App Platform health check."
  type        = string
  default     = "/api/v1/health"
}
