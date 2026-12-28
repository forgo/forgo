# =============================================================================
# forgo-auth-server — outputs
# =============================================================================

# -- Kubernetes ---------------------------------------------------------------

output "cluster_id" {
  description = "ID of the DOKS Kubernetes cluster."
  value       = digitalocean_kubernetes_cluster.this.id
}

output "cluster_name" {
  description = "Name of the DOKS Kubernetes cluster."
  value       = digitalocean_kubernetes_cluster.this.name
}

output "cluster_endpoint" {
  description = "Kubernetes API server endpoint."
  value       = digitalocean_kubernetes_cluster.this.endpoint
}

output "kubeconfig" {
  description = "Raw kubeconfig for connecting to the cluster."
  value       = digitalocean_kubernetes_cluster.this.kube_config[0].raw_config
  sensitive   = true
}

output "kubernetes_version" {
  description = "Kubernetes version running on the cluster."
  value       = digitalocean_kubernetes_cluster.this.version
}

# -- Container Registry -------------------------------------------------------

output "registry_endpoint" {
  description = "DOCR registry endpoint (only set when create_registry is true)."
  value       = var.create_registry ? digitalocean_container_registry.this[0].server_url : null
}

output "registry_name" {
  description = "DOCR registry name (only set when create_registry is true)."
  value       = var.create_registry ? digitalocean_container_registry.this[0].name : null
}

# -- Database -----------------------------------------------------------------

output "database_uri" {
  description = "PostgreSQL connection URI of the forgo_auth database (only set when create_database is true)."
  value       = var.create_database ? replace(digitalocean_database_cluster.this[0].uri, "/defaultdb", "/forgo_auth") : null
  sensitive   = true
}

output "database_host" {
  description = "PostgreSQL host (only set when create_database is true)."
  value       = var.create_database ? digitalocean_database_cluster.this[0].host : null
}

output "database_port" {
  description = "PostgreSQL port (only set when create_database is true)."
  value       = var.create_database ? digitalocean_database_cluster.this[0].port : null
}

output "database_name" {
  description = "PostgreSQL database name (only set when create_database is true)."
  value       = var.create_database ? "forgo_auth" : null
}
