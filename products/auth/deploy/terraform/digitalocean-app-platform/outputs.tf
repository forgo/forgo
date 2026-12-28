# =============================================================================
# forgo-auth-server — outputs
# =============================================================================

output "app_id" {
  description = "ID of the App Platform application."
  value       = digitalocean_app.this.id
}

output "app_url" {
  description = "Default URL of the deployed app (*.ondigitalocean.app)."
  value       = digitalocean_app.this.default_ingress
}

output "live_url" {
  description = "Live URL of the application."
  value       = digitalocean_app.this.live_url
}

output "database_uri" {
  description = "PostgreSQL connection URI (only set when create_database is true)."
  value       = var.create_database ? digitalocean_database_cluster.this[0].uri : null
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
