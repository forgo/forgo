# =============================================================================
# forgo-auth-server — AWS ECS Fargate variables
# =============================================================================

# -- Naming --------------------------------------------------------------------

variable "name" {
  description = "Name prefix for all resources (ECS cluster, service, ALB, etc.)."
  type        = string
  default     = "forgo-auth"
}

variable "tags" {
  description = "Tags applied to every resource."
  type        = map(string)
  default     = {}
}

# -- Container image ----------------------------------------------------------

variable "image" {
  description = "Docker image for forgo-auth-server (e.g. 123456789012.dkr.ecr.us-east-1.amazonaws.com/forgo-auth-server:latest)."
  type        = string
}

# -- forgo-auth-server configuration ------------------------------------------

variable "forgo_auth_port" {
  description = "Port the forgo-auth-server binary listens on inside the container."
  type        = number
  default     = 8080
}

variable "admin_token_secret_arn" {
  description = "ARN of a Secrets Manager secret with the bearer token for the admin API."
  type        = string
}

variable "store_secret_arn" {
  description = "ARN of a secret with the storage URI: postgres://user:password@host/db. The tasks share it, so it can't be memory or SQLite."
  type        = string
}

variable "encryption_key_secret_arn" {
  description = "ARN of a secret with the encryption key: 32 bytes in base64. Keep a copy: without it the data can't be read."
  type        = string
}

variable "signing_key_secret_arn" {
  description = "ARN of a secret with the Ed25519 private key in PEM that signs tokens. All tasks need the same."
  type        = string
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

variable "forgo_auth_extra_env" {
  description = "Additional environment variables passed to the container as a map of name = value. Not for secrets."
  type        = map(string)
  default     = {}
}

# -- Fargate task sizing -------------------------------------------------------

variable "cpu" {
  description = "Fargate task CPU units (256 = 0.25 vCPU). forgo is tiny; 256 is plenty."
  type        = number
  default     = 256
}

variable "memory" {
  description = "Fargate task memory in MiB. 512 is more than enough for most workloads."
  type        = number
  default     = 512
}

variable "desired_count" {
  description = "Number of ECS tasks to run behind the load balancer."
  type        = number
  default     = 2
}

# -- Networking ----------------------------------------------------------------

variable "vpc_id" {
  description = "VPC ID where the ALB and ECS tasks will be deployed."
  type        = string
}

variable "subnet_ids" {
  description = "List of subnet IDs for the ALB and ECS tasks. Use public subnets for the ALB, or provide separate lists via alb_subnet_ids / ecs_subnet_ids."
  type        = list(string)
}

variable "alb_subnet_ids" {
  description = "Subnet IDs for the ALB. Defaults to var.subnet_ids if not set."
  type        = list(string)
  default     = []
}

variable "ecs_subnet_ids" {
  description = "Subnet IDs for ECS tasks. Defaults to var.subnet_ids if not set."
  type        = list(string)
  default     = []
}

variable "assign_public_ip" {
  description = "Assign a public IP to ECS tasks. Required when running in public subnets without a NAT gateway."
  type        = bool
  default     = true
}

# -- TLS / HTTPS ---------------------------------------------------------------

variable "certificate_arn" {
  description = "ARN of an ACM certificate for the HTTPS listener. Required."
  type        = string
}

# -- Health check --------------------------------------------------------------

variable "health_check_path" {
  description = "HTTP path used by the ALB target group health check."
  type        = string
  default     = "/api/v1/health"
}

# -- Logging -------------------------------------------------------------------

variable "log_retention_days" {
  description = "CloudWatch log group retention in days."
  type        = number
  default     = 30
}
