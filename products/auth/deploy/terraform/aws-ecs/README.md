# forgo-auth-server — AWS ECS Fargate Terraform Module

Deploys the forgo-auth OAuth 2.0 authorization server on AWS ECS Fargate behind an
Application Load Balancer with HTTPS.

## Architecture

```
Internet
   |
   v
ALB (HTTPS :443, TLS termination)
   |
   v
ECS Fargate tasks (forgo-auth-server :8080)
   |
   v
CloudWatch Logs
```

## Prerequisites

- An AWS VPC with at least two subnets (public subnets for the ALB).
- An ACM certificate for your domain (e.g. `auth.example.com`).
- The forgo-auth-server Docker image pushed to a registry accessible from ECS
  (ECR, Docker Hub, etc.). Build it with:
  ```
  docker build -f deploy/docker/Dockerfile --build-arg POSTGRES=1 -t forgo-auth-server:postgres .
  docker tag forgo-auth-server:postgres 123456789012.dkr.ecr.us-east-1.amazonaws.com/forgo-auth-server:1.0.0-postgres
  docker push 123456789012.dkr.ecr.us-east-1.amazonaws.com/forgo-auth-server:1.0.0-postgres
  ```
- Terraform >= 1.3 and the AWS provider ~> 5.0.

## Secrets

Make these in Secrets Manager first. The tasks read them when they start; Terraform only knows their ARNs, so the values aren't in its state.

```bash
aws secretsmanager create-secret --name forgo/admin-token \
  --secret-string "$(head -c 32 /dev/urandom | base64)"
aws secretsmanager create-secret --name forgo/encryption-key \
  --secret-string "$(head -c 32 /dev/urandom | base64)"
aws secretsmanager create-secret --name forgo/signing-key \
  --secret-string "$(openssl genpkey -algorithm ed25519)"
aws secretsmanager create-secret --name forgo/store \
  --secret-string 'postgres://user:password@host/db?sslmode=require'
```

Keep a copy of the encryption key: without it the data can't be read. The image must be built with PostgreSQL (`--build-arg POSTGRES=1`).

## Usage

```hcl
module "forgo_auth" {
  source = "./deploy/terraform/aws-ecs"

  name  = "forgo-auth"
  image = "123456789012.dkr.ecr.us-east-1.amazonaws.com/forgo-auth-server:1.0.0-postgres"

  forgo_auth_issuer  = "https://auth.example.com"
  forgo_auth_workers = 2

  admin_token_secret_arn    = "arn:aws:secretsmanager:us-east-1:123456789012:secret:forgo/admin-token-AbCdEf"
  store_secret_arn          = "arn:aws:secretsmanager:us-east-1:123456789012:secret:forgo/store-AbCdEf"
  encryption_key_secret_arn = "arn:aws:secretsmanager:us-east-1:123456789012:secret:forgo/encryption-key-AbCdEf"
  signing_key_secret_arn    = "arn:aws:secretsmanager:us-east-1:123456789012:secret:forgo/signing-key-AbCdEf"

  vpc_id          = "vpc-0abc1234"
  subnet_ids      = ["subnet-aaa", "subnet-bbb"]
  certificate_arn = "arn:aws:acm:us-east-1:123456789012:certificate/xxxx"

  tags = {
    Environment = "production"
    Project     = "forgo"
  }
}

# Point your domain at the ALB
resource "aws_route53_record" "auth" {
  zone_id = var.zone_id
  name    = "auth.example.com"
  type    = "A"

  alias {
    name                   = module.forgo_auth.alb_dns_name
    zone_id                = module.forgo_auth.alb_zone_id
    evaluate_target_health = true
  }
}
```

## Variables

| Name | Description | Type | Default |
|------|-------------|------|---------|
| `name` | Name prefix for all resources | `string` | `"forgo-auth"` |
| `image` | Docker image for forgo-auth-server | `string` | (required) |
| `forgo_auth_port` | Container listen port | `number` | `8080` |
| `admin_token_secret_arn` | Secret with the admin API token | `string` | (required) |
| `store_secret_arn` | Secret with the `postgres://` URI | `string` | (required) |
| `encryption_key_secret_arn` | Secret with the encryption key | `string` | (required) |
| `signing_key_secret_arn` | Secret with the signing key in PEM | `string` | (required) |
| `forgo_auth_issuer` | Issuer URL for tokens and discovery | `string` | (required) |
| `forgo_auth_workers` | Pre-fork worker count (0 = single process) | `number` | `2` |
| `forgo_auth_extra_env` | Additional env vars as `{ NAME = "value" }` | `map(string)` | `{}` |
| `cpu` | Fargate CPU units (256 = 0.25 vCPU) | `number` | `256` |
| `memory` | Fargate memory in MiB | `number` | `512` |
| `desired_count` | Number of ECS tasks | `number` | `2` |
| `vpc_id` | VPC ID | `string` | (required) |
| `subnet_ids` | Subnet IDs for ALB and ECS tasks | `list(string)` | (required) |
| `alb_subnet_ids` | Override subnet IDs for the ALB only | `list(string)` | `[]` |
| `ecs_subnet_ids` | Override subnet IDs for ECS tasks only | `list(string)` | `[]` |
| `assign_public_ip` | Assign public IPs to tasks (needed without NAT) | `bool` | `true` |
| `certificate_arn` | ACM certificate ARN for HTTPS | `string` | (required) |
| `health_check_path` | ALB health check path | `string` | `"/api/v1/health"` |
| `log_retention_days` | CloudWatch log retention | `number` | `30` |
| `tags` | Tags applied to all resources | `map(string)` | `{}` |

## Outputs

| Name | Description |
|------|-------------|
| `alb_dns_name` | DNS name of the ALB |
| `alb_zone_id` | Route 53 zone ID of the ALB |
| `alb_arn` | ARN of the ALB |
| `ecs_cluster_name` | ECS cluster name |
| `ecs_service_name` | ECS service name |
| `log_group_name` | CloudWatch log group name |
| `task_execution_role_arn` | ECS task execution IAM role ARN |

## Production Notes

- **Scaling**: Increase `desired_count` for horizontal scaling. The tasks
  share the database and the signing key.
- **Resources**: The defaults (256 CPU / 512 MiB) are generous for forgo-auth. The
  binary is ~1.5 MB and idles at single-digit MiB of RSS. Scale up only if
  profiling shows you need it.
