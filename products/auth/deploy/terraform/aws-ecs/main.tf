# =============================================================================
# forgo-auth-server — AWS ECS Fargate deployment
#
# Creates: ECS cluster, Fargate task + service, ALB (HTTPS), security groups,
#          CloudWatch log group, IAM roles.
# =============================================================================

locals {
  alb_subnets = length(var.alb_subnet_ids) > 0 ? var.alb_subnet_ids : var.subnet_ids
  ecs_subnets = length(var.ecs_subnet_ids) > 0 ? var.ecs_subnet_ids : var.subnet_ids

  secrets = {
    FORGO_AUTH_ADMIN_TOKEN    = var.admin_token_secret_arn
    FORGO_AUTH_STORE          = var.store_secret_arn
    FORGO_AUTH_ENCRYPTION_KEY = var.encryption_key_secret_arn
    FORGO_AUTH_KEY_PEM        = var.signing_key_secret_arn
  }
}

data "aws_vpc" "this" {
  id = var.vpc_id
}

# -- CloudWatch ----------------------------------------------------------------

resource "aws_cloudwatch_log_group" "this" {
  name              = "/ecs/${var.name}"
  retention_in_days = var.log_retention_days
  tags              = var.tags
}

# -- IAM roles -----------------------------------------------------------------

data "aws_iam_policy_document" "ecs_assume" {
  statement {
    actions = ["sts:AssumeRole"]
    principals {
      type        = "Service"
      identifiers = ["ecs-tasks.amazonaws.com"]
    }
  }
}

resource "aws_iam_role" "execution" {
  name               = "${var.name}-execution"
  assume_role_policy = data.aws_iam_policy_document.ecs_assume.json
  tags               = var.tags
}

resource "aws_iam_role_policy_attachment" "execution" {
  role       = aws_iam_role.execution.name
  policy_arn = "arn:aws:iam::aws:policy/service-role/AmazonECSTaskExecutionRolePolicy"
}

# The task reads its secrets from Secrets Manager when it starts. Terraform only
# knows where they are, so they aren't in its state.
data "aws_iam_policy_document" "secrets" {
  statement {
    actions   = ["secretsmanager:GetSecretValue"]
    resources = [for arn in values(local.secrets) : join(":", slice(split(":", arn), 0, 7))]
  }
}

resource "aws_iam_role_policy" "secrets" {
  name   = "${var.name}-secrets"
  role   = aws_iam_role.execution.id
  policy = data.aws_iam_policy_document.secrets.json
}

resource "aws_iam_role" "task" {
  name               = "${var.name}-task"
  assume_role_policy = data.aws_iam_policy_document.ecs_assume.json
  tags               = var.tags
}

# -- Security groups -----------------------------------------------------------

resource "aws_security_group" "alb" {
  name        = "${var.name}-alb"
  description = "Allow inbound HTTPS to the forgo ALB"
  vpc_id      = var.vpc_id
  tags        = var.tags
}

resource "aws_vpc_security_group_ingress_rule" "alb_https" {
  security_group_id = aws_security_group.alb.id
  description       = "HTTPS from anywhere"
  ip_protocol       = "tcp"
  from_port         = 443
  to_port           = 443
  cidr_ipv4         = "0.0.0.0/0"
}

resource "aws_vpc_security_group_ingress_rule" "alb_http" {
  security_group_id = aws_security_group.alb.id
  description       = "HTTP from anywhere (redirected to HTTPS)"
  ip_protocol       = "tcp"
  from_port         = 80
  to_port           = 80
  cidr_ipv4         = "0.0.0.0/0"
}

resource "aws_vpc_security_group_egress_rule" "alb_to_ecs" {
  security_group_id            = aws_security_group.alb.id
  description                  = "Forward to ECS tasks"
  ip_protocol                  = "tcp"
  from_port                    = var.forgo_auth_port
  to_port                      = var.forgo_auth_port
  referenced_security_group_id = aws_security_group.ecs.id
}

resource "aws_security_group" "ecs" {
  name        = "${var.name}-ecs"
  description = "Allow traffic from the ALB to forgo ECS tasks"
  vpc_id      = var.vpc_id
  tags        = var.tags
}

resource "aws_vpc_security_group_ingress_rule" "ecs_from_alb" {
  security_group_id            = aws_security_group.ecs.id
  description                  = "Container port from ALB"
  ip_protocol                  = "tcp"
  from_port                    = var.forgo_auth_port
  to_port                      = var.forgo_auth_port
  referenced_security_group_id = aws_security_group.alb.id
}

resource "aws_vpc_security_group_egress_rule" "ecs_all" {
  security_group_id = aws_security_group.ecs.id
  description       = "Allow all outbound (ECR pull, CloudWatch, Postgres, etc.)"
  ip_protocol       = "-1"
  cidr_ipv4         = "0.0.0.0/0"
}

# -- ALB -----------------------------------------------------------------------

resource "aws_lb" "this" {
  name               = var.name
  internal           = false
  load_balancer_type = "application"

  drop_invalid_header_fields = true

  security_groups = [aws_security_group.alb.id]
  subnets         = local.alb_subnets
  tags            = var.tags
}

resource "aws_lb_target_group" "this" {
  name        = var.name
  port        = var.forgo_auth_port
  protocol    = "HTTP"
  vpc_id      = var.vpc_id
  target_type = "ip"
  tags        = var.tags

  health_check {
    path                = var.health_check_path
    port                = "traffic-port"
    protocol            = "HTTP"
    healthy_threshold   = 2
    unhealthy_threshold = 3
    timeout             = 5
    interval            = 15
    matcher             = "200"
  }
}

resource "aws_lb_listener" "http" {
  load_balancer_arn = aws_lb.this.arn
  port              = 80
  protocol          = "HTTP"

  default_action {
    type = "redirect"
    redirect {
      port        = "443"
      protocol    = "HTTPS"
      status_code = "HTTP_301"
    }
  }

  tags = var.tags
}

resource "aws_lb_listener" "https" {
  load_balancer_arn = aws_lb.this.arn
  port              = 443
  protocol          = "HTTPS"
  ssl_policy        = "ELBSecurityPolicy-TLS13-1-2-2021-06"
  certificate_arn   = var.certificate_arn

  default_action {
    type             = "forward"
    target_group_arn = aws_lb_target_group.this.arn
  }

  tags = var.tags
}

# -- ECS cluster ---------------------------------------------------------------

resource "aws_ecs_cluster" "this" {
  name = var.name
  tags = var.tags

  setting {
    name  = "containerInsights"
    value = "enabled"
  }
}

# -- ECS task definition ------------------------------------------------------

resource "aws_ecs_task_definition" "this" {
  family                   = var.name
  requires_compatibilities = ["FARGATE"]
  network_mode             = "awsvpc"
  cpu                      = var.cpu
  memory                   = var.memory
  execution_role_arn       = aws_iam_role.execution.arn
  task_role_arn            = aws_iam_role.task.arn
  tags                     = var.tags

  container_definitions = jsonencode([
    {
      name      = "forgo-auth-server"
      image     = var.image
      essential = true

      portMappings = [
        {
          containerPort = var.forgo_auth_port
          protocol      = "tcp"
        }
      ]

      environment = [for k, v in merge({
        FORGO_AUTH_PORT    = tostring(var.forgo_auth_port)
        FORGO_AUTH_ISSUER  = var.forgo_auth_issuer
        FORGO_AUTH_WORKERS = tostring(var.forgo_auth_workers)
        # The load balancer says who the client is
        FORGO_AUTH_TRUSTED_PROXIES = data.aws_vpc.this.cidr_block
      }, var.forgo_auth_extra_env) : { name = k, value = v }]

      secrets = [for k, arn in local.secrets : { name = k, valueFrom = arn }]

      user                   = "65534:65534"
      readonlyRootFilesystem = true
      linuxParameters        = { capabilities = { drop = ["ALL"] } }

      logConfiguration = {
        logDriver = "awslogs"
        options = {
          "awslogs-group"         = aws_cloudwatch_log_group.this.name
          "awslogs-region"        = data.aws_region.current.name
          "awslogs-stream-prefix" = "forgo-auth"
        }
      }

      healthCheck = {
        # The image has no shell and no wget
        command     = ["CMD", "/forgo-auth", "--server", "http://localhost:${var.forgo_auth_port}", "health"]
        interval    = 15
        timeout     = 5
        retries     = 3
        startPeriod = 10
      }
    }
  ])
}

data "aws_region" "current" {}

# -- ECS service ---------------------------------------------------------------

resource "aws_ecs_service" "this" {
  name            = var.name
  cluster         = aws_ecs_cluster.this.id
  task_definition = aws_ecs_task_definition.this.arn
  desired_count   = var.desired_count
  launch_type     = "FARGATE"
  tags            = var.tags

  network_configuration {
    subnets          = local.ecs_subnets
    security_groups  = [aws_security_group.ecs.id]
    assign_public_ip = var.assign_public_ip
  }

  load_balancer {
    target_group_arn = aws_lb_target_group.this.arn
    container_name   = "forgo-auth-server"
    container_port   = var.forgo_auth_port
  }

  depends_on = [aws_lb_listener.https, aws_iam_role_policy.secrets]
}
