# forgo-auth-server — DigitalOcean Kubernetes (DOKS) Terraform Module

Deploys a DigitalOcean Kubernetes cluster ready to run forgo-auth via the
included Helm chart, with optional Managed PostgreSQL and Container Registry.

## Architecture

```
Internet
   |
   v
DigitalOcean Load Balancer (provisioned by Helm ingress or Service type=LB)
   |
   v
DOKS cluster
   └── forgo-auth pods (deployed via Helm chart)
         |
         v
       Managed PostgreSQL (optional, VPC-internal)
```

## Prerequisites

- A DigitalOcean account and API token.
- Terraform >= 1.3 and the DigitalOcean provider ~> 2.0.
- Helm 3 (for deploying forgo-auth after the cluster is created).
- Export your DO token: `export DIGITALOCEAN_TOKEN="your-api-token"`

## Usage

### Step 1: Create the infrastructure

```hcl
module "forgo_k8s" {
  source = "./deploy/terraform/digitalocean-k8s"

  name   = "forgo-auth"
  region = "nyc3"

  # Cluster
  node_size  = "s-1vcpu-2gb"  # $12/mo per node
  node_count = 1

  # Container Registry (free tier)
  create_registry       = true
  registry_subscription = "starter"

  # Managed PostgreSQL ($15/mo)
  create_database = true
}
```

### Step 2: Connect to the cluster

```bash
# Save kubeconfig
terraform output -raw kubeconfig > ~/.kube/forgo-auth.yaml
export KUBECONFIG=~/.kube/forgo-auth.yaml

# Verify
kubectl get nodes
```

### Step 3: Push the Docker image

```bash
# Log in to DOCR
doctl registry login

# Tag and push
docker build -f deploy/docker/Dockerfile --build-arg POSTGRES=1 -t registry.digitalocean.com/forgo-auth/forgo-auth-server:v1.0.0 .
docker push registry.digitalocean.com/forgo-auth/forgo-auth-server:v1.0.0
```

### Step 4: A certificate

Passwords, codes and tokens go through this server, so it is reached by HTTPS
only. The load balancer has the certificate. If your domain's DNS is at
DigitalOcean, it makes one and renews it:

```bash
doctl compute certificate create --type lets_encrypt \
  --name forgo-auth --dns-names auth.example.com
```

Otherwise upload one with `--type custom`, or use an ingress controller with
cert-manager and the chart's `ingress` values instead of the next step's
`service`.

### Step 5: Deploy forgo-auth with Helm

```bash
# Make these once, and keep a copy: without the encryption key the data can't
# be read
umask 077
openssl genpkey -algorithm ed25519 -out signing-key.pem
cat > forgo-values.yaml <<EOF
image:
  repository: registry.digitalocean.com/forgo-auth/forgo-auth-server
  tag: v1.0.0
forgoAuth:
  issuer: https://auth.example.com
  store: "$(terraform output -raw database_uri)"
  # The load balancer and the nodes: whose X-Forwarded-For is believed
  trustedProxies: "10.0.0.0/8"
secret:
  adminToken: "$(head -c 32 /dev/urandom | base64)"
  encryptionKey: "$(head -c 32 /dev/urandom | base64)"
service:
  type: LoadBalancer
  port: 443
  annotations:
    service.beta.kubernetes.io/do-loadbalancer-protocol: "http"
    service.beta.kubernetes.io/do-loadbalancer-tls-ports: "443"
    service.beta.kubernetes.io/do-loadbalancer-certificate-name: "forgo-auth"
EOF

helm install forgo deploy/helm/forgo -f forgo-values.yaml \
  --set-file secret.signingKey=signing-key.pem
```

This creates a DigitalOcean Load Balancer ($12/mo) that takes HTTPS on port 443,
and nothing on port 80. Point your domain at its external IP:
`kubectl get service forgo`.

### Production configuration

```hcl
module "forgo_k8s" {
  source = "./deploy/terraform/digitalocean-k8s"

  name   = "forgo-auth"
  region = "nyc3"

  # HA control plane ($40/mo)
  ha_control_plane = true

  # Auto-scaling node pool
  node_size       = "s-1vcpu-2gb"
  node_auto_scale = true
  node_min        = 2
  node_max        = 5

  # Container Registry
  create_registry       = true
  registry_subscription = "basic"  # $5/mo, 5 GiB

  # HA PostgreSQL
  create_database     = true
  database_size       = "db-s-1vcpu-2gb"  # $30/mo
  database_node_count = 2                  # standby replica
}
```

## Variables

| Name | Description | Type | Default |
|------|-------------|------|---------|
| `name` | Name prefix for all resources | `string` | `"forgo-auth"` |
| `region` | DigitalOcean region slug | `string` | `"nyc3"` |
| `kubernetes_version_prefix` | K8s version prefix (latest patch auto-selected) | `string` | `"1.36"` |
| `ha_control_plane` | Enable HA control plane ($40/mo) | `bool` | `false` |
| `node_size` | Worker node Droplet size slug | `string` | `"s-1vcpu-2gb"` |
| `node_count` | Number of worker nodes | `number` | `1` |
| `node_auto_scale` | Enable node pool auto-scaling | `bool` | `false` |
| `node_min` | Minimum nodes (when auto-scaling) | `number` | `1` |
| `node_max` | Maximum nodes (when auto-scaling) | `number` | `3` |
| `create_registry` | Create a DOCR container registry | `bool` | `false` |
| `registry_subscription` | DOCR tier (starter, basic, professional) | `string` | `"starter"` |
| `create_database` | Create a Managed PostgreSQL cluster | `bool` | `false` |
| `database_size` | PostgreSQL instance size slug | `string` | `"db-s-1vcpu-1gb"` |
| `database_node_count` | Database nodes (1 = single, 2+ = HA) | `number` | `1` |
| `create_vpc` | Create a dedicated VPC | `bool` | `true` |

## Outputs

| Name | Description |
|------|-------------|
| `cluster_id` | DOKS cluster ID |
| `cluster_name` | DOKS cluster name |
| `cluster_endpoint` | Kubernetes API server endpoint |
| `kubeconfig` | Raw kubeconfig (sensitive) |
| `kubernetes_version` | Running Kubernetes version |
| `registry_endpoint` | DOCR server URL |
| `registry_name` | DOCR registry name |
| `database_uri` | PostgreSQL connection URI (sensitive) |
| `database_host` | PostgreSQL host |
| `database_port` | PostgreSQL port |
| `database_name` | PostgreSQL database name |

## Cost Estimate

| Configuration | Components | Est. Cost |
|--------------|------------|-----------|
| Dev / minimal | 1 node ($12) + free control plane | ~$12/mo |
| Dev + Postgres | 1 node ($12) + PostgreSQL ($15) | ~$27/mo |
| Dev + Postgres + LB | Above + Load Balancer ($12) | ~$39/mo |
| Production (HA) | HA CP ($40) + 2 nodes ($24) + PostgreSQL HA ($60) + LB ($12) + DOCR ($5) | ~$141/mo |

## Production Notes

- **Storage**: Use `create_database = true` for production. The `memory`
  default loses all data on restart.
- **Secrets**: Use Kubernetes Secrets or an external secrets operator for the
  admin token and database credentials. Do not commit them to source control.
- **Scaling**: The Helm chart supports HPA (Horizontal Pod Autoscaler). Enable
  it in `values.yaml` with `autoscaling.enabled: true`.
- **Upgrades**: DOKS handles control plane upgrades automatically. Node pool
  upgrades can be triggered via Terraform or the DO console.
- **Networking**: The VPC keeps database traffic private. The database firewall
  restricts connections to the Kubernetes cluster only.
