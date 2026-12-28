#!/bin/sh
# scripts/k8s-testbed.sh — Local Kubernetes testbed for forgo-auth.
#
# Spins up a kind cluster, builds the Docker image, deploys forgo-auth,
# seeds data, and runs a smoke test. Tears down on exit or via --down.
#
# Prerequisites: docker, kind (or k3d), kubectl
#
# Usage:
#   ./scripts/k8s-testbed.sh          # Full lifecycle: up → test → keep running
#   ./scripts/k8s-testbed.sh --down   # Tear down the cluster
#   ./scripts/k8s-testbed.sh --test   # Run tests against existing cluster
#
# The cluster is named "forgo-testbed" and exposes port 30080 on localhost.

set -e

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(dirname "$SCRIPT_DIR")"
CLUSTER="forgo-testbed"
IMAGE="forgo-auth-server:testbed"
NAMESPACE="default"
ADMIN_TOKEN="testbed-admin-token"
NODE_PORT=30080
BASE="http://localhost:$NODE_PORT"

# The cluster's own configuration. The one of kubectl, and which cluster it is
# set to, are neither used nor changed.
KUBE="$ROOT/build/testbed-kubeconfig"
kctl() { kubectl --kubeconfig "$KUBE" "$@"; }

# ── Helpers ──────────────────────────────────────────────────────────────────

info()  { printf "\033[1m==>\033[0m %s\n" "$1"; }
ok()    { printf "\033[32m  ✓\033[0m %s\n" "$1"; }
err()   { printf "\033[31m  ✗\033[0m %s\n" "$1" >&2; }
dim()   { printf "\033[2m    %s\033[0m\n" "$1"; }

need_cmd() {
  if ! command -v "$1" >/dev/null 2>&1; then
    err "Required: $1 — install it first"
    exit 1
  fi
}

wait_ready() {
  local max=$1
  local i=0
  while [ $i -lt $max ]; do
    if kctl get pods -l app=forgo-auth -o jsonpath='{.items[0].status.containerStatuses[0].ready}' 2>/dev/null | grep -q true; then
      return 0
    fi
    sleep 2
    i=$((i + 1))
  done
  return 1
}

# ── Tear down ────────────────────────────────────────────────────────────────

cmd_down() {
  info "Tearing down cluster: $CLUSTER"
  if command -v kind >/dev/null 2>&1; then
    kind delete cluster --name "$CLUSTER" --kubeconfig "$KUBE" 2>/dev/null || true
  elif command -v k3d >/dev/null 2>&1; then
    k3d cluster delete "$CLUSTER" 2>/dev/null || true
  fi
  ok "Cluster deleted"
}

# ── Run tests against existing cluster ───────────────────────────────────────

cmd_test() {
  info "Running smoke tests against $BASE"

  PASS=0
  FAIL=0

  check() {
    local desc="$1" expect="$2" actual="$3"
    if echo "$actual" | grep -q "$expect"; then
      ok "$desc"
      PASS=$((PASS + 1))
    else
      err "$desc (expected: $expect, got: $actual)"
      FAIL=$((FAIL + 1))
    fi
  }

  check_status() {
    local desc="$1" expect="$2" actual="$3"
    if [ "$actual" = "$expect" ]; then
      ok "$desc"
      PASS=$((PASS + 1))
    else
      err "$desc (expected HTTP $expect, got $actual)"
      FAIL=$((FAIL + 1))
    fi
  }

  AUTH="Authorization: Bearer $ADMIN_TOKEN"

  # Health
  RESP=$(curl -sf "$BASE/api/v1/health" 2>/dev/null || echo "")
  check "GET /api/v1/health" '"status":"ok"' "$RESP"

  # Ready
  RESP=$(curl -sf "$BASE/api/v1/ready" 2>/dev/null || echo "")
  check "GET /api/v1/ready" '"status":"ready"' "$RESP"

  # Discovery
  RESP=$(curl -sf "$BASE/.well-known/openid-configuration" 2>/dev/null || echo "")
  check "OIDC discovery" '"issuer"' "$RESP"

  # JWKS
  RESP=$(curl -sf "$BASE/.well-known/jwks.json" 2>/dev/null || echo "")
  check "JWKS endpoint" '"keys"' "$RESP"

  # Admin — list clients (from config)
  RESP=$(curl -sf -H "$AUTH" "$BASE/api/v1/clients" 2>/dev/null || echo "")
  check "List clients" '"clients"' "$RESP"

  # Admin — create domain
  STATUS=$(curl -s -o /dev/null -w "%{http_code}" -X POST -H "$AUTH" \
    -H "Content-Type: application/json" \
    "$BASE/api/v1/domains" \
    -d '{"domain_id":"k8s-test","display_name":"K8s Test"}' 2>/dev/null || echo "000")
  check_status "Create domain" "201" "$STATUS"

  # Admin — create scope (domain-scoped)
  STATUS=$(curl -s -o /dev/null -w "%{http_code}" -X POST -H "$AUTH" \
    -H "Content-Type: application/json" \
    "$BASE/api/v1/scopes" \
    -d '{"name":"test:read","description":"Test read","domain_id":"k8s-test"}' 2>/dev/null || echo "000")
  check_status "Create scope (domain-scoped)" "201" "$STATUS"

  # Admin — create role (domain-scoped)
  STATUS=$(curl -s -o /dev/null -w "%{http_code}" -X POST -H "$AUTH" \
    -H "Content-Type: application/json" \
    "$BASE/api/v1/roles" \
    -d '{"name":"tester","scopes":["test:read"],"domain_id":"k8s-test"}' 2>/dev/null || echo "000")
  check_status "Create role (domain-scoped)" "201" "$STATUS"

  # Admin — list scopes with domain_id
  RESP=$(curl -sf -H "$AUTH" "$BASE/api/v1/scopes?domain_id=k8s-test" 2>/dev/null || echo "")
  check "List scopes (domain-scoped)" '"test:read"' "$RESP"

  # Admin — list roles with domain_id
  RESP=$(curl -sf -H "$AUTH" "$BASE/api/v1/roles?domain_id=k8s-test" 2>/dev/null || echo "")
  check "List roles (domain-scoped)" '"tester"' "$RESP"

  # Client credentials (requires confidential client from config)
  RESP=$(curl -s -X POST "$BASE/oauth/token" \
    -d "grant_type=client_credentials&client_id=web-app" 2>/dev/null || echo "")
  # web-app is public, should fail
  check "Public client CC rejected" '"error"' "$RESP"

  echo ""
  info "Results: $PASS passed, $FAIL failed"
  [ "$FAIL" -eq 0 ] || exit 1
}

# ── Main: bring up cluster ───────────────────────────────────────────────────

cmd_up() {
  need_cmd docker
  need_cmd kubectl

  # Prefer kind, fall back to k3d
  TOOL=""
  if command -v kind >/dev/null 2>&1; then
    TOOL="kind"
  elif command -v k3d >/dev/null 2>&1; then
    TOOL="k3d"
  else
    err "Neither 'kind' nor 'k3d' found. Install one:"
    dim "brew install kind     # or"
    dim "brew install k3d"
    exit 1
  fi

  info "Using: $TOOL"

  mkdir -p "$ROOT/build"

  # Check if cluster already exists
  if [ "$TOOL" = "kind" ]; then
    if kind get clusters 2>/dev/null | grep -q "^${CLUSTER}$"; then
      info "Cluster $CLUSTER already exists"
    else
      info "Creating kind cluster: $CLUSTER"
      cat <<EOF | kind create cluster --name "$CLUSTER" --kubeconfig "$KUBE" --config -
kind: Cluster
apiVersion: kind.x-k8s.io/v1alpha4
nodes:
  - role: control-plane
    extraPortMappings:
      - containerPort: $NODE_PORT
        hostPort: $NODE_PORT
        protocol: TCP
EOF
      ok "Cluster created"
    fi
  else
    if k3d cluster list 2>/dev/null | grep -q "$CLUSTER"; then
      info "Cluster $CLUSTER already exists"
    else
      info "Creating k3d cluster: $CLUSTER"
      k3d cluster create "$CLUSTER" --kubeconfig-update-default=false -p "${NODE_PORT}:${NODE_PORT}@server:0"
      ok "Cluster created"
    fi
  fi

  (
    umask 077
    if [ "$TOOL" = "kind" ]; then
      kind get kubeconfig --name "$CLUSTER"
    else
      k3d kubeconfig get "$CLUSTER"
    fi > "$KUBE"
  )

  # Build Docker image
  info "Building Docker image: $IMAGE"
  docker build -q -f "$ROOT/deploy/docker/Dockerfile" -t "$IMAGE" "$ROOT"
  ok "Image built"

  # Load into cluster
  info "Loading image into cluster..."
  if [ "$TOOL" = "kind" ]; then
    kind load docker-image "$IMAGE" --name "$CLUSTER"
  else
    k3d image import "$IMAGE" --cluster "$CLUSTER"
  fi
  ok "Image loaded"

  # Generate testbed manifests
  info "Deploying forgo-auth..."

  # Secret with testbed token
  kctl apply -f - <<EOF
apiVersion: v1
kind: Secret
metadata:
  name: forgo-auth-secrets
  labels:
    app: forgo-auth
type: Opaque
stringData:
  admin-token: "$ADMIN_TOKEN"
EOF

  # ConfigMap (use existing)
  kctl apply -f "$ROOT/deploy/k8s/configmap.yaml"

  # Service — override to NodePort
  kctl apply -f - <<EOF
apiVersion: v1
kind: Service
metadata:
  name: forgo-auth
  labels:
    app: forgo-auth
spec:
  type: NodePort
  selector:
    app: forgo-auth
  ports:
    - name: http
      port: 80
      targetPort: 8080
      nodePort: $NODE_PORT
      protocol: TCP
EOF

  # Deployment — use testbed image
  kctl apply -f - <<EOF
apiVersion: apps/v1
kind: Deployment
metadata:
  name: forgo-auth
  labels:
    app: forgo-auth
spec:
  replicas: 1
  selector:
    matchLabels:
      app: forgo-auth
  template:
    metadata:
      labels:
        app: forgo-auth
    spec:
      enableServiceLinks: false
      containers:
        - name: forgo-auth-server
          image: $IMAGE
          imagePullPolicy: Never
          args: ["--config", "/etc/forgo-auth/config.json"]
          ports:
            - containerPort: 8080
          env:
            - name: FORGO_AUTH_ISSUER
              value: "http://localhost:$NODE_PORT"
            - name: FORGO_AUTH_ADMIN_TOKEN
              valueFrom:
                secretKeyRef:
                  name: forgo-auth-secrets
                  key: admin-token
          volumeMounts:
            - name: config
              mountPath: /etc/forgo-auth
              readOnly: true
          livenessProbe:
            httpGet:
              path: /api/v1/health
              port: 8080
            initialDelaySeconds: 2
            periodSeconds: 10
          readinessProbe:
            httpGet:
              path: /api/v1/ready
              port: 8080
            initialDelaySeconds: 1
            periodSeconds: 5
          resources:
            requests:
              memory: "16Mi"
              cpu: "50m"
            limits:
              memory: "64Mi"
              cpu: "200m"
          securityContext:
            readOnlyRootFilesystem: true
            runAsNonRoot: true
            runAsUser: 65534
            allowPrivilegeEscalation: false
            capabilities:
              drop: ["ALL"]
      volumes:
        - name: config
          configMap:
            name: forgo-auth-config
EOF
  ok "Manifests applied"

  # Wait for ready
  info "Waiting for pod readiness..."
  if wait_ready 30; then
    ok "Pod ready"
  else
    err "Pod did not become ready in 60s"
    kctl get pods -l app=forgo-auth
    kctl logs -l app=forgo-auth --tail=20 2>/dev/null || true
    exit 1
  fi

  # Brief settle time for NodePort routing
  sleep 2

  echo ""
  info "forgo-auth running at $BASE"
  dim "Admin token: $ADMIN_TOKEN"
  dim ""
  dim "Try:"
  dim "  curl $BASE/api/v1/health"
  dim "  forgo-auth --server $BASE --token $ADMIN_TOKEN clients list"
  dim ""
  dim "Tear down:"
  dim "  ./scripts/k8s-testbed.sh --down"
  echo ""

  # Run smoke tests
  cmd_test
}

# ── Dispatch ─────────────────────────────────────────────────────────────────

case "${1:-}" in
  --down)  cmd_down ;;
  --test)  cmd_test ;;
  --help|-h)
    echo "Usage: $0 [--down | --test | --help]"
    echo ""
    echo "  (no args)  Create cluster, deploy, and test"
    echo "  --down     Delete the testbed cluster"
    echo "  --test     Run smoke tests against existing cluster"
    echo "  --help     Show this help"
    ;;
  *)       cmd_up ;;
esac
