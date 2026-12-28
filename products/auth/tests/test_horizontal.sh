#!/usr/bin/env bash
#
# test_horizontal.sh - Horizontal scaling test
#
# Starts two forgo-auth-server replicas sharing a database and verifies
# cross-instance state sharing: clients, tokens, device codes, and revocation
# all work across replicas.
#
# Usage:
#     ./tests/test_horizontal.sh                            # SQLite (default)
#     STORE=postgres://user:pass@host/db ./tests/test_horizontal.sh  # Postgres
#
# The STORE env var selects the backend:
#   - Empty or unset:       SQLite (auto-creates temp DB)
#   - sqlite:/path/to/db:   SQLite at the given path
#   - postgres://...:       PostgreSQL (database must already exist)
#   - postgresql://...:     PostgreSQL (alias)

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
BUILD="$REPO_ROOT/build"
BIN="$BUILD/bin/forgo-auth-server"
PORT_A=18091
PORT_B=18092
ADMIN_TOKEN="ha-test-token-$(date +%s)"
STORE="${STORE:-}"
KEYFILE="/tmp/forgo-auth-ha-key-$$.pem"
CONFIG_A="/tmp/forgo-auth-ha-a-$$.json"
CONFIG_B="/tmp/forgo-auth-ha-b-$$.json"
PID_A=""
PID_B=""

. "$SCRIPT_DIR/lib.sh"

# -- Detect backend ----------------------------------------------------------

SQLITE_DB=""
if [ -z "$STORE" ]; then
    STORE="sqlite:/tmp/forgo-auth-ha-test-$$.db"
fi

if [[ "$STORE" == sqlite:* ]]; then
    BACKEND="sqlite"
    SQLITE_DB="${STORE#sqlite:}"
    MAKE_FLAGS="SQLITE=1"
elif [[ "$STORE" == postgres://* ]] || [[ "$STORE" == postgresql://* ]]; then
    BACKEND="postgres"
    MAKE_FLAGS="POSTGRES=1"
else
    echo "ERROR: unsupported store URI: $STORE"
    exit 1
fi

STORE_URI="$STORE"

cleanup() {
    cleanup_pids "$PID_A" "$PID_B"
    rm -f "$CONFIG_A" "$CONFIG_B" "$KEYFILE"
    if [ -n "$SQLITE_DB" ]; then
        rm -f "$SQLITE_DB" "$SQLITE_DB-wal" "$SQLITE_DB-shm"
    fi
}
trap cleanup EXIT

# -- Build -------------------------------------------------------------------

echo "Building forgo-auth-server with $MAKE_FLAGS..."
make -C "$REPO_ROOT" $MAKE_FLAGS forgo-auth-server 2>&1 | tail -1

if [ ! -x "$BIN" ]; then
    echo "ERROR: forgo-auth-server binary not found at $BIN"
    exit 1
fi

# -- Shared signing key -------------------------------------------------------
# Both replicas MUST use the same Ed25519 key so that JWTs issued by one
# can be verified by the other. Without this, introspection fails cross-replica.

openssl genpkey -algorithm ed25519 -out "$KEYFILE" 2>/dev/null
if [ ! -f "$KEYFILE" ]; then
    echo "ERROR: failed to generate Ed25519 key (openssl required)"
    exit 1
fi

# -- Configs -----------------------------------------------------------------
# Both replicas share the same database, signing key, and admin token.

for port in $PORT_A $PORT_B; do
    cfg="/tmp/forgo-auth-ha-$(echo $port | tail -c 2)-$$.json"
    cat > "$cfg" <<EOF
{
  "port": $port,
  "signing_alg": "EdDSA",
  "privkey_path": "$KEYFILE",
  "admin_token": "$ADMIN_TOKEN",
  "access_token_ttl": 3600,
  "auth_code_ttl": 600,
  "store": "$STORE_URI",
  "domains": [
    {
      "domain_id": "test",
      "display_name": "Test",
      "default_role": "user",
      "client_ids": ["ha-confidential", "ha-public"],
      "scopes": {
        "api:read": "Read access",
        "api:write": "Write access"
      },
      "roles": {
        "user": { "scopes": ["api:read"] },
        "admin": { "scopes": ["api:read", "api:write"] }
      }
    }
  ],
  "clients": [
    {
      "client_id": "ha-confidential",
      "domain_id": "test",
      "client_secret": "ha-secret-123",
      "confidential": true,
      "grant_types": ["client_credentials"],
      "allowed_scopes": ["api:read", "api:write"],
      "default_role": "admin"
    },
    {
      "client_id": "ha-public",
      "domain_id": "test",
      "redirect_uri": "http://localhost:3000/callback",
      "confidential": false,
      "grant_types": ["authorization_code", "device_code"],
      "allowed_scopes": ["api:read"],
      "default_role": "user"
    }
  ]
}
EOF
done

CONFIG_A="/tmp/forgo-auth-ha-1-$$.json"
CONFIG_B="/tmp/forgo-auth-ha-2-$$.json"

# -- Start replicas ---------------------------------------------------------

echo ""
echo "Starting replica A on port $PORT_A..."
"$BIN" --config "$CONFIG_A" &
PID_A=$!

echo "Starting replica B on port $PORT_B..."
"$BIN" --config "$CONFIG_B" &
PID_B=$!

# Wait for both to be ready
for port in $PORT_A $PORT_B; do
    if ! wait_for_port "$port" 30; then
        echo "ERROR: replica on port $port failed to start"
        exit 1
    fi
done

echo ""
echo "Both replicas running. Store: $STORE_URI"

A="http://localhost:$PORT_A"
B="http://localhost:$PORT_B"
AUTH="Authorization: Bearer $ADMIN_TOKEN"

# ============================================================================
section "Health checks"
# ============================================================================

for port in $PORT_A $PORT_B; do
    RESP=$(curl -s "http://localhost:$port/api/v1/health")
    if echo "$RESP" | grep -q '"status":"ok"'; then
        pass "Replica on :$port health OK"
    else
        fail "Replica on :$port health" "$RESP"
    fi
done

# ============================================================================
section "Cross-replica client CRUD"
# ============================================================================

# Create client on A, read on B
RESP=$(curl -s -X POST -H "$AUTH" -H "Content-Type: application/json" \
    "$A/api/v1/clients" \
    -d '{"client_id":"cross-test","domain_id":"test","redirect_uri":"http://localhost/cb"}')
if echo "$RESP" | grep -q '"ok":true'; then
    pass "Create client on replica A"
else
    fail "Create client on replica A" "$RESP"
fi

# Read from B
RESP=$(curl -s -H "$AUTH" "$B/api/v1/clients/cross-test")
if echo "$RESP" | grep -q '"client_id":"cross-test"'; then
    pass "Read client from replica B (created on A)"
else
    fail "Read client from replica B" "$RESP"
fi

# List from B should include it
RESP=$(curl -s -H "$AUTH" "$B/api/v1/clients")
if echo "$RESP" | grep -q '"cross-test"'; then
    pass "List clients on B includes cross-test"
else
    fail "List clients on B" "$RESP"
fi

# Delete on B, verify gone on A
RESP=$(curl -s -X DELETE -H "$AUTH" "$B/api/v1/clients/cross-test")
if echo "$RESP" | grep -q '"ok":true'; then
    pass "Delete client on replica B"
else
    fail "Delete client on replica B" "$RESP"
fi

RESP=$(curl -s -H "$AUTH" "$A/api/v1/clients/cross-test")
if echo "$RESP" | grep -q '"error"' || ! echo "$RESP" | grep -q '"cross-test"'; then
    pass "Client gone from replica A after delete on B"
else
    fail "Client still visible on A" "$RESP"
fi

# ============================================================================
section "Cross-replica token issuance & introspection"
# ============================================================================

# Get token from A
RESP=$(curl -s -X POST "$A/oauth/token" \
    -d "grant_type=client_credentials&client_id=ha-confidential&client_secret=ha-secret-123&scope=api:read")
TOKEN_A=$(echo "$RESP" | sed -n 's/.*"access_token":"\([^"]*\)".*/\1/p')
if [ -n "$TOKEN_A" ]; then
    pass "Get access_token from replica A"
else
    fail "Get access_token from replica A" "$RESP"
fi

# Introspect token on B
if [ -n "$TOKEN_A" ]; then
    RESP=$(curl -s -X POST "$B/oauth/introspect" -H "$AUTH" -d "token=$TOKEN_A")
    if echo "$RESP" | grep -q '"active":true'; then
        pass "Introspect token on replica B (issued on A)"
    else
        fail "Introspect on B" "$RESP"
    fi
fi

# ============================================================================
section "Cross-replica token revocation"
# ============================================================================

# Revoke token on B
if [ -n "$TOKEN_A" ]; then
    HTTP_CODE=$(curl -so /dev/null -w '%{http_code}' -X POST "$B/oauth/revoke" \
        -d "token=$TOKEN_A&client_id=ha-confidential&client_secret=ha-secret-123")
    if [ "$HTTP_CODE" = "200" ]; then
        pass "Revoke token on replica B (issued on A)"
    else
        fail "Revoke on B" "HTTP $HTTP_CODE"
    fi

    # Introspect on A should show revoked
    RESP=$(curl -s -X POST "$A/oauth/introspect" -H "$AUTH" -d "token=$TOKEN_A")
    if echo "$RESP" | grep -q '"active":false'; then
        pass "Introspect on A shows revoked (revoked on B)"
    else
        fail "Introspect on A after revoke on B" "$RESP"
    fi
fi

# ============================================================================
section "Cross-replica device code flow"
# ============================================================================

# Start device flow on A
RESP=$(curl -s -X POST "$A/oauth/device/code" \
    -d "client_id=ha-public&scope=api:read")
USER_CODE=$(echo "$RESP" | sed -n 's/.*"user_code":"\([^"]*\)".*/\1/p')
DEVICE_CODE=$(echo "$RESP" | sed -n 's/.*"device_code":"\([^"]*\)".*/\1/p')

if [ -n "$DEVICE_CODE" ]; then
    pass "Start device flow on replica A"
else
    fail "Start device flow on A" "$RESP"
fi

# Approve on B (user submits code on different replica)
if [ -n "$USER_CODE" ]; then
    # The session was made on A
    SESSION=$(user_session "$A" "$AUTH" hauser)
    HTTP_CODE=$(curl -so /dev/null -w '%{http_code}' -X POST "$B/oauth/device" \
        -b "forgo_sid=$SESSION" -d "user_code=$USER_CODE&answer=approve")
    if [ "$HTTP_CODE" = "200" ]; then
        pass "Approve device code on replica B (started on A)"
    else
        fail "Approve on B" "HTTP $HTTP_CODE"
    fi
fi

# Exchange on A (poll comes back to original replica)
if [ -n "$DEVICE_CODE" ]; then
    RESP=$(curl -s -X POST "$A/oauth/token" \
        --data-urlencode "grant_type=urn:ietf:params:oauth:grant-type:device_code" \
        --data-urlencode "client_id=ha-public" \
        --data-urlencode "device_code=$DEVICE_CODE")
    if echo "$RESP" | grep -q '"access_token"'; then
        pass "Exchange device code on A (approved on B)"
    else
        fail "Exchange device code on A" "$RESP"
    fi
fi

# ============================================================================
section "Round-robin token issuance"
# ============================================================================

# Issue multiple tokens alternating between replicas
ALL_OK=1
for i in $(seq 1 5); do
    if [ $((i % 2)) -eq 1 ]; then
        URL="$A"
        LABEL="A"
    else
        URL="$B"
        LABEL="B"
    fi
    RESP=$(curl -s -X POST "$URL/oauth/token" \
        -d "grant_type=client_credentials&client_id=ha-confidential&client_secret=ha-secret-123&scope=api:read")
    if ! echo "$RESP" | grep -q '"access_token"'; then
        fail "Round-robin token #$i on $LABEL" "$RESP"
        ALL_OK=0
    fi
done
if [ "$ALL_OK" = "1" ]; then
    pass "5 round-robin tokens across A and B"
fi

# ============================================================================
# Summary
# ============================================================================

test_summary
