#!/usr/bin/env bash
#
# run_tests.sh - Smoke test suite for forgo-auth-server
#
# Builds forgo-auth-server, starts it with a test config, and runs curl-based
# smoke tests against all endpoints. Exits non-zero on any failure.
#
# Usage:
#     ./tests/run_tests.sh           # run from repo root
#     make test                       # via Makefile

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
BUILD="$REPO_ROOT/build"
BIN="$BUILD/bin/forgo-auth-server"
PORT=18080
ADMIN_TOKEN="test-admin-token-$(date +%s)"
CONFIG="${TMPDIR:-/tmp}/forgo-auth-test-$$.json"
STORE="${STORE:-}"  # e.g. sqlite:/tmp/forgo-auth-test.db  or  postgres://...
PID=""

. "$SCRIPT_DIR/lib.sh"

cleanup() {
    cleanup_pids "$PID"
    rm -f "$CONFIG"
    # Clean up SQLite test DB if used
    if [[ "$STORE" == sqlite:* ]]; then
        rm -f "${STORE#sqlite:}" "${STORE#sqlite:}-wal" "${STORE#sqlite:}-shm"
    fi
}
trap cleanup EXIT

# -- Build -------------------------------------------------------------------

echo "Building forgo-auth-server..."
make -C "$REPO_ROOT" forgo-auth-server 2>&1 | tail -1

if [ ! -x "$BIN" ]; then
    echo "ERROR: forgo-auth-server binary not found at $BIN"
    exit 1
fi

# -- Test config -------------------------------------------------------------

cat > "$CONFIG" <<EOF
{
  "port": $PORT,
  "signing_alg": "EdDSA",
  "admin_token": "$ADMIN_TOKEN",
  "access_token_ttl": 3600,
  "auth_code_ttl": 600,
  "domains": [
    {
      "domain_id": "test",
      "display_name": "Test",
      "audience_url": "http://localhost:$PORT",
      "scopes": {
        "api:read": "Read access",
        "api:write": "Write access"
      },
      "default_role": "user",
      "roles": {
        "user": { "scopes": ["api:read"] },
        "admin": { "scopes": ["api:read", "api:write"] }
      },
      "client_ids": ["test-public", "test-confidential"]
    }
  ],
  "clients": [
    {
      "client_id": "test-public",
      "redirect_uri": "http://localhost:3000/callback",
      "confidential": false,
      "grant_types": ["authorization_code", "device_code"],
      "allowed_scopes": ["api:read"],
      "domain_id": "test"
    },
    {
      "client_id": "test-confidential",
      "client_secret": "test-secret-123",
      "confidential": true,
      "grant_types": ["client_credentials"],
      "allowed_scopes": ["api:read", "api:write"],
      "domain_id": "test"
    }
  ]
}
EOF

# -- Start server ------------------------------------------------------------

echo "Starting forgo-auth-server on port $PORT..."
if [ -n "$STORE" ]; then
    echo "  Store: $STORE"
    "$BIN" --config "$CONFIG" --store "$STORE" &
else
    "$BIN" --config "$CONFIG" &
fi
PID=$!

if ! wait_for_port "$PORT" 20; then
    echo "ERROR: forgo-auth-server failed to start"
    exit 1
fi

echo ""
echo "Running tests..."
echo ""

BASE="http://localhost:$PORT"

# -- Health / Ready ----------------------------------------------------------

RESP=$(curl -s "$BASE/api/v1/health")
if echo "$RESP" | grep -q '"status":"ok"'; then
    pass "GET /api/v1/health"
else
    fail "GET /api/v1/health" "$RESP"
fi

RESP=$(curl -s "$BASE/api/v1/ready")
if echo "$RESP" | grep -q '"status":"ready"'; then
    pass "GET /api/v1/ready"
else
    fail "GET /api/v1/ready" "$RESP"
fi

# -- Discovery ---------------------------------------------------------------

RESP=$(curl -s "$BASE/.well-known/oauth-authorization-server")
if echo "$RESP" | grep -q '"issuer"'; then
    pass "GET /.well-known/oauth-authorization-server"
else
    fail "GET /.well-known/oauth-authorization-server" "$RESP"
fi

# -- JWKS --------------------------------------------------------------------

RESP=$(curl -s "$BASE/.well-known/jwks.json")
if echo "$RESP" | grep -q '"keys"'; then
    pass "GET /.well-known/jwks.json"
else
    fail "GET /.well-known/jwks.json" "$RESP"
fi

# -- Authorization page ------------------------------------------------------

HTTP_CODE=$(curl -so /dev/null -w '%{http_code}' \
    "$BASE/oauth/authorize?client_id=test-public&redirect_uri=http://localhost:3000/callback&response_type=code&scope=api:read&code_challenge=E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM&code_challenge_method=S256")
if [ "$HTTP_CODE" = "200" ] || [ "$HTTP_CODE" = "302" ]; then
    pass "GET /oauth/authorize (auth page)"
else
    fail "GET /oauth/authorize (auth page)" "HTTP $HTTP_CODE"
fi

# -- Client Credentials Flow -------------------------------------------------

RESP=$(curl -s -X POST "$BASE/oauth/token" \
    -d "grant_type=client_credentials&client_id=test-confidential&client_secret=test-secret-123&scope=api:read")
if echo "$RESP" | grep -q '"access_token"'; then
    pass "POST /oauth/token (client_credentials)"
else
    fail "POST /oauth/token (client_credentials)" "$RESP"
fi

# -- Device Authorization Flow -----------------------------------------------

RESP=$(curl -s -X POST "$BASE/oauth/device/code" \
    -d "client_id=test-public&scope=api:read")
if echo "$RESP" | grep -q '"device_code"'; then
    pass "POST /oauth/device/code"
else
    fail "POST /oauth/device/code" "$RESP"
fi

# Extract user_code for approval
USER_CODE=$(echo "$RESP" | sed -n 's/.*"user_code":"\([^"]*\)".*/\1/p')
DEVICE_CODE=$(echo "$RESP" | sed -n 's/.*"device_code":"\([^"]*\)".*/\1/p')

if [ -n "$USER_CODE" ]; then
    # Nobody is logged in: no approval
    HTTP_CODE=$(curl -so /dev/null -w '%{http_code}' -X POST "$BASE/oauth/device" \
        -d "user_code=$USER_CODE&answer=approve")
    [ "$HTTP_CODE" = "302" ] && \
        pass "POST /oauth/device with no login goes to the login page" || \
        fail "POST /oauth/device with no login" "HTTP $HTTP_CODE"

    # Approve the device code
    SESSION=$(user_session "$BASE" "Authorization: Bearer $ADMIN_TOKEN" devuser)
    HTTP_CODE=$(curl -so /dev/null -w '%{http_code}' -X POST "$BASE/oauth/device" \
        -b "forgo_sid=$SESSION" -d "user_code=$USER_CODE&answer=approve")
    if [ "$HTTP_CODE" = "200" ]; then
        pass "POST /oauth/device (approve)"
    else
        fail "POST /oauth/device (approve)" "HTTP $HTTP_CODE"
    fi

    # Exchange device code for token
    RESP=$(curl -s -X POST "$BASE/oauth/token" \
        --data-urlencode "grant_type=urn:ietf:params:oauth:grant-type:device_code" \
        --data-urlencode "client_id=test-public" \
        --data-urlencode "device_code=$DEVICE_CODE" || true)
    if echo "$RESP" | grep -q '"access_token"'; then
        pass "POST /oauth/token (device_code exchange)"
    else
        fail "POST /oauth/token (device_code exchange)" "$RESP"
    fi
fi

# -- Device verification page ------------------------------------------------

HTTP_CODE=$(curl -so /dev/null -w '%{http_code}' -b "forgo_sid=$SESSION" "$BASE/oauth/device")
if [ "$HTTP_CODE" = "200" ]; then
    pass "GET /oauth/device (verification page)"
else
    fail "GET /oauth/device (verification page)" "HTTP $HTTP_CODE"
fi

# -- Admin CRUD (requires auth) ---------------------------------------------

AUTH="Authorization: Bearer $ADMIN_TOKEN"

# List clients
RESP=$(curl -s -H "$AUTH" "$BASE/api/v1/clients")
if echo "$RESP" | grep -q '"clients"'; then
    pass "GET /api/v1/clients"
else
    fail "GET /api/v1/clients" "$RESP"
fi

# Add a client
RESP=$(curl -s -X POST -H "$AUTH" -H "Content-Type: application/json" \
    "$BASE/api/v1/clients" \
    -d '{"domain_id":"test","client_id":"test-dynamic","redirect_uri":"http://localhost/cb"}')
if echo "$RESP" | grep -q '"ok":true'; then
    pass "POST /api/v1/clients (create)"
else
    fail "POST /api/v1/clients (create)" "$RESP"
fi

# Get client
RESP=$(curl -s -H "$AUTH" "$BASE/api/v1/clients/test-dynamic")
if echo "$RESP" | grep -q '"client_id":"test-dynamic"'; then
    pass "GET /api/v1/clients/:id"
else
    fail "GET /api/v1/clients/:id" "$RESP"
fi

# Delete client
RESP=$(curl -s -X DELETE -H "$AUTH" "$BASE/api/v1/clients/test-dynamic")
if echo "$RESP" | grep -q '"ok":true'; then
    pass "DELETE /api/v1/clients/:id"
else
    fail "DELETE /api/v1/clients/:id" "$RESP"
fi

# List scopes (domain-scoped)
RESP=$(curl -s -H "$AUTH" "$BASE/api/v1/scopes?domain_id=test")
if echo "$RESP" | grep -q '"scopes"'; then
    pass "GET /api/v1/scopes?domain_id=test"
else
    fail "GET /api/v1/scopes?domain_id=test" "$RESP"
fi

# Add scope (requires domain_id)
RESP=$(curl -s -X POST -H "$AUTH" -H "Content-Type: application/json" \
    "$BASE/api/v1/scopes" \
    -d '{"name":"test:scope","description":"Test scope","domain_id":"test"}')
if echo "$RESP" | grep -q '"ok":true'; then
    pass "POST /api/v1/scopes (create with domain_id)"
else
    fail "POST /api/v1/scopes (create with domain_id)" "$RESP"
fi

# Scope without domain_id returns 400
RESP=$(curl -s -X POST -H "$AUTH" -H "Content-Type: application/json" \
    "$BASE/api/v1/scopes" \
    -d '{"name":"bad","description":"no domain"}')
HTTP_CODE=$(echo "$RESP" | grep -c 'domain_id required' || true)
if [ "$HTTP_CODE" -gt 0 ]; then
    pass "POST /api/v1/scopes without domain_id returns error"
else
    fail "POST /api/v1/scopes without domain_id" "$RESP"
fi

# Delete scope (with domain_id)
RESP=$(curl -s -X DELETE -H "$AUTH" "$BASE/api/v1/scopes/test:scope?domain_id=test")
if echo "$RESP" | grep -q '"ok":true'; then
    pass "DELETE /api/v1/scopes/:name?domain_id=test"
else
    fail "DELETE /api/v1/scopes/:name?domain_id=test" "$RESP"
fi

# List roles (domain-scoped)
RESP=$(curl -s -H "$AUTH" "$BASE/api/v1/roles?domain_id=test")
if echo "$RESP" | grep -q '"roles"'; then
    pass "GET /api/v1/roles?domain_id=test"
else
    fail "GET /api/v1/roles?domain_id=test" "$RESP"
fi

# Add role (requires domain_id)
RESP=$(curl -s -X POST -H "$AUTH" -H "Content-Type: application/json" \
    "$BASE/api/v1/roles" \
    -d '{"name":"test-role","scopes":["api:read"],"domain_id":"test"}')
if echo "$RESP" | grep -q '"ok":true'; then
    pass "POST /api/v1/roles (create with domain_id)"
else
    fail "POST /api/v1/roles (create with domain_id)" "$RESP"
fi

# Delete role (with domain_id)
RESP=$(curl -s -X DELETE -H "$AUTH" "$BASE/api/v1/roles/test-role?domain_id=test")
if echo "$RESP" | grep -q '"ok":true'; then
    pass "DELETE /api/v1/roles/:name?domain_id=test"
else
    fail "DELETE /api/v1/roles/:name?domain_id=test" "$RESP"
fi

# Config reload
RESP=$(curl -s -X POST -H "$AUTH" "$BASE/api/v1/config/reload")
if echo "$RESP" | grep -q '"ok":true'; then
    pass "POST /api/v1/config/reload"
else
    fail "POST /api/v1/config/reload" "$RESP"
fi

# -- Token Revocation (RFC 7009) ---------------------------------------------

# Get a token to revoke
RESP=$(curl -s -X POST "$BASE/oauth/token" \
    -d "grant_type=client_credentials&client_id=test-confidential&client_secret=test-secret-123&scope=api:read")
REVOKE_TOKEN=$(echo "$RESP" | sed -n 's/.*"access_token":"\([^"]*\)".*/\1/p')

if [ -n "$REVOKE_TOKEN" ]; then
    HTTP_CODE=$(curl -so /dev/null -w '%{http_code}' -X POST "$BASE/oauth/revoke" \
        -d "token=$REVOKE_TOKEN&client_id=test-confidential&client_secret=test-secret-123")
    if [ "$HTTP_CODE" = "200" ]; then
        pass "POST /oauth/revoke (access_token)"
    else
        fail "POST /oauth/revoke (access_token)" "HTTP $HTTP_CODE"
    fi
fi

# -- Token Introspection (RFC 7662) ------------------------------------------

# Get a fresh token to introspect
RESP=$(curl -s -X POST "$BASE/oauth/token" \
    -d "grant_type=client_credentials&client_id=test-confidential&client_secret=test-secret-123&scope=api:read")
INTROSPECT_TOKEN=$(echo "$RESP" | sed -n 's/.*"access_token":"\([^"]*\)".*/\1/p')

if [ -n "$INTROSPECT_TOKEN" ]; then
    RESP=$(curl -s -X POST "$BASE/oauth/introspect" -H "$AUTH" -d "token=$INTROSPECT_TOKEN")
    if echo "$RESP" | grep -q '"active":true'; then
        pass "POST /oauth/introspect (active token)"
    else
        fail "POST /oauth/introspect (active token)" "$RESP"
    fi
fi

# Introspect the revoked token
if [ -n "$REVOKE_TOKEN" ]; then
    RESP=$(curl -s -X POST "$BASE/oauth/introspect" -H "$AUTH" -d "token=$REVOKE_TOKEN")
    if echo "$RESP" | grep -q '"active":false'; then
        pass "POST /oauth/introspect (revoked token)"
    else
        fail "POST /oauth/introspect (revoked token)" "$RESP"
    fi
fi

# Introspect without auth should be rejected
RESP=$(curl -s -X POST "$BASE/oauth/introspect" -d "token=anything")
if echo "$RESP" | grep -q '"error"'; then
    pass "POST /oauth/introspect (no auth -> 401)"
else
    fail "POST /oauth/introspect (no auth -> 401)" "$RESP"
fi

# -- 404 handling ------------------------------------------------------------

HTTP_CODE=$(curl -so /dev/null -w '%{http_code}' "$BASE/nonexistent")
if [ "$HTTP_CODE" = "404" ]; then
    pass "GET /nonexistent (404)"
else
    fail "GET /nonexistent (404)" "HTTP $HTTP_CODE"
fi

# -- Unauthorized access -----------------------------------------------------

HTTP_CODE=$(curl -so /dev/null -w '%{http_code}' "$BASE/api/v1/clients")
if [ "$HTTP_CODE" = "401" ]; then
    pass "GET /api/v1/clients (no auth -> 401)"
else
    fail "GET /api/v1/clients (no auth -> 401)" "HTTP $HTTP_CODE"
fi

# -- Static assets -----------------------------------------------------------

HTTP_CODE=$(curl -so /dev/null -w '%{http_code}' "$BASE/static/pages.css")
if [ "$HTTP_CODE" = "200" ]; then
    pass "GET /static/pages.css"
else
    fail "GET /static/pages.css" "HTTP $HTTP_CODE"
fi

HTTP_CODE=$(curl -so /dev/null -w '%{http_code}' "$BASE/static/admin/main.js")
if [ "$HTTP_CODE" = "200" ]; then
    pass "GET /static/admin/main.js"
else
    fail "GET /static/admin/main.js" "HTTP $HTTP_CODE"
fi

HTTP_CODE=$(curl -so /dev/null -w '%{http_code}' "$BASE/static/nonexistent.js")
if [ "$HTTP_CODE" = "404" ]; then
    pass "GET /static/nonexistent.js (404)"
else
    fail "GET /static/nonexistent.js (404)" "HTTP $HTTP_CODE"
fi

# -- Admin login page (no session -> login form) -----------------------------

RESP=$(curl -s "$BASE/admin/")
if echo "$RESP" | grep -q 'login\|Login\|token'; then
    pass "GET /admin/ (no session -> login page)"
else
    fail "GET /admin/ (no session -> login page)" "got dashboard instead of login"
fi

# -- Admin login flow --------------------------------------------------------

# Login with correct token
RESP=$(curl -s -D- -X POST "$BASE/admin/login" -d "token=$ADMIN_TOKEN")
if echo "$RESP" | grep -q 'Set-Cookie: forgo_admin='; then
    pass "POST /admin/login (correct token -> session cookie)"
else
    fail "POST /admin/login (correct token -> session cookie)" "$RESP"
fi

# Extract session cookie
SESSION_COOKIE=$(echo "$RESP" | grep -i 'Set-Cookie: forgo_admin=' | sed 's/.*forgo_admin=\([^;]*\).*/\1/' | tr -d '\r')

# Access admin dashboard with session cookie
if [ -n "$SESSION_COOKIE" ]; then
    RESP=$(curl -s -b "forgo_admin=$SESSION_COOKIE" "$BASE/admin/")
    if echo "$RESP" | grep -q 'admin/main.js'; then
        pass "GET /admin/ (with session cookie -> dashboard)"
    else
        fail "GET /admin/ (with session cookie -> dashboard)" "did not get dashboard"
    fi

    # Admin-scoped API: cookie auth works via /admin/api/v1/ prefix
    RESP=$(curl -s -b "forgo_admin=$SESSION_COOKIE" "$BASE/admin/api/v1/clients")
    if echo "$RESP" | grep -q '"clients"'; then
        pass "GET /admin/api/v1/clients (cookie auth)"
    else
        fail "GET /admin/api/v1/clients (cookie auth)" "$RESP"
    fi
fi

# Login with wrong token
HTTP_CODE=$(curl -so /dev/null -w '%{http_code}' -X POST "$BASE/admin/login" -d "token=wrong-token")
if [ "$HTTP_CODE" = "200" ]; then
    pass "POST /admin/login (wrong token -> login page)"
else
    fail "POST /admin/login (wrong token -> login page)" "HTTP $HTTP_CODE"
fi

# -- Admin logout ------------------------------------------------------------

if [ -n "$SESSION_COOKIE" ]; then
    RESP=$(curl -s -D- -X POST -b "forgo_admin=$SESSION_COOKIE" "$BASE/admin/logout")
    if echo "$RESP" | grep -q 'Max-Age=0'; then
        pass "POST /admin/logout (clears cookie)"
    else
        fail "POST /admin/logout (clears cookie)" "$RESP"
    fi
fi

# -- Summary -----------------------------------------------------------------

test_summary
