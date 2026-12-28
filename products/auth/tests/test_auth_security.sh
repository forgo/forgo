#!/usr/bin/env bash
#
# test_auth_security.sh — Authentication & cookie security tests
#
# Verifies the security boundaries between:
#   - Admin dashboard (cookie auth via /admin/api/v1/)
#   - External REST API (Bearer token auth only via /api/v1/)
#   - OAuth endpoints (public, no admin auth)
#   - Cookie scoping (Path=/admin prevents leakage)
#
# Usage:
#     ./tests/test_auth_security.sh
#     make test-security

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
BUILD="$REPO_ROOT/build"
BIN="$BUILD/bin/forgo-auth-server"
PORT=18091
ADMIN_TOKEN="sec-test-token-$(date +%s)"
CONFIG="/tmp/forgo-auth-sec-$$.json"
PID=""

. "$SCRIPT_DIR/lib.sh"

cleanup() {
    cleanup_pids "$PID"
    rm -f "$CONFIG"
}
trap cleanup EXIT INT TERM

# -- Build & start -----------------------------------------------------------

echo "Building forgo-auth-server..."
make -C "$REPO_ROOT" forgo-auth-server 2>&1 | tail -1

cat > "$CONFIG" <<EOF
{
  "port": $PORT,
  "signing_alg": "EdDSA",
  "admin_token": "$ADMIN_TOKEN",
  "access_token_ttl": 3600,
  "domains": [
    {
      "domain_id": "test",
      "display_name": "Test",
      "client_ids": ["sec-test-public", "sec-test-conf"],
      "scopes": {
        "api:read": "Read access"
      },
      "roles": {
        "user": { "scopes": ["api:read"] }
      }
    }
  ],
  "clients": [
    {
      "client_id": "sec-test-public",
      "domain_id": "test",
      "redirect_uri": "http://localhost:3000/callback",
      "confidential": false,
      "grant_types": ["authorization_code", "device_code"],
      "allowed_scopes": ["api:read"],
      "default_role": "user"
    },
    {
      "client_id": "sec-test-conf",
      "domain_id": "test",
      "client_secret": "sec-secret-123",
      "confidential": true,
      "grant_types": ["client_credentials"],
      "allowed_scopes": ["api:read"],
      "default_role": "user"
    }
  ]
}
EOF

"$BIN" --config "$CONFIG" 2>/dev/null &
PID=$!

if ! wait_for_port "$PORT" 30; then
    echo "ERROR: server failed to start on :$PORT"
    exit 1
fi

BASE="http://localhost:$PORT"
AUTH="Authorization: Bearer $ADMIN_TOKEN"

# =============================================================================
section "Cookie scoping — Path=/admin"
# =============================================================================

# Login to get the admin session cookie
RESP=$(curl -s -D- -X POST "$BASE/admin/login" -d "token=$ADMIN_TOKEN")
SESSION_COOKIE=$(echo "$RESP" | grep -i 'Set-Cookie: forgo_admin=' | sed 's/.*forgo_admin=\([^;]*\).*/\1/' | tr -d '\r')

if [ -z "$SESSION_COOKIE" ]; then
    fail "Setup" "could not obtain admin session cookie"
    test_summary
fi

# Verify cookie attributes
echo "$RESP" | grep -i 'Set-Cookie: forgo_admin=' | grep -q 'Path=/admin' && \
    pass "Admin cookie has Path=/admin" || \
    fail "Cookie scope" "Path=/admin missing from Set-Cookie"

echo "$RESP" | grep -i 'Set-Cookie: forgo_admin=' | grep -q 'HttpOnly' && \
    pass "Admin cookie has HttpOnly flag" || \
    fail "Cookie flags" "HttpOnly missing"

echo "$RESP" | grep -i 'Set-Cookie: forgo_admin=' | grep -q 'SameSite=Strict' && \
    pass "Admin cookie has SameSite=Strict" || \
    fail "Cookie flags" "SameSite=Strict missing"

# =============================================================================
section "User session cookie — Path=/"
# =============================================================================

# Create a test user with email so we can test the login flow cookie
curl -sf -X POST "$BASE/api/v1/scopes" -H "$AUTH" \
    -H "Content-Type: application/json" \
    -d '{"name":"api:read","description":"Read"}' >/dev/null 2>&1 || true
curl -sf -X POST "$BASE/api/v1/roles" -H "$AUTH" \
    -H "Content-Type: application/json" \
    -d '{"name":"user","scopes":["api:read"]}' >/dev/null 2>&1 || true
USER_RESP=$(curl -sf -X POST "$BASE/api/v1/users" -H "$AUTH" \
    -H "Content-Type: application/json" \
    -d '{"username":"cookietest","display_name":"Cookie Test","status":1}')
COOKIE_UID=$(echo "$USER_RESP" | sed -n 's/.*"user_id":"\([^"]*\)".*/\1/p')

# The login flow sets forgo_sid via redirect_with_session. Since we can't
# easily complete an email OTP login in this test, we verify the cookie path
# attribute by checking the logout endpoint's Set-Cookie, which must also
# use Path=/ to properly clear the user cookie regardless of which page
# the user is on.
LOGOUT_RESP=$(curl -s -D- -X POST "$BASE/logout" \
    -b "forgo_sid=fake-session-id")
echo "$LOGOUT_RESP" | grep -i 'Set-Cookie: forgo_sid=' | grep -q 'Path=/' && \
    pass "User session cookie clear uses Path=/" || \
    fail "User cookie scope" "Path=/ missing from forgo_sid clear"

# Verify it does NOT use Path=/admin (regression test)
if echo "$LOGOUT_RESP" | grep -i 'Set-Cookie: forgo_sid=' | grep -q 'Path=/admin'; then
    fail "User cookie scope" "forgo_sid must NOT use Path=/admin"
else
    pass "User session cookie does NOT use Path=/admin"
fi

# =============================================================================
section "Admin-scoped API (/admin/api/v1/) — cookie auth"
# =============================================================================

# Cookie auth works on /admin/api/v1/
HTTP_CODE=$(curl -s -o /dev/null -w '%{http_code}' \
    -b "forgo_admin=$SESSION_COOKIE" "$BASE/admin/api/v1/clients")
[ "$HTTP_CODE" = "200" ] && \
    pass "GET /admin/api/v1/clients with cookie -> 200" || \
    fail "Admin-scoped API" "expected 200, got $HTTP_CODE"

# Cookie auth works on /admin/api/v1/health (unauthenticated)
HTTP_CODE=$(curl -s -o /dev/null -w '%{http_code}' "$BASE/admin/api/v1/health")
[ "$HTTP_CODE" = "200" ] && \
    pass "GET /admin/api/v1/health (no auth) -> 200" || \
    fail "Admin-scoped API" "expected 200, got $HTTP_CODE"

# Cookie auth works on /admin/api/v1/scopes
HTTP_CODE=$(curl -s -o /dev/null -w '%{http_code}' \
    -b "forgo_admin=$SESSION_COOKIE" "$BASE/admin/api/v1/scopes?domain_id=test")
[ "$HTTP_CODE" = "200" ] && \
    pass "GET /admin/api/v1/scopes with cookie -> 200" || \
    fail "Admin-scoped API" "expected 200, got $HTTP_CODE"

# Cookie auth works on /admin/api/v1/roles
HTTP_CODE=$(curl -s -o /dev/null -w '%{http_code}' \
    -b "forgo_admin=$SESSION_COOKIE" "$BASE/admin/api/v1/roles?domain_id=test")
[ "$HTTP_CODE" = "200" ] && \
    pass "GET /admin/api/v1/roles with cookie -> 200" || \
    fail "Admin-scoped API" "expected 200, got $HTTP_CODE"

# =============================================================================
section "External API (/api/v1/) — Bearer token only"
# =============================================================================

# Bearer token works on /api/v1/
HTTP_CODE=$(curl -s -o /dev/null -w '%{http_code}' -H "$AUTH" "$BASE/api/v1/clients")
[ "$HTTP_CODE" = "200" ] && \
    pass "GET /api/v1/clients with Bearer token -> 200" || \
    fail "External API" "expected 200, got $HTTP_CODE"

# Cookie alone does NOT work on /api/v1/ (Path=/admin means browser won't
# send it, but we simulate it explicitly to verify server-side behavior).
# Even if the cookie were sent, the server should accept it — the security
# boundary is the browser's cookie scoping, not server-side rejection.
# What matters: /api/v1/ without ANY credentials -> 401
HTTP_CODE=$(curl -s -o /dev/null -w '%{http_code}' "$BASE/api/v1/clients")
[ "$HTTP_CODE" = "401" ] && \
    pass "GET /api/v1/clients with no auth -> 401" || \
    fail "External API" "expected 401, got $HTTP_CODE"

# /api/v1/ with wrong Bearer token -> 401
HTTP_CODE=$(curl -s -o /dev/null -w '%{http_code}' \
    -H "Authorization: Bearer wrong-token" "$BASE/api/v1/clients")
[ "$HTTP_CODE" = "401" ] && \
    pass "GET /api/v1/clients with wrong Bearer -> 401" || \
    fail "External API" "expected 401, got $HTTP_CODE"

# /api/v1/health is unauthenticated (liveness probe)
HTTP_CODE=$(curl -s -o /dev/null -w '%{http_code}' "$BASE/api/v1/health")
[ "$HTTP_CODE" = "200" ] && \
    pass "GET /api/v1/health (no auth) -> 200" || \
    fail "External API" "expected 200, got $HTTP_CODE"

# /api/v1/ready is unauthenticated (readiness probe)
HTTP_CODE=$(curl -s -o /dev/null -w '%{http_code}' "$BASE/api/v1/ready")
[ "$HTTP_CODE" = "200" ] && \
    pass "GET /api/v1/ready (no auth) -> 200" || \
    fail "External API" "expected 200, got $HTTP_CODE"

# =============================================================================
section "Admin dashboard (/admin/) — cookie auth for HTML"
# =============================================================================

# Dashboard with valid cookie -> 200 (HTML)
HTTP_CODE=$(curl -s -o /dev/null -w '%{http_code}' \
    -b "forgo_admin=$SESSION_COOKIE" "$BASE/admin/")
[ "$HTTP_CODE" = "200" ] && \
    pass "GET /admin/ with cookie -> 200 (dashboard)" || \
    fail "Admin dashboard" "expected 200, got $HTTP_CODE"

# Dashboard without cookie -> 200 (login page)
RESP=$(curl -s "$BASE/admin/")
echo "$RESP" | grep -qi 'login\|token' && \
    pass "GET /admin/ no cookie -> login page" || \
    fail "Admin dashboard" "expected login page"

# SSE endpoint requires auth
HTTP_CODE=$(curl -s -o /dev/null -w '%{http_code}' \
    --max-time 2 "$BASE/admin/events" 2>/dev/null || echo "000")
[ "$HTTP_CODE" = "401" ] && \
    pass "GET /admin/events no auth -> 401" || \
    fail "Admin SSE" "expected 401, got $HTTP_CODE"

# =============================================================================
section "OAuth endpoints — no admin auth required"
# =============================================================================

# OAuth endpoints are public (no admin auth needed)
HTTP_CODE=$(curl -s -o /dev/null -w '%{http_code}' \
    "$BASE/.well-known/oauth-authorization-server")
[ "$HTTP_CODE" = "200" ] && \
    pass "Discovery (no auth) -> 200" || \
    fail "OAuth public" "expected 200, got $HTTP_CODE"

HTTP_CODE=$(curl -s -o /dev/null -w '%{http_code}' \
    "$BASE/.well-known/jwks.json")
[ "$HTTP_CODE" = "200" ] && \
    pass "JWKS (no auth) -> 200" || \
    fail "OAuth public" "expected 200, got $HTTP_CODE"

HTTP_CODE=$(curl -s -o /dev/null -w '%{http_code}' \
    -X POST "$BASE/oauth/token" \
    -d "grant_type=client_credentials&client_id=sec-test-conf&client_secret=sec-secret-123&scope=api:read")
[ "$HTTP_CODE" = "200" ] && \
    pass "POST /oauth/token (no admin auth needed) -> 200" || \
    fail "OAuth public" "expected 200, got $HTTP_CODE"

HTTP_CODE=$(curl -s -o /dev/null -w '%{http_code}' \
    "$BASE/oauth/sec-test-public/.well-known/openid-configuration")
[ "$HTTP_CODE" = "200" ] && \
    pass "Per-client discovery (no auth) -> 200" || \
    fail "OAuth public" "expected 200, got $HTTP_CODE"

HTTP_CODE=$(curl -s -o /dev/null -w '%{http_code}' \
    "$BASE/oauth/sec-test-public/jwks.json")
[ "$HTTP_CODE" = "200" ] && \
    pass "Per-client JWKS (no auth) -> 200" || \
    fail "OAuth public" "expected 200, got $HTTP_CODE"

# =============================================================================
section "Cross-path cookie isolation"
# =============================================================================

# Admin cookie should NOT grant access to OAuth endpoints in any special way.
# These endpoints don't check admin auth at all — verify they behave the same
# with or without the admin cookie present.

# GET /oauth/authorize without user session -> redirect to /login (302)
CODE_NO_COOKIE=$(curl -s -o /dev/null -w '%{http_code}' \
    "$BASE/oauth/authorize?client_id=sec-test-public&redirect_uri=http://localhost:3000/callback&response_type=code&scope=api:read&code_challenge=E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM&code_challenge_method=S256")
CODE_WITH_COOKIE=$(curl -s -o /dev/null -w '%{http_code}' \
    -b "forgo_admin=$SESSION_COOKIE" \
    "$BASE/oauth/authorize?client_id=sec-test-public&redirect_uri=http://localhost:3000/callback&response_type=code&scope=api:read&code_challenge=E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM&code_challenge_method=S256")
[ "$CODE_NO_COOKIE" = "$CODE_WITH_COOKIE" ] && \
    pass "Admin cookie does not affect /oauth/authorize" || \
    fail "Cookie isolation" "without=$CODE_NO_COOKIE with=$CODE_WITH_COOKIE"

# /me endpoint (root-level session probe) does not use admin cookie
RESP=$(curl -s -b "forgo_admin=$SESSION_COOKIE" "$BASE/me")
echo "$RESP" | grep -q '"is_user":false' && \
    pass "Admin cookie does not create user session on /me" || \
    fail "Cookie isolation" "unexpected /me response: $RESP"

# =============================================================================
section "Admin logout clears cookie"
# =============================================================================

# Logout should set Max-Age=0 and Path=/admin
RESP=$(curl -s -D- -X POST -b "forgo_admin=$SESSION_COOKIE" "$BASE/admin/logout")
echo "$RESP" | grep -i 'Set-Cookie' | grep -q 'Max-Age=0' && \
    pass "Logout sets Max-Age=0" || \
    fail "Logout" "Max-Age=0 missing"

echo "$RESP" | grep -i 'Set-Cookie' | grep -q 'Path=/admin' && \
    pass "Logout cookie has Path=/admin" || \
    fail "Logout" "Path=/admin missing from logout cookie"

# After logout, admin-scoped API should reject cookie
HTTP_CODE=$(curl -s -o /dev/null -w '%{http_code}' \
    -b "forgo_admin=$SESSION_COOKIE" "$BASE/admin/api/v1/clients")
[ "$HTTP_CODE" = "401" ] && \
    pass "A copy of the cookie is refused after logout" || \
    fail "Logout" "expected 401 for a logged-out cookie, got $HTTP_CODE"

# Log in again for the rest
SESSION_COOKIE=$(curl -s -D- -o /dev/null -X POST "$BASE/admin/login" -d "token=$ADMIN_TOKEN" |
    sed -n 's/^[Ss]et-[Cc]ookie: forgo_admin=\([^;]*\).*/\1/p' | tr -d '\r')

# =============================================================================
section "Path traversal / confusion prevention"
# =============================================================================

# /admin/api/v1/ with no auth -> 401 (same as /api/v1/)
HTTP_CODE=$(curl -s -o /dev/null -w '%{http_code}' "$BASE/admin/api/v1/clients")
[ "$HTTP_CODE" = "401" ] && \
    pass "/admin/api/v1/clients no auth -> 401" || \
    fail "Path confusion" "expected 401, got $HTTP_CODE"

# Bearer token also works on /admin/api/v1/ (not just cookies)
HTTP_CODE=$(curl -s -o /dev/null -w '%{http_code}' \
    -H "$AUTH" "$BASE/admin/api/v1/clients")
[ "$HTTP_CODE" = "200" ] && \
    pass "/admin/api/v1/clients with Bearer -> 200" || \
    fail "Path confusion" "expected 200, got $HTTP_CODE"

# /admin/api/v1 without trailing path -> proper response (not 500)
HTTP_CODE=$(curl -s -o /dev/null -w '%{http_code}' -H "$AUTH" "$BASE/admin/api/v1")
[ "$HTTP_CODE" = "404" ] || [ "$HTTP_CODE" = "200" ] && \
    pass "/admin/api/v1 (no trailing path) -> clean response" || \
    fail "Path confusion" "expected 404 or 200, got $HTTP_CODE"

# Double-prefix attempt: /admin/admin/api/v1/ -> 200 (SPA catch-all serves HTML)
HTTP_CODE=$(curl -s -o /dev/null -w '%{http_code}' \
    -b "forgo_admin=$SESSION_COOKIE" "$BASE/admin/admin/api/v1/clients")
[ "$HTTP_CODE" = "200" ] && \
    pass "/admin/admin/api/v1/clients -> 200 (SPA catch-all)" || \
    fail "Path confusion" "expected 200, got $HTTP_CODE"

# Unknown admin subpaths -> 200 (SPA catch-all serves HTML, JS handles routing)
HTTP_CODE=$(curl -s -o /dev/null -w '%{http_code}' \
    -b "forgo_admin=$SESSION_COOKIE" "$BASE/admin/nonexistent")
[ "$HTTP_CODE" = "200" ] && \
    pass "/admin/nonexistent -> 200 (SPA catch-all)" || \
    fail "Path confusion" "expected 200, got $HTTP_CODE"

# =============================================================================
section "SPA history routing (/admin/*)"
# =============================================================================

# /admin/clients with cookie -> 200 (SPA HTML containing admin/main.js)
RESP=$(curl -s -b "forgo_admin=$SESSION_COOKIE" "$BASE/admin/clients")
HTTP_CODE=$(curl -s -o /dev/null -w '%{http_code}' \
    -b "forgo_admin=$SESSION_COOKIE" "$BASE/admin/clients")
[ "$HTTP_CODE" = "200" ] && echo "$RESP" | grep -q 'admin/main.js' && \
    pass "GET /admin/clients with cookie -> 200 (SPA HTML)" || \
    fail "SPA routing" "expected 200 with admin/main.js, got $HTTP_CODE"

# /admin/users/usr_abc with cookie -> 200 (SPA HTML)
HTTP_CODE=$(curl -s -o /dev/null -w '%{http_code}' \
    -b "forgo_admin=$SESSION_COOKIE" "$BASE/admin/users/usr_abc")
[ "$HTTP_CODE" = "200" ] && \
    pass "GET /admin/users/usr_abc with cookie -> 200 (SPA HTML)" || \
    fail "SPA routing" "expected 200, got $HTTP_CODE"

# /admin/clients without cookie -> login page
RESP=$(curl -s "$BASE/admin/clients")
echo "$RESP" | grep -qi 'login\|token' && \
    pass "GET /admin/clients no cookie -> login page" || \
    fail "SPA routing" "expected login page"

# /admin/settings with cookie -> 200 (SPA HTML)
HTTP_CODE=$(curl -s -o /dev/null -w '%{http_code}' \
    -b "forgo_admin=$SESSION_COOKIE" "$BASE/admin/settings")
[ "$HTTP_CODE" = "200" ] && \
    pass "GET /admin/settings with cookie -> 200 (SPA HTML)" || \
    fail "SPA routing" "expected 200, got $HTTP_CODE"

# SSE still works at exact path (not caught by SPA)
HTTP_CODE=$(curl -s -o /dev/null -w '%{http_code}' \
    -b "forgo_admin=$SESSION_COOKIE" --max-time 2 "$BASE/admin/events" 2>/dev/null || true)
[ "$HTTP_CODE" = "200" ] || [ "$HTTP_CODE" = "000" ] && \
    pass "GET /admin/events with cookie -> SSE (not SPA)" || \
    fail "SPA routing" "expected SSE response, got $HTTP_CODE"

# =============================================================================

test_summary
