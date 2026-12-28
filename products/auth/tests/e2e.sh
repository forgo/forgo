#!/bin/sh
# tests/e2e.sh — End-to-end test: exercises every OAuth flow programmatically.
#
# Runs against a live forgo instance. Starts one if not already running.
#
# Flows tested:
#   1. Client credentials grant
#   2. Authorization code + PKCE (S256)
#   3. Device authorization flow
#   4. Refresh token grant
#   5. Token revocation
#   6. Token introspection
#   7. Discovery + JWKS endpoints
#
# Usage:
#   make test-e2e          (builds + runs automatically)
#   ./tests/e2e.sh         (assumes build/bin/forgo-auth-server exists)

set -e

# Note: individual curl commands use || true or capture exit codes to avoid
# set -e aborting the script on expected failures (e.g. 4xx responses).

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(dirname "$SCRIPT_DIR")"
. "$SCRIPT_DIR/lib.sh"

PORT=18765
SERVER="http://localhost:$PORT"
TOKEN="e2e-admin-token"
AUTH="Authorization: Bearer $TOKEN"
PID=""

# -- Setup / Teardown --------------------------------------------------------

cleanup() {
    cleanup_pids $PID
}
trap cleanup EXIT INT TERM

# Start server
export FORGO_AUTH_ADMIN_TOKEN="$TOKEN"
# STORE=sqlite:PATH or postgres://... runs it on that store (built for it)
"$ROOT/build/bin/forgo-auth-server" --port "$PORT" ${STORE:+--store "$STORE"} 2>/dev/null &
PID=$!

if ! wait_for_port "$PORT" 50; then
    echo "ERROR: server failed to start on :$PORT"
    exit 1
fi

# -- Helper: SHA-256 in pure shell (via openssl or shasum) -------------------

sha256_hex() {
    if command -v shasum >/dev/null 2>&1; then
        printf '%s' "$1" | shasum -a 256 | cut -d' ' -f1
    elif command -v sha256sum >/dev/null 2>&1; then
        printf '%s' "$1" | sha256sum | cut -d' ' -f1
    else
        printf '%s' "$1" | openssl dgst -sha256 -binary | xxd -p | tr -d '\n'
    fi
}

# Helper: hex to binary then base64url
hex_to_b64url() {
    if command -v xxd >/dev/null 2>&1; then
        echo "$1" | xxd -r -p | base64 | tr '+/' '-_' | tr -d '=\n'
    elif command -v python3 >/dev/null 2>&1; then
        python3 -c "
import base64,sys
h='$1'
b=bytes.fromhex(h)
print(base64.urlsafe_b64encode(b).rstrip(b'=').decode(),end='')
"
    fi
}

# Helper: random base64url string
random_b64url() {
    if command -v python3 >/dev/null 2>&1; then
        python3 -c "import os,base64;print(base64.urlsafe_b64encode(os.urandom($1)).rstrip(b'=').decode(),end='')"
    else
        head -c "$1" /dev/urandom | base64 | tr '+/' '-_' | tr -d '=\n'
    fi
}

# -- Seed data ---------------------------------------------------------------

section "Setup"

# Create domain first (required for scopes/roles)
curl -sf -X POST "$SERVER/api/v1/domains" -H "$AUTH" \
    -H "Content-Type: application/json" \
    -d '{"domain_id":"e2e","display_name":"E2E Test"}' >/dev/null
pass "Created domain"

# Create scopes
curl -sf -X POST "$SERVER/api/v1/scopes" -H "$AUTH" \
    -H "Content-Type: application/json" \
    -d '{"name":"api:read","description":"Read access","domain_id":"e2e"}' >/dev/null
curl -sf -X POST "$SERVER/api/v1/scopes" -H "$AUTH" \
    -H "Content-Type: application/json" \
    -d '{"name":"api:write","description":"Write access","domain_id":"e2e"}' >/dev/null
pass "Created scopes"

# Create roles
curl -sf -X POST "$SERVER/api/v1/roles" -H "$AUTH" \
    -H "Content-Type: application/json" \
    -d '{"name":"user","scopes":["api:read"],"domain_id":"e2e"}' >/dev/null
curl -sf -X PUT "$SERVER/api/v1/domains/e2e" -H "$AUTH" \
    -H "Content-Type: application/json" -d '{"default_role":"user"}' >/dev/null
pass "Created roles"

# Create public client
curl -sf -X POST "$SERVER/api/v1/clients" -H "$AUTH" \
    -H "Content-Type: application/json" \
    -d '{"domain_id":"e2e","client_id":"e2e-public","redirect_uri":"http://localhost:9999/callback","default_role":"user","grant_types":["authorization_code","refresh_token","device_code"],"allowed_scopes":["api:read"]}' >/dev/null
pass "Created public client"

# Create confidential client
curl -sf -X POST "$SERVER/api/v1/clients" -H "$AUTH" \
    -H "Content-Type: application/json" \
    -d '{"domain_id":"e2e","client_id":"e2e-confidential","client_secret":"e2e-secret","default_role":"user","grant_types":["client_credentials"],"allowed_scopes":["api:read"]}' >/dev/null
pass "Created confidential client"

# Create confidential client with auto-generated secret
AUTOGEN_RESP=$(curl -sf -X POST "$SERVER/api/v1/clients" -H "$AUTH" \
    -H "Content-Type: application/json" \
    -d '{"domain_id":"e2e","client_id":"e2e-autogen","confidential":true,"grant_types":["client_credentials"],"allowed_scopes":["api:read"],"default_role":"user"}')
echo "$AUTOGEN_RESP" | grep -q '"client_secret_generated":true' && \
    pass "Auto-generated secret flagged in response" || fail "Auto-gen secret" "missing generated flag"
AUTOGEN_SECRET=$(echo "$AUTOGEN_RESP" | python3 -c "import sys,json;print(json.load(sys.stdin).get('client_secret',''))" 2>/dev/null || echo "")
[ -n "$AUTOGEN_SECRET" ] && [ ${#AUTOGEN_SECRET} -eq 43 ] && \
    pass "Auto-generated secret is 43-char base64url" || fail "Auto-gen secret" "bad secret length: ${#AUTOGEN_SECRET}"

# =============================================================================
section "Discovery & JWKS"

DISCOVERY=$(curl -sf "$SERVER/.well-known/oauth-authorization-server")
echo "$DISCOVERY" | grep -q '"issuer"' && \
    pass "Discovery returns issuer" || fail "Discovery" "missing issuer"

echo "$DISCOVERY" | grep -q '"token_endpoint"' && \
    pass "Discovery returns token_endpoint" || fail "Discovery" "missing token_endpoint"

echo "$DISCOVERY" | grep -q '"/oauth/token"' || echo "$DISCOVERY" | grep -q '/oauth/token' && \
    pass "Discovery endpoints have /oauth/ prefix" || fail "Discovery" "missing /oauth/ prefix"

JWKS=$(curl -sf "$SERVER/.well-known/jwks.json")
echo "$JWKS" | grep -q '"kty":"OKP"' && \
    pass "JWKS returns Ed25519 OKP key" || fail "JWKS" "missing OKP key"

# =============================================================================
section "Client Credentials Grant"

CC_RESP=$(curl -sf -X POST "$SERVER/oauth/token" \
    -d "grant_type=client_credentials&client_id=e2e-confidential&client_secret=e2e-secret&scope=api:read")

CC_TOKEN=$(echo "$CC_RESP" | python3 -c "import sys,json;print(json.load(sys.stdin).get('access_token',''))" 2>/dev/null || echo "")

if [ -n "$CC_TOKEN" ] && [ "$CC_TOKEN" != "" ]; then
    pass "Client credentials returns access_token"
else
    fail "Client credentials" "no access_token in response: $CC_RESP"
fi

echo "$CC_RESP" | grep -q '"token_type":"Bearer"' && \
    pass "Token type is Bearer" || fail "Client credentials" "wrong token_type"

echo "$CC_RESP" | grep -q '"expires_in"' && \
    pass "Response includes expires_in" || fail "Client credentials" "missing expires_in"

# Wrong secret
CC_ERR=$(curl -s -o /dev/null -w "%{http_code}" -X POST "$SERVER/oauth/token" \
    -d "grant_type=client_credentials&client_id=e2e-confidential&client_secret=wrong")
[ "$CC_ERR" = "401" ] && \
    pass "Wrong secret returns 401" || fail "Client credentials" "expected 401, got $CC_ERR"

# Client credentials with auto-generated secret
CC_AUTO_RESP=$(curl -sf -X POST "$SERVER/oauth/token" \
    -d "grant_type=client_credentials&client_id=e2e-autogen&client_secret=$AUTOGEN_SECRET&scope=api:read")
CC_AUTO_TOKEN=$(echo "$CC_AUTO_RESP" | python3 -c "import sys,json;print(json.load(sys.stdin).get('access_token',''))" 2>/dev/null || echo "")
[ -n "$CC_AUTO_TOKEN" ] && \
    pass "Auto-gen secret works for client_credentials grant" || fail "Auto-gen CC" "no access_token: $CC_AUTO_RESP"

# =============================================================================
section "Token Exchange (RFC 8693)"

# Create a confidential client with token_exchange grant
TE_RESP=$(curl -sf -X POST "$SERVER/api/v1/clients" -H "$AUTH" \
    -H "Content-Type: application/json" \
    -d '{"domain_id":"e2e","client_id":"e2e-exchange","confidential":true,"grant_types":["client_credentials","token_exchange"],"allowed_scopes":["api:read"],"default_role":"user"}')
TE_SECRET=$(echo "$TE_RESP" | python3 -c "import sys,json;print(json.load(sys.stdin).get('client_secret',''))" 2>/dev/null || echo "")
[ -n "$TE_SECRET" ] && \
    pass "Created token exchange client" || fail "Token Exchange" "no secret: $TE_RESP"

# Get a CC token to use as subject token
CC_SUBJ_RESP=$(curl -sf -X POST "$SERVER/oauth/token" \
    -d "grant_type=client_credentials&client_id=e2e-exchange&client_secret=$TE_SECRET&scope=api:read")
SUBJECT_TOKEN=$(echo "$CC_SUBJ_RESP" | python3 -c "import sys,json;print(json.load(sys.stdin).get('access_token',''))" 2>/dev/null || echo "")
[ -n "$SUBJECT_TOKEN" ] && \
    pass "Got subject token for exchange" || fail "Token Exchange" "no subject token: $CC_SUBJ_RESP"

# Exchange the token
TE_EXCHANGE_RESP=$(curl -sf -X POST "$SERVER/oauth/token" \
    -d "grant_type=urn:ietf:params:oauth:grant-type:token-exchange&client_id=e2e-exchange&client_secret=$TE_SECRET&subject_token=$SUBJECT_TOKEN&subject_token_type=urn:ietf:params:oauth:token-type:access_token&scope=api:read")
TE_TOKEN=$(echo "$TE_EXCHANGE_RESP" | python3 -c "import sys,json;print(json.load(sys.stdin).get('access_token',''))" 2>/dev/null || echo "")
[ -n "$TE_TOKEN" ] && \
    pass "Token exchange returns access_token" || fail "Token Exchange" "no access_token: $TE_EXCHANGE_RESP"

echo "$TE_EXCHANGE_RESP" | grep -q '"issued_token_type"' && \
    pass "Token exchange includes issued_token_type" || fail "Token Exchange" "missing issued_token_type"

# Introspect the exchanged token — should have act claim
TE_INTROSPECT=$(curl -sf -X POST "$SERVER/oauth/introspect" \
    -d "token=$TE_TOKEN" -H "$AUTH")
echo "$TE_INTROSPECT" | grep -q '"active":true' && \
    pass "Exchanged token is active" || fail "Token Exchange" "token not active: $TE_INTROSPECT"

# Scope broadening should be rejected
TE_BROAD_STATUS=$(curl -s -o /dev/null -w "%{http_code}" -X POST "$SERVER/oauth/token" \
    -d "grant_type=urn:ietf:params:oauth:grant-type:token-exchange&client_id=e2e-exchange&client_secret=$TE_SECRET&subject_token=$SUBJECT_TOKEN&subject_token_type=urn:ietf:params:oauth:token-type:access_token&scope=api:read api:write")
[ "$TE_BROAD_STATUS" = "400" ] && \
    pass "Scope broadening rejected" || fail "Token Exchange" "expected 400 for scope broadening, got $TE_BROAD_STATUS"

# Public client should be rejected
TE_PUB_STATUS=$(curl -s -o /dev/null -w "%{http_code}" -X POST "$SERVER/oauth/token" \
    -d "grant_type=urn:ietf:params:oauth:grant-type:token-exchange&client_id=e2e-app&subject_token=$SUBJECT_TOKEN&subject_token_type=urn:ietf:params:oauth:token-type:access_token")
[ "$TE_PUB_STATUS" = "401" ] && \
    pass "Public client rejected for token exchange" || fail "Token Exchange" "expected 401, got $TE_PUB_STATUS"

# =============================================================================
section "Authorization Code + PKCE"

# -- Step 0: Create a user session via the invite flow ----------------------
# Login needs TOTP or a code sent by email. To get a session cookie, create an
# invite via the admin API and redeem it: the server creates the user and a
# session, and returns a Set-Cookie header. (TOTP is set up later, on
# /account/totp/setup.)

# Create invite
INVITE_RESP=$(curl -sf -X POST "$SERVER/api/v1/invites" -H "$AUTH" \
    -H "Content-Type: application/json" \
    -d '{"reserved_username":"e2epkce"}')
INVITE_CODE=$(echo "$INVITE_RESP" | python3 -c "import sys,json;print(json.load(sys.stdin).get('code',''))" 2>/dev/null || echo "")

if [ -z "$INVITE_CODE" ]; then
    fail "PKCE setup" "could not create invite: $INVITE_RESP"
else
    pass "Created invite for PKCE test user"
fi

# The invite page is served
INVITE_STATUS=$(curl -s -o /dev/null -w "%{http_code}" "$SERVER/invite/$INVITE_CODE")
[ "$INVITE_STATUS" = "200" ] && \
    pass "Invite page is served" || fail "PKCE setup" "invite page: expected 200, got $INVITE_STATUS"

# POST the invite form to create the user and get a session cookie
SESSION_COOKIE=""
if [ -n "$INVITE_CODE" ]; then
    INVITE_POST_RESP=$(curl -s -D- -X POST "$SERVER/invite/$INVITE_CODE" \
        -d "username=e2epkce&display_name=E2E+PKCE+User&email=e2epkce@example.com")

    SESSION_COOKIE=$(echo "$INVITE_POST_RESP" | grep -i 'Set-Cookie: forgo_sid=' | \
        sed 's/.*forgo_sid=\([^;]*\).*/\1/' | tr -d '\r' | head -1)

    if [ -n "$SESSION_COOKIE" ]; then
        pass "Invite redemption returned session cookie"
    else
        fail "PKCE setup" "no session cookie from invite POST"
    fi
fi

# -- Step 1: Unauthenticated GET /authorize redirects to /login -------------
AUTHZ_STATUS=$(curl -s -o /dev/null -w "%{http_code}" \
    "$SERVER/oauth/authorize?response_type=code&client_id=e2e-public&redirect_uri=http://localhost:9999/callback&scope=api:read&state=test&code_challenge=E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM&code_challenge_method=S256")
[ "$AUTHZ_STATUS" = "302" ] && \
    pass "GET /authorize redirects unauthenticated user to /login" || fail "Authorize" "expected 302, got $AUTHZ_STATUS"

# -- Step 2: Full auth code exchange with PKCE ------------------------------
REFRESH_TOKEN=""
AC_ACCESS_TOKEN=""

if [ -n "$SESSION_COOKIE" ]; then
    # Generate PKCE challenge
    VERIFIER=$(random_b64url 32)
    CHALLENGE_HEX=$(sha256_hex "$VERIFIER")
    CHALLENGE=$(hex_to_b64url "$CHALLENGE_HEX")
    STATE=$(random_b64url 16)

    # GET /authorize with session cookie — should show consent page (200)
    AUTHZ_AUTHED_STATUS=$(curl -s -o /dev/null -w "%{http_code}" \
        -b "forgo_sid=$SESSION_COOKIE" \
        "$SERVER/oauth/authorize?response_type=code&client_id=e2e-public&redirect_uri=http://localhost:9999/callback&scope=api:read&state=$STATE&code_challenge=$CHALLENGE&code_challenge_method=S256")
    [ "$AUTHZ_AUTHED_STATUS" = "200" ] && \
        pass "GET /authorize with session shows consent page" || \
        fail "Authorize" "expected 200, got $AUTHZ_AUTHED_STATUS"

    # POST /authorize to approve — should redirect with code
    AUTHZ_REDIRECT=$(curl -s -D- -o /dev/null \
        -b "forgo_sid=$SESSION_COOKIE" \
        -X POST "$SERVER/oauth/authorize" \
        -d "response_type=code&client_id=e2e-public&redirect_uri=http://localhost:9999/callback&scope=api:read&state=$STATE&code_challenge=$CHALLENGE&code_challenge_method=S256")

    # Extract the Location header and parse the auth code
    LOCATION=$(echo "$AUTHZ_REDIRECT" | grep -i '^Location:' | tr -d '\r')
    AUTH_CODE=$(echo "$LOCATION" | python3 -c "
import sys, urllib.parse
loc = sys.stdin.read().strip()
if '?' in loc:
    params = urllib.parse.parse_qs(loc.split('?',1)[1])
    print(params.get('code',[''])[0], end='')
else:
    print('', end='')
" 2>/dev/null || echo "")

    REDIRECT_STATE=$(echo "$LOCATION" | python3 -c "
import sys, urllib.parse
loc = sys.stdin.read().strip()
if '?' in loc:
    params = urllib.parse.parse_qs(loc.split('?',1)[1])
    print(params.get('state',[''])[0], end='')
else:
    print('', end='')
" 2>/dev/null || echo "")

    if [ -n "$AUTH_CODE" ]; then
        pass "POST /authorize returns auth code in redirect"
    else
        fail "Authorize" "no auth code in redirect: $LOCATION"
    fi

    [ "$REDIRECT_STATE" = "$STATE" ] && \
        pass "Redirect preserves state parameter" || \
        fail "Authorize" "state mismatch: expected $STATE, got $REDIRECT_STATE"

    # Exchange auth code for tokens with PKCE verifier
    if [ -n "$AUTH_CODE" ]; then
        TOKEN_RESP=$(curl -sf -X POST "$SERVER/oauth/token" \
            -d "grant_type=authorization_code&code=$AUTH_CODE&client_id=e2e-public&redirect_uri=http://localhost:9999/callback&code_verifier=$VERIFIER")

        AC_ACCESS_TOKEN=$(echo "$TOKEN_RESP" | python3 -c "import sys,json;print(json.load(sys.stdin).get('access_token',''))" 2>/dev/null || echo "")
        REFRESH_TOKEN=$(echo "$TOKEN_RESP" | python3 -c "import sys,json;print(json.load(sys.stdin).get('refresh_token',''))" 2>/dev/null || echo "")

        if [ -n "$AC_ACCESS_TOKEN" ]; then
            pass "Token exchange returns access_token"
        else
            fail "Token exchange" "no access_token: $TOKEN_RESP"
        fi

        if [ -n "$REFRESH_TOKEN" ]; then
            pass "Token exchange returns refresh_token"
        else
            fail "Token exchange" "no refresh_token: $TOKEN_RESP"
        fi

        # Validate the JWT claims (header.payload.signature — decode payload)
        if [ -n "$AC_ACCESS_TOKEN" ]; then
            JWT_PAYLOAD=$(echo "$AC_ACCESS_TOKEN" | cut -d. -f2 | python3 -c "
import sys, base64, json
raw = sys.stdin.read().strip()
# Add padding
raw += '=' * (4 - len(raw) % 4)
payload = json.loads(base64.urlsafe_b64decode(raw))
print(json.dumps(payload))
" 2>/dev/null || echo "{}")

            echo "$JWT_PAYLOAD" | grep -q '"sub"' && \
                pass "JWT contains sub claim" || fail "JWT" "missing sub claim"
            echo "$JWT_PAYLOAD" | grep -q '"iss"' && \
                pass "JWT contains iss claim" || fail "JWT" "missing iss claim"
            echo "$JWT_PAYLOAD" | grep -q '"exp"' && \
                pass "JWT contains exp claim" || fail "JWT" "missing exp claim"
            echo "$JWT_PAYLOAD" | grep -q '"scope"' && \
                pass "JWT contains scope claim" || fail "JWT" "missing scope claim"
        fi
    fi
else
    pass "Auth code + PKCE exchange skipped (no session cookie)"
fi

# =============================================================================
section "Negative PKCE Cases"

if [ -n "$SESSION_COOKIE" ]; then
    # Generate a fresh auth code for negative tests
    NEG_VERIFIER=$(random_b64url 32)
    NEG_CHALLENGE_HEX=$(sha256_hex "$NEG_VERIFIER")
    NEG_CHALLENGE=$(hex_to_b64url "$NEG_CHALLENGE_HEX")
    NEG_STATE=$(random_b64url 16)

    NEG_REDIRECT=$(curl -s -D- -o /dev/null \
        -b "forgo_sid=$SESSION_COOKIE" \
        -X POST "$SERVER/oauth/authorize" \
        -d "response_type=code&client_id=e2e-public&redirect_uri=http://localhost:9999/callback&scope=api:read&state=$NEG_STATE&code_challenge=$NEG_CHALLENGE&code_challenge_method=S256")
    NEG_CODE=$(echo "$NEG_REDIRECT" | grep -i '^Location:' | tr -d '\r' | python3 -c "
import sys, urllib.parse
loc = sys.stdin.read().strip()
if '?' in loc:
    params = urllib.parse.parse_qs(loc.split('?',1)[1])
    print(params.get('code',[''])[0], end='')
else:
    print('', end='')
" 2>/dev/null || echo "")

    # Test 1: Wrong code_verifier should fail
    if [ -n "$NEG_CODE" ]; then
        WRONG_VERIFIER_STATUS=$(curl -s -o /dev/null -w "%{http_code}" \
            -X POST "$SERVER/oauth/token" \
            -d "grant_type=authorization_code&code=$NEG_CODE&client_id=e2e-public&redirect_uri=http://localhost:9999/callback&code_verifier=WRONG_VERIFIER_VALUE")
        [ "$WRONG_VERIFIER_STATUS" = "400" ] && \
            pass "Wrong code_verifier returns 400" || \
            fail "PKCE negative" "expected 400 for wrong verifier, got $WRONG_VERIFIER_STATUS"
    else
        fail "PKCE negative" "could not get auth code for negative tests"
    fi

    # Test 2: Missing code_verifier should fail (get a fresh code)
    NEG_STATE2=$(random_b64url 16)
    NEG_REDIRECT2=$(curl -s -D- -o /dev/null \
        -b "forgo_sid=$SESSION_COOKIE" \
        -X POST "$SERVER/oauth/authorize" \
        -d "response_type=code&client_id=e2e-public&redirect_uri=http://localhost:9999/callback&scope=api:read&state=$NEG_STATE2&code_challenge=$NEG_CHALLENGE&code_challenge_method=S256")
    NEG_CODE2=$(echo "$NEG_REDIRECT2" | grep -i '^Location:' | tr -d '\r' | python3 -c "
import sys, urllib.parse
loc = sys.stdin.read().strip()
if '?' in loc:
    params = urllib.parse.parse_qs(loc.split('?',1)[1])
    print(params.get('code',[''])[0], end='')
else:
    print('', end='')
" 2>/dev/null || echo "")

    if [ -n "$NEG_CODE2" ]; then
        MISSING_VERIFIER_STATUS=$(curl -s -o /dev/null -w "%{http_code}" \
            -X POST "$SERVER/oauth/token" \
            -d "grant_type=authorization_code&code=$NEG_CODE2&client_id=e2e-public&redirect_uri=http://localhost:9999/callback")
        [ "$MISSING_VERIFIER_STATUS" = "400" ] && \
            pass "Missing code_verifier returns 400" || \
            fail "PKCE negative" "expected 400 for missing verifier, got $MISSING_VERIFIER_STATUS"
    else
        fail "PKCE negative" "could not get auth code for missing verifier test"
    fi

    # Test 3: Unsupported code_challenge_method should fail
    BAD_METHOD_STATUS=$(curl -s -o /dev/null -w "%{http_code}" \
        -b "forgo_sid=$SESSION_COOKIE" \
        -X POST "$SERVER/oauth/authorize" \
        -d "response_type=code&client_id=e2e-public&redirect_uri=http://localhost:9999/callback&scope=api:read&state=test&code_challenge=$NEG_CHALLENGE&code_challenge_method=plain")
    [ "$BAD_METHOD_STATUS" = "400" ] && \
        pass "Unsupported code_challenge_method returns 400" || \
        fail "PKCE negative" "expected 400 for bad method, got $BAD_METHOD_STATUS"
else
    pass "Negative PKCE tests skipped (no session cookie)"
fi

# =============================================================================
section "Device Authorization Flow"

# Step 1: Request device code
DEV_RESP=$(curl -sf -X POST "$SERVER/oauth/device/code" \
    -d "client_id=e2e-public&scope=api:read")

DEVICE_CODE=$(echo "$DEV_RESP" | python3 -c "import sys,json;print(json.load(sys.stdin).get('device_code',''))" 2>/dev/null || echo "")
USER_CODE=$(echo "$DEV_RESP" | python3 -c "import sys,json;print(json.load(sys.stdin).get('user_code',''))" 2>/dev/null || echo "")

if [ -n "$DEVICE_CODE" ] && [ -n "$USER_CODE" ]; then
    pass "Device code endpoint returns device_code + user_code"
else
    fail "Device flow" "missing codes: $DEV_RESP"
fi

# Step 2: Before approval, polling should return "authorization_pending"
POLL_RESP=$(curl -s -X POST "$SERVER/oauth/token" \
    -d "grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Adevice_code&device_code=$DEVICE_CODE&client_id=e2e-public")
echo "$POLL_RESP" | grep -q "authorization_pending" && \
    pass "Pre-approval poll returns authorization_pending" || fail "Device flow" "unexpected: $POLL_RESP"

# Step 3: Approve the device code
APPROVE_STATUS=$(curl -s -o /dev/null -w "%{http_code}" -X POST "$SERVER/oauth/device" \
    -b "forgo_sid=$SESSION_COOKIE" -d "user_code=$USER_CODE&answer=approve")
[ "$APPROVE_STATUS" = "200" ] || [ "$APPROVE_STATUS" = "302" ] && \
    pass "Device code approved" || fail "Device flow" "approval returned $APPROVE_STATUS"

# Step 4: Poll again — wait for poll interval to avoid slow_down
sleep 6
DEV_TOKEN_RESP=$(curl -s -X POST "$SERVER/oauth/token" \
    -d "grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Adevice_code&device_code=$DEVICE_CODE&client_id=e2e-public")

DEV_TOKEN=$(echo "$DEV_TOKEN_RESP" | python3 -c "import sys,json;print(json.load(sys.stdin).get('access_token',''))" 2>/dev/null || echo "")

if [ -n "$DEV_TOKEN" ]; then
    pass "Post-approval poll returns access_token"
else
    fail "Device flow" "no token after approval: $DEV_TOKEN_RESP"
fi

# =============================================================================
section "Refresh Token Grant"

if [ -n "$REFRESH_TOKEN" ]; then
    # Step 1: Use the refresh token to get new tokens
    REFRESH_RESP=$(curl -sf -X POST "$SERVER/oauth/token" \
        -d "grant_type=refresh_token&refresh_token=$REFRESH_TOKEN&client_id=e2e-public")

    NEW_ACCESS=$(echo "$REFRESH_RESP" | python3 -c "import sys,json;print(json.load(sys.stdin).get('access_token',''))" 2>/dev/null || echo "")
    NEW_REFRESH=$(echo "$REFRESH_RESP" | python3 -c "import sys,json;print(json.load(sys.stdin).get('refresh_token',''))" 2>/dev/null || echo "")

    if [ -n "$NEW_ACCESS" ]; then
        pass "Refresh token returns new access_token"
    else
        fail "Refresh" "no access_token: $REFRESH_RESP"
    fi

    if [ -n "$NEW_REFRESH" ]; then
        pass "Refresh token rotation returns new refresh_token"

        # Step 2: Use the new refresh token successfully
        REFRESH_RESP2=$(curl -sf -X POST "$SERVER/oauth/token" \
            -d "grant_type=refresh_token&refresh_token=$NEW_REFRESH&client_id=e2e-public")
        THIRD_REFRESH=$(echo "$REFRESH_RESP2" | python3 -c "import sys,json;print(json.load(sys.stdin).get('refresh_token',''))" 2>/dev/null || echo "")
        THIRD_ACCESS=$(echo "$REFRESH_RESP2" | python3 -c "import sys,json;print(json.load(sys.stdin).get('access_token',''))" 2>/dev/null || echo "")

        if [ -n "$THIRD_ACCESS" ]; then
            pass "New refresh token works for second rotation"
        else
            fail "Refresh rotation" "new refresh token failed: $REFRESH_RESP2"
        fi

        # Step 3: A used token is refused. Someone has a copy, so the newest
        # token stops working too.
        OLD_RT_STATUS=$(curl -s -o /dev/null -w "%{http_code}" -X POST "$SERVER/oauth/token" \
            -d "grant_type=refresh_token&refresh_token=$REFRESH_TOKEN&client_id=e2e-public")
        [ "$OLD_RT_STATUS" != "200" ] && \
            pass "Old refresh token is rejected after rotation" || \
            fail "Refresh rotation" "old token still works (expected revoked)"
        FAMILY_STATUS=$(curl -s -o /dev/null -w "%{http_code}" -X POST "$SERVER/oauth/token" \
            -d "grant_type=refresh_token&refresh_token=$THIRD_REFRESH&client_id=e2e-public")
        [ "$FAMILY_STATUS" = "400" ] && \
            pass "Reuse of an old refresh token ends the login" || \
            fail "Refresh reuse" "the newest token still works: $FAMILY_STATUS"
    else
        pass "Refresh token rotation skipped (server did not return new refresh_token)"
    fi

    # Invalid refresh token should fail
    REF_ERR=$(curl -s -o /dev/null -w "%{http_code}" -X POST "$SERVER/oauth/token" \
        -d "grant_type=refresh_token&refresh_token=invalid-token&client_id=e2e-public")
    [ "$REF_ERR" != "200" ] && \
        pass "Invalid refresh token is rejected" || fail "Refresh" "should have rejected invalid token"
else
    pass "Refresh token grant skipped (requires auth code flow)"
fi

# =============================================================================
section "Token Introspection"

INTROSPECT_RESP=$(curl -sf -X POST "$SERVER/oauth/introspect" \
    -H "$AUTH" \
    -d "token=$CC_TOKEN")

echo "$INTROSPECT_RESP" | grep -q '"active":true' && \
    pass "Valid token introspects as active" || fail "Introspect" "expected active:true"

echo "$INTROSPECT_RESP" | grep -q '"scope"' && \
    pass "Introspection includes scope" || fail "Introspect" "missing scope"

# Garbage token
INTROSPECT_BAD=$(curl -sf -X POST "$SERVER/oauth/introspect" \
    -H "$AUTH" \
    -d "token=not-a-real-token")
echo "$INTROSPECT_BAD" | grep -q '"active":false' && \
    pass "Garbage token introspects as inactive" || fail "Introspect" "expected active:false"

# =============================================================================
section "Token Revocation"

REVOKE_STATUS=$(curl -s -o /dev/null -w "%{http_code}" -X POST "$SERVER/oauth/revoke" \
    -d "token=$CC_TOKEN&client_id=e2e-confidential&client_secret=e2e-secret")
[ "$REVOKE_STATUS" = "200" ] && \
    pass "Revocation returns 200" || fail "Revoke" "expected 200, got $REVOKE_STATUS"

# Introspect after revocation
REVOKED_CHECK=$(curl -sf -X POST "$SERVER/oauth/introspect" \
    -H "$AUTH" \
    -d "token=$CC_TOKEN")
echo "$REVOKED_CHECK" | grep -q '"active":false' && \
    pass "Revoked token introspects as inactive" || fail "Revoke" "token still active after revocation"

# Only the client a token was given to can revoke it
REVOKE_ANON=$(curl -s -o /dev/null -w "%{http_code}" -X POST "$SERVER/oauth/revoke" \
    -d "token=$CC_TOKEN")
[ "$REVOKE_ANON" = "401" ] && \
    pass "Revoking with no client returns 401" || fail "Revoke" "expected 401, got $REVOKE_ANON"

# Revoking unknown token should still 200 (RFC 7009)
REVOKE_UNKNOWN=$(curl -s -o /dev/null -w "%{http_code}" -X POST "$SERVER/oauth/revoke" \
    -d "token=nonexistent-token&client_id=e2e-confidential&client_secret=e2e-secret")
[ "$REVOKE_UNKNOWN" = "200" ] && \
    pass "Revoking unknown token returns 200 (RFC 7009)" || fail "Revoke" "expected 200 for unknown token"

# =============================================================================
section "Admin API"

# Health
HEALTH=$(curl -sf "$SERVER/api/v1/health")
echo "$HEALTH" | grep -q '"status":"ok"' && \
    pass "Health endpoint returns ok" || fail "Admin" "health check failed"

# Ready
READY=$(curl -sf "$SERVER/api/v1/ready")
echo "$READY" | grep -q '"status":"ready"' && \
    pass "Ready endpoint returns ready" || fail "Admin" "readiness check failed: $READY"

# List clients
CLIENTS=$(curl -sf "$SERVER/api/v1/clients" -H "$AUTH")
echo "$CLIENTS" | grep -q "e2e-public" && \
    pass "Admin lists created clients" || fail "Admin" "missing client in list"

# =============================================================================
# NIST 800-53 AU-3 — session API returns origination context
# PCI DSS 10.3 — audit trail includes IP and device
section "User Session Management"

# Create a test user
CREATE_USER_RESP=$(curl -sf -X POST "$SERVER/api/v1/users" -H "$AUTH" \
    -H "Content-Type: application/json" \
    -d '{"username":"sesstest","display_name":"Session Test","status":1}')
SESS_UID=$(echo "$CREATE_USER_RESP" | python3 -c "import sys,json;print(json.load(sys.stdin).get('user_id',''))" 2>/dev/null || echo "")

if [ -n "$SESS_UID" ]; then
    pass "Created test user for session tests"
else
    fail "Session mgmt" "could not create user: $CREATE_USER_RESP"
fi

# List sessions for user (should be empty)
USER_SESS=$(curl -sf "$SERVER/api/v1/users/$SESS_UID/sessions" -H "$AUTH")
echo "$USER_SESS" | grep -q '"sessions":\[\]' && \
    pass "New user has no sessions" || fail "Session mgmt" "expected empty sessions: $USER_SESS"

# List all sessions (global)
ALL_SESS_STATUS=$(curl -s -o /dev/null -w "%{http_code}" \
    "$SERVER/api/v1/sessions?limit=10" -H "$AUTH")
[ "$ALL_SESS_STATUS" = "200" ] && \
    pass "Global sessions list returns 200" || fail "Session mgmt" "expected 200, got $ALL_SESS_STATUS"

# Global sessions with method filter
ALL_SESS_METHOD=$(curl -sf "$SERVER/api/v1/sessions?method=totp&limit=10" -H "$AUTH")
echo "$ALL_SESS_METHOD" | grep -q '"sessions"' && \
    pass "Method-filtered sessions returns valid JSON" || fail "Session mgmt" "bad response: $ALL_SESS_METHOD"

# Bulk revoke on user with no sessions (should succeed with revoked:0)
BULK_REV=$(curl -sf -X DELETE "$SERVER/api/v1/users/$SESS_UID/sessions" -H "$AUTH")
echo "$BULK_REV" | grep -q '"revoked":0' && \
    pass "Bulk revoke on empty returns revoked:0" || fail "Session mgmt" "unexpected: $BULK_REV"

# Per-session revoke with nonexistent session → 404
PER_REV_STATUS=$(curl -s -o /dev/null -w "%{http_code}" \
    -X DELETE "$SERVER/api/v1/users/$SESS_UID/sessions/nonexistent" -H "$AUTH")
[ "$PER_REV_STATUS" = "404" ] && \
    pass "Per-session revoke of nonexistent returns 404" || \
    fail "Session mgmt" "expected 404, got $PER_REV_STATUS"

# Per-session revoke with wrong user_id → 404 (security: can't revoke across users)
PER_REV_WRONG=$(curl -s -o /dev/null -w "%{http_code}" \
    -X DELETE "$SERVER/api/v1/users/usr_wrong/sessions/nonexistent" -H "$AUTH")
[ "$PER_REV_WRONG" = "404" ] && \
    pass "Per-session revoke with wrong user returns 404" || \
    fail "Session mgmt" "expected 404, got $PER_REV_WRONG"

# NIST 800-63B §7.1 — session response includes origination context fields
# (requires active sessions to verify fields; skip if no sessions exist)
ALL_SESS=$(curl -sf "$SERVER/api/v1/sessions?limit=10" -H "$AUTH")
if echo "$ALL_SESS" | grep -q '"sessions":\[\]'; then
    pass "Sessions API returns valid empty list (no active sessions)"
else
    echo "$ALL_SESS" | grep -q '"ip"' && \
        pass "Sessions API includes ip field" || fail "Session context" "ip field missing: $ALL_SESS"
    echo "$ALL_SESS" | grep -q '"user_agent"' && \
        pass "Sessions API includes user_agent field" || fail "Session context" "user_agent field missing: $ALL_SESS"
fi

# =============================================================================
# NIST 800-63B §7.1 — session revocation visible to user
section "Kicked Page"

# Test /kicked with various reasons
KICKED_DEFAULT=$(curl -sf "$SERVER/kicked")
echo "$KICKED_DEFAULT" | grep -q "Signed Out" && \
    pass "/kicked (no reason) shows Signed Out" || fail "Kicked" "unexpected: $KICKED_DEFAULT"

KICKED_DELETED=$(curl -sf "$SERVER/kicked?reason=deleted")
echo "$KICKED_DELETED" | grep -q "Account Deleted" && \
    pass "/kicked?reason=deleted shows Account Deleted" || fail "Kicked" "unexpected: $KICKED_DELETED"

KICKED_DISABLED=$(curl -sf "$SERVER/kicked?reason=disabled")
echo "$KICKED_DISABLED" | grep -q "Account Disabled" && \
    pass "/kicked?reason=disabled shows Account Disabled" || fail "Kicked" "unexpected: $KICKED_DISABLED"

KICKED_REVOKED=$(curl -sf "$SERVER/kicked?reason=session_revoked")
echo "$KICKED_REVOKED" | grep -q "Session Revoked" && \
    pass "/kicked?reason=session_revoked shows Session Revoked" || fail "Kicked" "unexpected: $KICKED_REVOKED"

# =============================================================================
section "Client ID Validation"

# Reserved slug should be rejected
RESERVED_RESP=$(curl -s -o /dev/null -w "%{http_code}" -X POST "$SERVER/api/v1/clients" -H "$AUTH" \
    -H "Content-Type: application/json" \
    -d '{"client_id":"token","redirect_uri":"http://localhost/cb"}')
[ "$RESERVED_RESP" = "400" ] && \
    pass "Reserved client_id 'token' is rejected" || fail "Validation" "expected 400, got $RESERVED_RESP"

# Invalid format should be rejected
INVALID_RESP=$(curl -s -o /dev/null -w "%{http_code}" -X POST "$SERVER/api/v1/clients" -H "$AUTH" \
    -H "Content-Type: application/json" \
    -d '{"client_id":"My App!","redirect_uri":"http://localhost/cb"}')
[ "$INVALID_RESP" = "400" ] && \
    pass "Invalid client_id format is rejected" || fail "Validation" "expected 400, got $INVALID_RESP"

# =============================================================================
section "Per-Client Discovery"

# Per-client discovery
CLIENT_DISC=$(curl -sf "$SERVER/oauth/e2e-public/.well-known/openid-configuration")
echo "$CLIENT_DISC" | grep -q '"issuer"' && \
    pass "Per-client discovery returns issuer" || fail "Per-client discovery" "missing issuer"
echo "$CLIENT_DISC" | grep -q '"jwks_uri"' && \
    pass "Per-client discovery returns jwks_uri" || fail "Per-client discovery" "missing jwks_uri"

# Per-client JWKS
CLIENT_JWKS=$(curl -sf "$SERVER/oauth/e2e-public/jwks.json")
echo "$CLIENT_JWKS" | grep -q '"kty":"OKP"' && \
    pass "Per-client JWKS returns Ed25519 key" || fail "Per-client JWKS" "missing OKP key"

# Unknown client discovery returns 404
UNKNOWN_STATUS=$(curl -s -o /dev/null -w "%{http_code}" "$SERVER/oauth/nonexistent-client/.well-known/openid-configuration")
[ "$UNKNOWN_STATUS" = "404" ] && \
    pass "Unknown client discovery returns 404" || fail "Per-client discovery" "expected 404, got $UNKNOWN_STATUS"

# =============================================================================

test_summary
