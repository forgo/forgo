#!/usr/bin/env bash
#
# test_reverse_proxy.sh — Reverse proxy integration tests (nginx & caddy)
#
# Starts forgo behind nginx and caddy (separately) and verifies:
#   - All route prefixes are proxied correctly
#   - Security headers are added
#   - Rate limiting config is valid (parses without error)
#   - Admin cookie scoping works through the proxy
#   - Health checks bypass access logging
#
# Requirements: nginx and/or caddy installed. Tests are skipped if not found.
#
# Usage:
#     ./tests/test_reverse_proxy.sh
#     make test-proxy

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
BUILD="$REPO_ROOT/build"
BIN="$BUILD/bin/forgo-auth-server"
FORGO_PORT=18095
ADMIN_TOKEN="proxy-test-token-$(date +%s)"
CONFIG="/tmp/forgo-auth-proxy-$$.json"
PIDS=""

. "$SCRIPT_DIR/lib.sh"

cleanup() {
    for pid in $PIDS; do
        kill "$pid" 2>/dev/null || true
        wait "$pid" 2>/dev/null || true
    done
    rm -f "$CONFIG" /tmp/forgo-proxy-nginx-$$.conf /tmp/forgo-proxy-caddy-$$.json \
          /tmp/forgo-proxy-nginx-err-$$.log /tmp/forgo-proxy-nginx-acc-$$.log
}
trap cleanup EXIT INT TERM

# -- Build & start forgo -----------------------------------------------------

echo "Building forgo-auth-server..."
make -C "$REPO_ROOT" forgo-auth-server 2>&1 | tail -1

cat > "$CONFIG" <<EOF
{
  "port": $FORGO_PORT,
  "signing_alg": "EdDSA",
  "admin_token": "$ADMIN_TOKEN",
  "access_token_ttl": 3600,
  "domains": [
    {
      "domain_id": "test",
      "display_name": "Test",
      "client_ids": ["proxy-test", "proxy-conf"],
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
      "client_id": "proxy-test",
      "domain_id": "test",
      "redirect_uri": "http://localhost:3000/callback",
      "confidential": false,
      "grant_types": ["authorization_code", "device_code"],
      "allowed_scopes": ["api:read"],
      "default_role": "user"
    },
    {
      "client_id": "proxy-conf",
      "domain_id": "test",
      "client_secret": "proxy-secret",
      "confidential": true,
      "grant_types": ["client_credentials"],
      "allowed_scopes": ["api:read"],
      "default_role": "user"
    }
  ]
}
EOF

"$BIN" --config "$CONFIG" 2>/dev/null &
PIDS="$!"

if ! wait_for_port "$FORGO_PORT" 30; then
    echo "ERROR: forgo failed to start on :$FORGO_PORT"
    exit 1
fi

AUTH="Authorization: Bearer $ADMIN_TOKEN"

# =============================================================================
# NGINX TESTS
# =============================================================================

HAS_NGINX=0
if command -v nginx >/dev/null 2>&1; then
    HAS_NGINX=1
fi

if [ "$HAS_NGINX" = "1" ]; then
    NGINX_PORT=18096
    NGINX_CONF="/tmp/forgo-proxy-nginx-$$.conf"
    NGINX_ERR="/tmp/forgo-proxy-nginx-err-$$.log"
    NGINX_ACC="/tmp/forgo-proxy-nginx-acc-$$.log"

    cat > "$NGINX_CONF" <<NEOF
worker_processes 1;
error_log $NGINX_ERR warn;
pid /tmp/forgo-proxy-nginx-$$.pid;
events { worker_connections 64; }
http {
    log_format main '\$request \$status';
    access_log $NGINX_ACC main;
    limit_req_zone \$binary_remote_addr zone=token:1m rate=10r/s;
    limit_req_zone \$binary_remote_addr zone=general:1m rate=100r/s;

    upstream forgo { server 127.0.0.1:$FORGO_PORT; }

    server {
        listen $NGINX_PORT;
        server_name localhost;

        add_header X-Content-Type-Options "nosniff" always;
        add_header X-Frame-Options "DENY" always;

        proxy_http_version 1.1;
        proxy_set_header Host \$host;
        proxy_set_header X-Real-IP \$remote_addr;
        proxy_set_header X-Forwarded-For \$proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto \$scheme;
        proxy_set_header Connection "";

        location = /oauth/token {
            limit_req zone=token burst=20 nodelay;
            limit_req_status 429;
            proxy_pass http://forgo;
        }
        location = /oauth/device/code {
            limit_req zone=token burst=20 nodelay;
            limit_req_status 429;
            proxy_pass http://forgo;
        }
        location /admin/ {
            limit_req zone=general burst=50 nodelay;
            proxy_pass http://forgo;
        }
        location /api/v1/ {
            limit_req zone=general burst=50 nodelay;
            proxy_pass http://forgo;
        }
        location = /api/v1/health {
            access_log off;
            proxy_pass http://forgo;
        }
        location = /api/v1/ready {
            access_log off;
            proxy_pass http://forgo;
        }
        location / {
            limit_req zone=general burst=50 nodelay;
            proxy_pass http://forgo;
        }
    }
}
NEOF

    # Test nginx config validity
    if nginx -t -c "$NGINX_CONF" 2>/dev/null; then
        pass "nginx config is valid"
    else
        fail "nginx config" "$(nginx -t -c "$NGINX_CONF" 2>&1)"
        # Skip remaining nginx tests
        HAS_NGINX=0
    fi
fi

if [ "$HAS_NGINX" = "1" ]; then
    section "nginx reverse proxy"

    nginx -c "$NGINX_CONF" 2>/dev/null
    # nginx master process manages its own workers; we don't track PID here
    # but cleanup will remove the pid file and config

    # Wait for nginx
    for i in $(seq 1 30); do
        if curl -sf "http://localhost:$NGINX_PORT/api/v1/health" >/dev/null 2>&1; then
            break
        fi
        sleep 0.2
    done

    NX="http://localhost:$NGINX_PORT"

    # -- Route verification --------------------------------------------------

    HTTP_CODE=$(curl -s -o /dev/null -w '%{http_code}' "$NX/api/v1/health")
    [ "$HTTP_CODE" = "200" ] && \
        pass "nginx: /api/v1/health -> 200" || \
        fail "nginx" "health expected 200, got $HTTP_CODE"

    HTTP_CODE=$(curl -s -o /dev/null -w '%{http_code}' "$NX/.well-known/oauth-authorization-server")
    [ "$HTTP_CODE" = "200" ] && \
        pass "nginx: discovery -> 200" || \
        fail "nginx" "discovery expected 200, got $HTTP_CODE"

    HTTP_CODE=$(curl -s -o /dev/null -w '%{http_code}' "$NX/.well-known/jwks.json")
    [ "$HTTP_CODE" = "200" ] && \
        pass "nginx: JWKS -> 200" || \
        fail "nginx" "JWKS expected 200, got $HTTP_CODE"

    HTTP_CODE=$(curl -s -o /dev/null -w '%{http_code}' \
        -X POST "$NX/oauth/token" \
        -d "grant_type=client_credentials&client_id=proxy-conf&client_secret=proxy-secret&scope=api:read")
    [ "$HTTP_CODE" = "200" ] && \
        pass "nginx: POST /oauth/token -> 200" || \
        fail "nginx" "token expected 200, got $HTTP_CODE"

    HTTP_CODE=$(curl -s -o /dev/null -w '%{http_code}' \
        -X POST "$NX/oauth/device/code" \
        -d "client_id=proxy-test&scope=api:read")
    [ "$HTTP_CODE" = "200" ] && \
        pass "nginx: POST /oauth/device/code -> 200" || \
        fail "nginx" "device/code expected 200, got $HTTP_CODE"

    HTTP_CODE=$(curl -s -o /dev/null -w '%{http_code}' "$NX/oauth/device")
    [ "$HTTP_CODE" = "302" ] && \
        pass "nginx: GET /oauth/device -> login" || \
        fail "nginx" "device page expected 302, got $HTTP_CODE"

    HTTP_CODE=$(curl -s -o /dev/null -w '%{http_code}' \
        "$NX/oauth/proxy-test/.well-known/openid-configuration")
    [ "$HTTP_CODE" = "200" ] && \
        pass "nginx: per-client discovery -> 200" || \
        fail "nginx" "client discovery expected 200, got $HTTP_CODE"

    # -- Admin API via Bearer token through proxy ----------------------------

    HTTP_CODE=$(curl -s -o /dev/null -w '%{http_code}' -H "$AUTH" "$NX/api/v1/clients")
    [ "$HTTP_CODE" = "200" ] && \
        pass "nginx: /api/v1/clients with Bearer -> 200" || \
        fail "nginx" "API clients expected 200, got $HTTP_CODE"

    HTTP_CODE=$(curl -s -o /dev/null -w '%{http_code}' "$NX/api/v1/clients")
    [ "$HTTP_CODE" = "401" ] && \
        pass "nginx: /api/v1/clients no auth -> 401" || \
        fail "nginx" "API no auth expected 401, got $HTTP_CODE"

    # -- Admin cookie flow through proxy -------------------------------------

    RESP=$(curl -s -D- -X POST "$NX/admin/login" -d "token=$ADMIN_TOKEN")
    NX_COOKIE=$(echo "$RESP" | grep -i 'Set-Cookie: forgo_admin=' | sed 's/.*forgo_admin=\([^;]*\).*/\1/' | tr -d '\r')

    if [ -n "$NX_COOKIE" ]; then
        pass "nginx: admin login returns session cookie"

        HTTP_CODE=$(curl -s -o /dev/null -w '%{http_code}' \
            -b "forgo_admin=$NX_COOKIE" "$NX/admin/api/v1/clients")
        [ "$HTTP_CODE" = "200" ] && \
            pass "nginx: /admin/api/v1/clients cookie auth -> 200" || \
            fail "nginx" "admin-scoped API expected 200, got $HTTP_CODE"

        HTTP_CODE=$(curl -s -o /dev/null -w '%{http_code}' \
            -b "forgo_admin=$NX_COOKIE" "$NX/admin/")
        [ "$HTTP_CODE" = "200" ] && \
            pass "nginx: /admin/ with cookie -> 200 (dashboard)" || \
            fail "nginx" "dashboard expected 200, got $HTTP_CODE"
    else
        fail "nginx" "could not get admin cookie through proxy"
    fi

    # -- Security headers ----------------------------------------------------

    HEADERS=$(curl -s -D- -o /dev/null "$NX/api/v1/health")
    echo "$HEADERS" | grep -qi 'X-Content-Type-Options.*nosniff' && \
        pass "nginx: X-Content-Type-Options: nosniff" || \
        fail "nginx headers" "X-Content-Type-Options missing"

    echo "$HEADERS" | grep -qi 'X-Frame-Options.*DENY' && \
        pass "nginx: X-Frame-Options: DENY" || \
        fail "nginx headers" "X-Frame-Options missing"

    # -- Health check access log suppression ---------------------------------
    # We clear the log, hit health, then verify nothing was logged

    > "$NGINX_ACC"  # truncate
    curl -sf "$NX/api/v1/health" >/dev/null 2>&1
    sleep 0.3
    if [ ! -s "$NGINX_ACC" ]; then
        pass "nginx: /api/v1/health not in access log"
    else
        LOGGED=$(cat "$NGINX_ACC")
        if echo "$LOGGED" | grep -q '/api/v1/health'; then
            fail "nginx access log" "health check was logged: $LOGGED"
        else
            pass "nginx: /api/v1/health not in access log"
        fi
    fi

    # -- User-facing routes through proxy ------------------------------------

    HTTP_CODE=$(curl -s -o /dev/null -w '%{http_code}' "$NX/login")
    [ "$HTTP_CODE" = "200" ] && \
        pass "nginx: /login -> 200" || \
        fail "nginx" "login expected 200, got $HTTP_CODE"

    HTTP_CODE=$(curl -s -o /dev/null -w '%{http_code}' "$NX/static/pages.css")
    [ "$HTTP_CODE" = "200" ] && \
        pass "nginx: /static/pages.css -> 200" || \
        fail "nginx" "static expected 200, got $HTTP_CODE"

    # Stop nginx
    nginx -s stop -c "$NGINX_CONF" 2>/dev/null || true
else
    section "nginx reverse proxy (SKIPPED — nginx not found)"
    pass "nginx tests skipped"
fi

# =============================================================================
# CADDY TESTS
# =============================================================================

HAS_CADDY=0
if command -v caddy >/dev/null 2>&1; then
    HAS_CADDY=1
fi

if [ "$HAS_CADDY" = "1" ]; then
    section "caddy reverse proxy"

    CADDY_PORT=18097
    CADDY_CFG="/tmp/forgo-proxy-caddy-$$.json"

    # Caddy JSON config (easier for testing than Caddyfile with hostname)
    cat > "$CADDY_CFG" <<CEOF
{
  "apps": {
    "http": {
      "servers": {
        "test": {
          "listen": [":$CADDY_PORT"],
          "routes": [
            {
              "match": [{"path": ["/api/v1/health", "/api/v1/ready"]}],
              "handle": [{
                "handler": "reverse_proxy",
                "upstreams": [{"dial": "127.0.0.1:$FORGO_PORT"}]
              }]
            },
            {
              "match": [{"path": ["/admin/*"]}],
              "handle": [
                {
                  "handler": "headers",
                  "response": {
                    "set": {
                      "X-Content-Type-Options": ["nosniff"],
                      "X-Frame-Options": ["DENY"]
                    }
                  }
                },
                {
                  "handler": "reverse_proxy",
                  "upstreams": [{"dial": "127.0.0.1:$FORGO_PORT"}]
                }
              ]
            },
            {
              "match": [{"path": ["/api/v1/*"]}],
              "handle": [
                {
                  "handler": "headers",
                  "response": {
                    "set": {
                      "X-Content-Type-Options": ["nosniff"],
                      "X-Frame-Options": ["DENY"]
                    }
                  }
                },
                {
                  "handler": "reverse_proxy",
                  "upstreams": [{"dial": "127.0.0.1:$FORGO_PORT"}]
                }
              ]
            },
            {
              "handle": [
                {
                  "handler": "headers",
                  "response": {
                    "set": {
                      "X-Content-Type-Options": ["nosniff"],
                      "X-Frame-Options": ["DENY"]
                    }
                  }
                },
                {
                  "handler": "reverse_proxy",
                  "upstreams": [{"dial": "127.0.0.1:$FORGO_PORT"}]
                }
              ]
            }
          ]
        }
      }
    }
  }
}
CEOF

    # Validate config
    if caddy validate --config "$CADDY_CFG" 2>/dev/null; then
        pass "caddy config is valid"
    else
        fail "caddy config" "$(caddy validate --config "$CADDY_CFG" 2>&1)"
        HAS_CADDY=0
    fi
fi

if [ "$HAS_CADDY" = "1" ]; then
    caddy start --config "$CADDY_CFG" 2>/dev/null
    CADDY_RUNNING=1

    # Wait for caddy
    for i in $(seq 1 30); do
        if curl -sf "http://localhost:$CADDY_PORT/api/v1/health" >/dev/null 2>&1; then
            break
        fi
        sleep 0.2
    done

    CX="http://localhost:$CADDY_PORT"

    # -- Route verification --------------------------------------------------

    HTTP_CODE=$(curl -s -o /dev/null -w '%{http_code}' "$CX/api/v1/health")
    [ "$HTTP_CODE" = "200" ] && \
        pass "caddy: /api/v1/health -> 200" || \
        fail "caddy" "health expected 200, got $HTTP_CODE"

    HTTP_CODE=$(curl -s -o /dev/null -w '%{http_code}' "$CX/.well-known/oauth-authorization-server")
    [ "$HTTP_CODE" = "200" ] && \
        pass "caddy: discovery -> 200" || \
        fail "caddy" "discovery expected 200, got $HTTP_CODE"

    HTTP_CODE=$(curl -s -o /dev/null -w '%{http_code}' \
        -X POST "$CX/oauth/token" \
        -d "grant_type=client_credentials&client_id=proxy-conf&client_secret=proxy-secret&scope=api:read")
    [ "$HTTP_CODE" = "200" ] && \
        pass "caddy: POST /oauth/token -> 200" || \
        fail "caddy" "token expected 200, got $HTTP_CODE"

    HTTP_CODE=$(curl -s -o /dev/null -w '%{http_code}' \
        "$CX/oauth/proxy-test/.well-known/openid-configuration")
    [ "$HTTP_CODE" = "200" ] && \
        pass "caddy: per-client discovery -> 200" || \
        fail "caddy" "client discovery expected 200, got $HTTP_CODE"

    # -- Admin via Bearer token through proxy --------------------------------

    HTTP_CODE=$(curl -s -o /dev/null -w '%{http_code}' -H "$AUTH" "$CX/api/v1/clients")
    [ "$HTTP_CODE" = "200" ] && \
        pass "caddy: /api/v1/clients with Bearer -> 200" || \
        fail "caddy" "API clients expected 200, got $HTTP_CODE"

    HTTP_CODE=$(curl -s -o /dev/null -w '%{http_code}' "$CX/api/v1/clients")
    [ "$HTTP_CODE" = "401" ] && \
        pass "caddy: /api/v1/clients no auth -> 401" || \
        fail "caddy" "API no auth expected 401, got $HTTP_CODE"

    # -- Cookie flow through proxy -------------------------------------------

    RESP=$(curl -s -D- -X POST "$CX/admin/login" -d "token=$ADMIN_TOKEN")
    CX_COOKIE=$(echo "$RESP" | grep -i 'Set-Cookie: forgo_admin=' | sed 's/.*forgo_admin=\([^;]*\).*/\1/' | tr -d '\r')

    if [ -n "$CX_COOKIE" ]; then
        pass "caddy: admin login returns session cookie"

        HTTP_CODE=$(curl -s -o /dev/null -w '%{http_code}' \
            -b "forgo_admin=$CX_COOKIE" "$CX/admin/api/v1/clients")
        [ "$HTTP_CODE" = "200" ] && \
            pass "caddy: /admin/api/v1/clients cookie auth -> 200" || \
            fail "caddy" "admin-scoped API expected 200, got $HTTP_CODE"
    else
        fail "caddy" "could not get admin cookie through proxy"
    fi

    # -- Security headers through proxy --------------------------------------

    HEADERS=$(curl -s -D- -o /dev/null "$CX/api/v1/clients" -H "$AUTH")
    echo "$HEADERS" | grep -qi 'X-Content-Type-Options.*nosniff' && \
        pass "caddy: X-Content-Type-Options: nosniff" || \
        fail "caddy headers" "X-Content-Type-Options missing"

    echo "$HEADERS" | grep -qi 'X-Frame-Options.*DENY' && \
        pass "caddy: X-Frame-Options: DENY" || \
        fail "caddy headers" "X-Frame-Options missing"

    # -- User-facing routes --------------------------------------------------

    HTTP_CODE=$(curl -s -o /dev/null -w '%{http_code}' "$CX/login")
    [ "$HTTP_CODE" = "200" ] && \
        pass "caddy: /login -> 200" || \
        fail "caddy" "login expected 200, got $HTTP_CODE"

    # Stop caddy
    caddy stop 2>/dev/null || true
else
    section "caddy reverse proxy (SKIPPED — caddy not found)"
    pass "caddy tests skipped"
fi

# =============================================================================

test_summary
