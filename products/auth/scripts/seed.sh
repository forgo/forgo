#!/bin/sh
# scripts/seed.sh — Seed forgo with example clients, scopes, and roles.
#
# Usage:  ./scripts/seed.sh [SERVER_URL] [ADMIN_TOKEN]
#
# Defaults: http://localhost:8080 / dev-token
#
# The default token MUST match FORGO_AUTH_DEV_ADMIN_TOKEN in
# libs/forgo_auth_config/include/forgo_auth_config.h — that header is the
# canonical source of truth for the dev admin token.

set -e

SERVER="${1:-http://localhost:8080}"
TOKEN="${2:-dev-token}" # keep in sync with FORGO_AUTH_DEV_ADMIN_TOKEN
AUTH="Authorization: Bearer $TOKEN"
CT="Content-Type: application/json"

# Example users and clients are nothing for a server that others use
case "$SERVER" in
http://localhost | http://localhost[:/]* | http://127.0.0.1 | http://127.0.0.1[:/]*) ;;
*)
    echo "ERROR: $SERVER isn't on this machine. This is example data." >&2
    exit 1
    ;;
esac

api() {
    curl -sf -X "$1" "$SERVER$2" -H "$AUTH" -H "$CT" -d "$3" >/dev/null 2>&1 && \
        printf "  + %s %s\n" "$1" "$2" || \
        printf "  ~ %s %s (already exists or failed)\n" "$1" "$2"
}

echo ""
echo "Seeding forgo at $SERVER ..."
echo ""

echo "Domains:"
api POST /api/v1/domains '{
  "domain_id":"default",
  "display_name":"Default",
  "description":"Default development domain",
  "audience_url":"http://localhost:8080",
  "default_role":"viewer",
  "discoverable":true,
  "links":[{"label":"Demo App","url":"http://localhost:9090"}]
}'
api POST /api/v1/domains '{
  "domain_id":"shop",
  "display_name":"Shop",
  "description":"An example of a second application",
  "audience_url":"https://api.shop.example.com",
  "default_role":"customer",
  "discoverable":true,
  "links":[{"label":"Open Shop","url":"https://shop.example.com"}]
}'

echo ""
echo "Scopes:"
api POST /api/v1/scopes '{"name":"api:read","description":"Read API resources","domain_id":"default"}'
api POST /api/v1/scopes '{"name":"api:write","description":"Create and update API resources","domain_id":"default"}'
api POST /api/v1/scopes '{"name":"admin","description":"Full administrative access","domain_id":"default"}'
api POST /api/v1/scopes '{"name":"profile","description":"Read user profile","domain_id":"default"}'
api POST /api/v1/scopes '{"name":"email","description":"Read user email address","domain_id":"default"}'

echo ""
echo "Roles:"
api POST /api/v1/roles '{"name":"viewer","scopes":["api:read","profile"],"domain_id":"default"}'
api POST /api/v1/roles '{"name":"editor","scopes":["api:read","api:write","profile","email"],"domain_id":"default"}'
api POST /api/v1/roles '{"name":"admin","scopes":["api:read","api:write","admin","profile","email"],"domain_id":"default"}'

echo ""
echo "Shop scopes:"
api POST /api/v1/scopes '{"name":"shop:read","description":"Read Shop resources","domain_id":"shop"}'
api POST /api/v1/scopes '{"name":"shop:write","description":"Write Shop resources","domain_id":"shop"}'
api POST /api/v1/scopes '{"name":"shop:manage","description":"Manage the shop","domain_id":"shop"}'

echo ""
echo "Shop roles:"
api POST /api/v1/roles '{"name":"customer","scopes":["shop:read"],"domain_id":"shop"}'
api POST /api/v1/roles '{"name":"manager","scopes":["shop:read","shop:write","shop:manage"],"domain_id":"shop"}'

echo ""
echo "Clients:"
api POST /api/v1/clients '{
  "client_id":"demo-web-app",
  "redirect_uri":"http://localhost:9090/callback",
  "allowed_scopes":["openid","profile","email","api:read","api:write"],
  "domain_id":"default"
}'
api POST /api/v1/clients '{
  "client_id":"demo-cli",
  "redirect_uri":"http://localhost:9090/callback",
  "allowed_scopes":["openid","profile","api:read","api:write"],
  "grant_types":["authorization_code","device_code"],
  "domain_id":"default"
}'
# The server makes up its secret: "forgo-auth clients ..." or the admin page gives a
# new one when it is needed
api POST /api/v1/clients '{
  "client_id":"demo-backend",
  "confidential":true,
  "allowed_scopes":["api:read"],
  "grant_types":["client_credentials"],
  "domain_id":"default"
}'
api POST /api/v1/clients '{
  "client_id":"shop-ios",
  "redirect_uri":"com.example.shop:/callback",
  "allowed_scopes":["openid","profile","shop:read","shop:write"],
  "grant_types":["authorization_code"],
  "domain_id":"shop"
}'
api POST /api/v1/clients '{
  "client_id":"shop-api",
  "confidential":true,
  "grant_types":["client_credentials","token_exchange"],
  "allowed_scopes":["shop:read","shop:write","shop:manage"],
  "domain_id":"shop"
}'

echo ""
echo "Users (demo, who can sign in, and 100 unverified):"
api POST /api/v1/users '{
  "username":"demo",
  "display_name":"Demo User",
  "email":"demo@example.com",
  "email_verified":true
}'
i=1
while [ "$i" -le 100 ]; do
    padded=$(printf "%03d" "$i")
    api POST /admin/api/v1/users "{
      \"username\":\"user${padded}\",
      \"display_name\":\"Test User ${padded}\",
      \"email\":\"user${padded}@example.com\",
      \"status\":3
    }"
    i=$((i + 1))
done

echo ""
echo "Done. Visit $SERVER/admin/ to view seeded data."
echo ""
