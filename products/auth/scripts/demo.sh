#!/bin/sh
# scripts/demo.sh — Start forgo, seed data, and launch a demo web app.
#
# Usage:  ./scripts/demo.sh
#
# Starts:
#   - forgo on :8080
#   - Demo web app on :9090
#
# Press Ctrl+C to stop everything.

set -e

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(dirname "$SCRIPT_DIR")"
PORT=8080
DEMO_PORT=9090
TOKEN="dev-token" # keep in sync with FORGO_AUTH_DEV_ADMIN_TOKEN in libs/forgo_auth_config/include/forgo_auth_config.h
PIDS=""

cleanup() {
    echo ""
    echo "Shutting down..."
    for pid in $PIDS; do
        kill "$pid" 2>/dev/null || true
    done
    for pid in $PIDS; do
        wait "$pid" 2>/dev/null || true
    done
    echo "Done."
}

# -- The ports must be free: whatever uses them isn't ours to stop ------------

for port in "$PORT" "$DEMO_PORT"; do
    if lsof -nP -iTCP:"$port" -sTCP:LISTEN >/dev/null 2>&1; then
        echo "ERROR: something already listens on port $port:" >&2
        lsof -nP -iTCP:"$port" -sTCP:LISTEN >&2
        exit 1
    fi
done
trap cleanup EXIT INT TERM

# -- Build if needed ----------------------------------------------------------

echo ""
echo "Building forgo..."
make -C "$ROOT" forgo-auth-server 2>&1 | tail -1

# -- Email delivery (mailpit or console fallback) ----------------------------

EMAIL_ENV=""
if command -v mailpit >/dev/null 2>&1; then
    MAILPIT_PORT=8025
    MAILPIT_SMTP=1025
    if ! curl -sf "http://localhost:$MAILPIT_PORT/api/v1/info" >/dev/null 2>&1; then
        echo "Starting mailpit (SMTP :$MAILPIT_SMTP, UI :$MAILPIT_PORT) ..."
        mailpit --smtp-bind-addr "127.0.0.1:$MAILPIT_SMTP" \
                --listen "127.0.0.1:$MAILPIT_PORT" >/dev/null 2>&1 &
        PIDS="$! $PIDS"
        sleep 0.5
    else
        echo "mailpit already running on :$MAILPIT_PORT"
    fi
    EMAIL_ENV="FORGO_AUTH_SMTP_HOST=127.0.0.1 FORGO_AUTH_SMTP_PORT=$MAILPIT_SMTP FORGO_AUTH_SMTP_FROM=noreply@forgo.local"
else
    echo ""
    echo "  NOTE: mailpit not found — emails will print to this terminal."
    echo "  Install for a real inbox UI:  brew install mailpit"
    echo ""
fi

# -- Start forgo --------------------------------------------------------------

echo "Starting forgo on :$PORT ..."
env $EMAIL_ENV FORGO_AUTH_ADMIN_TOKEN="$TOKEN" \
    "$ROOT/build/bin/forgo-auth-server" --dev --port "$PORT" \
    --dev-assets "$ROOT/tools/forgo_auth_server/web" &
PIDS="$! $PIDS"

# Wait for ready
for i in $(seq 1 50); do
    if curl -sf "http://localhost:$PORT/api/v1/health" >/dev/null 2>&1; then
        break
    fi
    sleep 0.2
done

if ! curl -sf "http://localhost:$PORT/api/v1/health" >/dev/null 2>&1; then
    echo "ERROR: forgo failed to start on :$PORT"
    exit 1
fi
echo "forgo is ready."

# -- Seed data ----------------------------------------------------------------

"$SCRIPT_DIR/seed.sh" "http://localhost:$PORT" "$TOKEN"

# -- Start demo web app -------------------------------------------------------

echo "Starting demo app on :$DEMO_PORT ..."

# The demo app is a single-file Python HTTP server (no deps required)
python3 "$ROOT/examples/demo-app/server.py" "$DEMO_PORT" "$PORT" &
PIDS="$! $PIDS"

sleep 0.5

echo ""
echo "============================================"
echo ""
echo "  forgo         http://localhost:$PORT"
echo "  Admin         http://localhost:$PORT/admin/"
echo "  Admin token   $TOKEN"
echo "  Demo app      http://localhost:$DEMO_PORT"
if [ -n "$EMAIL_ENV" ]; then
echo "  Email inbox   http://localhost:$MAILPIT_PORT"
else
echo "  Email         (console — see terminal output)"
fi
echo ""
echo "  Try the OAuth flow:"
echo "    1. Open http://localhost:$DEMO_PORT"
echo "    2. Click 'Sign In', and enter the username: demo"
echo "    3. Enter the code from the email"
echo "    4. Approve the authorization request"
echo "    5. See the token returned to the demo app"
echo ""
echo "  Press Ctrl+C to stop."
echo ""
echo "============================================"
echo ""

# Keep running until Ctrl+C
wait
