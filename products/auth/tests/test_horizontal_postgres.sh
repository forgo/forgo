#!/usr/bin/env bash
#
# test_horizontal_postgres.sh - Horizontal scaling test with PostgreSQL
#
# Creates a temporary PostgreSQL database, runs the horizontal scaling test
# suite against it, and drops the database on exit.
#
# Usage:
#     ./tests/test_horizontal_postgres.sh                          # local postgres
#     PGURI=postgres://user:pass@host ./tests/test_horizontal_postgres.sh
#
# Requires:
#   - psql and createdb/dropdb commands available
#   - A running PostgreSQL server (local or via PGURI)
#   - make POSTGRES=1 (builds with libpq support)

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"

# Base connection URI (without database name)
PGURI="${PGURI:-postgres://localhost}"
TEST_DB="forgo_auth_ha_test_$$"

# -- Check prerequisites -----------------------------------------------------

if ! command -v psql >/dev/null 2>&1; then
    echo "SKIP: psql not found (PostgreSQL client required)"
    exit 0
fi

# Try connecting to the server
if ! psql "$PGURI/postgres" -c "SELECT 1" >/dev/null 2>&1; then
    echo "SKIP: cannot connect to PostgreSQL at $PGURI"
    exit 0
fi

# -- Create test database ----------------------------------------------------

echo "Creating test database: $TEST_DB"
createdb -h "$(echo "$PGURI" | sed -n 's|.*//\([^/:]*\).*|\1|p')" "$TEST_DB" 2>/dev/null || \
    psql "$PGURI/postgres" -c "CREATE DATABASE $TEST_DB" >/dev/null 2>&1

cleanup_db() {
    echo "Dropping test database: $TEST_DB"
    dropdb -h "$(echo "$PGURI" | sed -n 's|.*//\([^/:]*\).*|\1|p')" --if-exists "$TEST_DB" 2>/dev/null || \
        psql "$PGURI/postgres" -c "DROP DATABASE IF EXISTS $TEST_DB" >/dev/null 2>&1 || true
}
trap cleanup_db EXIT

# -- Run horizontal test suite -----------------------------------------------

STORE="$PGURI/$TEST_DB" exec "$SCRIPT_DIR/test_horizontal.sh"
