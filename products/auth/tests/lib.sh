# tests/lib.sh — Shared test helpers
#
# Source this from test scripts:  . "$SCRIPT_DIR/lib.sh"
#
# Provides: color setup, pass/fail/section functions, wait_for_port,
# cleanup_pids, and test_summary.

# -- Colors (if terminal) ----------------------------------------------------

if [ -t 1 ]; then
    GREEN='\033[0;32m'
    RED='\033[0;31m'
    CYAN='\033[0;36m'
    RESET='\033[0m'
else
    GREEN='' RED='' CYAN='' RESET=''
fi

# -- Counters ----------------------------------------------------------------

PASSED=0
FAILED=0

# -- Test result functions ---------------------------------------------------

pass() { PASSED=$((PASSED + 1)); printf "  ${GREEN}PASS${RESET} %s\n" "$1"; }
fail() { FAILED=$((FAILED + 1)); printf "  ${RED}FAIL${RESET} %s: %s\n" "$1" "$2"; }
section() { printf "\n${CYAN}── %s${RESET}\n\n" "$1"; }

# -- wait_for_port PORT [TIMEOUT_ITERS] --------------------------------------
# Polls /api/v1/health on localhost:PORT up to TIMEOUT_ITERS times (default 30)
# at 0.2s intervals. Returns 1 if the port never responds.

wait_for_port() {
    local port="$1"
    local timeout="${2:-30}"
    for i in $(seq 1 "$timeout"); do
        if curl -sf "http://localhost:$port/api/v1/health" >/dev/null 2>&1; then
            return 0
        fi
        sleep 0.2
    done
    return 1
}

# -- cleanup_pids PID... -----------------------------------------------------
# Kill and wait on a list of PIDs. Safe to call with empty/invalid PIDs.

cleanup_pids() {
    for pid in "$@"; do
        if [ -n "$pid" ] && kill -0 "$pid" 2>/dev/null; then
            kill "$pid" 2>/dev/null || true
            wait "$pid" 2>/dev/null || true
        fi
    done
}

# -- test_summary -------------------------------------------------------------
# Prints the pass/fail report and exits with appropriate code.

test_summary() {
    echo ""
    echo "=============================="
    echo "  Passed: $PASSED"
    echo "  Failed: $FAILED"
    echo "=============================="

    if [ "$FAILED" -gt 0 ]; then
        exit 1
    fi
}

# A user's session: only a user who is logged in can approve a device.
# Usage: user_session URL AUTH_HEADER USERNAME
user_session() {
    local code
    code=$(curl -s -X POST "$1/api/v1/invites" -H "$2" \
        -H "Content-Type: application/json" -d "{\"reserved_username\":\"$3\"}" |
        sed -n 's/.*"code":"\([^"]*\)".*/\1/p')
    curl -s -D- -o /dev/null -X POST "$1/invite/$code" \
        -d "username=$3&display_name=$3&email=$3@example.com" |
        sed -n 's/^[Ss]et-[Cc]ookie: forgo_sid=\([^;]*\).*/\1/p' | tr -d '\r' | head -1
}

# A store other than memory needs a key. Each run has a store of its own.
export FORGO_AUTH_ENCRYPTION_KEY="${FORGO_AUTH_ENCRYPTION_KEY:-$(head -c 32 /dev/urandom | base64)}"
