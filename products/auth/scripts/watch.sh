#!/bin/sh
# watch.sh — Rebuild and restart forgo-auth-server on source changes.
# Uses fswatch (macOS) or inotifywait (Linux).
#
# Usage: ./scripts/watch.sh [make-args...]
#   e.g. ./scripts/watch.sh SQLITE=1

set -e

MAKE_ARGS="$*"
SERVER_PID=""

cleanup() {
  [ -n "$SERVER_PID" ] && kill "$SERVER_PID" 2>/dev/null
  exit 0
}
trap cleanup INT TERM

rebuild() {
  echo "--- Rebuilding ---"
  if make -j"$(getconf _NPROCESSORS_ONLN 2>/dev/null || sysctl -n hw.ncpu 2>/dev/null || echo 4)" $MAKE_ARGS forgo-auth-server 2>&1; then
    echo "--- Build OK ---"
    return 0
  else
    echo "--- Build FAILED ---"
    return 1
  fi
}

restart() {
  if [ -n "$SERVER_PID" ]; then
    kill "$SERVER_PID" 2>/dev/null
    wait "$SERVER_PID" 2>/dev/null
  fi
  if [ -f build/bin/forgo-auth-server ] && [ -f build/dev/config.json ]; then
    build/bin/forgo-auth-server --config build/dev/config.json \
      --dev-assets "$(pwd)/tools/forgo_auth_server/web" &
    SERVER_PID=$!
    echo "--- Server restarted (PID $SERVER_PID) ---"
  fi
}

# Initial build
rebuild && restart

# Watch for changes
if command -v fswatch >/dev/null 2>&1; then
  fswatch -r -l 0.5 --event Created --event Updated --event Removed \
    -e '\.o$' -e '\.a$' -e 'build/' \
    libs/ tools/ | while read -r _; do
    # Drain buffered events
    while read -r -t 0.2 _ 2>/dev/null; do :; done
    rebuild && restart
  done
elif command -v inotifywait >/dev/null 2>&1; then
  while inotifywait -r -q -e modify,create,delete \
    --exclude '(\.o$|\.a$|build/)' libs/ tools/; do
    sleep 0.2  # debounce
    rebuild && restart
  done
else
  echo "Error: install fswatch (macOS: brew install fswatch) or inotifywait (Linux: apt install inotify-tools)"
  exit 1
fi
