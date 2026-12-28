#!/usr/bin/env sh
# sync-forgo-ui.sh — vendor a pinned forgo-ui tag into the auth server.
#
# Produces a committed, offline copy at
#   tools/forgo_auth_server/web/vendor/forgo-ui/
# plus a .forgo-ui-version stamp (tag + resolved commit), so the C build
# stays single-binary with zero JS toolchain and the pin is reproducible.
#
# Usage:
#   scripts/sync-forgo-ui.sh <tag>                 # clone from the remote
#   scripts/sync-forgo-ui.sh --local <path> <tag>  # archive a local checkout
#                                                  # (used when offline)
#
# Examples:
#   scripts/sync-forgo-ui.sh v0.1.0
#   scripts/sync-forgo-ui.sh --local ~/code/forgo-ui v0.1.0
set -eu

REMOTE_URL="git@github.com:forgo/forgo-ui.git"

LOCAL_PATH=""
if [ "${1:-}" = "--local" ]; then
  LOCAL_PATH="$2"
  TAG="$3"
else
  TAG="${1:?usage: sync-forgo-ui.sh [--local <path>] <tag>}"
fi

# Resolve repo-relative paths from this script's location.
SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
REPO_ROOT=$(CDPATH= cd -- "$SCRIPT_DIR/.." && pwd)
VENDOR_DIR="$REPO_ROOT/tools/forgo_auth_server/web/vendor/forgo-ui"

# A patch of ours would be gone without a word
if grep "^patched=" "$VENDOR_DIR/.forgo-ui-version" 2>/dev/null; then
  if [ "${FORGO_UI_DROP_PATCH:-}" != "1" ]; then
    echo "The vendored copy has this patch. If $TAG has it too, run this again with FORGO_UI_DROP_PATCH=1" >&2
    exit 1
  fi
fi

TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT

if [ -n "$LOCAL_PATH" ]; then
  SRC=$(CDPATH= cd -- "$LOCAL_PATH" && pwd)
  echo "Vendoring forgo-ui $TAG from local checkout $SRC"
  COMMIT=$(git -C "$SRC" rev-list -n1 "$TAG")
  git -C "$SRC" archive --format=tar "$TAG" | (cd "$TMP" && tar -xf -)
else
  echo "Vendoring forgo-ui $TAG from $REMOTE_URL"
  git clone --depth 1 --branch "$TAG" "$REMOTE_URL" "$TMP/clone"
  COMMIT=$(git -C "$TMP/clone" rev-parse HEAD)
  rm -rf "$TMP/clone/.git"
  # move tree (minus .git) into $TMP root
  (cd "$TMP/clone" && tar -cf - .) | (cd "$TMP" && tar -xf -)
  rm -rf "$TMP/clone"
fi

# Replace the vendored tree atomically. Keep only the published surface
# (src + theme) plus provenance (README, LICENSE, package.json).
rm -rf "$VENDOR_DIR"
mkdir -p "$VENDOR_DIR"
for item in src theme package.json README.md LICENSE; do
  [ -e "$TMP/$item" ] && cp -R "$TMP/$item" "$VENDOR_DIR/$item"
done

cat > "$VENDOR_DIR/.forgo-ui-version" <<EOF
tag=$TAG
commit=$COMMIT
remote=$REMOTE_URL
EOF

echo "Vendored forgo-ui $TAG ($COMMIT) -> $VENDOR_DIR"
