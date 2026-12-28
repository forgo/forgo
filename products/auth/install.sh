#!/bin/sh
# install.sh — Install forgo-auth binaries.
#
# Downloads pre-built binaries for Linux from GitHub releases, or builds from
# source: on a Mac, and if there is no release.
#
# Usage:
#   curl -fsSL https://raw.githubusercontent.com/forgo/forgo/main/products/auth/install.sh | sh
#   curl -fsSL ... | sh -s -- --prefix /opt/forgo-auth
#   curl -fsSL ... | sh -s -- --version 0.1.0 --server-only
#
# Options:
#   --prefix DIR       Install directory (default: /usr/local/bin)
#   --version VERSION  A release, such as 0.1.0 (default: latest)
#   --server-only      Only install forgo-auth-server
#   --cli-only         Only install the forgo-auth CLI
#   --from-source      Build from source instead of downloading
#   --help             Show this help

set -e

# ── Defaults ─────────────────────────────────────────────────────────────────

PREFIX="/usr/local/bin"
VERSION="latest"
SERVER_ONLY=0
CLI_ONLY=0
FROM_SOURCE=0
REPO="forgo/forgo"
# The repository has other projects too: this one's directory and tags
PROJECT_DIR="products/auth"
TAG_PREFIX="auth@"

# ── Parse arguments ──────────────────────────────────────────────────────────

while [ $# -gt 0 ]; do
  case "$1" in
    --prefix)      PREFIX="${2:?--prefix needs a directory}"; shift 2 ;;
    --version)     VERSION="${2:?--version needs a version}"; shift 2 ;;
    --server-only) SERVER_ONLY=1; shift ;;
    --cli-only)    CLI_ONLY=1; shift ;;
    --from-source) FROM_SOURCE=1; shift ;;
    --help|-h)
      sed -n '2,/^$/p' "$0" | sed 's/^# \{0,1\}//'
      exit 0
      ;;
    *) echo "Unknown option: $1"; exit 1 ;;
  esac
done

# auth@1.2.3 is the tag of 1.2.3
VERSION="${VERSION#"$TAG_PREFIX"}"

# ── Helpers ──────────────────────────────────────────────────────────────────

info()  { printf "\033[1m==>\033[0m %s\n" "$1"; }
ok()    { printf "\033[32m  ✓\033[0m %s\n" "$1"; }
err()   { printf "\033[31m  ✗\033[0m %s\n" "$1" >&2; }
dim()   { printf "\033[2m    %s\033[0m\n" "$1"; }

need_cmd() {
  if ! command -v "$1" >/dev/null 2>&1; then
    err "Required command not found: $1"
    exit 1
  fi
}

# ── Detect platform ──────────────────────────────────────────────────────────

detect_platform() {
  OS="$(uname -s | tr '[:upper:]' '[:lower:]')"
  ARCH="$(uname -m)"

  case "$OS" in
    linux)  OS="linux" ;;
    darwin) OS="darwin" ;;
    *)      err "Unsupported OS: $OS"; exit 1 ;;
  esac

  case "$ARCH" in
    x86_64|amd64)  ARCH="amd64" ;;
    aarch64|arm64) ARCH="arm64" ;;
    *)             err "Unsupported architecture: $ARCH"; exit 1 ;;
  esac

  PLATFORM="${OS}-${ARCH}"
}

# ── Build from source ────────────────────────────────────────────────────────

build_from_source() {
  info "Building from source..."

  need_cmd make
  need_cmd cc
  if ! pkg-config --exists libsodium 2>/dev/null; then
    err "libsodium is needed: brew install libsodium pkg-config, or apt install libsodium-dev pkg-config"
    exit 1
  fi

  # If we're in the repo, build in place
  if [ -f "Makefile" ] && grep -q "forgo-auth-server" Makefile 2>/dev/null; then
    SRCDIR="."
  else
    need_cmd git
    CLONE="$(mktemp -d)"
    trap 'rm -rf "$CLONE"' EXIT
    info "Cloning ${REPO} (only ${PROJECT_DIR})..."
    REF="main"
    [ "$VERSION" = "latest" ] || REF="${TAG_PREFIX}${VERSION}"
    git clone --depth 1 --filter=blob:none --sparse --branch "$REF" \
      "https://github.com/${REPO}.git" "$CLONE/forgo"
    git -C "$CLONE/forgo" sparse-checkout set "$PROJECT_DIR"
    SRCDIR="$CLONE/forgo/$PROJECT_DIR"
  fi

  # With SQLite, as in the releases. A pipe would hide that make failed
  TARGETS="forgo-auth-server forgo-auth"
  [ "$CLI_ONLY" = "1" ] && TARGETS="forgo-auth"
  [ "$SERVER_ONLY" = "1" ] && TARGETS="forgo-auth-server"
  # shellcheck disable=SC2086
  make -C "$SRCDIR" SQLITE=1 $TARGETS

  mkdir -p "$PREFIX"
  for name in $TARGETS; do
    put_binary "$name" "$SRCDIR/build/bin/$name"
  done
}

# ── Find the latest release ──────────────────────────────────────────────────

# The highest version among this project's releases, without release
# candidates (1.2.3-rc.1). GitHub's own "latest" may be another project's.
latest_version() {
  page=1
  while [ "$page" -le 10 ]; do
    RELEASES="$(curl -fsSL --proto '=https' --tlsv1.2 \
      "https://api.github.com/repos/${REPO}/releases?per_page=100&page=$page" 2>/dev/null)" || return 0
    FOUND="$(printf '%s\n' "$RELEASES" | tr ',' '\n' \
      | sed -n "s/.*\"tag_name\": *\"${TAG_PREFIX}\([0-9]*\.[0-9]*\.[0-9]*\)\".*/\1/p" \
      | sort -t. -k1,1n -k2,2n -k3,3n | tail -1)"
    if [ -n "$FOUND" ]; then
      echo "$FOUND"
      return 0
    fi
    # The last page
    case "$RELEASES" in *'"tag_name"'*) ;; *) return 0 ;; esac
    page=$((page + 1))
  done
}

# ── Download release ─────────────────────────────────────────────────────────

download_release() {
  need_cmd curl

  # Resolve version
  if [ "$VERSION" = "latest" ]; then
    info "Fetching latest release..."
    RELEASE="$(latest_version)"
    if [ -z "$RELEASE" ]; then
      dim "No releases found — falling back to source build"
      FROM_SOURCE=1
      build_from_source
      return
    fi
  else
    RELEASE="$VERSION"
  fi

  info "Installing forgo-auth $RELEASE ($PLATFORM)"

  BASE_URL="https://github.com/${REPO}/releases/download/${TAG_PREFIX}${RELEASE}"
  DOWNLOADS="$(mktemp -d)"
  trap 'rm -rf "$DOWNLOADS"' EXIT

  if ! fetch SHA256SUMS; then
    err "Failed to download $BASE_URL/SHA256SUMS"
    exit 1
  fi

  # All are checked before any is installed
  [ "$CLI_ONLY" = "1" ] || get_binary forgo-auth-server
  [ "$SERVER_ONLY" = "1" ] || get_binary forgo-auth
  mkdir -p "$PREFIX"
  [ "$CLI_ONLY" = "1" ] || put_binary forgo-auth-server "$DOWNLOADS/forgo-auth-server-${PLATFORM}"
  [ "$SERVER_ONLY" = "1" ] || put_binary forgo-auth "$DOWNLOADS/forgo-auth-${PLATFORM}"
  dim "Licenses of what is in them: $BASE_URL/THIRD_PARTY_NOTICES.md"
}

fetch() {
  curl -fsSL --proto '=https' --tlsv1.2 "$BASE_URL/$1" -o "$DOWNLOADS/$1"
}

sha256_of() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1" | cut -d' ' -f1
  else
    need_cmd shasum
    shasum -a 256 "$1" | cut -d' ' -f1
  fi
}

# Download a binary, and compare it with the release's list of checksums
get_binary() {
  ASSET="$1-${PLATFORM}"
  dim "Downloading $ASSET..."
  if ! fetch "$ASSET"; then
    err "Failed to download $BASE_URL/$ASSET"
    dim "Release may not include pre-built binaries for $PLATFORM"
    dim "Try: install.sh --from-source"
    exit 1
  fi
  WANT="$(awk -v f="$ASSET" '$2 == f || $2 == "*" f { print $1 }' "$DOWNLOADS/SHA256SUMS")"
  GOT="$(sha256_of "$DOWNLOADS/$ASSET")"
  if [ -z "$WANT" ] || [ "$WANT" != "$GOT" ]; then
    err "$ASSET isn't what the release's SHA256SUMS says. Nothing was installed."
    exit 1
  fi
}

# Beside the old one first, so that there is always a whole one
put_binary() {
  cp "$2" "$PREFIX/.$1.new"
  chmod 755 "$PREFIX/.$1.new"
  mv -f "$PREFIX/.$1.new" "$PREFIX/$1"
  ok "Installed $1 → $PREFIX/$1"
}

# ── Main ─────────────────────────────────────────────────────────────────────

# In a function: if the download of this script breaks off, nothing runs
main() {
  detect_platform
  info "Platform: $PLATFORM"
  info "Prefix: $PREFIX"
  echo ""

  if [ "$FROM_SOURCE" = "0" ] && [ "$OS" != "linux" ]; then
    dim "Releases have binaries for Linux only"
    FROM_SOURCE=1
  fi
  if [ "$FROM_SOURCE" = "1" ]; then
    build_from_source
  else
    download_release
  fi

  echo ""
  info "Done!"
  dim "Run 'forgo-auth --help' to get started"
  if [ "$CLI_ONLY" != "1" ]; then
    dim "Run 'forgo-auth-server --help' for server options"
  fi

  # Check if PREFIX is in PATH
  case ":$PATH:" in
    *":$PREFIX:"*) ;;
    *)
      echo ""
      dim "Note: $PREFIX is not in your PATH"
      dim "Add it with: export PATH=\"$PREFIX:\$PATH\""
      ;;
  esac
}

main
