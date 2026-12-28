#!/bin/sh
# Fetch the release of forgo-ui that the pages are made with, into DEST.
#
#   scripts/fetch-forgo-ui.sh DEST
#
# The release is pinned by version and checksum. Without a network, give the
# file: FORGO_UI_TGZ=forgo-ui-X.tgz. Nothing happens if DEST has it already.
#
# To take another release, change VERSION and SHA256 (from its SHA256SUMS), and
# run `make ui-modules`.
set -eu

VERSION="0.4.0-rc.3"
SHA256="1a42075c1163b313c5dd50e7c2c71d301542895335473d60c62f3ff9fa4848ab"
URL="https://github.com/forgo/forgo-ui/releases/download/v$VERSION/forgo-ui-$VERSION.tgz"

DEST="${1:?usage: fetch-forgo-ui.sh DEST}"
[ "$(cat "$DEST/.sha256" 2>/dev/null)" != "$SHA256" ] || exit 0

mkdir -p "$(dirname "$DEST")"
tmp="$(mktemp -d "$DEST.XXXXXX")"
trap 'rm -rf "$tmp"' EXIT

if [ -n "${FORGO_UI_TGZ:-}" ]; then
  cp "$FORGO_UI_TGZ" "$tmp/ui.tgz"
elif command -v curl >/dev/null 2>&1; then
  curl -fsSL --proto '=https' --retry 3 "$URL" -o "$tmp/ui.tgz"
else
  wget -q "$URL" -O "$tmp/ui.tgz"
fi
if command -v sha256sum >/dev/null 2>&1; then
  got="$(sha256sum "$tmp/ui.tgz" | cut -d' ' -f1)"
else
  got="$(shasum -a 256 "$tmp/ui.tgz" | cut -d' ' -f1)"
fi
if [ "$got" != "$SHA256" ]; then
  echo "forgo-ui $VERSION isn't what it should be: its SHA-256 is $got" >&2
  exit 1
fi

tar -xzf "$tmp/ui.tgz" -C "$tmp"
echo "$SHA256" > "$tmp/package/.sha256"
rm -rf "$DEST"
mv "$tmp/package" "$DEST"
echo "Fetched forgo-ui $VERSION"
