#!/usr/bin/env bash
# Which projects a change can affect, for ci.yaml: a line `PROJECT=true` or
# `PROJECT=false` for each.
#
#   changes.sh BASE    what differs between the commit BASE and HEAD
#   changes.sh         no known base: everything
#
# When in doubt, a project is selected. A path no rule knows selects
# everything, and so does a file that's gone from outside the projects, as
# their documents may link to it. ci.yaml's weekly run of everything catches
# what is missed here all the same.
set -euo pipefail

auth=false
rust=false
everything() {
  echo "Everything: $1" >&2
  auth=true
  rust=true
}

base="${1:-}"
if [ -z "$base" ] || ! git cat-file -e "$base^{commit}" 2> /dev/null; then
  everything "no commit to compare with"
else
  # A rename is a file gone and a new one. The list goes through a file, so
  # that a diff that fails stops this script.
  list="$(mktemp "${TMPDIR:-/tmp}/changes.XXXXXX")"
  git diff --no-renames --name-status -z "$base" HEAD > "$list"
  while IFS= read -r -d '' status && IFS= read -r -d '' path; do
    case "$path" in
      products/auth/* | .github/workflows/auth.yaml | .github/workflows/auth-release.yaml)
        auth=true
        ;;
      rust/*) rust=true ;;
      # forgo_docs' tests read it.
      sites/sites.toml) rust=true ;;
      # Checked by sites.yaml; or read by people alone.
      sites/* | ARCHITECTURE.md | README.md | SECURITY.md | LICENSE | .gitignore)
        [ "$status" != D ] || everything "$path is gone"
        ;;
      *) everything "$path" ;;
    esac
  done < "$list"
  rm "$list"
fi

echo "auth=$auth"
echo "rust=$rust"
