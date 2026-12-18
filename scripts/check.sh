#!/usr/bin/env bash
# Every change must pass this: gofmt, go vet, go test.
set -euo pipefail

cd "$(dirname "$0")/.."

# Hooks can run with a shorter PATH than your shell. If go is not on it, look
# where Go is usually installed.
if ! command -v go >/dev/null; then
  for dir in "${GOROOT:-}/bin" /usr/local/go/bin "${HOME:-}"/sdk/go*/bin \
    "${HOME:-}"/.local/go/bin /opt/homebrew/bin /snap/bin; do
    if [ -x "$dir/go" ]; then
      PATH="$dir:$PATH"
      break
    fi
  done
fi
command -v go >/dev/null || { echo "error: go not found, see README.md step 2" >&2; exit 1; }

# gofmt of the toolchain pinned in go.mod, not whatever is first on PATH.
gofmt="$(go env GOROOT)/bin/gofmt"
unformatted=$("$gofmt" -l .)
if [ -n "$unformatted" ]; then
  echo "error: not gofmt-formatted (fix with: go fmt ./...):" >&2
  echo "$unformatted" >&2
  exit 1
fi

go vet ./...
go test ./...
echo "OK: all checks passed"
