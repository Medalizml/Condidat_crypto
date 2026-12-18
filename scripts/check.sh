#!/usr/bin/env bash
# Every change must pass this: gofmt, go vet, go test.
set -euo pipefail

cd "$(dirname "$0")/.."

command -v go >/dev/null || { echo "error: go not found on PATH, see README.md step 2" >&2; exit 1; }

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
