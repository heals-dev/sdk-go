#!/usr/bin/env bash
# The checks CI runs: formatting, vet, tests with the race detector, and a
# known-vulnerability scan of everything built (binary mode).
set -euo pipefail
cd "$(dirname "$0")/.."
test -z "$(gofmt -l .)" || { gofmt -l .; echo "gofmt: files need formatting"; exit 1; }
go vet ./...
go test -race ./...
bins="$(mktemp -d)"
trap 'rm -rf "$bins"' EXIT
go build -o "$bins/" ./examples/...
go test -c -o "$bins/" ./... >/dev/null
for b in "$bins"/*; do
  [ -f "$b" ] && ${GOVULNCHECK:-go run golang.org/x/vuln/cmd/govulncheck@v1.11.0} -mode=binary "$b"
done
