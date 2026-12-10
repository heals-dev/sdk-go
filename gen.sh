#!/usr/bin/env bash
# Regenerates internal/healsv1 from proto/heals/v1/probe.proto. The proto is a
# copy of the heals protocol (heals-dev/app: protocol/heals/v1/probe.proto),
# kept in step by app's tools/sync-sdks.sh. Generated code is committed.
# Needs protoc, protoc-gen-go and protoc-gen-go-grpc.
set -euo pipefail
cd "$(dirname "$0")"
export PATH="$HOME/go/bin:$PATH"
M=Mheals/v1/probe.proto=github.com/heals-dev/sdk-go/internal/healsv1
rm -f internal/healsv1/*.pb.go
protoc -I proto \
  --go_out=internal/healsv1 --go_opt=paths=source_relative,$M \
  --go-grpc_out=internal/healsv1 --go-grpc_opt=paths=source_relative,$M \
  heals/v1/probe.proto
mv internal/healsv1/heals/v1/*.go internal/healsv1/ && rm -r internal/healsv1/heals
echo "generated internal/healsv1"
