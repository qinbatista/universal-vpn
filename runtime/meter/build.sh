#!/bin/sh
# Run with a private, disposable Go module/cache directory. Produces linux/arm64 binaries.
set -eu
export CGO_ENABLED=0 GOARCH=arm64 GOOS=linux GOTOOLCHAIN=local GOSUMDB=sum.golang.org
base=$(CDPATH= cd -- "$(dirname "$0")" && pwd)
out=$(CDPATH= cd -- "$1" && pwd)
go mod download -json github.com/sagernet/sing-box@v1.14.4 | grep -F '"Sum": "h1:KV6J8v1zMUu7BZA93nD9HGMmQnNC46VTuYaKEHkP+gA="' >/dev/null
cd "$(go env GOMODCACHE)/github.com/sagernet/sing-box@v1.14.4"
go build -mod=readonly -trimpath -ldflags="-s -w -X github.com/sagernet/sing-box/constant.Version=1.14.4" -tags=with_quic,with_v2ray_api,with_utls -o "$out/sing-box" ./cmd/sing-box
go build -mod=readonly -trimpath -ldflags="-s -w" -o "$out/readstats" "$base/readstats.go"
