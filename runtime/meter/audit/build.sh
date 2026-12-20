#!/bin/sh
set -eu
export CGO_ENABLED=0 GOOS=linux GOARCH=arm64 GOTOOLCHAIN=local GOSUMDB=sum.golang.org
here=$(CDPATH= cd -- "$(dirname "$0")" && pwd)
out=$(CDPATH= cd -- "$1" && pwd)
export GOMODCACHE=$(go env GOMODCACHE)
go mod download -json github.com/sagernet/sing-box@v1.14.4 | grep -F '"Sum": "h1:KV6J8v1zMUu7BZA93nD9HGMmQnNC46VTuYaKEHkP+gA="' >/dev/null
go mod download -json github.com/xtls/xray-core@v1.260327.0 | grep -F '"Sum": "h1:g4TzxMwyPrxslZh6uD+FiG3lXKTrnNO+b4ky2OhogHE="' >/dev/null
export LOCAL_SRC="$out/source"
mkdir -p "$LOCAL_SRC/github.com/sagernet" "$LOCAL_SRC/github.com/xtls"
for m in sagernet/sing-box@v1.14.4 xtls/xray-core@v1.260327.0; do
    if test ! -d "$LOCAL_SRC/github.com/$m"; then
        cp -R "$GOMODCACHE/github.com/$m" "$LOCAL_SRC/github.com/$m"
    fi
done
python3 -B "$here/overlay.py" "$out"
gofmt -w "$out"/*.go
cd "$LOCAL_SRC/github.com/sagernet/sing-box@v1.14.4"
go build -trimpath -mod=readonly -overlay "$out/sing.json" -ldflags="-s -w -X github.com/sagernet/sing-box/constant.Version=1.14.4" -tags=with_quic,with_v2ray_api,with_utls -o "$out/sing-box" ./cmd/sing-box
cd "$LOCAL_SRC/github.com/xtls/xray-core@v1.260327.0"
go build -trimpath -mod=readonly -overlay "$out/xray.json" -ldflags="-s -w" -o "$out/xray" ./main
