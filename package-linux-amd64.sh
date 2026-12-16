#!/bin/sh
set -eu
cd "$(dirname "$0")"
out=dist
test ! -e "$out" || { echo 'dist 已存在，请先归档上次构建' >&2; exit 1; }
go test ./...
mkdir "$out"
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 GOAMD64=v1 go build -trimpath -buildvcs=false -ldflags='-s -w' -o "$out/yzcloud-linux-amd64" .
cd "$out"
if command -v sha256sum >/dev/null; then
 sha256sum yzcloud-linux-amd64 > SHA256SUMS
else
 shasum -a 256 yzcloud-linux-amd64 > SHA256SUMS
fi
