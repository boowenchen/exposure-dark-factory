#!/bin/sh
set -eu

# Mirror the Dockerfile builder COPY instructions in a clean context.
context=$(mktemp -d)
trap 'rm -rf "$context"' EXIT HUP INT TERM
cp go.mod "$context/"
cp ./*.go "$context/"
cp -R policy "$context/policy"

cd "$context"
GOPROXY=off GOSUMDB=off CGO_ENABLED=0 go build -mod=readonly -trimpath -ldflags="-s -w" -o "$context/exposure" .
