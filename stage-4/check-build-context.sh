#!/bin/sh
set -eu

# Mirror the Dockerfile builder COPY instructions in a clean context.
context=$(mktemp -d)
trap 'rm -rf "$context"' EXIT HUP INT TERM
cp go.mod "$context/"
cp main.go dashboard.go persistence.go history.go "$context/"
cp -R policy "$context/policy"
cp -R version "$context/version"

cd "$context"
GOPROXY=off GOSUMDB=off CGO_ENABLED=0 go build -mod=readonly -trimpath -ldflags="-s -w" -o "$context/exposure" .
