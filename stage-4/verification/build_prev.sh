#!/bin/sh
# Build sealed earlier-stage binaries into $1 (default /tmp/exposure-prev): exposure1, exposure2 and exposure3
set -e
out=${1:-/tmp/exposure-prev}
root=$(cd "$(dirname "$0")/../.." && pwd)
mkdir -p "$out"
for n in 1 2 3; do
  (cd "$root/stage-$n" && go build -o "$out/exposure$n" .)
done
echo "$out"
