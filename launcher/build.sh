#!/bin/sh
# Build the static tl-launch binary inside alpine. Usage: launcher/build.sh [OUTPUT_DIR]
set -eu
here=$(cd "$(dirname "$0")" && pwd)
out=${1:-$here/../build}
mkdir -p "$out"
out=$(cd "$out" && pwd)
docker run --rm -v "$here":/src:ro -v "$out":/out alpine:3 sh -c \
  'apk add --no-cache build-base linux-headers >/dev/null && gcc -static -O2 -Wall -Wextra -o /out/tl-launch /src/tl-launch.c && chown '"$(id -u):$(id -g)"' /out/tl-launch'
