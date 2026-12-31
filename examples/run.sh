#!/bin/sh
# Seals messages in every language, then opens all of them in every language.
# Needs only Docker. Nothing is sent to the Wipe.me service.
set -eu

root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
mkdir -p "$root/examples/exchange"

# The repository is mounted read-only; only the exchange directory is writable.
run() {
  image=$1
  shift
  docker run --rm --user "$(id -u):$(id -g)" -e HOME=/tmp \
    -v "$root:/sdk:ro" -v "$root/examples/exchange:/exchange" "$image" sh -euc "$@"
}

for step in seal open; do
  run node:22-bookworm-slim '
    mkdir -p /tmp/sdk/examples
    cp -r /sdk/javascript /tmp/sdk/
    cp -r /sdk/examples/javascript /tmp/sdk/examples/
    npm --prefix /tmp/sdk/javascript ci --silent
    cd /tmp/sdk/examples/javascript
    npm install --silent --no-package-lock
    node interop.js "$1" /exchange' sh "$step"
  run python:3.12-slim-bookworm '
    cp -r /sdk/python /tmp/python
    pip install --quiet --disable-pip-version-check --no-warn-script-location /tmp/python
    python /sdk/examples/python/interop.py "$1" /exchange' sh "$step"
  run golang:1.23-bookworm '
    cd /sdk/examples/go
    go run . "$1" /exchange' sh "$step"
done
echo "Every language opened every message."
