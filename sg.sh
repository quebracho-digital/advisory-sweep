#!/bin/sh
# Run Semgrep from its official image, offline and read-only, over one directory.
# Usage: sg.sh <dir> [extra semgrep args...]
set -eu
here=$(cd "$(dirname "$0")" && pwd)
target=$(cd "$1" && pwd); shift
exec docker run --rm --network=none --read-only --cap-drop=ALL \
  --security-opt no-new-privileges --user "$(id -u):$(id -g)" \
  --tmpfs /tmp -e HOME=/tmp -e SEMGREP_SEND_METRICS=off \
  -v "$here/rules:/rules:ro" -v "$target:/src:ro" -w /src \
  semgrep/semgrep:latest semgrep scan --metrics=off --disable-version-check \
  --config /rules --exclude vendor --exclude node_modules --exclude 'core/' \
  --exclude 'contrib/' --exclude tests --exclude '*.min.js' "$@" /src
