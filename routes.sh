#!/bin/sh
# Run routes.py inside the Semgrep image (for ruamel.yaml), offline and read-only.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
target=$(cd "$1" && pwd); shift
exec docker run --rm --network=none --read-only --cap-drop=ALL \
  --security-opt no-new-privileges --user "$(id -u):$(id -g)" --tmpfs /tmp -e HOME=/tmp \
  -v "$here/routes.py:/tool/routes.py:ro" -v "$target:/src:ro" \
  semgrep/semgrep:latest python3 -I /tool/routes.py /src "$@"
