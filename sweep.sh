#!/bin/sh
# Sweep every target in targets.txt; one JSON file per target in $1.
# Targets are relative to $SWEEP_BASE (default: $HOME).
set -eu
here=$(cd "$(dirname "$0")" && pwd); out=$1; mkdir -p "$out"
base=${SWEEP_BASE:-$HOME}
grep -v '^#' "$here/targets.txt" | while IFS="$(printf '\t')" read -r dir skip; do
  [ -n "$dir" ] || continue
  name=$(echo "$dir" | tr '/' '_')
  ex=""; [ -n "${skip:-}" ] && ex="--exclude $skip"
  "$here/sg.sh" "$base/$dir" --json --quiet $ex > "$out/$name.semgrep.json" || true
  "$here/routes.sh" "$base/$dir" ${skip:-} > "$out/$name.routes.jsonl" || true
  echo "swept $dir"
done
