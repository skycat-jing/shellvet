#!/usr/bin/env bash
set -euo pipefail

readonly TARGET="${1:?usage: clean.sh <dir>}"

if ! cd "$TARGET"; then
    echo "cannot enter $TARGET" >&2
    exit 1
fi

tmpfile="$(mktemp)"
trap 'rm -f "$tmpfile"' EXIT

find "$TARGET" -name '*.log' -print0 | xargs -0 -r rm -f
echo "cleaned $(pwd)"
