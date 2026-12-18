#!/usr/bin/env bash

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="$(cd -- "$SCRIPT_DIR/.." && pwd)"

SOURCE_DIR="$PROJECT_ROOT/assets/icons/source"
COLOR_DIR="$PROJECT_ROOT/assets/icons/color"

cd "$SOURCE_DIR" || exit 1
mkdir -p "$COLOR_DIR"
for f in *.png; do
    [ -e "$f" ] || continue
    name="$(printf '%s' "${f##*/}" | tr '[:upper:]' '[:lower:]')"
    xattr -c "$f"
    sips -z 144 144 "$f" --out "$COLOR_DIR/$name"
    echo "$f -> $name ... done"
done
