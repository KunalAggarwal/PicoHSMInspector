#!/bin/bash
set -euo pipefail

destination="$1"
project="$(cd "$(dirname "$0")" && pwd)"
temporary="$(mktemp -d)"
trap 'rm -rf "$temporary"' EXIT

mkdir -p "$(dirname "$destination")" "$temporary/Inspector.iconset"
xcrun --sdk macosx swift "$project/GenerateIcon.swift" "$temporary/icon.png"
for points in 16 32 128 256 512; do
    sips -z "$points" "$points" "$temporary/icon.png" \
        --out "$temporary/Inspector.iconset/icon_${points}x${points}.png" >/dev/null
    pixels=$((points * 2))
    sips -z "$pixels" "$pixels" "$temporary/icon.png" \
        --out "$temporary/Inspector.iconset/icon_${points}x${points}@2x.png" >/dev/null
done
iconutil -c icns "$temporary/Inspector.iconset" -o "$destination"
