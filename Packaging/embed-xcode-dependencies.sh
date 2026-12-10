#!/bin/bash
set -euo pipefail

cd "$SRCROOT"
export PATH="/opt/homebrew/bin:/usr/local/bin:$PATH"
app="$TARGET_BUILD_DIR/$WRAPPER_NAME"
cache="${PICO_DEPENDENCY_CACHE:-$SRCROOT/.dependency-cache}"
sources="$SRCROOT/dist/xcode/Pico HSM Inspector Third-Party Sources.tar"
mkdir -p "$app/Contents/MacOS" "$(dirname "$sources")"

Packaging/bundle-dependencies.sh "$app" "$sources" "$cache"
Packaging/build-icon.sh "$app/Contents/Resources/Inspector.icns"
xattr -cr "$app"

# Xcode signs the top-level app after this phase.
identity="${EXPANDED_CODE_SIGN_IDENTITY:--}"
sign_args=(--force --sign "$identity")
if [[ "${ENABLE_HARDENED_RUNTIME:-NO}" == YES ]]; then
    sign_args+=(--options runtime)
fi
if [[ "${EXPANDED_CODE_SIGN_IDENTITY_NAME:-}" == "Developer ID Application:"* ]]; then
    sign_args+=(--timestamp)
fi
for binary in "$app"/Contents/Frameworks/* "$app/Contents/MacOS/picotool"; do
    codesign "${sign_args[@]}" "$binary"
done
