#!/bin/bash
set -euo pipefail

project="$(cd "$(dirname "$0")" && pwd)"
destination="${1:-$project/dist}"
scratch="${PICO_BUILD_PATH:-$project/.build}"
dependencies="${PICO_DEPENDENCY_CACHE:-$project/.dependency-cache}"
identity="${PICO_CODESIGN_IDENTITY:--}"
notary="${PICO_NOTARY_PROFILE:-}"

mkdir -p "$destination"
destination="$(cd "$destination" && pwd)"
archive="$destination/Pico HSM Inspector.zip"
sources="$destination/Pico HSM Inspector Third-Party Sources.tar"
for output in "$archive" "$sources"; do
    if [[ -e "$output" ]]; then
        printf '%s\n' "An artifact already exists at $output. Choose another output directory." >&2
        exit 1
    fi
done
if [[ -n "$notary" && "$identity" == - ]]; then
    echo "Notarization requires a Developer ID Application identity." >&2
    exit 1
fi

cd "$project"
swift build --scratch-path "$scratch" -c release
binary_dir="$(swift build --scratch-path "$scratch" -c release --show-bin-path)"
stage="$(mktemp -d "$destination/.pico-stage.XXXXXXXX")"
trap 'rm -rf "$stage"' EXIT

app="$stage/Pico HSM Inspector.app"
mkdir -p "$app/Contents/MacOS" "$app/Contents/Resources" "$stage/Inspector.iconset"
cp "$binary_dir/PicoHSMInspector" "$app/Contents/MacOS/"
cp Packaging/Info.plist "$app/Contents/"
Packaging/bundle-dependencies.sh "$app" "$stage/third-party.tar" "$dependencies"

swift Packaging/GenerateIcon.swift "$stage/icon.png"
for points in 16 32 128 256 512; do
    sips -z "$points" "$points" "$stage/icon.png" --out "$stage/Inspector.iconset/icon_${points}x${points}.png" >/dev/null
    pixels=$((points * 2))
    sips -z "$pixels" "$pixels" "$stage/icon.png" --out "$stage/Inspector.iconset/icon_${points}x${points}@2x.png" >/dev/null
done
iconutil -c icns "$stage/Inspector.iconset" -o "$app/Contents/Resources/Inspector.icns"
xattr -cr "$app"

sign_args=(--force --sign "$identity")
if [[ "$identity" != - ]]; then
    sign_args+=(--options runtime --timestamp)
fi
for binary in "$app"/Contents/Frameworks/* "$app/Contents/MacOS/picotool"; do
    codesign "${sign_args[@]}" "$binary"
done
codesign "${sign_args[@]}" "$app"
codesign --verify --deep --strict "$app"
"$app/Contents/MacOS/picotool" version
ditto -c -k --norsrc --keepParent "$app" "$stage/Pico HSM Inspector.zip"
if [[ -n "$notary" ]]; then
    xcrun notarytool submit "$stage/Pico HSM Inspector.zip" --keychain-profile "$notary" --wait
    xcrun stapler staple "$app"
    rm "$stage/Pico HSM Inspector.zip"
    ditto -c -k --norsrc --keepParent "$app" "$stage/Pico HSM Inspector.zip"
fi
mv "$stage/Pico HSM Inspector.zip" "$archive"
mv "$stage/third-party.tar" "$sources"
printf '%s\n' "$archive" "$sources"
