#!/bin/bash
set -euo pipefail

app="$1"
archive_destination="$2"
cache="$3"
packaging="$(cd "$(dirname "$0")" && pwd)"
profile_patch="$packaging/opensc-bundle-profiles.patch"
mkdir -p "$cache"
cache="$(cd "$cache" && pwd)"
downloads="$cache/downloads"
mkdir -p "$downloads"
versions=()
archives=()

fetch() {
    local name="$1" version_sha="$2" url="$3"
    versions+=("$version_sha")
    archives+=("$name")
    if [[ ! -f "$downloads/$name" ]]; then
        curl --fail --location --retry 3 --silent --show-error "$url" -o "$downloads/$name.partial"
        mv "$downloads/$name.partial" "$downloads/$name"
    fi
    printf '%s  %s\n' "$version_sha" "$downloads/$name" | shasum -a 256 -c
}

fetch opensc-0.27.1.tar.gz 976f4a23eaf3397a1a2c3a7aac80bf971a8c3d829c9a79f06145bfaeeae5eca7 \
    https://github.com/OpenSC/OpenSC/releases/download/0.27.1/opensc-0.27.1.tar.gz
fetch openssl-3.5.10.tar.gz 809c73022dfbda5dc7c6c6908cb838d59cbbace61c02f4e6b5cbf0b3c456ca03 \
    https://github.com/openssl/openssl/releases/download/openssl-3.5.10/openssl-3.5.10.tar.gz
fetch libusb-1.0.30.tar.bz2 fea36f34f9156400209595e300840767ab1a385ede1dc7ee893015aea9c6dbaf \
    https://github.com/libusb/libusb/releases/download/v1.0.30/libusb-1.0.30.tar.bz2
fetch picotool-2.3.1.tar.gz 07946d294ab5c474b610660c53c5d94216e4ab13555de075ed521f98afc4f44c \
    https://github.com/raspberrypi/picotool/archive/refs/tags/2.3.1.tar.gz
fetch pico-sdk-2.3.0.tar.gz 243fc6c2ae4d1c89d03eba1ba538cb7b92ae2c35ba1d8b80da501f37bcf0763e \
    https://codeload.github.com/raspberrypi/pico-sdk/tar.gz/refs/tags/2.3.0

arch="$(uname -m)"
fingerprint="$(printf '%s\n' "${versions[@]}" | shasum -a 256 | cut -c 1-12)"
build_dir="$cache/build-$arch-$fingerprint"
openssl_prefix=/opt/pico-hsm-inspector/openssl
openssl_layout="$(printf '%s\n' "$openssl_prefix" | shasum -a 256 | cut -c 1-12)"
openssl_build="$build_dir/openssl-$openssl_layout"
openssl_stage="$openssl_build/stage"
openssl="$openssl_stage$openssl_prefix"
usb="$build_dir/libusb"
opensc_layout="$(printf '%s\n' "$openssl_layout" "$(shasum -a 256 < "$profile_patch")" | shasum -a 256 | cut -c 1-12)"
opensc_build="$build_dir/opensc-$opensc_layout"
opensc_src="$opensc_build/opensc-0.27.1"
picotool_src="$build_dir/picotool-2.3.1"
picotool_build="$build_dir/picotool"
export MACOSX_DEPLOYMENT_TARGET=14.0
export CFLAGS="-O2 -mmacosx-version-min=$MACOSX_DEPLOYMENT_TARGET"
export LDFLAGS="-mmacosx-version-min=$MACOSX_DEPLOYMENT_TARGET"
jobs="$(sysctl -n hw.ncpu)"
mkdir -p "$build_dir"
for name in "${archives[@]}"; do
    [[ "$name" != opensc-* && "$name" != openssl-* ]] || continue
    source="${name%.tar.*}"
    if [[ ! -d "$build_dir/$source" ]]; then
        tar xf "$downloads/$name" -C "$build_dir"
    fi
done
if [[ ! -f "$opensc_src/.bundle-patched" ]]; then
    mkdir -p "$opensc_build"
    tar xf "$downloads/opensc-0.27.1.tar.gz" -C "$opensc_build"
    (cd "$opensc_src" && patch -p1 < "$profile_patch" && touch .bundle-patched)
fi

if [[ ! -f "$openssl/.built" ]]; then
    echo "Building OpenSSL for $arch"
    (
        mkdir -p "$openssl_build"
        tar xf "$downloads/openssl-3.5.10.tar.gz" -C "$openssl_build"
        cd "$openssl_build/openssl-3.5.10"
        # Keep OpenSSL's compiled-in lookup paths independent of the build machine.
        ./Configure "darwin64-$arch-cc" --prefix="$openssl_prefix" --openssldir="$openssl_prefix/ssl" \
            --libdir=lib no-shared no-tests no-module
        make -j "$jobs" build_libs
        make install_dev DESTDIR="$openssl_stage"
        touch "$openssl/.built"
    ) > "$build_dir/openssl.log" 2>&1 || { tail -70 "$build_dir/openssl.log" >&2; exit 1; }
fi
if [[ ! -f "$usb/.built" ]]; then
    echo "Building libusb for $arch"
    (
        cd "$build_dir/libusb-1.0.30"
        ./configure --prefix="$usb" --disable-static
        make -j "$jobs"
        make install
        touch "$usb/.built"
    ) > "$build_dir/libusb.log" 2>&1 || { tail -70 "$build_dir/libusb.log" >&2; exit 1; }
fi
if [[ ! -f "$opensc_src/.built" ]]; then
    echo "Building OpenSC for $arch"
    (
        cd "$opensc_src"
        export PKG_CONFIG_LIBDIR="$openssl/lib/pkgconfig"
        OPENSSL_CFLAGS="-I$openssl/include" OPENSSL_LIBS="$openssl/lib/libcrypto.a" \
            ./configure --prefix=/Library/OpenSC --enable-openssl --enable-pcsc \
                --disable-readline --disable-man --disable-strict --disable-tests
        make -C src -j "$jobs"
        touch "$opensc_src/.built"
    ) > "$build_dir/opensc.log" 2>&1 || { tail -70 "$build_dir/opensc.log" >&2; exit 1; }
fi
if [[ ! -f "$picotool_build/.built" ]]; then
    echo "Building picotool for $arch"
    (
        cmake -S "$picotool_src" -B "$picotool_build" -DCMAKE_BUILD_TYPE=Release \
            -DCMAKE_OSX_DEPLOYMENT_TARGET="$MACOSX_DEPLOYMENT_TARGET" \
            -DPICO_SDK_PATH="$build_dir/pico-sdk-2.3.0" \
            -DLIBUSB_INCLUDE_DIR="$usb/include/libusb-1.0" \
            -DLIBUSB_LIBRARIES="$usb/lib/libusb-1.0.0.dylib"
        cmake --build "$picotool_build" --parallel "$jobs"
        touch "$picotool_build/.built"
    ) > "$build_dir/picotool.log" 2>&1 || { tail -70 "$build_dir/picotool.log" >&2; exit 1; }
fi

libraries="$app/Contents/Frameworks"
notices="$app/Contents/Resources/Licenses"
profiles="$app/Contents/Resources/OpenSC"
mkdir -p "$libraries" "$notices" "$profiles"
cp "$opensc_src/src/pkcs15init/"*.profile "$profiles/"
test -s "$profiles/pkcs15.profile"
test -s "$profiles/sc-hsm.profile"
module="$(find "$opensc_src/src/pkcs11/.libs" -maxdepth 1 -type f -name 'opensc-pkcs11.so')"
[[ -n "$module" ]]
cp "$module" "$libraries/opensc-pkcs11.so"
cp -L "$opensc_src/src/libopensc/.libs/libopensc.13.dylib" "$libraries/libopensc.13.dylib"
cp -L "$usb/lib/libusb-1.0.0.dylib" "$libraries/libusb-1.0.0.dylib"
cp "$picotool_build/picotool" "$app/Contents/MacOS/picotool"

install_name_tool -id '@loader_path/libopensc.13.dylib' "$libraries/libopensc.13.dylib"
install_name_tool -change '/Library/OpenSC/lib/libopensc.13.dylib' \
    '@loader_path/libopensc.13.dylib' "$libraries/opensc-pkcs11.so"
install_name_tool -id '@loader_path/libusb-1.0.0.dylib' "$libraries/libusb-1.0.0.dylib"
install_name_tool -change "$usb/lib/libusb-1.0.0.dylib" \
    '@executable_path/../Frameworks/libusb-1.0.0.dylib' "$app/Contents/MacOS/picotool"
# Fail the packaging build if any helper or library would need local installations.
for binary in "$libraries"/* "$app/Contents/MacOS/picotool"; do
    lipo -verify_arch "$arch" "$binary"
    if otool -L "$binary" | tail -n +2 | awk '{print $1}' |
        grep -Ev '^(/usr/lib/|/System/Library/|@loader_path/|@executable_path/)'; then
        echo "Unbundled dependency in $binary" >&2
        exit 1
    fi
    if LC_ALL=C strings -a "$binary" | grep -E '/Users/[^/[:space:]]+/' >/dev/null; then
        echo "Local home-directory path embedded in $(basename "$binary")" >&2
        exit 1
    fi
done

cp "$opensc_src/COPYING" "$notices/OpenSC.txt"
cp "$build_dir/openssl-3.5.10/LICENSE.txt" "$notices/OpenSSL.txt"
cp "$build_dir/libusb-1.0.30/COPYING" "$notices/libusb.txt"
cp "$build_dir/pico-sdk-2.3.0/LICENSE.TXT" "$notices/Pico-SDK.txt"
cp "$picotool_src/LICENSE.TXT" "$notices/picotool.txt"
cp "$picotool_src/clipp/LICENSE" "$notices/clipp.txt"
cp "$picotool_src/lib/nlohmann_json/LICENSE.MIT" "$notices/nlohmann-json.txt"
cp "$picotool_src/lib/littlefs/LICENSE.md" "$notices/littlefs.txt"
cp "$picotool_src/lib/oofatfs/LICENSE" "$notices/FatFs.txt"
cp THIRD_PARTY.md "$notices/"
cp LICENSE "$notices/Pico-HSM-Inspector.txt"
COPYFILE_DISABLE=1 tar -cf "$archive_destination" -C "$downloads" "${archives[@]}" -C "$packaging" opensc-bundle-profiles.patch
