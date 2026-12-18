#!/bin/bash
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
SDK="${1:-iphoneos}"
case "$SDK" in macosx) TARGET=darwin64-arm64-cc; HOST=aarch64-apple-darwin; FLAGS='-arch arm64 -mmacosx-version-min=14.0';; iphoneos) TARGET=ios64-xcrun; HOST=aarch64-apple-darwin; FLAGS='-arch arm64 -miphoneos-version-min=17.0';; iphonesimulator) TARGET=iossimulator-arm64-xcrun; HOST=aarch64-apple-darwin; FLAGS='-arch arm64 -mios-simulator-version-min=17.0';; *) exit 2;; esac
BUILD="$ROOT/.build/$SDK"; PREFIX="$ROOT/Vendor/$SDK"
mkdir -p "$ROOT/.build/downloads" "$BUILD" "$PREFIX"
fetch() {
 local name="$1" url="$2" sum="$3" file="$ROOT/.build/downloads/$1"
 if [ ! -f "$file" ]; then curl --fail --location --retry 2 "$url" -o "$file"; fi
 echo "$sum  $file" | shasum -a 256 -c -
}
fetch unbound-1.26.3.tar.gz https://nlnetlabs.nl/downloads/unbound/unbound-1.26.3.tar.gz 9a5d920d9bfbfda561a9e14fad286f3d76906d037c5a152c75c895539da5df04
fetch openssl-3.5.10.tar.gz https://github.com/openssl/openssl/releases/download/openssl-3.5.10/openssl-3.5.10.tar.gz 809c73022dfbda5dc7c6c6908cb838d59cbbace61c02f4e6b5cbf0b3c456ca03
export SDKROOT="$(xcrun --sdk "$SDK" --show-sdk-path)"
export PATH="/Applications/Xcode.app/Contents/Developer/Toolchains/XcodeDefault.xctoolchain/usr/bin:/usr/bin:/bin:/usr/sbin:/sbin"
export CC="$(xcrun --sdk "$SDK" -f clang)"
export CFLAGS="$FLAGS -isysroot $SDKROOT -O2"
export LDFLAGS="$FLAGS -isysroot $SDKROOT"
if [ ! -f "$PREFIX/lib/libcrypto.a" ]; then
 tar -xzf "$ROOT/.build/downloads/openssl-3.5.10.tar.gz" -C "$BUILD"
 (cd "$BUILD/openssl-3.5.10"; ./Configure "$TARGET" no-shared no-tests no-apps no-module no-dso --prefix="$PREFIX"; make -j 6; make install_sw)
fi
if [ ! -f "$PREFIX/lib/libunbound.a" ]; then
 tar -xzf "$ROOT/.build/downloads/unbound-1.26.3.tar.gz" -C "$BUILD"
 (cd "$BUILD/unbound-1.26.3"; ./configure --host="$HOST" --prefix="$PREFIX" --with-ssl="$PREFIX" --with-libexpat="$SDKROOT/usr" --without-libnghttp2 --without-pyunbound --without-pythonmodule --disable-shared --enable-static --with-pthreads --disable-flto --disable-gost; make -j 6 libunbound.la; make install-lib)
fi
mkdir -p "$ROOT/Vendor/Notices"
cp "$BUILD/unbound-1.26.3/LICENSE" "$ROOT/Vendor/Notices/Unbound.txt"
cp "$BUILD/openssl-3.5.10/LICENSE.txt" "$ROOT/Vendor/Notices/OpenSSL.txt"
echo "Dependencies built for $SDK at $PREFIX"
