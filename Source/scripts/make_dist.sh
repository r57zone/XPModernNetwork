#!/bin/bash
# Builds everything and assembles dist/.
# Usage: scripts/make_dist.sh /path/to/wolfssl
set -e
cd "$(dirname "$0")/.."
W=${1:?path to wolfssl source}
OUT=dist; rm -rf "$OUT"
for A in x86 x64; do
  make ARCH=$A all WOLFSSL_DIR="$W" -j8
  make ARCH=$A DEBUG=1 all debugtools WOLFSSL_DIR="$W" -j8
  mkdir -p "$OUT/$A" "$OUT/debug/$A"
  cp build/$A/schannel.dll "$OUT/$A/"
  cp build/$A-debug/schannel.dll build/$A-debug/diag.exe build/$A-debug/sspi_test.exe "$OUT/debug/$A/"
done
make ARCH=x86 tools WOLFSSL_DIR="$W"
cp build/x86/CreateLocalCertificate.exe "$OUT/"
cp README.md "$OUT/"
echo "dist ready: $OUT"
