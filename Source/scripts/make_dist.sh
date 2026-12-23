#!/bin/bash
# Builds everything and assembles dist/.
# Usage: scripts/make_dist.sh /path/to/wolfssl
set -e
cd "$(dirname "$0")/.."
W=${1:?path to wolfssl source}
OUT=dist; rm -rf "$OUT"
for A in x86 x64; do
  make ARCH=$A all debugtools WOLFSSL_DIR="$W" -j8
  mkdir -p "$OUT/$A" "$OUT/debug/$A"
  cp build/$A/schannel.dll "$OUT/$A/"
  cp build/$A/diag.exe build/$A/sspi_test.exe "$OUT/debug/$A/"
done
make ARCH=x86 tools WOLFSSL_DIR="$W"
cp build/x86/CreateLocalCertificate.exe "$OUT/"
cp tools/diag/debug-on.reg tools/diag/debug-off.reg "$OUT/debug/"
for A in x86 x64; do cp tools/diag/urls.txt tools/diag/tests.bat tools/diag/tests.ps1 "$OUT/debug/$A/"; done
cp README.md CHANGELOG.md "$OUT/"
echo "dist ready: $OUT"
