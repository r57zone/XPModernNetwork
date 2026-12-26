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
for A in x86 x64; do cp tools/diag/urls.txt tools/diag/tests.bat tools/diag/tests.ps1 tools/diag/dotnet-diag.ps1 "$OUT/debug/$A/"; done
# .NET diagnostic tool (needs mono's mcs; skipped when it is not installed)
if command -v mcs >/dev/null 2>&1; then
  MONO_API=/usr/lib/mono/2.0-api
  DN="$OUT/debug/dotnet"; mkdir -p "$DN"
  for P in anycpu x86; do
    if [ "$P" = x86 ]; then N=dotnetdiag-x86.exe; else N=dotnetdiag.exe; fi
    mcs -langversion:ISO-2 -nostdlib -r:$MONO_API/mscorlib.dll -r:$MONO_API/System.dll -platform:$P \
        -target:exe -out:"$DN/$N" tools/dotnetdiag/dotnetdiag.cs
  done
  cp tools/dotnetdiag/dotnetdiag.cs tools/dotnetdiag/build.bat tools/dotnetdiag/dotnetdiag-clr4.bat \
     tools/dotnetdiag/dotnetdiag.exe.config tools/dotnetdiag/dotnetdiag-x86.exe.config tools/diag/urls.txt "$DN/"
fi
cp README.md CHANGELOG.md "$OUT/"
echo "dist ready: $OUT"
