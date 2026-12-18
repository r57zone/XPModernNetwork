#!/bin/bash
# Functional test under Wine: schannel.dll (wolfSSL) against local openssl servers.
# Usage: ARCH=x86|x64 tests/run_wine_tests.sh   (needs build/$ARCH/schannel.dll, sspi_test.exe, lca_test.exe: make ARCH=.. all test; wine, openssl)
set -u
cd "$(dirname "$0")/.."
T=$(mktemp -d)
ARCH=${ARCH:-x86}; B=build/$ARCH
if [ "$ARCH" = x64 ]; then WINEBIN=/usr/lib/wine/wine64; DEFPFX=$HOME/.wine-schannel64; else WINEBIN=wine; DEFPFX=$HOME/.wine-schannel; fi
WENV="env -i PATH=/usr/bin:/bin HOME=$HOME WINEDEBUG=-all WINEPREFIX=${WINEPREFIX:-$DEFPFX}"
mkdir -p "$T/www" $B
head -c 2000000 /dev/urandom > "$T/www/big.bin"
echo "hello from openssl" > "$T/www/small.txt"

mkcert() { # name keyalg-args...
  local n=$1; shift
  openssl req -x509 -newkey "$@" -nodes -keyout $T/$n-ca.key -out $T/$n-ca.crt -subj "/CN=Test CA $n" -days 30 \
      -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign,cRLSign" 2>/dev/null
  openssl req -newkey "$@" -nodes -keyout $T/$n.key -out $T/$n.csr -subj "/CN=localhost" 2>/dev/null
  printf "subjectAltName=DNS:localhost,IP:127.0.0.1\nbasicConstraints=CA:FALSE\n" > $T/$n.ext
  openssl x509 -req -in $T/$n.csr -CA $T/$n-ca.crt -CAkey $T/$n-ca.key -CAcreateserial -out $T/$n.crt -days 30 -extfile $T/$n.ext 2>/dev/null
}
mkcert rsa rsa:2048
mkcert ec  ec -pkeyopt ec_paramgen_curve:prime256v1
cat $T/rsa-ca.crt $T/ec-ca.crt > $B/schannel-roots.pem
rm -f $B/schannel-localca.bin
[ -f $B/lca_test.exe ] && $WENV $WINEBIN $B/lca_test.exe "$($WENV winepath -w "$PWD/$B/schannel.dll" 2>/dev/null)" >/dev/null 2>&1

DLL=$($WENV winepath -w "$PWD/$B/schannel.dll" 2>/dev/null)
EXE="$WENV $WINEBIN $B/sspi_test.exe $DLL"
PASS=0; FAIL=0
PORT=44330

run() { # description servername flags... -- client-args
  local desc=$1 name=$2 cert=$3 key=$4 sflags=$5 cflags=$6 expect=$7
  PORT=$((PORT+1))
  ( cd $T/www && exec openssl s_server -accept $PORT -cert $T/$cert.crt -key $T/$cert.key -HTTP $sflags >$T/server.log 2>&1 ) &
  local SP=$!
  sleep 0.7
  local out; out=$(timeout 60 $EXE 127.0.0.1 $PORT $name $cflags 2>&1); local rc=$?
  kill $SP 2>/dev/null; wait $SP 2>/dev/null
  if [ "$rc" = 0 ] && echo "$out" | grep -qE "$expect"; then echo "PASS  $desc"; PASS=$((PASS+1))
  else echo "FAIL  $desc (rc=$rc)"; echo "$out" | sed 's/^/      /' | tail -25; FAIL=$((FAIL+1)); fi
  LAST="$out"
}

OLDBUFS_TEST=1
EXPECT_BIG="RESPONSE total=$(( $(stat -c %s $T/www/big.bin) + $(printf 'HTTP/1.0 200 ok\r\nContent-type: application/octet-stream\r\n\r\n' | wc -c) ))"
run "TLS1.3 RSA  small file"            localhost rsa rsa ""            "--get /small.txt"   "hello from openssl.*OK|RESPONSE"
echo "$LAST" | grep -E "protocol|remote cert|stream sizes"
echo "$LAST" | grep -q "invalid handles: 0x80090301 0x80090301" && { echo "PASS  invalid handles are rejected"; PASS=$((PASS+1)); } || { echo "FAIL  invalid handles"; FAIL=$((FAIL+1)); }
run "TLS1.3 ECDSA large file (2 MB)"    localhost ec  ec  ""            "--get /big.bin"     "RESPONSE total=2[0-9]+"
echo "$LAST" | grep -E "protocol|RESPONSE"
run "TLS1.2 RSA  (ECDHE-RSA-AES-GCM)"     localhost rsa rsa "-tls1_2"     "--get /big.bin"     "RESPONSE total=2[0-9]+"
echo "$LAST" | grep -E "protocol|stream sizes|RESPONSE"
SSPI_OLDBUFS=1 WENV="$WENV SSPI_OLDBUFS=1" EXE="$WENV $WINEBIN $B/sspi_test.exe $DLL" run "XP-Pufferlayout (TOKEN/DATA/TOKEN), TLS1.3" localhost ec ec "" "--get /small.txt" "hello from openssl|RESPONSE total=[0-9]+"
WENV="${WENV% SSPI_OLDBUFS=1}"; EXE="$WENV $WINEBIN $B/sspi_test.exe $DLL"
run "TLS1.2 ECDSA ChaCha20"               localhost ec  ec  "-tls1_2 -cipher ECDHE-ECDSA-CHACHA20-POLY1305" "--get /small.txt" "RESPONSE"
echo "$LAST" | grep -E "protocol|stream sizes"
run "Wrong server name is rejected"   wrong.example rsa rsa ""       "--get /small.txt --expect-fail" "HANDSHAKE FAILED"
echo "$LAST" | grep -E "FAILED"
# Cross-signature: server sends [leaf, intermediate CA, root signed by a foreign CA, old self-signed root with serial 0
# (like Go Daddy Class 2)]; only the self-signed root is trusted
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -keyout $T/xroot.key -out $T/xroot.crt -subj "/CN=X Root" -days 30 -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign,cRLSign" 2>/dev/null
openssl req -x509 -newkey rsa:2048 -nodes -keyout $T/xold.key -out $T/xold.crt -subj "/CN=X Old Root" -set_serial 0 -days 30 -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign,cRLSign" 2>/dev/null
openssl req -new -key $T/xroot.key -out $T/xcross.csr -subj "/CN=X Root" 2>/dev/null
printf "basicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign,cRLSign\n" > $T/xca.ext
openssl x509 -req -in $T/xcross.csr -CA $T/xold.crt -CAkey $T/xold.key -CAcreateserial -out $T/xcross.crt -days 30 -extfile $T/xca.ext 2>/dev/null
openssl req -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -keyout $T/xint.key -out $T/xint.csr -subj "/CN=X Intermediate" 2>/dev/null
openssl x509 -req -in $T/xint.csr -CA $T/xroot.crt -CAkey $T/xroot.key -CAcreateserial -out $T/xint.crt -days 30 -extfile $T/xca.ext 2>/dev/null
openssl req -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -keyout $T/xleaf.key -out $T/xleaf.csr -subj "/CN=localhost" 2>/dev/null
printf "subjectAltName=DNS:localhost\nbasicConstraints=CA:FALSE\n" > $T/xleaf.ext
openssl x509 -req -in $T/xleaf.csr -CA $T/xint.crt -CAkey $T/xint.key -CAcreateserial -out $T/xleaf.crt -days 30 -extfile $T/xleaf.ext 2>/dev/null
cat $T/xint.crt $T/xcross.crt $T/xold.crt > $T/xrest.pem
cp $B/schannel-roots.pem $T/roots.keep; cp $T/xroot.crt $B/schannel-roots.pem
PORT=$((PORT+1))
( cd $T/www && exec openssl s_server -accept $PORT -cert $T/xleaf.crt -key $T/xleaf.key -cert_chain $T/xrest.pem -HTTP >$T/server.log 2>&1 ) &
SP=$!; sleep 0.7
out=$(timeout 60 $EXE 127.0.0.1 $PORT localhost --get /small.txt 2>&1); rc=$?
kill $SP 2>/dev/null; wait $SP 2>/dev/null
if [ "$rc" = 0 ] && echo "$out" | grep -qE "RESPONSE"; then echo "PASS  Cross-signed root in the chain (root in store)"; PASS=$((PASS+1))
else echo "FAIL  Cross-signed chain (rc=$rc)"; echo "$out" | tail -8 | sed 's/^/      /'; FAIL=$((FAIL+1)); fi
cp $T/roots.keep $B/schannel-roots.pem
echo "--- unknown CA is rejected (empty root file)"
mv $B/schannel-roots.pem $T/roots.bak; : > $B/schannel-roots.pem
run "Unknown CA is rejected"         localhost rsa rsa ""           "--get /small.txt --expect-fail" "HANDSHAKE FAILED"
echo "$LAST" | grep -E "FAILED"
if [ -f $B/schannel-localca.bin ]; then
  run "Manual + local CA: unknown CA -> handshake completes, chain with real issuer, not trusted" localhost rsa rsa "" "--get /small.txt --insecure" "RESPONSE"
  echo "$LAST" | grep -E "remote cert|system chain|chain\[" | head
  echo "$LAST" | grep -qE "system chain error=0x0[^0-9a-f]*$" && { echo "FAIL  unknown CA was reported as trusted"; FAIL=$((FAIL+1)); } || { echo "PASS  chain error visible"; PASS=$((PASS+1)); }
else
  run "Manual validation (--insecure) accepted" localhost rsa rsa ""   "--get /small.txt --insecure" "RESPONSE"
fi
mv $T/roots.bak $B/schannel-roots.pem
if [ -f $B/schannel-localca.bin ]; then
  run "Manual + local CA: ECDSA certificate is re-signed with RSA" localhost ec ec "" "--get /small.txt --insecure" "RESPONSE"
  echo "$LAST" | grep -E "remote cert|system chain"
  echo "$LAST" | grep -q "issuer: wolfSSL Schannel Local CA" && echo "PASS  issuer = local CA" || { echo "FAIL  issuer"; FAIL=$((FAIL+1)); }
fi
# Expired certificate (trusted CA): manual mode must finish the handshake; crypt32 then reports "time invalid" (0x1)
python3 - "$T" <<'PY'
import sys, datetime
from cryptography import x509
from cryptography.x509.oid import NameOID
from cryptography.hazmat.primitives import hashes, serialization
t = sys.argv[1]
ca = x509.load_pem_x509_certificate(open(t + "/rsa-ca.crt", "rb").read())
cak = serialization.load_pem_private_key(open(t + "/rsa-ca.key", "rb").read(), None)
k = serialization.load_pem_private_key(open(t + "/rsa.key", "rb").read(), None)
now = datetime.datetime.utcnow()
c = (x509.CertificateBuilder().subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "localhost")]))
     .issuer_name(ca.subject).public_key(k.public_key()).serial_number(1234567)
     .not_valid_before(now - datetime.timedelta(days=20)).not_valid_after(now - datetime.timedelta(days=10))
     .add_extension(x509.SubjectAlternativeName([x509.DNSName("localhost")]), False)
     .sign(cak, hashes.SHA256()))
open(t + "/expired.crt", "wb").write(c.public_bytes(serialization.Encoding.PEM))
PY
cp $T/rsa.key $T/expired.key
run "Auto validation: expired certificate is rejected" localhost expired expired "" "--get /small.txt --expect-fail" "HANDSHAKE FAILED"
echo "$LAST" | grep FAILED
if [ -f $B/schannel-localca.bin ]; then
  run "Manual: expired certificate -> handshake ok, crypt32 reports time error" localhost expired expired "" "--get /small.txt --insecure" "RESPONSE"
  echo "$LAST" | grep -E "system chain|chain\["
  echo "$LAST" | grep -qE "system chain error=0x(1|10001)[^0-9a-f]*$" && { echo "PASS  'time invalid' error visible"; PASS=$((PASS+1)); } || { echo "FAIL  expected error=0x1"; FAIL=$((FAIL+1)); }
fi
echo
# Large server certificate (long SAN list, ~10 KB like microsoft.com): the remote certificate must still be delivered
python3 - "$T" <<'PYEOF'
import sys
t=sys.argv[1]
n=["DNS:localhost"]+["DNS:host%d.some-long-subdomain.example-large-certificate.com"%i for i in range(160)]
open(t+"/big.ext","w").write("subjectAltName="+",".join(n)+"\nbasicConstraints=CA:FALSE\n")
PYEOF
openssl req -newkey rsa:2048 -nodes -keyout $T/bigcert.key -out $T/bigcert.csr -subj "/CN=localhost" 2>/dev/null
openssl x509 -req -in $T/bigcert.csr -CA $T/rsa-ca.crt -CAkey $T/rsa-ca.key -CAcreateserial -out $T/bigcert.crt -days 30 -extfile $T/big.ext 2>/dev/null
run "Large certificate (~10 KB) is delivered" localhost bigcert bigcert "" "--get /small.txt --insecure" "RESPONSE"
echo "$LAST" | grep -q "remote cert: status" && { echo "FAIL  remote certificate missing for a large certificate"; FAIL=$((FAIL+1)); } || { echo "PASS  remote certificate present"; PASS=$((PASS+1)); }

# Logging is off by default and is switched on by the registry value Debug
PFX=${WINEPREFIX:-$DEFPFX}; LOG=$PFX/drive_c/schannel-wolfssl.log
rm -f "$LOG"
run "Logging is off by default" localhost rsa rsa "" "--get /small.txt" "RESPONSE"
if [ ! -e "$LOG" ]; then echo "PASS  no log file without the registry value"; PASS=$((PASS+1)); else echo "FAIL  log file created while logging is off"; FAIL=$((FAIL+1)); fi
$WENV $WINEBIN reg add 'HKLM\SOFTWARE\schannel-wolfssl' /v Debug /t REG_DWORD /d 1 /f >/dev/null 2>&1
run "Registry Debug=1 switches logging on" localhost rsa rsa "" "--get /small.txt" "RESPONSE"
if grep -q "schannel.dll (wolfSSL) loaded" "$LOG" 2>/dev/null; then echo "PASS  log file written"; PASS=$((PASS+1)); else echo "FAIL  no log file with Debug=1"; FAIL=$((FAIL+1)); fi
$WENV $WINEBIN reg delete 'HKLM\SOFTWARE\schannel-wolfssl' /f >/dev/null 2>&1
rm -f "$LOG"

echo "Result: $PASS passed, $FAIL failed"
rm -rf "$T"
[ $FAIL = 0 ]
