#!/usr/bin/env bash
# Build a patched, re-signed copy of the 2nr XAPK. The original file is never modified.
#
# Needs: java, python3, unzip, zip, apktool (or tools/apktool.jar),
#        and Android build-tools (zipalign + apksigner) on PATH.
# Usage: scripts/build.sh [path/to/original.xapk]
set -euo pipefail
cd "$(dirname "$0")/.."

XAPK="${1:-input/2nr_premium_2.1.18-prod.xapk}"
BASE_NAME="pl.rs.sip.softphone.newapp.apk"
W=work
KS="${KS:-keystore/2nr-fix.jks}"
KS_PASS="${KS_PASS:-2nrfixpass}"   # test key only; NOT a secret

[ -f "$XAPK" ] || { echo "ERROR: $XAPK not found (put the original XAPK in input/)"; exit 1; }
for t in java python3 unzip zip zipalign apksigner keytool; do
  command -v "$t" >/dev/null || { echo "ERROR: '$t' not found on PATH"; exit 1; }
done
if [ -f tools/apktool.jar ]; then APKTOOL=(java -jar tools/apktool.jar)
elif command -v apktool >/dev/null; then APKTOOL=(apktool)
else echo "ERROR: apktool not found (tools/apktool.jar or PATH)"; exit 1; fi

rm -rf "$W" dist; mkdir -p "$W/x" "$W/out" dist

echo "==> 1/6 extract XAPK"
unzip -q "$XAPK" -d "$W/x"
[ -f "$W/x/$BASE_NAME" ] || { echo "ERROR: $BASE_NAME missing inside the XAPK"; exit 1; }

echo "==> 2/6 decode base APK (code only; resources are left untouched)"
"${APKTOOL[@]}" d -r -f "$W/x/$BASE_NAME" -o "$W/base" >/dev/null

echo "==> 3/6 apply patch"
python3 patch/apply_patch.py "$W/base"

echo "==> 4/6 rebuild base APK"
"${APKTOOL[@]}" b "$W/base" -o "$W/out/unsigned-base.apk" >/dev/null
cp "$W"/x/config.*.apk "$W/out/"

echo "==> 5/6 zipalign + sign every split with ONE key (splits must share a certificate)"
if [ ! -f "$KS" ]; then
  mkdir -p "$(dirname "$KS")"
  keytool -genkeypair -keystore "$KS" -alias 2nrfix -keyalg RSA -keysize 2048 -validity 10000 \
    -storepass "$KS_PASS" -keypass "$KS_PASS" -dname "CN=2nr-fix" >/dev/null 2>&1
  echo "    created new test keystore $KS"
fi
mkdir -p "$W/signed"
for f in "$W"/out/*.apk; do
  name="$(basename "$f")"; [ "$name" = "unsigned-base.apk" ] && name="$BASE_NAME"
  zipalign -p -f 4 "$f" "$W/aligned.apk"
  apksigner sign --ks "$KS" --ks-pass "pass:$KS_PASS" --key-pass "pass:$KS_PASS" \
    --out "$W/signed/$name" "$W/aligned.apk"
  apksigner verify "$W/signed/$name"
  rm -f "$W/aligned.apk"
done

echo "==> 6/6 sanity checks + repack XAPK"
if ! unzip -p "$W/signed/$BASE_NAME" 'classes*.dex' | grep -aq 'Lfix/nr/RetryInterceptor;'; then
  echo "ERROR: RetryInterceptor not found in the rebuilt dex files"; exit 1
fi
cp "$W/x/manifest.json" "$W/signed/"
[ -f "$W/x/icon.png" ] && cp "$W/x/icon.png" "$W/signed/"
OUT="dist/2nr_premium_2.1.18-prod_nrfix.xapk"
(cd "$W/signed" && zip -0 -q -r "../../$OUT" .)
echo "DONE -> $OUT"
echo "Install: uninstall the original 2nr first (different signature), then install this XAPK"
echo "         with an XAPK installer, or: adb install-multiple $W/signed/*.apk"
