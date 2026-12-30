#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
sdk=${ANDROID_HOME:?Android SDK required}
tools=$sdk/build-tools/36.0.0
api=$sdk/platforms/android-36/android.jar
version=$(sed -n 's/^version=//p' module/module.prop)
code=$(sed -n 's/^versionCode=//p' module/module.prop)
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
mkdir -p work

"$tools/aapt2" compile --dir companion/res -o "$tmp/res.zip"
"$tools/aapt2" link -I "$api" --manifest companion/AndroidManifest.xml \
  --version-name "$version" --version-code "$code" -o "$tmp/base.apk" "$tmp/res.zip"
javac --release 11 -encoding UTF-8 -cp "$api" -d "$tmp/classes" companion/src/*.java
javac -cp "$tmp/classes" -d "$tmp/test" companion/test/BridgeTest.java
java -ea -cp "$tmp/classes:$tmp/test" io.github.besire.concord.BridgeTest
"$tools/d8" --lib "$api" --min-api 24 --output "$tmp" "$tmp"/classes/io/github/besire/concord/*.class
jar uf "$tmp/base.apk" -C "$tmp" classes.dex
name=Concord-$version
"$tools/zipalign" -f 4 "$tmp/base.apk" "work/$name-unsigned.apk"
set +x
if [[ -n "${CFR_APK_KEYSTORE_BASE64:-}" ]]; then
  printf %s "$CFR_APK_KEYSTORE_BASE64" | base64 --decode > "$tmp/key.p12"
  "$tools/apksigner" sign --ks "$tmp/key.p12" --ks-pass env:CFR_APK_PASSWORD \
    --v4-signing-enabled false --out "work/$name.apk" "work/$name-unsigned.apk"
  "$tools/apksigner" verify --verbose --print-certs "work/$name.apk"
  (cd work && sha256sum "$name.apk" > "$name.apk.sha256")
fi
