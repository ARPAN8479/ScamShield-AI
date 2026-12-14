#!/usr/bin/env bash
# Two signed, manifest-only, test-only fixtures. Nothing executable.
set -euo pipefail
cd "$(dirname "$0")"
bt="${ANDROID_SDK_ROOT:-${ANDROID_HOME}}/build-tools/35.0.0"
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
keytool -genkeypair -keystore "$tmp/test.jks" -alias fixture -keyalg RSA -keysize 2048 -validity 30 \
  -storepass temporary -keypass temporary -dname "CN=ScamShield test only" >/dev/null
for kind in clean warning; do
  perms=""
  if [ "$kind" = warning ]; then
    perms='<uses-permission android:name="android.permission.READ_SMS"/>
    <uses-permission android:name="android.permission.SYSTEM_ALERT_WINDOW"/>'
  fi
  cat > "$tmp/AndroidManifest.xml" <<XML
<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="org.example.scamshield.$kind" android:versionCode="1" android:versionName="1">
    <uses-sdk android:minSdkVersion="28" android:targetSdkVersion="35"/>
    $perms
    <application android:label="Training fixture $kind" android:hasCode="false" android:enabled="false" android:testOnly="true"/>
</manifest>
XML
  "$bt/aapt2" link --manifest "$tmp/AndroidManifest.xml" -I "${ANDROID_SDK_ROOT:-${ANDROID_HOME}}/platforms/android-35/android.jar" -o "$tmp/base.apk"
  "$bt/apksigner" sign --ks "$tmp/test.jks" --ks-pass pass:temporary --v4-signing-enabled false --out "$kind.apk" "$tmp/base.apk"
  "$bt/apksigner" verify "$kind.apk"
done
