#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
export LC_ALL=C
root="$PWD"
work="$root/.build"
out="$root/dist"
app="$work/Payload/BuildLab.app"
frameworks="$app/Frameworks"
fw="$frameworks/BuildProbe.framework"
mkdir -p "$fw" "$out"
sdk="$(xcrun --sdk iphoneos --show-sdk-path)"
compiler=(xcrun --sdk iphoneos clang -target arm64-apple-ios15.0 -isysroot "$sdk" -fobjc-arc -Os -Wall -Wextra)
xcodebuild -version
"${compiler[@]}" -dynamiclib -install_name @rpath/BuildProbe.framework/BuildProbe \
  BuildProbe.m -framework Foundation -o "$fw/BuildProbe"
cp Framework-Info.plist "$fw/Info.plist"
"${compiler[@]}" App.m -F "$frameworks" -framework BuildProbe -framework UIKit \
  -framework Foundation -Wl,-rpath,@executable_path/Frameworks -o "$app/BuildLab"
cp App-Info.plist "$app/Info.plist"
# No signing identity or device credentials are used. This is an unsigned build.
plutil -lint "$app/Info.plist" "$fw/Info.plist"
file "$app/BuildLab" "$fw/BuildProbe"
otool -L "$app/BuildLab" | tee "$out/linked-libraries.txt"
grep -F '@rpath/BuildProbe.framework/BuildProbe' "$out/linked-libraries.txt"
lipo "$app/BuildLab" -verify_arch arm64
lipo "$fw/BuildProbe" -verify_arch arm64
rm -f "$out/BuildLab-unsigned.ipa" "$out/BuildProbe.framework.zip"
(cd "$work" && zip -qr "$out/BuildLab-unsigned.ipa" Payload)
(cd "$frameworks" && zip -qr "$out/BuildProbe.framework.zip" BuildProbe.framework)
unzip -t "$out/BuildLab-unsigned.ipa"
unzip -t "$out/BuildProbe.framework.zip"
(cd "$out" && shasum -a 256 BuildLab-unsigned.ipa BuildProbe.framework.zip linked-libraries.txt > SHA256SUMS.txt)
