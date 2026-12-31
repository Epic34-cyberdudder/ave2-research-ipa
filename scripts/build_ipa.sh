#!/bin/bash
set -euo pipefail

echo "=== TrollStore 2.0 IPA Build ==="

# Install XcodeGen
echo "[*] Installing XcodeGen..."
brew install xcodegen 2>/dev/null || true

# Generate Xcode project
echo "[*] Generating Xcode project..."
xcodegen generate

# Build
echo "[*] Building for iOS device (arm64)..."
xcodebuild build \
    -project TrollStore2.xcodeproj \
    -scheme TrollStore2 \
    -sdk iphoneos \
    -configuration Release \
    -derivedDataPath build \
    CODE_SIGN_IDENTITY="" \
    CODE_SIGNING_REQUIRED=NO \
    CODE_SIGNING_ALLOWED=NO \
    AD_HOC_CODE_SIGNING_ALLOWED=YES \
    ARCHS=arm64 \
    2>&1

# Package IPA
echo "[*] Packaging IPA..."
APP_PATH=$(find build -name "TrollStore2.app" -type d | head -1)

if [ -z "$APP_PATH" ]; then
    echo "[!] ERROR: TrollStore2.app not found"
    find build -name "*.app" -type d
    exit 1
fi

echo "[+] Found app: $APP_PATH"
ls -la "$APP_PATH/TrollStore2" 2>/dev/null && echo "[+] Binary exists" || echo "[!] Binary missing"
file "$APP_PATH/TrollStore2" 2>/dev/null || true

mkdir -p Payload
cp -r "$APP_PATH" Payload/
cd Payload && zip -r ../TrollStore2.ipa . && cd ..

ls -la TrollStore2.ipa
echo "[✓] IPA built: TrollStore2.ipa"
