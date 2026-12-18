#!/usr/bin/env bash
# Deterministic Finder presentation; the Tauri app itself remains unchanged.
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
DESKTOP_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
BUNDLE_DIR="$DESKTOP_DIR/src-tauri/target/release/bundle"
APP_NAME="有谱助手"
VERSION="$(node -p 'require(process.argv[1]).version' "$DESKTOP_DIR/src-tauri/tauri.conf.json")"
ARCH="$(uname -m)"
[[ "$ARCH" != arm64 ]] || ARCH=aarch64
OUTPUT="$BUNDLE_DIR/dmg/${APP_NAME}_${VERSION}_${ARCH}.dmg"
if [[ $# -eq 0 ]]; then
  (cd "$DESKTOP_DIR" && npm run tauri -- build --bundles app)
  APP="$BUNDLE_DIR/macos/$APP_NAME.app"
elif [[ $# -eq 2 ]]; then
  APP="$1"
  OUTPUT="$2"
else
  echo "Usage: $0 [existing.app output.dmg]" >&2
  exit 2
fi
[[ -d "$APP" && "$(basename "$APP")" = "$APP_NAME.app" ]] || { echo "Unexpected app bundle: $APP" >&2; exit 1; }
[[ "$OUTPUT" = *.dmg ]] || exit 2
WORK="$(mktemp -d "${TMPDIR:-/tmp}/yhelper-dmg.XXXXXX")"
MOUNT="$WORK/mount"
ATTACHED=0
cleanup() {
  if [[ "$ATTACHED" == 1 ]]; then
    hdiutil detach "$MOUNT" >/dev/null 2>&1 || { echo "Unable to detach $MOUNT; left temporary files in $WORK" >&2; return; }
  fi
  rm -rf "$WORK"
}
trap cleanup EXIT
mkdir -p "$MOUNT" "$(dirname "$OUTPUT")"
# macOS App icon is full bleed; the mounted disk is not clipped by the system.
(cd "$DESKTOP_DIR" && npm run tauri -- icon src/assets/logo.svg --output "$WORK/rounded")
VOLUME_ICON="$WORK/rounded/icon.icns"
[[ -s "$VOLUME_ICON" ]]
SIZE_KB="$(du -sk "$APP" | awk '{print $1}')"
SIZE_MB=$((SIZE_KB / 1024 + 100))
hdiutil create -size "${SIZE_MB}m" -fs HFS+ -volname "$APP_NAME" "$WORK/staging.dmg" >/dev/null
hdiutil attach -nobrowse -noautoopen -mountpoint "$MOUNT" "$WORK/staging.dmg" >/dev/null
ATTACHED=1
ditto "$APP" "$MOUNT/$APP_NAME.app"
ln -s /Applications "$MOUNT/Applications"
cp "$SCRIPT_DIR/dmg-layout.dsstore" "$MOUNT/.DS_Store"
cp "$VOLUME_ICON" "$MOUNT/.VolumeIcon.icns"
SetFile -c icnC "$MOUNT/.VolumeIcon.icns"
SetFile -a V "$MOUNT/.VolumeIcon.icns"
SetFile -a C "$MOUNT"
sync
hdiutil detach "$MOUNT" >/dev/null
ATTACHED=0
hdiutil convert "$WORK/staging.dmg" -format UDZO -o "$WORK/final.dmg" >/dev/null
hdiutil verify "$WORK/final.dmg" >/dev/null
mv -f "$WORK/final.dmg" "$OUTPUT"
echo "$OUTPUT"
