#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DIST_DIR="$ROOT_DIR/dist"
BIN_DIR="$DIST_DIR/bin"
KSU_STAGE="$DIST_DIR/ksu_stage"

if [ -z "${ANDROID_HOME:-}" ]; then
  case "$(uname -s)" in
    Darwin) ANDROID_HOME="${ANDROID_SDK_ROOT:-$HOME/Library/Android/sdk}" ;;
    *) ANDROID_HOME="${ANDROID_SDK_ROOT:-$HOME/Android/Sdk}" ;;
  esac
fi
export ANDROID_HOME
if [ -z "${JAVA_HOME:-}" ] && [ "$(uname -s)" = Darwin ]; then
  JAVA_HOME="$(/usr/libexec/java_home -v 21 2>/dev/null || true)"
fi
if [ -n "${JAVA_HOME:-}" ]; then
  export JAVA_HOME
  export PATH="$JAVA_HOME/bin:$PATH"
fi
export PATH="${FLUTTER_HOME:-$HOME/development/flutter}/bin:$HOME/.cargo/bin:$PATH"

case "$(uname -s)" in
  Darwin) NDK_HOST=darwin-x86_64 ;;
  Linux) NDK_HOST=linux-x86_64 ;;
  *) echo "Unsupported Android NDK build host" >&2; exit 1 ;;
esac
NDK_HOME="${ANDROID_NDK_HOME:-$ANDROID_HOME/ndk/28.2.13676358}"
NDK_BIN="$NDK_HOME/toolchains/llvm/prebuilt/$NDK_HOST/bin"

mkdir -p "$BIN_DIR"

echo "==> 1. Building ARM64 FlClashCore (Go static binary)..."
(
  cd "$ROOT_DIR/core"
  CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -trimpath -tags=with_gvisor -ldflags="-w -s" -o "$BIN_DIR/FlClashCore" ./cmd/core
)
CORE_SHA256="$(shasum -a 256 "$BIN_DIR/FlClashCore" | awk '{print $1}')"
echo "    FlClashCore SHA256: $CORE_SHA256"

echo "==> 2. Building ARM64 flclash-rootd (Rust Helper daemon)..."
(
  cd "$ROOT_DIR/services/helper"
  export CORE_SHA256
  export CORE_NAME="FlClashCore"
  export CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER="$NDK_BIN/aarch64-linux-android29-clang"
  export CC_aarch64_linux_android="$NDK_BIN/aarch64-linux-android29-clang"
  export AR_aarch64_linux_android="$NDK_BIN/llvm-ar"
  if [ -z "${CARGO_ENCODED_RUSTFLAGS:-}" ]; then
    rust_flags=()
    if [ -n "${RUSTFLAGS:-}" ]; then
      read -r -a rust_flags <<< "$RUSTFLAGS"
    fi
    rust_flags+=(
      "--remap-path-prefix=$ROOT_DIR=."
      "--remap-path-prefix=${CARGO_HOME:-$HOME/.cargo}=/cargo"
      "--remap-path-prefix=$HOME=~"
    )
    CARGO_ENCODED_RUSTFLAGS="$(printf '%s\037' "${rust_flags[@]}")"
    export CARGO_ENCODED_RUSTFLAGS="${CARGO_ENCODED_RUSTFLAGS%$'\037'}"
  fi
  cargo build --release --target aarch64-linux-android
  cp target/aarch64-linux-android/release/helper "$BIN_DIR/flclash-rootd"
)

echo "==> 3. Packaging FlClash-Root-KernelSU.zip..."
rm -rf "$KSU_STAGE"
mkdir -p "$KSU_STAGE/bin" "$KSU_STAGE/assets/data"
cp -R "$ROOT_DIR/packaging/kernelsu/." "$KSU_STAGE/"
cp -R "$ROOT_DIR/assets/data/." "$KSU_STAGE/assets/data/"
if [ -s "$ROOT_DIR/core/Clash.Meta/component/ca/ca-certificates.crt" ]; then
  cp "$ROOT_DIR/core/Clash.Meta/component/ca/ca-certificates.crt" "$KSU_STAGE/assets/data/ca-certificates.crt"
elif [ -s "/etc/ssl/cert.pem" ]; then
  cp "/etc/ssl/cert.pem" "$KSU_STAGE/assets/data/ca-certificates.crt"
fi
cp "$BIN_DIR/FlClashCore" "$KSU_STAGE/bin/FlClashCore"
cp "$BIN_DIR/flclash-rootd" "$KSU_STAGE/bin/flclash-rootd"
chmod 0755 "$KSU_STAGE/bin/FlClashCore" "$KSU_STAGE/bin/flclash-rootd" "$KSU_STAGE/service.sh" "$KSU_STAGE/uninstall.sh" "$KSU_STAGE/customize.sh" "$KSU_STAGE/action.sh"
rm -f "$DIST_DIR/FlClash-Root-KernelSU.zip"
(cd "$KSU_STAGE" && zip -qr "$DIST_DIR/FlClash-Root-KernelSU.zip" .)
rm -rf "$KSU_STAGE"

echo "==> 4. Building FlClash-Root-Android-arm64.apk..."
(
  cd "$ROOT_DIR"
  flutter pub get
  flutter build apk --release --target-platform android-arm64
  cp build/app/outputs/flutter-apk/app-release.apk "$DIST_DIR/FlClash-Root-Android-arm64.apk"
)

cp "$ROOT_DIR/scripts/install.sh" "$DIST_DIR/install.sh"
cp "$ROOT_DIR/scripts/uninstall.sh" "$DIST_DIR/uninstall.sh"
cp "$ROOT_DIR/scripts/verify_device.sh" "$DIST_DIR/verify_device.sh"
chmod +x "$DIST_DIR/install.sh" "$DIST_DIR/uninstall.sh" "$DIST_DIR/verify_device.sh"

ls -lh "$DIST_DIR"
