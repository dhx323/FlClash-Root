# FlClash Root Edition

**FlClash Root Edition is for rooted Android ARM64 (arm64-v8a) devices running KernelSU.** Its companion APK controls native TUN routing through the `flclash-rootd` daemon and the Mihomo core included in the KernelSU module.

[简体中文](README_zh_CN.md) · [Root Edition releases](https://github.com/dhx323/FlClash-Root/releases)

## Install

1. Download `FlClash-Root-Android-arm64.apk` and `FlClash-Root-KernelSU.zip` from the Root Edition release.
2. Install the APK. Install the ZIP in KernelSU Manager and reboot.
3. Open FlClash Root Edition, import your configuration and enable the proxy.

The v0.9.5-root.1 APK uses an Android debug signing certificate. Android requires matching signing certificates for an in-place update. Back up your profiles before uninstalling an existing build.

## Build

Run `bash scripts/build_all.sh` from the repository root to build the Android APK and KernelSU ZIP in `dist/`. The script uses Flutter, Go, Rust with the `aarch64-linux-android` target, the Android SDK and NDK, and JDK 21.

## Credits

Root Edition is based on [FlClash v0.9.5](https://github.com/chen08209/FlClash/tree/deba70d8). Thanks to [chen08209](https://github.com/chen08209) and all FlClash contributors for creating and maintaining the original project. See [upstream FlClash](https://github.com/chen08209/FlClash) for the standard Android and desktop editions.

[GPL-3.0 license](LICENSE)
