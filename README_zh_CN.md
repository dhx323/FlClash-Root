# FlClash Root Edition

**FlClash Root Edition 仅面向已 Root、使用 KernelSU 的 Android ARM64（arm64-v8a）设备。** 配套 APK 通过 KernelSU 模块中的 `flclash-rootd` 守护进程和 Mihomo 内核运行原生 TUN。

[English](README.md) · [Root Edition 下载](https://github.com/dhx323/FlClash-Root/releases)

## 安装

1. 从 Root Edition 的发布页下载 `FlClash-Root-Android-arm64.apk` 和 `FlClash-Root-KernelSU.zip`。
2. 安装 APK，在 KernelSU 管理器中安装 ZIP，然后重启设备。
3. 打开 FlClash Root Edition，导入自己的配置并启用代理。

v0.9.5-root.1 的 APK 使用 Android 调试证书签名。覆盖安装要求签名一致，卸载现有版本前请备份配置。

## 构建

在仓库根目录运行 `bash scripts/build_all.sh`，Android APK 和 KernelSU ZIP 会生成在 `dist/`。构建使用 Flutter、Go、Rust（`aarch64-linux-android` 目标）、Android SDK 和 NDK，以及 JDK 21。

## 致谢

本项目基于 [FlClash v0.9.5](https://github.com/chen08209/FlClash/tree/deba70d8)。感谢原作者 [chen08209](https://github.com/chen08209) 和所有 FlClash 贡献者开发并维护原作。标准 Android 版和桌面版请参阅 [FlClash 原项目](https://github.com/chen08209/FlClash)。

[GPL-3.0 协议](LICENSE)
