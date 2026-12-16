# 版本基线

## 支持矩阵

| 平台 | 最低版本 | 说明 |
| --- | --- | --- |
| macOS | 26.0 | 桌面端，Tauri 2 |
| Windows | 10 及以上 | 桌面端，Tauri 2，需要 WebView2 |
| Android | 16（API 36） | 原生宿主端 |
| HarmonyOS | 7（API 26） | 原生宿主端 |

目标设备（被安装方）为开启开发者模式与无线调试的 HarmonyOS 设备；建议目标系统版本不低于宿主端支持的最低版本。

## 桌面端

- Node.js 20+
- Rust stable
- Tauri 2 系统依赖
- 运行签名安装时还需要：
  - `hdc`（DevEco Studio 自带）
  - `hap-sign-tool`（DevEco Studio 自带；jar 形式需要 Java 17+）

macOS 打包产物为 `.dmg`/`.app`，Windows 为 `.msi`/`.exe`。macOS 的 `LSMinimumSystemVersion` 固定为 `26.0`。

## Android 端

- JDK 17
- AGP 9.4.1、Gradle 9.6.1、Kotlin 2.5.0
- Compose BOM 2026.06.01
- `compileSdk` / `targetSdk` / `minSdk` 均为 36
- 原生库（如内置 hdc）必须按 16 KB page size 对齐
- 发布产物为 `.apk`

## HarmonyOS 端

- DevEco Studio 26.0.1 或兼容版本
- HarmonyOS SDK API 26（DevEco 26.0.1 内置平台版本 `26.0.1`）
- hvigor 6.26.22 或兼容版本
- `compatibleSdkVersion` / `targetSdkVersion` 为 `26.0.0`，`modelVersion` 为 `26.0.1`，以 `apps/harmony/build-profile.json5` 为准；HarmonyOS 7.0.0 真机上报 API `26.0.0`，最低版本写成 `26.0.1` 会触发安装错误 00401019
- 发布产物为 `.hap`；安装到真机需要签名，签名规则见 [signing.md](signing.md)

## 兼容性策略

- 版本基线只随大版本升级；补丁版本不提高最低系统要求。
- 新增依赖或提高基线需在 [CHANGELOG](../CHANGELOG.md) 中记录。
- 目标设备与宿主端版本不一致时，优先保证 hdc 协议兼容；不承诺旧于最低基线的系统可用。
