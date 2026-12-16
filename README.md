# 有谱助手（youpu-helper）

[![CI](https://github.com/LanceC417/youpu-helper/actions/workflows/ci.yml/badge.svg)](https://github.com/LanceC417/youpu-helper/actions/workflows/ci.yml)
[![Release](https://github.com/LanceC417/youpu-helper/actions/workflows/release.yml/badge.svg)](https://github.com/LanceC417/youpu-helper/actions/workflows/release.yml)
[![License: GPL-3.0-only](https://img.shields.io/badge/license-GPL--3.0-only-blue.svg)](LICENSE)

把 HAP 包安装到**别的**鸿蒙设备：一台宿主设备负责发现目标、签名、安装，目标设备只需打开开发者模式与无线调试。

> **非官方声明**：本工具不是华为官方产品，与华为公司无关。HarmonyOS、华为等名称归其权利人所有；本工具仅在说明兼容性时提及。

## 为什么做这个

鸿蒙侧载安装长期依赖 DevEco Studio：装 SDK、配签名、连 hdc，每一步都能劝退普通用户。现有工具少、门槛高，而需求真实存在。有谱助手把这条链路收进一个向导，并让手机本身也能当宿主，不再必须有一台电脑。

## 四种宿主

| 宿主 | 目录 | 形态 | 状态 |
| --- | --- | --- | --- |
| macOS | `apps/desktop` | Tauri 2 + Vue 3 | 可构建并已在本机运行（macOS 26+） |
| Windows | `apps/desktop` | Tauri 2 + Vue 3 | 可构建（Windows 10+），待运行时验证 |
| Android | `apps/android` | Kotlin + Compose | 可构建，已内置原生 hdc 与签名核心（Android 16 / API 36+），待真机验证 |
| HarmonyOS | `apps/harmony` | ArkTS 原生 | 可构建，已内置原生 hdc 与签名核心（HarmonyOS 7 / API 26+），已在真机验证启动与界面 |

四种宿主做的是同一件事：连上另一台鸿蒙设备，把 HAP 安装过去。宿主自己不需要安装 HAP，也不要求目标设备有开发工具。

## 功能对齐

四端（macOS / Windows 桌面、Android、HarmonyOS）均已实现：

- **设备连接与安装**：桌面调用本机 hdc（支持在设置中手动指定 `hdc` 路径或恢复自动探测）；移动端内置进程内原生 hdc 传输层，无需外部工具，可发现/无线连接目标设备、读取 UDID、安装 HAP。
- **华为账号**：支持 AGC **Service Account**（导入私有密钥 JSON + `appId`，本地签 PS256 JWT 调用官方 Connect API）与 **OAuth 授权码**（系统浏览器登录，支持回环回调、手动粘贴兜底、可选 `client_secret`，`refresh_token` 自动续期）。凭证存入系统安全存储，项目不内置任何维护者凭证。
- **签名材料申请**：通过官方 Connect API 注册设备、申请调试证书与 Profile，本地生成 P-256 密钥与 CSR，自动缓存复用并解析 Profile 到期时间。
- **本地材料导入（降级路径）**：可导入 DevEco Studio 生成的 `.p12` / `.p7b`（桌面端另需 `.cer` 与 keyAlias，因为使用官方 hap-sign-tool）离线签名，不依赖登录或 AGC 接口。
- **HAP 签名**：桌面端调用官方 hap-sign-tool；移动端内置纯 Rust 签名核心，支持 HAP v1 / v2 / v3 代码签名（fs-verity、page-info、原生库段、ZIP 对齐与 `.pages.info`），已通过官方 `hap-sign-tool verify-app` 校验。
- **续期提醒**：四端按统一阈值提醒（实名 7 天、未实名/导入材料 3 天）；移动端首页显示续期提醒条并提供续签或重新导入引导。
- **界面**：统一黑底圆角应用图标与透明角标 UI logo；四端均提供设置页（账号、签名、hdc、外观/语言、关于、GitHub 与捐赠链接）。

> 首个测试版准备中：桌面端（macOS）、Android debug APK、HarmonyOS debug HAP 构建已在本机通过。Android 运行时、Windows 运行时、真实华为账号登录 / Service Account / Connect API 字段以及第二台目标鸿蒙设备的完整安装链路仍需实机验证。HarmonyOS 端已在本机真机验证启动页、沉浸光感界面、设置页与原生连接校验路径。请如实反馈问题，不要将未验证能力视为已稳定。

## 下载与安装

发布产物会通过 [GitHub Releases](https://github.com/LanceC417/youpu-helper/releases) 提供：

- macOS：`.dmg`（最低 macOS 26.0）
- Windows：`.msi` / `.exe`（Windows 10 及以上）
- Android：`.apk`（Android 16 / API 36 及以上；已内置原生 hdc）
- HarmonyOS：`.hap`（需在本地用 DevEco 构建后附到 Release；安装到真机需要你自己的调试签名）

当前处于首个测试版准备阶段，并非每个版本都有全部产物；以 Release 说明为准。macOS、Windows 与 Android 产物由 GitHub Actions 自动构建；HarmonyOS HAP 因 DevEco SDK 限制需要本地构建。首次安装时系统可能提示“未知开发者”，这是未购买代码签名证书的开源项目常见现象，校验方式见 Release 附带的校验和。

## 使用

目标设备先开启开发者模式与无线调试，并允许宿主连接。然后在宿主端：

1. 连接目标设备，确认 UDID、型号与系统版本。
2. 在设置中选择认证方式：
   - 推荐 **Service Account**：导入 AGC 服务账号私有密钥 JSON 并填写 `appId`；
   - 或 **OAuth**：填写自己的 OAuth `client_id` / 回调地址（可选 `client_secret`）并登录；
   - 或使用 **导入签名材料**：导入 DevEco 生成的本地签名材料离线签名。
3. 在线方式下注册设备并申请调试证书与 Profile。
4. 选择 `.hap` 文件，确认包名与版本。
5. 签名并安装。

完整步骤、常见失败原因与目标设备设置见 [docs/usage.md](docs/usage.md)，签名与接口细节见 [docs/signing.md](docs/signing.md)。

## 版本基线

- macOS 26.0+
- Windows 10 及以上
- Android 16（API 36）及以上
- HarmonyOS 7（API 26）及以上

详见 [docs/versions.md](docs/versions.md)。

## 构建与测试

从仓库根目录执行：

```bash
npm install --prefix apps/desktop
npm run desktop:build
cargo test --manifest-path apps/desktop/src-tauri/Cargo.toml
cargo test --manifest-path apps/harmony/native/hdc_bridge/Cargo.toml --lib
npm run desktop:tauri -- build
npm run android:assemble
npm run harmony:assemble
```

Android / HarmonyOS 的完整前置工具链与当前限制见 [docs/build.md](docs/build.md)。

## 目录

```
apps/desktop/        macOS / Windows 宿主（Tauri 2 + Vue 3 + Rust）
apps/android/        Android 宿主（Kotlin + Compose + JNI）
apps/harmony/        HarmonyOS 宿主（ArkTS + NAPI）与共享 Rust 核心
docs/                架构、hdc、签名、构建、使用说明
```

## 签名与账号

调试签名由华为 AGC 签发，Profile 与目标设备 UDID 绑定。官方文档明确调试证书有效期：未实名账号 14 天，实名认证后 1 年；调试 Profile 的到期时间以 AGC 接口返回的 `expireTime`（或 Profile 内有效期）为准。有谱助手的目标是把凭证配置、注册设备、申请证书、签名、安装、续期串成一键流程；实名状态、设备配额与有效期限制无法绕过。本项目不内置、不共享任何维护者的账号凭证、client_id 或私钥。详见 [docs/signing.md](docs/signing.md)。

## 已知限制

- 真实华为账号的 OAuth / Service Account 登录与 AGC Connect API 字段、错误码仍需逐项验证。
- Android 宿主尚未在真实 Android 16 设备验证运行时加载与端到端安装；Windows 桌面端待运行时验证。
- 第二台目标鸿蒙设备上的完整安装链路待借设备验证。
- 移动端内置签名核心仅支持 P-256 / ECDSA，不支持 ZIP64 与 `pluginId` 相关字段；此类 HAP 请使用桌面端。
- 桌面端导入本地材料仍通过官方 hap-sign-tool，需要 `cer` 与 keyAlias。

## 参与贡献

欢迎代码、文档、测试设备反馈与兼容性报告。先读 [CONTRIBUTING.md](CONTRIBUTING.md)、[CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md) 和 [ROADMAP.md](ROADMAP.md)。安全问题请按 [SECURITY.md](SECURITY.md) 私密报告。

## 许可证

GPL-3.0-only，见 [LICENSE](LICENSE) 与 [NOTICE](NOTICE)。第三方组件与许可证见 [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md)。
