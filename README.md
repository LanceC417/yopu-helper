# 有谱助手（yopu-helper）

[![CI](https://github.com/LanceC417/yopu-helper/actions/workflows/ci.yml/badge.svg)](https://github.com/LanceC417/yopu-helper/actions/workflows/ci.yml)
[![Release](https://github.com/LanceC417/yopu-helper/actions/workflows/release.yml/badge.svg)](https://github.com/LanceC417/yopu-helper/actions/workflows/release.yml)
[![License: GPL-3.0-only](https://img.shields.io/badge/license-GPL--3.0-only-blue.svg)](LICENSE)

把 HAP 包安装到**别的**鸿蒙设备：一台宿主设备负责发现目标、签名、安装，目标设备只需打开开发者模式与无线调试。

> **非官方声明**：本工具不是华为官方产品，与华为公司无关。HarmonyOS、华为等名称归其权利人所有；本工具仅在说明兼容性时提及。

## 选择宿主

| 平台 | 最低版本 | 安装包 | 开发说明 |
| --- | --- | --- | --- |
| macOS | 26.0 | `.dmg` | [桌面端](apps/desktop/README.md) |
| Windows | 10，需 WebView2 | `.msi` 或 `.exe` | [桌面端](apps/desktop/README.md) |
| Android | 16（API 36） | `.apk` | [Android](apps/android/README.md) |
| HarmonyOS | 7（API 26） | `.hap`，首次安装需签名和另一台设备 | [HarmonyOS](apps/harmony/README.md) |

首个公开测试版仍在准备中。可用安装包以 [GitHub Releases](https://github.com/LanceC417/yopu-helper/releases) 为准。

## 快速开始

1. 在目标鸿蒙设备上开启开发者模式和无线调试。用宿主连接，在目标设备上确认授权。
2. 在宿主设置中导入自己的 AGC 服务账号 JSON 并填写 `appId`，或配置 OAuth 登录。已有 DevEco 调试材料时也可[离线导入](docs/signing.md#本地材料导入)。
3. 选择可信来源的 `.hap`，核对包名、版本和目标设备，点「签名并安装」。移动端也可直接安装已签名的包。

调试 Profile 需匹配目标设备和应用。移动端暂不支持 ZIP64 或需要特殊 `pluginId` 的包，这类包请使用桌面端。

## 文档

- [安装与排错](docs/usage.md) · [账号、签名和续期](docs/signing.md)
- [系统要求](docs/versions.md) · [构建与测试](docs/build.md) · [架构](docs/architecture.md)
- [发布流程](docs/RELEASING.md) · [变更日志](CHANGELOG.md)

## 参与贡献

欢迎代码、文档、测试设备反馈与兼容性报告。先读 [CONTRIBUTING.md](CONTRIBUTING.md)、[CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md) 和 [ROADMAP.md](ROADMAP.md)。安全问题请按 [SECURITY.md](SECURITY.md) 私密报告。

## 许可证

GPL-3.0-only，见 [LICENSE](LICENSE) 与 [NOTICE](NOTICE)。第三方组件与许可证见 [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md)。
