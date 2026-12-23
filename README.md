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

四端默认内置开发工具登录标识 `1007`，华为授权页可能显示 DevEco Studio。请确认授权将由有谱助手在本机使用。该通道仍在测试，第三方共用标识的许可范围及真机签发结果待确认。

1. 登录个人华为账号，在华为页面确认授权。客户端会尝试续期有效会话。
2. 连接另一台鸿蒙设备，首次连接时在目标设备上允许调试。再次使用时助手会尝试重连上次的无线地址。
3. 选择一个可信来源的 `.hap`，核对应用和设备，点击安装。

助手先检查原签名。适用时保留原包交给目标系统校验。需要重新签名时，助手按当前团队、包名和设备申请[未关联应用的调试签名](docs/huawei-access.md)，在本机签名安装。在线签名安装成功后可在「我的应用」中续签。

服务账号、导入材料和已有签名均不能替代个人华为账号登录。平台配置由发行方负责。

## 文档

- [安装与排错](docs/usage.md) · [账号、签名和续期](docs/signing.md)
- [系统要求](docs/versions.md) · [构建与测试](docs/build.md) · [架构](docs/architecture.md)
- [发布流程](docs/RELEASING.md) · [变更日志](CHANGELOG.md)

## 参与贡献

欢迎代码、文档、测试设备反馈与兼容性报告。先读 [CONTRIBUTING.md](CONTRIBUTING.md)、[CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md) 和 [ROADMAP.md](ROADMAP.md)。安全问题请按 [SECURITY.md](SECURITY.md) 私密报告。

## 许可证

GPL-3.0-only，见 [LICENSE](LICENSE) 与 [NOTICE](NOTICE)。第三方组件与许可证见 [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md)。
